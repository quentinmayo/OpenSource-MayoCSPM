import hashlib
import os
import re
import secrets
from contextlib import contextmanager
from datetime import timedelta
from functools import lru_cache
from ipaddress import ip_address, ip_network
from pathlib import Path
from threading import BoundedSemaphore, Lock
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography.fernet import Fernet
from fastapi import HTTPException, Request
from sqlalchemy import delete, insert, select, update
from sqlalchemy.exc import IntegrityError

from app.db import Credential, LoginWindow, Member, User, now

HASH_MEMORY_KIB = 65536
passwords = PasswordHasher(time_cost=3, memory_cost=HASH_MEMORY_KIB, parallelism=2)
ROLES = {"owner": 3, "admin": 2, "analyst": 1, "viewer": 0}
# Every password check from one address counts, whatever its outcome. Failures are also counted for each
# email-and-address pair. Nothing is counted for an email alone, so guesses cannot lock out its owner.
ADDRESS_LIMIT, PAIR_LIMIT, WINDOW = 20, 10, timedelta(minutes=15)
# Memory the API process needs besides password hashing: imports, two graph reads and one report import.
RESERVED_MEMORY = 224 * 1024 * 1024
HASH_WAIT_SECONDS = 3
_slots, _slots_lock, _placeholder = {}, Lock(), None


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def email(value):
    value = value.strip().lower()
    if len(value) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        raise ValueError("A valid email address is required")
    return value


def strong_password(value):
    if not 14 <= len(value) <= 256:
        raise ValueError("Use a password between 14 and 256 characters")
    return value


def issue(db, user_id, kind="session", workspace_id=None, name="Browser"):
    token = "mc_" + secrets.token_urlsafe(32)
    row = Credential(user_id=user_id, workspace_id=workspace_id, kind=kind, name=name, digest=digest(token),
                     expires=now() + (timedelta(hours=12) if kind in ("session", "mobile") else timedelta(days=90)))
    db.add(row)
    db.flush()
    return token, row


def authenticate(request: Request, db):
    auth = request.headers.get("authorization", "")
    bearer = auth.startswith("Bearer ")
    token = auth[7:] if bearer else request.cookies.get("mayocspm_session", "")
    row = db.scalar(select(Credential).where(Credential.digest == digest(token), Credential.revoked.is_(False)))
    if not row or row.expires <= now():
        raise HTTPException(401, "Sign in or provide a valid API key")
    if not bearer and request.method not in ("GET", "HEAD", "OPTIONS"):
        require_origin(request)
    return db.get(User, row.user_id), row


def require_origin(request):
    expected = os.getenv("PUBLIC_URL", "http://localhost:8010").rstrip("/")
    if request.headers.get("origin", "").rstrip("/") != expected:
        raise HTTPException(403, "Same-origin browser request required")


def access(request, db, workspace_id, minimum="viewer"):
    user, credential = authenticate(request, db)
    if credential.workspace_id is not None and credential.workspace_id != workspace_id:
        raise HTTPException(403, "API key belongs to another workspace")
    membership = db.scalar(select(Member).where(Member.workspace_id == workspace_id, Member.user_id == user.id))
    if not membership:
        raise HTTPException(404, "Workspace not found")
    if ROLES[membership.role] < ROLES[minimum]:
        raise HTTPException(403, "Insufficient workspace role")
    return user, membership


def hash_concurrency():
    value = os.getenv("PASSWORD_HASH_CONCURRENCY", "2")
    if not re.fullmatch(r"[1-9]\d?", value) or int(value) > 64:
        raise ValueError("PASSWORD_HASH_CONCURRENCY must be a whole number from 1 to 64")
    return int(value)


def hash_slots():
    count = hash_concurrency()
    with _slots_lock:
        if count not in _slots:
            _slots[count] = BoundedSemaphore(count)
        return _slots[count]


@contextmanager
def hashing():
    """Each Argon2 hash holds 64 MiB. Without a cap, concurrent sign-ins could exceed the container's memory."""
    slots = hash_slots()
    if not slots.acquire(timeout=HASH_WAIT_SECONDS):
        raise HTTPException(503, "Sign-in is busy; retry shortly", headers={"Retry-After": "2"})
    try:
        yield
    finally:
        slots.release()


def hash_password(value):
    with hashing():
        return passwords.hash(value)


def verify_password(encoded, value):
    with hashing():
        try:
            return passwords.verify(encoded, value)
        except (VerificationError, ValueError):
            return False


def placeholder_hash():
    # Checked for unknown accounts so they take as long as known ones. Made once, not per request.
    global _placeholder
    if _placeholder is None:
        _placeholder = hash_password("unused-public-timing-placeholder")
    return _placeholder


def memory_limit():
    """The container's memory limit in bytes, or None when there is none to read."""
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            value = Path(path).read_text().strip()
        except OSError:
            continue
        if value.isdigit() and int(value) < 1 << 50:
            return int(value)
        return None
    return None


@lru_cache(maxsize=8)
def _networks(value):
    entries = [entry.strip() for entry in value.split(",") if entry.strip()]
    if len(entries) > 64:
        raise ValueError("TRUSTED_PROXIES lists at most 64 addresses or networks")
    networks = []
    for entry in entries:
        try:
            network = ip_network(entry, strict=False)
        except ValueError:
            raise ValueError("TRUSTED_PROXIES must list IP addresses or CIDR networks separated by commas") from None
        if network.prefixlen == 0:
            raise ValueError("TRUSTED_PROXIES must not trust every address (a /0 network)")
        networks.append(network)
    return tuple(networks)


def trusted_proxies():
    return _networks(os.getenv("TRUSTED_PROXIES", ""))


def validate_limits():
    """Refuse to start on a proxy list or a hashing budget that cannot be honoured."""
    trusted_proxies()
    needed, limit = hash_concurrency() * HASH_MEMORY_KIB * 1024 + RESERVED_MEMORY, memory_limit()
    if limit is not None and needed > limit:
        raise ValueError(f"PASSWORD_HASH_CONCURRENCY needs {needed >> 20} MiB with the rest of the API process, "
                         f"but the container memory limit is {limit >> 20} MiB; lower one or raise the other")


def validate_settings():
    """Refuse to start with an encryption key or public address that would fail or be unsafe later."""
    key = os.getenv("ENCRYPTION_KEY", "")
    if key:
        try:
            Fernet(key.encode())
        except (ValueError, TypeError):
            raise ValueError("ENCRYPTION_KEY must be a Fernet key: 32 random bytes, URL-safe base64 encoded") from None
    public = os.getenv("PUBLIC_URL", "http://localhost:8010").rstrip("/")
    try:
        origin = urlsplit(public)
        host, _ = origin.hostname, origin.port
    except ValueError:
        host, origin = None, None
    if (not host or origin.scheme not in ("http", "https") or origin.username or origin.password or origin.path
            or origin.query or origin.fragment):
        raise ValueError("PUBLIC_URL must be the exact origin browsers use, such as https://cspm.example.com")
    local = host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")
    if origin.scheme == "http" and not local and os.getenv("ALLOW_INSECURE_PUBLIC_URL", "").lower() != "true":
        raise ValueError("PUBLIC_URL must use https unless it is this machine; session cookies would travel "
                         "unencrypted. Set ALLOW_INSECURE_PUBLIC_URL=true only on a private network")


def _address(text):
    text = text.strip()
    if text.startswith("["):
        text = text[1:].split("]")[0]
    elif text.count(":") == 1:
        text = text.split(":")[0]
    try:
        address = ip_address(text)
    except ValueError:
        return None
    return address.ipv4_mapped if address.version == 6 and address.ipv4_mapped else address


def client_address(request):
    """The caller's address for sign-in limits.

    The socket peer is used unless it is a listed proxy. Then X-Forwarded-For is read from the right, the end
    each proxy appends to, and the first address that is not a listed proxy is the caller. Everything to its
    left was supplied by the caller and is ignored. IPv6 callers are grouped by /64.
    """
    peer_text = request.client.host if request.client else "unknown"
    caller, networks = _address(peer_text), trusted_proxies()
    if caller is None:
        return peer_text[:64]

    def trusted(address):
        return any(address.version == network.version and address in network for network in networks)

    if trusted(caller):
        headers = request.headers
        values = headers.getlist("x-forwarded-for") if hasattr(headers, "getlist") else [headers.get("x-forwarded-for", "")]
        for hop in reversed(",".join(values).split(",")):
            address = _address(hop)
            if address is None:
                break
            caller = address
            if not trusted(address):
                break
    return str(ip_network((caller, 64), strict=False)) if caller.version == 6 else str(caller)


def charge(db, name, limit):
    """Count one attempt in a single statement, so concurrent requests cannot pass a limit together."""
    key, cutoff = digest(name), now() - WINDOW
    for _ in range(2):
        if db.execute(update(LoginWindow).where(LoginWindow.key == key, LoginWindow.started > cutoff,
                                                LoginWindow.attempts < limit)
                      .values(attempts=LoginWindow.attempts + 1)).rowcount:
            return True
        if db.execute(update(LoginWindow).where(LoginWindow.key == key, LoginWindow.started <= cutoff)
                      .values(started=now(), attempts=1)).rowcount:
            return True
        try:
            with db.begin_nested():
                db.execute(insert(LoginWindow).values(key=key, attempts=1, started=now()))
            return True
        except IntegrityError:
            continue  # The row exists: at its limit, or another request has just created it.
    return False


def check_password(request, db, identity, encoded, password):
    """Verify a password within the sign-in limits. Limits are charged before any hashing is done."""
    address = client_address(request)
    pair, cutoff = f"pair:{identity}|{address}", now() - WINDOW
    refused = db.scalar(select(LoginWindow.key).where(LoginWindow.key == digest(pair), LoginWindow.started > cutoff,
                                                      LoginWindow.attempts >= PAIR_LIMIT))
    allowed = not refused and charge(db, "peer:" + address, ADDRESS_LIMIT)
    db.commit()
    if not allowed:
        raise HTTPException(429, "Too many attempts; retry after 15 minutes", headers={"Retry-After": "900"})
    matched = verify_password(encoded, password)
    if matched:
        db.execute(delete(LoginWindow).where(LoginWindow.key == digest(pair)))
    else:
        charge(db, pair, 1 << 30)
    db.commit()
    return matched


def cipher():
    key = os.getenv("ENCRYPTION_KEY", "")
    if not key:
        raise ValueError("Configure ENCRYPTION_KEY before adding a GitHub token")
    return Fernet(key.encode())


def encrypt(value):
    return cipher().encrypt(value.encode()).decode() if value else None


def decrypt(value):
    return cipher().decrypt(value.encode()).decode() if value else None


def github_repo(value):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", value) or ".." in value:
        raise ValueError("Use an owner/repository name on github.com")
    return value


def password_login_enabled():
    return os.getenv("PASSWORD_LOGIN_ENABLED", "true").lower() == "true"


def password_user(request, db, identity, password):
    if not password_login_enabled():
        raise HTTPException(403, "Password sign-in is disabled on this instance")
    user = db.scalar(select(User).where(User.email == identity))
    if not check_password(request, db, identity, user.password if user else placeholder_hash(), password) or not user:
        raise HTTPException(401, "Email or password is incorrect")
    return user
