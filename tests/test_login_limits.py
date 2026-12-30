"""Sign-in limits behind reverse proxies, and the memory that password hashing may use."""
import threading
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import app.security as security
from app.db import LoginWindow
from app.main import app
from tests.conftest import TestSession, test_engine

OWNER = {"email": "owner@example.com", "password": "local-fixture-password-only"}
PROXY = ("10.0.0.5", 50000)


@pytest.fixture
def proxied(client, monkeypatch):
    """The app as a reverse proxy at 10.0.0.5 reaches it; 10.1.1.1 is a gateway in front of that proxy."""
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8")
    with TestClient(app, client=PROXY) as instance:
        instance.headers["Origin"] = "http://testserver"
        yield instance


def attempt(browser, forwarded, email=OWNER["email"], password="wrong", path="/api/auth/login"):
    headers = {"X-Forwarded-For": forwarded} if forwarded else {}
    return browser.post(path, json={"email": email, "password": password}, headers=headers)


def test_wrong_passwords_from_one_address_do_not_lock_out_the_account_owner(proxied):
    for _ in range(10):
        assert attempt(proxied, "203.0.113.7").status_code == 401
    assert attempt(proxied, "203.0.113.7").status_code == 429
    # Even the right password is refused from the address that was guessing.
    assert attempt(proxied, "203.0.113.7", password=OWNER["password"]).status_code == 429
    assert attempt(proxied, "198.51.100.20", password=OWNER["password"]).status_code == 200


def test_many_addresses_guessing_one_email_do_not_lock_out_the_account_owner(proxied):
    for address in range(1, 31):
        assert attempt(proxied, f"203.0.113.{address}").status_code == 401
    assert attempt(proxied, "198.51.100.20", password=OWNER["password"]).status_code == 200


def test_one_address_is_limited_across_every_email_it_tries(proxied):
    for number in range(20):
        assert attempt(proxied, "203.0.113.7", email=f"guess{number}@example.com").status_code == 401
    assert attempt(proxied, "203.0.113.7", email="last@example.com").status_code == 429
    assert attempt(proxied, "203.0.113.7", email="last@example.com", path="/api/auth/mobile/login").status_code == 429
    assert attempt(proxied, "203.0.113.8", email="last@example.com").status_code == 401


def test_the_caller_is_found_behind_two_proxy_tiers(proxied):
    # The gateway appends the caller; the inner proxy appends the gateway. Anything further left is the caller's claim.
    for number in range(20):
        forwarded = f"192.0.2.{number}, 203.0.113.7, 10.1.1.1"
        assert attempt(proxied, forwarded, email=f"guess{number}@example.com").status_code == 401
    assert attempt(proxied, "192.0.2.99, 203.0.113.7, 10.1.1.1", email="last@example.com").status_code == 429
    assert attempt(proxied, "203.0.113.8, 10.1.1.1", password=OWNER["password"]).status_code == 200


def test_forwarded_addresses_are_ignored_unless_the_peer_is_a_listed_proxy(client, monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8")
    with TestClient(app, client=("192.0.2.50", 50000)) as direct:
        direct.headers["Origin"] = "http://testserver"
        for number in range(20):
            assert attempt(direct, f"203.0.113.{number}", email=f"guess{number}@example.com").status_code == 401
        assert attempt(direct, "198.51.100.9", email="last@example.com").status_code == 429


def test_a_malformed_forwarded_header_counts_against_the_proxy_not_nobody(proxied):
    for number in range(20):
        assert attempt(proxied, "not-an-address", email=f"guess{number}@example.com").status_code == 401
    assert attempt(proxied, "also not one", email="last@example.com").status_code == 429


@pytest.mark.parametrize("peer, forwarded, expected", [
    ("10.0.0.5", "203.0.113.7", "203.0.113.7"),
    ("10.0.0.5", "203.0.113.7, 10.1.1.1", "203.0.113.7"),
    ("10.0.0.5", "198.51.100.1, 203.0.113.7, 10.1.1.1", "203.0.113.7"),
    ("10.0.0.5", "10.2.2.2, 10.1.1.1", "10.2.2.2"),
    ("10.0.0.5", "", "10.0.0.5"),
    ("10.0.0.5", "203.0.113.7:4711", "203.0.113.7"),
    ("10.0.0.5", "[2001:db8:1:2:aaaa::1]:4711", "2001:db8:1:2::/64"),
    ("10.0.0.5", "2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"),
    ("10.0.0.5", "::ffff:203.0.113.7", "203.0.113.7"),
    ("::ffff:10.0.0.5", "203.0.113.7", "203.0.113.7"),
    ("192.0.2.50", "203.0.113.7", "192.0.2.50"),
    ("testclient", "203.0.113.7", "testclient"),
])
def test_caller_address(monkeypatch, peer, forwarded, expected):
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8")
    request = SimpleNamespace(client=SimpleNamespace(host=peer),
                              headers={"x-forwarded-for": forwarded} if forwarded else {})
    assert security.client_address(request) == expected


@pytest.mark.parametrize("value", ["0.0.0.0/0", "::/0", "10.0.0.0/8, 0.0.0.0/0", "proxy.internal", "10.0.0.0/33"])
def test_startup_refuses_a_proxy_list_that_trusts_everyone_or_cannot_be_read(client, monkeypatch, value):
    monkeypatch.setenv("TRUSTED_PROXIES", value)
    with pytest.raises(ValueError, match="TRUSTED_PROXIES"):
        with TestClient(app):
            pass


def test_an_address_cannot_be_charged_past_its_limit():
    with TestSession() as db:
        db.query(LoginWindow).delete()
        db.commit()
        results = [security.charge(db, "peer:test", 20) for _ in range(25)]
        db.commit()
        assert results == [True] * 20 + [False] * 5
        assert db.get(LoginWindow, security.digest("peer:test")).attempts == 20


@pytest.mark.skipif(test_engine.dialect.name != "postgresql", reason="needs concurrent database connections")
def test_concurrent_requests_cannot_pass_the_limit_together():
    with TestSession() as db:
        db.query(LoginWindow).delete()
        db.commit()
    start, results = threading.Barrier(40), []

    def one():
        with TestSession() as db:
            start.wait()
            results.append(security.charge(db, "peer:concurrent", 20))
            db.commit()

    threads = [threading.Thread(target=one) for _ in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [False] * 20 + [True] * 20


class SlowHasher:
    """Stands in for Argon2 and records how many hashes ran at once."""

    def __init__(self):
        self.lock, self.running, self.most, self.hashes, self.checks = threading.Lock(), 0, 0, 0, 0

    def work(self):
        with self.lock:
            self.running += 1
            self.most = max(self.most, self.running)
        time.sleep(0.05)
        with self.lock:
            self.running -= 1

    def hash(self, value):
        self.hashes += 1
        self.work()
        return "hashed"

    def verify(self, encoded, value):
        self.checks += 1
        self.work()
        return True


def test_no_more_than_the_configured_number_of_hashes_run_at_once(monkeypatch):
    hasher = SlowHasher()
    monkeypatch.setattr(security, "passwords", hasher)
    monkeypatch.setenv("PASSWORD_HASH_CONCURRENCY", "2")
    threads = [threading.Thread(target=security.verify_password, args=("stored", "guess")) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert hasher.checks == 12 and hasher.most == 2


def test_sign_in_answers_busy_instead_of_hashing_when_every_slot_is_taken(client, monkeypatch):
    monkeypatch.setattr(security, "HASH_WAIT_SECONDS", 0.05)
    slots = security.hash_slots()
    held = [slots.acquire() for _ in range(security.hash_concurrency())]
    try:
        response = client.post("/api/auth/login", json=OWNER)
        assert response.status_code == 503 and response.headers["Retry-After"] == "2"
    finally:
        for _ in held:
            slots.release()
    assert client.post("/api/auth/login", json=OWNER).status_code == 200


def test_an_unknown_account_costs_one_hash_not_two(client, monkeypatch):
    hasher = SlowHasher()
    hasher.verify = lambda encoded, value: (hasher.work(), setattr(hasher, "checks", hasher.checks + 1), False)[2]
    security.placeholder_hash()  # already prepared by startup; never per request
    monkeypatch.setattr(security, "passwords", hasher)
    assert client.post("/api/auth/login", json={"email": "nobody@example.com", "password": "wrong"}).status_code == 401
    assert (hasher.hashes, hasher.checks) == (0, 1)


@pytest.mark.parametrize("limit_mib, slots, starts", [(384, "2", True), (384, "3", False), (256, "2", False),
                                                      (None, "8", True), (2048, "8", True)])
def test_startup_refuses_more_hashing_than_the_memory_limit_holds(client, monkeypatch, limit_mib, slots, starts):
    monkeypatch.setenv("PASSWORD_HASH_CONCURRENCY", slots)
    monkeypatch.setattr(security, "memory_limit", lambda: None if limit_mib is None else limit_mib * 1024 * 1024)
    if starts:
        with TestClient(app):
            pass
    else:
        with pytest.raises(ValueError, match="PASSWORD_HASH_CONCURRENCY"):
            with TestClient(app):
                pass


@pytest.mark.parametrize("value", ["0", "-1", "two", "65"])
def test_startup_refuses_an_unusable_hash_concurrency(client, monkeypatch, value):
    monkeypatch.setenv("PASSWORD_HASH_CONCURRENCY", value)
    with pytest.raises(ValueError, match="PASSWORD_HASH_CONCURRENCY"):
        with TestClient(app):
            pass
