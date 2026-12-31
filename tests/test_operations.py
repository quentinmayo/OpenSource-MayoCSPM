"""Fair sharing between workspaces, visible staleness, start-up checks, readiness and schema versions."""
import json
from datetime import timedelta

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select, text

import app.main as main_module
import app.migrations as migrations
import app.relationships as relationships
import app.worker as worker
from app.db import Finding, Job, SchemaMigration, WorkerBeat, now
from app.main import app
from tests.conftest import TestSession, test_engine

PASSWORD = "member-fixture-password-only"


def demo_connection(client, workspace, name="Demo"):
    return client.post(f"/api/workspaces/{workspace}/connections", json={"name": name, "kind": "demo"}).json()["id"]


def queue_scan(client, workspace, connection):
    response = client.post(f"/api/workspaces/{workspace}/connections/{connection}/scan")
    assert response.status_code == 202
    return response.json()["id"]


# --- one workspace cannot starve the others ---------------------------------------------------------------

def test_the_worker_takes_turns_between_workspaces(owner):
    client, busy = owner
    quiet = client.post("/api/workspaces", json={"name": "Quiet"}).json()["id"]
    first, second, third = (queue_scan(client, busy, demo_connection(client, busy, f"Busy {n}")) for n in range(3))
    waiting = queue_scan(client, quiet, demo_connection(client, quiet))
    order = []
    while (claimed := worker.claim()):
        order.append(claimed[0])
        with TestSession() as db:
            job = db.get(Job, claimed[0])
            job.status, job.finished = "completed", now()
            db.commit()
    assert order == [first, waiting, second, third]


def test_a_person_can_own_only_so_many_workspaces(owner):
    client, _ = owner
    for number in range(main_module.OWNED_WORKSPACE_LIMIT - 1):
        assert client.post("/api/workspaces", json={"name": f"Workspace {number}"}).status_code == 201
    refused = client.post("/api/workspaces", json={"name": "One too many"})
    assert refused.status_code == 409 and "own" in refused.json()["detail"]


def test_one_administrator_cannot_use_up_the_instance_account_budget(owner, monkeypatch):
    client, workspace = owner
    monkeypatch.setattr(main_module, "ACCOUNT_CREATION_LIMIT", 2)
    for number in range(2):
        created = client.post(f"/api/workspaces/{workspace}/members",
                              json={"email": f"new{number}@example.com", "role": "viewer", "password": PASSWORD})
        assert created.status_code == 201
    refused = client.post(f"/api/workspaces/{workspace}/members",
                          json={"email": "new2@example.com", "role": "viewer", "password": PASSWORD})
    assert refused.status_code == 429
    # Existing accounts can still be given a role: only new accounts are budgeted.
    assert client.post(f"/api/workspaces/{workspace}/members",
                       json={"email": "new0@example.com", "role": "analyst"}).status_code == 201


def test_one_workspace_cannot_hold_both_graph_slots(populated):
    client, workspace, _, _ = populated
    other = client.post("/api/workspaces", json={"name": "Other"}).json()["id"]
    third = client.post("/api/workspaces", json={"name": "Third"}).json()["id"]
    with TestSession() as db, relationships.graph_read(db, workspace):
        busy = client.get(f"/api/workspaces/{workspace}/graph")
        assert busy.status_code == 503 and busy.headers["Retry-After"] == "2"
        assert client.get(f"/api/workspaces/{other}/graph").status_code == 200
        with TestSession() as second, relationships.graph_read(second, other):
            assert client.get(f"/api/workspaces/{third}/graph").status_code == 503
    assert client.get(f"/api/workspaces/{workspace}/graph").status_code == 200


# --- stale and failed collection is visible ---------------------------------------------------------------

def test_findings_say_whether_the_latest_scan_still_reported_them(populated):
    client, workspace, connection, _ = populated
    base = f"/api/workspaces/{workspace}"
    assert all(item["in_latest_scan"] for item in client.get(base + "/findings").json()["items"])
    with TestSession() as db:
        for finding in db.scalars(select(Finding)):
            finding.last_seen = now() - timedelta(hours=2)
        job = Job(workspace_id=workspace, connection_id=connection, status="running", created=now() - timedelta(hours=1))
        db.add(job)
        db.flush()
        snapshot = worker.demo_snapshot()
        snapshot.resources = [r for r in snapshot.resources if r["kind"] != "ec2.security_group"]
        worker.save_snapshot(db, job, snapshot)
        db.commit()
    items = client.get(base + "/findings").json()["items"]
    gone = [item for item in items if item["check_id"].startswith("MC-EC2-00") and "sg-" in item["resource_uid"]]
    assert gone and all(item["status"] == "open" and item["in_latest_scan"] is False for item in gone)
    assert any(item["in_latest_scan"] for item in items)


def test_the_overview_shows_a_failed_latest_attempt_and_a_missing_worker(populated):
    client, workspace, connection, good = populated
    with TestSession() as db:
        db.add(Job(workspace_id=workspace, connection_id=connection, status="failed", error="AccessDenied",
                   finished=now()))
        db.query(WorkerBeat).delete()
        db.commit()
    summary = client.get(f"/api/workspaces/{workspace}/summary").json()
    assert [job["id"] for job in summary["latest_scans"]] == [good]
    assert [(job["status"], job["error"]) for job in summary["latest_attempts"]] == [("failed", "AccessDenied")]
    assert summary["worker"] == {"alive": False, "last_seen": None}
    worker.beat(force=True)
    assert client.get(f"/api/workspaces/{workspace}/summary").json()["worker"]["alive"] is True


def test_readiness_reports_a_worker_that_stopped(client):
    worker.beat(force=True)
    ready = client.get("/ready")
    assert ready.status_code == 200 and ready.json() == {"ready": True, "checks": {
        "database": "ok", "schema": "ok", "worker": "ok"}}
    with TestSession() as db:
        db.get(WorkerBeat, "worker").seen = now() - timedelta(minutes=10)
        db.commit()
    stopped = client.get("/ready")
    assert stopped.status_code == 503 and stopped.json()["ready"] is False
    assert stopped.json()["checks"]["worker"] == "not seen for more than 120 seconds"
    assert client.get("/health").status_code == 200  # liveness stays separate, so a dead worker does not take the site down
    with TestSession() as db:
        db.query(WorkerBeat).delete()
        db.commit()
    assert client.get("/ready").json()["checks"]["worker"] == "never seen"


def test_a_report_that_overflows_the_finding_budget_is_refused_cleanly(owner, monkeypatch):
    client, workspace = owner
    connection = client.post(f"/api/workspaces/{workspace}/connections",
                             json={"name": "Reports", "kind": "sarif", "repository": "example/app"}).json()["id"]
    monkeypatch.setattr(main_module, "save_snapshot", lambda *a: (_ for _ in ()).throw(ValueError("budget")))
    report = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": []}]}
    response = client.post(f"/api/workspaces/{workspace}/connections/{connection}/sarif",
                           files={"file": ("r.sarif", json.dumps(report), "application/json")})
    assert response.status_code == 409 and "budget" in response.json()["detail"].lower()
    assert client.get(f"/api/workspaces/{workspace}/jobs").json() == []


# --- unsafe configuration stops start-up ------------------------------------------------------------------

def starts(monkeypatch, **settings):
    for name, value in settings.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    with TestClient(app):
        pass


@pytest.mark.parametrize("key", ["short", "not base64 at all !!", Fernet.generate_key().decode()[:-4]])
def test_startup_refuses_an_encryption_key_that_cannot_be_used(client, monkeypatch, key):
    with pytest.raises(ValueError, match="ENCRYPTION_KEY"):
        starts(monkeypatch, ENCRYPTION_KEY=key)


def test_the_worker_refuses_an_encryption_key_that_cannot_be_used(monkeypatch):
    monkeypatch.setenv("ENCRYPTION_KEY", "short")
    monkeypatch.setattr("sys.argv", ["worker", "--once"])
    with pytest.raises(ValueError, match="ENCRYPTION_KEY"):
        worker.main()


@pytest.mark.parametrize("url", ["http://cspm.example.com", "https://cspm.example.com/app", "cspm.example.com",
                                 "https://user:secret@cspm.example.com", "https://cspm.example.com?x=1", "ftp://x.example"])
def test_startup_refuses_a_public_url_that_is_not_a_safe_origin(client, monkeypatch, url):
    with pytest.raises(ValueError, match="PUBLIC_URL"):
        starts(monkeypatch, PUBLIC_URL=url, ALLOW_INSECURE_PUBLIC_URL=None)


@pytest.mark.parametrize("url", ["https://cspm.example.com", "https://cspm.example.com:8443/", "http://localhost:8010",
                                 "http://127.0.0.1:8010", "http://[::1]:8010", "http://app.localhost"])
def test_startup_accepts_https_origins_and_plain_http_only_on_this_machine(client, monkeypatch, url):
    starts(monkeypatch, PUBLIC_URL=url, ALLOW_INSECURE_PUBLIC_URL=None)


def test_plain_http_elsewhere_needs_an_explicit_setting(client, monkeypatch):
    starts(monkeypatch, PUBLIC_URL="http://cspm.internal:8010", ALLOW_INSECURE_PUBLIC_URL="true")


# --- schema versions ---------------------------------------------------------------------------------------

def versions():
    with TestSession() as db:
        return list(db.scalars(select(SchemaMigration.version).order_by(SchemaMigration.version)))


def test_startup_records_the_schema_version_once(client):
    assert versions() == [version for version, _, _ in migrations.MIGRATIONS]
    migrations.migrate(test_engine)
    assert versions() == [version for version, _, _ in migrations.MIGRATIONS]


def test_a_migration_runs_once_and_in_order(client):
    extra = [*migrations.MIGRATIONS,
             (901, "add a marker", ["insert into audit (workspace_id, actor, action, detail, created) "
                                    "select id, 'migration', 'marker', '{}', CURRENT_TIMESTAMP from workspaces"])]
    with TestSession() as db:
        db.execute(text("insert into workspaces (name) values ('Migrated')"))
        db.commit()
    migrations.migrate(test_engine, extra)
    migrations.migrate(test_engine, extra)
    with TestSession() as db:
        assert db.scalar(text("select count(*) from audit where action = 'marker'")) == 1
    assert versions()[-1] == 901


def test_a_failed_migration_changes_nothing_and_stops_startup(client):
    broken = [*migrations.MIGRATIONS,
              (902, "half done", ["insert into workspaces (name) values ('Half applied')",
                                  "insert into table_that_does_not_exist values (1)"])]
    with pytest.raises(Exception, match="table_that_does_not_exist"):
        migrations.migrate(test_engine, broken)
    with TestSession() as db:
        assert db.scalar(text("select count(*) from workspaces where name = 'Half applied'")) == 0
    assert 902 not in versions()


def test_startup_refuses_a_database_from_a_newer_release(client):
    with TestSession() as db:
        db.add(SchemaMigration(version=9999, name="from the future"))
        db.commit()
    with pytest.raises(ValueError, match="newer"):
        with TestClient(app):
            pass


@pytest.mark.parametrize("bad", [[(2, "b", []), (1, "a", [])], [(1, "a", []), (1, "again", [])], [(0, "zero", [])]])
def test_migration_lists_must_be_numbered_upwards_from_one(bad):
    with pytest.raises(ValueError, match="numbered"):
        migrations.migrate(test_engine, bad)
