import argparse
import secrets
import threading
import time
from datetime import timedelta

from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy import func, or_, select, update

from app.collectors import AWSCollector, assume, demo_snapshot
from app.db import Connection, Job, Session, WorkerBeat, engine, now
from app.github import collect_github
from app.migrations import migrate
from app.security import decrypt, validate_settings
from app.service import audit, enqueue, prune, save_snapshot


def claim():
    with Session() as db:
        stale = list(db.scalars(select(Job).where(Job.status == "running", Job.lease_until < now())))
        for job in stale:
            job.status, job.error, job.finished = "failed", "Worker lease expired; queue a fresh scan", now()
        for connection in db.scalars(select(Connection).where(Connection.interval_hours > 0,
                                                              or_(Connection.validated.is_(True), Connection.kind == "demo"),
                                                              Connection.next_scan <= now())):
            enqueue(db, connection)
            connection.next_scan = now() + timedelta(hours=connection.interval_hours)
        db.commit()
        job_id = next_job(db)
        if not job_id:
            return None
        lease = secrets.token_hex(24)
        updated = db.execute(update(Job).where(Job.id == job_id, Job.status == "queued").values(
            status="running", lease=lease, lease_until=now() + timedelta(minutes=2)))
        db.commit()
        return (job_id, lease) if updated.rowcount else None


def next_job(db):
    """The oldest queued job of the workspace that has waited longest since one of its jobs last ran.

    Taking queued jobs in plain order would let one workspace with many connections hold the only worker.
    """
    queued = db.execute(select(Job.id, Job.workspace_id).where(Job.status == "queued").order_by(Job.id).limit(2000)).all()
    if not queued:
        return None
    served = dict(db.execute(select(Job.workspace_id, func.max(func.coalesce(Job.finished, Job.created)))
                             .where(Job.status != "queued", Job.workspace_id.in_({w for _, w in queued}))
                             .group_by(Job.workspace_id)).all())
    never = now() - timedelta(days=36500)
    return min(queued, key=lambda row: (served.get(row[1]) or never, row[0]))[0]


_last_beat = 0.0


def beat(force=False):
    """Record that the worker is running, at most every 15 seconds."""
    global _last_beat
    if not force and time.monotonic() - _last_beat < 15:
        return
    _last_beat = time.monotonic()
    with Session() as db:
        if not db.execute(update(WorkerBeat).where(WorkerBeat.name == "worker").values(seen=now())).rowcount:
            db.add(WorkerBeat(name="worker", seen=now()))
        db.commit()


def heartbeat(job_id, lease, stopped):
    while not stopped.wait(20):
        beat()
        with Session() as db:
            changed = db.execute(update(Job).where(Job.id == job_id, Job.lease == lease, Job.status == "running").values(
                lease_until=now() + timedelta(minutes=2)))
            db.commit()
            if not changed.rowcount:
                return


def work_once():
    claimed = claim()
    if not claimed:
        return False
    job_id, lease = claimed
    stopped = threading.Event()
    thread = threading.Thread(target=heartbeat, args=(job_id, lease, stopped), daemon=True)
    thread.start()
    try:
        with Session() as db:
            job = db.get(Job, job_id)
            connection = db.get(Connection, job.connection_id)
            config, kind, external_id, secret = connection.config, connection.kind, connection.external_id, connection.secret
        validated = False
        if kind == "demo":
            snapshot = demo_snapshot()
        elif kind == "aws":
            session, account = assume(config, external_id, verify_trust=job.action == "validate")
            validated = True
            snapshot = AWSCollector(session, account, config).collect()
        elif kind == "github":
            snapshot = collect_github(config["repository"], decrypt(secret))
            validated = all(x["status"] == "complete" for x in snapshot.coverage)
        else:
            raise ValueError("This connection accepts uploaded reports only")
        with Session() as db:
            job = db.scalar(select(Job).where(Job.id == job_id, Job.lease == lease, Job.status == "running",
                                              Job.lease_until > now()).with_for_update())
            if job:
                if validated:
                    db.get(Connection, job.connection_id).validated = True
                save_snapshot(db, job, snapshot)
                prune(db)
                db.commit()
    except Exception as exc:
        # Do not log exception strings: SDK and HTTP exceptions can contain sensitive material.
        error = exc.response["Error"].get("Code", "AWSClientError") if isinstance(exc, ClientError) else type(exc).__name__
        if isinstance(exc, BotoCoreError):
            error = "AWSConnectionError"
        with Session() as db:
            job = db.scalar(select(Job).where(Job.id == job_id, Job.lease == lease, Job.status == "running"))
            if job:
                job.status, job.error, job.finished = "failed", error[:160], now()
                audit(db, job.workspace_id, "worker", "scan.failed", {"job_id": job_id, "error": job.error})
                db.commit()
    finally:
        stopped.set()
        thread.join(timeout=2)
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    validate_settings()
    migrate(engine)
    if args.once:
        beat(force=True)
        work_once()
        return
    while True:
        beat()
        if not work_once():
            time.sleep(3)


if __name__ == "__main__":
    main()
