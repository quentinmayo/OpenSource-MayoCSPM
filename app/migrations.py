"""Numbered schema changes, each applied once and inside one transaction.

New tables come from the models (create_all). Anything else, such as a new column on an existing table, is
a migration here: add a (version, name, [SQL statements]) entry with the next number and never edit an
entry that has been released. A statement that cannot run inside a transaction, such as PostgreSQL's
CREATE INDEX CONCURRENTLY, does not belong here; run it as its own documented release step.
"""
from sqlalchemy import select, text

from app.db import Base, SchemaMigration

MIGRATIONS = [
    (1, "baseline: tables created from the models", []),
]


def migrate(engine, migrations=None):
    migrations = MIGRATIONS if migrations is None else migrations
    numbers = [version for version, _, _ in migrations]
    if numbers != sorted(set(numbers)) or (numbers and numbers[0] < 1):
        raise ValueError("Migrations must be numbered upwards from one without repeats")
    Base.metadata.create_all(engine)
    with engine.connect() as connection:
        applied = set(connection.scalars(select(SchemaMigration.version)))
    unknown = applied - set(numbers)
    if unknown:
        raise ValueError(f"The database schema (version {max(unknown)}) is newer than this release; "
                         "deploy the release that created it or restore the backup taken before it")
    for version, name, statements in migrations:
        if version in applied:
            continue
        with engine.begin() as connection:
            if connection.dialect.name == "postgresql":
                # The app and the worker start together; only one of them applies a migration.
                connection.execute(text("select pg_advisory_xact_lock(7203114251)"))
            if connection.scalar(select(SchemaMigration.version).where(SchemaMigration.version == version)):
                continue
            for statement in statements:
                connection.execute(text(statement))
            connection.execute(SchemaMigration.__table__.insert().values(version=version, name=name[:200]))
