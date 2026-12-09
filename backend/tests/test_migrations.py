from __future__ import annotations

import os
from pathlib import Path

from alembic import command
from alembic.config import Config
from app.config import normalize_database_url
from app.db import Base
from app.models import FileWrap, StoredFile, User
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine.url import make_url

_ = (User, StoredFile, FileWrap)
BACKEND = Path(__file__).resolve().parents[1]


def _admin_engine(url: str):
    target = make_url(url)
    return create_engine(target.set(database="postgres"), isolation_level="AUTOCOMMIT"), target.database


def _recreate(url: str) -> None:
    admin, name = _admin_engine(url)
    with admin.connect() as connection:
        connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        connection.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()


def _drop(url: str) -> None:
    admin, name = _admin_engine(url)
    with admin.connect() as connection:
        connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    admin.dispose()


def _snapshot(url: str) -> dict[str, list[tuple[str, bool]]]:
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        snapshot: dict[str, list[tuple[str, bool]]] = {}
        for table in inspector.get_table_names():
            if table == "alembic_version":
                continue
            snapshot[table] = sorted(
                (column["name"], bool(column["nullable"])) for column in inspector.get_columns(table)
            )
        return snapshot
    finally:
        engine.dispose()


def test_alembic_matches_models_and_downgrades():
    base = make_url(
        normalize_database_url(
            os.environ.get(
                "DATABASE_URL",
                "postgresql+psycopg://coffer:coffer@127.0.0.1:5432/coffer_test",
            )
        )
    )
    migrated = base.set(database="coffer_alembic").render_as_string(hide_password=False)
    modeled = base.set(database="coffer_models").render_as_string(hide_password=False)
    _recreate(migrated)
    _recreate(modeled)
    try:
        cfg = Config(str(BACKEND / "alembic.ini"))
        cfg.set_main_option("script_location", str(BACKEND / "alembic"))
        cfg.set_main_option("sqlalchemy.url", migrated)
        command.upgrade(cfg, "head")

        model_engine = create_engine(modeled)
        Base.metadata.create_all(model_engine)
        model_engine.dispose()

        assert _snapshot(migrated) == _snapshot(modeled)

        command.downgrade(cfg, "base")
        leftover = _snapshot(migrated)
        assert leftover == {}
    finally:
        _drop(migrated)
        _drop(modeled)
