from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


def build_engine(database_url: str | None = None):
    settings = get_settings()
    url = database_url or settings.database_url
    if url == settings.database_url:
        settings.ensure_sqlite_dir()

    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    engine = create_engine(url, connect_args=connect_args, future=True)

    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA busy_timeout=15000;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.close()

    return engine


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_schema_migrations(target_engine) -> None:
    """Idempotently add new columns onto existing SQLite tables without dropping dev data."""
    if target_engine.dialect.name != "sqlite":
        return

    migrations: dict[str, list[tuple[str, str]]] = {
        "connectors": [
            ("sync_interval_minutes", "INTEGER NOT NULL DEFAULT 0"),
        ],
        "snapshot_diffs": [
            ("score_before", "INTEGER"),
            ("score_after", "INTEGER"),
            ("actor", "VARCHAR(128) NOT NULL DEFAULT 'system'"),
        ],
    }

    index_ddls = [
        "CREATE INDEX IF NOT EXISTS ix_snapshots_site_captured_id ON snapshots (site_id, captured_at DESC, id DESC)",
        "CREATE INDEX IF NOT EXISTS ix_audit_runs_site_ran_id ON audit_runs (site_id, ran_at DESC, id DESC)",
        "CREATE INDEX IF NOT EXISTS ix_snapshot_diffs_site_created_id ON snapshot_diffs (site_id, created_at DESC, id DESC)",
        "CREATE INDEX IF NOT EXISTS ix_client_events_site_occurred_id ON client_events (site_id, occurred_at DESC, id DESC)",
        "CREATE INDEX IF NOT EXISTS ix_site_metrics_site_captured_id ON site_metric_samples (site_id, captured_at DESC, id DESC)",
    ]

    with target_engine.begin() as conn:
        for table_name, columns in migrations.items():
            rows = conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
            if not rows:
                continue
            existing_cols = {row[1] for row in rows}
            for col_name, col_ddl in columns:
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}"))
        for ddl in index_ddls:
            conn.execute(text(ddl))
