from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from .. import database
from ..models import Connector
from .sync_service import sync_connector

logger = logging.getLogger(__name__)


class ConnectorScheduler:
    """Lightweight asyncio background scheduler that polls due enabled connectors."""

    def __init__(
        self,
        session_factory: Callable[[], Session] | None = None,
        poll_interval_seconds: float = 60.0,
    ) -> None:
        self._session_factory = session_factory
        self.poll_interval_seconds = poll_interval_seconds
        self._stop_event: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None

    def _get_session_factory(self) -> Callable[[], Session]:
        return self._session_factory or database.SessionLocal

    def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._run_loop())

    async def stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        task = self._task
        self._task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    @staticmethod
    def _is_connector_due(connector: Connector, now: datetime) -> bool:
        if not connector.enabled or connector.sync_interval_minutes <= 0:
            return False
        if connector.last_sync_at is None:
            return True
        last_sync = connector.last_sync_at
        if last_sync.tzinfo is None:
            last_sync = last_sync.replace(tzinfo=timezone.utc)
        return (now - last_sync) >= timedelta(minutes=connector.sync_interval_minutes)

    async def run_due_syncs(self) -> int:
        session_factory = self._get_session_factory()
        now = datetime.now(timezone.utc)
        with session_factory() as db:
            candidates = (
                db.query(Connector)
                .filter(Connector.enabled.is_(True), Connector.sync_interval_minutes > 0)
                .all()
            )
            due_ids = [c.id for c in candidates if self._is_connector_due(c, now)]

        synced = 0
        for conn_id in due_ids:
            with session_factory() as db:
                conn = db.get(Connector, conn_id)
                if not conn or not self._is_connector_due(conn, datetime.now(timezone.utc)):
                    continue
                try:
                    await sync_connector(db, conn, actor="scheduler")
                    synced += 1
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Scheduled sync failed for connector %s (%s)", conn.id, conn.name)
                    db.rollback()
        return synced

    async def _run_loop(self) -> None:
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.poll_interval_seconds)
                break
            except asyncio.TimeoutError:
                pass
            try:
                await self.run_due_syncs()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Unexpected error in connector scheduler tick")
