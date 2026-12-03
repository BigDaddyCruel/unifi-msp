from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any

from ..schemas import NormalizedSiteSnapshot

ProgressCallback = Callable[[dict[str, Any]], None]


class BaseProvider(ABC):
    """Read-only provider interface that normalizes any UniFi source into NetPosture snapshots."""

    @abstractmethod
    async def fetch_snapshots(
        self,
        on_progress: ProgressCallback | None = None,
        target_external_site_ids: set[str] | None = None,
    ) -> list[NormalizedSiteSnapshot]:
        """Collect normalized read-only snapshots for all sites accessible to this connector."""
        raise NotImplementedError

    async def test_connection(self) -> dict[str, int]:
        """Lightweight read-only connectivity check returning discovered site and device counts."""
        snapshots = await self.fetch_snapshots()
        return {
            "sites_discovered": len(snapshots),
            "devices_discovered": sum(len(s.devices) for s in snapshots),
        }
