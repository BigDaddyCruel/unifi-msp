from __future__ import annotations

from abc import ABC, abstractmethod

from ..schemas import NormalizedSiteSnapshot


class BaseProvider(ABC):
    """Read-only provider interface that normalizes any UniFi source into NetPosture snapshots."""

    @abstractmethod
    async def fetch_snapshots(self) -> list[NormalizedSiteSnapshot]:
        """Collect normalized read-only snapshots for all sites accessible to this connector."""
        raise NotImplementedError
