from __future__ import annotations

from typing import Any

from .base import BaseProvider
from .demo import DemoFleetProvider
from .unifi_site_manager import UniFiSiteManagerProvider


def build_provider(
    provider_type: str,
    base_url: str,
    credentials: dict[str, Any],
    verify_tls: bool = True,
    sync_counter: int = 0,
) -> BaseProvider:
    if provider_type == "demo":
        return DemoFleetProvider(sync_counter=sync_counter)
    if provider_type == "unifi_site_manager":
        return UniFiSiteManagerProvider(
            base_url=base_url or "https://api.ui.com",
            credentials=credentials,
            verify_tls=verify_tls,
        )
    raise ValueError(f"Unsupported provider_type: {provider_type}")
