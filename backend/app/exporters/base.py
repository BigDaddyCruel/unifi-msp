from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseExporter(ABC):
    """Pluggable exporter interface so HaloPSA, IT Glue, and custom MSP adapters can drop in cleanly."""

    content_type: str = "text/plain"
    file_extension: str = "txt"

    @abstractmethod
    def render(self, context: dict[str, Any]) -> str:
        raise NotImplementedError
