from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="NETPOSTURE_",
        env_file=".env",
        extra="ignore",
    )

    env: str = "development"
    database_url: str = "sqlite:///./data/netposture.db"
    encryption_key: str = "dev-only-change-me-32-byte-base64-key-placeholder"
    jwt_secret: str = "dev-only-change-me-jwt-secret-key"
    jwt_expire_minutes: int = 480
    admin_email: str = "admin@msp.local"
    admin_password: str = "changeme-admin-123"
    brand_name: str = "NetPosture MSP"
    brand_accent_color: str = "#0f766e"
    seed_demo: bool = True
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    # Placeholder settings for v0.2 OIDC / Entra ID integration
    oidc_issuer_url: str | None = None
    oidc_client_id: str | None = None

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def ensure_sqlite_dir(self) -> None:
        if self.database_url.startswith("sqlite:///"):
            raw_path = self.database_url.replace("sqlite:///", "", 1)
            if raw_path and raw_path != ":memory:":
                db_path = Path(raw_path)
                if not db_path.is_absolute():
                    db_path = Path(os.getcwd()) / db_path
                db_path.parent.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
