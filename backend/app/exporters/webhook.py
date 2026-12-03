from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

import httpx

from ..crypto import SecretVault, redact_secrets
from ..models import WebhookTarget


async def dispatch_webhooks(
    targets: list[WebhookTarget],
    vault: SecretVault,
    event_name: str,
    payload: dict[str, Any],
) -> list[dict[str, Any]]:
    """Send HMAC-SHA256 signed webhook events (compatible with HaloPSA Runbooks, Teams, n8n)."""
    safe_payload = redact_secrets({"event": event_name, "data": payload})
    body_bytes = json.dumps(safe_payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    results: list[dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=10.0) as client:
        for target in targets:
            if not target.enabled or event_name not in (target.events_json or []):
                continue
            headers = {
                "Content-Type": "application/json",
                "X-NetPosture-Event": event_name,
            }
            if target.encrypted_secret:
                try:
                    secret = vault.decrypt_dict(target.encrypted_secret).get("secret", "")
                    if secret:
                        sig = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
                        headers["X-NetPosture-Signature"] = f"sha256={sig}"
                except Exception:
                    pass

            try:
                resp = await client.post(target.url, content=body_bytes, headers=headers)
                results.append({"target": target.name, "status_code": resp.status_code, "ok": resp.is_success})
            except Exception as exc:
                results.append({"target": target.name, "status_code": 0, "ok": False, "error": str(exc)})

    return results
