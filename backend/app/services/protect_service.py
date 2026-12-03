from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any

import httpx
from sqlalchemy.orm import Session

from ..models import Site, Snapshot
from .change_engine import _sanitize_error, _site_manager_auth


def _demo_camera_svg(site_name: str, cam: dict[str, Any], high_quality: bool) -> bytes:
    """Generate a deterministic dark neutral diagnostic preview frame for Demo connectors."""
    name = escape(str(cam.get("name") or "Demo Camera"))
    model = escape(str(cam.get("model") or "UniFi Camera"))
    state = escape(str(cam.get("state") or "CONNECTED"))
    ip = escape(str(cam.get("ip") or "10.10.40.20"))
    vmode = escape(str(cam.get("video_mode") or "default"))
    hdr = escape(str(cam.get("hdr_type") or "auto"))
    quality = "HIGH (1080p)" if high_quality else "STANDARD (720p)"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    state_color = "#4ade80" if state == "CONNECTED" else "#f87171"

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="800" height="450" viewBox="0 0 800 450">
  <rect width="800" height="450" fill="#0d0e11"/>
  <g stroke="#1b1f27" stroke-width="1">
    <line x1="0" y1="90" x2="800" y2="90"/>
    <line x1="0" y1="180" x2="800" y2="180"/>
    <line x1="0" y1="270" x2="800" y2="270"/>
    <line x1="0" y1="360" x2="800" y2="360"/>
    <line x1="160" y1="0" x2="160" y2="450"/>
    <line x1="320" y1="0" x2="320" y2="450"/>
    <line x1="480" y1="0" x2="480" y2="450"/>
    <line x1="640" y1="0" x2="640" y2="450"/>
  </g>
  <rect x="24" y="24" width="752" height="402" rx="8" fill="none" stroke="#282c34" stroke-width="1.5"/>
  <circle cx="48" cy="52" r="5" fill="{state_color}"/>
  <text x="62" y="56" fill="#f3f4f6" font-family="Consolas, monospace" font-size="14" font-weight="600">{name}</text>
  <text x="756" y="56" fill="#9ca3af" font-family="Consolas, monospace" font-size="12" text-anchor="end">{ts}</text>
  <text x="400" y="210" fill="#d1d5db" font-family="Segoe UI, sans-serif" font-size="18" font-weight="600" text-anchor="middle">DEMO PROTECT SNAPSHOT</text>
  <text x="400" y="238" fill="#8b93a0" font-family="Consolas, monospace" font-size="13" text-anchor="middle">{escape(site_name)} · {model} · {ip}</text>
  <text x="400" y="264" fill="#6b7280" font-family="Consolas, monospace" font-size="11.5" text-anchor="middle">MODE {vmode} · HDR {hdr} · {quality} · STATE {state}</text>
  <text x="40" y="406" fill="#6b7280" font-family="Consolas, monospace" font-size="11">Live UniFi Protect connectors proxy official /proxy/protect/integration/v1/cameras/{{id}}/snapshot JPEG frames.</text>
</svg>"""
    return svg.encode("utf-8")


async def _resolve_console_id(
    client: httpx.AsyncClient,
    base_url: str,
    headers: dict[str, str],
    external_site_id: str,
) -> str:
    sites_resp = await client.request("GET", f"{base_url}/v1/sites", headers=headers)
    if not sites_resp.is_success:
        raise RuntimeError(f"Failed to query /v1/sites (HTTP {sites_resp.status_code})")
    sites_data = (sites_resp.json() or {}).get("data", [])
    matched_site = next(
        (s for s in sites_data if str(s.get("siteId") or s.get("id")) == str(external_site_id)),
        None,
    )
    if not matched_site or not matched_site.get("hostId"):
        raise RuntimeError(f"Console hostId not found for site '{external_site_id}'")
    return str(matched_site["hostId"])


async def fetch_protect_camera_snapshot(
    db: Session,
    site: Site,
    camera_id: str,
    *,
    high_quality: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[bytes, str]:
    """Fetch an on-demand JPEG snapshot via official Protect Integration v1 proxy (or Demo SVG frame)."""
    snap = (
        db.query(Snapshot)
        .filter(Snapshot.site_id == site.id)
        .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
        .first()
    )
    payload = snap.normalized_payload_json if snap and isinstance(snap.normalized_payload_json, dict) else {}
    cam = next(
        (c for c in (payload.get("protect_cameras") or []) if str(c.get("id")) == str(camera_id)),
        None,
    )
    if not cam:
        raise ValueError(f"Protect camera '{camera_id}' not found on site '{site.name}'")

    provider_type = site.connector.provider_type if site.connector else ""
    if provider_type == "demo":
        return _demo_camera_svg(site.name, cam, high_quality), "image/svg+xml"

    if provider_type != "unifi_site_manager":
        raise ValueError(f"Unsupported connector provider '{provider_type}' for Protect snapshots")

    api_key, base_url, headers = _site_manager_auth(site)
    img_headers = {**headers, "Accept": "image/jpeg, */*"}
    hq_param = "true" if high_quality else "false"

    async def _run(client: httpx.AsyncClient) -> tuple[bytes, str]:
        console_id = await _resolve_console_id(client, base_url, headers, site.external_site_id)
        url = (
            f"{base_url}/v1/connector/consoles/{console_id}"
            f"/proxy/protect/integration/v1/cameras/{camera_id}/snapshot?highQuality={hq_param}"
        )
        resp = await client.request("GET", url, headers=img_headers)
        if not resp.is_success:
            detail = _sanitize_error(resp.text[:240], api_key)
            raise RuntimeError(f"Protect snapshot API returned HTTP {resp.status_code}: {detail}")
        content_type = resp.headers.get("content-type", "image/jpeg").split(";")[0].strip() or "image/jpeg"
        return resp.content, content_type

    try:
        if http_client is not None:
            return await _run(http_client)
        async with httpx.AsyncClient(verify=site.connector.verify_tls, timeout=25.0) as client:
            return await _run(client)
    except Exception as exc:
        raise RuntimeError(_sanitize_error(str(exc), api_key)) from exc
