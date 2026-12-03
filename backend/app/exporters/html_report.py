from __future__ import annotations

import html
from typing import Any

from .base import BaseExporter


class HtmlWhiteLabelExporter(BaseExporter):
    """Generates a white-label, print/PDF-ready executive & technical HTML report for QBRs."""

    content_type = "text/html; charset=utf-8"
    file_extension = "html"

    def render(self, context: dict[str, Any]) -> str:
        site = context["site"]
        audit = context["audit"]
        findings = context["findings"]
        snapshot = context.get("snapshot") or {}
        brand = html.escape(str(context.get("brand_name", "NetPosture MSP")))
        accent = html.escape(str(context.get("brand_accent_color", "#0f766e")))

        cat_rows = "".join(
            f"<tr><td>{html.escape(cat.replace('_', ' ').title())}</td><td><strong>"
            + ("N/A (Cloud-only)" if score is None else f"{score}/100")
            + "</strong></td></tr>"
            for cat, score in audit.get("category_scores", {}).items()
        )

        finding_cards = ""
        for f in findings:
            sev = html.escape(f["severity"].upper())
            status_badge = " (WAIVED)" if f["status"] == "waived" else ""
            finding_cards += f"""
            <div class="card sev-{html.escape(f['severity'])}">
              <div class="card-head">
                <span class="badge">{sev}{status_badge}</span>
                <strong>{html.escape(f['rule_id'])}: {html.escape(f['title'])}</strong>
              </div>
              <p class="meta">Resource: {html.escape(f['resource_type'])} &middot; {html.escape(f['resource_name'])}</p>
              <p>{html.escape(f['description'])}</p>
              <p class="rem"><strong>Recommended Fix:</strong> {html.escape(f['remediation_steps'])}</p>
            </div>
            """

        if not finding_cards:
            finding_cards = "<p>No findings recorded for this site.</p>"

        dev_rows = "".join(
            f"<tr><td>{html.escape(str(d.get('name')))}</td><td>{html.escape(str(d.get('model')))}</td>"
            f"<td>{html.escape(str(d.get('ip') or '-'))}</td><td>{html.escape(str(d.get('status')))}</td>"
            f"<td>{html.escape(str(d.get('firmware_version') or '-'))}</td></tr>"
            for d in snapshot.get("devices", [])
        )

        return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{html.escape(site['client_name'])} - {html.escape(site['name'])} Network Posture Report</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; max-width: 960px; margin: 24px auto; padding: 0 20px; line-height: 1.5; }}
    header {{ border-bottom: 3px solid {accent}; padding-bottom: 14px; display: flex; justify-content: space-between; align-items: center; }}
    .score-box {{ background: {accent}; color: #fff; padding: 12px 20px; border-radius: 10px; text-align: center; }}
    .score-box .big {{ font-size: 28px; font-weight: 700; display: block; }}
    h2 {{ margin-top: 28px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 14px; }}
    th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }}
    th {{ background: #f8fafc; }}
    .card {{ border: 1px solid #cbd5e1; border-left: 5px solid #64748b; border-radius: 8px; padding: 12px 14px; margin: 12px 0; page-break-inside: avoid; }}
    .sev-critical {{ border-left-color: #dc2626; }}
    .sev-high {{ border-left-color: #ea580c; }}
    .sev-medium {{ border-left-color: #d97706; }}
    .sev-low {{ border-left-color: #2563eb; }}
    .badge {{ display: inline-block; font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 999px; background: #e2e8f0; margin-right: 8px; }}
    .meta {{ color: #475569; font-size: 13px; margin: 4px 0; }}
    .rem {{ background: #f8fafc; padding: 8px 10px; border-radius: 6px; font-size: 13px; }}
    @media print {{ body {{ margin: 0; }} .no-print {{ display: none; }} }}
  </style>
</head>
<body>
  <header>
    <div>
      <div style="font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:{accent};font-weight:700;">{brand} &middot; Network Security &amp; Posture Report</div>
      <h1 style="margin:4px 0 0;">{html.escape(site['client_name'])} — {html.escape(site['name'])}</h1>
      <div style="font-size:13px;color:#475569;">Audited at: {html.escape(str(audit['ran_at']))}</div>
    </div>
    <div class="score-box">
      <span class="big">{audit['score']}/100</span>
      <span>Grade {html.escape(audit['grade'])}</span>
    </div>
  </header>

  <p class="no-print" style="margin-top:12px;"><button onclick="window.print()">Print / Save as PDF</button></p>

  <h2>Category Breakdown</h2>
  <table>
    <thead><tr><th>Category</th><th>Score</th></tr></thead>
    <tbody>{cat_rows}</tbody>
  </table>

  <h2>Audit Findings &amp; Recommended Actions</h2>
  {finding_cards}

  <h2>Managed UniFi Devices ({len(snapshot.get('devices', []))})</h2>
  <table>
    <thead><tr><th>Device</th><th>Model</th><th>IP</th><th>Status</th><th>Firmware</th></tr></thead>
    <tbody>{dev_rows}</tbody>
  </table>
</body>
</html>
"""
