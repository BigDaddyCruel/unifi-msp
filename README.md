# NetPosture

**Truly open-source (Apache 2.0), MSP-first multi-site security, configuration, and health auditor for Ubiquiti UniFi fleets.**

Built clean-room from the ground up with no commercial-use restrictions—permanently free for MSPs, consultants, enterprises, and homelabs.

---

## Key Features (v0.1)

- **Multi-Site MSP Fleet Posture**: Group sites by client, track 0–100 scores and A–F grades across your fleet, and prioritize lowest-scoring client sites first.
- **Pluggable Read-Only UniFi Providers**:
  - **UniFi Site Manager + Cloud Connector (`unifi_site_manager`)**: Official Cloud API (`https://api.ui.com`) + Cloud Connector Proxy (`/v1/connector/consoles/{id}/proxy/network/integration/v1/...`) for zero-VPN, zero-inbound-port full fleet auditing across UniFi OS 5.0.3+ consoles.
  - **Demo MSP Fleet (`demo`)**: Built-in 3-client, 4-site sandbox fleet with intentional misconfigurations and simulated drift so you can test and demo safely without touching production networks.
- **5 Core Audit Rule Packs**:
  1. **Network & VLAN Hygiene** (guest/IoT isolation, Firewall Zone mapping, mDNS leaks, approved DNS resolvers)
  2. **Firewall & Management Exposure** (Zone-Based Firewall risky inbound WAN/External & broad LAN Any-Any rules, IPS/IDS disabled, console cloud auto-backups)
  3. **Device & Firmware Compliance** (offline devices, EOL hardware, firmware age, STP/RSTP, PoE headroom)
  4. **Wireless Security & Baseline RF** (open non-guest SSIDs, WEP/WPA1, guest isolation, 2.4 GHz 40 MHz & non-1/6/11 channels, TX retry spikes, overlapping channels)
  5. **Config Drift & Change Auditing** (snapshot-to-snapshot structured diffs across devices, VLANs, WLANs, firewall rules, and settings)
- **MSP Policy Profiles & Client Waivers**: Set global MSP standards (approved DNS, firmware windows, PoE headroom) and log documented per-client waivers with instant score recalculation.
- **Security & Access Control**:
  - AES-256-GCM encryption at rest for stored UniFi API keys & credentials (`backend/app/crypto.py`)
  - Local auth + RBAC (`admin`, `tech`, `viewer`), structured for OIDC / Microsoft Entra ID SSO in v0.2
- **Vendor-Agnostic Exporters**:
  - **IT Glue-ready Markdown** network & audit documentation download
  - **White-label Print/PDF-ready HTML** executive & technical QBR report
  - **HMAC-SHA256 signed Webhooks** (`audit.completed`, `drift.detected`) for HaloPSA Runbooks, Microsoft Teams, Slack, or n8n

---

## Quick Start (Docker)

```bash
cp .env.example .env
# Edit .env to set strong NETPOSTURE_ENCRYPTION_KEY and NETPOSTURE_JWT_SECRET
docker compose up --build
```

Open `http://localhost:8000` and sign in with the credentials from `.env` (default dev login: `admin@msp.local` / `changeme-admin-123`).

---

## Local Development

### Backend (Python + FastAPI)

```bash
cd backend
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"
uvicorn app.main:app --reload --port 8000
```

Run backend tests:

```bash
cd backend
pytest
```

### Frontend (React + TypeScript + Vite)

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` (Vite automatically proxies `/api/*` to `http://127.0.0.1:8000`).

---

## Roadmap

See [NEXT_STEP.md](NEXT_STEP.md) for the active milestone tracker:

- **v0.2**: Scheduled background sync, Microsoft Entra ID / OIDC SSO, HaloPSA & IT Glue native exporter adapters.
- **v0.3**: Optional zero-dependency **Go Outbound Site Agent** for deep local UDM config behind NAT + WAN latency/bufferbloat/`iperf3` probes.
- **v0.4**: Historical >24h telemetry, Wi-Fi RF optimizer, community YAML rule packs, and opt-in `preview -> snapshot -> apply -> rollback` remediations.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
