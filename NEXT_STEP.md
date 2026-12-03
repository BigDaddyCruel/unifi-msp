# NetPosture — Next Step Tracker

> Purpose: Beat context decay after getting pulled into escalations. Update this file at the end of every session so picking back up takes under 2 minutes.

## What Works Right Now (v0.2.1 Core Functionality — Branch `main`)
- **100% Official Ubiquiti Site Manager + Cloud Connector API (`https://api.ui.com`)** for UniFi OS 5.0.3+ hardware consoles & self-hosted UniFi OS Servers, with per-console concurrency semaphore (`4`) and `429 Retry-After` backoff (`100 req/min` safe).
- **Slice A (`#1, #2, #3, #4`):** Full Network v11 ingestion (Devices + Ports + Uplinks + Live Stats, Networks/VLANs + Firewall Zones, Wi-Fi Broadcasts, Zone-Based Firewall Policies, ACL Rules, DNS Policies, WANs, VPNs, LAGs, Pending Devices, Clients, `/ea/isp-metrics/5m`) + **38 cataloged security & config audit rules** (including Firewall Shadowing/Conflicts `FW-007..010`, DNS Bypass/Policy checks `NET-005..008`, Cross-Zone VLAN Leakage `NET-009..011`, Pending Devices, CPU/Mem, Degraded Switch Links with 10/100 PoE Protect camera awareness, ISP Loss/Latency, and Dense 2.4 GHz TX Power).
- **Slice B (`#17, #18, #19`):**
  - **Port-Level Switch Matrix** (`Ports` tab): visual switch faceplates with link speeds, PoE `802.3af/at/bt` state, LAG membership, and filterable port table.
  - **Infrastructure View** (`Infra` tab): WAN Interfaces + live ISP stats, Pending Adoption Devices, VPN Servers/Tunnels, ACL Rules, and DNS Policies.
  - **Interactive 2D Network Topology Map** (`Topology` tab): pure SVG deterministic layered graph with uplinks (including Protect camera-to-switch correlation), live bidirectional throughput labels, zoom/pan/fit, and click-to-inspect.
- **Slice C (`#7, #8, #9`):**
  - **Wi-Fi Optimizer** (`Wi-Fi` tab): dedicated 0–100 wireless health score + 5 sub-metrics, AP RF matrix, and prioritized 2.4/5 GHz channel & TX power recommendations with copyable exact UniFi UI paths.
  - **Client Performance & Roam History** (`Clients` tab): connected wired/wireless inventory + automatic `roam` / `reconnect` / `connect` / `disconnect` event tracking across snapshots.
- **Slice D (`#21, #23, #13`):**
  - **Scheduled Background Polling** (`Connectors` tab): per-connector schedule (`Manual`, `15m`, `1h`, `6h`, `24h`) with in-process `ConnectorScheduler` and idempotent SQLite schema migrations.
  - **ISP & Posture Telemetry** (`Telemetry` tab): pure SVG WAN latency/packet-loss/outage charts (`/ea/isp-metrics/5m`) and historical score + TX retry trends.
  - **Change Control Timeline** (`Drift` tab): before/after score deltas (`score_before -> score_after`), actor attribution (`manual:*` / `scheduler` / `template:*` / `rollback:*`), and structured field diffs.
- **Slice E (`#14, #15`):**
  - **Multi-Site Config Templates & Safe Rollback Engine** (`Templates` view `5`, admin RBAC): reusable templates for Networks, Wi-Fi, Firewall Zones/Policies, ACLs, and DNS Policies with `preview -> pre-change snapshot -> apply -> one-click rollback` (AES-256-GCM encrypted rollback baselines + strict secret redaction).
- **Feature `#16` — Firmware Rollout Matrix & Orchestration (`Firmware` view `6`):**
  - Fleet-wide model-by-model firmware matrix with version drift detection, MSP golden version baseline pinning, compliance KPIs, filterable fleet device inventory, copyable UniFi upgrade paths, admin-only official `RESTART` device action (`POST /devices/{id}/actions`), and staged **Canary -> Pilot -> Production** rollout plans ordered edge-inward (`AP/Camera -> Switch -> Gateway`) with copyable wave runbooks and one-click **Sync & Verify**.
- **UniFi Protect Integration (Cameras & NVR Only — `Protect` tab):**
  - Official Cloud Connector ingestion (`/proxy/protect/integration/v1/meta/info`, `/nvrs`, `/cameras`) cross-enriched with Site Manager device info & wired switch uplinks, audit rules `PROT-001` (disconnected camera) and `PROT-002` (NVR recording disabled / storage >=90%), and on-demand camera snapshot verification (`GET /api/sites/{id}/protect/cameras/{camId}/snapshot`).

## Current Focus
All 16 requested core features are merged on `main`. Next phase when ready: **Reporting & MSP Integrations** (`#5` direct PDF export + QBR trend charts, `#22` alert rules + HaloPSA / Teams / Slack / IT Glue Flexible Assets / Entra ID OIDC SSO), or `#11` time-of-day RF heatmaps.

## Next 15-Minute Tasks
- [x] Merge `feat/core-functionality` (15 core features) into `main`.
- [x] Implement & verify `#16` Firmware Rollout Matrix & Orchestration on `main`.
- [ ] Next phase: Reporting polish (`#5` direct PDF generation, trend charts in QBR) + native MSP integrations (`#22` HaloPSA, Microsoft Teams/Slack, IT Glue Flexible Assets, Entra ID OIDC SSO).
