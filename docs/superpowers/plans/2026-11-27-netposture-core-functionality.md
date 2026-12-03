# NetPosture Core Functionality Expansion (15 Features) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build 15 high-value MSP networking, security auditing, RF optimization, topology, telemetry, and safe change-management features cleanly into NetPosture using 100% official Ubiquiti Site Manager + Cloud Connector APIs (`https://api.ui.com`), prioritizing raw engineering functionality before reporting/PSA integrations.

**Architecture:** All features build vertically on top of NetPosture's normalized snapshot model (`NormalizedSiteSnapshot`), SQLAlchemy/SQLite-WAL storage, FastAPI REST API, and dense neutral-dark React/TypeScript workbench UI. Live UniFi access remains strictly official `api.ui.com` (Site Manager v1 + Cloud Connector Network Integration v11+ + `/ea/isp-metrics/5m`) with a per-console rate limiter respecting Ubiquiti's 100 req/min limit.

**Tech Stack:** Python 3.11+ / FastAPI / SQLAlchemy / httpx / Pydantic v2 / pytest · React 19 / TypeScript / Tailwind CSS v4 / Vite / Lucide Icons

## Global Constraints
- 100% official Ubiquiti `api.ui.com` endpoints only (UniFi OS 5.0.3+ consoles & self-hosted UniFi OS Servers); no legacy local controller scraping, no Device SSH/UPnP checks.
- Respect Cloud Connector rate limit (`100 req/min` per console) with concurrency limits and `429 Retry-After` backoff.
- Raw functionality first; defer PDF/QBR polish and HaloPSA/IT Glue/Teams adapters until core functionality is complete.
- UI must strictly follow neutral-dark, high-density, still-motion, monospace-data, content-matched workbench principles (no forced multi-pane crowding, no ambient animations, single tunable accent).
- Note on `/clients` in Network v11.0.97: Ubiquiti exposes `type`, `id`, `name`, `connectedAt`, `ipAddress`, `macAddress`, `uplinkDeviceId`, `access.type` (no per-client RSSI dBm yet); NetPosture models optional `signal_dbm`/`tx_rate_mbps` for forward compatibility while delivering full client inventory, AP load balance, and roaming/reconnect history immediately.

## Feature-to-Slice Map
| Slice | Requested Features | Deliverable |
| :--- | :--- | :--- |
| **Slice A** | `#1` (35+ Security Checks), `#2` (Firewall Shadowing/Conflicts), `#3` (DNS Bypass & Policy Audit), `#4` (Deep VLAN/Zone Leakage) | Expanded Network v11 ingestion (ACLs, DNS policies, ports, uplinks, LAGs, WANs, VPNs, pending devices, clients, ISP metrics) + **36+ audit rules** |
| **Slice B** | `#17` (2D Topology Map), `#18` (Port-Level Switch Matrix), `#19` (Pending Devices + VPN/WAN Inventory) | Interactive 2D SVG/Canvas Topology tab (uplinks + live bps + tooltips), Switch Port Matrix + LAGs/Stacks, Pending Devices + WAN/VPN views |
| **Slice C** | `#7` (Wi-Fi Health Score), `#8` (Channel & TX Power Recommendations w/ UniFi UI Paths), `#9` (Client Performance & Roam History) | Dedicated Wi-Fi Optimizer tab (wireless grade, AP RF recommendations with exact UniFi paths, client list + AP roam/reconnect event tracking) |
| **Slice D** | `#21` (Scheduled Polling, Rate Limiter, Time-Series Metrics), `#23` (ISP Health & Outage/Latency Tracking), `#13` (Change Control Timeline + Score Delta) | Per-console rate limiter + `429` backoff, background scheduler, `SiteMetricSample` time-series + `/ea/isp-metrics/5m` charts, Change Timeline with before/after score deltas |
| **Slice E** | `#14` (Pre-Change Snapshots & One-Click Rollback), `#15` (Multi-Site Config Templates & Push) | Safe Write Engine (`preview -> snapshot -> apply -> rollback`) via official `integration/v1` write endpoints + reusable MSP Config Templates (VLANs, SSIDs, Firewall Zones/Policies, ACLs, DNS Policies) |

---

## Slice A: Deep Official API Ingestion & 36+ Security Audit Rules (`#1, #2, #3, #4`)

### Task A1: Expand Normalized Snapshot Schema & Demo Fixtures
**Files:**
- Modify: `backend/app/schemas.py`
- Modify: `backend/app/providers/demo.py`
- Test: `backend/tests/test_audit_and_drift.py`

**Interfaces:**
- Produces Pydantic models in `backend/app/schemas.py`:
  - `NormalizedPort(idx, state, connector, max_speed_mbps, speed_mbps, poe_enabled, poe_state, poe_standard)`
  - `NormalizedClient(id, name, mac, ip, client_type, uplink_device_id, connected_at, access_type, signal_dbm, tx_rate_mbps)`
  - `NormalizedACLRule(id, name, enabled, action, source, destination, protocol, index)`
  - `NormalizedDNSPolicy(id, name, enabled, record_type, domain, target, ttl)`
  - `NormalizedWAN(id, name, enabled, ip, isp_name, isp_asn, avg_latency_ms, max_latency_ms, packet_loss_pct, uptime_pct, download_kbps, upload_kbps)`
  - `NormalizedVPN(id, name, vpn_type, enabled, remote_subnet, status)`
  - `NormalizedLAG(id, name, device_id, port_indices, mode)`
  - `NormalizedPendingDevice(id, mac, model, ip, firmware_version)`
  - Extended `NormalizedDevice`: add `uplink_device_id`, `uplink_tx_bps`, `uplink_rx_bps`, `cpu_pct`, `mem_pct`, `uptime_sec`, `ports: list[NormalizedPort]`
  - Extended `NormalizedFirewallRule`: add `src_zone`, `dst_zone`, `index`, `origin`, `logging_enabled`, `is_return_traffic`
  - Extended `NormalizedSiteSnapshot`: add `firewall_zones`, `acl_rules`, `dns_policies`, `wans`, `vpns`, `lags`, `pending_devices`, `clients`, `isp_metrics`

- [ ] **Step 1:** Add unit test in `backend/tests/test_audit_and_drift.py` asserting `NormalizedSiteSnapshot` parses ports, uplinks, ACL rules, DNS policies, WANs, VPNs, pending devices, clients, and ISP metrics with backward compatibility (`extra="ignore"`).
- [ ] **Step 2:** Run `backend\.venv\Scripts\pytest.exe backend/tests/test_audit_and_drift.py -v` and confirm FAIL.
- [ ] **Step 3:** Add the new Pydantic models and optional fields to `backend/app/schemas.py`, and enrich `DemoFleetProvider` (`backend/app/providers/demo.py`) with realistic ports, uplinks, live bps, clients, firewall shadowing/conflicts, DNS policies, ACL rules, WANs/ISP metrics, VPNs, and pending devices.
- [ ] **Step 4:** Re-run `pytest` and verify PASS.

### Task A2: Ingest All Network v11 + ISP Metrics Endpoints in `UniFiSiteManagerProvider`
**Files:**
- Modify: `backend/app/providers/unifi_site_manager.py`
- Test: `backend/tests/test_audit_and_drift.py`

**Interfaces:**
- Consumes: Task A1 models.
- Produces: `_normalize_integration_ports`, `_normalize_integration_client`, `_normalize_acl_rule`, `_normalize_dns_policy`, `_normalize_isp_metrics`, and full ingestion of `/acl-rules`, `/dns/policies`, `/wans`, `/vpn/servers`, `/vpn/site-to-site-tunnels`, `/switching/lags`, `/pending-devices`, `/clients`, `/devices/{id}` (ports + uplink), `/devices/{id}/statistics/latest` (CPU/mem/uptime/txRateBps/rxRateBps/radios), and `/ea/isp-metrics/5m`.
- Includes per-console semaphore (`asyncio.Semaphore(4)`) and `429 Retry-After` backoff inside `_request_with_retry()` so multi-site UniFi OS Servers never trip the 100 req/min Cloud Connector cap.

- [ ] **Step 1:** Write unit tests covering normalizers for ports/PoE/uplink/stats, clients, ACL rules, DNS policies, ISP metrics (`5m` periods), and `429` retry handling.
- [ ] **Step 2:** Run `pytest` and confirm FAIL.
- [ ] **Step 3:** Implement `_request_with_retry()` (semaphore + `429` backoff) and all normalizers + concurrent fetching in `backend/app/providers/unifi_site_manager.py`.
- [ ] **Step 4:** Run `pytest` and verify PASS.

### Task A3: Expand Audit Rule Engine to 36+ Rules (`#1, #2, #3, #4`)
**Files:**
- Modify: `backend/app/audit/rules.py`
- Modify: `backend/app/audit/engine.py`
- Test: `backend/tests/test_audit_and_drift.py`

**New Rules Added (bringing catalog from 21 → 37 rules):**
- **Firewall Shadowing & Conflicts (`#2`):**
  - `FW-007`: Shadowed firewall policy (earlier broader rule in same `src_zone -> dst_zone` makes later rule unreachable)
  - `FW-008`: Conflicting firewall policies (same zone pair + matching target/port with opposing ALLOW/BLOCK actions at adjacent precedence)
  - `FW-009`: User-defined External/WAN ALLOW policy missing traffic logging (`logging_enabled: false`)
  - `FW-010`: Disabled user-defined security/block policy left stale in ruleset
- **DNS Bypass & DNS Policy Auditing (`#3`):**
  - `NET-005`: Untrusted/Guest/IoT zone allows outbound UDP/TCP port 53/853 DNS bypass without an explicit DNS block or intercept policy
  - `NET-006`: Conflicting or wildcard DNS policy override pointing to unapproved external IP (`/dns/policies`)
  - `NET-007`: Missing DHCP DNS servers on corporate VLAN (relies on gateway/ISP default instead of approved resolvers)
  - `NET-008`: Overlapping RFC1918 subnets across VLANs in the same site
- **Deep VLAN & Zone-to-Zone Leakage (`#4`):**
  - `NET-009`: Explicit ALLOW policy permitting `Hotspot`/`Guest` or `Dmz`/`IoT` zone to reach `Internal` zone without port restriction
  - `NET-010`: Guest or IoT VLAN placed inside the `Internal` firewall zone instead of `Hotspot`/`Dmz`/isolated zone
  - `NET-011`: Overly permissive L2/L3 ACL rule (`ALLOW ANY -> ANY`) in `/acl-rules`
- **Device, Switching, VPN & WAN Compliance (`#1`):**
  - `DEV-006`: Unadopted pending devices detected on client LAN (`/pending-devices`)
  - `DEV-007`: High gateway/switch/AP CPU (>85%) or memory (>85%) utilization
  - `DEV-008`: Switch uplink running below gigabit (10/100 Mbps degraded link on gigabit+ port)
  - `DEV-009`: Single-WAN site / secondary WAN interface down or high ISP packet loss (>2%) / latency (>80ms)
  - `WIFI-009`: Dense 2.4 GHz AP transmit power left on `high` or `auto` when multiple APs share the site

- [ ] **Step 1:** Write targeted unit tests in `backend/tests/test_audit_and_drift.py` for firewall shadowing (`FW-007`), conflict (`FW-008`), DNS bypass (`NET-005`), zone leakage (`NET-009`, `NET-010`), pending devices (`DEV-006`), degraded uplink (`DEV-008`), and ISP loss/latency (`DEV-009`).
- [ ] **Step 2:** Run `pytest` and confirm FAIL.
- [ ] **Step 3:** Implement all 16 new rules + register them in `RULE_CATALOG` and `ALL_RULES` in `backend/app/audit/rules.py`.
- [ ] **Step 4:** Run full `pytest` suite (`backend\.venv\Scripts\pytest.exe backend -v`) and verify PASS.
- [ ] **Step 5:** Commit Slice A (`git commit -m "feat(slice-a): full Network v11 ingestion and 37 security audit rules"`).

---

## Slice B: Switch Port Matrix, Pending/WAN/VPN Views & 2D Topology Map (`#17, #18, #19`)

### Task B1: Port-Level Switch Matrix, LAGs, Pending Devices & WAN/VPN Sub-Tabs (`#18, #19`)
**Files:**
- Modify: `frontend/src/types.ts`
- Create: `frontend/src/components/PortMatrixView.tsx`
- Create: `frontend/src/components/InfraView.tsx` (WANs, VPNs, Pending Devices, ACL Rules, DNS Policies)
- Modify: `frontend/src/components/FleetWorkbench.tsx`

- [ ] **Step 1:** Extend TypeScript snapshot types in `frontend/src/types.ts` to match Task A1 models.
- [ ] **Step 2:** Create `PortMatrixView.tsx`: visual switch port strip (monospace port numbers, link speed badges `10G`/`2.5G`/`1G`/`100M`/`DOWN`, PoE state & `802.3af/at/bt` indicator, LAG membership) + dense port table with click-to-inspect.
- [ ] **Step 3:** Create `InfraView.tsx`: dense grids for WAN Interfaces (with live ISP name, ASN, latency, packet loss, uptime %), VPN Servers & Site-to-Site Tunnels, Pending Adoption Devices, ACL Rules, and DNS Policies.
- [ ] **Step 4:** Wire `Ports`, `Infra (WAN/VPN)`, and `Topology` tabs into `FleetWorkbench.tsx`, keeping the sub-tab bar clean and unclipped.
- [ ] **Step 5:** Run `npm --prefix frontend run build` and verify zero TypeScript errors.

### Task B2: Interactive 2D Network Topology Map (`#17`)
**Files:**
- Create: `frontend/src/components/TopologyView.tsx`
- Modify: `frontend/src/components/FleetWorkbench.tsx`

- [ ] **Step 1:** Build `TopologyView.tsx`: pure SVG hierarchical layout (Internet/WAN → Gateway → Switches → APs/Cameras + expandable client count badges) computed deterministically from `uplink_device_id`, with bidirectional throughput labels (`txRateBps`/`rxRateBps`), link speed badges, zoom/pan controls, and click-to-inspect in the bottom/right Inspector panel. Zero idle/ambient animations (still by default; responds only to user hover/click/zoom).
- [ ] **Step 2:** Verify `npm --prefix frontend run build` passes cleanly and visually verify in the browser on Demo Fleet + Home Lab.
- [ ] **Step 3:** Commit Slice B (`git commit -m "feat(slice-b): switch port matrix, WAN/VPN/pending views, and 2D topology map"`).

---

## Slice C: Wi-Fi Optimizer & Client Performance Deep-Dive (`#7, #8, #9`)

### Task C1: Backend Wi-Fi Optimizer Analyzer & Client Roam/Reconnect Tracker
**Files:**
- Create: `backend/app/audit/wifi_optimizer.py`
- Modify: `backend/app/models.py` (add `ClientEvent` table for roam / connect / disconnect tracking across snapshots)
- Modify: `backend/app/services/sync_service.py` (diff previous vs current `clients` to emit roam/reconnect events)
- Modify: `backend/app/main.py` (add `GET /api/sites/{site_id}/wifi-optimizer` and `GET /api/sites/{site_id}/clients`)
- Test: `backend/tests/test_wifi_optimizer.py`

**Interfaces:**
- Produces `analyze_site_wifi(snapshot, policy) -> WifiOptimizerReport`:
  - `wireless_health_score` (0–100) + sub-scores (`channel_plan`, `width_hygiene`, `retry_health`, `security`, `ap_load_balance`)
  - `recommendations`: per-AP concrete recommendations for 2.4 GHz (non-overlapping 1/6/11 assignment, 20 MHz width, Low/Medium TX power), 5 GHz (non-overlapping channel stagger), and 6 GHz, each with exact `unifi_ui_path` (e.g. `UniFi Network → UniFi Devices → AP-Lobby-U6Pro → Settings → Radios → 2.4 GHz`)
  - `ap_summaries`: per-AP client count, channels, widths, TX power mode, TX retry %, load balance share
- Produces client history tracking: detects AP roams (`old_uplink_device_id != new_uplink_device_id`), reconnects (`connected_at` changed), and disconnects across sync snapshots.

- [ ] **Step 1:** Write unit tests in `backend/tests/test_wifi_optimizer.py` testing channel conflict resolution (recommends staggered 1/6/11 & 5 GHz channels with UI paths), wireless health scoring, and client AP roam event detection.
- [ ] **Step 2:** Run `pytest` and confirm FAIL.
- [ ] **Step 3:** Implement `wifi_optimizer.py`, `ClientEvent` model, sync diffing, and API endpoints.
- [ ] **Step 4:** Run `pytest` and verify PASS.

### Task C2: Wi-Fi Optimizer & Clients Workbench Tabs
**Files:**
- Create: `frontend/src/components/WifiOptimizerView.tsx`
- Create: `frontend/src/components/ClientsView.tsx`
- Modify: `frontend/src/api.ts`, `frontend/src/types.ts`, `frontend/src/components/FleetWorkbench.tsx`

- [ ] **Step 1:** Build `WifiOptimizerView.tsx`: Wireless Health Score + sub-score strip, AP RF Matrix (2.4G/5G/6G channel, width, TX power, TX retry %, client load), and Prioritized Channel & TX Power Recommendations table with copyable UniFi UI navigation paths.
- [ ] **Step 2:** Build `ClientsView.tsx`: filterable Wired/Wireless client table (Name, IP, MAC, Connected AP/Switch, Uptime/Connected At, Access Type) + Roam & Reconnect Event timeline in the Inspector when a client is selected.
- [ ] **Step 3:** Run `npm --prefix frontend run build` and verify PASS.
- [ ] **Step 4:** Commit Slice C (`git commit -m "feat(slice-c): Wi-Fi optimizer recommendations and client roam history"`).

---

## Slice D: Scheduled Polling, ISP Health & Change Control Timeline (`#21, #23, #13`)

### Task D1: Background Sync Scheduler, Time-Series Metrics & ISP Health Storage
**Files:**
- Modify: `backend/app/models.py` (add `sync_interval_minutes` on `Connector`, `SiteMetricSample` table, `IspMetricSample` table, `score_before`/`score_after`/`actor` fields on `SnapshotDiff`)
- Create: `backend/app/services/scheduler.py` (in-process `asyncio` scheduler loop cleanly integrated into FastAPI lifespan)
- Modify: `backend/app/services/sync_service.py` (record `SiteMetricSample`, `IspMetricSample`, and `SnapshotDiff.score_before`/`score_after`)
- Modify: `backend/app/main.py` (add `PATCH /api/connectors/{id}/schedule`, `GET /api/sites/{id}/metrics`, `GET /api/sites/{id}/isp-metrics`, `GET /api/sites/{id}/timeline`)
- Test: `backend/tests/test_telemetry_and_timeline.py`

- [ ] **Step 1:** Write tests verifying `SiteMetricSample` & `IspMetricSample` persistence, `SnapshotDiff` score-delta attribution (`score_before -> score_after`), and schedule endpoint updates.
- [ ] **Step 2:** Run `pytest` and confirm FAIL.
- [ ] **Step 3:** Implement models (with automatic SQLite `ALTER TABLE` migration helper on startup for existing dev DBs!), `scheduler.py`, sync recording, and API routes.
- [ ] **Step 4:** Run `pytest` and verify PASS.

### Task D2: Telemetry / ISP Health & Change Control Timeline UI
**Files:**
- Create: `frontend/src/components/TelemetryView.tsx` (crisp SVG sparklines/charts for Score Trend, WAN Latency/Max Latency, Packet Loss, Uptime %, ISP Outage Events, AP TX Retries, Client Count)
- Modify: `frontend/src/components/FleetWorkbench.tsx` (upgrade `Drift` tab into full **Change Control Timeline** showing snapshot transitions, score deltas e.g. `98 → 78 (-20)`, added/changed/removed diff table, and before/after values)
- Modify: `frontend/src/components/ConnectorsView.tsx` (add per-connector schedule selector: `Manual`, `Every 15m`, `Every 1h`, `Every 6h`, `Daily`)

- [ ] **Step 1:** Implement `TelemetryView.tsx`, Change Timeline upgrade, and schedule selector.
- [ ] **Step 2:** Verify `npm --prefix frontend run build` + `pytest` PASS.
- [ ] **Step 3:** Commit Slice D (`git commit -m "feat(slice-d): scheduled polling, ISP metrics, and change control timeline"`).

---

## Slice E: Safe Write Engine — Templates, Preview, Push & One-Click Rollback (`#14, #15`)

### Task E1: Config Templates & Safe Write/Rollback Engine (`integration/v1`)
**Files:**
- Modify: `backend/app/models.py` (add `ConfigTemplate` and `ChangeJob` tables storing `pre_change_snapshot_json`, `planned_ops_json`, `applied_resources_json`, `status`, `created_by`)
- Create: `backend/app/services/change_engine.py`:
  - `preview_template_push(db, template, target_site_ids)` — dry-run diff showing exact `POST/PUT` operations against official Network Integration v1 endpoints (`/networks`, `/wifi/broadcasts`, `/firewall/zones`, `/firewall/policies`, `/acl-rules`, `/dns/policies`)
  - `apply_change_job(db, job_id)` — takes fresh pre-change snapshot first, executes official `integration/v1` write calls with rate limiting, records created/updated resource IDs for deterministic rollback, triggers re-audit
  - `rollback_change_job(db, job_id)` — restores modified resources (`PUT`) and removes newly created resources (`DELETE`) from `pre_change_snapshot_json`, then re-audits
- Modify: `backend/app/main.py` (admin-only RBAC endpoints: `GET/POST/PUT/DELETE /api/templates`, `POST /api/templates/{id}/preview`, `POST /api/changes/{id}/apply`, `POST /api/changes/{id}/rollback`, `GET /api/changes`)
- Test: `backend/tests/test_change_engine.py`

- [ ] **Step 1:** Write unit tests with mocked `httpx` transport verifying `preview -> snapshot -> apply -> rollback` lifecycle (including creating/rolling back a VLAN, Firewall Policy, and DNS Policy) and verifying non-admin roles are rejected with `403`.
- [ ] **Step 2:** Run `pytest` and confirm FAIL.
- [ ] **Step 3:** Implement `ConfigTemplate`, `ChangeJob`, `change_engine.py`, and admin-gated API routes.
- [ ] **Step 4:** Run `pytest` and verify PASS.

### Task E2: Templates & Safe Change/Rollback UI
**Files:**
- Create: `frontend/src/components/TemplatesView.tsx` (activity rail view `5`: create/edit reusable MSP templates for VLANs, SSIDs, Firewall Zones/Policies, ACLs, DNS Policies; select target sites; click **Preview Diff** → review exact planned operations → **Apply with Pre-Change Backup**; Change Job History table with **One-Click Rollback** button)
- Modify: `frontend/src/App.tsx`, `frontend/src/api.ts`, `frontend/src/types.ts`

- [ ] **Step 1:** Build `TemplatesView.tsx` and wire into the workbench activity rail (`5`) and `Ctrl+K` Command Palette.
- [ ] **Step 2:** Verify `npm --prefix frontend run build` + full `pytest` suite PASS.
- [ ] **Step 3:** Commit Slice E (`git commit -m "feat(slice-e): multi-site config templates and safe apply/rollback engine"`).

---

## Self-Review Checklist
- All 15 requested features (`1, 2, 3, 4, 7, 8, 9, 13, 14, 15, 17, 18, 19, 21, 23`) map explicitly to concrete tasks and files.
- Reporting polish and PSA/Teams integrations are intentionally deferred until after Slice E as requested.
- Every live data path uses strictly official `api.ui.com` endpoints verified against live UniFi OS 6.0 / Network 11.1.58 hardware.
