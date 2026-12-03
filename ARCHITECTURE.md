# NetPosture — Architecture & Build Plan

> **Working Name:** **NetPosture** *(trademark-safe name; easy to rename before publishing)*  
> **License:** **Apache License 2.0** (clean-room implementation; permanently free for commercial, MSP, and homelab use)  
> **Primary Purpose:** Open-source, multi-site security, configuration, drift, and health auditor for Ubiquiti UniFi fleets, designed MSP-first.

---

## 1. Architectural Decisions (Locked In)

| Area | Decision | Rationale |
| :--- | :--- | :--- |
| **Fleet Topology** | Standalone client UniFi OS Cloud Gateways / UDMs **and** self-hosted multi-site **UniFi OS Servers** (UniFi OS 5.0.3+) | Covers both single-site client consoles and MSP-hosted multi-site UniFi OS Servers uniformly |
| **Connectivity Model** | **100% Official Ubiquiti Site Manager + Cloud Connector API (`https://api.ui.com`)** using one `X-API-KEY` (`/v1/hosts`, `/v1/sites`, `/v1/devices` + `/v1/connector/consoles/{id}/proxy/network/integration/v1/...`) | Zero VPNs, zero inbound client firewall ports, zero local admin credentials, zero undocumented controller endpoints, and zero site agents required |
| **v1 Core Focus** | **Security & Config Auditor + Fleet Health Score** (inventory, 5 audit packs, config drift diffs, white-label PDF/Markdown/JSON reports) | Delivers immediate MSP onboarding & QBR value and establishes the normalized data model for later phases |
| **Action Posture** | **Strictly read-only in v1** with exact step-by-step fix guidance; opt-in `preview → snapshot → apply → rollback` write engine in a later module | Minimizes blast radius on client production networks |
| **Rule Engine & Waivers** | Built-in strongly typed core rule packs + per-client **Policy Profiles** (thresholds, approved DNS resolvers, per-rule toggles) & **Waivers** (reason + optional expiry + `*` wildcard), with YAML custom rule packs later | Balances fast, testable rules with real-world MSP client exceptions |
| **Auth & Tenancy** | Internal team app: **Local auth + RBAC** (`admin`, `tech`, `viewer`) + optional **OIDC / Entra ID SSO** (v0.2); client sharing via generated PDF/Markdown/HTML reports | Enterprise-ready for MSP staff without expanding attack surface to a client login portal |
| **Integrations** | Vendor-agnostic core (REST API, HMAC-SHA256 webhooks, white-label reports) + pluggable **Exporter** interface for HaloPSA, Teams, & IT Glue adapters | Keeps core clean for open-source adoption while fitting directly into MSP PSA/documentation stacks |
| **Tech Stack** | **Python 3.11+ / FastAPI** backend, **SQLite (WAL) / Postgres-ready** via SQLAlchemy, **React + TypeScript (Vite + Tailwind)** dense neutral-dark workbench UI, single Docker image | High engineering velocity, clean single-container deployment, approachable for MSP contributors |
| **Secrets Security** | **AES-256-GCM** encrypted-at-rest credentials using an external master key (`NETPOSTURE_ENCRYPTION_KEY`); strict log/export redaction; Wi-Fi passphrases are never stored | Protects crown-jewel MSP Site Manager API keys |

---

## 2. System Architecture

```mermaid
flowchart LR
    subgraph Sources["Official Ubiquiti Cloud & Sandbox Sources"]
        SM["UniFi Site Manager + Cloud Connector\n(api.ui.com · UniFi OS 5.0.3+ Consoles & UniFi OS Servers)"]
        DEMO["Built-in Demo/Mock Provider\n(Safe Dev & QA Fleet)"]
    end

    subgraph Core["NetPosture Central Server (FastAPI + SQLite/Postgres)"]
        PROV["Pluggable Provider Layer\n(Normalizer · Network Integration v1)"]
        SNAP["Snapshot & Drift Engine"]
        RULES["Audit Rule Engine\n(5 Core Packs + Policy Profiles + Waivers)"]
        CRYPTO["AES-256-GCM Secret Vault"]
        AUTH["Auth & RBAC\n(Local JWT + Planned OIDC)"]
        EXP["Pluggable Exporters\n(Markdown / HTML-PDF / JSON / Webhooks)"]
    end

    subgraph Consumers["Consumers & MSP Stack"]
        UI["React + TypeScript Workbench UI"]
        ITG["IT Glue / Docs\n(Markdown / JSON / Future Adapter)"]
        HALO["HaloPSA / Teams / Slack\n(Signed Webhooks / Future Adapter)"]
        QBR["Client QBR / Onboarding\n(White-Label Report)"]
    end

    SM --> PROV
    DEMO --> PROV
    CRYPTO --> PROV

    PROV --> SNAP
    SNAP --> RULES
    RULES --> EXP
    AUTH --> UI
    Core <--> UI

    EXP --> ITG
    EXP --> HALO
    EXP --> QBR
```

---

## 3. Core Data Model (Normalized & Postgres-Ready)

1. **`users`**: `id`, `email`, `full_name`, `password_hash`, `role` (`admin` | `tech` | `viewer`), `oidc_sub`, `is_active`, `created_at`
2. **`connectors`**: `id`, `name`, `provider_type` (`unifi_site_manager` | `demo`), `base_url`, `encrypted_credentials` (AES-256-GCM blob), `verify_tls`, `enabled`, `sync_counter`, `last_sync_at`, `last_error`
3. **`clients`** (MSP organizational grouping): `id`, `name`, `external_ref` (optional HaloPSA/IT Glue ID), `policy_profile_id`
4. **`sites`**: `id`, `client_id`, `connector_id`, `external_site_id`, `name`, `timezone`, `last_audited_at`, `latest_score`, `latest_grade`, `device_count`, `finding_counts_json`
5. **`snapshots`**: `id`, `site_id`, `captured_at`, `schema_version`, `normalized_payload_json` (devices, networks/VLANs + firewall zones, WLANs, firewall policies, settings), `summary_hash`
6. **`snapshot_diffs`**: `id`, `site_id`, `from_snapshot_id`, `to_snapshot_id`, `created_at`, `added_count`, `removed_count`, `changed_count`, `changes_json`
7. **`policy_profiles`**: `id`, `name`, `description`, `is_default`, `settings_json` (`approved_dns_servers`, `max_firmware_age_days`, `min_poe_headroom_pct`, `max_tx_retry_pct`, `allowed_24ghz_widths`, `disabled_rule_ids`)
8. **`waivers`**: `id`, `site_id`, `rule_id`, `resource_id`, `reason`, `created_by`, `expires_at`
9. **`audit_runs` & `findings`**:
   * `audit_runs`: `id`, `site_id`, `snapshot_id`, `policy_profile_id`, `score` (0–100), `grade` (A–F), `category_scores_json`, `ran_at`
   * `findings`: `id`, `audit_run_id`, `rule_id`, `category`, `severity` (`critical` | `high` | `medium` | `low` | `info`), `status` (`open` | `waived`), `resource_type`, `resource_id`, `resource_name`, `title`, `description`, `remediation_steps`, `evidence_json`
10. **`webhook_targets`**: `id`, `name`, `url`, `encrypted_secret`, `events_json`, `enabled`

---

## 4. Audit Rule Packs (5 Core Packs — 21 Cataloged Rules)

Every rule implements a clean interface returning structured `RawFinding` objects with severity, affected resource, concrete evidence, and copy-pasteable remediation steps (exposed via `GET /api/rules`):

1. **Network & VLAN Hygiene (`network_vlan`)**
   * `NET-001`: Guest network missing L2 client / network isolation
   * `NET-002`: IoT/OT VLAN missing isolation (checks `isolationEnabled` and DMZ/Hotspot Firewall Zone)
   * `NET-003`: mDNS forwarding enabled on guest network
   * `NET-004`: Unapproved external DHCP DNS resolvers (checked against the client's Policy Profile; RFC1918 internal AD/DNS always permitted)
2. **Firewall & Management Exposure (`firewall_mgmt`)**
   * `FW-003`: High-risk inbound WAN / External Zone allow rule (Zone-Based Firewall policies)
   * `FW-004`: Overly broad LAN / Internal Any-to-Any allow rule
   * `FW-005`: Automatic console cloud backups disabled (`latestBackupTime`)
   * `FW-006`: Gateway Intrusion Prevention (`ipsMode` IPS/IDS) disabled
3. **Device & Firmware Compliance (`device_firmware`)**
   * `DEV-001`: Offline or adopting-stuck devices
   * `DEV-002`: Unsupported / End-of-Life hardware (`supported: false`)
   * `DEV-003`: Pending firmware update (`updateAvailable` / overdue past policy window)
   * `DEV-004`: RSTP/STP disabled on managed switches
   * `DEV-005`: PoE budget headroom below policy threshold
4. **Wireless Security & Baseline RF (`wireless_rf`)**
   * `WIFI-001`: Unencrypted Open non-guest SSID
   * `WIFI-002`: Legacy/weak Wi-Fi security (WEP/WPA1)
   * `WIFI-003`: Guest SSID missing client device isolation
   * `WIFI-004` / `WIFI-005`: Disallowed 2.4 GHz channel width (40 MHz) or non-1/6/11 channel
   * `WIFI-006`: High wireless TX retry rate (`txRetriesPct` from live device statistics)
   * `WIFI-007` / `WIFI-008`: Overlapping 2.4 GHz / 5 GHz channels across APs in the same site
5. **Config Drift & Change Auditing (`config_drift`)**
   * `DRIFT-001`: Automatic structured diff between consecutive snapshots across Devices, VLANs/Networks, WLANs, Firewall Policies, and Site Settings

### Scoring Formula (Transparent & Auditable)
* Starts at `100` per site, weighted across categories, deducting per **open (non-waived)** finding by severity (`Critical: -20`, `High: -10`, `Medium: -5`, `Low: -2`, `Info: 0`) with per-category caps (`-40` max contribution per pack) so one noisy category doesn't mask the rest of the report.
* Grades: `A (90–100)`, `B (80–89)`, `C (70–79)`, `D (60–69)`, `F (<60)`.

---

## 5. Phased Vertical-Slice Roadmap

* **v0.1 (Shipped & Validated Live on UniFi OS 6.0 / Network 11.1):**
  * Clean-room Apache 2.0 repo layout (`backend/`, `frontend/`, `Dockerfile`, `NEXT_STEP.md`)
  * AES-256-GCM credential vault + local JWT auth + RBAC (`admin`, `tech`, `viewer`)
  * Official **UniFi Site Manager + Cloud Connector Proxy (`api.ui.com`)** provider + **Demo MSP Fleet** sandbox
  * Full **5-pack Audit Engine** (21 rules), per-client **Policy Profiles**, **Waivers** (expiry + `*` wildcard), and **Snapshot Drift Diffing**
  * **Exporters**: White-label printable HTML/PDF report, IT Glue-ready Markdown export, JSON API, and HMAC-signed Webhooks with live test send
  * **Dense Neutral-Dark React + TypeScript Workbench UI**: 2-column + collapsible Bottom/Right Inspector, `Ctrl+K` Command Palette, `Ctrl+,` persisted preferences, and keyboard navigation
* **v0.2 (Hardening & MSP Daily Driver):**
  * Per-console Cloud Connector rate limiter (100 req/min per console) + `429` retry backoff for large multi-site UniFi OS Servers
  * Scheduled background sync + automatic drift & score-drop alerts
  * Historical posture score trends per site (UI + QBR report)
  * Native **HaloPSA** & **Microsoft Teams** webhook templates + **IT Glue** Flexible Asset exporter
  * OIDC / Microsoft Entra ID SSO + in-app user/RBAC management
* **v0.3 (Advanced Auditing & Opt-In Safe Remediation):**
  * Additional official Network Integration v1 checks: ACL rules (`/acl-rules`), DNS policies (`/dns/policies`), VPN servers/tunnels, pending unadopted devices, WAN failover health
  * Community YAML custom rule pack loader
  * Opt-in `preview → snapshot → apply → rollback` write engine via official Integration API mutation endpoints
