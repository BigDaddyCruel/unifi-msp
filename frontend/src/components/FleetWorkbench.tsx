import { useEffect, useMemo, useState } from "react";
import {
  Check,
  Copy,
  Download,
  FileText,
  FolderTree,
  GitCompare,
  Layers,
  PanelBottom,
  PanelRight,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import {
  downloadSiteExport,
  fetchSiteClients,
  fetchSiteTelemetry,
  fetchSiteTimeline,
  fetchSiteWifiOptimizer,
} from "../api";
import { ClientsView } from "./ClientsView";
import { InfraView } from "./InfraView";
import { type InspectedPort, PortMatrixView } from "./PortMatrixView";
import { ProtectView } from "./ProtectView";
import { TelemetryView } from "./TelemetryView";
import { TopologyView } from "./TopologyView";
import { WifiOptimizerView } from "./WifiOptimizerView";
import {
  clientEventBadgeClass,
  formatClientEventTransition,
  formatTimestamp,
  normMac,
} from "../utils/networkFormat";
import type {
  DriftChange,
  EnrichedClient,
  Finding,
  FleetSummary,
  SiteClientsResponse,
  SiteDetail,
  SiteSummary,
  SiteTelemetryResponse,
  SnapshotACLRule,
  SnapshotDNSPolicy,
  SnapshotDevice,
  SnapshotDiff,
  SnapshotFirewallRule,
  SnapshotNetwork,
  SnapshotPendingDevice,
  SnapshotVPN,
  SnapshotWAN,
  SnapshotWLAN,
  UiPrefs,
  User,
  WifiOptimizerReport,
  WifiRecommendation,
} from "../types";

export type SiteSubTab =
  | "findings"
  | "drift"
  | "telemetry"
  | "wifi"
  | "clients"
  | "topology"
  | "devices"
  | "ports"
  | "networks"
  | "wlans"
  | "firewall"
  | "infra"
  | "protect"
  | "waivers";

type InspectorItem =
  | { kind: "finding"; data: Finding }
  | { kind: "wifi_rec"; data: WifiRecommendation }
  | { kind: "client"; data: EnrichedClient }
  | { kind: "device"; data: SnapshotDevice }
  | { kind: "port"; data: InspectedPort }
  | { kind: "network"; data: SnapshotNetwork }
  | { kind: "wlan"; data: SnapshotWLAN }
  | { kind: "firewall"; data: SnapshotFirewallRule }
  | { kind: "wan"; data: SnapshotWAN }
  | { kind: "vpn"; data: SnapshotVPN }
  | { kind: "pending_device"; data: SnapshotPendingDevice }
  | { kind: "acl_rule"; data: SnapshotACLRule }
  | { kind: "dns_policy"; data: SnapshotDNSPolicy }
  | { kind: "drift"; data: DriftChange; diffLabel: string; diff?: SnapshotDiff; changeIdx?: number }
  | null;

interface Props {
  user: User;
  fleet: FleetSummary;
  selectedSiteId: number | null;
  siteDetail: SiteDetail | null;
  prefs: UiPrefs;
  busy: boolean;
  onSelectSite: (siteId: number) => void;
  onTogglePref: <K extends keyof UiPrefs>(key: K, val: UiPrefs[K]) => void;
  onCreateWaiver: (payload: { rule_id: string; resource_id: string; reason: string; expires_at?: string | null }) => Promise<void>;
  onDeleteWaiver: (waiverId: number) => Promise<void>;
}

const SUBTAB_STYLES: Record<
  SiteSubTab,
  { dot: string; active: string; groupStart?: boolean }
> = {
  findings: {
    dot: "bg-red-400",
    active: "bg-red-500/18 text-red-200 border-red-400/55",
  },
  drift: {
    dot: "bg-violet-400",
    active: "bg-violet-500/18 text-violet-200 border-violet-400/55",
  },
  waivers: {
    dot: "bg-slate-400",
    active: "bg-slate-500/20 text-slate-100 border-slate-400/55",
  },
  telemetry: {
    dot: "bg-cyan-400",
    active: "bg-cyan-500/18 text-cyan-200 border-cyan-400/55",
    groupStart: true,
  },
  wifi: {
    dot: "bg-sky-400",
    active: "bg-sky-500/18 text-sky-200 border-sky-400/55",
  },
  clients: {
    dot: "bg-emerald-400",
    active: "bg-emerald-500/18 text-emerald-200 border-emerald-400/55",
  },
  topology: {
    dot: "bg-blue-400",
    active: "bg-blue-500/18 text-blue-200 border-blue-400/55",
    groupStart: true,
  },
  devices: {
    dot: "bg-indigo-400",
    active: "bg-indigo-500/18 text-indigo-200 border-indigo-400/55",
  },
  ports: {
    dot: "bg-teal-400",
    active: "bg-teal-500/18 text-teal-200 border-teal-400/55",
  },
  networks: {
    dot: "bg-blue-400",
    active: "bg-blue-500/18 text-blue-200 border-blue-400/55",
  },
  wlans: {
    dot: "bg-sky-400",
    active: "bg-sky-500/18 text-sky-200 border-sky-400/55",
  },
  firewall: {
    dot: "bg-rose-400",
    active: "bg-rose-500/18 text-rose-200 border-rose-400/55",
  },
  infra: {
    dot: "bg-amber-400",
    active: "bg-amber-500/18 text-amber-200 border-amber-400/55",
  },
  protect: {
    dot: "bg-lime-400",
    active: "bg-lime-500/18 text-lime-200 border-lime-400/55",
    groupStart: true,
  },
};

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function sevDotClass(sev: string): string {
  switch (sev) {
    case "critical":
      return "bg-red-500";
    case "high":
      return "bg-orange-400";
    case "medium":
      return "bg-amber-400";
    case "low":
      return "bg-zinc-400";
    default:
      return "bg-zinc-600";
  }
}

function sevTextClass(sev: string): string {
  switch (sev) {
    case "critical":
      return "text-red-400";
    case "high":
      return "text-orange-300";
    case "medium":
      return "text-amber-300";
    case "low":
      return "text-zinc-300";
    default:
      return "text-zinc-400";
  }
}

function gradeTextClass(grade: string | null): string {
  switch (grade) {
    case "A":
      return "text-emerald-400";
    case "B":
      return "text-zinc-200";
    case "C":
      return "text-amber-300";
    case "D":
      return "text-orange-300";
    default:
      return "text-red-400";
  }
}

function categoryShort(cat: string): string {
  switch (cat) {
    case "network_vlan":
      return "NET";
    case "firewall_mgmt":
      return "FW";
    case "device_firmware":
      return "DEV";
    case "wireless_rf":
      return "WIFI";
    case "config_drift":
      return "DRIFT";
    default:
      return cat.toUpperCase();
  }
}

function getInspectedKey(item: InspectorItem): string | null {
  if (!item) return null;
  switch (item.kind) {
    case "wifi_rec":
      return `wifi_rec:${item.data.id}`;
    case "client":
      return `client:${item.data.id}`;
    case "device":
      return `device:${item.data.id}`;
    case "port":
      return `${item.data.device_id}:${item.data.idx}`;
    case "wan":
      return `wan:${item.data.id}`;
    case "vpn":
      return `vpn:${item.data.id}`;
    case "pending_device":
      return `pending_device:${item.data.id}`;
    case "acl_rule":
      return `acl_rule:${item.data.id}`;
    case "dns_policy":
      return `dns_policy:${item.data.id}`;
    case "drift":
      return item.diff ? `drift:${item.diff.id}:${item.changeIdx ?? 0}` : null;
    default:
      return null;
  }
}

function formatDiffVal(val: unknown): string {
  if (val === null || val === undefined) return "null";
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  return JSON.stringify(val);
}

function summarizeDriftChange(c: DriftChange): string {
  const details = c.details || {};
  if (c.change_type === "changed") {
    const entries = Object.entries(details);
    if (entries.length === 0) return "-";
    return entries
      .map(([field, val]) => {
        if (val && typeof val === "object" && "before" in val && "after" in val) {
          const rec = val as { before: unknown; after: unknown };
          return `${field}: ${formatDiffVal(rec.before)} -> ${formatDiffVal(rec.after)}`;
        }
        return `${field}: ${formatDiffVal(val)}`;
      })
      .join(" | ");
  }
  const payload =
    c.change_type === "added"
      ? (details.after as Record<string, unknown> | undefined)
      : (details.before as Record<string, unknown> | undefined);
  if (payload && typeof payload === "object") {
    const keys = ["ruleset", "action", "dst_port", "security", "wpa_mode", "subnet", "vlan_id", "ip", "status"]
      .filter((k) => payload[k] !== undefined && payload[k] !== null && payload[k] !== "");
    if (keys.length > 0) {
      return keys.map((k) => `${k}=${formatDiffVal(payload[k])}`).join(" · ");
    }
  }
  return c.resource_id;
}

function scoreDeltaPill(before?: number | null, after?: number | null): {
  pairLabel: string;
  deltaLabel: string;
  pillClass: string;
} | null {
  if (before == null || after == null) return null;
  const delta = after - before;
  const deltaLabel = delta > 0 ? `+${delta}` : String(delta);
  const pillClass =
    delta > 0
      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-400"
      : delta < 0
      ? "border-red-500/35 bg-red-500/10 text-red-400"
      : "border-[#2a2f38] bg-[#16191f] text-[#9ca3af]";
  return { pairLabel: `${before} -> ${after}`, deltaLabel, pillClass };
}

function inspectorItemTitle(item: Exclude<InspectorItem, null>): string {
  switch (item.kind) {
    case "wifi_rec":
      return `${item.data.ap_name} · ${item.data.band}`;
    case "client":
      return item.data.name || item.data.mac || item.data.id;
    case "drift":
      return `${item.diffLabel} · ${item.data.resource_name}`;
    case "port":
      return `${item.data.device_name} · Port #${item.data.idx}`;
    case "pending_device":
      return `${item.data.model || "Pending Device"} · ${item.data.mac}`;
    case "dns_policy":
      return item.data.name || item.data.domain || item.data.id;
    default:
      return "name" in item.data && item.data.name ? String(item.data.name) : "Normalized Payload";
  }
}

export function FleetWorkbench({
  user,
  fleet,
  selectedSiteId,
  siteDetail,
  prefs,
  busy,
  onSelectSite,
  onTogglePref,
  onCreateWaiver,
  onDeleteWaiver,
}: Props) {
  const [siteFilter, setSiteFilter] = useState("");
  const [subTab, setSubTab] = useState<SiteSubTab>("findings");
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<"open" | "all" | "waived">("open");
  const [itemSearch, setItemSearch] = useState("");
  const [inspected, setInspected] = useState<InspectorItem>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [wifiOptimizer, setWifiOptimizer] = useState<WifiOptimizerReport | null>(null);
  const [wifiLoading, setWifiLoading] = useState(false);
  const [wifiError, setWifiError] = useState<string | null>(null);
  const [siteClients, setSiteClients] = useState<SiteClientsResponse | null>(null);
  const [clientsLoading, setClientsLoading] = useState(false);
  const [clientsError, setClientsError] = useState<string | null>(null);
  const [siteTelemetry, setSiteTelemetry] = useState<SiteTelemetryResponse | null>(null);
  const [telemetryLoading, setTelemetryLoading] = useState(false);
  const [telemetryError, setTelemetryError] = useState<string | null>(null);
  const [siteTimeline, setSiteTimeline] = useState<SnapshotDiff[] | null>(null);

  // Inline waiver form state inside inspector
  const [showWaiveForm, setShowWaiveForm] = useState(false);
  const [waiveReason, setWaiveReason] = useState("");
  const [waiveExpires, setWaiveExpires] = useState("");
  const [waiveWildcard, setWaiveWildcard] = useState(false);

  const rowPad = prefs.density === "compact" ? "py-1.5 px-2.5" : "py-2 px-3";
  const canEdit = user.role === "admin" || user.role === "tech";

  const filteredSites = useMemo(() => {
    const q = siteFilter.trim().toLowerCase();
    if (!q) return fleet.sites;
    return fleet.sites.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.client_name.toLowerCase().includes(q) ||
        s.connector_name.toLowerCase().includes(q)
    );
  }, [fleet.sites, siteFilter]);

  const groupedSites = useMemo(() => {
    const map = new Map<string, SiteSummary[]>();
    for (const s of filteredSites) {
      const list = map.get(s.client_name) || [];
      list.push(s);
      map.set(s.client_name, list);
    }
    return Array.from(map.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [filteredSites]);

  const filteredFindings = useMemo(() => {
    const all = siteDetail?.findings ?? [];
    const q = itemSearch.trim().toLowerCase();
    return [...all]
      .filter((f) => {
        if (statusFilter !== "all" && f.status !== statusFilter) return false;
        if (sevFilter !== "all" && f.severity !== sevFilter) return false;
        if (q) {
          return (
            f.rule_id.toLowerCase().includes(q) ||
            f.title.toLowerCase().includes(q) ||
            f.resource_name.toLowerCase().includes(q) ||
            f.category.toLowerCase().includes(q)
          );
        }
        return true;
      })
      .sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9) || a.rule_id.localeCompare(b.rule_id));
  }, [siteDetail, statusFilter, sevFilter, itemSearch]);

  // Auto-select first finding only on Findings tab; leave wide inventory tables uncluttered until clicked
  useEffect(() => {
    setShowWaiveForm(false);
    setWaiveReason("");
    setWaiveExpires("");
    setWaiveWildcard(false);
    if (subTab === "findings") {
      if (filteredFindings.length > 0) {
        setInspected((prev) => {
          if (prev?.kind === "finding") {
            const match = filteredFindings.find((f) => f.id === prev.data.id);
            if (match) return { kind: "finding", data: match };
          }
          return { kind: "finding", data: filteredFindings[0] };
        });
      } else {
        setInspected(null);
      }
    }
  }, [selectedSiteId, siteDetail, subTab, filteredFindings]);

  // Keyboard navigation j / k / ArrowDown / ArrowUp in findings list
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (subTab !== "findings" || filteredFindings.length === 0) return;

      if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        const curIdx = inspected?.kind === "finding" ? filteredFindings.findIndex((f) => f.id === inspected.data.id) : -1;
        const nextIdx = Math.min(filteredFindings.length - 1, curIdx + 1);
        setInspected({ kind: "finding", data: filteredFindings[nextIdx] });
        setShowWaiveForm(false);
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        const curIdx = inspected?.kind === "finding" ? filteredFindings.findIndex((f) => f.id === inspected.data.id) : 1;
        const prevIdx = Math.max(0, curIdx - 1);
        setInspected({ kind: "finding", data: filteredFindings[prevIdx] });
        setShowWaiveForm(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [subTab, filteredFindings, inspected]);

  async function copyText(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // ignore clipboard errors
    }
  }

  async function submitWaiver(e: React.FormEvent) {
    e.preventDefault();
    if (inspected?.kind !== "finding" || !waiveReason.trim()) return;
    await onCreateWaiver({
      rule_id: inspected.data.rule_id,
      resource_id: waiveWildcard ? "*" : inspected.data.resource_id,
      reason: waiveReason.trim(),
      expires_at: waiveExpires ? new Date(waiveExpires).toISOString() : null,
    });
    setShowWaiveForm(false);
    setWaiveReason("");
    setWaiveExpires("");
    setWaiveWildcard(false);
  }

  useEffect(() => {
    if (subTab !== "findings") {
      setInspected(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedSiteId]);

  const activeSiteId = siteDetail?.site.id ?? selectedSiteId;
  const activeSiteCacheKey = activeSiteId ? `${activeSiteId}:${siteDetail?.site.last_audited_at ?? ""}` : "";
  const [loadedWifiKey, setLoadedWifiKey] = useState("");
  const [loadedClientsKey, setLoadedClientsKey] = useState("");
  const [loadedTelemetryKey, setLoadedTelemetryKey] = useState("");
  const [loadedTimelineKey, setLoadedTimelineKey] = useState("");

  // Clear cached sub-tab responses when switching sites or after a fresh audit
  useEffect(() => {
    setWifiOptimizer(null);
    setSiteClients(null);
    setSiteTelemetry(null);
    setSiteTimeline(null);
    setWifiError(null);
    setClientsError(null);
    setTelemetryError(null);
    setLoadedWifiKey("");
    setLoadedClientsKey("");
    setLoadedTelemetryKey("");
    setLoadedTimelineKey("");
  }, [activeSiteCacheKey]);

  // Lazy-load Wi-Fi Optimizer only when Wi-Fi sub-tab is active
  useEffect(() => {
    if (!activeSiteId || subTab !== "wifi" || loadedWifiKey === activeSiteCacheKey) return;
    const controller = new AbortController();
    setWifiLoading(true);
    setWifiError(null);
    fetchSiteWifiOptimizer(activeSiteId, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setWifiOptimizer(res);
          setLoadedWifiKey(activeSiteCacheKey);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setWifiError(err instanceof Error ? err.message : "Failed to load Wi-Fi report");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setWifiLoading(false);
      });
    return () => controller.abort();
  }, [activeSiteId, activeSiteCacheKey, subTab, loadedWifiKey]);

  // Lazy-load Clients & Roam History only when Clients sub-tab is active
  useEffect(() => {
    if (!activeSiteId || subTab !== "clients" || loadedClientsKey === activeSiteCacheKey) return;
    const controller = new AbortController();
    setClientsLoading(true);
    setClientsError(null);
    fetchSiteClients(activeSiteId, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setSiteClients(res);
          setLoadedClientsKey(activeSiteCacheKey);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setClientsError(err instanceof Error ? err.message : "Failed to load clients");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setClientsLoading(false);
      });
    return () => controller.abort();
  }, [activeSiteId, activeSiteCacheKey, subTab, loadedClientsKey]);

  // Lazy-load Telemetry only when Telemetry sub-tab is active
  useEffect(() => {
    if (!activeSiteId || subTab !== "telemetry" || loadedTelemetryKey === activeSiteCacheKey) return;
    const controller = new AbortController();
    setTelemetryLoading(true);
    setTelemetryError(null);
    fetchSiteTelemetry(activeSiteId, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setSiteTelemetry(res);
          setLoadedTelemetryKey(activeSiteCacheKey);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setTelemetryError(err instanceof Error ? err.message : "Failed to load telemetry");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setTelemetryLoading(false);
      });
    return () => controller.abort();
  }, [activeSiteId, activeSiteCacheKey, subTab, loadedTelemetryKey]);

  // Lazy-load full Drift Timeline only when Drift sub-tab is active
  useEffect(() => {
    if (!activeSiteId || subTab !== "drift" || loadedTimelineKey === activeSiteCacheKey) return;
    const controller = new AbortController();
    fetchSiteTimeline(activeSiteId, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setSiteTimeline(res);
          setLoadedTimelineKey(activeSiteCacheKey);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setSiteTimeline(null);
      });
    return () => controller.abort();
  }, [activeSiteId, activeSiteCacheKey, subTab, loadedTimelineKey]);

  function selectInspectorItem(item: InspectorItem) {
    setInspected(item);
    setShowWaiveForm(false);
    if (item && !prefs.showInspectorPane) {
      onTogglePref("showInspectorPane", true);
    }
  }

  const snap = siteDetail?.latest_snapshot;
  const devices = snap?.devices ?? [];
  const networks = snap?.networks ?? [];
  const wlans = snap?.wlans ?? [];
  const fwRules = snap?.firewall_rules ?? [];
  const wans = snap?.wans ?? [];
  const vpns = snap?.vpns ?? [];
  const lags = snap?.lags ?? [];
  const pendingDevices = snap?.pending_devices ?? [];
  const aclRules = snap?.acl_rules ?? [];
  const dnsPolicies = snap?.dns_policies ?? [];
  const clients = snap?.clients ?? [];
  const ispMetrics = snap?.isp_metrics ?? [];
  const protectNvr = snap?.protect_nvr ?? null;
  const protectCameras = snap?.protect_cameras ?? [];
  const siteSettings = snap?.settings ?? {};

  const totalPorts = useMemo(
    () => devices.reduce((sum, d) => sum + (d.ports?.length ?? 0), 0),
    [devices]
  );
  const infraCount =
    wans.length + pendingDevices.length + vpns.length + aclRules.length + dnsPolicies.length;
  const timelineDiffs = siteTimeline ?? siteDetail?.recent_diffs ?? [];
  const inspectedKey = getInspectedKey(inspected);

  const showInspector = prefs.showInspectorPane && inspected !== null;
  const isBottomInspector = prefs.inspectorPosition === "bottom";

  function renderSiteRow(s: SiteSummary) {
    const active = selectedSiteId === s.id;
    const crit = s.finding_counts.critical || 0;
    const high = s.finding_counts.high || 0;
    const med = s.finding_counts.medium || 0;

    return (
      <button
        key={s.id}
        onClick={() => {
          onSelectSite(s.id);
          setSubTab("findings");
        }}
        className={`w-full text-left border-l-[3px] py-1.5 px-2.5 border-b border-b-[#1a2130] transition-colors ${
          active
            ? "bg-blue-500/18 border-l-blue-400 text-[#f8fafc]"
            : "border-l-transparent hover:bg-[#171f30] text-[#cbd5e1]"
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            {!prefs.groupSitesByClient && (
              <div className="text-[10.5px] text-[#7e8796] truncate">{s.client_name}</div>
            )}
            <div className="text-[12px] font-medium truncate">{s.name}</div>
          </div>
          <div className="shrink-0 flex items-center gap-1 font-mono text-[11.5px]">
            <span className={`font-semibold ${gradeTextClass(s.latest_grade)}`}>{s.latest_grade ?? "-"}</span>
            <span className="text-[#8b93a0]">{s.latest_score ?? "--"}</span>
          </div>
        </div>
        <div className="mt-0.5 flex items-center justify-between text-[10.5px] font-mono text-[#7e8796]">
          <span>{s.device_count} dev</span>
          <div className="flex items-center gap-1.5">
            {crit > 0 && <span className="text-red-400">{crit}C</span>}
            {high > 0 && <span className="text-orange-300">{high}H</span>}
            {med > 0 && <span className="text-amber-300">{med}M</span>}
            {crit === 0 && high === 0 && med === 0 && <span className="text-emerald-400">OK</span>}
          </div>
        </div>
      </button>
    );
  }

  function renderInspectorPanel() {
    if (!inspected) return null;

    const dockToggleButton = (
      <button
        onClick={() => onTogglePref("inspectorPosition", isBottomInspector ? "right" : "bottom")}
        className="text-[#8b93a0] hover:text-white p-1 rounded hover:bg-[#1e222a]"
        title={isBottomInspector ? "Dock Inspector to Right Side" : "Dock Inspector to Bottom Panel"}
      >
        {isBottomInspector ? <PanelRight className="h-3.5 w-3.5" /> : <PanelBottom className="h-3.5 w-3.5" />}
      </button>
    );

    return (
      <aside
        className={
          isBottomInspector
            ? "h-[240px] shrink-0 border-t-2 border-t-[#3b4b6b] surface-elevated flex flex-col min-h-0"
            : "w-[380px] xl:w-[420px] shrink-0 border-l-2 border-l-[#3b4b6b] surface-elevated flex flex-col min-h-0"
        }
      >
        <div className="px-3 py-1.5 border-b border-pane bg-[#222c42] flex items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-2 min-w-0 font-mono text-[11px]">
            <span className="uppercase tracking-wider text-[#8b93a0]">
              {inspected.kind === "wifi_rec"
                ? "wi-fi rec"
                : inspected.kind.replace(/_/g, " ")}
            </span>
            {inspected.kind === "finding" ? (
              <>
                <span className={`h-2 w-2 rounded-full ${sevDotClass(inspected.data.severity)}`} />
                <span className={`uppercase font-semibold ${sevTextClass(inspected.data.severity)}`}>
                  {inspected.data.severity}
                </span>
                <span className="text-[#e4e7ec]">{inspected.data.rule_id}</span>
                <span className="text-[#6b7280] hidden sm:inline">·</span>
                <span className="text-[#9ca3af] truncate hidden sm:inline">{inspected.data.resource_name}</span>
              </>
            ) : inspected.kind === "wifi_rec" ? (
              <>
                <span className={`h-2 w-2 rounded-full ${sevDotClass(inspected.data.severity)}`} />
                <span className={`uppercase font-semibold ${sevTextClass(inspected.data.severity)}`}>
                  {inspected.data.severity}
                </span>
                <span className="text-[#e4e7ec]">{inspected.data.band}</span>
                <span className="text-[#6b7280] hidden sm:inline">·</span>
                <span className="text-[#9ca3af] truncate hidden sm:inline">{inspected.data.ap_name}</span>
              </>
            ) : inspected.kind === "client" ? (
              <>
                <span className="uppercase font-semibold text-accent">{inspected.data.client_type}</span>
                <span className="text-[#e4e7ec] truncate">
                  {inspected.data.name || inspected.data.mac || inspected.data.id}
                </span>
                {inspected.data.mac && (
                  <span className="text-[#7e8796] hidden sm:inline">{inspected.data.mac}</span>
                )}
              </>
            ) : (
              <span className="text-[#d1d5db] truncate">{inspectorItemTitle(inspected)}</span>
            )}
          </div>
          <div className="flex items-center gap-1 shrink-0">
            {canEdit && inspected.kind === "finding" && inspected.data.status === "open" && !showWaiveForm && (
              <button
                onClick={() => setShowWaiveForm(true)}
                className="inline-flex items-center gap-1 rounded-md border border-[#2a2f38] bg-[#1a1d24] hover:bg-[#232730] px-2 py-0.5 text-[11px] text-[#e4e7ec] mr-1"
              >
                <ShieldAlert className="h-3 w-3 text-accent" />
                Waive
              </button>
            )}
            {dockToggleButton}
            <button
              onClick={() => {
                setInspected(null);
                if (subTab === "findings") onTogglePref("showInspectorPane", false);
              }}
              className="text-[#8b93a0] hover:text-white p-1 rounded hover:bg-[#1e222a]"
              title="Close Inspector (Ctrl+\)"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-3">
          {inspected.kind === "finding" ? (
            <div className={isBottomInspector ? "grid grid-cols-1 lg:grid-cols-12 gap-3" : "space-y-3"}>
              {/* Left / Top: Title, Description, Remediation, Optional Inline Waiver */}
              <div className={isBottomInspector ? "lg:col-span-7 space-y-2.5" : "space-y-2.5"}>
                <div>
                  <h3 className="text-[13px] font-semibold text-[#f3f4f6]">{inspected.data.title}</h3>
                  <p className="text-[12px] text-[#b4bcc8] mt-1 leading-relaxed">{inspected.data.description}</p>
                </div>

                <div className="rounded-lg border border-accent bg-[#16191f] p-2.5 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-[10.5px] font-mono uppercase text-accent">Recommended Remediation</span>
                    <button
                      onClick={() => copyText("remediation", inspected.data.remediation_steps)}
                      className="inline-flex items-center gap-1 text-[11px] text-[#9ca3af] hover:text-white"
                    >
                      {copiedKey === "remediation" ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                      {copiedKey === "remediation" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <p className="text-[12px] text-[#e4e7ec] leading-relaxed">{inspected.data.remediation_steps}</p>
                </div>

                {showWaiveForm && canEdit && inspected.data.status === "open" && (
                  <form
                    onSubmit={submitWaiver}
                    className="rounded-lg border border-[#2a2f38] bg-[#16191f] p-2.5 space-y-2"
                  >
                    <div className="text-[11.5px] font-semibold text-[#e4e7ec]">
                      Document Client Waiver — {inspected.data.rule_id}
                    </div>
                    <input
                      value={waiveReason}
                      onChange={(e) => setWaiveReason(e.target.value)}
                      placeholder="Justification / HaloPSA ticket ref (e.g., Legacy X-ray sensor; #48210)"
                      className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2 py-1 text-[12px] text-[#e4e7ec] focus-accent"
                      required
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-3">
                        <input
                          type="date"
                          value={waiveExpires}
                          onChange={(e) => setWaiveExpires(e.target.value)}
                          className="rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2 py-0.5 text-[11px] font-mono text-[#e4e7ec] focus-accent"
                          title="Optional expiry date"
                        />
                        <label className="flex items-center gap-1.5 text-[11.5px] text-[#9ca3af]">
                          <input
                            type="checkbox"
                            checked={waiveWildcard}
                            onChange={(e) => setWaiveWildcard(e.target.checked)}
                          />
                          All resources (*)
                        </label>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setShowWaiveForm(false)}
                          className="px-2 py-1 rounded-md text-[11.5px] text-[#9ca3af] hover:text-white"
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          disabled={busy}
                          className="px-2.5 py-1 rounded-md bg-accent text-[11.5px] font-medium text-white"
                        >
                          Save Waiver
                        </button>
                      </div>
                    </div>
                  </form>
                )}
              </div>

              {/* Right / Bottom: Evidence JSON */}
              <div className={isBottomInspector ? "lg:col-span-5" : ""}>
                <div className="rounded-lg border border-[#232730] bg-[#0d0e11] p-2.5 h-full flex flex-col">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-[10.5px] font-mono uppercase text-[#7e8796]">
                      Evidence JSON · {inspected.data.resource_type} ({inspected.data.resource_id})
                    </span>
                    <button
                      onClick={() => copyText("evidence", JSON.stringify(inspected.data.evidence_json, null, 2))}
                      className="inline-flex items-center gap-1 text-[11px] text-[#9ca3af] hover:text-white shrink-0"
                    >
                      {copiedKey === "evidence" ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                      {copiedKey === "evidence" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <pre className="text-[11px] font-mono text-[#a3aab8] overflow-auto whitespace-pre-wrap break-all flex-1">
                    {JSON.stringify(inspected.data.evidence_json, null, 2)}
                  </pre>
                </div>
              </div>
            </div>
          ) : inspected.kind === "wifi_rec" ? (
            (() => {
              const rec =
                wifiOptimizer?.recommendations.find((r) => r.id === inspected.data.id) ??
                inspected.data;
              return (
                <div className={isBottomInspector ? "grid grid-cols-1 lg:grid-cols-12 gap-3" : "space-y-3"}>
                  <div className={isBottomInspector ? "lg:col-span-7 space-y-2.5" : "space-y-2.5"}>
                    <div>
                      <h3 className="text-[13px] font-semibold text-[#f3f4f6]">{rec.issue}</h3>
                      <p className="text-[12px] text-[#b4bcc8] mt-1 leading-relaxed">{rec.rationale}</p>
                    </div>
                    <div className="grid grid-cols-2 gap-2 font-mono text-[11.5px]">
                      <div className="rounded-md border border-[#232730] bg-[#16191f] px-2.5 py-1.5">
                        <div className="text-[10px] uppercase text-[#7e8796]">Current</div>
                        <div className="text-[#d1d5db] mt-0.5">{rec.current_value}</div>
                      </div>
                      <div className="rounded-md border border-accent bg-accent-soft px-2.5 py-1.5">
                        <div className="text-[10px] uppercase text-accent">Recommended</div>
                        <div className="text-[#f3f4f6] mt-0.5">{rec.recommended_value}</div>
                      </div>
                    </div>
                  </div>
                  <div className={isBottomInspector ? "lg:col-span-5" : ""}>
                    <div className="rounded-lg border border-accent bg-[#16191f] p-2.5 space-y-1.5 h-full">
                      <div className="flex items-center justify-between">
                        <span className="text-[10.5px] font-mono uppercase text-accent">UniFi UI Navigation Path</span>
                        <button
                          onClick={() => copyText("wifi-path", rec.unifi_ui_path)}
                          className="inline-flex items-center gap-1 text-[11px] text-[#9ca3af] hover:text-white"
                        >
                          {copiedKey === "wifi-path" ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                          {copiedKey === "wifi-path" ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <p className="font-mono text-[11.5px] text-[#e4e7ec] break-all leading-relaxed">
                        {rec.unifi_ui_path}
                      </p>
                    </div>
                  </div>
                </div>
              );
            })()
          ) : inspected.kind === "client" ? (
            (() => {
              const cli =
                siteClients?.clients.find((c) => c.id === inspected.data.id) ?? inspected.data;
              const cliMac = normMac(cli.mac);
              const clientEvents = (siteClients?.recent_events ?? []).filter((ev) =>
                cliMac
                  ? normMac(ev.client_mac) === cliMac
                  : ev.client_mac.toLowerCase() === cli.id.toLowerCase()
              );
              return (
                <div className={isBottomInspector ? "grid grid-cols-1 lg:grid-cols-12 gap-3" : "space-y-3"}>
                  <div className={isBottomInspector ? "lg:col-span-5" : ""}>
                    <div className="rounded-lg border border-[#232730] bg-[#0d0e11] p-2.5 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11.5px]">
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">IP Address</div>
                        <div className="font-mono text-[#e4e7ec]">{cli.ip || "-"}</div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">MAC Address</div>
                        <div className="font-mono text-[#d1d5db]">{cli.mac || "-"}</div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">Connected To</div>
                        <div className="text-[#e4e7ec] truncate">
                          {cli.uplink_device_name || cli.uplink_device_id || "-"}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">Access Type</div>
                        <div className="font-mono uppercase text-[#d1d5db]">{cli.access_type || "-"}</div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">Signal (RSSI)</div>
                        <div className="font-mono text-[#d1d5db]">
                          {cli.signal_dbm != null ? `${cli.signal_dbm} dBm` : "-"}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">TX Rate</div>
                        <div className="font-mono text-[#d1d5db]">
                          {cli.tx_rate_mbps != null ? `${cli.tx_rate_mbps} Mbps` : "-"}
                        </div>
                      </div>
                      <div className="col-span-2">
                        <div className="text-[10px] uppercase text-[#7e8796]">Connected Since</div>
                        <div className="font-mono text-[#9ca3af]">
                          {formatTimestamp(cli.connected_at)}
                        </div>
                      </div>
                    </div>
                  </div>
                  <div className={isBottomInspector ? "lg:col-span-7" : ""}>
                    <div className="rounded-lg border border-[#232730] bg-[#0d0e11] p-2.5 h-full flex flex-col">
                      <div className="flex items-center justify-between mb-1.5">
                        <span className="text-[10.5px] font-mono uppercase text-[#7e8796]">
                          Roam &amp; Reconnect Timeline ({clientEvents.length})
                        </span>
                      </div>
                      {clientEvents.length === 0 ? (
                        <p className="text-[11.5px] text-[#7e8796]">
                          No roam, reconnect, connect, or disconnect events recorded for this client yet.
                        </p>
                      ) : (
                        <div className="divide-y divide-[#1b1e24] overflow-auto">
                          {clientEvents.map((ev) => (
                            <div key={ev.id} className="py-1.5 flex items-center justify-between gap-2 text-[11px] font-mono">
                              <div className="flex items-center gap-2 min-w-0">
                                <span
                                  className={`uppercase px-1.5 py-0.5 rounded border text-[10px] ${clientEventBadgeClass(
                                    ev.event_type
                                  )}`}
                                >
                                  {ev.event_type}
                                </span>
                                <span className="text-[#d1d5db] truncate">
                                  {formatClientEventTransition(ev)}
                                </span>
                              </div>
                              <span className="text-[#7e8796] shrink-0">
                                {formatTimestamp(ev.occurred_at)}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              );
            })()
          ) : inspected.kind === "drift" ? (
            (() => {
              const change = inspected.data;
              const diffMeta = inspected.diff;
              const delta = scoreDeltaPill(diffMeta?.score_before, diffMeta?.score_after);
              const details = change.details || {};
              const changedEntries =
                change.change_type === "changed"
                  ? Object.entries(details).map(([field, val]) => {
                      if (val && typeof val === "object" && "before" in val && "after" in val) {
                        const pair = val as { before: unknown; after: unknown };
                        return { field, before: pair.before, after: pair.after };
                      }
                      return { field, before: undefined, after: val };
                    })
                  : [];

              return (
                <div className={isBottomInspector ? "grid grid-cols-1 lg:grid-cols-12 gap-3" : "space-y-3"}>
                  <div className={isBottomInspector ? "lg:col-span-5 space-y-2" : "space-y-2"}>
                    <div className="rounded-lg border border-[#232730] bg-[#0d0e11] p-2.5 grid grid-cols-2 gap-2 text-[11.5px] font-mono">
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">Snapshot Transition</div>
                        <div className="text-[#e4e7ec]">{inspected.diffLabel}</div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">Actor</div>
                        <div className="text-[#d1d5db] truncate">{diffMeta?.actor || "system"}</div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">Section / Resource</div>
                        <div className="text-[#d1d5db] truncate">
                          [{change.section}] {change.resource_name}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-[#7e8796]">Score Delta</div>
                        {delta ? (
                          <div className="flex items-center gap-1.5">
                            <span className="text-[#e4e7ec]">{delta.pairLabel}</span>
                            <span className={`px-1.5 py-0.5 rounded border text-[10px] ${delta.pillClass}`}>
                              {delta.deltaLabel}
                            </span>
                          </div>
                        ) : (
                          <div className="text-[#7e8796]">-</div>
                        )}
                      </div>
                    </div>

                    {changedEntries.length > 0 && (
                      <div className="rounded-lg border border-[#232730] bg-[#0d0e11] overflow-hidden">
                        <table className="w-full text-left border-collapse font-mono text-[11px]">
                          <thead className="bg-[#14161a] border-b border-[#232730] text-[10px] uppercase text-[#7e8796]">
                            <tr>
                              <th className="py-1 px-2">Field</th>
                              <th className="py-1 px-2">Before</th>
                              <th className="py-1 px-2">After</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#1b1e24]">
                            {changedEntries.map((row) => (
                              <tr key={row.field}>
                                <td className="py-1 px-2 text-[#d1d5db]">{row.field}</td>
                                <td className="py-1 px-2 text-red-400 break-all">{formatDiffVal(row.before)}</td>
                                <td className="py-1 px-2 text-emerald-400 break-all">{formatDiffVal(row.after)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>

                  <div className={isBottomInspector ? "lg:col-span-7" : ""}>
                    <div className="rounded-lg border border-[#232730] bg-[#0d0e11] p-2.5 space-y-1.5 h-full">
                      <div className="flex items-center justify-between">
                        <span className="text-[10.5px] font-mono uppercase text-[#7e8796]">
                          Raw Before / After Payload ({change.resource_id})
                        </span>
                        <button
                          onClick={() => copyText("payload", JSON.stringify(change.details, null, 2))}
                          className="inline-flex items-center gap-1 text-[11px] text-[#9ca3af] hover:text-white"
                        >
                          {copiedKey === "payload" ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                          {copiedKey === "payload" ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <pre className="text-[11.5px] font-mono text-[#a3aab8] overflow-auto whitespace-pre-wrap break-all">
                        {JSON.stringify(change.details, null, 2)}
                      </pre>
                    </div>
                  </div>
                </div>
              );
            })()
          ) : (
            <div className="rounded-lg border border-[#232730] bg-[#0d0e11] p-2.5 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-mono text-[#d1d5db]">
                  {inspectorItemTitle(inspected)}
                </span>
                <button
                  onClick={() => copyText("payload", JSON.stringify(inspected.data, null, 2))}
                  className="inline-flex items-center gap-1 text-[11px] text-[#9ca3af] hover:text-white"
                >
                  {copiedKey === "payload" ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                  {copiedKey === "payload" ? "Copied" : "Copy"}
                </button>
              </div>
              <pre className="text-[11.5px] font-mono text-[#a3aab8] overflow-auto whitespace-pre-wrap break-all">
                {JSON.stringify(inspected.data, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </aside>
    );
  }

  return (
    <div className="flex-1 flex min-h-0 overflow-hidden">
      {/* Compact Collapsible Client/Site Sidebar */}
      {prefs.showSitePane && (
        <aside className="w-[232px] shrink-0 border-r-2 border-pane surface-sidebar flex flex-col min-h-0">
          <div className="p-2 border-b border-pane bg-[#131926] flex items-center gap-1.5">
            <div className="relative flex-1">
              <Search className="h-3.5 w-3.5 text-[#758298] absolute left-2 top-1/2 -translate-y-1/2" />
              <input
                value={siteFilter}
                onChange={(e) => setSiteFilter(e.target.value)}
                placeholder="Filter sites..."
                className="w-full rounded-md border border-pane surface-well pl-7 pr-2 py-1 text-[12px] text-[#e4e7ec] placeholder-[#6f7c91] focus-accent"
              />
            </div>
            <button
              onClick={() => onTogglePref("groupSitesByClient", !prefs.groupSitesByClient)}
              title={prefs.groupSitesByClient ? "Grouped by Client (click for Score Sort)" : "Sorted by Lowest Score (click to Group by Client)"}
              className={`p-1.5 rounded-md border text-[#9ca3af] hover:text-white ${
                prefs.groupSitesByClient
                  ? "border-blue-400/50 bg-blue-500/18 text-blue-300"
                  : "border-pane surface-well"
              }`}
            >
              {prefs.groupSitesByClient ? <FolderTree className="h-3.5 w-3.5" /> : <Layers className="h-3.5 w-3.5" />}
            </button>
          </div>

          <div className="px-2.5 py-1 text-[10.5px] font-mono text-[#8896ad] bg-[#101622] border-b border-pane flex justify-between">
            <span>{prefs.groupSitesByClient ? "CLIENTS / SITES" : "SITES (WORST FIRST)"}</span>
            <span>{filteredSites.length}</span>
          </div>

          <div className="flex-1 overflow-y-auto">
            {prefs.groupSitesByClient
              ? groupedSites.map(([clientName, sites]) => (
                  <div key={clientName}>
                    <div className="px-2.5 py-1 bg-[#182133] border-y border-[#27334a] text-[11px] font-semibold text-[#cbd5e1] flex items-center justify-between">
                      <span className="truncate">{clientName}</span>
                      <span className="font-mono text-[10px] text-[#8896ad]">{sites.length}</span>
                    </div>
                    {sites.map(renderSiteRow)}
                  </div>
                ))
              : filteredSites.map(renderSiteRow)}
          </div>
        </aside>
      )}

      {/* Main Content Area (Full Width + Bottom or Right Inspector) */}
      <div className={`flex-1 min-w-0 flex min-h-0 overflow-hidden ${isBottomInspector ? "flex-col" : "flex-row"}`}>
        <section className="flex-1 min-w-0 flex flex-col surface-canvas min-h-0">
          {siteDetail ? (
            <>
              {/* Clean Single-Line Site Header */}
              <div className="px-3 py-2 border-b border-pane surface-header flex items-center justify-between gap-3 shrink-0">
                <div className="flex items-center gap-2.5 min-w-0">
                  <div className="font-mono text-[15px] font-bold leading-none px-2 py-1 rounded-md border border-pane surface-well flex items-baseline gap-1 shrink-0">
                    <span className={gradeTextClass(siteDetail.site.latest_grade)}>
                      {siteDetail.site.latest_grade ?? "-"}
                    </span>
                    <span className="text-[11.5px] text-[#9ca3af]">{siteDetail.site.latest_score ?? "--"}</span>
                  </div>
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 text-[13px] font-semibold text-[#f3f4f6] truncate">
                      <span className="text-[#8b93a0] font-normal truncate">{siteDetail.site.client_name} /</span>
                      <span className="truncate">{siteDetail.site.name}</span>
                    </div>
                    <div className="flex items-center gap-2 text-[11px] font-mono text-[#7e8796] truncate">
                      {Object.entries(siteDetail.category_scores).map(([cat, score]) => (
                        <span key={cat} className="inline-flex items-center gap-1">
                          <span>{categoryShort(cat)}</span>
                          {score === null ? (
                            <span className="text-[#525866]">N/A</span>
                          ) : (
                            <span className={score < 70 ? "text-red-400" : score < 90 ? "text-amber-300" : "text-[#d1d5db]"}>
                              {score}
                            </span>
                          )}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    onClick={() => downloadSiteExport(siteDetail.site.id, "markdown")}
                    className="flex items-center gap-1.5 rounded-md border border-[#2a2f38] bg-[#1a1d24] hover:bg-[#232730] px-2.5 py-1 text-[12px] text-[#d1d5db] whitespace-nowrap"
                    title="Download IT Glue-ready Markdown documentation"
                  >
                    <Download className="h-3.5 w-3.5" />
                    IT Glue .md
                  </button>
                  <button
                    onClick={() => downloadSiteExport(siteDetail.site.id, "html")}
                    className="flex items-center gap-1.5 rounded-md bg-accent px-2.5 py-1 text-[12px] font-medium text-white whitespace-nowrap"
                    title="Open printable white-label QBR report"
                  >
                    <FileText className="h-3.5 w-3.5" />
                    QBR Report
                  </button>
                  <button
                    onClick={() => onTogglePref("showInspectorPane", !prefs.showInspectorPane)}
                    className={`p-1.5 rounded-md border text-[#9ca3af] hover:text-white ${
                      showInspector
                        ? "border-accent bg-accent-soft text-accent"
                        : "border-[#2a2f38] bg-[#1a1d24] hover:bg-[#232730]"
                    }`}
                    title="Toggle Inspector Panel (Ctrl+\)"
                  >
                    {isBottomInspector ? <PanelBottom className="h-3.5 w-3.5" /> : <PanelRight className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>

              {/* Sub-Tab Bar (Grouped with Color-Coded Domain Dots & Dividers) */}
              <div className="px-2 py-1.5 border-b border-pane bg-[#141a26] flex items-center justify-between gap-2 shrink-0">
                <div className="flex items-center gap-1 overflow-x-auto min-w-0">
                  {(
                    [
                      { id: "findings", label: "Findings", count: siteDetail.findings.length },
                      { id: "drift", label: "Drift", count: timelineDiffs.length },
                      { id: "waivers", label: "Waivers", count: siteDetail.waivers.length },
                      {
                        id: "telemetry",
                        label: "Telemetry",
                        count: siteTelemetry
                          ? siteTelemetry.isp_metrics.length || siteTelemetry.site_metrics.length
                          : undefined,
                        warn: (siteTelemetry?.summary.outage_periods ?? 0) > 0,
                      },
                      {
                        id: "wifi",
                        label: "Wi-Fi",
                        count: wifiOptimizer?.recommendations.length,
                        warn: wifiOptimizer?.recommendations.some((r) => r.severity === "high"),
                      },
                      {
                        id: "clients",
                        label: "Clients",
                        count: siteClients?.clients.length ?? clients.length,
                      },
                      { id: "topology", label: "Topology" },
                      { id: "devices", label: "Devices", count: devices.length },
                      { id: "ports", label: "Ports", count: totalPorts },
                      { id: "networks", label: "VLANs", count: networks.length },
                      { id: "wlans", label: "WLANs", count: wlans.length },
                      { id: "firewall", label: "Firewall", count: fwRules.length },
                      {
                        id: "infra",
                        label: "Infra",
                        count: infraCount,
                        warn: pendingDevices.length > 0,
                      },
                      {
                        id: "protect",
                        label: "Protect",
                        count: protectCameras.length || (protectNvr ? 1 : undefined),
                        warn:
                          protectCameras.some((c) => (c.state || "").toUpperCase() !== "CONNECTED") ||
                          Boolean(protectNvr?.is_recording_disabled),
                      },
                    ] as Array<{ id: SiteSubTab; label: string; count?: number; warn?: boolean }>
                  ).map((t) => {
                    const style = SUBTAB_STYLES[t.id];
                    const isActive = subTab === t.id;
                    return (
                      <div key={t.id} className="inline-flex items-center shrink-0">
                        {style.groupStart && <span className="h-4 w-px bg-[#2f3a52] mx-1" />}
                        <button
                          onClick={() => {
                            setSubTab(t.id);
                            if (t.id !== "findings") setInspected(null);
                          }}
                          className={`shrink-0 px-2 py-1 rounded-md text-[11.5px] font-medium whitespace-nowrap inline-flex items-center gap-1.5 border transition-colors ${
                            isActive
                              ? style.active
                              : "text-[#94a0b4] hover:text-[#f1f5f9] hover:bg-[#1e2638] border-transparent"
                          }`}
                        >
                          <span className={`h-1.5 w-1.5 rounded-full ${style.dot} ${isActive ? "opacity-100" : "opacity-55"}`} />
                          <span>{t.label}</span>
                          {t.count !== undefined && (
                            <span
                              className={`font-mono text-[10.5px] ${
                                t.warn ? "text-amber-300 font-semibold" : "opacity-75"
                              }`}
                            >
                              {t.count}
                            </span>
                          )}
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Dedicated Compact Findings Filter Toolbar (only on Findings tab) */}
              {subTab === "findings" && (
                <div className="px-3 py-1.5 border-b border-[#1d2028] bg-[#101216] flex flex-wrap items-center justify-between gap-2 shrink-0">
                  <div className="flex items-center gap-2">
                    <div className="flex rounded-md border border-[#2a2f38] bg-[#0d0e11] p-0.5 text-[11px]">
                      {(["open", "all", "waived"] as const).map((st) => (
                        <button
                          key={st}
                          onClick={() => setStatusFilter(st)}
                          className={`px-2 py-0.5 rounded capitalize ${
                            statusFilter === st ? "bg-[#232730] text-white" : "text-[#8b93a0] hover:text-white"
                          }`}
                        >
                          {st}
                        </button>
                      ))}
                    </div>
                    <select
                      value={sevFilter}
                      onChange={(e) => setSevFilter(e.target.value)}
                      className="rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2 py-1 text-[11.5px] text-[#d1d5db] focus-accent"
                    >
                      <option value="all">All Severities</option>
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                      <option value="info">Info</option>
                    </select>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-[#7e8796]">
                      {filteredFindings.length} shown
                    </span>
                    <div className="relative">
                      <Search className="h-3 w-3 text-[#6b7280] absolute left-2 top-1/2 -translate-y-1/2" />
                      <input
                        value={itemSearch}
                        onChange={(e) => setItemSearch(e.target.value)}
                        placeholder="Filter rule, title, resource..."
                        className="w-48 rounded-md border border-[#2a2f38] bg-[#0d0e11] pl-6 pr-2 py-1 text-[11.5px] text-[#e4e7ec] placeholder-[#6b7280] focus-accent"
                      />
                    </div>
                  </div>
                </div>
              )}

              {/* Full-Width Dense Data Grid / Interactive Views */}
              <div
                className={
                  subTab === "topology"
                    ? "flex-1 overflow-hidden min-h-0 flex flex-col"
                    : "flex-1 overflow-auto min-h-0"
                }
              >
                {subTab === "telemetry" && (
                  <TelemetryView
                    data={siteTelemetry}
                    loading={telemetryLoading}
                    error={telemetryError}
                    rowPad={rowPad}
                  />
                )}

                {subTab === "wifi" && (
                  <WifiOptimizerView
                    report={wifiOptimizer}
                    loading={wifiLoading}
                    error={wifiError}
                    devices={devices}
                    rowPad={rowPad}
                    selectedKey={inspectedKey}
                    onInspectRecommendation={(rec) =>
                      selectInspectorItem({ kind: "wifi_rec", data: rec })
                    }
                    onInspectDevice={(dev) => selectInspectorItem({ kind: "device", data: dev })}
                  />
                )}

                {subTab === "clients" && (
                  <ClientsView
                    data={siteClients}
                    loading={clientsLoading}
                    error={clientsError}
                    rowPad={rowPad}
                    selectedKey={inspectedKey}
                    onInspectClient={(cli) => selectInspectorItem({ kind: "client", data: cli })}
                  />
                )}

                {subTab === "topology" && (
                  <TopologyView
                    devices={devices}
                    wans={wans}
                    clients={clients}
                    ispMetrics={ispMetrics}
                    selectedKey={inspectedKey}
                    onInspectDevice={(dev) => selectInspectorItem({ kind: "device", data: dev })}
                    onInspectWan={(wan) => selectInspectorItem({ kind: "wan", data: wan })}
                  />
                )}

                {subTab === "ports" && (
                  <PortMatrixView
                    devices={devices}
                    lags={lags}
                    rowPad={rowPad}
                    selectedPortKey={inspectedKey}
                    onInspectPort={(port) => selectInspectorItem({ kind: "port", data: port })}
                    onInspectDevice={(dev) => selectInspectorItem({ kind: "device", data: dev })}
                  />
                )}

                {subTab === "infra" && (
                  <InfraView
                    wans={wans}
                    vpns={vpns}
                    pendingDevices={pendingDevices}
                    aclRules={aclRules}
                    dnsPolicies={dnsPolicies}
                    ispMetrics={ispMetrics}
                    rowPad={rowPad}
                    selectedKey={inspectedKey}
                    onInspectWan={(wan) => selectInspectorItem({ kind: "wan", data: wan })}
                    onInspectVpn={(vpn) => selectInspectorItem({ kind: "vpn", data: vpn })}
                    onInspectPending={(pd) =>
                      selectInspectorItem({ kind: "pending_device", data: pd })
                    }
                    onInspectAcl={(acl) => selectInspectorItem({ kind: "acl_rule", data: acl })}
                    onInspectDns={(dns) => selectInspectorItem({ kind: "dns_policy", data: dns })}
                  />
                )}

                {subTab === "findings" && (
                  <table className="w-full text-left border-collapse">
                    <thead className="sticky top-0 bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796] z-10">
                      <tr>
                        <th className="py-1.5 px-2.5 w-24">Severity</th>
                        <th className="py-1.5 px-2 w-24">Rule</th>
                        <th className="py-1.5 px-2">Finding</th>
                        <th className="py-1.5 px-2 w-52">Resource</th>
                        <th className="py-1.5 px-2 w-16">Pack</th>
                        <th className="py-1.5 px-2.5 w-16 text-right">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1b1e24]">
                      {filteredFindings.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="p-6 text-center text-[#7e8796]">
                            No findings match the current filter.
                          </td>
                        </tr>
                      ) : (
                        filteredFindings.map((f) => {
                          const selected = inspected?.kind === "finding" && inspected.data.id === f.id;
                          return (
                            <tr
                              key={f.id}
                              onClick={() => selectInspectorItem({ kind: "finding", data: f })}
                              className={`cursor-pointer ${
                                selected
                                  ? "bg-accent-soft text-[#f3f4f6]"
                                  : f.status === "waived"
                                  ? "text-[#7e8796] hover:bg-[#15181e]"
                                  : "text-[#d1d5db] hover:bg-[#15181e]"
                              }`}
                            >
                              <td className={`${rowPad} whitespace-nowrap`}>
                                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase">
                                  <span className={`h-2 w-2 rounded-full ${sevDotClass(f.severity)}`} />
                                  <span className={sevTextClass(f.severity)}>{f.severity}</span>
                                </span>
                              </td>
                              <td className={`${rowPad} font-mono text-[12px] text-[#9ca3af] whitespace-nowrap`}>{f.rule_id}</td>
                              <td className={`${rowPad} text-[12.5px] font-medium`}>{f.title}</td>
                              <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] truncate max-w-[220px]`}>
                                {f.resource_name}
                              </td>
                              <td className={`${rowPad} font-mono text-[11px] text-[#7e8796] whitespace-nowrap`}>
                                {categoryShort(f.category)}
                              </td>
                              <td className={`${rowPad} text-right font-mono text-[11px] uppercase whitespace-nowrap`}>
                                {f.status === "waived" ? (
                                  <span className="text-[#7e8796]">waived</span>
                                ) : (
                                  <span className="text-[#d1d5db]">open</span>
                                )}
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                )}

                {subTab === "drift" && (
                  <div className="p-3 space-y-2.5">
                    <div className="rounded-lg border border-[#232730] bg-[#121418] px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <GitCompare className="h-3.5 w-3.5 text-accent shrink-0" />
                        <span className="text-[12px] font-semibold text-[#f3f4f6]">
                          Change Control Timeline
                        </span>
                        <span className="font-mono text-[11px] text-[#7e8796]">
                          ({timelineDiffs.length} change set(s))
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-[#7e8796]">
                        Score-delta attribution &amp; structured before/after audit log
                      </span>
                    </div>

                    {timelineDiffs.length === 0 ? (
                      <div className="rounded-lg border border-[#232730] bg-[#14161a] p-4 text-[12.5px] text-[#8b93a0] flex items-center gap-2">
                        <GitCompare className="h-4 w-4 shrink-0" />
                        No configuration drift recorded yet. Click <strong className="text-[#e4e7ec]">Sync Now</strong> in the top bar or configure a connector schedule to capture snapshot diffs.
                      </div>
                    ) : (
                      timelineDiffs.map((d) => {
                        const diffLabel = `Snapshot #${d.from_snapshot_id} -> #${d.to_snapshot_id}`;
                        const delta = scoreDeltaPill(d.score_before, d.score_after);
                        const actorLabel = d.actor || "system";

                        return (
                          <div key={d.id} className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
                            <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex flex-wrap items-center justify-between gap-2 font-mono text-[11.5px]">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="text-[#e4e7ec] font-semibold">{diffLabel}</span>
                                {delta && (
                                  <span className="inline-flex items-center gap-1.5">
                                    <span className="text-[#d1d5db]">{delta.pairLabel}</span>
                                    <span className={`px-1.5 py-0.5 rounded border text-[10.5px] font-semibold ${delta.pillClass}`}>
                                      {delta.deltaLabel}
                                    </span>
                                  </span>
                                )}
                                <span className="px-1.5 py-0.5 rounded border border-[#2a2f38] bg-[#0d0e11] text-[10.5px] text-[#9ca3af]">
                                  {actorLabel}
                                </span>
                              </div>
                              <div className="flex items-center gap-3 text-[11px]">
                                <span className="text-emerald-400">+{d.added_count}</span>
                                <span className="text-amber-300">~{d.changed_count}</span>
                                <span className="text-red-400">-{d.removed_count}</span>
                                <span className="text-[#7e8796]">{formatTimestamp(d.created_at)}</span>
                              </div>
                            </div>

                            <div className="overflow-x-auto">
                              <table className="w-full text-left border-collapse">
                                <thead className="bg-[#121418] border-b border-[#1d2028] text-[10.5px] uppercase tracking-wider text-[#7e8796]">
                                  <tr>
                                    <th className="py-1 px-2.5 w-24">Change</th>
                                    <th className="py-1 px-2 w-32">Section</th>
                                    <th className="py-1 px-2 w-48">Resource</th>
                                    <th className="py-1 px-2">Before / After Summary</th>
                                    <th className="py-1 px-2.5 w-16 text-right">Inspect</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-[#1b1e24]">
                                  {d.changes_json.map((c, idx) => {
                                    const rowSelected = inspectedKey === `drift:${d.id}:${idx}`;
                                    return (
                                      <tr
                                        key={idx}
                                        onClick={() =>
                                          selectInspectorItem({
                                            kind: "drift",
                                            data: c,
                                            diffLabel,
                                            diff: d,
                                            changeIdx: idx,
                                          })
                                        }
                                        className={`cursor-pointer ${
                                          rowSelected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#16191f]"
                                        }`}
                                      >
                                        <td className={`${rowPad} whitespace-nowrap`}>
                                          <span
                                            className={`inline-block font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border ${
                                              c.change_type === "added"
                                                ? "border-emerald-500/30 text-emerald-400"
                                                : c.change_type === "removed"
                                                ? "border-red-500/30 text-red-400"
                                                : "border-amber-500/30 text-amber-300"
                                            }`}
                                          >
                                            {c.change_type}
                                          </span>
                                        </td>
                                        <td className={`${rowPad} font-mono text-[11px] text-[#7e8796] whitespace-nowrap`}>
                                          {c.section}
                                        </td>
                                        <td className={`${rowPad} text-[12px] font-medium text-[#e4e7ec] whitespace-nowrap`}>
                                          {c.resource_name}
                                        </td>
                                        <td className={`${rowPad} font-mono text-[11px] text-[#9ca3af] truncate max-w-[440px]`}>
                                          {summarizeDriftChange(c)}
                                        </td>
                                        <td className={`${rowPad} text-right font-mono text-[11px] text-accent whitespace-nowrap`}>
                                          Inspect
                                        </td>
                                      </tr>
                                    );
                                  })}
                                </tbody>
                              </table>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                )}

                {subTab === "devices" && (
                  <table className="w-full text-left border-collapse">
                    <thead className="sticky top-0 bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796] z-10">
                      <tr>
                        <th className="py-1.5 px-2.5">Device</th>
                        <th className="py-1.5 px-2">Model</th>
                        <th className="py-1.5 px-2">Type</th>
                        <th className="py-1.5 px-2">IP</th>
                        <th className="py-1.5 px-2">MAC</th>
                        <th className="py-1.5 px-2">Status</th>
                        <th className="py-1.5 px-2">Firmware</th>
                        <th className="py-1.5 px-2">PoE</th>
                        <th className="py-1.5 px-2.5">RF (2.4G / 5G)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1b1e24]">
                      {devices.map((dev) => {
                        const selected = inspected?.kind === "device" && inspected.data.id === dev.id;
                        return (
                          <tr
                            key={dev.id}
                            onClick={() => selectInspectorItem({ kind: "device", data: dev })}
                            className={`cursor-pointer ${selected ? "bg-accent-soft" : "hover:bg-[#15181e]"}`}
                          >
                            <td className={`${rowPad} font-medium text-[#e4e7ec] whitespace-nowrap`}>{dev.name}</td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>{dev.model}</td>
                            <td className={`${rowPad} font-mono text-[11px] uppercase text-[#7e8796]`}>{dev.device_type}</td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>{dev.ip || "-"}</td>
                            <td className={`${rowPad} font-mono text-[11px] text-[#7e8796] whitespace-nowrap`}>{dev.mac || "-"}</td>
                            <td className={`${rowPad} font-mono text-[11px] uppercase`}>
                              <span className={dev.status === "online" ? "text-emerald-400" : "text-red-400"}>
                                {dev.status}
                              </span>
                            </td>
                            <td className={`${rowPad} font-mono text-[11.5px] whitespace-nowrap`}>
                              <span className="text-[#d1d5db]">{dev.firmware_version || "-"}</span>
                              {dev.is_eol && <span className="ml-1.5 text-[10px] text-red-400">EOL</span>}
                              {dev.firmware_upgradable && (
                                <span className="ml-1.5 text-[10px] text-amber-300">
                                  {dev.firmware_available_version
                                    ? `-> ${dev.firmware_available_version}`
                                    : `UPD${dev.firmware_age_days ? ` (${dev.firmware_age_days}d)` : ""}`}
                                </span>
                              )}
                            </td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>
                              {dev.poe_budget_watts ? `${dev.poe_consumed_watts ?? 0}/${dev.poe_budget_watts}W` : "-"}
                            </td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>
                              {dev.device_type === "ap"
                                ? `ch${dev.radio_24_channel ?? "-"}/${dev.radio_24_width ?? "-"}M · ch${dev.radio_5_channel ?? "-"}` +
                                  (dev.tx_retry_pct != null ? ` · ${dev.tx_retry_pct}%` : "")
                                : "-"}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}

                {subTab === "networks" && (
                  <table className="w-full text-left border-collapse">
                    <thead className="sticky top-0 bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796] z-10">
                      <tr>
                        <th className="py-1.5 px-2.5 w-16">VLAN</th>
                        <th className="py-1.5 px-2">Name</th>
                        <th className="py-1.5 px-2">Purpose</th>
                        <th className="py-1.5 px-2">Zone</th>
                        <th className="py-1.5 px-2">Subnet</th>
                        <th className="py-1.5 px-2">L2 Iso</th>
                        <th className="py-1.5 px-2">Net Iso</th>
                        <th className="py-1.5 px-2">mDNS</th>
                        <th className="py-1.5 px-2.5">DHCP DNS</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1b1e24]">
                      {networks.map((n) => (
                        <tr
                          key={n.id}
                          onClick={() => selectInspectorItem({ kind: "network", data: n })}
                          className={`cursor-pointer ${
                            inspected?.kind === "network" && inspected.data.id === n.id ? "bg-accent-soft" : "hover:bg-[#15181e]"
                          }`}
                        >
                          <td className={`${rowPad} font-mono text-[12px] text-[#9ca3af]`}>{n.vlan_id ?? "native"}</td>
                          <td className={`${rowPad} font-medium text-[#e4e7ec]`}>{n.name}</td>
                          <td className={`${rowPad} font-mono text-[11px] uppercase text-[#8b93a0]`}>{n.purpose}</td>
                          <td className={`${rowPad} font-mono text-[11px] text-[#9ca3af]`}>{n.firewall_zone || "-"}</td>
                          <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>{n.subnet || "-"}</td>
                          <td className={`${rowPad} font-mono text-[11px]`}>{n.client_isolation ? "yes" : "no"}</td>
                          <td className={`${rowPad} font-mono text-[11px]`}>{n.network_isolation ? "yes" : "no"}</td>
                          <td className={`${rowPad} font-mono text-[11px]`}>{n.mdns_enabled ? "on" : "off"}</td>
                          <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                            {(n.dhcp_dns_servers || []).join(", ") || "auto"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}

                {subTab === "wlans" && (
                  <table className="w-full text-left border-collapse">
                    <thead className="sticky top-0 bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796] z-10">
                      <tr>
                        <th className="py-1.5 px-2.5">SSID</th>
                        <th className="py-1.5 px-2">Security</th>
                        <th className="py-1.5 px-2">WPA Mode</th>
                        <th className="py-1.5 px-2">Guest</th>
                        <th className="py-1.5 px-2">Client Isolation</th>
                        <th className="py-1.5 px-2.5">State</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1b1e24]">
                      {wlans.map((w) => (
                        <tr
                          key={w.id}
                          onClick={() => selectInspectorItem({ kind: "wlan", data: w })}
                          className={`cursor-pointer ${
                            inspected?.kind === "wlan" && inspected.data.id === w.id ? "bg-accent-soft" : "hover:bg-[#15181e]"
                          }`}
                        >
                          <td className={`${rowPad} font-medium text-[#e4e7ec]`}>{w.name}</td>
                          <td className={`${rowPad} font-mono text-[11.5px] uppercase text-[#9ca3af]`}>{w.security}</td>
                          <td className={`${rowPad} font-mono text-[11.5px] uppercase text-[#9ca3af]`}>{w.wpa_mode}</td>
                          <td className={`${rowPad} font-mono text-[11px]`}>{w.is_guest ? "yes" : "no"}</td>
                          <td className={`${rowPad} font-mono text-[11px]`}>{w.client_isolation ? "yes" : "no"}</td>
                          <td className={`${rowPad} font-mono text-[11px] uppercase`}>
                            <span className={w.enabled ? "text-emerald-400" : "text-[#6b7280]"}>
                              {w.enabled ? "enabled" : "disabled"}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}

                {subTab === "firewall" && (
                  <div>
                    <div className="p-3 border-b border-[#232730] bg-[#121418]">
                      <div className="text-[10.5px] font-mono uppercase text-[#7e8796] mb-2">Site Global Settings</div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
                        {Object.entries(siteSettings).map(([k, v]) => (
                          <div key={k} className="rounded-md border border-[#232730] bg-[#16191f] px-2.5 py-1.5">
                            <div className="text-[10.5px] text-[#7e8796] truncate">{k.replace(/_/g, " ")}</div>
                            <div className="font-mono text-[12px] text-[#e4e7ec] truncate">
                              {Array.isArray(v) ? v.join(", ") || "-" : String(v)}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                    <table className="w-full text-left border-collapse">
                      <thead className="sticky top-0 bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
                        <tr>
                          <th className="py-1.5 px-2.5">Ruleset</th>
                          <th className="py-1.5 px-2">Action</th>
                          <th className="py-1.5 px-2">Name</th>
                          <th className="py-1.5 px-2">Source</th>
                          <th className="py-1.5 px-2">Destination</th>
                          <th className="py-1.5 px-2">Port / Proto</th>
                          <th className="py-1.5 px-2.5">State</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1b1e24]">
                        {fwRules.map((r) => (
                          <tr
                            key={r.id}
                            onClick={() => selectInspectorItem({ kind: "firewall", data: r })}
                            className={`cursor-pointer ${
                              inspected?.kind === "firewall" && inspected.data.id === r.id ? "bg-accent-soft" : "hover:bg-[#15181e]"
                            }`}
                          >
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>{r.ruleset}</td>
                            <td className={`${rowPad} font-mono text-[11px] uppercase`}>
                              <span className={r.action === "accept" ? "text-amber-300" : "text-[#9ca3af]"}>{r.action}</span>
                            </td>
                            <td className={`${rowPad} font-medium text-[#e4e7ec]`}>{r.name}</td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>{r.source}</td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>{r.destination}</td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                              {r.dst_port} / {r.protocol}
                            </td>
                            <td className={`${rowPad} font-mono text-[11px] uppercase`}>{r.enabled ? "on" : "off"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {subTab === "protect" && (
                  <ProtectView
                    siteId={siteDetail.site.id}
                    nvr={protectNvr}
                    cameras={protectCameras}
                    devices={devices}
                    rowPad={rowPad}
                  />
                )}

                {subTab === "waivers" && (
                  <table className="w-full text-left border-collapse">
                    <thead className="sticky top-0 bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796] z-10">
                      <tr>
                        <th className="py-1.5 px-2.5 w-24">Rule</th>
                        <th className="py-1.5 px-2 w-40">Resource ID</th>
                        <th className="py-1.5 px-2">Justification</th>
                        <th className="py-1.5 px-2 w-40">Added By</th>
                        <th className="py-1.5 px-2 w-32">Expires</th>
                        <th className="py-1.5 px-2.5 w-20 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1b1e24]">
                      {siteDetail.waivers.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="p-6 text-center text-[#7e8796]">
                            No active waivers for this site. Select a finding and click Waive to document an exception.
                          </td>
                        </tr>
                      ) : (
                        siteDetail.waivers.map((w) => (
                          <tr key={w.id} className="hover:bg-[#15181e]">
                            <td className={`${rowPad} font-mono text-[12px] text-[#e4e7ec]`}>{w.rule_id}</td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>{w.resource_id}</td>
                            <td className={`${rowPad} text-[#d1d5db]`}>{w.reason}</td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#8b93a0]`}>{w.created_by}</td>
                            <td className={`${rowPad} font-mono text-[11.5px] text-[#8b93a0]`}>
                              {w.expires_at ? new Date(w.expires_at).toLocaleDateString() : "Never"}
                            </td>
                            <td className={`${rowPad} text-right`}>
                              {canEdit && (
                                <button
                                  onClick={() => onDeleteWaiver(w.id)}
                                  disabled={busy}
                                  className="inline-flex items-center gap-1 text-[11.5px] text-red-400 hover:text-red-300"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                  Remove
                                </button>
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                )}
              </div>
            </>
          ) : (
            <div className="flex-1 flex items-center justify-center text-[#7e8796] text-[13px]">
              Select a client site from the sidebar to inspect posture, findings, inventory, and drift.
            </div>
          )}
        </section>

        {/* Content-Matched Bottom (default) or Right Inspector Panel */}
        {showInspector && renderInspectorPanel()}
      </div>
    </div>
  );
}
