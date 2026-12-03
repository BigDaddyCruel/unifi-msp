import { useEffect, useMemo, useState } from "react";
import {
  Check,
  CheckCircle2,
  Clipboard,
  Cpu,
  Pin,
  PinOff,
  Play,
  Plus,
  Power,
  RefreshCw,
  RotateCcw,
  Trash2,
  X,
} from "lucide-react";
import type {
  DeviceRestartResult,
  FirmwareComplianceState,
  FirmwareDeviceRow,
  FirmwareMatrix,
  FirmwareModelRow,
  FirmwareRolloutPlan,
  FirmwareRolloutWave,
  SiteSummary,
  User,
} from "../types";
import { formatTimestamp, formatUptime } from "../utils/networkFormat";

interface Props {
  user: User;
  matrix: FirmwareMatrix | null;
  plans: FirmwareRolloutPlan[];
  sites: SiteSummary[];
  busy: boolean;
  onRefresh: () => Promise<void>;
  onUpsertBaseline: (payload: {
    model: string;
    pinned_version: string;
    notes: string;
  }) => Promise<void>;
  onDeleteBaseline: (baselineId: number) => Promise<void>;
  onCreatePlan: (payload: {
    name: string;
    description?: string;
    model_filter?: string | null;
    target_version?: string | null;
    maintenance_window?: string;
    site_ids?: number[];
    device_keys?: string[];
    wave_count?: number;
    include_current?: boolean;
  }) => Promise<FirmwareRolloutPlan | void>;
  onDeletePlan: (planId: number) => Promise<void>;
  onWaveAction: (
    planId: number,
    waveNumber: number,
    action: "start" | "pause" | "reset",
    notes?: string
  ) => Promise<void>;
  onVerifyWave: (planId: number, waveNumber: number, syncFirst: boolean) => Promise<void>;
  onRestartDevice: (siteId: number, deviceId: string) => Promise<DeviceRestartResult | void>;
}

type SubTab = "matrix" | "devices" | "plans";

const STATE_BADGE: Record<FirmwareComplianceState, { label: string; cls: string }> = {
  current: { label: "CURRENT", cls: "border-[#234d36] bg-[#12261c] text-[#4ade80]" },
  update_available: { label: "UPDATE AVAIL", cls: "border-[#5c4316] bg-[#2a1f0b] text-[#fbbf24]" },
  behind_pin: { label: "BEHIND PIN", cls: "border-[#5c4316] bg-[#2a1f0b] text-[#fbbf24]" },
  ahead_of_pin: { label: "AHEAD OF PIN", cls: "border-[#2a3b52] bg-[#131d2b] text-[#93c5fd]" },
  eol: { label: "EOL", cls: "border-[#5c2020] bg-[#2a1212] text-[#f87171]" },
  offline: { label: "OFFLINE", cls: "border-[#383d47] bg-[#1a1d24] text-[#9ca3af]" },
};

const WAVE_BADGE: Record<string, string> = {
  pending: "border-[#2e3440] bg-[#171a21] text-[#9ca3af]",
  in_progress: "border-[#5c4316] bg-[#2a1f0b] text-[#fbbf24]",
  verified: "border-[#234d36] bg-[#12261c] text-[#4ade80]",
  blocked: "border-[#5c2020] bg-[#2a1212] text-[#f87171]",
  completed: "border-[#234d36] bg-[#12261c] text-[#4ade80]",
  draft: "border-[#2e3440] bg-[#171a21] text-[#9ca3af]",
  paused: "border-[#383d47] bg-[#1a1d24] text-[#9ca3af]",
};

function compactVer(v: string | null | undefined): string {
  if (!v) return "—";
  const m = v.match(/\.v(\d+\.\d+\.\d+(?:\.\d+)?)/i);
  if (m) return `v${m[1]}`;
  return v.length > 22 ? `${v.slice(0, 21)}…` : v;
}

function buildWaveRunbookMarkdown(plan: FirmwareRolloutPlan, wave: FirmwareRolloutWave): string {
  const lines: string[] = [
    `# ${plan.name} — ${wave.name}`,
    `- Maintenance Window: ${plan.maintenance_window || "Unscheduled"}`,
    `- Rollout Order: Edge-inward (APs/Cameras -> Switches -> Gateways)`,
    "",
    "| # | Site | Device | Model | Current | Target | UniFi Path |",
    "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
  ];
  wave.targets.forEach((t, idx) => {
    lines.push(
      `| ${idx + 1} | ${t.client_name} / ${t.site_name} | ${t.device_name} | ${t.model} | ${t.current_version || "—"} | ${t.target_version || "Latest"} | ${t.unifi_path} |`
    );
  });
  return lines.join("\n");
}

export function FirmwareView({
  user,
  matrix,
  plans,
  sites,
  busy,
  onRefresh,
  onUpsertBaseline,
  onDeleteBaseline,
  onCreatePlan,
  onDeletePlan,
  onWaveAction,
  onVerifyWave,
  onRestartDevice,
}: Props) {
  const isAdmin = user.role === "admin";
  const [subTab, setSubTab] = useState<SubTab>("matrix");

  // Device Inventory filters
  const [search, setSearch] = useState("");
  const [siteFilter, setSiteFilter] = useState<string>("all");
  const [typeFilter, setTypeFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [modelFilter, setModelFilter] = useState<string>("all");
  const [devicePage, setDevicePage] = useState<number>(1);
  const DEVICE_PAGE_SIZE = 100;
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());
  const [confirmRestartKey, setConfirmRestartKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Baseline Pin inline editor
  const [pinModel, setPinModel] = useState<string | null>(null);
  const [pinVersion, setPinVersion] = useState("");
  const [pinNotes, setPinNotes] = useState("");

  // Rollout Plan selection & creation form
  const [selectedPlanId, setSelectedPlanId] = useState<number | null>(null);
  const [showNewPlan, setShowNewPlan] = useState(false);
  const [planName, setPlanName] = useState("");
  const [planDesc, setPlanDesc] = useState("");
  const [planModel, setPlanModel] = useState<string>("");
  const [planTargetVersion, setPlanTargetVersion] = useState("");
  const [planWindow, setPlanWindow] = useState("Sun 02:00-04:00 EST");
  const [planWaveCount, setPlanWaveCount] = useState(3);
  const [planIncludeCurrent, setPlanIncludeCurrent] = useState(false);
  const [planDeviceKeys, setPlanDeviceKeys] = useState<string[]>([]);

  const activePlan = useMemo(() => {
    if (!plans.length) return null;
    if (selectedPlanId != null) {
      const found = plans.find((p) => p.id === selectedPlanId);
      if (found) return found;
    }
    return plans[0];
  }, [plans, selectedPlanId]);

  const driftModelSet = useMemo(() => {
    const s = new Set<string>();
    for (const m of matrix?.models ?? []) {
      if (m.has_version_drift) s.add(m.model);
    }
    return s;
  }, [matrix]);

  const filteredDevices = useMemo(() => {
    const list = matrix?.devices ?? [];
    const q = search.trim().toLowerCase();
    return list.filter((d) => {
      if (siteFilter !== "all" && String(d.site_id) !== siteFilter) return false;
      if (typeFilter !== "all" && d.device_type !== typeFilter) return false;
      if (modelFilter !== "all" && d.model !== modelFilter) return false;
      if (statusFilter === "outdated") {
        if (d.compliance_state !== "update_available" && d.compliance_state !== "behind_pin") return false;
      } else if (statusFilter === "drift") {
        if (!driftModelSet.has(d.model)) return false;
      } else if (statusFilter !== "all" && d.compliance_state !== statusFilter) {
        return false;
      }
      if (q) {
        const hay = `${d.name} ${d.model} ${d.site_name} ${d.client_name} ${d.ip} ${d.mac} ${d.firmware_version}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [matrix, search, siteFilter, typeFilter, modelFilter, statusFilter, driftModelSet]);

  useEffect(() => {
    setDevicePage(1);
  }, [search, siteFilter, typeFilter, modelFilter, statusFilter, matrix]);

  const totalDevicePages = Math.max(1, Math.ceil(filteredDevices.length / DEVICE_PAGE_SIZE));
  const safeDevicePage = Math.min(devicePage, totalDevicePages);
  const pagedDevices = useMemo(
    () => filteredDevices.slice((safeDevicePage - 1) * DEVICE_PAGE_SIZE, safeDevicePage * DEVICE_PAGE_SIZE),
    [filteredDevices, safeDevicePage]
  );

  function copyText(key: string, value: string) {
    navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1500);
  }

  function openPinEditor(row: FirmwareModelRow) {
    setPinModel(row.model);
    setPinVersion(row.pinned_version || row.recommended_target_version || row.latest_observed_version || "");
    setPinNotes(row.pinned_notes || "");
  }

  async function handleSavePin(e: React.FormEvent) {
    e.preventDefault();
    if (!pinModel || !pinVersion.trim()) return;
    await onUpsertBaseline({
      model: pinModel,
      pinned_version: pinVersion.trim(),
      notes: pinNotes.trim(),
    });
    setPinModel(null);
  }

  function openPlanBuilderForModel(row: FirmwareModelRow) {
    setPlanName(`${row.model} Firmware Rollout`);
    setPlanDesc(`Staged upgrade for ${row.model} (${row.total_count} device(s) in fleet).`);
    setPlanModel(row.model);
    setPlanTargetVersion(row.pinned_version || row.recommended_target_version || "");
    setPlanDeviceKeys([]);
    setPlanIncludeCurrent(row.upgradable_count === 0);
    setPlanWaveCount(row.total_count >= 3 ? 3 : Math.max(1, row.total_count));
    setShowNewPlan(true);
    setSubTab("plans");
  }

  function openPlanBuilderForSelected() {
    const keys = Array.from(selectedKeys);
    if (!keys.length) return;
    setPlanName(`Targeted Rollout (${keys.length} device${keys.length === 1 ? "" : "s"})`);
    setPlanDesc("Staged firmware rollout for manually selected devices.");
    setPlanModel("");
    setPlanTargetVersion("");
    setPlanDeviceKeys(keys);
    setPlanIncludeCurrent(true);
    setPlanWaveCount(keys.length >= 3 ? 3 : Math.max(1, keys.length));
    setShowNewPlan(true);
    setSubTab("plans");
  }

  async function handleCreatePlanSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!planName.trim()) return;
    const created = await onCreatePlan({
      name: planName.trim(),
      description: planDesc.trim(),
      model_filter: planModel.trim() || null,
      target_version: planTargetVersion.trim() || null,
      maintenance_window: planWindow.trim(),
      device_keys: planDeviceKeys,
      wave_count: planWaveCount,
      include_current: planIncludeCurrent,
    });
    if (created) {
      setSelectedPlanId(created.id);
      setShowNewPlan(false);
      setPlanDeviceKeys([]);
      setSelectedKeys(new Set());
    }
  }

  function toggleDeviceKey(key: string) {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function toggleAllFiltered() {
    const keys = filteredDevices.map((d) => `${d.site_id}:${d.device_id}`);
    const allSelected = keys.length > 0 && keys.every((k) => selectedKeys.has(k));
    if (allSelected) {
      setSelectedKeys((prev) => {
        const next = new Set(prev);
        keys.forEach((k) => next.delete(k));
        return next;
      });
    } else {
      setSelectedKeys((prev) => {
        const next = new Set(prev);
        keys.forEach((k) => next.add(k));
        return next;
      });
    }
  }

  const summary = matrix?.summary;

  return (
    <div className="flex-1 min-w-0 flex flex-col surface-canvas overflow-hidden">
      {/* Header Bar */}
      <div className="shrink-0 border-b border-amber-500/35 bg-gradient-to-r from-amber-500/12 via-[#181f2e] to-[#181f2e] px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <Cpu className="h-4 w-4 text-amber-400" />
          <h1 className="text-[13px] font-semibold text-[#f3f4f6]">Firmware Rollout Matrix &amp; Orchestration</h1>
          <span className="font-mono text-[11px] text-amber-200/80">
            {summary ? `${summary.total_devices} devices · ${summary.total_models} models` : "Loading…"}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center rounded-md border border-pane surface-well p-0.5 text-[11.5px]">
            {(
              [
                ["matrix", `Model Matrix (${matrix?.models.length ?? 0})`],
                ["devices", `All Devices (${matrix?.devices.length ?? 0})`],
                ["plans", `Rollout Plans (${plans.length})`],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setSubTab(id)}
                className={`px-2.5 py-1 rounded text-[11.5px] transition-colors ${
                  subTab === id
                    ? "bg-amber-500/20 text-amber-200 border border-amber-400/45 font-medium"
                    : "text-[#94a0b4] hover:text-[#e4e7ec] border border-transparent"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {isAdmin && (
            <button
              onClick={() => {
                setPlanName("Fleet Firmware Rollout");
                setPlanDesc("Staged Canary -> Pilot -> Production update plan.");
                setPlanModel("");
                setPlanTargetVersion("");
                setPlanDeviceKeys([]);
                setPlanIncludeCurrent(false);
                setPlanWaveCount(3);
                setShowNewPlan(true);
                setSubTab("plans");
              }}
              className="flex items-center gap-1.5 rounded-md bg-amber-600 hover:bg-amber-500 px-2.5 py-1 text-[11.5px] font-medium text-white"
            >
              <Plus className="h-3.5 w-3.5" />
              New Rollout Plan
            </button>
          )}

          <button
            onClick={onRefresh}
            disabled={busy}
            className="flex items-center gap-1.5 rounded-md border border-[#282c34] bg-[#16191f] hover:bg-[#1e222a] px-2.5 py-1 text-[11.5px] text-[#d1d5db] disabled:opacity-50"
          >
            <RefreshCw className="h-3 w-3" />
            Refresh
          </button>
        </div>
      </div>

      {/* KPI Summary Strip */}
      {summary && (
        <div className="shrink-0 grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 border-b border-[#232730] bg-[#101216] divide-x divide-[#232730]">
          <div className="px-3 py-2">
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">Compliance</div>
            <div
              className={`font-mono text-[15px] font-semibold ${
                summary.compliance_pct >= 90
                  ? "text-[#4ade80]"
                  : summary.compliance_pct >= 70
                  ? "text-[#fbbf24]"
                  : "text-[#f87171]"
              }`}
            >
              {summary.compliance_pct}%
            </div>
          </div>
          <div className="px-3 py-2">
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">Up to Date</div>
            <div className="font-mono text-[15px] font-semibold text-[#e4e7ec]">
              {summary.up_to_date_count}
              <span className="text-[11px] font-normal text-[#7e8796]">/{summary.total_devices}</span>
            </div>
          </div>
          <button
            onClick={() => {
              setStatusFilter("update_available");
              setSubTab("devices");
            }}
            className="px-3 py-2 text-left hover:bg-[#16191f]"
          >
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">Updates Avail</div>
            <div
              className={`font-mono text-[15px] font-semibold ${
                summary.upgradable_count > 0 ? "text-[#fbbf24]" : "text-[#e4e7ec]"
              }`}
            >
              {summary.upgradable_count}
            </div>
          </button>
          <button
            onClick={() => {
              setStatusFilter("behind_pin");
              setSubTab("devices");
            }}
            className="px-3 py-2 text-left hover:bg-[#16191f]"
          >
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">Behind Pin</div>
            <div
              className={`font-mono text-[15px] font-semibold ${
                summary.behind_pin_count > 0 ? "text-[#fbbf24]" : "text-[#e4e7ec]"
              }`}
            >
              {summary.behind_pin_count}
            </div>
          </button>
          <button
            onClick={() => {
              setStatusFilter("drift");
              setSubTab("devices");
            }}
            className="px-3 py-2 text-left hover:bg-[#16191f]"
          >
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">Drift Models</div>
            <div
              className={`font-mono text-[15px] font-semibold ${
                summary.drift_model_count > 0 ? "text-accent" : "text-[#e4e7ec]"
              }`}
            >
              {summary.drift_model_count}
            </div>
          </button>
          <button
            onClick={() => {
              setStatusFilter("eol");
              setSubTab("devices");
            }}
            className="px-3 py-2 text-left hover:bg-[#16191f]"
          >
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">EOL Hardware</div>
            <div
              className={`font-mono text-[15px] font-semibold ${
                summary.eol_count > 0 ? "text-[#f87171]" : "text-[#e4e7ec]"
              }`}
            >
              {summary.eol_count}
            </div>
          </button>
          <button
            onClick={() => {
              setStatusFilter("offline");
              setSubTab("devices");
            }}
            className="px-3 py-2 text-left hover:bg-[#16191f]"
          >
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">Offline</div>
            <div
              className={`font-mono text-[15px] font-semibold ${
                summary.offline_count > 0 ? "text-[#9ca3af]" : "text-[#e4e7ec]"
              }`}
            >
              {summary.offline_count}
            </div>
          </button>
        </div>
      )}

      {/* SUB-TAB 1: MODEL MATRIX */}
      {subTab === "matrix" && (
        <div className="flex-1 overflow-auto p-3 space-y-3">
          {pinModel && isAdmin && (
            <form
              onSubmit={handleSavePin}
              className="rounded-lg border border-accent bg-[#14171e] p-3 flex flex-wrap items-end gap-3"
            >
              <div>
                <div className="text-[11px] text-[#8b93a0] mb-1">MSP Golden Firmware Pin — Model</div>
                <div className="font-mono text-[12.5px] font-semibold text-[#f3f4f6] py-1">{pinModel}</div>
              </div>
              <div className="flex-1 min-w-[160px]">
                <label className="block text-[11px] text-[#8b93a0] mb-1">Approved Version</label>
                <input
                  value={pinVersion}
                  onChange={(e) => setPinVersion(e.target.value)}
                  placeholder="e.g. 6.6.77"
                  required
                  className="w-full rounded-md border border-[#2e3440] bg-[#0f1115] px-2.5 py-1.5 font-mono text-[12px] text-[#e4e7ec]"
                />
              </div>
              <div className="flex-[2] min-w-[200px]">
                <label className="block text-[11px] text-[#8b93a0] mb-1">Approval Notes</label>
                <input
                  value={pinNotes}
                  onChange={(e) => setPinNotes(e.target.value)}
                  placeholder="Soak-tested in lab; approved for production"
                  className="w-full rounded-md border border-[#2e3440] bg-[#0f1115] px-2.5 py-1.5 text-[12px] text-[#e4e7ec]"
                />
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-md bg-accent px-3 py-1.5 text-[12px] font-medium text-white disabled:opacity-50"
                >
                  Save Pin
                </button>
                <button
                  type="button"
                  onClick={() => setPinModel(null)}
                  className="rounded-md border border-[#2e3440] bg-[#16191f] px-2.5 py-1.5 text-[12px] text-[#9ca3af] hover:text-white"
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          <div className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-b border-[#232730] bg-[#15181e] text-[10.5px] uppercase tracking-wider text-[#7e8796]">
                  <th className="px-3 py-2">Model</th>
                  <th className="px-3 py-2">Type</th>
                  <th className="px-3 py-2 text-right">Count</th>
                  <th className="px-3 py-2">Deployed Versions</th>
                  <th className="px-3 py-2">Target / Pin</th>
                  <th className="px-3 py-2 text-right">Pending</th>
                  <th className="px-3 py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1d2028]">
                {(matrix?.models ?? []).map((row) => (
                  <tr key={row.model} className="hover:bg-[#171a21]">
                    <td className="px-3 py-2">
                      <button
                        onClick={() => {
                          setModelFilter(row.model);
                          setStatusFilter("all");
                          setSubTab("devices");
                        }}
                        className="font-mono font-medium text-[#f3f4f6] hover:text-accent text-left"
                      >
                        {row.model}
                      </button>
                      {row.has_version_drift && (
                        <span className="ml-2 inline-block rounded border border-[#2a3b52] bg-[#131d2b] px-1.5 py-0.5 font-mono text-[10px] text-[#93c5fd]">
                          DRIFT
                        </span>
                      )}
                      {row.eol_count > 0 && (
                        <span className="ml-1.5 inline-block rounded border border-[#5c2020] bg-[#2a1212] px-1.5 py-0.5 font-mono text-[10px] text-[#f87171]">
                          {row.eol_count} EOL
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] uppercase text-[#8b93a0]">{row.device_type}</td>
                    <td className="px-3 py-2 font-mono text-right text-[#e4e7ec]">{row.total_count}</td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap gap-1.5">
                        {row.versions.map((b) => (
                          <span
                            key={b.version}
                            title={`${b.version} — Sites: ${b.site_names.join(", ")}`}
                            className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#0f1115] px-1.5 py-0.5 font-mono text-[11px] text-[#d1d5db]"
                          >
                            <span>{compactVer(b.version)}</span>
                            <span className="text-[#7e8796]">×{b.count}</span>
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-2">
                      {row.pinned_version ? (
                        <div>
                          <div className="inline-flex items-center gap-1 font-mono text-[11.5px] text-accent">
                            <Pin className="h-3 w-3" />
                            <span>{compactVer(row.pinned_version)}</span>
                          </div>
                          {row.pinned_notes && (
                            <div className="text-[10.5px] text-[#7e8796] truncate max-w-[180px]" title={row.pinned_notes}>
                              {row.pinned_notes}
                            </div>
                          )}
                        </div>
                      ) : (
                        <span className="font-mono text-[11.5px] text-[#8b93a0]" title={row.recommended_target_version || ""}>
                          {compactVer(row.recommended_target_version)}
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 font-mono text-right">
                      {row.upgradable_count > 0 ? (
                        <span className="text-[#fbbf24] font-semibold">{row.upgradable_count}</span>
                      ) : (
                        <span className="text-[#4ade80]">0</span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {isAdmin && (
                          <>
                            <button
                              onClick={() => openPinEditor(row)}
                              className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#16191f] hover:bg-[#1e222a] px-2 py-1 text-[11px] text-[#d1d5db]"
                              title="Pin MSP approved firmware baseline for this model"
                            >
                              <Pin className="h-3 w-3" />
                              {row.pinned_version ? "Edit Pin" : "Pin"}
                            </button>
                            {row.baseline_id != null && (
                              <button
                                onClick={() => onDeleteBaseline(row.baseline_id!)}
                                disabled={busy}
                                className="inline-flex items-center rounded border border-[#282c34] bg-[#16191f] hover:bg-[#2a1212] hover:text-[#f87171] p-1 text-[#8b93a0]"
                                title="Clear pinned firmware baseline"
                              >
                                <PinOff className="h-3 w-3" />
                              </button>
                            )}
                            <button
                              onClick={() => openPlanBuilderForModel(row)}
                              className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#16191f] hover:border-accent hover:text-white px-2 py-1 text-[11px] text-[#d1d5db]"
                            >
                              <Play className="h-3 w-3 text-accent" />
                              Plan Rollout
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
                {(matrix?.models.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={7} className="px-4 py-8 text-center text-[#7e8796]">
                      No devices discovered yet. Sync a connector to populate the firmware matrix.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="rounded-lg border border-[#232730] bg-[#111318] px-3 py-2 text-[11.5px] text-[#8b93a0]">
            <strong className="text-[#d1d5db]">Official API Note:</strong> Firmware versions, available updates, and EOL flags are ingested via official{" "}
            <code className="font-mono text-[#e4e7ec]">api.ui.com</code> Site Manager + Network Integration v11 APIs. Remote device{" "}
            <code className="font-mono text-[#e4e7ec]">RESTART</code> is executed via official{" "}
            <code className="font-mono text-[#e4e7ec]">POST /devices/&#123;id&#125;/actions</code>; firmware image installation is triggered from UniFi Site Manager using each wave&apos;s runbook and verified automatically via NetPosture sync.
          </div>
        </div>
      )}

      {/* SUB-TAB 2: ALL DEVICES */}
      {subTab === "devices" && (
        <div className="flex-1 flex flex-col min-h-0 overflow-hidden">
          <div className="shrink-0 border-b border-[#232730] bg-[#111318] px-3 py-2 flex flex-wrap items-center gap-2">
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter device, model, site, IP, MAC, version…"
              className="w-64 rounded-md border border-[#282c34] bg-[#0f1115] px-2.5 py-1 text-[12px] text-[#e4e7ec] placeholder-[#6b7280]"
            />
            <select
              value={siteFilter}
              onChange={(e) => setSiteFilter(e.target.value)}
              className="rounded-md border border-[#282c34] bg-[#0f1115] px-2 py-1 text-[12px] text-[#d1d5db]"
            >
              <option value="all">All Sites</option>
              {sites.map((s) => (
                <option key={s.id} value={String(s.id)}>
                  {s.client_name} / {s.name}
                </option>
              ))}
            </select>
            <select
              value={modelFilter}
              onChange={(e) => setModelFilter(e.target.value)}
              className="rounded-md border border-[#282c34] bg-[#0f1115] px-2 py-1 text-[12px] text-[#d1d5db]"
            >
              <option value="all">All Models</option>
              {(matrix?.models ?? []).map((m) => (
                <option key={m.model} value={m.model}>
                  {m.model} ({m.total_count})
                </option>
              ))}
            </select>
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="rounded-md border border-[#282c34] bg-[#0f1115] px-2 py-1 text-[12px] text-[#d1d5db]"
            >
              <option value="all">All Types</option>
              <option value="gateway">Gateway</option>
              <option value="switch">Switch</option>
              <option value="ap">AP</option>
              <option value="camera">Camera</option>
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="rounded-md border border-[#282c34] bg-[#0f1115] px-2 py-1 text-[12px] text-[#d1d5db]"
            >
              <option value="all">All States</option>
              <option value="outdated">Needs Update (Avail + Behind Pin)</option>
              <option value="update_available">Update Available</option>
              <option value="behind_pin">Behind MSP Pin</option>
              <option value="drift">In Drift Model</option>
              <option value="eol">EOL</option>
              <option value="offline">Offline</option>
              <option value="current">Current</option>
            </select>

            {(siteFilter !== "all" || typeFilter !== "all" || statusFilter !== "all" || modelFilter !== "all" || search) && (
              <button
                onClick={() => {
                  setSearch("");
                  setSiteFilter("all");
                  setTypeFilter("all");
                  setStatusFilter("all");
                  setModelFilter("all");
                }}
                className="text-[11.5px] text-[#8b93a0] hover:text-white px-1.5"
              >
                Reset
              </button>
            )}

            <div className="ml-auto flex items-center gap-2">
              <span className="font-mono text-[11px] text-[#7e8796]">{filteredDevices.length} shown</span>
              {isAdmin && selectedKeys.size > 0 && (
                <button
                  onClick={openPlanBuilderForSelected}
                  className="flex items-center gap-1.5 rounded-md bg-accent px-2.5 py-1 text-[11.5px] font-medium text-white"
                >
                  <Plus className="h-3 w-3" />
                  Stage Selected ({selectedKeys.size})
                </button>
              )}
            </div>
          </div>

          <div className="flex-1 overflow-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead className="sticky top-0 z-10 bg-[#15181e] border-b border-[#232730]">
                <tr className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">
                  {isAdmin && (
                    <th className="px-3 py-2 w-8">
                      <input
                        type="checkbox"
                        checked={
                          filteredDevices.length > 0 &&
                          filteredDevices.every((d) => selectedKeys.has(`${d.site_id}:${d.device_id}`))
                        }
                        onChange={toggleAllFiltered}
                        className="accent-[var(--accent)]"
                      />
                    </th>
                  )}
                  <th className="px-3 py-2">Site</th>
                  <th className="px-3 py-2">Device</th>
                  <th className="px-3 py-2">Model</th>
                  <th className="px-3 py-2">Current FW</th>
                  <th className="px-3 py-2">Target / Pin</th>
                  <th className="px-3 py-2">State</th>
                  <th className="px-3 py-2">Uptime</th>
                  <th className="px-3 py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1d2028]">
                {pagedDevices.map((d: FirmwareDeviceRow) => {
                  const key = `${d.site_id}:${d.device_id}`;
                  const badge = STATE_BADGE[d.compliance_state] ?? STATE_BADGE.current;
                  const targetDisplay = d.pinned_version || d.firmware_available_version;
                  return (
                    <tr key={key} className="hover:bg-[#16191f]">
                      {isAdmin && (
                        <td className="px-3 py-1.5">
                          <input
                            type="checkbox"
                            checked={selectedKeys.has(key)}
                            onChange={() => toggleDeviceKey(key)}
                            className="accent-[var(--accent)]"
                          />
                        </td>
                      )}
                      <td className="px-3 py-1.5">
                        <div className="text-[#e4e7ec]">{d.site_name}</div>
                        <div className="text-[10.5px] text-[#7e8796]">{d.client_name}</div>
                      </td>
                      <td className="px-3 py-1.5">
                        <div className="font-medium text-[#f3f4f6]">{d.name}</div>
                        <div className="font-mono text-[10.5px] text-[#7e8796]">
                          {d.ip || "—"} {d.mac ? `· ${d.mac}` : ""}
                        </div>
                      </td>
                      <td className="px-3 py-1.5">
                        <span className="font-mono text-[#d1d5db]">{d.model}</span>
                        <span className="ml-1.5 font-mono text-[10px] uppercase text-[#7e8796]">{d.device_type}</span>
                      </td>
                      <td className="px-3 py-1.5 font-mono text-[#e4e7ec]" title={d.firmware_version}>
                        {compactVer(d.firmware_version)}
                      </td>
                      <td className="px-3 py-1.5 font-mono text-[#9ca3af]" title={targetDisplay || ""}>
                        {d.pinned_version ? (
                          <span className="text-accent">pin {compactVer(d.pinned_version)}</span>
                        ) : d.firmware_available_version ? (
                          <span className="text-[#fbbf24]">{compactVer(d.firmware_available_version)}</span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="px-3 py-1.5">
                        <span className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] ${badge.cls}`}>
                          {badge.label}
                        </span>
                      </td>
                      <td className="px-3 py-1.5 font-mono text-[11px] text-[#8b93a0]">
                        {formatUptime(d.uptime_sec)}
                      </td>
                      <td className="px-3 py-1.5 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => copyText(`path-${key}`, d.unifi_path)}
                            className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#16191f] hover:bg-[#1e222a] px-2 py-1 text-[11px] text-[#d1d5db]"
                            title={d.unifi_path}
                          >
                            {copiedKey === `path-${key}` ? (
                              <Check className="h-3 w-3 text-[#4ade80]" />
                            ) : (
                              <Clipboard className="h-3 w-3" />
                            )}
                            Path
                          </button>

                          {isAdmin && d.device_type !== "camera" && (
                            confirmRestartKey === key ? (
                              <div className="inline-flex items-center gap-1">
                                <button
                                  onClick={async () => {
                                    setConfirmRestartKey(null);
                                    await onRestartDevice(d.site_id, d.device_id);
                                  }}
                                  disabled={busy}
                                  className="rounded border border-[#5c2020] bg-[#2a1212] px-2 py-1 text-[11px] font-medium text-[#f87171] hover:bg-[#3a1818]"
                                >
                                  Confirm Reboot
                                </button>
                                <button
                                  onClick={() => setConfirmRestartKey(null)}
                                  className="rounded border border-[#282c34] bg-[#16191f] p-1 text-[#9ca3af] hover:text-white"
                                >
                                  <X className="h-3 w-3" />
                                </button>
                              </div>
                            ) : (
                              <button
                                onClick={() => setConfirmRestartKey(key)}
                                disabled={busy || d.status === "offline"}
                                className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#16191f] hover:border-[#5c4316] hover:text-[#fbbf24] px-2 py-1 text-[11px] text-[#9ca3af] disabled:opacity-40"
                                title="Send official api.ui.com RESTART action to this device"
                              >
                                <Power className="h-3 w-3" />
                                Restart
                              </button>
                            )
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {filteredDevices.length === 0 && (
                  <tr>
                    <td colSpan={isAdmin ? 9 : 8} className="px-4 py-8 text-center text-[#7e8796]">
                      No devices match the active filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {totalDevicePages > 1 && (
            <div className="shrink-0 border-t border-[#232730] bg-[#111318] px-3 py-1.5 flex items-center justify-between font-mono text-[11px] text-[#8b93a0]">
              <span>
                Showing {(safeDevicePage - 1) * DEVICE_PAGE_SIZE + 1}–
                {Math.min(safeDevicePage * DEVICE_PAGE_SIZE, filteredDevices.length)} of {filteredDevices.length} devices
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={safeDevicePage <= 1}
                  onClick={() => setDevicePage((p) => Math.max(1, p - 1))}
                  className="rounded border border-[#2a2f38] bg-[#15181e] px-2 py-0.5 text-[#d1d5db] disabled:opacity-40"
                >
                  Prev
                </button>
                <span>
                  Page {safeDevicePage} / {totalDevicePages}
                </span>
                <button
                  type="button"
                  disabled={safeDevicePage >= totalDevicePages}
                  onClick={() => setDevicePage((p) => Math.min(totalDevicePages, p + 1))}
                  className="rounded border border-[#2a2f38] bg-[#15181e] px-2 py-0.5 text-[#d1d5db] disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* SUB-TAB 3: STAGED ROLLOUT PLANS */}
      {subTab === "plans" && (
        <div className="flex-1 flex min-h-0 overflow-hidden">
          {/* Left Plan List */}
          <div className="w-[290px] shrink-0 border-r border-[#232730] bg-[#101216] flex flex-col overflow-hidden">
            <div className="px-3 py-2 border-b border-[#232730] flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[#8b93a0]">
                Staged Plans ({plans.length})
              </span>
              {isAdmin && (
                <button
                  onClick={() => setShowNewPlan((v) => !v)}
                  className="text-[11px] text-accent hover:underline"
                >
                  {showNewPlan ? "Close Form" : "+ New"}
                </button>
              )}
            </div>
            <div className="flex-1 overflow-auto divide-y divide-[#1b1f27]">
              {plans.map((p) => {
                const selected = activePlan?.id === p.id && !showNewPlan;
                return (
                  <button
                    key={p.id}
                    onClick={() => {
                      setShowNewPlan(false);
                      setSelectedPlanId(p.id);
                    }}
                    className={`w-full text-left px-3 py-2.5 ${
                      selected ? "bg-[#191d24] border-l-2 border-l-[var(--accent)]" : "hover:bg-[#14171e]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12px] font-medium text-[#f3f4f6] truncate">{p.name}</span>
                      <span
                        className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9.5px] uppercase ${
                          WAVE_BADGE[p.status] ?? WAVE_BADGE.draft
                        }`}
                      >
                        {p.status}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between font-mono text-[10.5px] text-[#7e8796]">
                      <span>
                        {p.verified_targets}/{p.total_targets} verified · {p.waves.length} wave(s)
                      </span>
                      {p.target_version && <span>-&gt; {compactVer(p.target_version)}</span>}
                    </div>
                    {p.maintenance_window && (
                      <div className="mt-0.5 text-[10.5px] text-[#6b7280] truncate">{p.maintenance_window}</div>
                    )}
                  </button>
                );
              })}
              {plans.length === 0 && (
                <div className="p-4 text-[12px] text-[#7e8796]">
                  No rollout plans yet. Create a staged Canary -&gt; Pilot -&gt; Production plan to track fleet firmware updates.
                </div>
              )}
            </div>
          </div>

          {/* Right Detail / New Plan Form */}
          <div className="flex-1 min-w-0 overflow-auto p-4 space-y-4">
            {showNewPlan && isAdmin ? (
              <form
                onSubmit={handleCreatePlanSubmit}
                className="max-w-2xl rounded-lg border border-[#282c34] bg-[#121418] p-4 space-y-3"
              >
                <div className="flex items-center justify-between border-b border-[#232730] pb-2.5">
                  <h2 className="text-[13px] font-semibold text-[#f3f4f6]">Create Staged Firmware Rollout Plan</h2>
                  <button
                    type="button"
                    onClick={() => setShowNewPlan(false)}
                    className="text-[#8b93a0] hover:text-white"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                {planDeviceKeys.length > 0 && (
                  <div className="rounded border border-accent bg-accent-soft px-3 py-1.5 text-[11.5px] text-[#e4e7ec] flex items-center justify-between">
                    <span className="font-mono">Targeting {planDeviceKeys.length} explicitly selected device(s).</span>
                    <button
                      type="button"
                      onClick={() => setPlanDeviceKeys([])}
                      className="text-[11px] underline text-[#d1d5db]"
                    >
                      Clear selection
                    </button>
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] text-[#8b93a0] mb-1">Plan Name</label>
                    <input
                      value={planName}
                      onChange={(e) => setPlanName(e.target.value)}
                      required
                      className="w-full rounded-md border border-[#2e3440] bg-[#0f1115] px-2.5 py-1.5 text-[12px] text-[#e4e7ec]"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-[#8b93a0] mb-1">Maintenance Window</label>
                    <input
                      value={planWindow}
                      onChange={(e) => setPlanWindow(e.target.value)}
                      placeholder="Sun 02:00-04:00 EST"
                      className="w-full rounded-md border border-[#2e3440] bg-[#0f1115] px-2.5 py-1.5 font-mono text-[12px] text-[#e4e7ec]"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-[#8b93a0] mb-1">Model Filter (optional)</label>
                    <select
                      value={planModel}
                      onChange={(e) => setPlanModel(e.target.value)}
                      disabled={planDeviceKeys.length > 0}
                      className="w-full rounded-md border border-[#2e3440] bg-[#0f1115] px-2.5 py-1.5 text-[12px] text-[#e4e7ec] disabled:opacity-50"
                    >
                      <option value="">All Models</option>
                      {(matrix?.models ?? []).map((m) => (
                        <option key={m.model} value={m.model}>
                          {m.model} ({m.total_count})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[11px] text-[#8b93a0] mb-1">Target Version (optional)</label>
                    <input
                      value={planTargetVersion}
                      onChange={(e) => setPlanTargetVersion(e.target.value)}
                      placeholder="Auto (MSP pin or available version)"
                      className="w-full rounded-md border border-[#2e3440] bg-[#0f1115] px-2.5 py-1.5 font-mono text-[12px] text-[#e4e7ec]"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-[#8b93a0] mb-1">Staged Wave Count (1–5)</label>
                    <select
                      value={planWaveCount}
                      onChange={(e) => setPlanWaveCount(Number(e.target.value))}
                      className="w-full rounded-md border border-[#2e3440] bg-[#0f1115] px-2.5 py-1.5 font-mono text-[12px] text-[#e4e7ec]"
                    >
                      {[1, 2, 3, 4, 5].map((n) => (
                        <option key={n} value={n}>
                          {n} Wave{n === 1 ? "" : "s"} {n === 3 ? "(Canary / Pilot / Prod)" : ""}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="flex items-end pb-1.5">
                    <label className="inline-flex items-center gap-2 text-[12px] text-[#d1d5db] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={planIncludeCurrent}
                        onChange={(e) => setPlanIncludeCurrent(e.target.checked)}
                        className="accent-[var(--accent)]"
                      />
                      Include already up-to-date devices
                    </label>
                  </div>
                </div>

                <div>
                  <label className="block text-[11px] text-[#8b93a0] mb-1">Description / Change Ticket Notes</label>
                  <textarea
                    rows={2}
                    value={planDesc}
                    onChange={(e) => setPlanDesc(e.target.value)}
                    className="w-full rounded-md border border-[#2e3440] bg-[#0f1115] px-2.5 py-1.5 text-[12px] text-[#e4e7ec]"
                  />
                </div>

                <div className="flex items-center justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => setShowNewPlan(false)}
                    className="rounded-md border border-[#2e3440] bg-[#16191f] px-3 py-1.5 text-[12px] text-[#9ca3af] hover:text-white"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={busy}
                    className="rounded-md bg-accent px-3.5 py-1.5 text-[12px] font-medium text-white disabled:opacity-50"
                  >
                    Generate Staged Waves
                  </button>
                </div>
              </form>
            ) : activePlan ? (
              <>
                <div className="rounded-lg border border-[#232730] bg-[#121418] p-3.5 flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-[14px] font-semibold text-[#f3f4f6]">{activePlan.name}</h2>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                          WAVE_BADGE[activePlan.status] ?? WAVE_BADGE.draft
                        }`}
                      >
                        {activePlan.status}
                      </span>
                    </div>
                    {activePlan.description && (
                      <p className="mt-1 text-[12px] text-[#9ca3af]">{activePlan.description}</p>
                    )}
                    <div className="mt-2 flex flex-wrap items-center gap-3 font-mono text-[11px] text-[#7e8796]">
                      <span>
                        Progress: <strong className="text-[#e4e7ec]">{activePlan.verified_targets}/{activePlan.total_targets}</strong>
                      </span>
                      {activePlan.maintenance_window && <span>Window: {activePlan.maintenance_window}</span>}
                      {activePlan.model_filter && <span>Model: {activePlan.model_filter}</span>}
                      {activePlan.target_version && <span>Target: {activePlan.target_version}</span>}
                      <span>Created: {formatTimestamp(activePlan.created_at)}</span>
                    </div>
                  </div>
                  {isAdmin && (
                    <button
                      onClick={() => onDeletePlan(activePlan.id)}
                      disabled={busy}
                      className="inline-flex items-center gap-1 rounded border border-[#3a2020] bg-[#1c1212] hover:bg-[#2a1212] px-2.5 py-1 text-[11.5px] text-[#f87171]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Delete Plan
                    </button>
                  )}
                </div>

                {/* Waves */}
                <div className="space-y-3">
                  {activePlan.waves.map((w) => (
                    <div key={w.wave_number} className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
                      <div className="border-b border-[#232730] bg-[#15181e] px-3.5 py-2 flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[12px] font-semibold text-[#f3f4f6]">{w.name}</span>
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                              WAVE_BADGE[w.status] ?? WAVE_BADGE.pending
                            }`}
                          >
                            {w.status}
                          </span>
                          <span className="font-mono text-[11px] text-[#7e8796]">
                            {w.targets.filter((t) => t.verified).length}/{w.targets.length} verified
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            onClick={() =>
                              copyText(`runbook-${activePlan.id}-${w.wave_number}`, buildWaveRunbookMarkdown(activePlan, w))
                            }
                            className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#16191f] hover:bg-[#1e222a] px-2 py-1 text-[11px] text-[#d1d5db]"
                          >
                            {copiedKey === `runbook-${activePlan.id}-${w.wave_number}` ? (
                              <Check className="h-3 w-3 text-[#4ade80]" />
                            ) : (
                              <Clipboard className="h-3 w-3" />
                            )}
                            Copy Runbook
                          </button>

                          {isAdmin && (
                            <>
                              {w.status === "pending" && (
                                <button
                                  onClick={() => onWaveAction(activePlan.id, w.wave_number, "start")}
                                  disabled={busy}
                                  className="inline-flex items-center gap-1 rounded bg-accent px-2.5 py-1 text-[11px] font-medium text-white disabled:opacity-50"
                                >
                                  <Play className="h-3 w-3" />
                                  Start Wave
                                </button>
                              )}
                              <button
                                onClick={() => onVerifyWave(activePlan.id, w.wave_number, true)}
                                disabled={busy}
                                className="inline-flex items-center gap-1 rounded border border-[#234d36] bg-[#12261c] hover:bg-[#183526] px-2.5 py-1 text-[11px] font-medium text-[#4ade80] disabled:opacity-50"
                                title="Sync connectors for this wave's sites from api.ui.com, then verify firmware versions"
                              >
                                <CheckCircle2 className="h-3 w-3" />
                                Sync &amp; Verify
                              </button>
                              <button
                                onClick={() => onVerifyWave(activePlan.id, w.wave_number, false)}
                                disabled={busy}
                                className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#16191f] hover:bg-[#1e222a] px-2 py-1 text-[11px] text-[#d1d5db] disabled:opacity-50"
                                title="Check against latest already-synced snapshots"
                              >
                                Verify Local
                              </button>
                              {w.status !== "pending" && (
                                <button
                                  onClick={() => onWaveAction(activePlan.id, w.wave_number, "reset")}
                                  disabled={busy}
                                  className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#16191f] hover:bg-[#1e222a] px-2 py-1 text-[11px] text-[#9ca3af]"
                                  title="Reset wave status to pending"
                                >
                                  <RotateCcw className="h-3 w-3" />
                                </button>
                              )}
                            </>
                          )}
                        </div>
                      </div>

                      <table className="w-full text-left border-collapse text-[12px]">
                        <thead>
                          <tr className="border-b border-[#1f232c] bg-[#111318] text-[10px] uppercase tracking-wider text-[#7e8796]">
                            <th className="px-3 py-1.5 w-8">#</th>
                            <th className="px-3 py-1.5">Site</th>
                            <th className="px-3 py-1.5">Device</th>
                            <th className="px-3 py-1.5">Model / Tier</th>
                            <th className="px-3 py-1.5">Start -&gt; Target</th>
                            <th className="px-3 py-1.5">Live FW</th>
                            <th className="px-3 py-1.5 text-right">Status</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#1b1f27]">
                          {w.targets.map((t, idx) => (
                            <tr key={`${t.site_id}:${t.device_id}`} className="hover:bg-[#16191f]">
                              <td className="px-3 py-1.5 font-mono text-[11px] text-[#6b7280]">{idx + 1}</td>
                              <td className="px-3 py-1.5">
                                <span className="text-[#e4e7ec]">{t.site_name}</span>
                                <span className="ml-1.5 text-[10.5px] text-[#7e8796]">{t.client_name}</span>
                              </td>
                              <td className="px-3 py-1.5 font-medium text-[#f3f4f6]">{t.device_name}</td>
                              <td className="px-3 py-1.5 font-mono text-[11px] text-[#9ca3af]">
                                {t.model} · <span className="uppercase">{t.device_type}</span>
                              </td>
                              <td className="px-3 py-1.5 font-mono text-[11px] text-[#9ca3af]">
                                {compactVer(t.start_version)} -&gt;{" "}
                                <span className="text-[#e4e7ec]">{compactVer(t.target_version) === "—" ? "Latest" : compactVer(t.target_version)}</span>
                              </td>
                              <td className="px-3 py-1.5 font-mono text-[11.5px] text-[#e4e7ec]">
                                {compactVer(t.current_version)}
                              </td>
                              <td className="px-3 py-1.5 text-right">
                                <span
                                  className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                                    t.verified
                                      ? "border-[#234d36] bg-[#12261c] text-[#4ade80]"
                                      : t.status === "offline"
                                      ? "border-[#5c2020] bg-[#2a1212] text-[#f87171]"
                                      : "border-[#2e3440] bg-[#171a21] text-[#9ca3af]"
                                  }`}
                                >
                                  {t.verified ? "VERIFIED" : t.status}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <div className="rounded-lg border border-[#232730] bg-[#121418] p-8 text-center text-[12.5px] text-[#7e8796]">
                Select a rollout plan on the left or click <strong className="text-[#e4e7ec]">New Rollout Plan</strong> to generate Canary -&gt; Pilot -&gt; Production waves.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
