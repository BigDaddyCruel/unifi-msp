import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Command,
  Cpu,
  Layers,
  LogOut,
  PanelLeft,
  RefreshCw,
  Server,
  Settings,
  Shield,
  Sliders,
  Webhook,
  X,
} from "lucide-react";
import {
  applyChangeJob,
  assignClientPolicy,
  cancelConnectorSync,
  createConnector,
  createFirmwarePlan,
  createPolicy,
  createTemplate,
  createWaiver,
  createWebhook,
  deleteConnector,
  deleteFirmwareBaseline,
  deleteFirmwarePlan,
  deleteTemplate,
  deleteWaiver,
  deleteWebhook,
  downloadSiteExport,
  fetchChangeJobs,
  fetchClients,
  fetchConnectorSyncStatuses,
  fetchConnectors,
  fetchFirmwareMatrix,
  fetchFirmwarePlans,
  fetchFleetSummary,
  fetchMe,
  fetchPolicies,
  fetchRules,
  fetchSiteDetail,
  fetchTemplates,
  fetchWebhooks,
  getStoredToken,
  login,
  previewTemplatePush,
  restartSiteDevice,
  rollbackChangeJob,
  runFirmwareWaveAction,
  setStoredToken,
  startConnectorSync,
  testConnector,
  testWebhook,
  updateConnectorSchedule,
  updatePolicy,
  updateTemplate,
  upsertFirmwareBaseline,
  verifyFirmwareWave,
} from "./api";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import { ConnectorsView } from "./components/ConnectorsView";
import { FirmwareView } from "./components/FirmwareView";
import { FleetWorkbench } from "./components/FleetWorkbench";
import { PoliciesView } from "./components/PoliciesView";
import { PrefsModal } from "./components/PrefsModal";
import { TemplatesView } from "./components/TemplatesView";
import { WebhooksView } from "./components/WebhooksView";
import { usePrefs } from "./hooks/usePrefs";
import type {
  ChangeJob,
  ClientSummary,
  ConfigTemplate,
  Connector,
  ConnectorSyncStatus,
  FirmwareMatrix,
  FirmwareRolloutPlan,
  FleetSummary,
  PolicyProfile,
  RuleCatalogItem,
  SiteDetail,
  TemplateResourceType,
  User,
  WebhookTarget,
} from "./types";

type Tab = "fleet" | "connectors" | "policies" | "webhooks" | "templates" | "firmware";

export default function App() {
  const { prefs, updatePref, resetPrefs } = usePrefs();

  const [user, setUser] = useState<User | null>(null);
  const [email, setEmail] = useState("admin@msp.local");
  const [password, setPassword] = useState("changeme-admin-123");
  const [authError, setAuthError] = useState<string | null>(null);

  const [tab, setTab] = useState<Tab>("fleet");
  const [fleet, setFleet] = useState<FleetSummary | null>(null);
  const [selectedSiteId, setSelectedSiteId] = useState<number | null>(null);
  const [siteDetail, setSiteDetail] = useState<SiteDetail | null>(null);
  const [connectors, setConnectors] = useState<Connector[]>([]);
  const [syncStatuses, setSyncStatuses] = useState<Record<number, ConnectorSyncStatus>>({});
  const prevSyncStatusesRef = useRef<Record<number, ConnectorSyncStatus>>({});
  const [policies, setPolicies] = useState<PolicyProfile[]>([]);
  const [clients, setClients] = useState<ClientSummary[]>([]);
  const [rules, setRules] = useState<RuleCatalogItem[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookTarget[]>([]);
  const [templates, setTemplates] = useState<ConfigTemplate[]>([]);
  const [changeJobs, setChangeJobs] = useState<ChangeJob[]>([]);
  const [firmwareMatrix, setFirmwareMatrix] = useState<FirmwareMatrix | null>(null);
  const [firmwarePlans, setFirmwarePlans] = useState<FirmwareRolloutPlan[]>([]);

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [prefsOpen, setPrefsOpen] = useState(false);

  const refreshAll = useCallback(
    async (keepSiteId?: number | null, currentRole?: string) => {
      const [f, c, p, cl, r, tpls, jobs, fwMat, fwPlans] = await Promise.all([
        fetchFleetSummary(),
        fetchConnectors(),
        fetchPolicies(),
        fetchClients(),
        fetchRules(),
        fetchTemplates(),
        fetchChangeJobs(),
        fetchFirmwareMatrix(),
        fetchFirmwarePlans(),
      ]);
      setFleet(f);
      setConnectors(c);
      setPolicies(p);
      setClients(cl);
      setRules(r);
      setTemplates(tpls);
      setChangeJobs(jobs);
      setFirmwareMatrix(fwMat);
      setFirmwarePlans(fwPlans);

      try {
        const rawStatuses = await fetchConnectorSyncStatuses();
        const mapped: Record<number, ConnectorSyncStatus> = {};
        for (const [k, v] of Object.entries(rawStatuses)) {
          mapped[Number(k)] = v;
        }
        setSyncStatuses(mapped);
        prevSyncStatusesRef.current = mapped;
      } catch {
        // Non-fatal if sync-status endpoint is unavailable
      }

      const role = currentRole ?? user?.role;
      if (role === "admin") {
        try {
          setWebhooks(await fetchWebhooks());
        } catch {
          setWebhooks([]);
        }
      }

      const targetId = keepSiteId ?? selectedSiteId ?? f.sites[0]?.id ?? null;
      if (targetId && f.sites.some((s) => s.id === targetId)) {
        setSelectedSiteId(targetId);
        setSiteDetail(await fetchSiteDetail(targetId));
      } else if (f.sites[0]) {
        setSelectedSiteId(f.sites[0].id);
        setSiteDetail(await fetchSiteDetail(f.sites[0].id));
      } else {
        setSelectedSiteId(null);
        setSiteDetail(null);
      }
    },
    [selectedSiteId, user?.role]
  );

  const hasRunningSync = useMemo(
    () => Object.values(syncStatuses).some((st) => st.status === "running"),
    [syncStatuses]
  );

  const runningSync = useMemo(
    () => Object.values(syncStatuses).find((st) => st.status === "running") ?? null,
    [syncStatuses]
  );

  useEffect(() => {
    if (!user || !hasRunningSync) return;
    let cancelled = false;
    const timer = window.setInterval(async () => {
      try {
        const raw = await fetchConnectorSyncStatuses();
        if (cancelled) return;
        const next: Record<number, ConnectorSyncStatus> = {};
        for (const [k, v] of Object.entries(raw)) {
          next[Number(k)] = v;
        }
        const prev = prevSyncStatusesRef.current;
        let finishedMsg: string | null = null;
        let shouldRefresh = false;
        for (const [idStr, st] of Object.entries(next)) {
          const prevSt = prev[Number(idStr)];
          if (prevSt?.status === "running" && st.status !== "running") {
            shouldRefresh = true;
            if (st.status === "completed") {
              finishedMsg = st.message || "Sync complete.";
            } else if (st.status === "failed") {
              finishedMsg = st.error ? `Error: ${st.error}` : st.message || "Error: Sync failed.";
            } else if (st.status === "cancelled") {
              finishedMsg = "Sync cancelled.";
            }
          } else if (st.status === "running" && st.sites_saved > (prevSt?.sites_saved ?? 0)) {
            shouldRefresh = true;
          }
        }
        prevSyncStatusesRef.current = next;
        setSyncStatuses(next);
        if (shouldRefresh) {
          await refreshAll(selectedSiteId);
        }
        if (finishedMsg) {
          setStatusMsg(finishedMsg);
        }
      } catch {
        // Ignore transient poll errors
      }
    }, 1500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [user, hasRunningSync, refreshAll, selectedSiteId]);

  const handleStartSync = useCallback(async (connectorId: number) => {
    try {
      const st = await startConnectorSync(connectorId);
      setSyncStatuses((prev) => {
        const next = { ...prev, [connectorId]: st };
        prevSyncStatusesRef.current = next;
        return next;
      });
      setStatusMsg(st.message || "Background sync started...");
    } catch (err) {
      setStatusMsg(`Error: ${err instanceof Error ? err.message : "Failed to start sync"}`);
    }
  }, []);

  const handleCancelSync = useCallback(async (connectorId: number) => {
    try {
      const st = await cancelConnectorSync(connectorId);
      setSyncStatuses((prev) => {
        const next = { ...prev, [connectorId]: st };
        prevSyncStatusesRef.current = next;
        return next;
      });
      setStatusMsg("Cancelling sync...");
    } catch (err) {
      setStatusMsg(`Error: ${err instanceof Error ? err.message : "Failed to cancel sync"}`);
    }
  }, []);

  useEffect(() => {
    if (getStoredToken()) {
      fetchMe()
        .then((u) => {
          setUser(u);
          return refreshAll(null, u.role);
        })
        .catch(() => setStoredToken(null));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Global VS Code-style keyboard shortcuts
  useEffect(() => {
    if (!user) return;
    function onKeyDown(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") {
        e.preventDefault();
        updatePref("showSitePane", !prefs.showSitePane);
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key === "\\") {
        e.preventDefault();
        updatePref("showInspectorPane", !prefs.showInspectorPane);
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key === ",") {
        e.preventDefault();
        setPrefsOpen((v) => !v);
        return;
      }

      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.ctrlKey || e.metaKey || e.altKey) return;

      if (e.key === "1") setTab("fleet");
      else if (e.key === "2") setTab("connectors");
      else if (e.key === "3") setTab("policies");
      else if (e.key === "4") setTab("webhooks");
      else if (e.key === "5") setTab("templates");
      else if (e.key === "6") setTab("firmware");
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [user, prefs.showSitePane, prefs.showInspectorPane, updatePref]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    try {
      const res = await login(email, password);
      setStoredToken(res.access_token);
      setUser(res.user);
      await refreshAll(null, res.user.role);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Login failed");
    }
  }

  function handleLogout() {
    setStoredToken(null);
    setUser(null);
    setFleet(null);
    setSiteDetail(null);
    setWebhooks([]);
    setTemplates([]);
    setChangeJobs([]);
    setFirmwareMatrix(null);
    setFirmwarePlans([]);
  }

  async function handleSelectSite(siteId: number) {
    setSelectedSiteId(siteId);
    setSiteDetail(await fetchSiteDetail(siteId));
  }

  async function runBusy(fn: () => Promise<string | void>) {
    setBusy(true);
    try {
      const msg = await fn();
      if (msg) setStatusMsg(msg);
    } catch (err) {
      setStatusMsg(`Error: ${err instanceof Error ? err.message : "Operation failed"}`);
    } finally {
      setBusy(false);
    }
  }

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const list: PaletteAction[] = [
      { id: "nav-fleet", group: "View", label: "Fleet Posture Workbench", hint: "1", run: () => setTab("fleet") },
      { id: "nav-conn", group: "View", label: "UniFi Connectors", hint: "2", run: () => setTab("connectors") },
      { id: "nav-pol", group: "View", label: "Policy Profiles & Rule Catalog", hint: "3", run: () => setTab("policies") },
      { id: "nav-wh", group: "View", label: "Webhook Targets", hint: "4", run: () => setTab("webhooks") },
      { id: "nav-tpl", group: "View", label: "Templates & Change Jobs", hint: "5", run: () => setTab("templates") },
      { id: "nav-fw", group: "View", label: "Firmware Rollout Matrix & Plans", hint: "6", run: () => setTab("firmware") },
      {
        id: "pane-site",
        group: "Layout",
        label: `${prefs.showSitePane ? "Hide" : "Show"} Site Folder Pane`,
        hint: "Ctrl+B",
        run: () => updatePref("showSitePane", !prefs.showSitePane),
      },
      {
        id: "pane-insp",
        group: "Layout",
        label: `${prefs.showInspectorPane ? "Hide" : "Show"} Inspector Panel`,
        hint: "Ctrl+\\",
        run: () => updatePref("showInspectorPane", !prefs.showInspectorPane),
      },
      {
        id: "pane-dock",
        group: "Layout",
        label: `Dock Inspector to ${prefs.inspectorPosition === "bottom" ? "Right Side" : "Bottom Panel"}`,
        run: () => updatePref("inspectorPosition", prefs.inspectorPosition === "bottom" ? "right" : "bottom"),
      },
      {
        id: "pane-prefs",
        group: "Settings",
        label: "Open Workbench Preferences & Shortcuts",
        hint: "Ctrl+,",
        run: () => setPrefsOpen(true),
      },
    ];

    if (connectors[0]) {
      list.push({
        id: "sync-primary",
        group: "Action",
        label: `Sync & Audit: ${connectors[0].name}`,
        run: () => handleStartSync(connectors[0].id),
      });
    }

    if (siteDetail) {
      list.push(
        {
          id: "exp-md",
          group: "Export",
          label: `Download IT Glue Markdown — ${siteDetail.site.name}`,
          run: () => downloadSiteExport(siteDetail.site.id, "markdown"),
        },
        {
          id: "exp-html",
          group: "Export",
          label: `Open QBR Print/PDF Report — ${siteDetail.site.name}`,
          run: () => downloadSiteExport(siteDetail.site.id, "html"),
        }
      );
    }

    for (const s of fleet?.sites ?? []) {
      list.push({
        id: `site-${s.id}`,
        group: "Site",
        label: `${s.client_name} / ${s.name}`,
        hint: `${s.latest_grade ?? "-"} ${s.latest_score ?? "--"}`,
        run: () => {
          setTab("fleet");
          handleSelectSite(s.id);
        },
      });
    }

    return list;
  }, [connectors, fleet?.sites, handleStartSync, prefs.inspectorPosition, prefs.showInspectorPane, prefs.showSitePane, siteDetail, updatePref]);

  if (!user) {
    return (
      <div className="h-screen w-screen flex items-center justify-center bg-[#0d0e11] p-4">
        <div className="w-full max-w-sm rounded-lg border border-[#282c34] bg-[#14161a] p-6">
          <div className="flex items-center gap-2.5 mb-5 border-b border-[#232730] pb-4">
            <div className="h-8 w-8 rounded-md bg-accent-soft border border-accent flex items-center justify-center text-accent">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <h1 className="text-[15px] font-semibold text-[#f3f4f6]">NetPosture</h1>
              <p className="text-[11.5px] text-[#8b93a0]">UniFi MSP Posture Workbench · Apache 2.0</p>
            </div>
          </div>

          <form onSubmit={handleLogin} className="space-y-3">
            <div>
              <label className="block text-[11.5px] text-[#9ca3af] mb-1">Email</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2.5 py-1.5 text-[12.5px] font-mono text-[#e4e7ec] focus-accent"
                required
              />
            </div>
            <div>
              <label className="block text-[11.5px] text-[#9ca3af] mb-1">Password</label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2.5 py-1.5 text-[12.5px] font-mono text-[#e4e7ec] focus-accent"
                required
              />
            </div>
            {authError && <p className="text-[11.5px] text-red-400">{authError}</p>}
            <button type="submit" className="w-full rounded-md bg-accent py-2 text-[12.5px] font-medium text-white">
              Sign In
            </button>
          </form>

          <p className="mt-4 text-[11px] font-mono text-[#6b7280]">
            Dev default: admin@msp.local / changeme-admin-123
          </p>
        </div>
      </div>
    );
  }

  const critHigh = (fleet?.severity_totals.critical || 0) + (fleet?.severity_totals.high || 0);

  return (
    <div className="h-screen w-screen flex flex-col bg-[#0d0e11] text-[#e4e7ec] overflow-hidden select-none">
      {/* Compact Top Workbench Bar (38px) */}
      <header className="h-[38px] shrink-0 border-b border-[#232730] bg-[#14161a] px-2.5 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <button
            onClick={() => updatePref("showSitePane", !prefs.showSitePane)}
            className={`p-1 rounded-md text-[#8b93a0] hover:text-white hover:bg-[#1e222a] ${
              tab !== "fleet" ? "opacity-40 pointer-events-none" : ""
            }`}
            title="Toggle Site Folder Pane (Ctrl+B)"
          >
            <PanelLeft className="h-4 w-4" />
          </button>
          <div className="flex items-center gap-1.5">
            <Shield className="h-4 w-4 text-accent" />
            <span className="font-semibold text-[13px] text-[#f3f4f6]">NetPosture</span>
          </div>

          {fleet && (
            <div className="hidden md:flex items-center gap-3 pl-3 ml-1 border-l border-[#232730] font-mono text-[11.5px] text-[#8b93a0]">
              <span>
                AVG <strong className="text-[#f3f4f6]">{fleet.average_score}</strong>
              </span>
              <span>
                SITES <strong className="text-[#e4e7ec]">{fleet.total_sites}</strong>
              </span>
              <span>
                DEV <strong className="text-[#e4e7ec]">{fleet.total_devices}</strong>
              </span>
              <span>
                CRIT+HIGH <strong className={critHigh > 0 ? "text-red-400" : "text-emerald-400"}>{critHigh}</strong>
              </span>
              <span>
                WAIVED <strong className="text-[#d1d5db]">{fleet.severity_totals.waived || 0}</strong>
              </span>
            </div>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          <button
            onClick={() => setPaletteOpen(true)}
            className="hidden sm:flex items-center gap-2 rounded-md border border-[#2a2f38] bg-[#0d0e11] hover:bg-[#181b21] px-2.5 py-1 text-[11.5px] text-[#8b93a0]"
          >
            <Command className="h-3 w-3" />
            <span>Jump / Command...</span>
            <kbd className="font-mono text-[10px] text-[#6b7280]">Ctrl+K</kbd>
          </button>

          {connectors[0] && (user.role === "admin" || user.role === "tech") && (
            <button
              disabled={busy || hasRunningSync}
              onClick={() => handleStartSync(connectors[0].id)}
              className="flex items-center gap-1.5 rounded-md bg-accent disabled:opacity-60 px-2.5 py-1 text-[11.5px] font-medium text-white"
              title={runningSync ? runningSync.message : `Sync ${connectors[0].name}`}
            >
              <RefreshCw className={`h-3 w-3 ${hasRunningSync ? "animate-spin" : ""}`} />
              {runningSync
                ? runningSync.stage === "saving" && runningSync.sites_total > 0
                  ? `Saving ${runningSync.sites_saved}/${runningSync.sites_total}`
                  : runningSync.consoles_total > 0
                    ? `Syncing ${runningSync.consoles_done}/${runningSync.consoles_total}`
                    : "Syncing..."
                : busy
                  ? "Working..."
                  : "Sync Now"}
            </button>
          )}

          <button
            onClick={() => setPrefsOpen(true)}
            className="p-1.5 rounded-md text-[#8b93a0] hover:text-white hover:bg-[#1e222a]"
            title="Workbench Preferences & Shortcuts (Ctrl+,)"
          >
            <Settings className="h-3.5 w-3.5" />
          </button>

          <span className="hidden xl:inline font-mono text-[11px] text-[#7e8796] pl-1">
            {user.email}
          </span>

          <button
            onClick={handleLogout}
            className="p-1.5 rounded-md text-[#8b93a0] hover:text-white hover:bg-[#1e222a] shrink-0"
            title={`Sign Out (${user.email})`}
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </header>

      {/* Inline Status Notice (only when present, non-floating) */}
      {statusMsg && (
        <div className="shrink-0 px-3 py-1 border-b border-accent bg-accent-soft text-[12px] text-[#e4e7ec] flex items-center justify-between">
          <span className="font-mono">{statusMsg}</span>
          <button onClick={() => setStatusMsg(null)} className="text-[#9ca3af] hover:text-white">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Main Workbench Body: Activity Rail + Active View */}
      <div className="flex-1 flex min-h-0 overflow-hidden select-text">
        {/* Left VS Code Activity Rail */}
        <nav
          className={`${
            prefs.showNavLabels ? "w-[152px]" : "w-[44px]"
          } shrink-0 border-r border-[#232730] bg-[#101216] py-1.5 flex flex-col items-stretch gap-0.5`}
        >
          {(
            [
              ["fleet", "Fleet Posture", Shield, "1"],
              ["connectors", "Connectors", Server, "2"],
              ["policies", "Policies", Sliders, "3"],
              ["webhooks", "Webhooks", Webhook, "4"],
              ["templates", "Templates", Layers, "5"],
              ["firmware", "Firmware", Cpu, "6"],
            ] as const
          ).map(([id, label, Icon, keyHint]) => {
            const active = tab === id;
            return (
              <button
                key={id}
                onClick={() => setTab(id)}
                title={`${label} (${keyHint})`}
                className={`relative flex items-center gap-2.5 px-3 py-2 border-l-2 text-[12px] ${
                  active
                    ? "border-l-[var(--accent)] bg-[#191d24] text-[#f3f4f6] font-medium"
                    : "border-l-transparent text-[#7e8796] hover:text-[#d1d5db] hover:bg-[#15181e]"
                }`}
              >
                <Icon className={`h-4 w-4 shrink-0 ${active ? "text-accent" : ""}`} />
                {prefs.showNavLabels && <span className="truncate">{label}</span>}
              </button>
            );
          })}
        </nav>

        {/* Active View */}
        {tab === "fleet" && fleet && (
          <FleetWorkbench
            user={user}
            fleet={fleet}
            selectedSiteId={selectedSiteId}
            siteDetail={siteDetail}
            prefs={prefs}
            busy={busy}
            onSelectSite={handleSelectSite}
            onTogglePref={updatePref}
            onCreateWaiver={async (payload) => {
              if (!selectedSiteId) return;
              await runBusy(async () => {
                await createWaiver(selectedSiteId, payload);
                await refreshAll(selectedSiteId);
                return `Waiver recorded for ${payload.rule_id}; site score recalculated.`;
              });
            }}
            onDeleteWaiver={async (waiverId) => {
              await runBusy(async () => {
                await deleteWaiver(waiverId);
                await refreshAll(selectedSiteId);
                return "Waiver removed and site score recalculated.";
              });
            }}
          />
        )}

        {tab === "connectors" && (
          <ConnectorsView
            user={user}
            connectors={connectors}
            syncStatuses={syncStatuses}
            busy={busy}
            onSync={handleStartSync}
            onCancelSync={handleCancelSync}
            onTest={async (id) =>
              runBusy(async () => {
                const res = await testConnector(id);
                return `Connection OK: discovered ${res.sites_discovered} site(s) and ${res.devices_discovered} device(s).`;
              })
            }
            onDelete={async (id) =>
              runBusy(async () => {
                await deleteConnector(id);
                await refreshAll(null);
                return "Connector deleted.";
              })
            }
            onUpdateSchedule={async (id, syncIntervalMinutes) =>
              runBusy(async () => {
                const updated = await updateConnectorSchedule(id, syncIntervalMinutes);
                await refreshAll(selectedSiteId);
                return updated.sync_interval_minutes === 0
                  ? `Polling schedule for '${updated.name}' set to Manual.`
                  : `Polling schedule for '${updated.name}' set to every ${updated.sync_interval_minutes}m.`;
              })
            }
            onCreate={async (payload) =>
              runBusy(async () => {
                await createConnector(payload);
                await refreshAll(selectedSiteId);
                return `Connector '${payload.name}' saved with AES-256-GCM encryption.`;
              })
            }
          />
        )}

        {tab === "policies" && (
          <PoliciesView
            user={user}
            policies={policies}
            clients={clients}
            rules={rules}
            busy={busy}
            onUpdatePolicy={async (id, payload) =>
              runBusy(async () => {
                await updatePolicy(id, payload);
                await refreshAll(selectedSiteId);
                return `Policy '${payload.name}' updated and sites re-scored.`;
              })
            }
            onCreatePolicy={async (payload) =>
              runBusy(async () => {
                await createPolicy(payload);
                await refreshAll(selectedSiteId);
                return `Policy profile '${payload.name}' created.`;
              })
            }
            onAssignClientPolicy={async (clientId, policyProfileId) =>
              runBusy(async () => {
                await assignClientPolicy(clientId, policyProfileId);
                await refreshAll(selectedSiteId);
                return "Client policy assignment updated and sites re-scored.";
              })
            }
          />
        )}

        {tab === "webhooks" && (
          <WebhooksView
            user={user}
            webhooks={webhooks}
            busy={busy}
            onCreate={async (payload) =>
              runBusy(async () => {
                await createWebhook(payload);
                await refreshAll(selectedSiteId);
                return `Webhook '${payload.name}' saved.`;
              })
            }
            onDelete={async (id) =>
              runBusy(async () => {
                await deleteWebhook(id);
                await refreshAll(selectedSiteId);
                return "Webhook removed.";
              })
            }
            onTest={async (id) =>
              runBusy(async () => {
                const res = await testWebhook(id);
                return res.ok
                  ? `Webhook '${res.target}' responded HTTP ${res.status_code}.`
                  : `Webhook '${res.target}' failed (${res.error || `HTTP ${res.status_code}`}).`;
              })
            }
          />
        )}

        {tab === "templates" && (
          <TemplatesView
            user={user}
            templates={templates}
            changeJobs={changeJobs}
            sites={fleet?.sites ?? []}
            busy={busy}
            onCreateTemplate={async (payload: {
              name: string;
              description: string;
              resource_type: TemplateResourceType;
              payload_json: Record<string, unknown>;
            }) => {
              let created: ConfigTemplate | undefined;
              await runBusy(async () => {
                created = await createTemplate(payload);
                await refreshAll(selectedSiteId);
                return `Template '${created.name}' created.`;
              });
              return created;
            }}
            onUpdateTemplate={async (templateId, payload) => {
              let updated: ConfigTemplate | undefined;
              await runBusy(async () => {
                updated = await updateTemplate(templateId, payload);
                await refreshAll(selectedSiteId);
                return `Template '${updated.name}' updated.`;
              });
              return updated;
            }}
            onDeleteTemplate={async (templateId) =>
              runBusy(async () => {
                await deleteTemplate(templateId);
                await refreshAll(selectedSiteId);
                return "Template deleted.";
              })
            }
            onPreviewPush={async (templateId, siteIds) => {
              let previewJobs: ChangeJob[] = [];
              await runBusy(async () => {
                previewJobs = await previewTemplatePush(templateId, siteIds);
                await refreshAll(selectedSiteId);
                return `Dry-run preview created ${previewJobs.length} change job(s).`;
              });
              return previewJobs;
            }}
            onApplyJob={async (jobId) => {
              let applied: ChangeJob | undefined;
              await runBusy(async () => {
                applied = await applyChangeJob(jobId);
                await refreshAll(selectedSiteId);
                return applied.status === "applied"
                  ? `Change job #${applied.id} applied to ${applied.site_name}.`
                  : `Change job #${applied.id} failed: ${applied.error_message || "See inspector"}`;
              });
              return applied;
            }}
            onRollbackJob={async (jobId) => {
              let rolled: ChangeJob | undefined;
              await runBusy(async () => {
                rolled = await rollbackChangeJob(jobId);
                await refreshAll(selectedSiteId);
                return rolled.status === "rolled_back"
                  ? `Change job #${rolled.id} rolled back on ${rolled.site_name}.`
                  : `Rollback failed for job #${rolled.id}: ${rolled.error_message || "See inspector"}`;
              });
              return rolled;
            }}
            onRefreshChanges={async () =>
              runBusy(async () => {
                setChangeJobs(await fetchChangeJobs());
              })
            }
          />
        )}

        {tab === "firmware" && (
          <FirmwareView
            user={user}
            matrix={firmwareMatrix}
            plans={firmwarePlans}
            sites={fleet?.sites ?? []}
            busy={busy}
            onRefresh={async () =>
              runBusy(async () => {
                const [m, p] = await Promise.all([fetchFirmwareMatrix(), fetchFirmwarePlans()]);
                setFirmwareMatrix(m);
                setFirmwarePlans(p);
                return `Firmware matrix refreshed (${m.summary.total_devices} device(s)).`;
              })
            }
            onUpsertBaseline={async (payload) =>
              runBusy(async () => {
                await upsertFirmwareBaseline(payload);
                const [m, p] = await Promise.all([fetchFirmwareMatrix(), fetchFirmwarePlans()]);
                setFirmwareMatrix(m);
                setFirmwarePlans(p);
                return `Pinned ${payload.model} baseline to ${payload.pinned_version}.`;
              })
            }
            onDeleteBaseline={async (baselineId) =>
              runBusy(async () => {
                await deleteFirmwareBaseline(baselineId);
                const [m, p] = await Promise.all([fetchFirmwareMatrix(), fetchFirmwarePlans()]);
                setFirmwareMatrix(m);
                setFirmwarePlans(p);
                return "Cleared firmware baseline pin.";
              })
            }
            onCreatePlan={async (payload) => {
              let created: FirmwareRolloutPlan | undefined;
              await runBusy(async () => {
                created = await createFirmwarePlan(payload);
                setFirmwarePlans(await fetchFirmwarePlans());
                return `Created rollout plan '${created.name}' (${created.waves.length} wave(s), ${created.total_targets} target(s)).`;
              });
              return created;
            }}
            onDeletePlan={async (planId) =>
              runBusy(async () => {
                await deleteFirmwarePlan(planId);
                setFirmwarePlans(await fetchFirmwarePlans());
                return "Rollout plan deleted.";
              })
            }
            onWaveAction={async (planId, waveNumber, action, notes) =>
              runBusy(async () => {
                const updated = await runFirmwareWaveAction(planId, waveNumber, action, notes);
                setFirmwarePlans((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
                return `Wave ${waveNumber} action '${action}' applied.`;
              })
            }
            onVerifyWave={async (planId, waveNumber, syncFirst) =>
              runBusy(async () => {
                const updated = await verifyFirmwareWave(planId, waveNumber, syncFirst);
                await refreshAll(selectedSiteId);
                const w = updated.waves.find((x) => x.wave_number === waveNumber);
                return `Wave ${waveNumber} verification complete (${w?.status ?? updated.status}).`;
              })
            }
            onRestartDevice={async (siteId, deviceId) => {
              let res;
              await runBusy(async () => {
                res = await restartSiteDevice(siteId, deviceId);
                return res.message;
              });
              return res;
            }}
          />
        )}
      </div>

      {/* VS Code-style Bottom Status Bar (24px) */}
      {prefs.showStatusBar && (
        <footer className="h-[24px] shrink-0 border-t border-[#232730] bg-[#101216] px-2.5 flex items-center justify-between font-mono text-[11px] text-[#7e8796]">
          <div className="flex items-center gap-3">
            <span className="text-accent">OFFICIAL API · v11</span>
            <span>{connectors.length} connector(s)</span>
            <span>{policies.length} policy profile(s)</span>
            <span>{templates.length} template(s)</span>
            {firmwareMatrix && (
              <button onClick={() => setTab("firmware")} className="hover:text-[#e4e7ec]">
                FW {firmwareMatrix.summary.compliance_pct}%
              </button>
            )}
            {runningSync && (
              <button
                onClick={() => setTab("connectors")}
                className="text-accent hover:underline truncate max-w-[320px]"
              >
                {runningSync.message || "Syncing..."}
              </button>
            )}
            {busy && <span className="text-[#e4e7ec]">BUSY</span>}
          </div>
          <div className="hidden sm:flex items-center gap-3">
            <span>Ctrl+K Palette</span>
            <span>Ctrl+B Sites</span>
            <span>Ctrl+\ Inspector</span>
            <span>j/k Navigate</span>
            <button onClick={() => setPrefsOpen(true)} className="hover:text-[#e4e7ec]">
              {prefs.density} · {prefs.accent}
            </button>
          </div>
        </footer>
      )}

      <CommandPalette open={paletteOpen} actions={paletteActions} onClose={() => setPaletteOpen(false)} />
      <PrefsModal
        open={prefsOpen}
        prefs={prefs}
        onUpdate={updatePref}
        onReset={resetPrefs}
        onClose={() => setPrefsOpen(false)}
      />
    </div>
  );
}
