import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Camera, HardDrive, Mic, MicOff, RefreshCw, Video, X } from "lucide-react";
import { fetchProtectCameraSnapshotBlob } from "../api";
import type { SnapshotDevice, SnapshotProtectCamera, SnapshotProtectNVR } from "../types";

interface Props {
  siteId: number;
  nvr: SnapshotProtectNVR | null;
  cameras: SnapshotProtectCamera[];
  devices: SnapshotDevice[];
  rowPad: string;
}

function compactFw(v: string | null | undefined): string {
  if (!v) return "—";
  const m = v.match(/\.v(\d+\.\d+\.\d+(?:\.\d+)?)/i);
  if (m) return `v${m[1]}`;
  return v.length > 20 ? `${v.slice(0, 19)}…` : v;
}

function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || bytes < 0) return "—";
  const tb = bytes / 1_000_000_000_000;
  if (tb >= 1) return `${tb.toFixed(2)} TB`;
  const gb = bytes / 1_000_000_000;
  if (gb >= 1) return `${gb.toFixed(1)} GB`;
  return `${Math.round(bytes / 1_000_000)} MB`;
}

export function ProtectView({ siteId, nvr, cameras, devices, rowPad }: Props) {
  const [selectedCamId, setSelectedCamId] = useState<string | null>(null);
  const [highQuality, setHighQuality] = useState(false);
  const [frameUrl, setFrameUrl] = useState<string | null>(null);
  const [frameTime, setFrameTime] = useState<string | null>(null);
  const [loadingFrame, setLoadingFrame] = useState(false);
  const [frameError, setFrameError] = useState<string | null>(null);
  const activeUrlRef = useRef<string | null>(null);

  const deviceNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const d of devices) {
      map.set(d.id, d.name);
    }
    return map;
  }, [devices]);

  const selectedCamera = useMemo(
    () => cameras.find((c) => c.id === selectedCamId) ?? null,
    [cameras, selectedCamId]
  );

  // Clean up object URL on unmount or site switch
  useEffect(() => {
    setSelectedCamId(null);
    setFrameError(null);
    setFrameTime(null);
    if (activeUrlRef.current) {
      URL.revokeObjectURL(activeUrlRef.current);
      activeUrlRef.current = null;
    }
    setFrameUrl(null);
  }, [siteId]);

  useEffect(() => {
    return () => {
      if (activeUrlRef.current) {
        URL.revokeObjectURL(activeUrlRef.current);
        activeUrlRef.current = null;
      }
    };
  }, []);

  const loadSnapshot = useCallback(
    async (camId: string, hq: boolean) => {
      setLoadingFrame(true);
      setFrameError(null);
      try {
        const blob = await fetchProtectCameraSnapshotBlob(siteId, camId, hq);
        const nextUrl = URL.createObjectURL(blob);
        if (activeUrlRef.current) {
          URL.revokeObjectURL(activeUrlRef.current);
        }
        activeUrlRef.current = nextUrl;
        setFrameUrl(nextUrl);
        setFrameTime(new Date().toLocaleTimeString());
      } catch (err) {
        setFrameError(err instanceof Error ? err.message : "Failed to fetch camera snapshot");
      } finally {
        setLoadingFrame(false);
      }
    },
    [siteId]
  );

  const handleOpenSnapshot = (cam: SnapshotProtectCamera) => {
    setSelectedCamId(cam.id);
    void loadSnapshot(cam.id, highQuality);
  };

  const connectedCount = cameras.filter((c) => (c.state || "").toUpperCase() === "CONNECTED").length;
  const offlineCount = cameras.length - connectedCount;

  if (!nvr && cameras.length === 0) {
    return (
      <div className="p-6">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-6 text-center space-y-2 max-w-xl mx-auto">
          <Camera className="h-5 w-5 text-[#7e8796] mx-auto" />
          <div className="text-[13px] font-medium text-[#e4e7ec]">No UniFi Protect NVR or Cameras Detected</div>
          <p className="text-[12px] text-[#7e8796]">
            If this console runs UniFi Protect, click <strong className="text-[#d1d5db]">Sync Now</strong> to pull NVR health and adopted cameras via the official{" "}
            <code className="font-mono text-[#d1d5db]">/proxy/protect/integration/v1</code> Cloud Connector API.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="p-3 space-y-3">
      {/* NVR Health Strip */}
      <div className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-2 border-b border-[#232730] bg-[#15181e] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <HardDrive className="h-3.5 w-3.5 text-accent" />
            <span className="text-[12px] font-semibold text-[#f3f4f6]">
              {nvr?.name || "UniFi Protect NVR"}
            </span>
            {nvr?.nvr_type && (
              <span className="rounded border border-[#282c34] bg-[#0f1115] px-1.5 py-0.5 font-mono text-[10.5px] text-[#d1d5db]">
                {nvr.nvr_type}
              </span>
            )}
            {nvr?.controller_status && (
              <span className="rounded border border-[#234d36] bg-[#12261c] px-1.5 py-0.5 font-mono text-[10px] uppercase text-[#4ade80]">
                {nvr.controller_status}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 font-mono text-[11px]">
            <span
              className={`rounded border px-1.5 py-0.5 ${
                nvr?.is_recording_disabled
                  ? "border-[#5c2020] bg-[#2a1212] text-[#f87171]"
                  : "border-[#234d36] bg-[#12261c] text-[#4ade80]"
              }`}
            >
              {nvr?.is_recording_disabled ? "RECORDING DISABLED" : "RECORDING ACTIVE"}
            </span>
            {nvr?.recording_retention_mode && (
              <span className="text-[#7e8796] uppercase">RETENTION: {nvr.recording_retention_mode}</span>
            )}
          </div>
        </div>

        <div
          className={`grid grid-cols-2 ${
            nvr?.storage_used_pct != null ? "sm:grid-cols-5" : "sm:grid-cols-4"
          } divide-x divide-[#232730]`}
        >
          <div className="px-3 py-2">
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">Cameras Online</div>
            <div className="font-mono text-[14px] font-semibold text-[#e4e7ec]">
              <span className="text-[#4ade80]">{connectedCount}</span>
              <span className="text-[#7e8796]">/{cameras.length}</span>
              {offlineCount > 0 && (
                <span className="ml-2 text-[11px] text-[#f87171]">({offlineCount} offline)</span>
              )}
            </div>
          </div>

          <div className="px-3 py-2">
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">Protect App</div>
            <div className="font-mono text-[12.5px] text-[#e4e7ec] flex flex-wrap items-center gap-1.5">
              <span>{nvr?.application_version || "—"}</span>
              {nvr?.release_channel && (
                <span className="rounded border border-[#282c34] bg-[#0f1115] px-1 py-0.25 text-[10px] uppercase text-[#8b93a0]">
                  {nvr.release_channel}
                </span>
              )}
            </div>
            {nvr?.update_available && (
              <div className="font-mono text-[10.5px] text-[#fbbf24] mt-0.5">
                Update avail: {nvr.update_available}
              </div>
            )}
          </div>

          <div className="px-3 py-2">
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">Arm Mode</div>
            <div className="font-mono text-[12.5px] uppercase text-[#e4e7ec]">
              {nvr?.arm_mode_status || "disabled"}
              {(nvr?.breach_event_count ?? 0) > 0 && (
                <span className="ml-1.5 text-[11px] text-[#f87171]">
                  ({nvr?.breach_event_count} breach)
                </span>
              )}
            </div>
          </div>

          <div className="px-3 py-2">
            <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">NVR Console</div>
            <div className="font-mono text-[12px] text-[#d1d5db] truncate">
              {nvr?.mac || nvr?.id || "—"}
            </div>
          </div>

          {nvr?.storage_used_pct != null && (
            <div className="px-3 py-2">
              <div className="text-[10.5px] uppercase tracking-wider text-[#7e8796]">NVR Storage</div>
              <div className="font-mono text-[12px] text-[#e4e7ec] space-y-1">
                <div className="flex items-center justify-between">
                  <span className={nvr.storage_used_pct >= 90 ? "text-[#fbbf24] font-semibold" : ""}>
                    {nvr.storage_used_pct.toFixed(1)}%
                  </span>
                  {nvr.storage_total_bytes != null && (
                    <span className="text-[10.5px] text-[#7e8796]">
                      {formatBytes(nvr.storage_used_bytes)} / {formatBytes(nvr.storage_total_bytes)}
                    </span>
                  )}
                </div>
                <div className="h-1.5 rounded bg-[#1d2028] overflow-hidden">
                  <div
                    className={nvr.storage_used_pct >= 90 ? "h-full bg-[#fbbf24]" : "h-full bg-accent"}
                    style={{ width: `${Math.min(100, Math.max(0, nvr.storage_used_pct))}%` }}
                  />
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Cameras Table + Optional On-Demand Snapshot Frame */}
      <div className={selectedCamera ? "grid grid-cols-1 xl:grid-cols-12 gap-3" : ""}>
        <div className={selectedCamera ? "xl:col-span-7" : ""}>
          <div className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
            <div className="px-3 py-1.5 border-b border-[#232730] bg-[#15181e] flex items-center justify-between">
              <span className="text-[11px] font-mono uppercase tracking-wider text-[#8b93a0]">
                Adopted Protect Cameras ({cameras.length})
              </span>
              <span className="font-mono text-[10.5px] text-[#6b7280]">
                On-demand snapshot verification · Cameras &amp; NVR only
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-[12px]">
                <thead>
                  <tr className="border-b border-[#232730] bg-[#14161a] text-[10.5px] uppercase tracking-wider text-[#7e8796]">
                    <th className="py-1.5 px-2.5">State</th>
                    <th className="py-1.5 px-2">Camera</th>
                    <th className="py-1.5 px-2">IP / Uplink</th>
                    <th className="py-1.5 px-2">Firmware</th>
                    <th className="py-1.5 px-2">Video / HDR</th>
                    <th className="py-1.5 px-2">Audio</th>
                    <th className="py-1.5 px-2">Smart Detect</th>
                    <th className="py-1.5 px-2.5 text-right">Frame</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1b1e24]">
                  {cameras.map((c) => {
                    const online = (c.state || "").toUpperCase() === "CONNECTED";
                    const uplinkName = c.uplink_device_id ? deviceNameById.get(c.uplink_device_id) : null;
                    const active = selectedCamId === c.id;
                    return (
                      <tr
                        key={c.id}
                        onClick={() => handleOpenSnapshot(c)}
                        className={`cursor-pointer ${active ? "bg-accent-soft" : "hover:bg-[#15181e]"}`}
                      >
                        <td className={`${rowPad} font-mono text-[11px]`}>
                          <span className="inline-flex items-center gap-1.5">
                            <span className={`h-2 w-2 rounded-full ${online ? "bg-[#4ade80]" : "bg-[#f87171]"}`} />
                            <span className={online ? "text-[#4ade80]" : "text-[#f87171]"}>
                              {online ? "ONLINE" : c.state || "OFFLINE"}
                            </span>
                          </span>
                        </td>
                        <td className={rowPad}>
                          <div className="font-medium text-[#f3f4f6]">{c.name}</div>
                          <div className="font-mono text-[10.5px] text-[#7e8796]">{c.model || c.model_key}</div>
                        </td>
                        <td className={rowPad}>
                          <div className="font-mono text-[11.5px] text-[#d1d5db]">{c.ip || "—"}</div>
                          <div className="text-[10.5px] text-[#7e8796] truncate max-w-[140px]">
                            {uplinkName || c.mac || "—"}
                          </div>
                        </td>
                        <td className={`${rowPad} font-mono text-[11px] text-[#9ca3af]`} title={c.firmware_version}>
                          {compactFw(c.firmware_version)}
                        </td>
                        <td className={`${rowPad} font-mono text-[11px] text-[#d1d5db]`}>
                          {c.video_mode || "default"}
                          {c.hdr_type ? <span className="text-[#7e8796]"> · hdr:{c.hdr_type}</span> : null}
                        </td>
                        <td className={`${rowPad} font-mono text-[11px]`}>
                          {c.is_mic_enabled === true ? (
                            <span className="inline-flex items-center gap-1 text-[#d1d5db]">
                              <Mic className="h-3 w-3 text-accent" />
                              {c.mic_volume != null ? `${c.mic_volume}%` : "on"}
                            </span>
                          ) : c.is_mic_enabled === false ? (
                            <span className="inline-flex items-center gap-1 text-[#6b7280]">
                              <MicOff className="h-3 w-3" />
                              off
                            </span>
                          ) : (
                            <span className="text-[#6b7280]">—</span>
                          )}
                        </td>
                        <td className={rowPad}>
                          {c.smart_detect_types && c.smart_detect_types.length > 0 ? (
                            <div className="flex flex-wrap gap-1">
                              {c.smart_detect_types.map((t) => (
                                <span
                                  key={t}
                                  className="rounded border border-[#282c34] bg-[#0f1115] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af]"
                                >
                                  {t}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span className="font-mono text-[11px] text-[#6b7280]">—</span>
                          )}
                        </td>
                        <td className={`${rowPad} text-right`}>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleOpenSnapshot(c);
                            }}
                            className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#16191f] hover:border-accent hover:text-white px-2 py-1 text-[11px] text-[#d1d5db]"
                          >
                            <Video className="h-3 w-3 text-accent" />
                            Snapshot
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* On-Demand Snapshot Preview Panel (only visible when a camera is selected) */}
        {selectedCamera && (
          <div className="xl:col-span-5">
            <div className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
              <div className="px-3 py-2 border-b border-[#232730] bg-[#15181e] flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[12px] font-semibold text-[#f3f4f6] truncate">{selectedCamera.name}</div>
                  <div className="font-mono text-[10.5px] text-[#7e8796]">
                    {selectedCamera.model} {frameTime ? `· Captured ${frameTime}` : ""}
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    onClick={() => {
                      const nextHq = !highQuality;
                      setHighQuality(nextHq);
                      void loadSnapshot(selectedCamera.id, nextHq);
                    }}
                    className={`rounded border px-2 py-0.5 font-mono text-[10.5px] ${
                      highQuality
                        ? "border-accent bg-accent-soft text-accent"
                        : "border-[#282c34] bg-[#16191f] text-[#9ca3af] hover:text-white"
                    }`}
                  >
                    {highQuality ? "HQ" : "STD"}
                  </button>
                  <button
                    onClick={() => void loadSnapshot(selectedCamera.id, highQuality)}
                    disabled={loadingFrame}
                    className="inline-flex items-center gap-1 rounded border border-[#282c34] bg-[#16191f] hover:bg-[#1e222a] px-2 py-0.5 text-[11px] text-[#d1d5db] disabled:opacity-50"
                  >
                    <RefreshCw className="h-3 w-3" />
                    Refresh
                  </button>
                  <button
                    onClick={() => setSelectedCamId(null)}
                    className="p-1 text-[#8b93a0] hover:text-white"
                    title="Close Snapshot"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              <div className="p-2.5 bg-[#0d0e11]">
                {frameError ? (
                  <div className="rounded border border-[#5c2020] bg-[#2a1212] p-3 font-mono text-[11.5px] text-[#f87171]">
                    {frameError}
                  </div>
                ) : frameUrl ? (
                  <img
                    src={frameUrl}
                    alt={`${selectedCamera.name} snapshot`}
                    className="w-full rounded border border-[#232730] bg-black object-contain max-h-[340px]"
                  />
                ) : (
                  <div className="h-[220px] flex items-center justify-center font-mono text-[11.5px] text-[#7e8796]">
                    {loadingFrame ? "Fetching snapshot from Protect API…" : "Click Refresh to capture a still frame."}
                  </div>
                )}

                <div className="mt-2 grid grid-cols-3 gap-2 font-mono text-[10.5px] text-[#8b93a0]">
                  <div className="rounded border border-[#1f232c] bg-[#121418] px-2 py-1">
                    <div className="text-[#6b7280] uppercase text-[9.5px]">OSD Name / Date</div>
                    <div className="text-[#d1d5db]">
                      {selectedCamera.osd_name_enabled ? "On" : "Off"} / {selectedCamera.osd_date_enabled ? "On" : "Off"}
                    </div>
                  </div>
                  <div className="rounded border border-[#1f232c] bg-[#121418] px-2 py-1">
                    <div className="text-[#6b7280] uppercase text-[9.5px]">Status LED</div>
                    <div className="text-[#d1d5db]">
                      {selectedCamera.led_enabled == null ? "—" : selectedCamera.led_enabled ? "Enabled" : "Off"}
                    </div>
                  </div>
                  <div className="rounded border border-[#1f232c] bg-[#121418] px-2 py-1">
                    <div className="text-[#6b7280] uppercase text-[9.5px]">Camera ID</div>
                    <div className="text-[#d1d5db] truncate" title={selectedCamera.id}>
                      {selectedCamera.id}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
