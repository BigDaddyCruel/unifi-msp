import { useState } from "react";
import { Check, Copy, Wifi } from "lucide-react";
import type { SnapshotDevice, WifiOptimizerReport, WifiRecommendation } from "../types";

interface Props {
  report: WifiOptimizerReport | null;
  loading: boolean;
  error: string | null;
  devices: SnapshotDevice[];
  rowPad: string;
  selectedKey: string | null;
  onInspectRecommendation: (rec: WifiRecommendation) => void;
  onInspectDevice: (device: SnapshotDevice) => void;
}

function gradeColor(grade: string): string {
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

function scoreTone(score: number): string {
  if (score >= 90) return "text-emerald-400";
  if (score >= 70) return "text-amber-300";
  return "text-red-400";
}

function sevDot(sev: string): string {
  switch (sev) {
    case "high":
      return "bg-orange-400";
    case "medium":
      return "bg-amber-400";
    default:
      return "bg-zinc-400";
  }
}

function sevText(sev: string): string {
  switch (sev) {
    case "high":
      return "text-orange-300";
    case "medium":
      return "text-amber-300";
    default:
      return "text-zinc-300";
  }
}

const SUB_SCORE_ITEMS: Array<{ key: keyof WifiOptimizerReport["sub_scores"]; label: string }> = [
  { key: "channel_plan", label: "Channel Plan" },
  { key: "width_hygiene", label: "Width" },
  { key: "retry_health", label: "Retries" },
  { key: "security", label: "Security" },
  { key: "ap_load_balance", label: "Load Balance" },
];

export function WifiOptimizerView({
  report,
  loading,
  error,
  devices,
  rowPad,
  selectedKey,
  onInspectRecommendation,
  onInspectDevice,
}: Props) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  async function copyPath(e: React.MouseEvent, rec: WifiRecommendation) {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(rec.unifi_ui_path);
      setCopiedId(rec.id);
      setTimeout(() => setCopiedId((prev) => (prev === rec.id ? null : prev)), 1500);
    } catch {
      // ignore clipboard errors
    }
  }

  if (loading && !report) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 font-mono text-[12px] text-[#8b93a0]">
          Analyzing site Wi-Fi RF telemetry...
        </div>
      </div>
    );
  }

  if (error && !report) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 text-[12px] text-red-400">
          Failed to load Wi-Fi optimizer report: {error}
        </div>
      </div>
    );
  }

  if (!report) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 text-[12.5px] text-[#8b93a0] flex items-center gap-2">
          <Wifi className="h-4 w-4 shrink-0 text-[#7e8796]" />
          <span>No Wi-Fi snapshot telemetry available for this site yet.</span>
        </div>
      </div>
    );
  }

  const deviceById = new Map(devices.map((d) => [d.id, d]));

  return (
    <div className="p-3 space-y-3">
      {/* Wireless Health Summary Strip */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] p-2.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="font-mono text-[18px] font-bold leading-none px-2.5 py-1.5 rounded-md border border-[#2a2f38] bg-[#0d0e11] flex items-baseline gap-1.5">
            <span className={gradeColor(report.grade)}>{report.grade}</span>
            <span className="text-[12.5px] text-[#9ca3af]">{report.wireless_health_score}</span>
          </div>
          <div>
            <div className="text-[12px] font-semibold text-[#f3f4f6]">Wireless Health Score</div>
            <div className="font-mono text-[11px] text-[#7e8796]">
              {report.ap_summaries.length} online AP(s) · {report.recommendations.length} recommendation(s)
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 font-mono">
          {SUB_SCORE_ITEMS.map(({ key, label }) => {
            const val = report.sub_scores[key] ?? 100;
            return (
              <div
                key={String(key)}
                className="rounded-md border border-[#232730] bg-[#16191f] px-2.5 py-1 flex items-center gap-2 text-[11px]"
              >
                <span className="text-[#8b93a0]">{label}</span>
                <span className={`font-semibold ${scoreTone(val)}`}>{val}</span>
              </div>
            );
          })}
        </div>
      </section>

      {/* AP RF Matrix */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex items-center justify-between gap-2">
          <span className="text-[11.5px] font-semibold text-[#e4e7ec]">
            AP RF Matrix
          </span>
          <span className="font-mono text-[11px] text-[#7e8796]">
            {report.ap_summaries.length} online AP(s)
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
              <tr>
                <th className="py-1.5 px-2.5">AP</th>
                <th className="py-1.5 px-2">Model</th>
                <th className="py-1.5 px-2">2.4 GHz (Ch / Width / TX)</th>
                <th className="py-1.5 px-2">5 GHz (Ch / Width)</th>
                <th className="py-1.5 px-2">TX Retry %</th>
                <th className="py-1.5 px-2">Clients</th>
                <th className="py-1.5 px-2.5 text-right">Load Share</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1e24]">
              {report.ap_summaries.length === 0 ? (
                <tr>
                  <td colSpan={7} className="p-4 text-[12px] text-[#7e8796]">
                    No online access points reported in the latest snapshot.
                  </td>
                </tr>
              ) : (
                report.ap_summaries.map((ap) => {
                  const dev = deviceById.get(ap.id);
                  const selected = selectedKey === `device:${ap.id}`;
                  const retryHigh = ap.tx_retry_pct != null && ap.tx_retry_pct >= 15;
                  const widthBad = ap.radio_24_width != null && ap.radio_24_width !== 20;
                  const ch24Bad = ap.radio_24_channel != null && ![1, 6, 11].includes(ap.radio_24_channel);

                  return (
                    <tr
                      key={ap.id}
                      onClick={() => dev && onInspectDevice(dev)}
                      className={`${dev ? "cursor-pointer" : ""} ${
                        selected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#15181e]"
                      }`}
                    >
                      <td className={`${rowPad} whitespace-nowrap`}>
                        <span className="font-medium text-[#e4e7ec]">{ap.name}</span>
                        {ap.ip && (
                          <span className="ml-2 font-mono text-[11px] text-[#7e8796]">{ap.ip}</span>
                        )}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>
                        {ap.model || "-"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] whitespace-nowrap`}>
                        <span className={ch24Bad ? "text-amber-300" : "text-[#d1d5db]"}>
                          {ap.radio_24_channel != null ? `ch ${ap.radio_24_channel}` : "-"}
                        </span>
                        <span className="text-[#6b7280]"> / </span>
                        <span className={widthBad ? "text-amber-300" : "text-[#d1d5db]"}>
                          {ap.radio_24_width != null ? `${ap.radio_24_width}M` : "-"}
                        </span>
                        <span className="text-[#6b7280]"> / </span>
                        <span
                          className={
                            ap.radio_24_tx_power_mode &&
                            ["high", "auto"].includes(ap.radio_24_tx_power_mode.toLowerCase())
                              ? "text-amber-300"
                              : "text-[#9ca3af]"
                          }
                        >
                          {ap.radio_24_tx_power_mode || "-"}
                        </span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db] whitespace-nowrap`}>
                        <span>{ap.radio_5_channel != null ? `ch ${ap.radio_5_channel}` : "-"}</span>
                        <span className="text-[#6b7280]"> / </span>
                        <span className="text-[#9ca3af]">
                          {ap.radio_5_width != null ? `${ap.radio_5_width}M` : "-"}
                        </span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] whitespace-nowrap`}>
                        <span className={retryHigh ? "text-orange-300 font-semibold" : "text-[#d1d5db]"}>
                          {ap.tx_retry_pct != null ? `${ap.tx_retry_pct.toFixed(1)}%` : "-"}
                        </span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db] whitespace-nowrap`}>
                        {ap.wireless_client_count}
                        {ap.client_count !== ap.wireless_client_count && (
                          <span className="text-[#7e8796]"> ({ap.client_count} tot)</span>
                        )}
                      </td>
                      <td className={`${rowPad} text-right font-mono text-[11.5px] whitespace-nowrap`}>
                        <span className={ap.load_share_pct >= 70 ? "text-amber-300" : "text-[#9ca3af]"}>
                          {ap.load_share_pct.toFixed(1)}%
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Prioritized Recommendations */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex items-center justify-between gap-2">
          <span className="text-[11.5px] font-semibold text-[#e4e7ec]">
            Prioritized RF &amp; SSID Recommendations
          </span>
          <span className="font-mono text-[11px] text-[#7e8796]">
            {report.recommendations.length} item(s)
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
              <tr>
                <th className="py-1.5 px-2.5 w-20">Sev</th>
                <th className="py-1.5 px-2 w-40">AP / Resource</th>
                <th className="py-1.5 px-2 w-20">Band</th>
                <th className="py-1.5 px-2">Issue</th>
                <th className="py-1.5 px-2">Current → Recommended</th>
                <th className="py-1.5 px-2.5">UniFi UI Path</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1e24]">
              {report.recommendations.length === 0 ? (
                <tr>
                  <td colSpan={6} className="p-5 text-center text-[12px] text-emerald-400">
                    All wireless RF channels, widths, TX power, and SSID security checks are optimal.
                  </td>
                </tr>
              ) : (
                report.recommendations.map((rec) => {
                  const selected = selectedKey === `wifi_rec:${rec.id}`;
                  const copied = copiedId === rec.id;
                  return (
                    <tr
                      key={rec.id}
                      onClick={() => onInspectRecommendation(rec)}
                      className={`cursor-pointer ${
                        selected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#15181e]"
                      }`}
                    >
                      <td className={`${rowPad} whitespace-nowrap`}>
                        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase">
                          <span className={`h-2 w-2 rounded-full ${sevDot(rec.severity)}`} />
                          <span className={sevText(rec.severity)}>{rec.severity}</span>
                        </span>
                      </td>
                      <td className={`${rowPad} font-medium text-[#e4e7ec] whitespace-nowrap`}>
                        {rec.ap_name}
                      </td>
                      <td className={`${rowPad} font-mono text-[11px] text-[#9ca3af] whitespace-nowrap`}>
                        {rec.band}
                      </td>
                      <td className={`${rowPad} text-[12px] text-[#d1d5db]`}>{rec.issue}</td>
                      <td className={`${rowPad} font-mono text-[11.5px] whitespace-nowrap`}>
                        <span className="text-[#8b93a0]">{rec.current_value}</span>
                        <span className="text-[#6b7280] mx-1.5">→</span>
                        <span className="text-accent font-medium">{rec.recommended_value}</span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11px] text-[#9ca3af] whitespace-nowrap`}>
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate max-w-[320px]" title={rec.unifi_ui_path}>
                            {rec.unifi_ui_path}
                          </span>
                          <button
                            type="button"
                            onClick={(e) => copyPath(e, rec)}
                            className="inline-flex items-center gap-1 rounded border border-[#2a2f38] bg-[#16191f] hover:bg-[#232730] px-1.5 py-0.5 text-[10.5px] text-[#d1d5db] shrink-0"
                            title="Copy UniFi UI path"
                          >
                            {copied ? (
                              <Check className="h-3 w-3 text-emerald-400" />
                            ) : (
                              <Copy className="h-3 w-3" />
                            )}
                            <span>{copied ? "Copied" : "Copy"}</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
