import { useState } from "react";
import { Activity } from "lucide-react";
import type { SiteTelemetryResponse } from "../types";
import { formatKbpsAsMbps, formatTimestamp } from "../utils/networkFormat";

interface Props {
  data: SiteTelemetryResponse | null;
  loading: boolean;
  error: string | null;
  rowPad: string;
}

const CHART_W = 640;
const CHART_H = 196;
const PAD_L = 44;
const PAD_R = 14;
const PAD_T = 16;
const PAD_B = 26;
const PLOT_W = CHART_W - PAD_L - PAD_R;
const PLOT_H = CHART_H - PAD_T - PAD_B;

function shortTimeLabel(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(11, 16) || iso;
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

function xForIndex(idx: number, count: number): number {
  if (count <= 1) return PAD_L + PLOT_W / 2;
  return PAD_L + (idx / (count - 1)) * PLOT_W;
}

function yForValue(val: number, maxVal: number): number {
  const clamped = Math.max(0, Math.min(maxVal, val));
  return PAD_T + PLOT_H - (clamped / maxVal) * PLOT_H;
}

function buildLineSegments(
  points: Array<{ x: number; y: number | null }>
): string[] {
  const paths: string[] = [];
  let current: string[] = [];
  for (const pt of points) {
    if (pt.y == null) {
      if (current.length >= 2) paths.push(current.join(" "));
      current = [];
    } else {
      current.push(`${pt.x.toFixed(1)},${pt.y.toFixed(1)}`);
    }
  }
  if (current.length >= 2) paths.push(current.join(" "));
  return paths;
}

function buildAreaPolygon(
  points: Array<{ x: number; y: number | null }>
): string | null {
  const valid = points.filter((p): p is { x: number; y: number } => p.y != null);
  if (valid.length < 2) return null;
  const baseY = (PAD_T + PLOT_H).toFixed(1);
  const first = valid[0];
  const last = valid[valid.length - 1];
  const linePts = valid.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  return `${first.x.toFixed(1)},${baseY} ${linePts} ${last.x.toFixed(1)},${baseY}`;
}

function latencyTone(ms: number | null | undefined): string {
  if (ms == null) return "text-[#9ca3af]";
  if (ms >= 100) return "text-red-400";
  if (ms >= 50) return "text-amber-300";
  return "text-emerald-400";
}

function lossTone(pct: number | null | undefined): string {
  if (pct == null) return "text-[#9ca3af]";
  if (pct >= 2) return "text-red-400";
  if (pct > 0) return "text-amber-300";
  return "text-emerald-400";
}

export function TelemetryView({ data, loading, error, rowPad }: Props) {
  const [hoverIspIdx, setHoverIspIdx] = useState<number | null>(null);
  const [hoverSiteIdx, setHoverSiteIdx] = useState<number | null>(null);
  const [tableMode, setTableMode] = useState<"site" | "isp">("site");

  if (loading && !data) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 font-mono text-[12px] text-[#8b93a0]">
          Loading ISP telemetry and posture time-series...
        </div>
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 text-[12px] text-red-400">
          Failed to load telemetry: {error}
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 text-[12.5px] text-[#8b93a0] flex items-center gap-2">
          <Activity className="h-4 w-4 shrink-0 text-[#7e8796]" />
          <span>No historical telemetry recorded for this site yet.</span>
        </div>
      </div>
    );
  }

  const { isp_metrics: ispMetrics, site_metrics: siteMetrics, summary } = data;

  // --- Chart 1: WAN Latency & Packet Loss geometry ---
  const rawLatMax = ispMetrics.reduce((acc, pt) => {
    const a = pt.avg_latency_ms ?? 0;
    const m = pt.max_latency_ms ?? 0;
    return Math.max(acc, a, m);
  }, 0);
  const latYMax = Math.max(20, Math.ceil((rawLatMax * 1.15) / 10) * 10);

  const ispAvgPts = ispMetrics.map((pt, i) => ({
    x: xForIndex(i, ispMetrics.length),
    y: pt.avg_latency_ms != null ? yForValue(pt.avg_latency_ms, latYMax) : null,
  }));
  const ispMaxPts = ispMetrics.map((pt, i) => ({
    x: xForIndex(i, ispMetrics.length),
    y: pt.max_latency_ms != null ? yForValue(pt.max_latency_ms, latYMax) : null,
  }));
  const ispAvgArea = buildAreaPolygon(ispAvgPts);
  const ispAvgLines = buildLineSegments(ispAvgPts);
  const ispMaxLines = buildLineSegments(ispMaxPts);

  const activeIspIdx =
    hoverIspIdx != null && hoverIspIdx < ispMetrics.length
      ? hoverIspIdx
      : ispMetrics.length > 0
      ? ispMetrics.length - 1
      : null;
  const activeIsp = activeIspIdx != null ? ispMetrics[activeIspIdx] : null;

  // --- Chart 2: Posture Score & Wireless Retry geometry ---
  const scorePts = siteMetrics.map((pt, i) => ({
    x: xForIndex(i, siteMetrics.length),
    y: yForValue(pt.score, 100),
  }));
  const retryPts = siteMetrics.map((pt, i) => ({
    x: xForIndex(i, siteMetrics.length),
    y: pt.max_tx_retry_pct != null ? yForValue(pt.max_tx_retry_pct, 100) : null,
  }));
  const scoreArea = buildAreaPolygon(scorePts);
  const scoreLines = buildLineSegments(scorePts);
  const retryLines = buildLineSegments(retryPts);

  const activeSiteIdx =
    hoverSiteIdx != null && hoverSiteIdx < siteMetrics.length
      ? hoverSiteIdx
      : siteMetrics.length > 0
      ? siteMetrics.length - 1
      : null;
  const activeSite = activeSiteIdx != null ? siteMetrics[activeSiteIdx] : null;

  const siteMetricsNewestFirst = [...siteMetrics].reverse();
  const ispMetricsNewestFirst = [...ispMetrics].reverse();

  return (
    <div className="p-3 space-y-3">
      {/* 1. ISP Health Summary Strip */}
      <section className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-2">
        <div className="rounded-lg border border-[#232730] bg-[#121418] px-3 py-2">
          <div className="text-[10.5px] font-mono uppercase text-[#7e8796]">ISP / ASN</div>
          <div className="mt-0.5 font-mono text-[12.5px] font-semibold text-[#f3f4f6] truncate">
            {summary.isp_name || "-"}
          </div>
          <div className="font-mono text-[10.5px] text-[#7e8796]">
            {summary.isp_asn ? `AS${summary.isp_asn}` : "No ASN"}
          </div>
        </div>

        <div className="rounded-lg border border-[#232730] bg-[#121418] px-3 py-2">
          <div className="text-[10.5px] font-mono uppercase text-[#7e8796]">Avg Latency</div>
          <div className={`mt-0.5 font-mono text-[15px] font-semibold ${latencyTone(summary.avg_latency_ms)}`}>
            {summary.avg_latency_ms != null ? `${summary.avg_latency_ms.toFixed(1)}ms` : "-"}
          </div>
          <div className="font-mono text-[10.5px] text-[#7e8796]">
            {ispMetrics.length} window(s)
          </div>
        </div>

        <div className="rounded-lg border border-[#232730] bg-[#121418] px-3 py-2">
          <div className="text-[10.5px] font-mono uppercase text-[#7e8796]">Max Latency</div>
          <div className={`mt-0.5 font-mono text-[15px] font-semibold ${latencyTone(summary.max_latency_ms)}`}>
            {summary.max_latency_ms != null ? `${summary.max_latency_ms.toFixed(1)}ms` : "-"}
          </div>
          <div className="font-mono text-[10.5px] text-[#7e8796]">Peak spike</div>
        </div>

        <div className="rounded-lg border border-[#232730] bg-[#121418] px-3 py-2">
          <div className="text-[10.5px] font-mono uppercase text-[#7e8796]">Avg Packet Loss</div>
          <div className={`mt-0.5 font-mono text-[15px] font-semibold ${lossTone(summary.avg_packet_loss_pct)}`}>
            {summary.avg_packet_loss_pct != null ? `${summary.avg_packet_loss_pct.toFixed(2)}%` : "-"}
          </div>
          <div className="font-mono text-[10.5px] text-[#7e8796]">5m interval avg</div>
        </div>

        <div className="rounded-lg border border-[#232730] bg-[#121418] px-3 py-2">
          <div className="text-[10.5px] font-mono uppercase text-[#7e8796]">Total Downtime</div>
          <div
            className={`mt-0.5 font-mono text-[15px] font-semibold ${
              summary.total_downtime_sec > 0 ? "text-red-400" : "text-emerald-400"
            }`}
          >
            {summary.total_downtime_sec}s
          </div>
          <div className="font-mono text-[10.5px] text-[#7e8796]">Cumulative outage</div>
        </div>

        <div className="rounded-lg border border-[#232730] bg-[#121418] px-3 py-2">
          <div className="text-[10.5px] font-mono uppercase text-[#7e8796]">Outage Windows</div>
          <div
            className={`mt-0.5 font-mono text-[15px] font-semibold ${
              summary.outage_periods > 0 ? "text-red-400" : "text-emerald-400"
            }`}
          >
            {summary.outage_periods}
          </div>
          <div className="font-mono text-[10.5px] text-[#7e8796]">Downtime &gt; 0s</div>
        </div>
      </section>

      {/* 2. Symmetric SVG Time-Series Charts */}
      <section className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        {/* Chart 1: WAN Latency & Packet Loss */}
        <div className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden flex flex-col">
          <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-[11.5px] font-semibold text-[#e4e7ec]">
                WAN Latency &amp; Packet Loss (5m)
              </span>
              <span className="inline-flex items-center gap-2 font-mono text-[10.5px] text-[#7e8796]">
                <span className="inline-flex items-center gap-1">
                  <span className="inline-block w-2.5 h-0.5 bg-[var(--accent)]" />
                  avg
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="inline-block w-2.5 h-0.5 border-t border-dashed border-[#6b7280]" />
                  max
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="inline-block w-2 h-2 rounded-full bg-red-500" />
                  loss/outage
                </span>
              </span>
            </div>
            {activeIsp && (
              <div className="font-mono text-[10.5px] text-[#9ca3af] flex items-center gap-2">
                <span>{shortTimeLabel(activeIsp.metric_time)}</span>
                <span className="text-[#e4e7ec]">
                  {activeIsp.avg_latency_ms != null ? `${activeIsp.avg_latency_ms.toFixed(1)}ms` : "-"}
                </span>
                <span className="text-[#7e8796]">
                  max {activeIsp.max_latency_ms != null ? `${activeIsp.max_latency_ms.toFixed(1)}ms` : "-"}
                </span>
                <span className={lossTone(activeIsp.packet_loss_pct)}>
                  {activeIsp.packet_loss_pct != null ? `${activeIsp.packet_loss_pct.toFixed(1)}%` : "-"}
                </span>
                {activeIsp.downtime_sec > 0 && (
                  <span className="text-red-400">{activeIsp.downtime_sec}s down</span>
                )}
              </div>
            )}
          </div>

          <div className="p-2.5 bg-[#0d0e11]">
            {ispMetrics.length === 0 ? (
              <div className="h-[196px] flex items-center justify-center font-mono text-[11.5px] text-[#7e8796]">
                No ISP 5-minute intervals recorded for this site.
              </div>
            ) : (
              <svg
                viewBox={`0 0 ${CHART_W} ${CHART_H}`}
                className="w-full h-[196px] block select-none"
                role="img"
                aria-label="WAN Latency and Packet Loss Chart"
              >
                {/* Horizontal gridlines + Y labels */}
                {[0, 0.5, 1].map((frac) => {
                  const val = Math.round(latYMax * frac);
                  const y = yForValue(val, latYMax);
                  return (
                    <g key={frac}>
                      <line
                        x1={PAD_L}
                        y1={y}
                        x2={CHART_W - PAD_R}
                        y2={y}
                        stroke="#1d2129"
                        strokeWidth="1"
                      />
                      <text
                        x={PAD_L - 6}
                        y={y + 3.5}
                        textAnchor="end"
                        fill="#7e8796"
                        fontSize="10"
                        fontFamily="ui-monospace, Consolas, monospace"
                      >
                        {val}ms
                      </text>
                    </g>
                  );
                })}

                {/* Area fill under avg latency */}
                {ispAvgArea && <polygon points={ispAvgArea} fill="var(--accent-soft)" />}

                {/* Max latency faint dashed line */}
                {ispMaxLines.map((pts, idx) => (
                  <polyline
                    key={`max-${idx}`}
                    fill="none"
                    stroke="#6b7280"
                    strokeWidth="1.25"
                    strokeDasharray="3 3"
                    points={pts}
                  />
                ))}

                {/* Avg latency line */}
                {ispAvgLines.map((pts, idx) => (
                  <polyline
                    key={`avg-${idx}`}
                    fill="none"
                    stroke="var(--accent)"
                    strokeWidth="2"
                    points={pts}
                  />
                ))}

                {/* Active hover crosshair */}
                {hoverIspIdx != null && hoverIspIdx < ispMetrics.length && (
                  <line
                    x1={xForIndex(hoverIspIdx, ispMetrics.length)}
                    y1={PAD_T}
                    x2={xForIndex(hoverIspIdx, ispMetrics.length)}
                    y2={PAD_T + PLOT_H}
                    stroke="#343b48"
                    strokeWidth="1"
                  />
                )}

                {/* Markers */}
                {ispMetrics.map((pt, i) => {
                  const x = xForIndex(i, ispMetrics.length);
                  const yVal = pt.avg_latency_ms ?? pt.max_latency_ms;
                  if (yVal == null) return null;
                  const y = yForValue(yVal, latYMax);
                  const hasIssue = (pt.packet_loss_pct ?? 0) > 0 || pt.downtime_sec > 0;
                  const isHover = hoverIspIdx === i;
                  return (
                    <circle
                      key={pt.id}
                      cx={x}
                      cy={y}
                      r={hasIssue ? (isHover ? 5.2 : 3.8) : isHover ? 4.2 : 2.2}
                      fill={hasIssue ? "#ef4444" : "var(--accent-text)"}
                      stroke="#0d0e11"
                      strokeWidth="1.2"
                    />
                  );
                })}

                {/* X-axis timestamps */}
                {ispMetrics.length > 0 && (
                  <>
                    <text
                      x={PAD_L}
                      y={CHART_H - 6}
                      textAnchor="start"
                      fill="#7e8796"
                      fontSize="10"
                      fontFamily="ui-monospace, Consolas, monospace"
                    >
                      {shortTimeLabel(ispMetrics[0].metric_time)}
                    </text>
                    {ispMetrics.length > 2 && (
                      <text
                        x={PAD_L + PLOT_W / 2}
                        y={CHART_H - 6}
                        textAnchor="middle"
                        fill="#7e8796"
                        fontSize="10"
                        fontFamily="ui-monospace, Consolas, monospace"
                      >
                        {shortTimeLabel(ispMetrics[Math.floor(ispMetrics.length / 2)].metric_time)}
                      </text>
                    )}
                    {ispMetrics.length > 1 && (
                      <text
                        x={CHART_W - PAD_R}
                        y={CHART_H - 6}
                        textAnchor="end"
                        fill="#7e8796"
                        fontSize="10"
                        fontFamily="ui-monospace, Consolas, monospace"
                      >
                        {shortTimeLabel(ispMetrics[ispMetrics.length - 1].metric_time)}
                      </text>
                    )}
                  </>
                )}

                {/* Invisible hover hit targets */}
                {ispMetrics.map((pt, i) => {
                  const colW = ispMetrics.length <= 1 ? PLOT_W : PLOT_W / ispMetrics.length;
                  const cx = xForIndex(i, ispMetrics.length);
                  return (
                    <rect
                      key={`hit-isp-${pt.id}`}
                      x={Math.max(PAD_L, cx - colW / 2)}
                      y={PAD_T}
                      width={colW}
                      height={PLOT_H}
                      fill="transparent"
                      onMouseEnter={() => setHoverIspIdx(i)}
                      onMouseLeave={() => setHoverIspIdx(null)}
                    />
                  );
                })}
              </svg>
            )}
          </div>
        </div>

        {/* Chart 2: Posture Score & Wireless Retry Trend */}
        <div className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden flex flex-col">
          <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-[11.5px] font-semibold text-[#e4e7ec]">
                Posture Score &amp; AP TX Retry Trend
              </span>
              <span className="inline-flex items-center gap-2 font-mono text-[10.5px] text-[#7e8796]">
                <span className="inline-flex items-center gap-1">
                  <span className="inline-block w-2.5 h-0.5 bg-[var(--accent)]" />
                  score
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="inline-block w-2.5 h-0.5 border-t border-dashed border-amber-400" />
                  max retry %
                </span>
              </span>
            </div>
            {activeSite && (
              <div className="font-mono text-[10.5px] text-[#9ca3af] flex items-center gap-2">
                <span>{shortTimeLabel(activeSite.captured_at)}</span>
                <span className="text-[#f3f4f6]">score {activeSite.score}</span>
                <span className={activeSite.open_crit_high > 0 ? "text-red-400" : "text-emerald-400"}>
                  {activeSite.open_crit_high} C+H
                </span>
                <span className="text-amber-300">
                  retry {activeSite.max_tx_retry_pct != null ? `${activeSite.max_tx_retry_pct.toFixed(1)}%` : "-"}
                </span>
              </div>
            )}
          </div>

          <div className="p-2.5 bg-[#0d0e11]">
            {siteMetrics.length === 0 ? (
              <div className="h-[196px] flex items-center justify-center font-mono text-[11.5px] text-[#7e8796]">
                No sync posture samples recorded yet.
              </div>
            ) : (
              <svg
                viewBox={`0 0 ${CHART_W} ${CHART_H}`}
                className="w-full h-[196px] block select-none"
                role="img"
                aria-label="Posture Score and Wireless Retry Trend Chart"
              >
                {[0, 50, 100].map((val) => {
                  const y = yForValue(val, 100);
                  return (
                    <g key={val}>
                      <line
                        x1={PAD_L}
                        y1={y}
                        x2={CHART_W - PAD_R}
                        y2={y}
                        stroke="#1d2129"
                        strokeWidth="1"
                      />
                      <text
                        x={PAD_L - 6}
                        y={y + 3.5}
                        textAnchor="end"
                        fill="#7e8796"
                        fontSize="10"
                        fontFamily="ui-monospace, Consolas, monospace"
                      >
                        {val}
                      </text>
                    </g>
                  );
                })}

                {scoreArea && <polygon points={scoreArea} fill="var(--accent-soft)" />}

                {retryLines.map((pts, idx) => (
                  <polyline
                    key={`retry-${idx}`}
                    fill="none"
                    stroke="#f59e0b"
                    strokeWidth="1.5"
                    strokeDasharray="4 3"
                    points={pts}
                  />
                ))}

                {scoreLines.map((pts, idx) => (
                  <polyline
                    key={`score-${idx}`}
                    fill="none"
                    stroke="var(--accent)"
                    strokeWidth="2"
                    points={pts}
                  />
                ))}

                {hoverSiteIdx != null && hoverSiteIdx < siteMetrics.length && (
                  <line
                    x1={xForIndex(hoverSiteIdx, siteMetrics.length)}
                    y1={PAD_T}
                    x2={xForIndex(hoverSiteIdx, siteMetrics.length)}
                    y2={PAD_T + PLOT_H}
                    stroke="#343b48"
                    strokeWidth="1"
                  />
                )}

                {siteMetrics.map((pt, i) => {
                  const x = xForIndex(i, siteMetrics.length);
                  const sy = yForValue(pt.score, 100);
                  const isHover = hoverSiteIdx === i;
                  return (
                    <g key={pt.id}>
                      <circle
                        cx={x}
                        cy={sy}
                        r={isHover ? 4.4 : 3}
                        fill="var(--accent-text)"
                        stroke="#0d0e11"
                        strokeWidth="1.2"
                      />
                      {pt.max_tx_retry_pct != null && (
                        <circle
                          cx={x}
                          cy={yForValue(pt.max_tx_retry_pct, 100)}
                          r={isHover ? 3.8 : 2.5}
                          fill="#f59e0b"
                          stroke="#0d0e11"
                          strokeWidth="1"
                        />
                      )}
                    </g>
                  );
                })}

                {siteMetrics.length > 0 && (
                  <>
                    <text
                      x={PAD_L}
                      y={CHART_H - 6}
                      textAnchor="start"
                      fill="#7e8796"
                      fontSize="10"
                      fontFamily="ui-monospace, Consolas, monospace"
                    >
                      {shortTimeLabel(siteMetrics[0].captured_at)}
                    </text>
                    {siteMetrics.length > 1 && (
                      <text
                        x={CHART_W - PAD_R}
                        y={CHART_H - 6}
                        textAnchor="end"
                        fill="#7e8796"
                        fontSize="10"
                        fontFamily="ui-monospace, Consolas, monospace"
                      >
                        {shortTimeLabel(siteMetrics[siteMetrics.length - 1].captured_at)}
                      </text>
                    )}
                  </>
                )}

                {siteMetrics.map((pt, i) => {
                  const colW = siteMetrics.length <= 1 ? PLOT_W : PLOT_W / siteMetrics.length;
                  const cx = xForIndex(i, siteMetrics.length);
                  return (
                    <rect
                      key={`hit-site-${pt.id}`}
                      x={Math.max(PAD_L, cx - colW / 2)}
                      y={PAD_T}
                      width={colW}
                      height={PLOT_H}
                      fill="transparent"
                      onMouseEnter={() => setHoverSiteIdx(i)}
                      onMouseLeave={() => setHoverSiteIdx(null)}
                    />
                  );
                })}
              </svg>
            )}
          </div>
        </div>
      </section>

      {/* 3. Dense Telemetry History Table */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-[11.5px] font-semibold text-[#e4e7ec]">
              Telemetry Sample History
            </span>
            <span className="font-mono text-[11px] text-[#7e8796]">
              ({tableMode === "site" ? siteMetrics.length : ispMetrics.length})
            </span>
          </div>
          <div className="flex rounded-md border border-[#2a2f38] bg-[#0d0e11] p-0.5 font-mono text-[11px]">
            <button
              type="button"
              onClick={() => setTableMode("site")}
              className={`px-2 py-0.5 rounded ${
                tableMode === "site" ? "bg-[#232730] text-white" : "text-[#8b93a0] hover:text-white"
              }`}
            >
              Sync Samples ({siteMetrics.length})
            </button>
            <button
              type="button"
              onClick={() => setTableMode("isp")}
              className={`px-2 py-0.5 rounded ${
                tableMode === "isp" ? "bg-[#232730] text-white" : "text-[#8b93a0] hover:text-white"
              }`}
            >
              ISP 5m Windows ({ispMetrics.length})
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          {tableMode === "site" ? (
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
                <tr>
                  <th className="py-1.5 px-2.5">Captured At</th>
                  <th className="py-1.5 px-2">Score</th>
                  <th className="py-1.5 px-2">Open Crit+High</th>
                  <th className="py-1.5 px-2">Devices (On/Tot)</th>
                  <th className="py-1.5 px-2">Clients (Wi-Fi)</th>
                  <th className="py-1.5 px-2">Max AP Retry %</th>
                  <th className="py-1.5 px-2">WAN Latency</th>
                  <th className="py-1.5 px-2.5 text-right">WAN Loss %</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1b1e24]">
                {siteMetricsNewestFirst.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="p-4 text-center text-[12px] text-[#7e8796]">
                      No sync metric samples stored yet.
                    </td>
                  </tr>
                ) : (
                  siteMetricsNewestFirst.map((m) => (
                    <tr key={m.id} className="hover:bg-[#15181e]">
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>
                        {formatTimestamp(m.captured_at)}
                      </td>
                      <td className={`${rowPad} font-mono text-[12px] font-semibold text-[#f3f4f6]`}>
                        {m.score}
                      </td>
                      <td
                        className={`${rowPad} font-mono text-[11.5px] ${
                          m.open_crit_high > 0 ? "text-red-400" : "text-emerald-400"
                        }`}
                      >
                        {m.open_crit_high}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db]`}>
                        {m.devices_online}/{m.devices_total}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db]`}>
                        {m.client_count} <span className="text-[#7e8796]">({m.wireless_client_count})</span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db]`}>
                        {m.max_tx_retry_pct != null ? `${m.max_tx_retry_pct.toFixed(1)}%` : "-"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] ${latencyTone(m.wan_latency_ms)}`}>
                        {m.wan_latency_ms != null ? `${m.wan_latency_ms.toFixed(1)}ms` : "-"}
                      </td>
                      <td className={`${rowPad} text-right font-mono text-[11.5px] ${lossTone(m.wan_packet_loss_pct)}`}>
                        {m.wan_packet_loss_pct != null ? `${m.wan_packet_loss_pct.toFixed(1)}%` : "-"}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          ) : (
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
                <tr>
                  <th className="py-1.5 px-2.5">Metric Window</th>
                  <th className="py-1.5 px-2">ISP</th>
                  <th className="py-1.5 px-2">Avg Latency</th>
                  <th className="py-1.5 px-2">Max Latency</th>
                  <th className="py-1.5 px-2">Loss %</th>
                  <th className="py-1.5 px-2">Downtime</th>
                  <th className="py-1.5 px-2">Uptime %</th>
                  <th className="py-1.5 px-2.5 text-right">Down/Up Mbps</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1b1e24]">
                {ispMetricsNewestFirst.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="p-4 text-center text-[12px] text-[#7e8796]">
                      No ISP 5-minute intervals stored yet.
                    </td>
                  </tr>
                ) : (
                  ispMetricsNewestFirst.map((m) => (
                    <tr key={m.id} className="hover:bg-[#15181e]">
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>
                        {formatTimestamp(m.metric_time)}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db] whitespace-nowrap`}>
                        {m.isp_name || "-"} {m.isp_asn ? `AS${m.isp_asn}` : ""}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] ${latencyTone(m.avg_latency_ms)}`}>
                        {m.avg_latency_ms != null ? `${m.avg_latency_ms.toFixed(1)}ms` : "-"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] ${latencyTone(m.max_latency_ms)}`}>
                        {m.max_latency_ms != null ? `${m.max_latency_ms.toFixed(1)}ms` : "-"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] ${lossTone(m.packet_loss_pct)}`}>
                        {m.packet_loss_pct != null ? `${m.packet_loss_pct.toFixed(1)}%` : "-"}
                      </td>
                      <td
                        className={`${rowPad} font-mono text-[11.5px] ${
                          m.downtime_sec > 0 ? "text-red-400 font-semibold" : "text-[#8b93a0]"
                        }`}
                      >
                        {m.downtime_sec}s
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db]`}>
                        {m.uptime_pct != null ? `${m.uptime_pct.toFixed(1)}%` : "-"}
                      </td>
                      <td className={`${rowPad} text-right font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>
                        {m.download_kbps != null || m.upload_kbps != null
                          ? `${formatKbpsAsMbps(m.download_kbps)} / ${formatKbpsAsMbps(m.upload_kbps)}`
                          : "-"}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}
