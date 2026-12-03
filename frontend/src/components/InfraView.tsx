import type {
  SnapshotACLRule,
  SnapshotDNSPolicy,
  SnapshotIspMetricPoint,
  SnapshotPendingDevice,
  SnapshotVPN,
  SnapshotWAN,
} from "../types";
import { formatKbpsAsMbps } from "../utils/networkFormat";

interface Props {
  wans: SnapshotWAN[];
  vpns: SnapshotVPN[];
  pendingDevices: SnapshotPendingDevice[];
  aclRules: SnapshotACLRule[];
  dnsPolicies: SnapshotDNSPolicy[];
  ispMetrics: SnapshotIspMetricPoint[];
  rowPad: string;
  selectedKey: string | null;
  onInspectWan: (wan: SnapshotWAN) => void;
  onInspectVpn: (vpn: SnapshotVPN) => void;
  onInspectPending: (pd: SnapshotPendingDevice) => void;
  onInspectAcl: (acl: SnapshotACLRule) => void;
  onInspectDns: (dns: SnapshotDNSPolicy) => void;
}

function latencyClass(ms: number | null | undefined): string {
  if (ms == null) return "text-[#7e8796]";
  if (ms >= 100) return "text-red-400";
  if (ms >= 50) return "text-amber-300";
  return "text-emerald-400";
}

function lossClass(pct: number | null | undefined): string {
  if (pct == null) return "text-[#7e8796]";
  if (pct >= 2) return "text-red-400";
  if (pct > 0) return "text-amber-300";
  return "text-emerald-400";
}

function uptimeClass(pct: number | null | undefined): string {
  if (pct == null) return "text-[#7e8796]";
  if (pct < 98) return "text-red-400";
  if (pct < 99.5) return "text-amber-300";
  return "text-[#d1d5db]";
}

function vpnStatusClass(status: string): string {
  const s = status.toLowerCase();
  if (s === "up" || s === "connected" || s === "online" || s === "active") return "text-emerald-400";
  if (s === "down" || s === "disconnected" || s === "offline" || s === "error") return "text-red-400";
  return "text-[#9ca3af]";
}

export function InfraView({
  wans,
  vpns,
  pendingDevices,
  aclRules,
  dnsPolicies,
  ispMetrics,
  rowPad,
  selectedKey,
  onInspectWan,
  onInspectVpn,
  onInspectPending,
  onInspectAcl,
  onInspectDns,
}: Props) {
  const sortedAcls = [...aclRules].sort((a, b) => a.index - b.index);
  const latestMetric = ispMetrics.length > 0 ? ispMetrics[ispMetrics.length - 1] : null;

  return (
    <div className="p-3 space-y-3">
      {/* 1. WAN Interfaces & ISP Health */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-[11.5px] font-semibold text-[#e4e7ec]">
              WAN Interfaces &amp; ISP Health
            </span>
            <span className="font-mono text-[11px] text-[#7e8796]">({wans.length})</span>
          </div>
          {latestMetric && (
            <span className="font-mono text-[10.5px] text-[#7e8796]">
              ISP Telemetry: {ispMetrics.length} pt(s) · {latestMetric.metric_time}
            </span>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
              <tr>
                <th className="py-1.5 px-2.5">Name</th>
                <th className="py-1.5 px-2">ISP / ASN</th>
                <th className="py-1.5 px-2">IP</th>
                <th className="py-1.5 px-2">Latency (Avg/Max)</th>
                <th className="py-1.5 px-2">Loss %</th>
                <th className="py-1.5 px-2">Uptime %</th>
                <th className="py-1.5 px-2">Down/Up Mbps</th>
                <th className="py-1.5 px-2.5 text-right">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1e24]">
              {wans.length === 0 ? (
                <tr>
                  <td colSpan={8} className="p-3 text-[12px] text-[#7e8796]">
                    No WAN interfaces reported in the latest snapshot.
                  </td>
                </tr>
              ) : (
                wans.map((w) => {
                  const selected = selectedKey === `wan:${w.id}`;
                  const dl = formatKbpsAsMbps(w.download_kbps);
                  const ul = formatKbpsAsMbps(w.upload_kbps);
                  return (
                    <tr
                      key={w.id}
                      onClick={() => onInspectWan(w)}
                      className={`cursor-pointer ${
                        selected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#15181e]"
                      }`}
                    >
                      <td className={`${rowPad} font-medium text-[#e4e7ec] whitespace-nowrap`}>
                        {w.name}
                      </td>
                      <td className={`${rowPad} whitespace-nowrap`}>
                        <span className="text-[#d1d5db]">{w.isp_name || "-"}</span>
                        {w.isp_asn && (
                          <span className="ml-1.5 font-mono text-[11px] text-[#7e8796]">
                            AS{w.isp_asn}
                          </span>
                        )}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>
                        {w.ip || "-"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] whitespace-nowrap`}>
                        <span className={latencyClass(w.avg_latency_ms)}>
                          {w.avg_latency_ms != null ? `${w.avg_latency_ms.toFixed(1)}ms` : "-"}
                        </span>
                        <span className="text-[#6b7280]">
                          {" / "}
                          {w.max_latency_ms != null ? `${w.max_latency_ms.toFixed(1)}ms` : "-"}
                        </span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] whitespace-nowrap`}>
                        <span className={lossClass(w.packet_loss_pct)}>
                          {w.packet_loss_pct != null ? `${w.packet_loss_pct.toFixed(1)}%` : "-"}
                        </span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] whitespace-nowrap`}>
                        <span className={uptimeClass(w.uptime_pct)}>
                          {w.uptime_pct != null ? `${w.uptime_pct.toFixed(1)}%` : "-"}
                        </span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db] whitespace-nowrap`}>
                        {w.download_kbps != null || w.upload_kbps != null ? `${dl} / ${ul}` : "-"}
                      </td>
                      <td className={`${rowPad} text-right font-mono text-[11px] uppercase whitespace-nowrap`}>
                        <span className={w.enabled ? "text-emerald-400" : "text-[#6b7280]"}>
                          {w.enabled ? "up" : "disabled"}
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

      {/* 2. Pending Adoption Devices */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-[11.5px] font-semibold text-[#e4e7ec]">
              Pending Adoption Devices
            </span>
            <span className="font-mono text-[11px] text-[#7e8796]">({pendingDevices.length})</span>
          </div>
          {pendingDevices.length > 0 && (
            <span className="px-1.5 py-0.5 rounded border border-amber-500/35 bg-amber-500/10 font-mono text-[10.5px] text-amber-300">
              {pendingDevices.length} AWAITING ADOPTION
            </span>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
              <tr>
                <th className="py-1.5 px-2.5">Model</th>
                <th className="py-1.5 px-2">MAC</th>
                <th className="py-1.5 px-2">IP</th>
                <th className="py-1.5 px-2.5">Firmware</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1e24]">
              {pendingDevices.length === 0 ? (
                <tr>
                  <td colSpan={4} className="p-3 text-[12px] text-[#7e8796]">
                    No unadopted devices pending adoption.
                  </td>
                </tr>
              ) : (
                pendingDevices.map((pd) => {
                  const selected = selectedKey === `pending_device:${pd.id}`;
                  return (
                    <tr
                      key={pd.id}
                      onClick={() => onInspectPending(pd)}
                      className={`cursor-pointer ${
                        selected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#15181e]"
                      }`}
                    >
                      <td className={`${rowPad} font-mono text-[12px] text-amber-300 font-medium`}>
                        {pd.model || "Unknown Model"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db]`}>
                        {pd.mac || "-"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                        {pd.ip || "-"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                        {pd.firmware_version || "-"}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* 3. VPN Servers & Site-to-Site Tunnels */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-[11.5px] font-semibold text-[#e4e7ec]">
              VPN Servers &amp; Site-to-Site Tunnels
            </span>
            <span className="font-mono text-[11px] text-[#7e8796]">({vpns.length})</span>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
              <tr>
                <th className="py-1.5 px-2.5">Name</th>
                <th className="py-1.5 px-2 w-32">Type</th>
                <th className="py-1.5 px-2">Remote Subnet</th>
                <th className="py-1.5 px-2 w-28">Status</th>
                <th className="py-1.5 px-2.5 w-20 text-right">Enabled</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1e24]">
              {vpns.length === 0 ? (
                <tr>
                  <td colSpan={5} className="p-3 text-[12px] text-[#7e8796]">
                    No VPN servers or site-to-site tunnels configured.
                  </td>
                </tr>
              ) : (
                vpns.map((v) => {
                  const selected = selectedKey === `vpn:${v.id}`;
                  return (
                    <tr
                      key={v.id}
                      onClick={() => onInspectVpn(v)}
                      className={`cursor-pointer ${
                        selected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#15181e]"
                      }`}
                    >
                      <td className={`${rowPad} font-medium text-[#e4e7ec]`}>{v.name}</td>
                      <td className={`${rowPad} font-mono text-[11px] uppercase text-[#9ca3af]`}>
                        {v.vpn_type.replace(/_/g, "-")}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                        {v.remote_subnet || "-"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11px] uppercase`}>
                        <span className={vpnStatusClass(v.status)}>{v.status}</span>
                      </td>
                      <td className={`${rowPad} text-right font-mono text-[11px] uppercase`}>
                        <span className={v.enabled ? "text-emerald-400" : "text-[#6b7280]"}>
                          {v.enabled ? "on" : "off"}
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

      {/* 4. ACL Rules */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-[11.5px] font-semibold text-[#e4e7ec]">ACL Rules</span>
            <span className="font-mono text-[11px] text-[#7e8796]">({sortedAcls.length})</span>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
              <tr>
                <th className="py-1.5 px-2.5 w-16">Index</th>
                <th className="py-1.5 px-2 w-24">Action</th>
                <th className="py-1.5 px-2">Name</th>
                <th className="py-1.5 px-2">Source</th>
                <th className="py-1.5 px-2">Destination</th>
                <th className="py-1.5 px-2 w-24">Proto</th>
                <th className="py-1.5 px-2.5 w-20 text-right">Enabled</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1e24]">
              {sortedAcls.length === 0 ? (
                <tr>
                  <td colSpan={7} className="p-3 text-[12px] text-[#7e8796]">
                    No switch/network ACL rules configured.
                  </td>
                </tr>
              ) : (
                sortedAcls.map((rule) => {
                  const selected = selectedKey === `acl_rule:${rule.id}`;
                  const permissive =
                    rule.action.toLowerCase() === "allow" ||
                    rule.action.toLowerCase() === "accept";
                  return (
                    <tr
                      key={rule.id}
                      onClick={() => onInspectAcl(rule)}
                      className={`cursor-pointer ${
                        selected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#15181e]"
                      }`}
                    >
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                        {rule.index}
                      </td>
                      <td className={`${rowPad} font-mono text-[11px] uppercase`}>
                        <span className={permissive ? "text-amber-300" : "text-[#9ca3af]"}>
                          {rule.action}
                        </span>
                      </td>
                      <td className={`${rowPad} font-medium text-[#e4e7ec]`}>{rule.name}</td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                        {rule.source}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                        {rule.destination}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                        {rule.protocol}
                      </td>
                      <td className={`${rowPad} text-right font-mono text-[11px] uppercase`}>
                        <span className={rule.enabled ? "text-emerald-400" : "text-[#6b7280]"}>
                          {rule.enabled ? "on" : "off"}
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

      {/* 5. DNS Policies */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-[11.5px] font-semibold text-[#e4e7ec]">DNS Policies</span>
            <span className="font-mono text-[11px] text-[#7e8796]">({dnsPolicies.length})</span>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
              <tr>
                <th className="py-1.5 px-2.5 w-36">Type</th>
                <th className="py-1.5 px-2">Domain</th>
                <th className="py-1.5 px-2">Target</th>
                <th className="py-1.5 px-2 w-20">TTL</th>
                <th className="py-1.5 px-2.5 w-20 text-right">Enabled</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1e24]">
              {dnsPolicies.length === 0 ? (
                <tr>
                  <td colSpan={5} className="p-3 text-[12px] text-[#7e8796]">
                    No custom DNS policies or forwarders configured.
                  </td>
                </tr>
              ) : (
                dnsPolicies.map((dp) => {
                  const selected = selectedKey === `dns_policy:${dp.id}`;
                  return (
                    <tr
                      key={dp.id}
                      onClick={() => onInspectDns(dp)}
                      className={`cursor-pointer ${
                        selected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#15181e]"
                      }`}
                    >
                      <td className={`${rowPad} font-mono text-[11px] text-[#9ca3af] whitespace-nowrap`}>
                        {dp.record_type}
                      </td>
                      <td className={`${rowPad} whitespace-nowrap`}>
                        <span className="font-mono text-[12px] text-[#e4e7ec]">
                          {dp.domain || dp.name || "-"}
                        </span>
                        {dp.name && dp.domain && dp.name !== dp.domain && (
                          <span className="ml-2 text-[11px] text-[#7e8796]">{dp.name}</span>
                        )}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                        {dp.target || "-"}
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af]`}>
                        {dp.ttl != null ? `${dp.ttl}s` : "-"}
                      </td>
                      <td className={`${rowPad} text-right font-mono text-[11px] uppercase`}>
                        <span className={dp.enabled ? "text-emerald-400" : "text-[#6b7280]"}>
                          {dp.enabled ? "on" : "off"}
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
    </div>
  );
}
