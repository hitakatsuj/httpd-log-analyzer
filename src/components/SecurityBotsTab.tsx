import React, { useMemo, useState } from "react";
import {
  ShieldAlert,
  Bot,
  Radar,
  Flame,
  Download,
  AlertOctagon,
} from "lucide-react";
import type { DashboardResponse } from "../types";
import {
  countryFlagEmoji,
  downloadCsv,
  formatBytes,
  formatDateTime,
  formatExact,
  formatNumber,
  formatPercent,
  formatShortTime,
} from "../utils/format";
import { EChartBox } from "./EChartBox";
import { KpiCard } from "./KpiCard";

interface SecurityBotsTabProps {
  data: DashboardResponse;
  dark: boolean;
}

export const SecurityBotsTab: React.FC<SecurityBotsTabProps> = ({ data, dark }) => {
  const [ipTab, setIpTab] = useState<"suspicious" | "top">("suspicious");

  const threatTimelineOption = useMemo(() => {
    return {
      tooltip: { trigger: "axis" },
      grid: { left: 56, right: 20, top: 20, bottom: 32 },
      xAxis: {
        type: "category",
        data: data.security_timeseries.map((p) => formatShortTime(p.ts, "hour")),
        axisLabel: { color: dark ? "#94a3b8" : "#64748b", fontSize: 11 },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: dark ? "#94a3b8" : "#64748b", fontSize: 11, formatter: (v: number) => formatNumber(v) },
        splitLine: { lineStyle: { color: dark ? "rgba(148,163,184,0.12)" : "rgba(148,163,184,0.2)" } },
      },
      series: [
        {
          name: "Security Events",
          type: "bar",
          barMaxWidth: 24,
          itemStyle: { color: "#ef4444", borderRadius: [3, 3, 0, 0] },
          data: data.security_timeseries.map((p) => p.requests),
        },
      ],
    };
  }, [data.security_timeseries, dark]);

  const threatCatOption = useMemo(() => {
    return {
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 148, right: 24, top: 12, bottom: 24 },
      xAxis: {
        type: "value",
        axisLabel: { color: dark ? "#94a3b8" : "#64748b", fontSize: 11, formatter: (v: number) => formatNumber(v) },
        splitLine: { lineStyle: { color: dark ? "rgba(148,163,184,0.12)" : "rgba(148,163,184,0.2)" } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: data.security_categories.map((c) => c.category),
        axisLabel: { color: dark ? "#cbd5e1" : "#334155", fontSize: 11 },
      },
      series: [
        {
          type: "bar",
          barMaxWidth: 18,
          itemStyle: { color: "#f43f5e", borderRadius: [0, 4, 4, 0] },
          data: data.security_categories.map((c) => c.requests),
        },
      ],
    };
  }, [data.security_categories, dark]);

  const botCatOption = useMemo(() => {
    return {
      tooltip: { trigger: "item", formatter: "{b}: {c} ({d}%)" },
      legend: {
        bottom: 0,
        type: "scroll",
        textStyle: { color: dark ? "#94a3b8" : "#64748b", fontSize: 11 },
      },
      color: ["#8b5cf6", "#ec4899", "#3b82f6", "#10b981", "#f59e0b", "#ef4444", "#64748b"],
      series: [
        {
          type: "pie",
          radius: ["48%", "74%"],
          center: ["50%", "42%"],
          itemStyle: { borderRadius: 5, borderColor: dark ? "#0f172a" : "#ffffff", borderWidth: 2 },
          label: { show: false },
          data: data.bot_categories.map((b) => ({ name: b.label, value: b.requests })),
        },
      ],
    };
  }, [data.bot_categories, dark]);

  const ipRows = ipTab === "suspicious" ? data.suspicious_ips : data.top_ips;

  const exportIps = () => {
    downloadCsv(
      `${ipTab}-ips.csv`,
      ["IP", "Country", "City", "ASN", "Organization", "Requests", "PeakRPM", "4xx", "5xx", "Threats", "Bot", "Bytes", "TopUA"],
      ipRows.map((ip) => [
        ip.ip,
        ip.country_code,
        ip.city_name,
        ip.asn ? `AS${ip.asn}` : "",
        ip.as_org,
        ip.requests,
        ip.peak_rpm,
        ip.err_4xx,
        ip.err_5xx,
        ip.security_hits,
        ip.bot_name || (ip.is_bot ? "Bot" : "Human"),
        ip.bytes,
        ip.top_ua,
      ])
    );
  };

  return (
    <div className="space-y-5">
      {/* Security KPIs */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <KpiCard
          label="Suspicious / Threat Hits"
          value={formatNumber(data.overview.security_hits)}
          sub={`全リクエストの ${formatPercent(
            data.overview.total_requests > 0
              ? (data.overview.security_hits / data.overview.total_requests) * 100
              : 0
          )}`}
          icon={<ShieldAlert className="w-4 h-4" />}
          accent="red"
        />
        <KpiCard
          label="High-Risk / Rate IPs"
          value={formatExact(data.suspicious_ips.length)}
          sub="脅威検出・高RPM・高エラー率IP"
          icon={<Flame className="w-4 h-4" />}
          accent="amber"
        />
        <KpiCard
          label="Bot & Automated Traffic"
          value={formatNumber(data.overview.bot_requests)}
          sub={`シェア ${formatPercent(data.overview.bot_share)}（AI/検索/スクリプト含む）`}
          icon={<Bot className="w-4 h-4" />}
          accent="purple"
        />
        <KpiCard
          label="4xx / 5xx Errors"
          value={formatNumber(data.overview.error_4xx + data.overview.error_5xx)}
          sub={`4xx: ${formatNumber(data.overview.error_4xx)} ・ 5xx: ${formatNumber(data.overview.error_5xx)}`}
          icon={<AlertOctagon className="w-4 h-4" />}
          accent="orange"
        />
      </div>

      {/* Threat Timeline + Categories */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-2 flex items-center gap-2">
            <Radar className="w-4 h-4 text-rose-500" /> Threat / Probe Events Over Time
          </h3>
          {data.security_timeseries.length > 0 ? (
            <EChartBox option={threatTimelineOption} dark={dark} className="w-full h-60" />
          ) : (
            <div className="h-60 flex items-center justify-center text-xs text-slate-400">
              この条件では不審な攻撃パターンは検出されませんでした
            </div>
          )}
        </div>
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-2">Threat Categories (WAF Rules)</h3>
          {data.security_categories.length > 0 ? (
            <EChartBox option={threatCatOption} dark={dark} className="w-full h-60" />
          ) : (
            <div className="h-60 flex items-center justify-center text-xs text-slate-400">
              検出イベントなし
            </div>
          )}
        </div>
      </div>

      {/* Bot Categories + Top Bots */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-2">Bot Categories</h3>
          <EChartBox option={botCatOption} dark={dark} className="w-full h-60" />
        </div>
        <div className="cf-card p-5 lg:col-span-2">
          <h3 className="text-sm font-semibold mb-3">Top Bots & Crawlers</h3>
          <div className="overflow-auto max-h-60">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-white dark:bg-slate-900">
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2 font-medium">Bot Name</th>
                  <th className="pb-2 font-medium">Category</th>
                  <th className="pb-2 font-medium text-right">Requests</th>
                  <th className="pb-2 font-medium text-right">Bandwidth</th>
                  <th className="pb-2 font-medium text-right">Errors</th>
                </tr>
              </thead>
              <tbody>
                {data.bots.map((b) => (
                  <tr
                    key={b.key}
                    className="border-b border-slate-100 dark:border-slate-800/70 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="py-2 font-medium">{b.label}</td>
                    <td className="py-2">
                      <span
                        className={`text-[10px] px-2 py-0.5 rounded-full font-medium ${
                          b.extra === "Security Scanner"
                            ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                            : b.extra === "AI Crawler"
                              ? "bg-violet-500/15 text-violet-600 dark:text-violet-400"
                              : b.extra === "Search Engine"
                                ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                                : "bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
                        }`}
                      >
                        {b.extra}
                      </span>
                    </td>
                    <td className="py-2 text-right font-mono font-semibold">
                      {formatExact(b.requests)}
                    </td>
                    <td className="py-2 text-right font-mono text-slate-500">
                      {formatBytes(b.bytes)}
                    </td>
                    <td className="py-2 text-right font-mono text-amber-600 dark:text-amber-400">
                      {formatNumber(b.err_4xx + b.err_5xx)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Suspicious & Top IPs Table */}
      <div className="cf-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-slate-800 p-0.5 text-xs font-medium">
            <button
              onClick={() => setIpTab("suspicious")}
              className={`px-3 py-1.5 rounded-md transition-colors ${
                ipTab === "suspicious"
                  ? "bg-white dark:bg-slate-700 text-rose-500 shadow-sm"
                  : "text-slate-500 hover:text-slate-900 dark:hover:text-white"
              }`}
            >
              不審・高頻度IP ({data.suspicious_ips.length})
            </button>
            <button
              onClick={() => setIpTab("top")}
              className={`px-3 py-1.5 rounded-md transition-colors ${
                ipTab === "top"
                  ? "bg-white dark:bg-slate-700 text-cf-orange shadow-sm"
                  : "text-slate-500 hover:text-slate-900 dark:hover:text-white"
              }`}
            >
              全アクセス上位IP ({data.top_ips.length})
            </button>
          </div>
          <button
            onClick={exportIps}
            className="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <Download className="w-3.5 h-3.5" /> CSV
          </button>
        </div>
        <div className="overflow-auto max-h-96">
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-white dark:bg-slate-900">
              <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <th className="pb-2 font-medium">IP Address</th>
                <th className="pb-2 font-medium">Geo / ASN</th>
                <th className="pb-2 font-medium text-right">Requests</th>
                <th className="pb-2 font-medium text-right">Peak RPM</th>
                <th className="pb-2 font-medium text-right">Threats</th>
                <th className="pb-2 font-medium text-right">4xx / 5xx</th>
                <th className="pb-2 font-medium">Client / UA</th>
              </tr>
            </thead>
            <tbody>
              {ipRows.map((ip) => (
                <tr
                  key={ip.ip}
                  className="border-b border-slate-100 dark:border-slate-800/70 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                >
                  <td className="py-2 font-mono font-semibold whitespace-nowrap">{ip.ip}</td>
                  <td className="py-2 max-w-[240px]">
                    <div className="truncate">
                      <span className="mr-1">{countryFlagEmoji(ip.country_code)}</span>
                      <span>{ip.country_code}</span>
                      {ip.city_name && ip.city_name !== "Unknown" && (
                        <span className="text-slate-400"> · {ip.city_name}</span>
                      )}
                    </div>
                    <div className="text-[10px] text-slate-400 truncate" title={ip.as_org}>
                      {ip.asn > 0 ? `AS${ip.asn} ` : ""}
                      {ip.as_org}
                    </div>
                  </td>
                  <td className="py-2 text-right font-mono font-semibold">
                    {formatExact(ip.requests)}
                  </td>
                  <td className="py-2 text-right font-mono">
                    <span
                      className={
                        ip.peak_rpm >= 60 ? "text-rose-500 font-bold" : "text-slate-600 dark:text-slate-300"
                      }
                    >
                      {formatExact(ip.peak_rpm)}/m
                    </span>
                  </td>
                  <td className="py-2 text-right font-mono">
                    {ip.security_hits > 0 ? (
                      <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-600 dark:text-rose-400 font-semibold">
                        {formatNumber(ip.security_hits)}
                      </span>
                    ) : (
                      <span className="text-slate-400">0</span>
                    )}
                  </td>
                  <td className="py-2 text-right font-mono text-amber-600 dark:text-amber-400 whitespace-nowrap">
                    {formatNumber(ip.err_4xx)} / {formatNumber(ip.err_5xx)}
                  </td>
                  <td className="py-2 max-w-[260px]">
                    {ip.is_bot && (
                      <span className="inline-block mr-1.5 text-[10px] px-1.5 py-0.5 rounded bg-violet-500/15 text-violet-600 dark:text-violet-400">
                        {ip.bot_name || "Bot"}
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-slate-500 truncate block" title={ip.top_ua}>
                      {ip.top_ua}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Security Event Samples + Top Error Paths */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-3">Detected Threat Samples</h3>
          <div className="overflow-auto max-h-80 space-y-2">
            {data.security_samples.length === 0 ? (
              <div className="text-xs text-slate-400 py-8 text-center">検出サンプルなし</div>
            ) : (
              data.security_samples.map((ev, idx) => (
                <div
                  key={`${ev.bucket_ts}-${ev.category}-${idx}`}
                  className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/50 border border-slate-200/70 dark:border-slate-800 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-600 dark:text-rose-400 font-semibold text-[11px]">
                        {ev.category}
                      </span>
                      <span className="font-mono text-slate-500">
                        {countryFlagEmoji(ev.country_code)} {ev.sample_ip}
                      </span>
                    </div>
                    <span className="font-mono font-semibold text-rose-500">
                      {formatExact(ev.requests)} hits
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-700 dark:text-slate-200 break-all">
                    [{ev.sample_status}] {ev.sample_path}
                  </div>
                  <div className="flex justify-between text-[10px] text-slate-400">
                    <span className="truncate max-w-[320px]">{ev.sample_ua}</span>
                    <span className="shrink-0 ml-2">{formatDateTime(ev.bucket_ts)}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-3">Top Error URLs (4xx / 5xx)</h3>
          <div className="overflow-auto max-h-80">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-white dark:bg-slate-900">
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2 font-medium">Path</th>
                  <th className="pb-2 font-medium text-right">4xx</th>
                  <th className="pb-2 font-medium text-right">5xx</th>
                  <th className="pb-2 font-medium text-right">Total</th>
                </tr>
              </thead>
              <tbody>
                {data.error_paths.map((p) => (
                  <tr
                    key={p.key}
                    className="border-b border-slate-100 dark:border-slate-800/70 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="py-2 font-mono max-w-[320px] truncate" title={p.key}>
                      {p.key}
                    </td>
                    <td className="py-2 text-right font-mono text-amber-600 dark:text-amber-400">
                      {formatNumber(p.err_4xx)}
                    </td>
                    <td className="py-2 text-right font-mono text-rose-600 dark:text-rose-400">
                      {formatNumber(p.err_5xx)}
                    </td>
                    <td className="py-2 text-right font-mono text-slate-500">
                      {formatNumber(p.requests)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
