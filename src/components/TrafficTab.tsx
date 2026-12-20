import React, { useMemo, useState } from "react";
import {
  Activity,
  Users,
  HardDrive,
  Zap,
  AlertTriangle,
  Bot,
  Download,
} from "lucide-react";
import type { DashboardResponse } from "../types";
import {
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

interface TrafficTabProps {
  data: DashboardResponse;
  dark: boolean;
  onSelectStatusClass: (sc: string) => void;
  onSelectMethod: (method: string) => void;
}

type ChartMetric = "status" | "visitors" | "bandwidth" | "bots";

export const TrafficTab: React.FC<TrafficTabProps> = ({
  data,
  dark,
  onSelectStatusClass,
  onSelectMethod,
}) => {
  const [chartMetric, setChartMetric] = useState<ChartMetric>("status");
  const { overview, timeseries, granularity, visitor_timeseries, visitor_granularity } = data;

  const mainChartOption = useMemo(() => {
    const isVisitorChart = chartMetric === "visitors";
    const labels = isVisitorChart
      ? visitor_timeseries.map((p) => formatShortTime(p.ts, visitor_granularity))
      : timeseries.map((p) => formatShortTime(p.ts, granularity));
    const gridColor = dark ? "rgba(148,163,184,0.12)" : "rgba(148,163,184,0.2)";
    const textColor = dark ? "#94a3b8" : "#64748b";

    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let series: any[] = [];
    let yFormatter = (v: number) => formatNumber(v);

    if (chartMetric === "status") {
      series = [
        {
          name: "2xx Success",
          type: "line",
          stack: "req",
          smooth: 0.25,
          showSymbol: false,
          areaStyle: { opacity: 0.35 },
          lineStyle: { width: 1.5 },
          itemStyle: { color: "#10b981" },
          data: timeseries.map((p) => p.s2xx),
        },
        {
          name: "3xx Redirect / Cache",
          type: "line",
          stack: "req",
          smooth: 0.25,
          showSymbol: false,
          areaStyle: { opacity: 0.35 },
          lineStyle: { width: 1.5 },
          itemStyle: { color: "#3b82f6" },
          data: timeseries.map((p) => p.s3xx),
        },
        {
          name: "4xx Client Error",
          type: "line",
          stack: "req",
          smooth: 0.25,
          showSymbol: false,
          areaStyle: { opacity: 0.45 },
          lineStyle: { width: 1.5 },
          itemStyle: { color: "#f59e0b" },
          data: timeseries.map((p) => p.s4xx),
        },
        {
          name: "5xx Server Error",
          type: "line",
          stack: "req",
          smooth: 0.25,
          showSymbol: false,
          areaStyle: { opacity: 0.55 },
          lineStyle: { width: 1.5 },
          itemStyle: { color: "#ef4444" },
          data: timeseries.map((p) => p.s5xx),
        },
      ];
    } else if (chartMetric === "visitors") {
      series = [
        {
          name: "Unique Visitors (IP)",
          type: "line",
          smooth: 0.25,
          showSymbol: false,
          areaStyle: {
            color: {
              type: "linear",
              x: 0,
              y: 0,
              x2: 0,
              y2: 1,
              colorStops: [
                { offset: 0, color: "rgba(246,130,31,0.45)" },
                { offset: 1, color: "rgba(246,130,31,0.02)" },
              ],
            },
          },
          lineStyle: { width: 2.2, color: "#F6821F" },
          itemStyle: { color: "#F6821F" },
          data: visitor_timeseries.map((p) => p.unique_visitors),
        },
      ];
    } else if (chartMetric === "bandwidth") {
      yFormatter = (v: number) => formatBytes(v);
      series = [
        {
          name: "Data Served",
          type: "bar",
          barMaxWidth: 28,
          itemStyle: { color: "#0ea5e9", borderRadius: [3, 3, 0, 0] },
          data: timeseries.map((p) => p.bytes),
        },
      ];
    } else {
      series = [
        {
          name: "Human Traffic",
          type: "line",
          stack: "bot",
          smooth: 0.25,
          showSymbol: false,
          areaStyle: { opacity: 0.35 },
          itemStyle: { color: "#0051C3" },
          data: timeseries.map((p) => Math.max(0, p.requests - p.bot_requests)),
        },
        {
          name: "Bot / Automated",
          type: "line",
          stack: "bot",
          smooth: 0.25,
          showSymbol: false,
          areaStyle: { opacity: 0.4 },
          itemStyle: { color: "#8b5cf6" },
          data: timeseries.map((p) => p.bot_requests),
        },
      ];
    }

    return {
      tooltip: {
        trigger: "axis",
        backgroundColor: dark ? "#0f172a" : "#ffffff",
        borderColor: dark ? "#334155" : "#e2e8f0",
        textStyle: { color: dark ? "#f8fafc" : "#0f172a", fontSize: 12 },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        valueFormatter: (v: any) =>
          chartMetric === "bandwidth" ? formatBytes(Number(v)) : formatExact(Number(v)),
      },
      legend: {
        top: 0,
        right: 10,
        textStyle: { color: textColor, fontSize: 12 },
      },
      grid: { left: 60, right: 20, top: 36, bottom: 56 },
      xAxis: {
        type: "category",
        data: labels,
        axisLabel: { color: textColor, fontSize: 11 },
        axisLine: { lineStyle: { color: gridColor } },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: textColor, fontSize: 11, formatter: yFormatter },
        splitLine: { lineStyle: { color: gridColor } },
      },
      dataZoom: [
        { type: "inside", start: 0, end: 100 },
        {
          type: "slider",
          height: 22,
          bottom: 8,
          borderColor: gridColor,
          textStyle: { color: textColor, fontSize: 10 },
        },
      ],
      series,
    };
  }, [timeseries, granularity, visitor_timeseries, visitor_granularity, chartMetric, dark]);

  const statusDonutOption = useMemo(() => {
    const colorMap: Record<string, string> = {
      "2xx": "#10b981",
      "3xx": "#3b82f6",
      "4xx": "#f59e0b",
      "5xx": "#ef4444",
      other: "#94a3b8",
    };
    return {
      tooltip: { trigger: "item", formatter: "{b}: {c} ({d}%)" },
      legend: {
        bottom: 0,
        textStyle: { color: dark ? "#94a3b8" : "#64748b", fontSize: 12 },
      },
      series: [
        {
          name: "Status",
          type: "pie",
          radius: ["52%", "76%"],
          center: ["50%", "44%"],
          itemStyle: { borderRadius: 6, borderColor: dark ? "#0f172a" : "#ffffff", borderWidth: 2 },
          label: { show: false },
          data: data.status_classes.map((s) => ({
            name: s.key,
            value: s.requests,
            itemStyle: { color: colorMap[s.key] ?? "#64748b" },
          })),
        },
      ],
    };
  }, [data.status_classes, dark]);

  const methodBarOption = useMemo(() => {
    const top = data.methods.slice(0, 8);
    return {
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 68, right: 24, top: 12, bottom: 24 },
      xAxis: {
        type: "value",
        axisLabel: { color: dark ? "#94a3b8" : "#64748b", fontSize: 11, formatter: (v: number) => formatNumber(v) },
        splitLine: { lineStyle: { color: dark ? "rgba(148,163,184,0.12)" : "rgba(148,163,184,0.2)" } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: top.map((m) => m.key),
        axisLabel: { color: dark ? "#cbd5e1" : "#334155", fontWeight: 600, fontSize: 11 },
      },
      series: [
        {
          type: "bar",
          barMaxWidth: 20,
          itemStyle: { color: "#F6821F", borderRadius: [0, 4, 4, 0] },
          data: top.map((m) => m.requests),
        },
      ],
    };
  }, [data.methods, dark]);

  const exportTimeseries = () => {
    downloadCsv(
      "traffic-timeseries.csv",
      ["Timestamp", "Requests", "UniqueVisitors", "Bytes", "2xx", "3xx", "4xx", "5xx", "BotRequests"],
      timeseries.map((p) => [
        formatDateTime(p.ts),
        p.requests,
        p.unique_visitors,
        p.bytes,
        p.s2xx,
        p.s3xx,
        p.s4xx,
        p.s5xx,
        p.bot_requests,
      ])
    );
  };

  return (
    <div className="space-y-5">
      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3.5">
        <KpiCard
          label="Total Requests"
          value={formatNumber(overview.total_requests)}
          sub={`平均 ${overview.avg_rps.toFixed(1)} req/s ・ Peak ${formatNumber(overview.peak_rpm)}/min`}
          icon={<Activity className="w-4 h-4" />}
          accent="orange"
        />
        <KpiCard
          label="Unique Visitors"
          value={formatNumber(overview.unique_visitors)}
          sub="HyperLogLog 高速推定ユニークIP"
          icon={<Users className="w-4 h-4" />}
          accent="blue"
        />
        <KpiCard
          label="Data Served"
          value={formatBytes(overview.total_bytes)}
          sub={`平均 ${formatBytes(overview.total_requests > 0 ? overview.total_bytes / overview.total_requests : 0)} / req`}
          icon={<HardDrive className="w-4 h-4" />}
          accent="blue"
        />
        <KpiCard
          label="304 Cache Rate"
          value={formatPercent(overview.cache_rate)}
          sub={`304 Not Modified: ${formatNumber(overview.cache_hits)}`}
          icon={<Zap className="w-4 h-4" />}
          accent="emerald"
        />
        <KpiCard
          label="Error Rate"
          value={formatPercent(overview.error_rate)}
          sub={`4xx: ${formatNumber(overview.error_4xx)} ・ 5xx: ${formatNumber(overview.error_5xx)}`}
          icon={<AlertTriangle className="w-4 h-4" />}
          accent={overview.error_rate > 5 ? "red" : "amber"}
        />
        <KpiCard
          label="Bot Traffic"
          value={formatPercent(overview.bot_share)}
          sub={`Bot: ${formatNumber(overview.bot_requests)} ・ 脅威: ${formatNumber(overview.security_hits)}`}
          icon={<Bot className="w-4 h-4" />}
          accent="purple"
        />
      </div>

      {/* Main Timeseries Card */}
      <div className="cf-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Web Traffic Over Time
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {formatDateTime(overview.min_ts)} 〜 {formatDateTime(overview.max_ts)}（粒度:{" "}
              {chartMetric === "visitors"
                ? visitor_granularity === "day"
                  ? "1日"
                  : "1時間"
                : granularity === "minute"
                  ? "1分"
                  : granularity === "hour"
                    ? "1時間"
                    : "1日"}
              ・ホイール/バーでズーム可能）
            </p>
          </div>
          <div className="flex items-center gap-2">
            <div className="inline-flex rounded-lg bg-slate-100 dark:bg-slate-800 p-0.5 text-xs font-medium">
              {(
                [
                  ["status", "Requests (Status)"],
                  ["visitors", "Unique Visitors"],
                  ["bandwidth", "Bandwidth"],
                  ["bots", "Human vs Bot"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  onClick={() => setChartMetric(key)}
                  className={`px-3 py-1.5 rounded-md transition-colors ${
                    chartMetric === key
                      ? "bg-white dark:bg-slate-700 text-cf-orange shadow-sm"
                      : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <button
              onClick={exportTimeseries}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              title="CSVエクスポート"
            >
              <Download className="w-4 h-4" />
            </button>
          </div>
        </div>
        <EChartBox option={mainChartOption} dark={dark} className="w-full h-80" />
      </div>

      {/* Breakdown Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Status Class Donut */}
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-1">HTTP Status Classes</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
            クリックでステータス群フィルタを適用
          </p>
          <EChartBox
            option={statusDonutOption}
            dark={dark}
            className="w-full h-56"
            onChartClick={(p) => {
              if (p?.name) onSelectStatusClass(p.name);
            }}
          />
        </div>

        {/* HTTP Methods */}
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-1">HTTP Methods</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
            クリックでメソッドフィルタを適用
          </p>
          <EChartBox
            option={methodBarOption}
            dark={dark}
            className="w-full h-56"
            onChartClick={(p) => {
              if (p?.name) onSelectMethod(p.name);
            }}
          />
        </div>

        {/* Detailed Status Codes + Protocols */}
        <div className="cf-card p-5 flex flex-col">
          <h3 className="text-sm font-semibold mb-3">HTTP Status Codes & Protocols</h3>
          <div className="overflow-auto max-h-56 space-y-1.5 pr-1">
            {data.status_codes.slice(0, 12).map((row) => {
              const pct =
                overview.total_requests > 0
                  ? (row.requests / overview.total_requests) * 100
                  : 0;
              const badgeColor = row.key.startsWith("2")
                ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                : row.key.startsWith("3")
                  ? "bg-blue-500/15 text-blue-600 dark:text-blue-400"
                  : row.key.startsWith("4")
                    ? "bg-amber-500/15 text-amber-600 dark:text-amber-400"
                    : "bg-rose-500/15 text-rose-600 dark:text-rose-400";
              return (
                <div
                  key={row.key}
                  className="flex items-center justify-between text-xs py-1 border-b border-slate-100 dark:border-slate-800/80 last:border-0"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className={`px-1.5 py-0.5 rounded font-mono font-semibold ${badgeColor}`}>
                      {row.key}
                    </span>
                    <span className="text-slate-600 dark:text-slate-300 truncate">
                      {row.label.replace(row.key, "").trim() || "HTTP"}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 font-mono shrink-0">
                    <span className="font-semibold">{formatNumber(row.requests)}</span>
                    <span className="text-slate-400 w-12 text-right">{formatPercent(pct)}</span>
                  </div>
                </div>
              );
            })}
          </div>
          {data.protocols.length > 0 && (
            <div className="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap gap-2">
              {data.protocols.slice(0, 5).map((p) => (
                <span
                  key={p.key}
                  className="text-[11px] px-2 py-0.5 rounded-full bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 font-mono"
                >
                  {p.key}: {formatNumber(p.requests)}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Virtual Hosts if present */}
      {data.vhosts.length > 0 && (
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-3">Virtual Hosts / Domains</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2 font-medium">VirtualHost</th>
                  <th className="pb-2 font-medium text-right">Requests</th>
                  <th className="pb-2 font-medium text-right">Bandwidth</th>
                  <th className="pb-2 font-medium text-right">4xx / 5xx</th>
                </tr>
              </thead>
              <tbody>
                {data.vhosts.slice(0, 15).map((vh) => (
                  <tr
                    key={vh.key}
                    className="border-b border-slate-100 dark:border-slate-800/70 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="py-2 font-mono font-medium">{vh.key}</td>
                    <td className="py-2 text-right font-mono">{formatExact(vh.requests)}</td>
                    <td className="py-2 text-right font-mono">{formatBytes(vh.bytes)}</td>
                    <td className="py-2 text-right font-mono text-amber-600 dark:text-amber-400">
                      {formatNumber(vh.err_4xx)} / {formatNumber(vh.err_5xx)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
