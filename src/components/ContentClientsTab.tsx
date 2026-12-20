import React, { useMemo, useState } from "react";
import { Download, FileCode2, Link2, MonitorSmartphone } from "lucide-react";
import type { DashboardResponse } from "../types";
import {
  downloadCsv,
  formatBytes,
  formatExact,
  formatNumber,
  formatPercent,
} from "../utils/format";
import { EChartBox } from "./EChartBox";

interface ContentClientsTabProps {
  data: DashboardResponse;
  dark: boolean;
}

export const ContentClientsTab: React.FC<ContentClientsTabProps> = ({ data, dark }) => {
  const [refMode, setRefMode] = useState<"domain" | "url">("domain");
  const totalReqs = Math.max(data.overview.total_requests, 1);

  const contentTypeOption = useMemo(() => {
    const items = data.content_types.slice(0, 10);
    return {
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 100, right: 24, top: 10, bottom: 24 },
      xAxis: {
        type: "value",
        axisLabel: {
          color: dark ? "#94a3b8" : "#64748b",
          fontSize: 11,
          formatter: (v: number) => formatNumber(v),
        },
        splitLine: { lineStyle: { color: dark ? "rgba(148,163,184,0.12)" : "rgba(148,163,184,0.2)" } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: items.map((i) => i.label),
        axisLabel: { color: dark ? "#cbd5e1" : "#334155", fontSize: 11 },
      },
      series: [
        {
          name: "Requests",
          type: "bar",
          barMaxWidth: 18,
          itemStyle: { color: "#0ea5e9", borderRadius: [0, 4, 4, 0] },
          data: items.map((i) => i.requests),
        },
      ],
    };
  }, [data.content_types, dark]);

  const makeDonut = (items: { label: string; requests: number }[], colors: string[]) => ({
    tooltip: { trigger: "item", formatter: "{b}: {c} ({d}%)" },
    legend: {
      bottom: 0,
      type: "scroll",
      textStyle: { color: dark ? "#94a3b8" : "#64748b", fontSize: 11 },
    },
    color: colors,
    series: [
      {
        type: "pie",
        radius: ["48%", "72%"],
        center: ["50%", "42%"],
        itemStyle: { borderRadius: 5, borderColor: dark ? "#0f172a" : "#ffffff", borderWidth: 2 },
        label: { show: false },
        data: items.slice(0, 7).map((i) => ({ name: i.label, value: i.requests })),
      },
    ],
  });

  const deviceOption = useMemo(
    () => makeDonut(data.devices, ["#0051C3", "#F6821F", "#10b981", "#8b5cf6", "#64748b"]),
    [data.devices, dark]
  );
  const browserOption = useMemo(
    () => makeDonut(data.browsers, ["#3b82f6", "#f97316", "#22c55e", "#eab308", "#a855f7", "#ec4899", "#64748b"]),
    [data.browsers, dark]
  );
  const osOption = useMemo(
    () => makeDonut(data.oses, ["#0ea5e9", "#6366f1", "#14b8a6", "#f59e0b", "#ef4444", "#84cc16", "#64748b"]),
    [data.oses, dark]
  );

  const exportPaths = () => {
    downloadCsv(
      "top-paths.csv",
      ["Path", "ContentType", "Requests", "Bytes", "304CacheHits", "4xx", "5xx"],
      data.paths.map((p) => [p.key, p.extra, p.requests, p.bytes, p.cache_hits, p.err_4xx, p.err_5xx])
    );
  };

  return (
    <div className="space-y-5">
      {/* Top Paths + Content Type */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="cf-card p-5 xl:col-span-2">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <FileCode2 className="w-4 h-4 text-cf-orange" /> Top Requested Paths / URLs
            </h2>
            <button
              onClick={exportPaths}
              className="flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Download className="w-3.5 h-3.5" /> CSV
            </button>
          </div>
          <div className="overflow-auto max-h-96">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-white dark:bg-slate-900">
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2 font-medium">Path</th>
                  <th className="pb-2 font-medium">Type</th>
                  <th className="pb-2 font-medium text-right">Requests</th>
                  <th className="pb-2 font-medium text-right">Bandwidth</th>
                  <th className="pb-2 font-medium text-right">Errors</th>
                </tr>
              </thead>
              <tbody>
                {data.paths.slice(0, 60).map((p) => (
                  <tr
                    key={p.key}
                    className="border-b border-slate-100 dark:border-slate-800/70 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="py-2 font-mono max-w-[340px] truncate" title={p.key}>
                      {p.key}
                    </td>
                    <td className="py-2">
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                        {p.extra}
                      </span>
                    </td>
                    <td className="py-2 text-right font-mono font-semibold">
                      {formatExact(p.requests)}
                    </td>
                    <td className="py-2 text-right font-mono text-slate-500">
                      {formatBytes(p.bytes)}
                    </td>
                    <td className="py-2 text-right font-mono text-amber-600 dark:text-amber-400">
                      {p.err_4xx + p.err_5xx > 0 ? formatNumber(p.err_4xx + p.err_5xx) : "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Content Types */}
        <div className="cf-card p-5 flex flex-col">
          <h3 className="text-sm font-semibold mb-2">Content Types</h3>
          <EChartBox option={contentTypeOption} dark={dark} className="w-full h-64" />
          <div className="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800 space-y-1.5 text-xs overflow-auto max-h-36">
            {data.content_types.slice(0, 8).map((ct) => (
              <div key={ct.key} className="flex justify-between">
                <span className="text-slate-600 dark:text-slate-300">{ct.label}</span>
                <span className="font-mono text-slate-500">{formatBytes(ct.bytes)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Devices, Browsers, OS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-2 flex items-center gap-2">
            <MonitorSmartphone className="w-4 h-4 text-blue-500" /> Device Types
          </h3>
          <EChartBox option={deviceOption} dark={dark} className="w-full h-56" />
        </div>
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-2">Browsers</h3>
          <EChartBox option={browserOption} dark={dark} className="w-full h-56" />
        </div>
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-2">Operating Systems</h3>
          <EChartBox option={osOption} dark={dark} className="w-full h-56" />
        </div>
      </div>

      {/* Referers & User Agents */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* Referers */}
        <div className="cf-card p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Link2 className="w-4 h-4 text-emerald-500" /> Top Referers
            </h3>
            <div className="inline-flex rounded-lg bg-slate-100 dark:bg-slate-800 p-0.5 text-xs">
              <button
                onClick={() => setRefMode("domain")}
                className={`px-2.5 py-1 rounded ${
                  refMode === "domain"
                    ? "bg-white dark:bg-slate-700 text-cf-orange font-medium shadow-sm"
                    : "text-slate-500"
                }`}
              >
                Domains
              </button>
              <button
                onClick={() => setRefMode("url")}
                className={`px-2.5 py-1 rounded ${
                  refMode === "url"
                    ? "bg-white dark:bg-slate-700 text-cf-orange font-medium shadow-sm"
                    : "text-slate-500"
                }`}
              >
                Full URLs
              </button>
            </div>
          </div>
          <div className="overflow-auto max-h-80">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-white dark:bg-slate-900">
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2 font-medium">{refMode === "domain" ? "Domain" : "URL"}</th>
                  <th className="pb-2 font-medium text-right">Requests</th>
                  <th className="pb-2 font-medium text-right">Share</th>
                </tr>
              </thead>
              <tbody>
                {(refMode === "domain" ? data.referers : data.referer_urls).map((r) => (
                  <tr
                    key={r.key}
                    className="border-b border-slate-100 dark:border-slate-800/70 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="py-2 font-mono max-w-[360px] truncate" title={r.key}>
                      {r.key}
                    </td>
                    <td className="py-2 text-right font-mono font-semibold">
                      {formatNumber(r.requests)}
                    </td>
                    <td className="py-2 text-right font-mono text-slate-400">
                      {formatPercent((r.requests / totalReqs) * 100)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Top User Agents */}
        <div className="cf-card p-5">
          <h3 className="text-sm font-semibold mb-3">Top User-Agents</h3>
          <div className="overflow-auto max-h-80">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-white dark:bg-slate-900">
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2 font-medium">User-Agent</th>
                  <th className="pb-2 font-medium">Type</th>
                  <th className="pb-2 font-medium text-right">Requests</th>
                </tr>
              </thead>
              <tbody>
                {data.user_agents.map((ua) => (
                  <tr
                    key={ua.key}
                    className="border-b border-slate-100 dark:border-slate-800/70 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="py-2 font-mono text-[11px] max-w-[320px] truncate" title={ua.key}>
                      {ua.key}
                    </td>
                    <td className="py-2 whitespace-nowrap">
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                        {ua.extra}
                      </span>
                    </td>
                    <td className="py-2 text-right font-mono font-semibold">
                      {formatNumber(ua.requests)}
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
