import React, { useMemo } from "react";
import { Download, Globe2, Building2, MapPin } from "lucide-react";
import type { DashboardResponse } from "../types";
import {
  countryFlagEmoji,
  downloadCsv,
  escapeHtml,
  formatBytes,
  formatExact,
  formatNumber,
  formatPercent,
} from "../utils/format";
import {
  alpha2ToMapName,
  ensureWorldMapRegistered,
  mapNameToAlpha2,
} from "../utils/worldMap";
import { EChartBox } from "./EChartBox";

interface GeographyTabProps {
  data: DashboardResponse;
  dark: boolean;
  selectedCountry: string | null;
  onSelectCountry: (code: string | null) => void;
}

export const GeographyTab: React.FC<GeographyTabProps> = ({
  data,
  dark,
  selectedCountry,
  onSelectCountry,
}) => {
  ensureWorldMapRegistered();

  const totalReqs = Math.max(data.overview.total_requests, 1);

  const mapOption = useMemo(() => {
    const mapData = data.countries
      .map((c) => {
        const mapName = alpha2ToMapName(c.key);
        if (!mapName) return null;
        return {
          name: mapName,
          value: c.requests,
          code: c.key,
          bytes: c.bytes,
        };
      })
      .filter(Boolean);

    const maxVal = Math.max(...data.countries.map((c) => c.requests), 1);

    return {
      tooltip: {
        trigger: "item",
        backgroundColor: dark ? "#0f172a" : "#ffffff",
        borderColor: dark ? "#334155" : "#e2e8f0",
        textStyle: { color: dark ? "#f8fafc" : "#0f172a", fontSize: 12 },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        formatter: (params: any) => {
          const val = params.value;
          const safeName = escapeHtml(String(params.name ?? ""));
          const safeCode = escapeHtml(String(params.data?.code ?? ""));
          if (!val || Number.isNaN(val)) {
            return `<div class="font-medium">${safeName}</div><div class="text-slate-400">0 requests</div>`;
          }
          const pct = ((val / totalReqs) * 100).toFixed(2);
          return `
            <div style="font-weight:600;margin-bottom:4px;">${safeName} (${safeCode})</div>
            <div>Requests: <b>${escapeHtml(formatExact(val))}</b> (${pct}%)</div>
            <div>Data: <b>${escapeHtml(formatBytes(params.data?.bytes ?? 0))}</b></div>
          `;
        },
      },
      visualMap: {
        min: 0,
        max: maxVal,
        left: 16,
        bottom: 16,
        text: ["High", "Low"],
        calculable: true,
        textStyle: { color: dark ? "#94a3b8" : "#64748b", fontSize: 11 },
        inRange: {
          color: dark
            ? ["#1e293b", "#1d4ed8", "#0ea5e9", "#f59e0b", "#F6821F"]
            : ["#e0f2fe", "#7dd3fc", "#38bdf8", "#fb923c", "#ea580c"],
        },
      },
      series: [
        {
          name: "Requests by Country",
          type: "map",
          map: "world",
          roam: true,
          scaleLimit: { min: 1, max: 6 },
          emphasis: {
            label: { show: false },
            itemStyle: { areaColor: "#F6821F" },
          },
          itemStyle: {
            areaColor: dark ? "#1e293b" : "#f1f5f9",
            borderColor: dark ? "#334155" : "#cbd5e1",
            borderWidth: 0.6,
          },
          data: mapData,
        },
      ],
    };
  }, [data.countries, dark, totalReqs]);

  const exportCountries = () => {
    downloadCsv(
      "geography-countries.csv",
      ["CountryCode", "Country", "Requests", "SharePercent", "Bytes", "4xx", "5xx"],
      data.countries.map((c) => [
        c.key,
        c.label,
        c.requests,
        ((c.requests / totalReqs) * 100).toFixed(2),
        c.bytes,
        c.err_4xx,
        c.err_5xx,
      ])
    );
  };

  return (
    <div className="space-y-5">
      {/* World Choropleth Map */}
      <div className="cf-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
          <div className="flex items-center gap-2">
            <Globe2 className="w-4 h-4 text-cf-orange" />
            <div>
              <h2 className="text-base font-semibold">Global Traffic Distribution</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                地図上の国をクリックするとグローバルフィルタで絞り込めます（ホイールで拡大縮小・ドラッグで移動）
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {selectedCountry && (
              <button
                onClick={() => onSelectCountry(null)}
                className="text-xs px-2.5 py-1 rounded-full bg-orange-500/15 text-cf-orange font-medium hover:bg-orange-500/25"
              >
                国フィルタ解除: {selectedCountry} ×
              </button>
            )}
            <button
              onClick={exportCountries}
              className="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Download className="w-3.5 h-3.5" /> CSV
            </button>
          </div>
        </div>
        <EChartBox
          option={mapOption}
          dark={dark}
          className="w-full h-[380px]"
          onChartClick={(params) => {
            const code = params?.data?.code || mapNameToAlpha2(params?.name);
            if (code) {
              onSelectCountry(selectedCountry === code ? null : code);
            }
          }}
        />
      </div>

      {/* Countries + Cities + ASNs */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* Top Countries */}
        <div className="cf-card p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Globe2 className="w-4 h-4 text-blue-500" /> Top Countries / Regions
            </h3>
            <span className="text-xs text-slate-400">{data.countries.length} regions</span>
          </div>
          <div className="overflow-auto max-h-96">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-white dark:bg-slate-900">
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2 font-medium">Country</th>
                  <th className="pb-2 font-medium text-right">Requests</th>
                  <th className="pb-2 font-medium w-28 pl-3">Share</th>
                  <th className="pb-2 font-medium text-right">Data</th>
                  <th className="pb-2 font-medium text-right">Errors</th>
                </tr>
              </thead>
              <tbody>
                {data.countries.slice(0, 40).map((c) => {
                  const pct = (c.requests / totalReqs) * 100;
                  const active = selectedCountry === c.key;
                  return (
                    <tr
                      key={c.key}
                      onClick={() => onSelectCountry(active ? null : c.key)}
                      className={`cursor-pointer border-b border-slate-100 dark:border-slate-800/70 transition-colors ${
                        active
                          ? "bg-orange-500/10"
                          : "hover:bg-slate-50 dark:hover:bg-slate-800/50"
                      }`}
                    >
                      <td className="py-2 font-medium">
                        <span className="mr-1.5">{countryFlagEmoji(c.key)}</span>
                        <span>{c.label}</span>
                        <span className="ml-1.5 text-[10px] font-mono text-slate-400">
                          {c.key}
                        </span>
                      </td>
                      <td className="py-2 text-right font-mono font-semibold">
                        {formatNumber(c.requests)}
                      </td>
                      <td className="py-2 pl-3">
                        <div className="flex items-center gap-1.5">
                          <div className="flex-1 h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                            <div
                              className="h-full bg-cf-orange rounded-full"
                              style={{ width: `${Math.min(100, pct)}%` }}
                            />
                          </div>
                          <span className="font-mono text-[11px] text-slate-500 w-10 text-right">
                            {formatPercent(pct)}
                          </span>
                        </div>
                      </td>
                      <td className="py-2 text-right font-mono text-slate-500">
                        {formatBytes(c.bytes)}
                      </td>
                      <td className="py-2 text-right font-mono text-amber-600 dark:text-amber-400">
                        {formatNumber(c.err_4xx + c.err_5xx)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Top ASNs */}
        <div className="cf-card p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Building2 className="w-4 h-4 text-emerald-500" /> Top Networks / ASNs
            </h3>
            <span className="text-xs text-slate-400">DB-IP ASN Lite</span>
          </div>
          <div className="overflow-auto max-h-96">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-white dark:bg-slate-900">
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2 font-medium">ASN</th>
                  <th className="pb-2 font-medium">Organization / ISP</th>
                  <th className="pb-2 font-medium text-right">Requests</th>
                  <th className="pb-2 font-medium text-right">Data</th>
                </tr>
              </thead>
              <tbody>
                {data.asns.map((a) => (
                  <tr
                    key={a.key}
                    className="border-b border-slate-100 dark:border-slate-800/70 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="py-2 font-mono text-blue-600 dark:text-blue-400 whitespace-nowrap pr-2">
                      {a.key}
                    </td>
                    <td className="py-2 truncate max-w-[240px]" title={a.label}>
                      {a.label || "Unknown"}
                    </td>
                    <td className="py-2 text-right font-mono font-semibold">
                      {formatNumber(a.requests)}
                    </td>
                    <td className="py-2 text-right font-mono text-slate-500">
                      {formatBytes(a.bytes)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Top Cities */}
      <div className="cf-card p-5">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <MapPin className="w-4 h-4 text-cf-orange" /> Top Cities
          </h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {data.cities.slice(0, 24).map((city) => {
            const pct = (city.requests / totalReqs) * 100;
            return (
              <div
                key={city.key}
                className="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 dark:bg-slate-800/50 border border-slate-200/60 dark:border-slate-800 text-xs"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span>{countryFlagEmoji(city.extra)}</span>
                  <div className="truncate">
                    <div className="font-medium truncate">{city.label}</div>
                    <div className="text-[11px] text-slate-400">{city.extra}</div>
                  </div>
                </div>
                <div className="text-right font-mono shrink-0 ml-2">
                  <div className="font-semibold">{formatNumber(city.requests)}</div>
                  <div className="text-[11px] text-slate-400">{formatPercent(pct)}</div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
