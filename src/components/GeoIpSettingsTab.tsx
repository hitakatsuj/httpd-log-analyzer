import React, { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import {
  Database,
  RefreshCw,
  Upload,
  Search,
  CheckCircle2,
  XCircle,
  Sparkles,
  Folder,
} from "lucide-react";
import type { AppInfo, GeoIpStatus, GeoUpdateProgress, ProjectInfo } from "../types";
import { countryFlagEmoji, formatBytes, formatDateTime } from "../utils/format";

interface GeoIpSettingsTabProps {
  geoStatus: GeoIpStatus | null;
  geoProgress: GeoUpdateProgress | null;
  appInfo: AppInfo | null;
  activeProject: ProjectInfo | null;
  onRefreshGeoStatus: () => Promise<void>;
  onRefreshDashboard: () => Promise<void>;
}

export const GeoIpSettingsTab: React.FC<GeoIpSettingsTabProps> = ({
  geoStatus,
  geoProgress,
  appInfo,
  activeProject,
  onRefreshGeoStatus,
  onRefreshDashboard,
}) => {
  const [updating, setUpdating] = useState(false);
  const [remapping, setRemapping] = useState(false);
  const [notice, setNotice] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [testIp, setTestIp] = useState("1.1.1.1");
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const [lookupResult, setLookupResult] = useState<any>(null);

  const handleOnlineUpdate = async () => {
    setUpdating(true);
    setNotice(null);
    try {
      await invoke<GeoIpStatus>("update_geoip_online");
      await onRefreshGeoStatus();
      setNotice({
        type: "ok",
        text: "最新の DB-IP Lite (City + ASN) をダウンロードして適用しました。",
      });
    } catch (e) {
      setNotice({ type: "err", text: `更新に失敗しました: ${String(e)}` });
    } finally {
      setUpdating(false);
    }
  };

  const handleManualImport = async () => {
    setNotice(null);
    const selected = await open({
      multiple: false,
      title: "MMDBファイル (.mmdb / .mmdb.gz) を選択",
      filters: [{ name: "MaxMind / DB-IP MMDB", extensions: ["mmdb", "gz"] }],
    });
    if (!selected || typeof selected !== "string") return;
    try {
      const [msg] = await invoke<[string, GeoIpStatus]>("import_geoip_file", {
        filePath: selected,
      });
      await onRefreshGeoStatus();
      setNotice({ type: "ok", text: msg });
    } catch (e) {
      setNotice({ type: "err", text: `読み込みエラー: ${String(e)}` });
    }
  };

  const handleRemap = async () => {
    if (!activeProject) return;
    setRemapping(true);
    setNotice(null);
    try {
      const count = await invoke<number>("remap_project_geoip", {
        projectId: activeProject.id,
      });
      await onRefreshDashboard();
      setNotice({
        type: "ok",
        text: `プロジェクト「${activeProject.name}」の ${count.toLocaleString()} 件のIPレコードを最新GeoIPで再マッピングしました。`,
      });
    } catch (e) {
      setNotice({ type: "err", text: `再マッピング失敗: ${String(e)}` });
    } finally {
      setRemapping(false);
    }
  };

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testIp.trim()) return;
    const res = await invoke("test_geoip_lookup", { ip: testIp.trim() });
    setLookupResult(res);
  };

  const renderDbCard = (title: string, info: GeoIpStatus["city"] | undefined) => (
    <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-800/40 space-y-2">
      <div className="flex items-center justify-between">
        <span className="font-semibold text-sm">{title}</span>
        {info?.loaded ? (
          <span className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 font-medium">
            <CheckCircle2 className="w-3.5 h-3.5" /> Loaded
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-600 dark:text-rose-400 font-medium">
            <XCircle className="w-3.5 h-3.5" /> Missing
          </span>
        )}
      </div>
      {info?.loaded ? (
        <div className="text-xs space-y-1 text-slate-600 dark:text-slate-300">
          <div>
            <span className="text-slate-400">種別:</span>{" "}
            <span className="font-mono font-medium">{info.database_type}</span>
          </div>
          <div>
            <span className="text-slate-400">ビルド日時:</span>{" "}
            <span className="font-mono">{formatDateTime(info.build_epoch)}</span>
          </div>
          <div>
            <span className="text-slate-400">サイズ:</span>{" "}
            <span className="font-mono">{formatBytes(info.file_size)}</span>
          </div>
          <div className="truncate" title={info.file_path}>
            <span className="text-slate-400">パス:</span>{" "}
            <span className="font-mono text-[11px]">{info.file_path}</span>
          </div>
        </div>
      ) : (
        <div className="text-xs text-slate-400">
          geoip/ フォルダに .mmdb ファイルが見つかりません。下の「最新に自動更新」で取得できます。
        </div>
      )}
    </div>
  );

  return (
    <div className="space-y-5 max-w-5xl">
      {/* GeoIP Status & Update */}
      <div className="cf-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold flex items-center gap-2">
              <Database className="w-4 h-4 text-cf-orange" /> GeoIP データベース管理
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              DB-IP Lite（City + ASN）または MaxMind GeoLite2 互換の `.mmdb` データベースをいつでも更新・差し替えできます。
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              disabled={updating}
              onClick={handleOnlineUpdate}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cf-orange hover:bg-cf-orangeDark text-white text-xs font-medium shadow-sm disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${updating ? "animate-spin" : ""}`} />
              最新に自動更新 (DB-IP Lite)
            </button>
            <button
              disabled={updating}
              onClick={handleManualImport}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium"
            >
              <Upload className="w-3.5 h-3.5" /> .mmdb を手動差し替え
            </button>
          </div>
        </div>

        {updating && geoProgress && (
          <div className="p-3 rounded-lg bg-orange-500/10 border border-orange-500/20 space-y-1.5">
            <div className="flex justify-between text-xs font-medium text-cf-orange">
              <span>{geoProgress.message}</span>
              <span className="font-mono">{geoProgress.percent.toFixed(0)}%</span>
            </div>
            <div className="w-full h-2 rounded-full bg-orange-500/20 overflow-hidden">
              <div
                className="h-full bg-cf-orange transition-all duration-150"
                style={{ width: `${Math.min(100, geoProgress.percent)}%` }}
              />
            </div>
          </div>
        )}

        {notice && (
          <div
            className={`p-3 rounded-lg text-xs border ${
              notice.type === "ok"
                ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-700 dark:text-emerald-300"
                : "bg-rose-500/10 border-rose-500/25 text-rose-700 dark:text-rose-300"
            }`}
          >
            {notice.text}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {renderDbCard("City / Country Database", geoStatus?.city)}
          {renderDbCard("ASN / Network Database", geoStatus?.asn)}
        </div>

        {/* Remap existing project */}
        {activeProject && (
          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-slate-500 dark:text-slate-400">
              GeoIP更新後に、保存済みプロジェクト「<span className="font-semibold text-slate-700 dark:text-slate-200">{activeProject.name}</span>」のIP一覧（Security &amp; Bots タブ）へ最新GeoIP情報を再反映できます。
              <div className="text-[11px] text-slate-400 mt-0.5">
                ※ 再マッピング対象は保存済みIP一覧のみです。世界地図・国・都市・ASN集計へ反映するにはログを再取り込みしてください。
              </div>
            </div>
            <button
              disabled={remapping}
              onClick={handleRemap}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5 text-cf-orange" />
              {remapping ? "再マッピング中..." : "現在プロジェクトのIPを再マッピング"}
            </button>
          </div>
        )}
      </div>

      {/* Live IP Lookup Tester */}
      <div className="cf-card p-5 space-y-3">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Search className="w-4 h-4 text-blue-500" /> GeoIP 動作確認テスター
        </h3>
        <form onSubmit={handleLookup} className="flex gap-2">
          <input
            type="text"
            value={testIp}
            onChange={(e) => setTestIp(e.target.value)}
            placeholder="IPアドレスを入力 (例: 1.1.1.1, 8.8.8.8, 2001:4860:4860::8888)"
            className="flex-1 px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 focus:outline-none focus:ring-2 focus:ring-cf-orange/40"
          />
          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-medium hover:opacity-90"
          >
            検索
          </button>
        </form>
        {lookupResult && (
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <div>
              <div className="text-slate-400">Country</div>
              <div className="font-semibold mt-0.5">
                {countryFlagEmoji(lookupResult.country_code)} {lookupResult.country_name} ({lookupResult.country_code})
              </div>
            </div>
            <div>
              <div className="text-slate-400">City</div>
              <div className="font-semibold mt-0.5">{lookupResult.city_name}</div>
            </div>
            <div>
              <div className="text-slate-400">ASN / Organization</div>
              <div className="font-semibold mt-0.5 truncate" title={lookupResult.as_org}>
                {lookupResult.asn > 0 ? `AS${lookupResult.asn} ` : ""}
                {lookupResult.as_org}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Coordinates</div>
              <div className="font-mono mt-0.5">
                {Number(lookupResult.lat).toFixed(3)}, {Number(lookupResult.lon).toFixed(3)}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Portable Storage & Attribution */}
      <div className="cf-card p-5 space-y-3 text-xs">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Folder className="w-4 h-4 text-emerald-500" /> ポータブル構成・システム情報
        </h3>
        {appInfo && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px] text-slate-600 dark:text-slate-300">
            <div><span className="text-slate-400">Version:</span> v{appInfo.version}</div>
            <div><span className="text-slate-400">Parallel Threads:</span> {appInfo.cpu_threads} cores (Rayon)</div>
            <div className="md:col-span-2 truncate"><span className="text-slate-400">Base Dir:</span> {appInfo.base_dir}</div>
            <div className="md:col-span-2 truncate"><span className="text-slate-400">GeoIP Dir:</span> {appInfo.geoip_dir}</div>
            <div className="md:col-span-2 truncate"><span className="text-slate-400">SQLite DB:</span> {appInfo.db_path}</div>
          </div>
        )}
        <div className="pt-2 border-t border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
          IP Geolocation by{" "}
          <span className="font-semibold text-slate-700 dark:text-slate-200">DB-IP (https://db-ip.com)</span>{" "}
          — Licensed under{" "}
          <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
            CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)
          </span>
          .
        </div>
      </div>
    </div>
  );
};
