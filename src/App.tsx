import React, { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";
import {
  BarChart3,
  Globe2,
  FileCode2,
  ShieldAlert,
  UploadCloud,
  Database,
  Plus,
  Trash2,
  Sun,
  Moon,
  Search,
  FilterX,
  FolderPlus,
  X,
  Loader2,
  Activity,
} from "lucide-react";
import type {
  AnalyticsFilter,
  AppInfo,
  DashboardResponse,
  GeoIpStatus,
  GeoUpdateProgress,
  ImportHistoryRow,
  IngestProgressEvent,
  IngestSummary,
  NavTab,
  ProjectInfo,
} from "./types";
import {
  formatBytes,
  formatDuration,
  formatExact,
  formatNumber,
  setCsvExportNotifier,
} from "./utils/format";
import { TrafficTab } from "./components/TrafficTab";
import { GeographyTab } from "./components/GeographyTab";
import { ContentClientsTab } from "./components/ContentClientsTab";
import { SecurityBotsTab } from "./components/SecurityBotsTab";
import { ImportTab } from "./components/ImportTab";
import { GeoIpSettingsTab } from "./components/GeoIpSettingsTab";

type RangePreset = "all" | "24h" | "7d" | "30d";

export default function App() {
  const [dark, setDark] = useState<boolean>(() => {
    return localStorage.getItem("aa-theme") === "dark";
  });
  const [activeTab, setActiveTab] = useState<NavTab>("traffic");
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [projects, setProjects] = useState<ProjectInfo[]>([]);
  const [activeProjectId, setActiveProjectId] = useState<number | null>(null);
  const [dashboard, setDashboard] = useState<DashboardResponse | null>(null);
  const [importHistory, setImportHistory] = useState<ImportHistoryRow[]>([]);
  const [geoStatus, setGeoStatus] = useState<GeoIpStatus | null>(null);
  const [geoProgress, setGeoProgress] = useState<GeoUpdateProgress | null>(null);
  const [loadingDash, setLoadingDash] = useState(false);

  // Filters
  const [rangePreset, setRangePreset] = useState<RangePreset>("all");
  const [botMode, setBotMode] = useState<"all" | "human" | "bot">("all");
  const [country, setCountry] = useState<string | null>(null);
  const [statusClass, setStatusClass] = useState<string | null>(null);
  const [method, setMethod] = useState<string | null>(null);
  const [searchInput, setSearchInput] = useState("");
  const [appliedSearch, setAppliedSearch] = useState<string | null>(null);

  // Drag & Drop + Ingestion state
  const [isDragging, setIsDragging] = useState(false);
  const [isIngesting, setIsIngesting] = useState(false);
  const [ingestProgress, setIngestProgress] = useState<IngestProgressEvent | null>(null);
  const [toast, setToast] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  // New project dialog
  const [showNewProj, setShowNewProj] = useState(false);
  const [newProjName, setNewProjName] = useState("");

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("aa-theme", dark ? "dark" : "light");
  }, [dark]);

  const showToast = useCallback((type: "ok" | "err", text: string) => {
    setToast({ type, text });
    setTimeout(() => {
      setToast((cur) => (cur?.text === text ? null : cur));
    }, 5500);
  }, []);

  useEffect(() => {
    setCsvExportNotifier(showToast);
    return () => setCsvExportNotifier(null);
  }, [showToast]);

  const refreshProjects = useCallback(async (selectId?: number) => {
    const list = await invoke<ProjectInfo[]>("list_projects");
    setProjects(list);
    if (selectId !== undefined) {
      setActiveProjectId(selectId);
    } else {
      setActiveProjectId((prev) => {
        if (prev && list.some((p) => p.id === prev)) return prev;
        return list.length > 0 ? list[0].id : null;
      });
    }
  }, []);

  const refreshGeoStatus = useCallback(async () => {
    const st = await invoke<GeoIpStatus>("get_geoip_status");
    setGeoStatus(st);
  }, []);

  useEffect(() => {
    invoke<AppInfo>("get_app_info").then(setAppInfo).catch(console.error);
    refreshProjects().catch(console.error);
    refreshGeoStatus().catch(console.error);
  }, [refreshProjects, refreshGeoStatus]);

  const activeProject = useMemo(
    () => projects.find((p) => p.id === activeProjectId) ?? null,
    [projects, activeProjectId]
  );

  // Compute time range from preset relative to project's max_ts
  const timeBounds = useMemo(() => {
    if (!activeProject || activeProject.max_ts <= 0 || rangePreset === "all") {
      return { start_ts: null, end_ts: null };
    }
    const end = activeProject.max_ts;
    const span =
      rangePreset === "24h"
        ? 86400
        : rangePreset === "7d"
          ? 7 * 86400
          : 30 * 86400;
    return { start_ts: Math.max(0, end - span), end_ts: end };
  }, [activeProject, rangePreset]);

  const refreshDashboard = useCallback(async () => {
    if (!activeProjectId) {
      setDashboard(null);
      setImportHistory([]);
      return;
    }
    setLoadingDash(true);
    try {
      const filter: AnalyticsFilter = {
        project_id: activeProjectId,
        start_ts: timeBounds.start_ts,
        end_ts: timeBounds.end_ts,
        bot_mode: botMode,
        country,
        status_class: statusClass,
        method,
        search: appliedSearch,
      };
      const [dash, hist] = await Promise.all([
        invoke<DashboardResponse>("query_dashboard", { filter }),
        invoke<ImportHistoryRow[]>("get_import_history", { projectId: activeProjectId }),
      ]);
      setDashboard(dash);
      setImportHistory(hist);
    } catch (e) {
      showToast("err", `データ取得エラー: ${String(e)}`);
    } finally {
      setLoadingDash(false);
    }
  }, [
    activeProjectId,
    timeBounds,
    botMode,
    country,
    statusClass,
    method,
    appliedSearch,
    showToast,
  ]);

  useEffect(() => {
    refreshDashboard();
  }, [refreshDashboard]);

  // Listen to backend progress events
  useEffect(() => {
    const un1 = listen<IngestProgressEvent>("ingest-progress", (ev) => {
      setIngestProgress(ev.payload);
    });
    const un2 = listen<GeoUpdateProgress>("geoip-update-progress", (ev) => {
      setGeoProgress(ev.payload);
    });
    return () => {
      un1.then((f) => f());
      un2.then((f) => f());
    };
  }, []);

  const runIngest = useCallback(
    async (paths: string[]) => {
      if (paths.length === 0 || isIngesting) return;

      // Auto-create a project if none exists
      let targetProjectId = activeProjectId;
      if (!targetProjectId) {
        const firstName =
          paths[0].split(/[\\/]/).pop()?.replace(/\.(log|txt|gz|zip|tar\.gz|tgz)$/i, "") ||
          "Default Project";
        const created = await invoke<ProjectInfo>("create_project", {
          name: firstName,
        });
        targetProjectId = created.id;
        await refreshProjects(created.id);
      }

      setIsIngesting(true);
      setIngestProgress({
        project_id: targetProjectId,
        stage: "scanning",
        current_file: "ファイルをスキャン中...",
        file_index: 0,
        total_files: paths.length,
        bytes_read: 0,
        total_bytes: 0,
        percent: 0,
        parsed_lines: 0,
        skipped_lines: 0,
        lines_per_sec: 0,
        elapsed_ms: 0,
      });

      try {
        const summary = await invoke<IngestSummary>("ingest_log_files", {
          projectId: targetProjectId,
          paths,
        });
        await refreshProjects(targetProjectId);
        await refreshDashboard();
        if (summary.cancelled) {
          showToast("err", "ログ解析をキャンセルしました。");
        } else if (summary.warnings && summary.warnings.length > 0) {
          showToast(
            "err",
            `${formatExact(summary.parsed_lines)} 行を解析（一部中断: ${summary.warnings[0]}）`
          );
          if (activeTab === "import" && summary.parsed_lines > 0) {
            setActiveTab("traffic");
          }
        } else {
          showToast(
            "ok",
            `${formatExact(summary.parsed_lines)} 行を解析完了（${formatDuration(summary.duration_ms)}）`
          );
          if (activeTab === "import") {
            setActiveTab("traffic");
          }
        }
      } catch (e) {
        showToast("err", `解析エラー: ${String(e)}`);
      } finally {
        setIsIngesting(false);
        setIngestProgress(null);
      }
    },
    [activeProjectId, activeTab, isIngesting, refreshDashboard, refreshProjects, showToast]
  );

  // Tauri native OS drag-and-drop listener (zero-copy file paths!)
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (event.payload.type === "over" || event.payload.type === "enter") {
          setIsDragging(true);
        } else if (event.payload.type === "leave") {
          setIsDragging(false);
        } else if (event.payload.type === "drop") {
          setIsDragging(false);
          const dropped = event.payload.paths;
          if (dropped && dropped.length > 0) {
            runIngest(dropped);
          }
        }
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(console.error);
    return () => {
      if (unlisten) unlisten();
    };
  }, [runIngest]);

  const handlePickFiles = async () => {
    const selected = await open({
      multiple: true,
      title: "Apacheアクセスログ / 圧縮アーカイブを選択",
      filters: [
        {
          name: "Apache Logs & Archives",
          extensions: ["log", "txt", "gz", "tgz", "zip"],
        },
        { name: "All Files", extensions: ["*"] },
      ],
    });
    if (!selected) return;
    const paths = Array.isArray(selected) ? selected : [selected];
    runIngest(paths);
  };

  const handlePickFolder = async () => {
    const selected = await open({
      directory: true,
      multiple: false,
      title: "ログファイルが入ったフォルダを選択",
    });
    if (!selected || typeof selected !== "string") return;
    runIngest([selected]);
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProjName.trim()) return;
    try {
      const p = await invoke<ProjectInfo>("create_project", { name: newProjName.trim() });
      setNewProjName("");
      setShowNewProj(false);
      await refreshProjects(p.id);
      setActiveTab("import");
    } catch (err) {
      showToast("err", String(err));
    }
  };

  const handleDeleteProject = async (id: number, name: string) => {
    if (!window.confirm(`プロジェクト「${name}」と解析データを削除しますか？`)) return;
    await invoke("delete_project", { projectId: id });
    await refreshProjects();
  };

  const clearFilters = () => {
    setRangePreset("all");
    setBotMode("all");
    setCountry(null);
    setStatusClass(null);
    setMethod(null);
    setSearchInput("");
    setAppliedSearch(null);
  };

  const hasActiveFilters =
    rangePreset !== "all" ||
    botMode !== "all" ||
    country !== null ||
    statusClass !== null ||
    method !== null ||
    appliedSearch !== null;

  const navItems: { id: NavTab; label: string; icon: React.ReactNode }[] = [
    { id: "traffic", label: "Traffic Overview", icon: <BarChart3 className="w-4 h-4" /> },
    { id: "geography", label: "Geography & ASN", icon: <Globe2 className="w-4 h-4" /> },
    { id: "content", label: "Content & Clients", icon: <FileCode2 className="w-4 h-4" /> },
    { id: "security", label: "Security & Bots", icon: <ShieldAlert className="w-4 h-4" /> },
    { id: "import", label: "Import & Sources", icon: <UploadCloud className="w-4 h-4" /> },
    { id: "geoip", label: "GeoIP & Settings", icon: <Database className="w-4 h-4" /> },
  ];

  const isEmptyProject = !activeProject || activeProject.total_requests === 0;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Sidebar */}
      <aside className="w-64 shrink-0 bg-slate-900 text-slate-200 flex flex-col border-r border-slate-800">
        {/* Brand */}
        <div className="px-4 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cf-orange to-amber-500 flex items-center justify-center shadow-md shadow-orange-500/20">
              <Activity className="w-4 h-4 text-white" />
            </div>
            <div>
              <div className="font-bold text-sm tracking-tight text-white leading-none">
                httpd Log Analyzer
              </div>
              <div className="text-[10px] text-slate-400 mt-1">
                High-Speed Log Intelligence
              </div>
            </div>
          </div>
          <button
            onClick={() => setDark((d) => !d)}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
            title="テーマ切替"
          >
            {dark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>

        {/* Project Switcher */}
        <div className="p-3 border-b border-slate-800 space-y-2">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400 uppercase tracking-wider px-1">
            <span>Projects</span>
            <button
              onClick={() => setShowNewProj(true)}
              className="p-1 rounded hover:bg-slate-800 text-slate-300 hover:text-cf-orange"
              title="新規プロジェクト作成"
            >
              <Plus className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="space-y-1 max-h-40 overflow-y-auto">
            {projects.length === 0 ? (
              <div className="text-xs text-slate-500 px-2 py-2">
                ログをドロップして開始
              </div>
            ) : (
              projects.map((p) => {
                const selected = p.id === activeProjectId;
                return (
                  <div
                    key={p.id}
                    onClick={() => setActiveProjectId(p.id)}
                    className={`group flex items-center justify-between px-2.5 py-2 rounded-lg text-xs cursor-pointer transition-colors ${
                      selected
                        ? "bg-slate-800 text-white font-medium border border-slate-700"
                        : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="truncate">{p.name}</div>
                      <div className="text-[10px] text-slate-500 font-mono">
                        {formatNumber(p.total_requests)} req · {formatBytes(p.total_bytes)}
                      </div>
                    </div>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeleteProject(p.id, p.name);
                      }}
                      className="opacity-0 group-hover:opacity-100 p-1 text-slate-500 hover:text-rose-400"
                      title="プロジェクト削除"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                );
              })
            )}
          </div>
          <button
            onClick={handlePickFiles}
            disabled={isIngesting}
            className="w-full flex items-center justify-center gap-1.5 py-2 rounded-lg bg-cf-orange hover:bg-cf-orangeDark text-white text-xs font-semibold shadow-sm transition-colors disabled:opacity-50"
          >
            <FolderPlus className="w-3.5 h-3.5" /> ログを追加投入
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium transition-colors ${
                  active
                    ? "bg-orange-500/15 text-cf-orange border border-orange-500/25"
                    : "text-slate-400 hover:text-white hover:bg-slate-800/70"
                }`}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* GeoIP Status Footer */}
        <div
          onClick={() => setActiveTab("geoip")}
          className="p-3 border-t border-slate-800 cursor-pointer hover:bg-slate-800/60 transition-colors"
        >
          <div className="flex items-center justify-between text-[11px]">
            <span className="text-slate-400">GeoIP Engine</span>
            <span
              className={`w-2 h-2 rounded-full ${
                geoStatus?.city.loaded ? "bg-emerald-400" : "bg-amber-400"
              }`}
            />
          </div>
          <div className="text-[11px] font-mono text-slate-300 truncate mt-0.5">
            {geoStatus?.city.loaded ? geoStatus.city.database_type : "Not Loaded"}
          </div>
          <div className="text-[10px] text-slate-500">
            {geoStatus?.asn.loaded ? "City + ASN Active" : "Click to configure"}
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Global Filter Header */}
        <header className="shrink-0 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-5 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            {/* Time Preset */}
            <div className="inline-flex rounded-lg bg-slate-100 dark:bg-slate-800 p-0.5 text-xs font-medium">
              {(
                [
                  ["all", "All"],
                  ["24h", "24h"],
                  ["7d", "7d"],
                  ["30d", "30d"],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  onClick={() => setRangePreset(k)}
                  className={`px-2.5 py-1 rounded-md transition-colors ${
                    rangePreset === k
                      ? "bg-white dark:bg-slate-700 text-cf-orange shadow-sm"
                      : "text-slate-500 hover:text-slate-900 dark:hover:text-white"
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>

            {/* Bot Toggle */}
            <div className="inline-flex rounded-lg bg-slate-100 dark:bg-slate-800 p-0.5 text-xs font-medium">
              {(
                [
                  ["all", "All Traffic"],
                  ["human", "Humans"],
                  ["bot", "Bots"],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  onClick={() => setBotMode(k)}
                  className={`px-2.5 py-1 rounded-md transition-colors ${
                    botMode === k
                      ? "bg-white dark:bg-slate-700 text-blue-600 dark:text-blue-400 shadow-sm"
                      : "text-slate-500 hover:text-slate-900 dark:hover:text-white"
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>

            {/* Country Select */}
            <select
              value={country ?? "ALL"}
              onChange={(e) => setCountry(e.target.value === "ALL" ? null : e.target.value)}
              className="text-xs px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 focus:outline-none focus:ring-2 focus:ring-cf-orange/40"
            >
              <option value="ALL">すべての国</option>
              {dashboard?.available_countries.map((c) => (
                <option key={c.code} value={c.code}>
                  {c.code} - {c.name} ({formatNumber(c.requests)})
                </option>
              ))}
            </select>

            {/* Status Class Select */}
            <select
              value={statusClass ?? "ALL"}
              onChange={(e) => setStatusClass(e.target.value === "ALL" ? null : e.target.value)}
              className="text-xs px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
            >
              <option value="ALL">全ステータス</option>
              <option value="2xx">2xx Success</option>
              <option value="3xx">3xx Redirect/Cache</option>
              <option value="4xx">4xx Client Error</option>
              <option value="5xx">5xx Server Error</option>
            </select>

            {/* Method Select */}
            <select
              value={method ?? "ALL"}
              onChange={(e) => setMethod(e.target.value === "ALL" ? null : e.target.value)}
              className="text-xs px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
            >
              <option value="ALL">全メソッド</option>
              {(dashboard?.available_methods ?? ["GET", "POST", "HEAD"]).map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>

            {hasActiveFilters && (
              <button
                onClick={clearFilters}
                className="inline-flex items-center gap-1 text-xs px-2.5 py-1.5 rounded-lg bg-rose-500/10 text-rose-600 dark:text-rose-400 hover:bg-rose-500/20"
              >
                <FilterX className="w-3.5 h-3.5" /> リセット
              </button>
            )}
          </div>

          {/* Search box */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setAppliedSearch(searchInput.trim() || null);
            }}
            className="flex items-center gap-1.5"
          >
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => {
                  setSearchInput(e.target.value);
                  if (e.target.value === "") setAppliedSearch(null);
                }}
                placeholder="パス / IP / リファラー検索..."
                className="pl-8 pr-3 py-1.5 w-56 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 focus:outline-none focus:ring-2 focus:ring-cf-orange/40"
              />
            </div>
            {loadingDash && <Loader2 className="w-4 h-4 animate-spin text-cf-orange" />}
          </form>
          {(country || statusClass || method) && (
            <div className="w-full text-[11px] text-slate-500 dark:text-slate-400 pt-0.5">
              ※ 国・ステータス・メソッドフィルタは概要・時系列・国別集計に適用されます（パス・都市・ASN・クライアント等は期間・Bot・検索フィルタで絞り込まれます）。
            </div>
          )}
        </header>

        {/* Scrollable View */}
        <main className="flex-1 overflow-y-auto p-5">
          {activeTab === "geoip" ? (
            <GeoIpSettingsTab
              geoStatus={geoStatus}
              geoProgress={geoProgress}
              appInfo={appInfo}
              activeProject={activeProject}
              onRefreshGeoStatus={refreshGeoStatus}
              onRefreshDashboard={refreshDashboard}
            />
          ) : activeTab === "import" || isEmptyProject ? (
            <ImportTab
              project={activeProject}
              history={importHistory}
              isIngesting={isIngesting}
              onPickFiles={handlePickFiles}
              onPickFolder={handlePickFolder}
            />
          ) : !dashboard ? (
            <div className="h-full flex items-center justify-center text-sm text-slate-400">
              <Loader2 className="w-5 h-5 animate-spin mr-2" /> データを読み込み中...
            </div>
          ) : activeTab === "traffic" ? (
            <TrafficTab
              data={dashboard}
              dark={dark}
              onSelectStatusClass={(sc) =>
                setStatusClass((prev) => (prev === sc ? null : sc))
              }
              onSelectMethod={(m) => setMethod((prev) => (prev === m ? null : m))}
            />
          ) : activeTab === "geography" ? (
            <GeographyTab
              data={dashboard}
              dark={dark}
              selectedCountry={country}
              onSelectCountry={setCountry}
            />
          ) : activeTab === "content" ? (
            <ContentClientsTab data={dashboard} dark={dark} />
          ) : (
            <SecurityBotsTab data={dashboard} dark={dark} />
          )}
        </main>
      </div>

      {/* Fullscreen Drag & Drop Overlay */}
      {isDragging && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center pointer-events-none">
          <div className="border-2 border-dashed border-cf-orange bg-slate-900/90 rounded-2xl p-12 text-center max-w-md shadow-2xl">
            <UploadCloud className="w-14 h-14 text-cf-orange mx-auto mb-4 animate-bounce" />
            <div className="text-xl font-bold text-white">ログファイルをドロップして解析</div>
            <p className="text-xs text-slate-300 mt-2">
              .log / .txt / .gz / .zip / .tar.gz / フォルダに対応（数GBでもゼロコピー高速解析）
            </p>
          </div>
        </div>
      )}

      {/* Ingestion Progress Modal */}
      {isIngesting && ingestProgress && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="cf-card w-full max-w-lg p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Loader2 className="w-5 h-5 text-cf-orange animate-spin" />
                <div>
                  <h3 className="font-bold text-sm">高速並列ログ解析を実行中...</h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-[340px]">
                    [{ingestProgress.file_index}/{ingestProgress.total_files}] {ingestProgress.current_file}
                  </p>
                </div>
              </div>
              <span className="font-mono text-lg font-bold text-cf-orange">
                {ingestProgress.percent.toFixed(1)}%
              </span>
            </div>

            <div className="w-full h-2.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-cf-orange to-amber-400 transition-all duration-150"
                style={{ width: `${Math.min(100, ingestProgress.percent)}%` }}
              />
            </div>

            <div className="grid grid-cols-3 gap-3 text-xs bg-slate-50 dark:bg-slate-800/60 p-3 rounded-lg">
              <div>
                <div className="text-slate-400">解析行数</div>
                <div className="font-mono font-bold text-sm mt-0.5">
                  {formatExact(ingestProgress.parsed_lines)}
                </div>
              </div>
              <div>
                <div className="text-slate-400">処理速度</div>
                <div className="font-mono font-bold text-sm mt-0.5 text-emerald-500">
                  {formatExact(Math.round(ingestProgress.lines_per_sec))} /s
                </div>
              </div>
              <div>
                <div className="text-slate-400">読み込み</div>
                <div className="font-mono font-bold text-sm mt-0.5">
                  {formatBytes(ingestProgress.bytes_read)}
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>経過: {formatDuration(ingestProgress.elapsed_ms)} ・ スキップ: {formatExact(ingestProgress.skipped_lines)}</span>
              <button
                onClick={() => invoke("cancel_ingest")}
                className="px-3 py-1.5 rounded-lg border border-rose-500/30 text-rose-500 hover:bg-rose-500/10 font-medium"
              >
                キャンセル
              </button>
            </div>
          </div>
        </div>
      )}

      {/* New Project Modal */}
      {showNewProj && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateProject}
            className="cf-card w-full max-w-sm p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-sm">新規プロジェクト作成</h3>
              <button
                type="button"
                onClick={() => setShowNewProj(false)}
                className="text-slate-400 hover:text-slate-600"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <input
              autoFocus
              type="text"
              value={newProjName}
              onChange={(e) => setNewProjName(e.target.value)}
              placeholder="例: Production Web 2026-11"
              className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 focus:outline-none focus:ring-2 focus:ring-cf-orange/40"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowNewProj(false)}
                className="px-3.5 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700"
              >
                キャンセル
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 text-xs rounded-lg bg-cf-orange hover:bg-cf-orangeDark text-white font-semibold"
              >
                作成
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Toast Notification */}
      {toast && (
        <div
          className={`fixed bottom-5 right-5 z-50 px-4 py-3 rounded-xl shadow-lg text-xs font-medium flex items-center gap-2 border ${
            toast.type === "ok"
              ? "bg-slate-900 text-white border-emerald-500/40"
              : "bg-rose-950 text-rose-100 border-rose-500/50"
          }`}
        >
          <span>{toast.text}</span>
          <button onClick={() => setToast(null)} className="opacity-70 hover:opacity-100">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}
    </div>
  );
}
