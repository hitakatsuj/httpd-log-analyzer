import React from "react";
import { UploadCloud, FolderOpen, FileArchive, Clock, CheckCircle2 } from "lucide-react";
import type { ImportHistoryRow, ProjectInfo } from "../types";
import { formatBytes, formatDateTime, formatDuration, formatExact } from "../utils/format";

interface ImportTabProps {
  project: ProjectInfo | null;
  history: ImportHistoryRow[];
  isIngesting: boolean;
  onPickFiles: () => void;
  onPickFolder: () => void;
}

export const ImportTab: React.FC<ImportTabProps> = ({
  project,
  history,
  isIngesting,
  onPickFiles,
  onPickFolder,
}) => {
  return (
    <div className="space-y-5">
      {/* Drop Zone Card */}
      <div className="cf-card p-8 border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-cf-orange dark:hover:border-cf-orange transition-colors text-center">
        <div className="mx-auto w-14 h-14 rounded-2xl bg-orange-500/10 text-cf-orange flex items-center justify-center mb-4">
          <UploadCloud className="w-7 h-7" />
        </div>
        <h2 className="text-lg font-bold text-slate-900 dark:text-white">
          Apacheアクセスログをここにドラッグ＆ドロップ
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400 mt-1 max-w-xl mx-auto">
          数GB級のログや複数アーカイブを展開せずにそのままストリーミング並列解析し、
          現在のプロジェクト（<span className="font-semibold text-slate-700 dark:text-slate-200">{project?.name ?? "新規作成"}</span>）へマージします。
        </p>

        <div className="flex flex-wrap items-center justify-center gap-2 mt-4">
          {[".log / .txt", ".gz", ".zip", ".tar.gz / .tgz", "フォルダ一括", "標準・拡張 Combined"].map(
            (badge) => (
              <span
                key={badge}
                className="text-xs px-2.5 py-1 rounded-full bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 font-mono"
              >
                {badge}
              </span>
            )
          )}
        </div>

        <div className="flex flex-wrap items-center justify-center gap-3 mt-6">
          <button
            disabled={isIngesting}
            onClick={onPickFiles}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cf-orange hover:bg-cf-orangeDark text-white font-medium text-sm shadow-sm disabled:opacity-50 transition-colors"
          >
            <FileArchive className="w-4 h-4" /> ログ / アーカイブを選択（複数可）
          </button>
          <button
            disabled={isIngesting}
            onClick={onPickFolder}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-sm font-medium disabled:opacity-50 transition-colors"
          >
            <FolderOpen className="w-4 h-4" /> フォルダごと取り込む
          </button>
        </div>
      </div>

      {/* Import History */}
      <div className="cf-card p-5">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <Clock className="w-4 h-4 text-blue-500" /> 取り込み履歴（{history.length} ファイル）
          </h3>
        </div>
        {history.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-400">
            まだこのプロジェクトにはログが取り込まれていません
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2 font-medium">ファイル名</th>
                  <th className="pb-2 font-medium text-right">サイズ</th>
                  <th className="pb-2 font-medium text-right">解析行数</th>
                  <th className="pb-2 font-medium text-right">スキップ</th>
                  <th className="pb-2 font-medium">ログ期間</th>
                  <th className="pb-2 font-medium text-right">処理時間</th>
                  <th className="pb-2 font-medium text-right">速度</th>
                </tr>
              </thead>
              <tbody>
                {history.map((h) => {
                  const lps = h.duration_ms > 0 ? Math.round((h.parsed_lines * 1000) / h.duration_ms) : 0;
                  return (
                    <tr
                      key={h.id}
                      className="border-b border-slate-100 dark:border-slate-800/70 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                    >
                      <td className="py-2.5 font-mono font-medium flex items-center gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                        <span className="truncate max-w-[260px]" title={h.file_name}>
                          {h.file_name}
                        </span>
                      </td>
                      <td className="py-2.5 text-right font-mono text-slate-500">
                        {formatBytes(h.file_size)}
                      </td>
                      <td className="py-2.5 text-right font-mono font-semibold">
                        {formatExact(h.parsed_lines)}
                      </td>
                      <td className="py-2.5 text-right font-mono text-slate-400">
                        {formatExact(h.skipped_lines)}
                      </td>
                      <td className="py-2.5 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                        {formatDateTime(h.min_ts)} 〜 {formatDateTime(h.max_ts)}
                      </td>
                      <td className="py-2.5 text-right font-mono">
                        {formatDuration(h.duration_ms)}
                      </td>
                      <td className="py-2.5 text-right font-mono text-emerald-600 dark:text-emerald-400">
                        {formatExact(lps)} /s
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
