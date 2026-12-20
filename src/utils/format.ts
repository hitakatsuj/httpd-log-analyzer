export function formatNumber(n: number): string {
  if (!Number.isFinite(n)) return "0";
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}K`;
  return Math.round(n).toLocaleString("ja-JP");
}

export function formatExact(n: number): string {
  if (!Number.isFinite(n)) return "0";
  return Math.round(n).toLocaleString("ja-JP");
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  const idx = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1
  );
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function formatPercent(v: number): string {
  if (!Number.isFinite(v)) return "0.0%";
  return `${v.toFixed(v >= 10 ? 1 : 2)}%`;
}

export function formatDateTime(tsSec: number): string {
  if (!tsSec || tsSec <= 0) return "-";
  const d = new Date(tsSec * 1000);
  const pad = (x: number) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatShortTime(tsSec: number, granularity: "minute" | "hour" | "day"): string {
  const d = new Date(tsSec * 1000);
  const pad = (x: number) => String(x).padStart(2, "0");
  if (granularity === "day") {
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }
  return `${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} 秒`;
  const m = Math.floor(s / 60);
  const rem = Math.round(s % 60);
  return `${m}分 ${rem}秒`;
}

export function countryFlagEmoji(code: string): string {
  if (!code || code.length !== 2 || code === "ZZ") return "🌐";
  const up = code.toUpperCase();
  const cp1 = 0x1f1e6 + (up.charCodeAt(0) - 65);
  const cp2 = 0x1f1e6 + (up.charCodeAt(1) - 65);
  if (cp1 < 0x1f1e6 || cp2 < 0x1f1e6) return "🌐";
  return String.fromCodePoint(cp1, cp2);
}

export function escapeHtml(str: string): string {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Neutralize spreadsheet formula injection (CSV Injection):
// Any string starting with =, +, -, @ (including after leading control chars, whitespace, tab, CR, LF)
// or starting with \t / \r / \n is prefixed with a single quote `'`.
const DANGEROUS_FORMULA_PREFIX = /^(?:[\x00-\x1f\s]*[=+\-@]|[\t\r\n])/;

export function escapeCsvCell(v: string | number): string {
  let s = String(v ?? "");
  if (typeof v === "string" && DANGEROUS_FORMULA_PREFIX.test(s)) {
    s = `'${s}`;
  }
  if (s.includes(",") || s.includes('"') || s.includes("\n") || s.includes("\r")) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export type CsvExportNoticeHandler = (type: "ok" | "err", message: string) => void;

let csvExportNotifier: CsvExportNoticeHandler | null = null;

export function setCsvExportNotifier(handler: CsvExportNoticeHandler | null) {
  csvExportNotifier = handler;
}

export function downloadCsv(
  filename: string,
  headers: string[],
  rows: (string | number)[][]
): boolean {
  let url: string | null = null;
  try {
    const csv = [
      headers.map((h) => escapeCsvCell(h)).join(","),
      ...rows.map((r) => r.map((cell) => escapeCsvCell(cell)).join(",")),
    ].join("\r\n");
    const blob = new Blob(["\uFEFF" + csv], { type: "text/csv;charset=utf-8;" });
    url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    const revokeTarget = url;
    setTimeout(() => URL.revokeObjectURL(revokeTarget), 1000);
    csvExportNotifier?.("ok", `CSVをダウンロードフォルダへ保存しました: ${filename}`);
    return true;
  } catch (e) {
    if (url) {
      URL.revokeObjectURL(url);
    }
    const reason = e instanceof Error ? e.message : String(e);
    csvExportNotifier?.("err", `CSVの保存に失敗しました (${filename}): ${reason}`);
    return false;
  }
}
