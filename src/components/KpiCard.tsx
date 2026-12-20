import React from "react";

interface KpiCardProps {
  label: string;
  value: string;
  sub?: string;
  icon: React.ReactNode;
  accent?: "orange" | "blue" | "emerald" | "red" | "amber" | "purple";
}

const ACCENT_MAP = {
  orange: "bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/20",
  blue: "bg-blue-500/10 text-blue-600 dark:text-blue-400 border-blue-500/20",
  emerald: "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20",
  red: "bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/20",
  amber: "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20",
  purple: "bg-violet-500/10 text-violet-600 dark:text-violet-400 border-violet-500/20",
};

export const KpiCard: React.FC<KpiCardProps> = ({
  label,
  value,
  sub,
  icon,
  accent = "orange",
}) => {
  return (
    <div className="cf-card p-4 flex flex-col justify-between gap-2 hover:border-slate-300 dark:hover:border-slate-700 transition-colors">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
          {label}
        </span>
        <div className={`p-1.5 rounded-lg border ${ACCENT_MAP[accent]}`}>
          {icon}
        </div>
      </div>
      <div>
        <div className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white font-mono">
          {value}
        </div>
        {sub && (
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1 truncate">
            {sub}
          </div>
        )}
      </div>
    </div>
  );
};
