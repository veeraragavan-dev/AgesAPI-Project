import React from 'react';

export function StatCard({ title, value, subtitle, icon: Icon, accent = 'cyan' }) {
  const accentMap = {
    cyan: 'text-cyber-cyan bg-cyan-500/10 border-cyan-500/20',
    green: 'text-cyber-green bg-emerald-500/10 border-emerald-500/20',
    red: 'text-red-400 bg-red-500/10 border-red-500/20',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
  };

  return (
    <div className="glass-card-hover p-5">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="mt-2.5 text-3xl font-bold tracking-tight text-white">{value}</p>
          {subtitle && <p className="mt-1.5 text-xs text-slate-400">{subtitle}</p>}
        </div>
        {Icon && (
          <div className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border ${accentMap[accent] || accentMap.cyan}`}>
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
    </div>
  );
}
