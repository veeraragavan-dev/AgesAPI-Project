import React from 'react';

const STYLES = {
  critical: 'bg-red-500/15 text-red-300 border-red-500/30',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
  medium: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/30',
  low: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  info: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
};

export function SeverityBadge({ severity = 'info' }) {
  const key = String(severity).toLowerCase();
  const cls = STYLES[key] || STYLES.info;
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${cls}`}>
      {key}
    </span>
  );
}

const GRADE_STYLES = {
  A: 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30',
  B: 'text-cyan-300 bg-cyan-500/15 border-cyan-500/30',
  C: 'text-yellow-300 bg-yellow-500/15 border-yellow-500/30',
  D: 'text-orange-300 bg-orange-500/15 border-orange-500/30',
  F: 'text-red-300 bg-red-500/15 border-red-500/30',
};

export function GradeBadge({ grade = 'A' }) {
  const g = String(grade || 'A').toUpperCase();
  return (
    <span className={`inline-flex h-7 w-7 items-center justify-center rounded-lg border text-xs font-bold ${GRADE_STYLES[g] || GRADE_STYLES.A}`}>
      {g}
    </span>
  );
}

export function StatusBadge({ status = 'open' }) {
  const key = String(status).toLowerCase();
  const map = {
    open: 'bg-red-500/10 text-red-300 border-red-500/25',
    in_review: 'bg-yellow-500/10 text-yellow-300 border-yellow-500/25',
    resolved: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25',
    accepted_risk: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    completed: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25',
    running: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/25',
    failed: 'bg-red-500/10 text-red-300 border-red-500/25',
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium capitalize ${map[key] || map.open}`}>
      {key.replace('_', ' ')}
    </span>
  );
}

export function MethodBadge({ method = 'GET' }) {
  const m = String(method).toUpperCase();
  const map = {
    GET: 'text-emerald-300 bg-emerald-500/10 border-emerald-500/25',
    POST: 'text-cyan-300 bg-cyan-500/10 border-cyan-500/25',
    PUT: 'text-yellow-300 bg-yellow-500/10 border-yellow-500/25',
    PATCH: 'text-amber-300 bg-amber-500/10 border-amber-500/25',
    DELETE: 'text-red-300 bg-red-500/10 border-red-500/25',
    SPEC: 'text-slate-300 bg-slate-500/15 border-slate-500/30',
    OPTIONS: 'text-sky-300 bg-sky-500/10 border-sky-500/25',
  };
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${map[m] || map.SPEC}`}>
      {m}
    </span>
  );
}
