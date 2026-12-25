import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  RefreshCw,
  ScanLine,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import apiClient, { getErrorMessage } from '../api/client';
import { EmptyState } from '../components/EmptyState';
import { GradeBadge, SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { StatCard } from '../components/StatCard';

const SEV_COLORS = {
  critical: '#EF4444',
  high: '#F97316',
  medium: '#EAB308',
  low: '#22D3EE',
  info: '#64748B',
};

export default function DashboardPage() {
  const navigate = useNavigate();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchStats = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await apiClient.get('/dashboard/stats');
      setData(res.data);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStats();
  }, []);

  if (loading) {
    return (
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="glass-card h-28 animate-pulse bg-navy-800/40" />
        ))}
      </div>
    );
  }

  if (error) {
    return (
      <div className="glass-card p-6 text-center">
        <AlertTriangle className="mx-auto h-8 w-8 text-red-400" />
        <p className="mt-2 text-sm text-red-200">{error}</p>
        <button type="button" onClick={fetchStats} className="btn-secondary mt-4">
          <RefreshCw className="h-4 w-4" /> Retry
        </button>
      </div>
    );
  }

  const kpis = data?.kpis || {};
  const distribution = (data?.vulnerability_distribution || []).filter((d) => d.value > 0);
  const categories = data?.category_breakdown || [];
  const alerts = data?.latest_alerts || [];
  const recentScans = data?.recent_scans || [];

  return (
    <div className="space-y-6">
      {/* Header Actions */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">Security Overview</h2>
          <p className="text-sm text-slate-400">
            Live security posture computed from your authorized API scans.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            id="dashboard-refresh-btn"
            onClick={fetchStats}
            className="btn-secondary py-2 px-3"
          >
            <RefreshCw className="h-4 w-4" />
            Refresh
          </button>
          <button
            type="button"
            id="dashboard-ai-btn"
            onClick={() => navigate('/ai-analysis')}
            className="btn-secondary border-cyan-500/35 text-cyber-cyan hover:bg-cyan-500/10"
          >
            <Bot className="h-4 w-4" />
            AI Assistant
          </button>
          <button
            type="button"
            id="dashboard-scan-btn"
            onClick={() => navigate('/scanner')}
            className="btn-primary"
          >
            <ScanLine className="h-4 w-4" />
            Start Scan
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Total APIs Scanned"
          value={kpis.total_apis_scanned ?? 0}
          subtitle={`${kpis.total_apis ?? 0} registered target(s)`}
          icon={Server}
          accent="cyan"
        />
        <StatCard
          title="Total Vulnerabilities"
          value={kpis.total_vulnerabilities ?? 0}
          subtitle="Open & in-review findings"
          icon={ShieldAlert}
          accent="amber"
        />
        <StatCard
          title="Critical Issues"
          value={kpis.critical_issues ?? 0}
          subtitle="Immediate attention required"
          icon={AlertTriangle}
          accent="red"
        />
        <StatCard
          title="Secure APIs"
          value={kpis.secure_apis ?? 0}
          subtitle="Zero critical/high findings"
          icon={ShieldCheck}
          accent="green"
        />
      </div>

      {/* Charts Row */}
      <div className="grid gap-6 lg:grid-cols-12">
        <div className="glass-card p-5 lg:col-span-5">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Vulnerability Distribution</h3>
            <span className="text-[11px] text-slate-400">By severity</span>
          </div>
          {distribution.length === 0 ? (
            <EmptyState
              icon={CheckCircle2}
              title="No active vulnerabilities"
              description="Run your first authorized security scan to visualize real severity distribution."
            />
          ) : (
            <div className="flex flex-col items-center sm:flex-row sm:gap-4">
              <div className="h-56 w-full sm:w-56">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={distribution}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={55}
                      outerRadius={82}
                      paddingAngle={3}
                      stroke="none"
                    >
                      {distribution.map((entry) => (
                        <Cell key={entry.key} fill={SEV_COLORS[entry.key] || '#64748B'} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B1426',
                        border: '1px solid rgba(148,163,184,0.2)',
                        borderRadius: '0.75rem',
                        color: '#E2E8F0',
                        fontSize: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex-1 space-y-2 w-full">
                {data.vulnerability_distribution.map((item) => (
                  <div key={item.key} className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 text-slate-300">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: SEV_COLORS[item.key] }}
                      />
                      {item.name}
                    </span>
                    <span className="font-mono font-semibold text-white">{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="glass-card p-5 lg:col-span-7">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Findings by Category</h3>
            <span className="text-[11px] text-slate-400">Open issues</span>
          </div>
          {categories.length === 0 ? (
            <EmptyState
              icon={ScanLine}
              title="No scan data yet"
              description="Category breakdowns appear automatically once findings are recorded."
              action={
                <button type="button" onClick={() => navigate('/apis')} className="btn-secondary text-xs">
                  Add an API Target
                </button>
              }
            />
          ) : (
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categories} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <XAxis dataKey="category" stroke="#64748B" fontSize={11} tickLine={false} />
                  <YAxis allowDecimals={false} stroke="#64748B" fontSize={11} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B1426',
                      border: '1px solid rgba(148,163,184,0.2)',
                      borderRadius: '0.75rem',
                      color: '#E2E8F0',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]} fill="#22D3EE" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Row: Recent Scans & Latest Security Alerts */}
      <div className="grid gap-6 lg:grid-cols-12">
        <div className="glass-card p-5 lg:col-span-7">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Recent Security Scans</h3>
            <button
              type="button"
              onClick={() => navigate('/history')}
              className="text-xs font-medium text-cyber-cyan hover:underline"
            >
              View All
            </button>
          </div>
          {recentScans.length === 0 ? (
            <EmptyState
              icon={ScanLine}
              title="No scans executed yet"
              description="Add an authorized target API and click Start Scan to run your first audit."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider text-[10px]">
                    <th className="pb-2.5 pr-3">API</th>
                    <th className="pb-2.5 px-3">Grade</th>
                    <th className="pb-2.5 px-3">Findings</th>
                    <th className="pb-2.5 px-3">Status</th>
                    <th className="pb-2.5 pl-3 text-right">Date</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {recentScans.map((s) => (
                    <tr
                      key={s.id}
                      onClick={() => navigate(`/history?scan=${s.id}`)}
                      className="cursor-pointer hover:bg-navy-800/40 transition"
                    >
                      <td className="py-3 pr-3">
                        <p className="font-semibold text-white">{s.api_name}</p>
                        <p className="truncate max-w-[200px] font-mono text-[11px] text-slate-400">
                          {s.target_url}
                        </p>
                      </td>
                      <td className="py-3 px-3">
                        <GradeBadge grade={s.security_grade} />
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-200">{s.total_findings}</td>
                      <td className="py-3 px-3">
                        <StatusBadge status={s.status} />
                      </td>
                      <td className="py-3 pl-3 text-right text-slate-400 whitespace-nowrap">
                        {s.created_at ? new Date(s.created_at).toLocaleDateString() : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="glass-card p-5 lg:col-span-5">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Latest Security Alerts</h3>
            <span className="text-[11px] text-slate-400">{alerts.length} recent</span>
          </div>
          {alerts.length === 0 ? (
            <EmptyState
              icon={ShieldCheck}
              title="All clear"
              description="No security alerts have been generated yet."
            />
          ) : (
            <div className="space-y-2.5">
              {alerts.map((a) => (
                <div
                  key={a.id}
                  className="rounded-xl border border-slate-800/80 bg-navy-950/50 p-3 hover:border-slate-700 transition"
                >
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-xs font-semibold text-white">{a.title}</p>
                    <SeverityBadge severity={a.severity} />
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-400">{a.message}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
