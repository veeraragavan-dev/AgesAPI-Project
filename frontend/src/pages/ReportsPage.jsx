import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Bot,
  Download,
  FilePlus2,
  FileText,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import apiClient, { getErrorMessage } from '../api/client';
import { EmptyState } from '../components/EmptyState';
import { Modal } from '../components/Modal';
import { GradeBadge, MethodBadge, SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { ToastBanner } from '../components/Toast';

export default function ReportsPage() {
  const navigate = useNavigate();
  const [reports, setReports] = useState([]);
  const [vulns, setVulns] = useState([]);
  const [scans, setScans] = useState([]);
  const [sevFilter, setSevFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [selectedVuln, setSelectedVuln] = useState(null);
  const [genScanId, setGenScanId] = useState('');
  const [generating, setGenerating] = useState(false);
  const [loading, setLoading] = useState(true);
  const [toast, setToast] = useState(null);

  const showToast = (message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  };

  const loadData = async () => {
    setLoading(true);
    try {
      const [repRes, scanRes, vulnRes] = await Promise.all([
        apiClient.get('/reports'),
        apiClient.get('/scans'),
        apiClient.get('/vulnerabilities', {
          params: {
            severity: sevFilter || undefined,
            status_filter: statusFilter || undefined,
          },
        }),
      ]);
      setReports(repRes.data.reports || []);
      const scanList = scanRes.data.scans || [];
      setScans(scanList);
      if (!genScanId && scanList.length > 0) setGenScanId(scanList[0].id);
      setVulns(vulnRes.data.vulnerabilities || []);
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sevFilter, statusFilter]);

  const handleGenerate = async () => {
    if (!genScanId) return;
    setGenerating(true);
    try {
      await apiClient.post('/reports/generate', {
        scan_id: genScanId,
        include_ai_summary: true,
      });
      showToast('PDF security report generated.');
      await loadData();
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (report) => {
    try {
      const res = await apiClient.get(`/reports/${report.id}/download`, {
        responseType: 'blob',
      });
      const url = window.URL.createObjectURL(new Blob([res.data], { type: 'application/pdf' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = `AegisAPI_Report_${report.id.slice(-6)}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    }
  };

  const handleDeleteReport = async (id) => {
    if (!window.confirm('Delete this PDF report?')) return;
    try {
      await apiClient.delete(`/reports/${id}`);
      showToast('Report deleted.');
      await loadData();
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    }
  };

  const handleStatusUpdate = async (vulnId, newStatus) => {
    try {
      const { data } = await apiClient.patch(`/vulnerabilities/${vulnId}`, { status: newStatus });
      setVulns((prev) => prev.map((v) => (v.id === vulnId ? data.vulnerability : v)));
      if (selectedVuln?.id === vulnId) setSelectedVuln(data.vulnerability);
      showToast(`Status updated to ${newStatus.replace('_', ' ')}.`);
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">Vulnerability Reports</h2>
          <p className="text-sm text-slate-400">
            Triage real scan findings and export downloadable executive PDF reports.
          </p>
        </div>

        {scans.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <select
              className="input-field py-2 text-xs w-56"
              value={genScanId}
              onChange={(e) => setGenScanId(e.target.value)}
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.api_name} — Grade {s.security_grade} ({s.total_findings})
                </option>
              ))}
            </select>
            <button
              type="button"
              id="generate-pdf-btn"
              disabled={generating}
              onClick={handleGenerate}
              className="btn-primary py-2 text-xs"
            >
              <FilePlus2 className="h-4 w-4" />
              {generating ? 'Generating...' : 'Generate PDF'}
            </button>
          </div>
        )}
      </div>

      {/* Generated PDF Reports */}
      <div className="glass-card p-5">
        <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
          <FileText className="h-4 w-4 text-cyber-cyan" />
          Generated PDF Reports
        </h3>
        {reports.length === 0 ? (
          <EmptyState
            icon={FileText}
            title="No PDF reports yet"
            description="Complete a security scan and click Generate PDF to create a shareable assessment report."
          />
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {reports.map((r) => (
              <div
                key={r.id}
                className="flex flex-col justify-between rounded-xl border border-slate-800 bg-navy-950/60 p-4"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-sm font-semibold text-white line-clamp-1">{r.title}</p>
                    <GradeBadge grade={r.security_grade} />
                  </div>
                  <p className="mt-1 font-mono text-[11px] text-slate-400 truncate">{r.target_url}</p>
                  <p className="mt-2 text-[11px] text-slate-400">
                    {r.total_findings} finding(s) · {Math.max(1, Math.round((r.file_size_bytes || 0) / 1024))} KB ·{' '}
                    {r.created_at ? new Date(r.created_at).toLocaleDateString() : ''}
                  </p>
                </div>
                <div className="mt-4 flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleDownload(r)}
                    className="btn-secondary flex-1 py-1.5 text-xs"
                  >
                    <Download className="h-3.5 w-3.5" /> Download PDF
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDeleteReport(r.id)}
                    className="rounded-xl p-2 text-slate-400 hover:bg-red-500/15 hover:text-red-300 transition"
                    title="Delete report"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Findings Table */}
      <div className="glass-card p-5 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-amber-400" />
            All Recorded Vulnerabilities ({vulns.length})
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <select
              className="input-field py-1.5 text-xs w-36"
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
            <select
              className="input-field py-1.5 text-xs w-36"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="">All Statuses</option>
              <option value="open">Open</option>
              <option value="in_review">In Review</option>
              <option value="resolved">Resolved</option>
              <option value="accepted_risk">Accepted Risk</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="h-32 animate-pulse rounded-xl bg-navy-800/40" />
        ) : vulns.length === 0 ? (
          <EmptyState
            icon={ShieldAlert}
            title="No vulnerabilities match"
            description="Adjust your filters or run a scan to inspect API findings."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                  <th className="pb-2.5 pr-3">Severity</th>
                  <th className="pb-2.5 px-3">Finding</th>
                  <th className="pb-2.5 px-3">API</th>
                  <th className="pb-2.5 px-3">Status</th>
                  <th className="pb-2.5 pl-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {vulns.map((v) => (
                  <tr key={v.id} className="hover:bg-navy-800/35 transition">
                    <td className="py-3 pr-3">
                      <SeverityBadge severity={v.severity} />
                    </td>
                    <td className="py-3 px-3">
                      <button
                        type="button"
                        onClick={() => setSelectedVuln(v)}
                        className="text-left font-semibold text-white hover:text-cyber-cyan transition"
                      >
                        {v.title}
                      </button>
                      <p className="mt-0.5 text-[11px] text-slate-400">{v.owasp_category}</p>
                    </td>
                    <td className="py-3 px-3 text-slate-300">{v.api_name}</td>
                    <td className="py-3 px-3">
                      <StatusBadge status={v.status} />
                    </td>
                    <td className="py-3 pl-3 text-right">
                      <button
                        type="button"
                        onClick={() => navigate(`/ai-analysis?vuln=${v.id}`)}
                        className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyber-cyan hover:bg-cyan-500/20"
                      >
                        <Bot className="h-3 w-3" /> AI Explain
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Vulnerability Detail Modal */}
      <Modal
        open={Boolean(selectedVuln)}
        onClose={() => setSelectedVuln(null)}
        title={selectedVuln?.title || 'Finding Details'}
        subtitle={selectedVuln ? `${selectedVuln.owasp_category} · ${selectedVuln.cwe || 'No CWE'}` : ''}
        maxWidth="max-w-2xl"
      >
        {selectedVuln && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selectedVuln.severity} />
              <MethodBadge method={selectedVuln.method} />
              <span className="font-mono text-slate-300">{selectedVuln.endpoint}</span>
            </div>
            <div>
              <p className="label-text">Description</p>
              <p className="text-slate-200 leading-relaxed">{selectedVuln.description}</p>
            </div>
            {selectedVuln.evidence && (
              <div>
                <p className="label-text">Evidence</p>
                <p className="rounded-lg bg-navy-950/80 border border-slate-800 p-2.5 font-mono text-cyber-cyan">
                  {selectedVuln.evidence}
                </p>
              </div>
            )}
            <div>
              <p className="label-text">Recommended Remediation</p>
              <p className="rounded-lg bg-emerald-500/5 border border-emerald-500/20 p-3 text-emerald-200 leading-relaxed">
                {selectedVuln.remediation}
              </p>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-4">
              <div className="flex items-center gap-2">
                <span className="text-slate-400">Status:</span>
                <select
                  className="input-field py-1.5 text-xs w-40"
                  value={selectedVuln.status}
                  onChange={(e) => handleStatusUpdate(selectedVuln.id, e.target.value)}
                >
                  <option value="open">Open</option>
                  <option value="in_review">In Review</option>
                  <option value="resolved">Resolved</option>
                  <option value="accepted_risk">Accepted Risk</option>
                </select>
              </div>
              <button
                type="button"
                onClick={() => navigate(`/ai-analysis?vuln=${selectedVuln.id}`)}
                className="btn-primary py-2 text-xs"
              >
                <Bot className="h-3.5 w-3.5" /> Open in AI Analysis
              </button>
            </div>
          </div>
        )}
      </Modal>

      <ToastBanner toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
