import React, { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Bot, Eye, FileText, History, Trash2 } from 'lucide-react';
import apiClient, { getErrorMessage } from '../api/client';
import { EmptyState } from '../components/EmptyState';
import { Modal } from '../components/Modal';
import { GradeBadge, MethodBadge, SeverityBadge, StatusBadge } from '../components/SeverityBadge';
import { ToastBanner } from '../components/Toast';

export default function HistoryPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [detail, setDetail] = useState(null);
  const [toast, setToast] = useState(null);

  const showToast = (message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  };

  const loadScans = async () => {
    setLoading(true);
    try {
      const { data } = await apiClient.get('/scans');
      setScans(data.scans || []);
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    } finally {
      setLoading(false);
    }
  };

  const openDetail = async (scanId) => {
    try {
      const { data } = await apiClient.get(`/scans/${scanId}`);
      setDetail(data);
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    }
  };

  useEffect(() => {
    loadScans();
    const scanId = searchParams.get('scan');
    if (scanId) openDetail(scanId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleDelete = async (id) => {
    if (!window.confirm('Delete this scan record and its findings?')) return;
    try {
      await apiClient.delete(`/scans/${id}`);
      showToast('Scan deleted.');
      await loadScans();
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    }
  };

  const handleExportPdf = async (scanId) => {
    try {
      await apiClient.post('/reports/generate', { scan_id: scanId, include_ai_summary: true });
      showToast('PDF report created. View it under Reports & Issues.');
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold tracking-tight text-white">Scan History</h2>
        <p className="text-sm text-slate-400">
          Review previous authorized API security audits, grades, and findings.
        </p>
      </div>

      {loading ? (
        <div className="glass-card h-48 animate-pulse bg-navy-800/40" />
      ) : scans.length === 0 ? (
        <EmptyState
          icon={History}
          title="No scan history"
          description="Your executed security scans will be logged here automatically."
          action={
            <button type="button" onClick={() => navigate('/scanner')} className="btn-primary">
              Launch First Scan
            </button>
          }
        />
      ) : (
        <div className="glass-card overflow-x-auto p-5">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                <th className="pb-3 pr-3">Target API</th>
                <th className="pb-3 px-3">Grade</th>
                <th className="pb-3 px-3">Risk Score</th>
                <th className="pb-3 px-3">Findings</th>
                <th className="pb-3 px-3">Status</th>
                <th className="pb-3 px-3">Executed</th>
                <th className="pb-3 pl-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-navy-800/35 transition">
                  <td className="py-3.5 pr-3">
                    <p className="font-semibold text-white">{s.api_name}</p>
                    <div className="mt-1 flex items-center gap-1.5">
                      <MethodBadge method={s.method} />
                      <span className="truncate max-w-[230px] font-mono text-[11px] text-slate-400">
                        {s.target_url}
                      </span>
                    </div>
                  </td>
                  <td className="py-3.5 px-3">
                    <GradeBadge grade={s.security_grade} />
                  </td>
                  <td className="py-3.5 px-3 font-mono text-slate-200">{s.risk_score}/100</td>
                  <td className="py-3.5 px-3 font-mono text-slate-200">{s.total_findings}</td>
                  <td className="py-3.5 px-3">
                    <StatusBadge status={s.status} />
                  </td>
                  <td className="py-3.5 px-3 text-slate-400 whitespace-nowrap">
                    {s.created_at ? new Date(s.created_at).toLocaleString() : '—'}
                  </td>
                  <td className="py-3.5 pl-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => openDetail(s.id)}
                        className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-cyber-cyan transition"
                        title="View details"
                      >
                        <Eye className="h-4 w-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleExportPdf(s.id)}
                        className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-cyber-green transition"
                        title="Generate PDF"
                      >
                        <FileText className="h-4 w-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDelete(s.id)}
                        className="rounded-lg p-1.5 text-slate-400 hover:bg-red-500/15 hover:text-red-300 transition"
                        title="Delete scan"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <Modal
        open={Boolean(detail)}
        onClose={() => setDetail(null)}
        title={detail ? `${detail.scan.api_name} — Scan Details` : 'Scan Details'}
        subtitle={detail ? `${detail.scan.target_url} · Grade ${detail.scan.security_grade}` : ''}
        maxWidth="max-w-2xl"
      >
        {detail && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => navigate(`/ai-analysis?scan=${detail.scan.id}`)}
                className="btn-secondary py-1.5 text-xs text-cyber-cyan border-cyan-500/30"
              >
                <Bot className="h-3.5 w-3.5" /> Open in AI Analysis
              </button>
              <button
                type="button"
                onClick={() => handleExportPdf(detail.scan.id)}
                className="btn-primary py-1.5 text-xs"
              >
                <FileText className="h-3.5 w-3.5" /> Generate PDF Report
              </button>
            </div>
            <div className="space-y-2.5 max-h-96 overflow-y-auto">
              {detail.vulnerabilities.length === 0 ? (
                <p className="text-xs text-slate-400 py-4 text-center">No findings recorded for this scan.</p>
              ) : (
                detail.vulnerabilities.map((v) => (
                  <div
                    key={v.id}
                    className="rounded-xl border border-slate-800 bg-navy-950/60 p-3 text-xs space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">{v.title}</span>
                      <SeverityBadge severity={v.severity} />
                    </div>
                    <p className="text-slate-400">{v.description}</p>
                    <p className="text-emerald-300">{v.remediation}</p>
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </Modal>

      <ToastBanner toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
