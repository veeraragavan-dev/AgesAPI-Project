import React, { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  FileText,
  KeyRound,
  Loader2,
  ScanLine,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import apiClient, { getErrorMessage } from '../api/client';
import { EmptyState } from '../components/EmptyState';
import { GradeBadge, MethodBadge, SeverityBadge } from '../components/SeverityBadge';
import { ToastBanner } from '../components/Toast';

const SECURITY_CHECKS = [
  { key: 'misconfig', label: 'Security Misconfiguration', desc: 'HSTS, CSP, cookies, server headers' },
  { key: 'auth', label: 'Authentication Testing', desc: 'Unauth access & OpenAPI auth spec' },
  { key: 'access_control', label: 'Broken Access Control & CORS', desc: 'Origin reflection & risky methods' },
  { key: 'rate_limit', label: 'Rate Limiting Checks', desc: 'Inspect RateLimit & 429 contracts' },
  { key: 'jwt', label: 'JWT Security Checks', desc: 'Algorithm, expiry, claims hygiene' },
  { key: 'bola', label: 'BOLA / IDOR Review', desc: 'Identifier patterns & 403 checks' },
  { key: 'sqli', label: 'SQL Injection Hygiene', desc: 'Error leaks & OpenAPI param audit' },
  { key: 'xss', label: 'XSS & MIME Hygiene', desc: 'Content-Type & encoding defenses' },
];

export default function ScannerPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const [apis, setApis] = useState([]);
  const [selectedApiId, setSelectedApiId] = useState(searchParams.get('api') || '');
  const [checks, setChecks] = useState(SECURITY_CHECKS.map((c) => c.key));
  const [useZap, setUseZap] = useState(false);
  const [zapStatus, setZapStatus] = useState(null);
  const [sampleJwt, setSampleJwt] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [toast, setToast] = useState(null);

  const showToast = (message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4500);
  };

  useEffect(() => {
    const load = async () => {
      try {
        const [apiRes, zapRes] = await Promise.all([
          apiClient.get('/apis'),
          apiClient.get('/scans/zap-status'),
        ]);
        const list = apiRes.data.apis || [];
        setApis(list);
        if (!selectedApiId && list.length > 0) {
          setSelectedApiId(list[0].id);
        }
        setZapStatus(zapRes.data);
      } catch (err) {
        showToast(getErrorMessage(err), 'error');
      }
    };
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const toggleCheck = (key) => {
    setChecks((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const handleStartScan = async (e) => {
    e.preventDefault();
    if (!selectedApiId) {
      showToast('Please select a registered API target.', 'error');
      return;
    }
    if (!authorized) {
      showToast('Please confirm explicit authorization before scanning.', 'error');
      return;
    }
    setScanning(true);
    setResult(null);
    try {
      const { data } = await apiClient.post('/scans', {
        api_id: selectedApiId,
        authorized_confirmed: authorized,
        use_zap: useZap,
        checks,
        sample_jwt: sampleJwt.trim() || null,
      });
      setResult(data);
      showToast(
        `Scan complete (Grade ${data.scan.security_grade}) — ${data.scan.total_findings} finding(s).`
      );
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    } finally {
      setScanning(false);
    }
  };

  const handleGeneratePdf = async () => {
    if (!result?.scan?.id) return;
    try {
      await apiClient.post('/reports/generate', {
        scan_id: result.scan.id,
        include_ai_summary: true,
      });
      showToast('PDF report generated. Opening Reports page...');
      setTimeout(() => navigate('/reports'), 800);
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold tracking-tight text-white">API Security Scanner</h2>
        <p className="text-sm text-slate-400">
          Run safe, non-destructive security audits powered by HTTPX, OpenAPI analysis, JWT inspection, and optional OWASP ZAP.
        </p>
      </div>

      {apis.length === 0 ? (
        <EmptyState
          icon={Shield}
          title="No target APIs available"
          description="Register an authorized API in API Management before launching a security scan."
          action={
            <button type="button" onClick={() => navigate('/apis')} className="btn-primary">
              Go to API Management
            </button>
          }
        />
      ) : (
        <div className="grid gap-6 lg:grid-cols-12">
          {/* Scan Configuration Panel */}
          <form onSubmit={handleStartScan} className="glass-card p-6 lg:col-span-5 space-y-5 h-fit">
            <div>
              <label className="label-text" htmlFor="scan-target">Target API</label>
              <select
                id="scan-target"
                className="input-field"
                value={selectedApiId}
                onChange={(e) => setSelectedApiId(e.target.value)}
              >
                {apis.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.method} {a.url})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="label-text mb-0">Security Checks</span>
                <button
                  type="button"
                  onClick={() => setChecks(SECURITY_CHECKS.map((c) => c.key))}
                  className="text-[11px] text-cyber-cyan hover:underline"
                >
                  Select all
                </button>
              </div>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-1">
                {SECURITY_CHECKS.map((chk) => {
                  const checked = checks.includes(chk.key);
                  return (
                    <label
                      key={chk.key}
                      className={`flex items-start gap-2.5 rounded-xl border p-2.5 text-xs cursor-pointer transition ${
                        checked
                          ? 'border-cyan-500/35 bg-cyan-500/5 text-white'
                          : 'border-slate-800 bg-navy-950/40 text-slate-400 hover:border-slate-700'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleCheck(chk.key)}
                        className="mt-0.5 accent-emerald-400"
                      />
                      <div>
                        <p className="font-medium">{chk.label}</p>
                        <p className="text-[11px] text-slate-400">{chk.desc}</p>
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>

            <div>
              <label className="label-text flex items-center gap-1.5" htmlFor="sample-jwt">
                <KeyRound className="h-3.5 w-3.5 text-cyber-cyan" />
                Sample JWT (Optional, Local Audit)
              </label>
              <input
                id="sample-jwt"
                type="password"
                className="input-field font-mono text-xs"
                placeholder="Paste non-production JWT to inspect claims"
                value={sampleJwt}
                onChange={(e) => setSampleJwt(e.target.value)}
              />
            </div>

            {/* OWASP ZAP Toggle */}
            <div className="rounded-xl border border-slate-800 bg-navy-950/50 p-3.5">
              <label className="flex items-start gap-2.5 cursor-pointer text-xs">
                <input
                  type="checkbox"
                  checked={useZap}
                  onChange={(e) => setUseZap(e.target.checked)}
                  className="mt-0.5 accent-cyan-400"
                />
                <div className="flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-white">Include OWASP ZAP Passive Scan</span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                        zapStatus?.available
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-slate-700/60 text-slate-300'
                      }`}
                    >
                      {zapStatus?.available ? `Online v${zapStatus.version}` : 'Offline'}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    Connects to ZAP daemon at {zapStatus?.base_url || 'http://localhost:8080'} when available.
                  </p>
                </div>
              </label>
            </div>

            <label className="flex items-start gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                id="auth-confirm"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                className="mt-0.5 accent-emerald-400"
              />
              <span>
                I confirm I am explicitly authorized to perform safe, non-destructive security testing on this target.
              </span>
            </label>

            <button
              type="submit"
              id="run-scan-btn"
              disabled={scanning || checks.length === 0 || !authorized}
              className="btn-primary w-full py-3"
            >
              {scanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Running Non-Destructive Audit...
                </>
              ) : (
                <>
                  <ScanLine className="h-4 w-4" />
                  Execute Security Scan
                </>
              )}
            </button>
          </form>

          {/* Live Output Panel */}
          <div className="lg:col-span-7 space-y-4">
            {scanning && (
              <div className="glass-card p-10 text-center space-y-3">
                <Loader2 className="mx-auto h-10 w-10 animate-spin text-cyber-cyan" />
                <p className="text-base font-semibold text-white">Inspecting target API...</p>
                <p className="text-xs text-slate-400">
                  Auditing TLS, security headers, CORS, authentication, rate limits, JWT, and OpenAPI definitions.
                </p>
              </div>
            )}

            {!scanning && !result && (
              <EmptyState
                icon={ScanLine}
                title="Ready to scan"
                description="Select an authorized target API, choose your checks, and click Execute Security Scan to view real findings here."
              />
            )}

            {!scanning && result && (
              <div className="space-y-4 fade-in">
                <div className="glass-card p-5">
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div className="flex items-center gap-3">
                      <GradeBadge grade={result.scan.security_grade} />
                      <div>
                        <h3 className="text-base font-semibold text-white">{result.scan.api_name}</h3>
                        <p className="font-mono text-xs text-slate-400">{result.scan.target_url}</p>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => navigate(`/ai-analysis?scan=${result.scan.id}`)}
                        className="btn-secondary py-1.5 px-3 text-xs border-cyan-500/35 text-cyber-cyan"
                      >
                        <Bot className="h-3.5 w-3.5" /> Analyze with AI
                      </button>
                      <button
                        type="button"
                        onClick={handleGeneratePdf}
                        className="btn-primary py-1.5 px-3 text-xs"
                      >
                        <FileText className="h-3.5 w-3.5" /> Export PDF
                      </button>
                    </div>
                  </div>

                  <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
                    {['critical', 'high', 'medium', 'low', 'info'].map((sev) => (
                      <div key={sev} className="rounded-xl border border-slate-800 bg-navy-950/60 p-2.5 text-center">
                        <p className="text-[10px] uppercase tracking-wider text-slate-400">{sev}</p>
                        <p className="mt-0.5 text-xl font-bold text-white">
                          {result.scan.severity_counts?.[sev] ?? 0}
                        </p>
                      </div>
                    ))}
                  </div>

                  {result.scan.probe_summary?.connection_error && (
                    <div className="mt-4 flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                      <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                      <span>
                        Live HTTP probe notice: {result.scan.probe_summary.connection_error} Static OpenAPI and JWT checks still completed.
                      </span>
                    </div>
                  )}

                  {result.scan.probe_summary?.zap_message && (
                    <p className="mt-3 text-[11px] text-slate-400">
                      OWASP ZAP: {result.scan.probe_summary.zap_message}
                    </p>
                  )}
                </div>

                {result.vulnerabilities.length === 0 ? (
                  <EmptyState
                    icon={ShieldCheck}
                    title="No issues detected"
                    description="All executed non-destructive security checks passed without findings."
                  />
                ) : (
                  <div className="space-y-3">
                    {result.vulnerabilities.map((v) => (
                      <div key={v.id} className="glass-card p-4 space-y-2">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <SeverityBadge severity={v.severity} />
                            <h4 className="text-sm font-semibold text-white">{v.title}</h4>
                          </div>
                          <div className="flex items-center gap-2">
                            <MethodBadge method={v.method} />
                            {v.cwe && (
                              <span className="font-mono text-[10px] text-slate-400">{v.cwe}</span>
                            )}
                          </div>
                        </div>
                        <p className="text-xs text-slate-300 leading-relaxed">{v.description}</p>
                        {v.evidence && (
                          <p className="rounded-lg bg-navy-950/75 px-3 py-1.5 font-mono text-[11px] text-cyber-cyan border border-slate-800">
                            Evidence: {v.evidence}
                          </p>
                        )}
                        <div className="flex items-start gap-2 rounded-lg bg-emerald-500/5 border border-emerald-500/20 px-3 py-2 text-xs text-emerald-200">
                          <CheckCircle2 className="h-3.5 w-3.5 mt-0.5 shrink-0 text-cyber-green" />
                          <span>{v.remediation}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      <ToastBanner toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
