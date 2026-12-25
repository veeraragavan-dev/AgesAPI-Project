import React, { useState } from 'react';
import { Navigate, useNavigate } from 'react-router-dom';
import { AlertCircle, ArrowRight, Lock, Mail, ShieldCheck, User, Building2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getErrorMessage } from '../api/client';

export default function AuthPage() {
  const { isAuthenticated, login, register } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState('login');
  const [form, setForm] = useState({ name: '', email: '', password: '', organization: '' });
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  if (isAuthenticated) {
    return <Navigate to="/dashboard" replace />;
  }

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(form.email, form.password);
      } else {
        await register(form.name, form.email, form.password, form.organization);
      }
      navigate('/dashboard');
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center px-4 py-12">
      <div className="grid w-full max-w-5xl gap-8 lg:grid-cols-12 lg:items-center">
        {/* Left Branding Panel */}
        <div className="lg:col-span-6 space-y-6">
          <div className="inline-flex items-center gap-3">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-cyber-green to-cyber-cyan text-navy-950 shadow-glow">
              <ShieldCheck className="h-7 w-7" />
            </div>
            <div>
              <h1 className="text-3xl font-extrabold tracking-tight text-white">
                Aegis<span className="text-cyber-cyan">API</span>
              </h1>
              <p className="text-xs font-medium uppercase tracking-widest text-cyber-green">
                AI-Powered API Security Platform
              </p>
            </div>
          </div>

          <h2 className="text-3xl font-bold leading-tight text-white sm:text-4xl">
            Continuous, non-destructive API security auditing.
          </h2>
          <p className="max-w-lg text-sm leading-relaxed text-slate-400">
            Protect your REST and OpenAPI endpoints with automated configuration audits, OWASP ZAP passive integration,
            JWT inspection, AI-assisted remediation guidance, and executive PDF reports.
          </p>

          <div className="grid grid-cols-2 gap-3 pt-2 max-w-md">
            {[
              { label: 'OWASP ZAP Ready', desc: 'Passive alert ingestion' },
              { label: 'OpenAPI 3 / Swagger', desc: 'Static spec auditing' },
              { label: 'AI Remediation', desc: 'Grounded in real findings' },
              { label: 'Isolated Accounts', desc: 'JWT & bcrypt security' },
            ].map((item) => (
              <div key={item.label} className="glass-card p-3.5">
                <p className="text-xs font-semibold text-cyber-cyan">{item.label}</p>
                <p className="mt-0.5 text-[11px] text-slate-400">{item.desc}</p>
              </div>
            ))}
          </div>
        </div>

        {/* Right Form Panel */}
        <div className="lg:col-span-6">
          <div className="glass-card p-6 sm:p-8 max-w-md mx-auto">
            <div className="mb-6 flex rounded-xl bg-navy-950/80 p-1 border border-slate-800">
              <button
                type="button"
                id="tab-login"
                onClick={() => {
                  setMode('login');
                  setError('');
                }}
                className={`flex-1 rounded-lg py-2 text-xs font-semibold transition ${
                  mode === 'login'
                    ? 'bg-navy-800 text-cyber-green shadow'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                id="tab-register"
                onClick={() => {
                  setMode('register');
                  setError('');
                }}
                className={`flex-1 rounded-lg py-2 text-xs font-semibold transition ${
                  mode === 'register'
                    ? 'bg-navy-800 text-cyber-cyan shadow'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Create Account
              </button>
            </div>

            {error && (
              <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-200">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                <span>{error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === 'register' && (
                <>
                  <div>
                    <label className="label-text" htmlFor="auth-name">Full Name</label>
                    <div className="relative">
                      <User className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                      <input
                        id="auth-name"
                        type="text"
                        required
                        minLength={2}
                        className="input-field pl-9"
                        placeholder="Alex Morgan"
                        value={form.name}
                        onChange={(e) => setForm({ ...form, name: e.target.value })}
                      />
                    </div>
                  </div>
                  <div>
                    <label className="label-text" htmlFor="auth-org">Organization (Optional)</label>
                    <div className="relative">
                      <Building2 className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                      <input
                        id="auth-org"
                        type="text"
                        className="input-field pl-9"
                        placeholder="Acme Security Team"
                        value={form.organization}
                        onChange={(e) => setForm({ ...form, organization: e.target.value })}
                      />
                    </div>
                  </div>
                </>
              )}

              <div>
                <label className="label-text" htmlFor="auth-email">Work Email</label>
                <div className="relative">
                  <Mail className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                  <input
                    id="auth-email"
                    type="email"
                    required
                    className="input-field pl-9"
                    placeholder="analyst@company.com"
                    value={form.email}
                    onChange={(e) => setForm({ ...form, email: e.target.value })}
                  />
                </div>
              </div>

              <div>
                <label className="label-text" htmlFor="auth-password">Password</label>
                <div className="relative">
                  <Lock className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
                  <input
                    id="auth-password"
                    type="password"
                    required
                    minLength={mode === 'register' ? 8 : 1}
                    className="input-field pl-9"
                    placeholder={mode === 'register' ? 'Minimum 8 characters' : '••••••••'}
                    value={form.password}
                    onChange={(e) => setForm({ ...form, password: e.target.value })}
                  />
                </div>
              </div>

              <button
                type="submit"
                id="auth-submit"
                disabled={submitting}
                className="btn-primary w-full py-3 mt-2"
              >
                {submitting
                  ? 'Authenticating...'
                  : mode === 'login'
                  ? 'Sign In to Dashboard'
                  : 'Create AegisAPI Account'}
                <ArrowRight className="h-4 w-4" />
              </button>
            </form>

            <p className="mt-5 text-center text-[11px] text-slate-500">
              Use AegisAPI strictly against APIs you own or have explicit written authorization to test.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
