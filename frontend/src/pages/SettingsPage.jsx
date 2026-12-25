import React, { useEffect, useState } from 'react';
import { CheckCircle2, Database, KeyRound, Save, Shield, Sparkles, XCircle } from 'lucide-react';
import apiClient, { getErrorMessage } from '../api/client';
import { ToastBanner } from '../components/Toast';
import { useAuth } from '../context/AuthContext';

export default function SettingsPage() {
  const { setUser } = useAuth();
  const [system, setSystem] = useState(null);
  const [profile, setProfile] = useState({
    name: '',
    organization: '',
    preferences: {
      auto_ai_summary: true,
      email_alerts: false,
      default_scan_mode: 'standard',
      zap_enabled: false,
    },
  });
  const [passwords, setPasswords] = useState({ current_password: '', new_password: '' });
  const [saving, setSaving] = useState(false);
  const [pwSaving, setPwSaving] = useState(false);
  const [toast, setToast] = useState(null);

  const showToast = (message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  };

  useEffect(() => {
    const load = async () => {
      try {
        const { data } = await apiClient.get('/settings');
        setSystem(data.system);
        setProfile({
          name: data.user.name || '',
          organization: data.user.organization || '',
          preferences: {
            auto_ai_summary: true,
            email_alerts: false,
            default_scan_mode: 'standard',
            zap_enabled: false,
            ...(data.user.preferences || {}),
          },
        });
      } catch (err) {
        showToast(getErrorMessage(err), 'error');
      }
    };
    load();
  }, []);

  const handleSaveProfile = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const { data } = await apiClient.put('/settings', profile);
      setUser(data.user);
      localStorage.setItem('aegis_user', JSON.stringify(data.user));
      showToast('Profile and preferences saved.');
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setPwSaving(true);
    try {
      await apiClient.post('/auth/change-password', passwords);
      setPasswords({ current_password: '', new_password: '' });
      showToast('Password updated successfully.');
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    } finally {
      setPwSaving(false);
    }
  };

  const StatusPill = ({ ok, label }) => (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-medium border ${
        ok
          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
          : 'border-slate-700 bg-navy-900 text-slate-400'
      }`}
    >
      {ok ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
      {label}
    </span>
  );

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold tracking-tight text-white">Settings</h2>
        <p className="text-sm text-slate-400">
          Manage your profile, account security, and monitor backend integration health.
        </p>
      </div>

      {/* Integration Status Cards */}
      {system && (
        <div className="grid gap-4 sm:grid-cols-3">
          <div className="glass-card p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-2 text-xs font-semibold text-white">
                <Database className="h-4 w-4 text-cyber-cyan" /> MongoDB
              </span>
              <StatusPill
                ok={Boolean(system.database_connected)}
                label={system.database_connected ? 'Connected' : 'Offline'}
              />
            </div>
            <p className="font-mono text-[11px] text-slate-400">Database: {system.database}</p>
          </div>
          <div className="glass-card p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-2 text-xs font-semibold text-white">
                <Shield className="h-4 w-4 text-cyber-green" /> OWASP ZAP
              </span>
              <StatusPill
                ok={Boolean(system.zap?.available)}
                label={system.zap?.available ? `v${system.zap.version}` : 'Offline'}
              />
            </div>
            <p className="font-mono text-[11px] text-slate-400 truncate">
              {system.zap?.base_url}
            </p>
          </div>
          <div className="glass-card p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-2 text-xs font-semibold text-white">
                <Sparkles className="h-4 w-4 text-amber-400" /> AI Engine
              </span>
              <StatusPill
                ok={Boolean(system.ai_configured)}
                label={system.ai_configured ? 'Live LLM' : 'Built-in'}
              />
            </div>
            <p className="font-mono text-[11px] text-slate-400">Model: {system.ai_model}</p>
          </div>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <form onSubmit={handleSaveProfile} className="glass-card p-6 space-y-4">
          <h3 className="text-sm font-semibold text-white">Profile &amp; Preferences</h3>
          <div>
            <label className="label-text" htmlFor="set-name">Full Name</label>
            <input
              id="set-name"
              required
              className="input-field"
              value={profile.name}
              onChange={(e) => setProfile({ ...profile, name: e.target.value })}
            />
          </div>
          <div>
            <label className="label-text" htmlFor="set-org">Organization</label>
            <input
              id="set-org"
              className="input-field"
              value={profile.organization}
              onChange={(e) => setProfile({ ...profile, organization: e.target.value })}
            />
          </div>
          <div>
            <label className="label-text" htmlFor="set-mode">Default Scan Mode</label>
            <select
              id="set-mode"
              className="input-field"
              value={profile.preferences.default_scan_mode}
              onChange={(e) =>
                setProfile({
                  ...profile,
                  preferences: { ...profile.preferences, default_scan_mode: e.target.value },
                })
              }
            >
              <option value="passive">Passive Header &amp; Config Check</option>
              <option value="standard">Standard Non-Destructive Audit</option>
              <option value="openapi">OpenAPI Static Audit</option>
            </select>
          </div>
          <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              className="accent-emerald-400"
              checked={Boolean(profile.preferences.auto_ai_summary)}
              onChange={(e) =>
                setProfile({
                  ...profile,
                  preferences: { ...profile.preferences, auto_ai_summary: e.target.checked },
                })
              }
            />
            Automatically include AI executive summaries in PDF reports
          </label>
          <button type="submit" disabled={saving} className="btn-primary">
            <Save className="h-4 w-4" />
            {saving ? 'Saving...' : 'Save Preferences'}
          </button>
        </form>

        <form onSubmit={handleChangePassword} className="glass-card p-6 space-y-4 h-fit">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-cyber-cyan" />
            Change Password
          </h3>
          <div>
            <label className="label-text" htmlFor="pw-current">Current Password</label>
            <input
              id="pw-current"
              type="password"
              required
              className="input-field"
              value={passwords.current_password}
              onChange={(e) => setPasswords({ ...passwords, current_password: e.target.value })}
            />
          </div>
          <div>
            <label className="label-text" htmlFor="pw-new">New Password</label>
            <input
              id="pw-new"
              type="password"
              required
              minLength={8}
              className="input-field"
              placeholder="Minimum 8 characters"
              value={passwords.new_password}
              onChange={(e) => setPasswords({ ...passwords, new_password: e.target.value })}
            />
          </div>
          <button type="submit" disabled={pwSaving} className="btn-secondary">
            {pwSaving ? 'Updating...' : 'Update Password'}
          </button>
        </form>
      </div>

      <ToastBanner toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
