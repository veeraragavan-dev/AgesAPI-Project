import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Edit2,
  FileCode2,
  Lock,
  Plus,
  ScanLine,
  Server,
  Trash2,
  Upload,
} from 'lucide-react';
import apiClient, { getErrorMessage } from '../api/client';
import { EmptyState } from '../components/EmptyState';
import { Modal } from '../components/Modal';
import { GradeBadge, MethodBadge } from '../components/SeverityBadge';
import { ToastBanner } from '../components/Toast';

const EMPTY_FORM = {
  name: '',
  url: '',
  method: 'GET',
  description: '',
  environment: 'staging',
  authorized_target: false,
  tags: '',
  auth_type: 'none',
  header_name: 'Authorization',
  secret_value: '',
};

export default function ApisPage() {
  const navigate = useNavigate();
  const [apis, setApis] = useState([]);
  const [loading, setLoading] = useState(true);
  const [modalOpen, setModalOpen] = useState(false);
  const [editingApi, setEditingApi] = useState(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState(null);
  const [detailApi, setDetailApi] = useState(null);

  const showToast = (message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  };

  const loadApis = async () => {
    setLoading(true);
    try {
      const { data } = await apiClient.get('/apis');
      setApis(data.apis || []);
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadApis();
  }, []);

  const openAdd = () => {
    setEditingApi(null);
    setForm(EMPTY_FORM);
    setModalOpen(true);
  };

  const openEdit = (api) => {
    setEditingApi(api);
    setForm({
      name: api.name,
      url: api.url,
      method: api.method,
      description: api.description || '',
      environment: api.environment || 'staging',
      authorized_target: Boolean(api.authorized_target),
      tags: (api.tags || []).join(', '),
      auth_type: api.auth?.type || 'none',
      header_name: api.auth?.header_name || 'Authorization',
      secret_value: '',
    });
    setModalOpen(true);
  };

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    const payload = {
      name: form.name.trim(),
      url: form.url.trim(),
      method: form.method,
      description: form.description.trim(),
      environment: form.environment,
      authorized_target: form.authorized_target,
      tags: form.tags
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean),
      auth: {
        type: form.auth_type,
        header_name: form.header_name || 'Authorization',
        secret_value: form.secret_value || undefined,
      },
    };
    try {
      if (editingApi) {
        await apiClient.put(`/apis/${editingApi.id}`, payload);
        showToast('API target updated.');
      } else {
        await apiClient.post('/apis', payload);
        showToast('API target added.');
      }
      setModalOpen(false);
      await loadApis();
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (api) => {
    if (!window.confirm(`Delete "${api.name}" and all associated scans and findings?`)) return;
    try {
      await apiClient.delete(`/apis/${api.id}`);
      showToast('API deleted.');
      await loadApis();
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    }
  };

  const handleUploadOpenApi = async (apiId, file) => {
    if (!file) return;
    const formData = new FormData();
    formData.append('file', file);
    try {
      const { data } = await apiClient.post(`/apis/${apiId}/openapi`, formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      showToast(data.message || 'OpenAPI spec uploaded.');
      await loadApis();
      if (detailApi?.id === apiId) setDetailApi(data.api);
    } catch (err) {
      showToast(getErrorMessage(err), 'error');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">API Management</h2>
          <p className="text-sm text-slate-400">
            Register authorized APIs, configure encrypted authentication, and upload OpenAPI/Swagger specs.
          </p>
        </div>
        <button type="button" id="add-api-btn" onClick={openAdd} className="btn-primary">
          <Plus className="h-4 w-4" />
          Add API Target
        </button>
      </div>

      {loading ? (
        <div className="grid gap-4 md:grid-cols-2">
          {[1, 2].map((i) => (
            <div key={i} className="glass-card h-44 animate-pulse bg-navy-800/40" />
          ))}
        </div>
      ) : apis.length === 0 ? (
        <EmptyState
          icon={Server}
          title="No API targets registered"
          description="Add your first staging, sandbox, or owned production API endpoint to begin authorized security auditing."
          action={
            <button type="button" onClick={openAdd} className="btn-primary">
              <Plus className="h-4 w-4" /> Register First API
            </button>
          }
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {apis.map((api) => (
            <div key={api.id} className="glass-card-hover flex flex-col justify-between p-5">
              <div>
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <h3 className="truncate text-base font-semibold text-white">{api.name}</h3>
                      <span className="rounded-md bg-navy-800 px-2 py-0.5 text-[10px] font-medium uppercase text-slate-300 border border-slate-700">
                        {api.environment}
                      </span>
                    </div>
                    <div className="mt-2 flex items-center gap-2">
                      <MethodBadge method={api.method} />
                      <span className="truncate font-mono text-xs text-slate-300">{api.url}</span>
                    </div>
                  </div>
                  {api.last_grade ? (
                    <GradeBadge grade={api.last_grade} />
                  ) : (
                    <span className="rounded-lg border border-slate-700 bg-navy-900 px-2 py-1 text-[10px] text-slate-400">
                      Unscanned
                    </span>
                  )}
                </div>

                {api.description && (
                  <p className="mt-2.5 text-xs text-slate-400 line-clamp-2">{api.description}</p>
                )}

                <div className="mt-3.5 flex flex-wrap items-center gap-2 text-[11px]">
                  <span className="inline-flex items-center gap-1 rounded-md border border-slate-700/70 bg-navy-950/60 px-2 py-0.5 text-slate-300">
                    <Lock className="h-3 w-3 text-cyber-cyan" />
                    Auth: {api.auth?.type || 'none'}
                    {api.auth?.has_secret ? ' (encrypted)' : ''}
                  </span>
                  {api.openapi && (
                    <button
                      type="button"
                      onClick={() => setDetailApi(api)}
                      className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-emerald-300 hover:bg-emerald-500/20"
                    >
                      <FileCode2 className="h-3 w-3" />
                      OpenAPI: {api.openapi.endpoint_count} endpoints
                    </button>
                  )}
                </div>
              </div>

              <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3.5">
                <div className="flex items-center gap-2">
                  <label className="cursor-pointer inline-flex items-center gap-1.5 rounded-lg border border-slate-700/70 bg-navy-900/70 px-2.5 py-1.5 text-xs text-slate-300 hover:border-cyber-cyan/50 hover:text-white transition">
                    <Upload className="h-3.5 w-3.5" />
                    OpenAPI
                    <input
                      type="file"
                      accept=".json,.yaml,.yml"
                      className="hidden"
                      onChange={(e) => {
                        handleUploadOpenApi(api.id, e.target.files?.[0]);
                        e.target.value = '';
                      }}
                    />
                  </label>
                  <button
                    type="button"
                    onClick={() => openEdit(api)}
                    className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-white transition"
                    title="Edit API"
                  >
                    <Edit2 className="h-4 w-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDelete(api)}
                    className="rounded-lg p-1.5 text-slate-400 hover:bg-red-500/15 hover:text-red-300 transition"
                    title="Delete API"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => navigate(`/scanner?api=${api.id}`)}
                  className="btn-primary py-1.5 px-3 text-xs"
                >
                  <ScanLine className="h-3.5 w-3.5" />
                  Scan
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Add / Edit Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editingApi ? 'Edit API Target' : 'Register API Target'}
        subtitle="Credentials are encrypted at rest and never returned in plaintext."
      >
        <form onSubmit={handleSave} className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="label-text" htmlFor="api-name">API Name</label>
              <input
                id="api-name"
                required
                className="input-field"
                placeholder="Payments REST API"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </div>
            <div>
              <label className="label-text" htmlFor="api-env">Environment</label>
              <select
                id="api-env"
                className="input-field"
                value={form.environment}
                onChange={(e) => setForm({ ...form, environment: e.target.value })}
              >
                <option value="development">Development</option>
                <option value="staging">Staging</option>
                <option value="sandbox">Sandbox</option>
                <option value="production">Production</option>
              </select>
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-4">
            <div>
              <label className="label-text" htmlFor="api-method">Method</label>
              <select
                id="api-method"
                className="input-field font-mono"
                value={form.method}
                onChange={(e) => setForm({ ...form, method: e.target.value })}
              >
                {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => (
                  <option key={m} value={m}>{m}</option>
                ))}
              </select>
            </div>
            <div className="sm:col-span-3">
              <label className="label-text" htmlFor="api-url">Target URL</label>
              <input
                id="api-url"
                type="url"
                required
                className="input-field font-mono"
                placeholder="https://api.example.com/v1/health"
                value={form.url}
                onChange={(e) => setForm({ ...form, url: e.target.value })}
              />
            </div>
          </div>

          <div>
            <label className="label-text" htmlFor="api-desc">Description</label>
            <textarea
              id="api-desc"
              rows={2}
              className="input-field"
              placeholder="Core customer billing endpoints"
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
            />
          </div>

          <div className="rounded-xl border border-slate-800 bg-navy-950/50 p-4 space-y-3">
            <p className="text-xs font-semibold uppercase tracking-wider text-cyber-cyan">
              Authentication Configuration
            </p>
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="label-text" htmlFor="api-auth-type">Auth Type</label>
                <select
                  id="api-auth-type"
                  className="input-field"
                  value={form.auth_type}
                  onChange={(e) => setForm({ ...form, auth_type: e.target.value })}
                >
                  <option value="none">None (Public)</option>
                  <option value="bearer">Bearer Token / JWT</option>
                  <option value="api_key">API Key Header</option>
                  <option value="basic">HTTP Basic (user:pass)</option>
                </select>
              </div>
              {form.auth_type === 'api_key' && (
                <div>
                  <label className="label-text" htmlFor="api-header-name">Header Name</label>
                  <input
                    id="api-header-name"
                    className="input-field font-mono"
                    placeholder="X-API-Key"
                    value={form.header_name}
                    onChange={(e) => setForm({ ...form, header_name: e.target.value })}
                  />
                </div>
              )}
            </div>
            {form.auth_type !== 'none' && (
              <div>
                <label className="label-text" htmlFor="api-secret">
                  {editingApi?.auth?.has_secret
                    ? 'New Secret / Token (leave blank to keep saved)'
                    : 'Secret / Token'}
                </label>
                <input
                  id="api-secret"
                  type="password"
                  className="input-field font-mono"
                  placeholder="Stored encrypted with Fernet on backend"
                  value={form.secret_value}
                  onChange={(e) => setForm({ ...form, secret_value: e.target.value })}
                />
              </div>
            )}
          </div>

          <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              className="mt-0.5 rounded border-slate-600 bg-navy-900 accent-emerald-400"
              checked={form.authorized_target}
              onChange={(e) => setForm({ ...form, authorized_target: e.target.checked })}
            />
            <span>I confirm this API is owned by me or authorized for non-destructive security testing.</span>
          </label>

          <div className="flex justify-end gap-2.5 pt-2">
            <button type="button" onClick={() => setModalOpen(false)} className="btn-secondary">
              Cancel
            </button>
            <button type="submit" disabled={saving} className="btn-primary">
              {saving ? 'Saving...' : editingApi ? 'Save Changes' : 'Add API'}
            </button>
          </div>
        </form>
      </Modal>

      {/* OpenAPI Endpoints Preview Modal */}
      <Modal
        open={Boolean(detailApi)}
        onClose={() => setDetailApi(null)}
        title={detailApi ? `${detailApi.name} — OpenAPI Endpoints` : 'OpenAPI'}
        subtitle={
          detailApi?.openapi
            ? `Version ${detailApi.openapi.spec_version} · ${detailApi.openapi.endpoint_count} endpoint(s)`
            : ''
        }
        maxWidth="max-w-2xl"
      >
        <div className="space-y-2 max-h-96 overflow-y-auto">
          {(detailApi?.openapi?.endpoints || []).map((ep, idx) => (
            <div
              key={`${ep.method}-${ep.path}-${idx}`}
              className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-navy-950/60 px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <MethodBadge method={ep.method} />
                <span className="font-mono text-slate-200 truncate">{ep.path}</span>
              </div>
              <span
                className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium ${
                  ep.has_security
                    ? 'bg-emerald-500/10 text-emerald-300'
                    : 'bg-amber-500/10 text-amber-300'
                }`}
              >
                {ep.has_security ? 'Secured' : 'No Auth Spec'}
              </span>
            </div>
          ))}
        </div>
      </Modal>

      <ToastBanner toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
