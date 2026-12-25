import React, { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Bot, Loader2, Send, Sparkles, User } from 'lucide-react';
import apiClient, { getErrorMessage } from '../api/client';
import { SeverityBadge } from '../components/SeverityBadge';
import { ToastBanner } from '../components/Toast';

export default function AiAnalysisPage() {
  const [searchParams] = useSearchParams();
  const [aiStatus, setAiStatus] = useState(null);
  const [vulns, setVulns] = useState([]);
  const [selectedVulnId, setSelectedVulnId] = useState(searchParams.get('vuln') || '');
  const [analysis, setAnalysis] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);

  const [messages, setMessages] = useState([
    {
      role: 'assistant',
      content:
        'Hello! I am AegisAPI AI. Select a finding on the left for deep root-cause and remediation analysis, or ask me any defensive question about your actual scan results.',
    },
  ]);
  const [input, setInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [toast, setToast] = useState(null);
  const bottomRef = useRef(null);

  const showToast = (message, type = 'error') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  };

  useEffect(() => {
    const load = async () => {
      try {
        const [stRes, vRes] = await Promise.all([
          apiClient.get('/ai/status'),
          apiClient.get('/vulnerabilities'),
        ]);
        setAiStatus(stRes.data);
        const list = vRes.data.vulnerabilities || [];
        setVulns(list);
        const initialId = searchParams.get('vuln') || list[0]?.id || '';
        setSelectedVulnId(initialId);
        const match = list.find((v) => v.id === initialId);
        if (match?.ai_analysis) setAnalysis(match.ai_analysis);
      } catch (err) {
        showToast(getErrorMessage(err));
      }
    };
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const handleAnalyzeFinding = async () => {
    if (!selectedVulnId) return;
    setAnalyzing(true);
    try {
      const { data } = await apiClient.post('/ai/analyze-vulnerability', {
        vulnerability_id: selectedVulnId,
      });
      setAnalysis(data.analysis);
    } catch (err) {
      showToast(getErrorMessage(err));
    } finally {
      setAnalyzing(false);
    }
  };

  const handleSend = async (e) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || chatLoading) return;
    const nextHistory = [...messages, { role: 'user', content: trimmed }];
    setMessages(nextHistory);
    setInput('');
    setChatLoading(true);
    try {
      const { data } = await apiClient.post('/ai/chat', {
        message: trimmed,
        vulnerability_id: selectedVulnId || undefined,
        scan_id: searchParams.get('scan') || undefined,
        history: nextHistory.slice(-10),
      });
      setMessages((prev) => [...prev, { role: 'assistant', content: data.reply }]);
    } catch (err) {
      showToast(getErrorMessage(err));
    } finally {
      setChatLoading(false);
    }
  };

  const selectedVuln = vulns.find((v) => v.id === selectedVulnId);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">AI Security Analysis</h2>
          <p className="text-sm text-slate-400">
            Analyze real vulnerabilities, understand root causes, and get actionable remediation steps.
          </p>
        </div>
        {aiStatus && (
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
              aiStatus.llm_configured
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                : 'border-cyan-500/30 bg-cyan-500/10 text-cyber-cyan'
            }`}
          >
            <Sparkles className="h-3.5 w-3.5" />
            {aiStatus.llm_configured ? `Live LLM: ${aiStatus.model}` : 'Built-in Analyzer (No LLM Key)'}
          </span>
        )}
      </div>

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left: Finding Analyzer */}
        <div className="glass-card p-5 lg:col-span-5 space-y-4 h-fit">
          <div>
            <label className="label-text" htmlFor="vuln-select">Select Finding to Analyze</label>
            <select
              id="vuln-select"
              className="input-field text-xs"
              value={selectedVulnId}
              onChange={(e) => {
                const id = e.target.value;
                setSelectedVulnId(id);
                const found = vulns.find((v) => v.id === id);
                setAnalysis(found?.ai_analysis || null);
              }}
            >
              {vulns.length === 0 ? (
                <option value="">No findings recorded yet</option>
              ) : (
                vulns.map((v) => (
                  <option key={v.id} value={v.id}>
                    [{v.severity.toUpperCase()}] {v.title}
                  </option>
                ))
              )}
            </select>
          </div>

          {selectedVuln && (
            <div className="rounded-xl border border-slate-800 bg-navy-950/60 p-3.5 text-xs space-y-2">
              <div className="flex items-center justify-between gap-2">
                <SeverityBadge severity={selectedVuln.severity} />
                <span className="font-mono text-[10px] text-slate-400">{selectedVuln.cwe || 'N/A'}</span>
              </div>
              <p className="font-semibold text-white">{selectedVuln.title}</p>
              <p className="text-slate-400 leading-relaxed">{selectedVuln.description}</p>
            </div>
          )}

          <button
            type="button"
            id="analyze-vuln-btn"
            disabled={!selectedVulnId || analyzing}
            onClick={handleAnalyzeFinding}
            className="btn-primary w-full"
          >
            {analyzing ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" /> Analyzing...
              </>
            ) : (
              <>
                <Sparkles className="h-4 w-4" /> Run Root Cause & Remediation Analysis
              </>
            )}
          </button>

          {analysis && (
            <div className="rounded-xl border border-cyan-500/25 bg-cyan-500/5 p-4 text-xs space-y-3 fade-in">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-cyber-cyan uppercase tracking-wider text-[10px]">
                  Analysis Output
                </span>
                <span className="text-[10px] text-slate-400">{analysis.model}</span>
              </div>
              <p className="whitespace-pre-wrap leading-relaxed text-slate-200">{analysis.summary}</p>
              {analysis.root_cause && (
                <div>
                  <p className="font-semibold text-white mb-1">Root Cause</p>
                  <p className="text-slate-300 leading-relaxed">{analysis.root_cause}</p>
                </div>
              )}
              {analysis.remediation_steps?.length > 0 && (
                <div>
                  <p className="font-semibold text-cyber-green mb-1">Remediation Steps</p>
                  <ul className="list-disc list-inside space-y-1 text-slate-300">
                    {analysis.remediation_steps.map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ul>
                </div>
              )}
              {analysis.note && (
                <p className="text-[11px] text-slate-400 italic border-t border-slate-800 pt-2">
                  {analysis.note}
                </p>
              )}
            </div>
          )}
        </div>

        {/* Right: AI Chat Interface */}
        <div className="glass-card flex flex-col lg:col-span-7 h-[580px]">
          <div className="flex items-center gap-2.5 border-b border-slate-800 px-5 py-3.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/15 text-cyber-cyan">
              <Bot className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">AegisAPI AI Assistant</h3>
              <p className="text-[11px] text-slate-400">Defensive security Q&amp;A grounded in your scans</p>
            </div>
          </div>

          <div className="flex-1 space-y-3 overflow-y-auto p-5">
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`flex gap-2.5 ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                {m.role === 'assistant' && (
                  <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-cyan-500/15 text-cyber-cyan">
                    <Bot className="h-3.5 w-3.5" />
                  </div>
                )}
                <div
                  className={`max-w-[82%] rounded-2xl px-4 py-2.5 text-xs leading-relaxed whitespace-pre-wrap ${
                    m.role === 'user'
                      ? 'bg-gradient-to-r from-emerald-500/20 to-cyan-500/20 border border-emerald-500/30 text-white'
                      : 'bg-navy-950/80 border border-slate-800 text-slate-200'
                  }`}
                >
                  {m.content}
                </div>
                {m.role === 'user' && (
                  <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-emerald-500/15 text-cyber-green">
                    <User className="h-3.5 w-3.5" />
                  </div>
                )}
              </div>
            ))}
            {chatLoading && (
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-cyber-cyan" /> Thinking...
              </div>
            )}
            <div ref={bottomRef} />
          </div>

          <form onSubmit={handleSend} className="flex items-center gap-2 border-t border-slate-800 p-3.5">
            <input
              type="text"
              id="ai-chat-input"
              className="input-field"
              placeholder="Ask how to fix your highest-risk finding..."
              value={input}
              onChange={(e) => setInput(e.target.value)}
            />
            <button
              type="submit"
              id="ai-chat-send"
              disabled={chatLoading || !input.trim()}
              className="btn-primary py-2.5 px-4 shrink-0"
            >
              <Send className="h-4 w-4" />
            </button>
          </form>
        </div>
      </div>

      <ToastBanner toast={toast} onDismiss={() => setToast(null)} />
    </div>
  );
}
