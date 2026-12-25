import React from 'react';
import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

export function ToastBanner({ toast, onDismiss }) {
  if (!toast) return null;
  const styles = {
    success: 'border-emerald-500/40 bg-emerald-950/90 text-emerald-200',
    error: 'border-red-500/40 bg-red-950/90 text-red-200',
    info: 'border-cyan-500/40 bg-cyan-950/90 text-cyan-200',
  };
  const Icon = toast.type === 'success' ? CheckCircle2 : toast.type === 'error' ? AlertCircle : Info;

  return (
    <div className="fixed bottom-5 right-5 z-50 max-w-sm fade-in">
      <div className={`flex items-start gap-3 rounded-xl border px-4 py-3 shadow-2xl backdrop-blur-md ${styles[toast.type] || styles.info}`}>
        <Icon className="mt-0.5 h-4 w-4 shrink-0" />
        <p className="text-sm leading-snug">{toast.message}</p>
        {onDismiss && (
          <button type="button" onClick={onDismiss} className="ml-auto opacity-75 hover:opacity-100">
            <X className="h-4 w-4" />
          </button>
        )}
      </div>
    </div>
  );
}
