import { CheckCircle2, AlertOctagon, X } from 'lucide-react';

export default function AnalysisToast({ toasts, onDismiss }) {
  // The live region stays in the page when empty, so the first message is announced.
  if (!toasts || toasts.length === 0) return <div aria-live="polite" className="sr-only" />;

  return (
    <div
      aria-live="polite"
      aria-relevant="additions"
      style={{
        position: 'fixed',
        bottom: 24,
        right: 24,
        zIndex: 2000,
        display: 'flex',
        flexDirection: 'column',
        gap: 10,
        width: 'min(100%, 360px)',
      }}
    >
      {toasts.map((toast) => {
        const isError = toast.type === 'error';
        return (
          <div
            key={toast.id}
            role="alert"
            style={{
              background: '#212121',
              border: isError ? '1px solid #B71C1C' : '1px solid #4D4D4D',
              borderRadius: 8,
              boxShadow: '0 12px 32px rgba(0,0,0,0.5)',
              padding: 12,
              display: 'flex',
              alignItems: 'flex-start',
              justifyContent: 'space-between',
              gap: 12,
              fontFamily: "'Space Grotesk', sans-serif",
              color: '#FFFFFF',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
              {isError ? (
                <AlertOctagon size={18} style={{ color: '#FF5252', flexShrink: 0, marginTop: 2 }} />
              ) : (
                <CheckCircle2 size={18} style={{ color: '#2196F3', flexShrink: 0, marginTop: 2 }} />
              )}
              <div style={{ display: 'flex', flexDirection: 'column' }}>
                <span style={{ fontSize: 13, fontWeight: 600, color: isError ? '#FF8A80' : '#FFFFFF' }}>
                  {toast.title}
                </span>
                <span style={{ fontSize: 12, color: '#FFFFFF', fontFamily: "'JetBrains Mono', monospace", marginTop: 2 }}>
                  {toast.message}
                </span>
              </div>
            </div>

            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              style={{
                background: 'transparent',
                border: 0,
                color: '#B5B5B5',
                cursor: 'pointer',
                padding: 2,
              }}
              aria-label="Dismiss notification"
            >
              <X size={14} />
            </button>
          </div>
        );
      })}
    </div>
  );
}
