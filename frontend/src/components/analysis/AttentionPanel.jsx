import { ArrowRight, Info, ShieldAlert, TriangleAlert } from 'lucide-react';
import { captureFindings } from '../../lib/analysis';

const TONES = {
  danger: { color: '#E5484D', Icon: ShieldAlert },
  warn: { color: '#F5A524', Icon: TriangleAlert },
  info: { color: '#C6FF00', Icon: Info },
  muted: { color: '#8B93A0', Icon: Info },
};

export default function AttentionPanel({ detail, onOpen }) {
  const findings = captureFindings(detail);
  if (!findings.length) return null;
  return (
    <section aria-labelledby="attention-heading" style={{ background: '#14171B', border: '1px solid #262B32', borderRadius: 8, padding: 14, marginBottom: 16 }}>
      <h3 id="attention-heading" style={{ margin: '0 0 8px', fontSize: 13, color: '#FFFFFF' }}>What needs attention</h3>
      <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {findings.map(({ tone, title, text, tab, view }) => {
          const { color, Icon } = TONES[tone];
          return (
            <li key={title} style={{ display: 'flex', gap: 10, alignItems: 'flex-start', padding: '8px 0', borderTop: '1px solid #1F2022' }}>
              <Icon size={16} style={{ color, flexShrink: 0, marginTop: 1 }} aria-hidden="true" />
              <div style={{ flex: 1, minWidth: 0, fontSize: 12, lineHeight: 1.45 }}>
                <div style={{ color: tone === 'muted' ? '#E8EAED' : '#FFFFFF', fontWeight: 600 }}>{title}</div>
                {text && <div style={{ color: '#8B93A0' }}>{text}</div>}
              </div>
              {tab && (
                <button type="button" className="btn sm" onClick={() => onOpen(tab, view)} aria-label={`View: ${title}`} style={{ display: 'inline-flex', alignItems: 'center', gap: 4, minHeight: 32, flexShrink: 0 }}>
                  View <ArrowRight size={12} />
                </button>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
