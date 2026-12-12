import { ArrowRight, Info, ShieldAlert, TriangleAlert } from 'lucide-react';
import { captureFindings } from '../../lib/analysis';

const TONES = {
  danger: { color: '#FF5252', Icon: ShieldAlert },
  warn: { color: '#FB8C00', Icon: TriangleAlert },
  info: { color: '#B5B5B5', Icon: Info },
  muted: { color: '#B5B5B5', Icon: Info },
};

export default function AttentionPanel({ detail, onOpen }) {
  const findings = captureFindings(detail);
  if (!findings.length) return null;
  return (
    <section aria-labelledby="attention-heading" style={{ background: '#212121', border: '1px solid #3C3C3C', borderRadius: 6, padding: 14 }}>
      <h3 id="attention-heading" style={{ margin: '0 0 8px', fontSize: 13, color: '#FFFFFF' }}>What needs attention</h3>
      <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {findings.map(({ tone, title, text, tab, view }) => {
          const { color, Icon } = TONES[tone];
          return (
            <li key={title} style={{ display: 'flex', gap: 10, alignItems: 'flex-start', padding: '8px 0', borderTop: '1px solid #212121' }}>
              <Icon size={16} style={{ color, flexShrink: 0, marginTop: 1 }} aria-hidden="true" />
              <div style={{ flex: 1, minWidth: 0, fontSize: 12, lineHeight: 1.45 }}>
                <div style={{ color: tone === 'muted' ? '#FFFFFF' : '#FFFFFF', fontWeight: 600 }}>{title}</div>
                {text && <div style={{ color: '#B5B5B5' }}>{text}</div>}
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
