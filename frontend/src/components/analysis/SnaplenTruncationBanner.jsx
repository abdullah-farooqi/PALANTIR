import { AlertTriangle } from 'lucide-react';

// Short reminder for the detail tabs; the Overview explains the cause and the fix.
export default function SnaplenTruncationBanner({ snaplen, isTruncated = false, limits = [] }) {
  const notes = [
    isTruncated && `Packets were cut short${snaplen ? ` (snaplen ${snaplen} bytes)` : ''}, so some contents and files are missing`,
    ...limits,
  ].filter(Boolean);
  if (!notes.length) return null;

  return (
    <div
      role="status"
      style={{ background: 'rgba(147, 0, 10, 0.12)', border: '1px solid rgba(229, 72, 77, 0.45)', borderRadius: 6, padding: '8px 12px', display: 'flex', alignItems: 'center', gap: 10, fontSize: 12, color: '#FFB4AB' }}
    >
      <AlertTriangle size={16} style={{ color: '#E5484D', flexShrink: 0 }} />
      <span>{notes.join('. ')}. See Overview for details.</span>
    </div>
  );
}
