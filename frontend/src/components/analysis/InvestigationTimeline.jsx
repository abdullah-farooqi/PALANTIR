import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatBytes, formatTime } from '../../lib/format';
import { offsetLabel, sampleGapNote } from '../../lib/analysis';
import { ErrorLine, Spinner } from '../ui/ui';

const KINDS = {
  alert: { label: 'Alert', color: '#E5484D' },
  anomaly: { label: 'Anomaly', color: '#F5A524' },
  process: { label: 'Process', color: '#c6ff00' },
  connection: { label: 'Network', color: '#E8EAED' },
  log: { label: 'Log', color: '#aab3ac' },
};
const MUTED = { color: '#8b93a0', fontSize: 12 };
const CARD = { border: '1px solid #262B32', background: '#101512', borderRadius: 5, padding: '10px 12px' };
const MONO = { fontFamily: 'JetBrains Mono, monospace' };

const traffic = (client, server) => `${formatBytes(client)} sent by the connecting side, ${formatBytes(server)} sent back`;
const coreUse = (value) => (value == null ? 'not seen' : `${value}%`);

export default function InvestigationTimeline({ investigation }) {
  const [hidden, setHidden] = useState(() => new Set(['log']));
  const [closed, setClosed] = useState(false);
  // Each request rebuilds the timeline from host samples; once its window has closed only new capture results change it.
  const state = usePolling(() => api.getInvestigationTimeline(investigation.id), [investigation.id], closed ? 120000 : 20000, Boolean(investigation.id));
  const data = state.data?.investigation_id === investigation.id ? state.data : null;
  useEffect(() => { setClosed(Boolean(data?.window?.complete)); }, [data?.window?.complete]);

  if (!data) {
    return state.error
      ? <ErrorLine>{state.error}</ErrorLine>
      : <div style={{ ...MUTED, padding: 12 }}><Spinner /> Building the timeline…</div>;
  }
  const { coverage, window: span } = data;
  const counts = data.events.reduce((all, event) => ({ ...all, [event.kind]: (all[event.kind] || 0) + 1 }), {});
  const events = data.events.filter((event) => !hidden.has(event.kind));
  const trigger = data.events.find((event) => event.is_trigger);
  const gap = sampleGapNote(coverage);
  const toggle = (kind) => setHidden((current) => {
    const next = new Set(current);
    if (!next.delete(kind)) next.add(kind);
    return next;
  });

  return (
    <section aria-labelledby="timeline-heading" style={{ marginBottom: 14 }}>
      <h4 id="timeline-heading" style={{ margin: '0 0 4px', color: '#d7e3d9', fontSize: 13 }}>
        {data.anchor_kind === 'investigation start' ? 'What happened before this investigation' : `What happened around this ${data.anchor_kind}`}
      </h4>
      {trigger ? (
        <div role="note" style={{ ...CARD, borderColor: '#6b2525', background: 'rgba(248, 113, 113, 0.08)', marginBottom: 8, fontSize: 12, color: '#E8EAED' }}>
          <strong>Started by {trigger.title}</strong> at {formatTime(trigger.at)}
          {trigger.detail && <span style={{ ...MUTED, display: 'block', ...MONO }}>{trigger.detail}</span>}
        </div>
      ) : investigation.trigger_type !== 'manual' && data.anchor_kind === 'investigation start' && (
        <div role="note" style={{ ...CARD, ...MUTED, marginBottom: 8 }}>
          The {investigation.trigger_type} that started this investigation is no longer stored, so the timeline is centred on when the investigation was queued.
        </div>
      )}
      <p style={{ ...MUTED, margin: '0 0 8px' }}>
        {formatTime(span.start)} to {formatTime(span.end)}{span.complete ? '' : ' (still collecting)'}
        {data.source === 'saved' ? ' · saved copy' : ''}. Events close in time may be related, but this does not prove cause.
        The host is sampled once per collection interval (set in Settings), so short-lived processes and connections can be missing.
      </p>
      <p style={{ ...MUTED, margin: '0 0 8px' }}>
        {coverage.process_samples} process and {coverage.connection_samples} connection samples
        {gap ? ` · longest gap without one: ${gap}` : ''}
        {coverage.capture_from ? ` · analysed packets from ${formatTime(coverage.capture_from)} to ${formatTime(coverage.capture_to)}` : ' · no packets attached yet'}
      </p>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 340px), 1fr))', gap: 8, marginBottom: 8 }}>
        <div style={CARD}>
          <strong style={{ color: '#e5e9e6', fontSize: 12 }}>Processes that changed most just before</strong>
          {data.process_changes.length === 0 && <div style={{ ...MUTED, marginTop: 6 }}>No sampled process rose sharply in the last five minutes.</div>}
          {data.process_changes.map((item) => (
            <div key={`${item.pid}-${item.name}`} style={{ marginTop: 8, fontSize: 12, color: '#E8EAED' }}>
              <div><b style={MONO}>{item.name}</b> (PID {item.pid}){item.seen_before ? '' : ' · not in earlier samples'}</div>
              <div style={MUTED}>
                CPU (share of one core) {coreUse(item.cpu_core_pct_before)} → {item.cpu_core_pct_peak}% · memory {item.rss_bytes_before == null ? 'not seen' : formatBytes(item.rss_bytes_before)} → {formatBytes(item.rss_bytes_peak)}
              </div>
              {item.command && <div title={item.command} style={{ ...MUTED, ...MONO, overflowWrap: 'anywhere', display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>{item.command}</div>}
            </div>
          ))}
        </div>
        <div style={CARD}>
          <strong style={{ color: '#e5e9e6', fontSize: 12 }}>Largest transfers in the captured packets</strong>
          {data.top_transfers.length === 0 && <div style={{ ...MUTED, marginTop: 6 }}>Appears once a capture is transferred and analysed.</div>}
          {data.top_transfers.map((item) => (
            <div key={`${item.client}-${item.server}`} style={{ marginTop: 8, fontSize: 12, color: '#E8EAED' }}>
              <div style={{ ...MONO, overflowWrap: 'anywhere' }}>{item.client} → {item.server}</div>
              <div style={MUTED}>
                {traffic(item.client_bytes, item.server_bytes)}
                {item.process ? ` · ${item.process} (PID ${item.pid})` : ' · process not seen in any sample'}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div role="group" aria-label="Show event types" style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 6 }}>
        {Object.entries(KINDS).filter(([kind]) => counts[kind]).map(([kind, meta]) => (
          <button key={kind} type="button" className={`chip-btn ${hidden.has(kind) ? '' : 'on'}`} aria-pressed={!hidden.has(kind)} onClick={() => toggle(kind)} style={{ minHeight: 28 }}>
            {meta.label} {counts[kind]}
          </button>
        ))}
      </div>
      {events.length === 0 ? (
        <div style={{ ...CARD, ...MUTED }}>
          {data.events.length ? 'All event types are hidden.' : 'Nothing was recorded for this host in this period.'}
        </div>
      ) : (
        <ol tabIndex={0} aria-label="Events in time order" style={{ ...CARD, listStyle: 'none', margin: 0, padding: 0, maxHeight: 340, overflowY: 'auto' }}>
          {events.map((event, index) => (
            <li key={`${event.at}-${event.title}-${index}`} style={{ display: 'flex', gap: 10, flexWrap: 'wrap', padding: '7px 12px', borderBottom: '1px solid #1B1F24', background: event.is_trigger ? 'rgba(248, 113, 113, 0.10)' : undefined }}>
              <span style={{ ...MONO, ...MUTED, width: 150, flexShrink: 0 }}>{formatTime(event.at)} · {offsetLabel(event.offset_seconds, data.anchor_kind)}</span>
              <span style={{ width: 62, flexShrink: 0, color: KINDS[event.kind].color, fontSize: 12, fontWeight: 600 }}>{KINDS[event.kind].label}</span>
              <span style={{ flex: '1 1 260px', minWidth: 0, fontSize: 12, color: '#E8EAED', overflowWrap: 'anywhere' }}>
                {event.title}{event.is_trigger ? ' (this started the investigation)' : ''}
                {event.detail && <span style={{ ...MUTED, display: 'block' }}>{event.detail}</span>}
                {event.bytes && <span style={{ ...MUTED, display: 'block', color: '#E8EAED' }}>In the captured packets: {traffic(event.bytes.client, event.bytes.server)}</span>}
              </span>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
