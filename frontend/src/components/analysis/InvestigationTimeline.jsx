import { useEffect, useMemo, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatBytes, formatTime } from '../../lib/format';
import { offsetLabel, sampleGapNote } from '../../lib/analysis';
import { ErrorLine, Spinner } from '../ui/ui';

const KINDS = {
  alert: { label: 'Alert', color: '#FF5252' },
  anomaly: { label: 'Anomaly', color: '#FB8C00' },
  process: { label: 'Process', color: '#2196F3' },
  connection: { label: 'Network', color: '#7FB7FF' },
  log: { label: 'Log', color: '#B5B5B5' },
};
const BUCKETS = 40;

const traffic = (client, server) => `${formatBytes(client)} out, ${formatBytes(server)} back`;
const coreUse = (value) => (value == null ? 'not seen' : `${value}%`);

// How busy each stretch of the window was, by event count. The marker is the moment the window is centred on.
function Strip({ data }) {
  const { start, end } = data.window;
  const from = new Date(start).getTime();
  const span = Math.max(1, new Date(end).getTime() - from);
  const first = data.events[0];
  const anchorAt = first ? new Date(first.at).getTime() - first.offset_seconds * 1000 : null;
  const buckets = useMemo(() => {
    const list = Array.from({ length: BUCKETS }, () => ({ count: 0, alert: false, anomaly: false }));
    for (const event of data.events) {
      const index = Math.min(BUCKETS - 1, Math.max(0, Math.floor(((new Date(event.at).getTime() - from) / span) * BUCKETS)));
      list[index].count += 1;
      if (event.kind === 'alert') list[index].alert = true;
      if (event.kind === 'anomaly') list[index].anomaly = true;
    }
    return list;
  }, [data.events, from, span]);
  const peak = Math.max(1, ...buckets.map((bucket) => bucket.count));
  const marker = anchorAt == null ? null : ((anchorAt - from) / span) * 100;
  if (!data.events.length) return null;
  const anchorName = data.anchor_kind === 'investigation start' ? 'Investigation queued' : data.anchor_kind === 'now' ? 'Now' : `The ${data.anchor_kind}`;
  const bucketMinutes = Math.max(1, Math.round(span / BUCKETS / 60000));
  const ticks = [0, 25, 50, 75, 100].map((percent) => new Date(from + (span * percent) / 100));
  const yLabels = [peak, Math.round(peak / 2), 0];
  return (
    <figure className="tl-strip" role="img" aria-label={`Events over time: ${data.events.length} events between ${formatTime(start)} and ${formatTime(end)}, counted per ${bucketMinutes} minutes, peak ${peak}. ${anchorName} at ${anchorAt ? formatTime(new Date(anchorAt).toISOString()) : 'the start'}.`}>
      <figcaption className="tl-caption">
        <span>Events per {bucketMinutes} min</span>
        <span className="tl-legend">
          <i className="tl-swatch" /> events
          <i className="tl-swatch anomaly" /> includes an anomaly
          <i className="tl-swatch alert" /> includes an alert
          {marker != null && <><i className="tl-swatch anchor" /> {anchorName.toLowerCase()}</>}
        </span>
      </figcaption>
      <div className="tl-plot">
        <div className="tl-y" aria-hidden="true">{yLabels.map((label, index) => <span key={index}>{label}</span>)}</div>
        <div className="tl-bars">
          {buckets.map((bucket, index) => (
            <span key={index} className={`tl-bar ${bucket.alert ? 'alert' : bucket.anomaly ? 'anomaly' : ''}`} style={{ height: `${bucket.count ? Math.max(8, (bucket.count / peak) * 100) : 0}%` }} title={`${bucket.count} event${bucket.count === 1 ? '' : 's'}`} />
          ))}
          {marker != null && marker >= 0 && marker <= 100 && <span className="tl-marker" style={{ left: `${marker}%` }} title={`${anchorName}${anchorAt ? ` at ${formatTime(new Date(anchorAt).toISOString())}` : ''}`} />}
        </div>
      </div>
      <div className="tl-axis" aria-hidden="true">{ticks.map((tick, index) => <span key={index}>{formatTime(tick.toISOString())}</span>)}</div>
      <div className="tl-axis-title">Time (host clock)</div>
    </figure>
  );
}

function Card({ title, note, children }) {
  return (
    <section className="ev-card tl-card">
      <header className="ev-card-head"><h3 className="ev-card-title">{title}</h3>{note && <span className="ev-dim">{note}</span>}</header>
      {children}
    </section>
  );
}

// The host around a moment: the end of a capture, now, or the alert or anomaly an investigation was opened for.
export default function InvestigationTimeline({ nodeId, investigation = null, at = null }) {
  const [hidden, setHidden] = useState(() => new Set(['log']));
  const [closed, setClosed] = useState(false);
  // Each request rebuilds the timeline from host samples; once its window has closed only new capture results change it.
  const state = usePolling(() => api.getHostTimeline(nodeId, { at, investigationId: investigation?.id }), [nodeId, investigation?.id, at], closed ? 120000 : 20000, Boolean(nodeId));
  const data = state.data?.node_id === nodeId ? state.data : null;
  useEffect(() => { setClosed(Boolean(data?.window?.complete)); }, [data?.window?.complete]);

  if (!data) {
    return state.error
      ? <ErrorLine>{state.error}</ErrorLine>
      : <p className="ev-note"><Spinner /> Building the timeline…</p>;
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
  const title = data.anchor_kind === 'investigation start' ? 'What happened before this investigation'
    : data.anchor_kind === 'now' ? 'What happened on this host recently' : `What happened around this ${data.anchor_kind}`;
  const facts = [
    ['Window', `${formatTime(span.start)} – ${formatTime(span.end)}${span.complete ? '' : ' (still collecting)'}`],
    ['Samples', `${coverage.process_samples} process · ${coverage.connection_samples} connection`],
    ['Longest gap', gap || 'none'],
    ['Packet capture covers', coverage.capture_from ? `${formatTime(coverage.capture_from)} – ${formatTime(coverage.capture_to)}` : 'no capture attached to this window'],
  ];

  return (
    <section aria-labelledby="timeline-heading" className="tl">
      <div className="ev-card tl-head">
        <header className="ev-card-head">
          <h3 id="timeline-heading" className="ev-card-title">{title}</h3>
          {data.source === 'saved' && <span className="ev-dim">saved copy</span>}
        </header>
        <dl className="ev-facts">
          {facts.map(([label, value]) => <div className="ev-fact" key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
        </dl>
        <Strip data={data} />
      </div>

      {trigger ? (
        <div role="note" className="ev-notice bad">
          <div>
            <strong>Started by {trigger.title}</strong> <span className="ev-dim">at {formatTime(trigger.at)}</span>
            {trigger.detail && <p className="ev-mono">{trigger.detail}</p>}
          </div>
        </div>
      ) : investigation && investigation.trigger_type !== 'manual' && data.anchor_kind === 'investigation start' && (
        <p role="note" className="ev-note">The {investigation.trigger_type} that started this investigation is no longer stored, so the timeline is centred on when the investigation was queued.</p>
      )}

      <div className="tl-cols">
        <Card title="Processes that changed most" note="just before">
          {data.process_changes.length === 0 ? <p className="ev-note">No sampled process rose sharply in the last five minutes.</p> : (
            <div className="ev-table-wrap">
              <table className="ev-table">
                <thead><tr><th scope="col">Process</th><th scope="col">CPU (of one core)</th><th scope="col">Memory</th></tr></thead>
                <tbody>
                  {data.process_changes.map((item) => (
                    <tr key={`${item.pid}-${item.name}`}>
                      <td className="ev-file">
                        <div><strong className="ev-mono">{item.name}</strong> <span className="ev-dim">PID {item.pid}</span>{!item.seen_before && <span className="tl-new">new</span>}</div>
                        {item.command && <div className="ev-dim ev-mono tl-command" title={item.command}>{item.command}</div>}
                      </td>
                      <td className="ev-mono">{coreUse(item.cpu_core_pct_before)} → <strong>{item.cpu_core_pct_peak}%</strong></td>
                      <td className="ev-mono">{item.rss_bytes_before == null ? 'not seen' : formatBytes(item.rss_bytes_before)} → <strong>{formatBytes(item.rss_bytes_peak)}</strong></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <Card title="Largest transfers" note="in the captured packets">
          {data.top_transfers.length === 0 ? <p className="ev-note">Appears once a capture is transferred and analysed.</p> : (
            <div className="ev-table-wrap">
              <table className="ev-table">
                <thead><tr><th scope="col">Connection</th><th scope="col">Sent / returned</th><th scope="col">Process</th></tr></thead>
                <tbody>
                  {data.top_transfers.map((item) => (
                    <tr key={`${item.client}-${item.server}`}>
                      <td className="ev-mono ev-wrap">{item.client} → {item.server}</td>
                      <td className="ev-mono">{traffic(item.client_bytes, item.server_bytes)}</td>
                      <td>{item.process ? <><strong className="ev-mono">{item.process}</strong> <span className="ev-dim">PID {item.pid}</span></> : <span className="ev-dim">not seen in any sample</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      <Card title="Events in time order" note={`${events.length} shown of ${data.events.length}`}>
        <div role="group" aria-label="Show event types" className="ev-subtabs" style={{ marginBottom: 10 }}>
          {Object.entries(KINDS).filter(([kind]) => counts[kind]).map(([kind, meta]) => (
            <button key={kind} type="button" className={`chip-btn ${hidden.has(kind) ? '' : 'on'}`} aria-pressed={!hidden.has(kind)} onClick={() => toggle(kind)}>
              {meta.label}<span className="ev-chip-count">{counts[kind]}</span>
            </button>
          ))}
        </div>
        {events.length === 0 ? (
          <p className="ev-note">{data.events.length ? 'All event types are hidden.' : 'Nothing was recorded for this host in this period.'}</p>
        ) : (
          <div className="ev-table-wrap tl-events" tabIndex={0} aria-label="Events in time order">
            <table className="ev-table">
              <thead><tr><th scope="col">Time</th><th scope="col">Type</th><th scope="col">Event</th></tr></thead>
              <tbody>
                {events.map((event, index) => (
                  <tr key={`${event.at}-${event.title}-${index}`} className={event.is_trigger ? 'tl-trigger' : ''}>
                    <td className="ev-mono tl-time">{formatTime(event.at)}<div className="ev-dim">{offsetLabel(event.offset_seconds, data.anchor_kind)}</div></td>
                    <td><span className="tl-kind" style={{ color: KINDS[event.kind].color, borderColor: KINDS[event.kind].color }}>{KINDS[event.kind].label}</span></td>
                    <td className="ev-file">
                      <div>{event.title}{event.is_trigger && <span className="ev-dim"> · this started the investigation</span>}</div>
                      {event.detail && <div className="ev-dim ev-wrap">{event.detail}</div>}
                      {event.bytes && <div className="ev-mono tl-bytes">In the captured packets: {traffic(event.bytes.client, event.bytes.server)}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <p className="ev-dim tl-foot">Events close in time may be related, but this does not prove cause. The host is sampled once per collection interval (set in Settings), so short-lived processes and connections can be missing.</p>
    </section>
  );
}
