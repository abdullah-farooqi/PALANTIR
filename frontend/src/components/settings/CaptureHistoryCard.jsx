import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { CAN_WRITE } from '../../lib/role';
import { formatBytes } from '../../lib/format';
import { DEFAULT_MINUTES, DEFAULT_SIZE_MB, historyOptions, isShrinking, minutesLabel, planHistory } from '../../lib/captureSettings';
import { Badge, Empty, ErrorLine, Spinner } from '../ui/ui';

const mb = (bytes) => Math.round(bytes / 1048576);

// How much packet history each host keeps. The host is the source of truth: what it runs now is read from it.
export default function CaptureHistoryCard({ node, onToast }) {
  const nodes = usePolling(() => api.listNodes(), [], 0, true);
  const hosts = (Array.isArray(nodes.data) ? nodes.data : nodes.data?.items || []).filter((item) => item.active && item.collector_url);
  const [hostId, setHostId] = useState(node?.id ?? null);
  const host = hosts.find((item) => item.id === hostId) || hosts[0] || null;
  const status = usePolling(() => api.getNodeCaptureStatus(host.id), [host?.id], 10000, Boolean(host));
  const live = status.data;

  const current = live?.history ? { minutes: Math.round(live.history.target_seconds / 60), sizeMb: mb(live.history.limit_bytes) } : null;
  const [minutes, setMinutes] = useState(DEFAULT_MINUTES);
  const [sizeMb, setSizeMb] = useState(DEFAULT_SIZE_MB);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  useEffect(() => { setResult(null); setConfirming(false); }, [host?.id]);
  // The form starts from what the host runs, and follows it only until the person edits.
  const [edited, setEdited] = useState(false);
  useEffect(() => { setEdited(false); }, [host?.id]);
  useEffect(() => {
    if (current && !edited) { setMinutes(current.minutes); setSizeMb(current.sizeMb); }
  }, [current?.minutes, current?.sizeMb, edited]); // eslint-disable-line react-hooks/exhaustive-deps

  const plan = planHistory(live, minutes, sizeMb);
  const unchanged = current && current.minutes === minutes && current.sizeMb === Number(sizeMb);
  const valid = Number.isInteger(Number(sizeMb)) && Number(sizeMb) >= 50;
  const pending = host && host.pcap_history_minutes != null && current
    && (host.pcap_history_minutes !== current.minutes || host.pcap_max_size_mb !== current.sizeMb);

  async function apply() {
    setBusy(true);
    setConfirming(false);
    try {
      const reply = await api.setNodeCaptureSettings(host.id, { history_minutes: minutes, max_size_mb: Number(sizeMb) });
      setResult(reply);
      onToast?.(reply.applied ? `${host.hostname} now keeps ${minutesLabel(minutes)}, up to ${sizeMb} MB` : `Saved for ${host.hostname}, but the host did not confirm`, !reply.applied);
      setEdited(false);
      nodes.refresh();
      status.refresh();
    } catch (error) {
      onToast?.(error.message || 'Could not change the history', true);
    } finally {
      setBusy(false);
    }
  }

  const start = () => (isShrinking(live, minutes, Number(sizeMb)) ? setConfirming(true) : apply());

  return (
    <section className="ev-card" aria-labelledby="set-history">
      <header className="ev-card-head">
        <h3 id="set-history" className="ev-card-title">Packet history per host</h3>
        {hosts.length > 0 && (
          <select className="ev-select" aria-label="Host" value={host?.id ?? ''} onChange={(event) => setHostId(Number(event.target.value))}>
            {hosts.map((item) => <option key={item.id} value={item.id}>{item.hostname}</option>)}
          </select>
        )}
      </header>
      <p className="ev-note" style={{ marginTop: 0, marginBottom: 12 }}>
        How far back each host keeps its network packets, and how much disk that may use. A snapshot or an alert fetches from this history, so it is what an investigation can look at.
        Everything inside the window stays in full detail; the oldest minutes are trimmed early only when the size limit is reached. The default is {DEFAULT_MINUTES} minutes and {DEFAULT_SIZE_MB} MB.
      </p>

      {nodes.loading && !nodes.data ? <p className="ev-note"><Spinner /> Loading hosts…</p>
        : nodes.error ? <ErrorLine>Hosts are unavailable: {nodes.error} <button type="button" className="btn sm" onClick={nodes.refresh}>Retry</button></ErrorLine>
          : !host ? <Empty>No host with a collector is registered yet.</Empty>
            : status.error ? <ErrorLine>{host.hostname} did not answer: {status.error} <button type="button" className="btn sm" onClick={status.refresh}>Retry</button></ErrorLine>
              : !live ? <p className="ev-note"><Spinner /> Asking {host.hostname}…</p>
                : !live.history ? <Empty>{host.hostname} runs an older collector that cannot change its history. Update it first.</Empty>
                  : (
                    <>
                      <dl className="ev-facts" style={{ marginBottom: 12 }}>
                        <div className="ev-fact"><dt>Keeps now</dt><dd>{minutesLabel(current.minutes)}, up to {current.sizeMb} MB</dd></div>
                        <div className="ev-fact"><dt>Holds right now</dt><dd>{Math.floor(live.history.covered_seconds / 60)} min · {formatBytes(live.history.stored_bytes)}</dd></div>
                        <div className="ev-fact"><dt>Free disk</dt><dd>{live.disk ? formatBytes(live.disk.free_bytes) : '—'}</dd></div>
                        <div className="ev-fact"><dt>Set by</dt><dd>{live.settings_source === 'saved' ? 'this page' : 'the host\'s own install'}</dd></div>
                      </dl>
                      {pending && <p role="status" className="ev-note warn">Saved here as {minutesLabel(host.pcap_history_minutes)} and {host.pcap_max_size_mb} MB, but the host still runs something else. Apply it again below.</p>}
                      <div className="ev-actions" style={{ marginBottom: 10 }}>
                        <label className="set-field">
                          <span className="ev-dim">Keep</span>
                          <select className="ev-select" aria-label="How much history to keep" value={minutes} disabled={!CAN_WRITE} onChange={(event) => { setMinutes(Number(event.target.value)); setEdited(true); setResult(null); }}>
                            {historyOptions(current.minutes).map((value) => <option key={value} value={value}>{minutesLabel(value)}</option>)}
                          </select>
                        </label>
                        <label className="set-field">
                          <span className="ev-dim">Up to</span>
                          <input type="number" min={50} step={50} aria-label="Size limit in megabytes" disabled={!CAN_WRITE} value={sizeMb} onChange={(event) => { setSizeMb(event.target.value); setEdited(true); setResult(null); }} />
                          <span className="ev-dim">MB</span>
                        </label>
                        {CAN_WRITE && !confirming && (
                          <button type="button" className="btn sm primary" disabled={busy || !valid || (unchanged && !pending)} onClick={start}>{busy ? 'Applying…' : pending && unchanged ? 'Apply again' : 'Apply'}</button>
                        )}
                      </div>
                      {confirming && (
                        <div role="alert" className="ev-confirm">
                          <span>{host.hostname} will keep less than it does now, and packets older than that are deleted from the host. This cannot be undone.</span>
                          <button type="button" className="btn sm primary" disabled={busy} onClick={apply}>Delete older packets and apply</button>
                          <button type="button" className="btn sm" onClick={() => setConfirming(false)}>Cancel</button>
                        </div>
                      )}
                      {!CAN_WRITE && <div className="threshold-lock">Changing the history needs the admin role.</div>}
                      <div className="ev-estimate">
                        {plan.rate == null
                          ? <p className="ev-note" style={{ margin: 0 }}>No estimate yet: {host.hostname} has recorded less than 3 minutes. It appears once there is traffic to measure.</p>
                          : (
                            <>
                              <p className="ev-note" style={{ margin: 0 }}>
                                At the traffic seen so far (about {formatBytes(plan.rate)} per minute), {minutesLabel(minutes)} takes about <strong>{formatBytes(plan.projected)}</strong>.
                              </p>
                              {plan.overLimit && <p role="status" className="ev-note warn">That is more than {sizeMb} MB. The host would trim its oldest minutes early to fit, so a {sizeMb} MB limit holds about {plan.holdsMinutes} minutes in full detail at this traffic.</p>}
                            </>
                          )}
                        {plan.overDisk && <p role="status" className="ev-note bad">{sizeMb} MB is more than 80% of the space this host can use ({formatBytes(plan.usableBytes)}). The host will refuse it.</p>}
                        {minutes > 60 && <p className="ev-note">Longer history makes snapshots larger, so transfers, merging and analysis take longer. Check the master&apos;s evidence storage limit too.</p>}
                      </div>
                      {result && <p role="status" className={`ev-note ${result.applied ? '' : 'warn'}`}>{result.applied ? <Badge tone="green">applied</Badge> : <Badge tone="yellow">not applied</Badge>} {result.applied ? `${host.hostname} confirmed the new history.` : `Saved here, but ${host.hostname} could not be reached: ${result.error}`}</p>}
                    </>
                  )}
    </section>
  );
}
