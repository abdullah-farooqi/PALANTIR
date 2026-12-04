import { CloudDownload, Play, PowerOff, SearchCheck } from 'lucide-react';
import { formatBytes } from '../../lib/format';

function EdgeCard({ icon: Icon, title, children, actions }) {
  return (
    <section role="status" className="ev-card ev-state">
      <Icon size={28} aria-hidden="true" className="ev-state-icon" />
      <h3 className="ev-state-title">{title}</h3>
      <div className="ev-state-text">{children}</div>
      {actions}
    </section>
  );
}

// A stored capture with no analysis yet.
export function StateNotAnalysed({ evidence, onTrigger, canWrite }) {
  const name = evidence?.filename || evidence?.file_name || null;
  const sha256 = evidence?.sha256 || evidence?.collector_sha256 || '';
  const facts = [
    name && ['File', name],
    evidence?.size_bytes != null && ['Size', formatBytes(evidence.size_bytes)],
    sha256 && ['SHA-256', `${sha256.slice(0, 16)}…`],
  ].filter(Boolean);
  return (
    <EdgeCard
      icon={SearchCheck}
      title="This snapshot has not been analysed yet"
      actions={(
        <div className="ev-state-actions">
          <button type="button" className="btn sm primary" onClick={onTrigger} disabled={!canWrite}><Play size={13} aria-hidden="true" /> Analyse this snapshot</button>
          {!canWrite && <span className="ev-dim">Starting an analysis needs the admin role.</span>}
        </div>
      )}
    >
      <p>It is stored on the master and its checksum matches the host&apos;s. Analysing it lists the connections, web requests, files and threat matches inside it.</p>
      {facts.length > 0 && (
        <dl className="ev-facts ev-state-facts">
          {facts.map(([label, value]) => <div className="ev-fact" key={label}><dt>{label}</dt><dd title={label === 'SHA-256' ? sha256 : undefined}>{value}</dd></div>)}
        </dl>
      )}
    </EdgeCard>
  );
}

export function StateInFlightTransfer({ status }) {
  return (
    <EdgeCard icon={CloudDownload} title={status === 'queued' ? 'Waiting to copy the capture from the host' : 'Copying the capture from the host'}>
      <p>Analysis starts by itself once the file has arrived and its checksum matches. This page updates as it goes.</p>
      <p className="ev-dim">If it stays here for more than a few minutes, check that the host is reachable and that the master&apos;s workers are running (Settings, System health).</p>
    </EdgeCard>
  );
}

export function StateNoCapture({ failed = [] }) {
  return (
    <EdgeCard icon={PowerOff} title={failed.length ? 'The captures for this host are not usable' : 'No capture for this host yet'}>
      {failed.length ? (
        <>
          <ul className="ev-state-list">
            {failed.map((item) => (
              <li key={item.file_id}>{item.filename || `Capture #${item.file_id}`} ({item.status}): {item.error_message || 'no reason was recorded'}</li>
            ))}
          </ul>
          <p>Use Retry transfer in the Captures tab where it is offered, or take a new snapshot.</p>
        </>
      ) : (
        <p>Start capturing on the host, then take a snapshot from the Captures tab. A host records packets only while its collector&apos;s capture is running.</p>
      )}
    </EdgeCard>
  );
}
