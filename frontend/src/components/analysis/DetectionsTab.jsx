import { ShieldAlert } from 'lucide-react';
import { Badge, Chips, DataTable } from '../ui/ui';
import { detectionLabel } from '../../lib/analysis';
import { formatDateTime } from '../../lib/format';

const SEVERITY_TONE = { critical: 'red', high: 'red', medium: 'yellow', low: 'dim' };
const SEVERITY_FILTERS = [
  { value: '', label: 'All' }, { value: 'critical', label: 'Critical' }, { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' }, { value: 'low', label: 'Low' }, { value: 'info', label: 'Info' },
];
const SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical'];

const endpoint = (ip, port) => (ip ? `${ip}${port ? `:${port}` : ''}` : '—');
const wrap = { whiteSpace: 'normal', overflow: 'visible', maxWidth: 420 };

const COLUMNS = [
  { key: 'severity', label: 'Severity', value: (row) => SEVERITY_ORDER.indexOf(row.severity),
    render: (row) => <Badge tone={SEVERITY_TONE[row.severity] || 'dim'}>{row.severity}</Badge> },
  { key: 'category', label: 'Finding', value: (row) => detectionLabel(row.category), render: (row) => detectionLabel(row.category) },
  { key: 'description', label: 'What was seen', render: (row) => <span style={wrap} title={row.description}>{row.description}</span> },
  { key: 'src_ip', label: 'From', value: (row) => endpoint(row.src_ip, row.src_port) },
  { key: 'dst_ip', label: 'To', value: (row) => endpoint(row.dst_ip, row.dst_port) },
  { key: 'confidence', label: 'Confidence', render: (row) => <span title="How sure the rule is that this is what it looks like">{row.confidence}</span> },
  { key: 'mitre_technique', label: 'MITRE', value: (row) => row.mitre_technique || '' },
];

function Detail({ row, onPivot, onPin, onClose }) {
  const facts = Object.entries(row.details && typeof row.details === 'object' ? row.details : {}).filter(([, value]) => value !== null && value !== '' && typeof value !== 'object');
  return (
    <section className="ev-card" aria-label={`Detection details: ${detectionLabel(row.category)}`}>
      <header className="ev-card-head">
        <h3 className="ev-card-title">{detectionLabel(row.category)} <Badge tone={SEVERITY_TONE[row.severity] || 'dim'}>{row.severity}</Badge></h3>
        <button type="button" className="btn" onClick={onClose}>Close</button>
      </header>
      <p>{row.description}</p>
      <dl className="ev-facts">
        <div><dt>Rule</dt><dd>{row.signature || row.detection_type || row.source}</dd></div>
        <div><dt>Confidence</dt><dd>{row.confidence}</dd></div>
        <div><dt>MITRE ATT&amp;CK</dt><dd>{row.mitre_technique || 'not mapped'}</dd></div>
        <div><dt>Seen</dt><dd>{row.detected_at ? formatDateTime(row.detected_at) : 'time not recorded'}</dd></div>
        <div><dt>From</dt><dd>{endpoint(row.src_ip, row.src_port)}</dd></div>
        <div><dt>To</dt><dd>{endpoint(row.dst_ip, row.dst_port)}</dd></div>
        {facts.map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{String(value)}</dd></div>)}
      </dl>
      <div className="ev-actions">
        {row.src_ip && <button type="button" className="btn" onClick={() => onPivot?.(row.src_ip, 'IP')}>Pivot on {row.src_ip}</button>}
        {row.dst_ip && <button type="button" className="btn" onClick={() => onPivot?.(row.dst_ip, 'IP')}>Pivot on {row.dst_ip}</button>}
        {onPin && <button type="button" className="btn primary" onClick={() => onPin('detection', row)}>Pin to case</button>}
      </div>
    </section>
  );
}

export default function DetectionsTab({ EMPTY_HINTS, collectionItems, collectionState, filter, hasMore, loadMore, loadingMore, onPin, onPivot, selectedRecord, setFilter, setSelectedRecord }) {
  const total = collectionState?.data?.total_count;
  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 12, marginBottom: 12 }}>
        <ShieldAlert size={16} aria-hidden="true" />
        <span>
          {total != null && <strong>{total} detection{total === 1 ? '' : 's'}. </strong>}
          Behaviour rules run over the whole capture: floods, scans, tunnelling, beaconing, disguised files and exploit attempts. Listed domains and certificates are matched against the detection rules. A detection is a lead to check, not proof of a break-in. Worst first; select a row for the evidence.
        </span>
      </div>
      <Chips options={SEVERITY_FILTERS} value={filter || ''} onChange={setFilter} />
      <DataTable
        columns={COLUMNS} rows={collectionItems} rowKey={(row) => row.id} empty={EMPTY_HINTS.detections}
        initialSort={{ key: 'severity', dir: 'desc' }} onRowClick={setSelectedRecord} selectedKey={selectedRecord?.id}
      />
      {hasMore && (
        <button className="analysis-load-more" type="button" onClick={loadMore} disabled={loadingMore}>
          {loadingMore ? 'Loading…' : 'Load more'}
        </button>
      )}
      {selectedRecord && <Detail row={selectedRecord} onPivot={onPivot} onPin={onPin} onClose={() => setSelectedRecord(null)} />}
    </div>
  );
}
