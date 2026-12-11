import { ShieldAlert } from 'lucide-react';
import { Badge, Chips, DataTable } from '../ui/ui';
import { detectionLabel } from '../../lib/analysis';

const SEVERITY_TONE = { critical: 'red', high: 'red', medium: 'yellow', low: 'dim' };
const SEVERITY_FILTERS = [
  { value: '', label: 'All' }, { value: 'critical', label: 'Critical' }, { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' }, { value: 'low', label: 'Low' },
];


const endpoint = (ip, port) => (ip ? `${ip}${port ? `:${port}` : ''}` : '—');

const COLUMNS = [
  { key: 'severity', label: 'Severity', value: (row) => ['low', 'medium', 'high', 'critical'].indexOf(row.severity),
    render: (row) => <Badge tone={SEVERITY_TONE[row.severity] || 'dim'}>{row.severity}</Badge> },
  { key: 'category', label: 'Finding', value: (row) => detectionLabel(row.category), render: (row) => detectionLabel(row.category) },
  { key: 'description', label: 'What was seen', render: (row) => <span title={row.description}>{row.description}</span> },
  { key: 'src_ip', label: 'From', value: (row) => endpoint(row.src_ip, row.src_port) },
  { key: 'dst_ip', label: 'To', value: (row) => endpoint(row.dst_ip, row.dst_port) },
  { key: 'confidence', label: 'Confidence', render: (row) => <span title="How sure the rule is that this is what it looks like">{row.confidence}</span> },
  { key: 'mitre_technique', label: 'MITRE', value: (row) => row.mitre_technique || '' },
];

export default function DetectionsTab({ EMPTY_HINTS, collectionItems, filter, hasMore, loadMore, loadingMore, setFilter }) {
  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 12, marginBottom: 12 }}>
        <ShieldAlert size={16} aria-hidden="true" />
        <span>Behaviour rules run over the whole capture: floods, scans, tunnelling, beaconing, disguised files and exploit attempts. A detection is a lead to check, not proof of a break-in.</span>
      </div>
      <Chips options={SEVERITY_FILTERS} value={filter || ''} onChange={setFilter} />
      <DataTable columns={COLUMNS} rows={collectionItems} rowKey={(row) => row.id} empty={EMPTY_HINTS.detections} />
      {hasMore && (
        <button className="analysis-load-more" type="button" onClick={loadMore} disabled={loadingMore}>
          {loadingMore ? 'Loading…' : 'Load more'}
        </button>
      )}
    </div>
  );
}
