// Case work on an investigation: where it stands, who has it, and the tags the analyst gave it.
export const CASE_STATUSES = [
  { value: 'new', label: 'New' },
  { value: 'in_progress', label: 'In progress' },
  { value: 'closed', label: 'Closed' },
];
const MAX_TAGS = 10;

export const caseLabel = (status) => (CASE_STATUSES.find((s) => s.value === status) || CASE_STATUSES[0]).label;

export function caseTone(status) {
  if (status === 'in_progress') return 'cyan';
  return status === 'closed' ? 'dim' : 'yellow';
}

export function parseTags(text) {
  const tags = String(text || '').split(',').map((t) => t.trim()).filter(Boolean);
  return [...new Set(tags)].slice(0, MAX_TAGS);
}

// A row from a server that predates cases has no status and counts as new.
export function filterByCase(rows, filter) {
  if (filter === 'all') return rows;
  return rows.filter((r) => ((r.case_status || 'new') === 'closed') === (filter === 'closed'));
}

const MAX_LABEL = 200; // what the server accepts
const pick = (row, keys) => Object.fromEntries(keys.filter((k) => row[k] != null && row[k] !== '').map((k) => [k, row[k]]));

// What goes on the case when an analyst pins a finding: a short label and a small copy of the facts, so the pin
// still reads after the analysis is re-run or purged. Never the whole record, which can be large.
export function pinOf(kind, row) {
  let label = kind;
  let snapshot = {};
  if (kind === 'detection') {
    label = `${String(row.category || 'finding').replaceAll('_', ' ')}: ${row.description || ''}`;
    snapshot = pick(row, ['severity', 'confidence', 'mitre_technique', 'src_ip', 'src_port', 'dst_ip', 'dst_port']);
  } else if (kind === 'artifact') {
    label = row.filename || row.source_uri || 'artifact';
    snapshot = pick(row, ['artifact_type', 'sha256', 'size_bytes']);
  } else if (kind === 'connection') {
    label = `${row.client_ip || row.src_ip || ''} to ${row.server_ip || row.dst_ip || ''}${row.server_port || row.dst_port ? `:${row.server_port || row.dst_port}` : ''}`.trim();
    snapshot = pick(row, ['client_ip', 'server_ip', 'server_port', 'protocol', 'connections', 'src_ip', 'dst_ip', 'dst_port']);
  }
  return { kind, label: label.slice(0, MAX_LABEL), snapshot };
}
