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
