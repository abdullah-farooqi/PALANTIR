// A snapshot reaches the master as several capture files. The server merges them into one combined
// capture that is analysed once; the page shows each snapshot as one thing. Pure helpers, no fetching.

const DAY = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' });
const CLOCK = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', hour12: false });
const sameDay = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();

// "4 Dec 11:03–11:19", or both dates when it crosses midnight.
export function rangeLabel(from, to) {
  if (!from) return 'time not recorded';
  const start = new Date(from);
  const end = to ? new Date(to) : null;
  if (!end) return `${DAY.format(start)} ${CLOCK.format(start)}`;
  if (sameDay(start, end)) return `${DAY.format(start)} ${CLOCK.format(start)}–${CLOCK.format(end)}`;
  return `${DAY.format(start)} ${CLOCK.format(start)} – ${DAY.format(end)} ${CLOCK.format(end)}`;
}

export const SNAPSHOT_COMBINE = true;

const waiting = (item) => ['queued', 'uploading'].includes(item.status);
const analysing = (status) => ['pending', 'running'].includes(status);
const earliest = (items, key) => items.map((item) => item[key]).filter(Boolean).sort()[0] || null;
const latest = (items, key) => items.map((item) => item[key]).filter(Boolean).sort().slice(-1)[0] || null;

// state: receiving | combining | analysing | ready | failed | legacy | single
// legacy: several files that were analysed one by one (before snapshots were combined); the person can combine them.
export function snapshotGroups(evidence) {
  const byKey = new Map();
  for (const item of evidence) {
    const key = item.snapshot_id || `file-${item.file_id}`;
    if (!byKey.has(key)) byKey.set(key, { key, snapshotId: item.snapshot_id || null, parts: [], combined: null });
    const group = byKey.get(key);
    if (item.combined) group.combined = item;
    else group.parts.push(item);
  }
  const groups = [...byKey.values()].map((group) => {
    group.parts.sort((a, b) => String(a.capture_started_at).localeCompare(String(b.capture_started_at)) || a.file_id - b.file_id);
    const all = group.combined ? [...group.parts, group.combined] : group.parts;
    const received = group.parts.filter((part) => part.status === 'complete').length;
    const settled = !group.parts.some(waiting);
    const main = group.combined || (group.parts.length === 1 ? group.parts[0] : null);
    const files = group.parts.length;
    const failedFiles = group.parts.filter((part) => ['failed', 'unavailable'].includes(part.status)).length;
    let state;
    if (!settled) state = 'receiving';
    else if (main) {
      const status = main.analysis_status;
      state = analysing(status) ? 'analysing' : ['failed', 'rolled_back'].includes(status) ? 'failed' : main.analysis_run_id ? 'ready' : files > 1 ? 'combining' : 'single';
    } else if (group.parts.some((part) => part.analysis_run_id)) state = 'legacy';
    else state = received > 1 ? 'combining' : 'single';
    return {
      ...group, files, received, settled, main, state, failedFiles,
      investigationId: (group.combined || group.parts[0])?.investigation_id ?? null,
      origin: (group.combined || group.parts[0])?.origin ?? null,
      from: earliest(all, 'capture_started_at'), to: latest(all, 'capture_finished_at'),
      createdAt: group.combined?.snapshot_created_at || latest(group.parts, 'snapshot_created_at'),
    };
  });
  // Newest snapshot first.
  return groups.sort((a, b) => String(b.createdAt || b.from).localeCompare(String(a.createdAt || a.from)));
}

// What to tell the person about a snapshot, in one line.
export function snapshotStatus(group) {
  switch (group.state) {
    case 'receiving': return `Receiving files: ${group.received} of ${group.files} arrived`;
    case 'combining': return `Combining ${group.received} files into one capture…`;
    case 'analysing': return group.files > 1 ? `Analysing the combined capture of ${group.files} files…` : 'Analysing…';
    case 'ready': return group.files > 1 ? `Analysed as one capture of ${group.files} files` : 'Analysed';
    case 'failed': return 'Analysis failed';
    case 'legacy': return `${group.files} files, analysed one by one`;
    default: return group.files > 1 ? `${group.files} files` : 'Not analysed yet';
  }
}

// Who the snapshot was taken for: the host alone, or an investigation.
export function originLabel(group) {
  if (!group.origin || group.origin === 'host') return 'Taken by hand';
  return `For INV #${group.investigationId} (${group.origin})`;
}

export function snapshotTitle(group) {
  return `Snapshot ${rangeLabel(group.from, group.to)}`;
}

// Runs of a snapshot's own files are replaced by the run of its combined capture.
export function visibleRuns(runs, evidence) {
  const hidden = new Set(evidence.filter((item) => item.part_of_combined).map((item) => item.file_id));
  return runs.filter((run) => !hidden.has(run.evidence_id));
}

// How a run reads in a menu: when the snapshot was, who it was for, and which analysis of it this is.
export function runChoice(run, evidence, runs) {
  const item = evidence.find((entry) => entry.file_id === run.evidence_id);
  if (!item) return `Capture ${run.evidence_id}`;
  const who = !item.origin || item.origin === 'host' ? 'by hand' : `INV #${item.investigation_id}`;
  const base = item.snapshot_files > 1 && !item.combined
    ? runLabel(run, evidence)
    : `${rangeLabel(item.capture_started_at, item.capture_finished_at)} · ${who}${item.combined ? ` · ${item.snapshot_files} files` : ''}`;
  const same = runs.filter((entry) => entry.evidence_id === run.evidence_id).sort((a, b) => String(a.started_at).localeCompare(String(b.started_at)));
  const again = same.length > 1 ? ` · analysis ${same.findIndex((entry) => entry.run_id === run.run_id) + 1} of ${same.length}` : '';
  const state = run.status === 'complete' ? '' : ` · ${String(run.status).replaceAll('_', ' ')}`;
  return `${base}${again}${state}`;
}

// The name of a run in lists: the snapshot's date and range, never just a clock time.
export function runLabel(run, evidence) {
  const item = evidence.find((entry) => entry.file_id === run.evidence_id);
  if (!item) return `Evidence #${run.evidence_id}`;
  const range = rangeLabel(item.capture_started_at, item.capture_finished_at);
  if (item.combined) return `Snapshot ${range} · ${item.snapshot_files} files`;
  if (item.snapshot_files > 1) {
    const parts = evidence.filter((entry) => !entry.combined && entry.snapshot_id === item.snapshot_id)
      .sort((a, b) => String(a.capture_started_at).localeCompare(String(b.capture_started_at)));
    return `File ${parts.findIndex((entry) => entry.file_id === item.file_id) + 1} of ${parts.length} · ${range}`;
  }
  return `Capture ${range}`;
}

/** One row per snapshot for the Captures list: its newest analysis, risk, size and who it was for. Worst risk first, then newest. */
export function snapshotRows(groups, runs) {
  const rows = groups.map((group) => {
    const ids = new Set([group.combined, ...group.parts].filter(Boolean).map((item) => item.file_id));
    const own = runs.filter((run) => ids.has(run.evidence_id) && !(group.combined && run.evidence_id !== group.combined.file_id))
      .sort((a, b) => String(b.started_at).localeCompare(String(a.started_at)));
    const run = own[0] || null;
    const score = run?.severity_score?.overall_score;
    const size = group.main?.size_bytes ?? group.parts.reduce((sum, part) => sum + (part.size_bytes || 0), 0);
    return {
      key: group.key, title: snapshotTitle(group), origin: originLabel(group), files: group.files, size: size || null,
      state: snapshotStatus(group), groupState: group.state, from: group.from, createdAt: group.createdAt,
      runId: run?.run_id ?? null, runStatus: run?.status ?? null,
      risk: score == null ? null : Math.round(Number(score) * 10), severity: score == null ? null : run.severity_score.overall_severity,
    };
  });
  const rank = (row) => (row.risk == null ? -1 : row.risk);
  return rows.sort((a, b) => rank(b) - rank(a) || String(b.createdAt || b.from).localeCompare(String(a.createdAt || a.from)));
}

/** Hosts that have evidence first (worst risk, then newest snapshot), then the rest in the order given. */
export function orderHosts(hosts, summary) {
  const byNode = new Map(summary.map((row) => [row.node_id, row]));
  const rank = (host) => { const row = byNode.get(host.id); return row ? (row.worst_score ?? -1) : -2; };
  return hosts.map((host, index) => ({ host, index }))
    .sort((a, b) => rank(b.host) - rank(a.host)
      || String(byNode.get(b.host.id)?.last_captured_at || '').localeCompare(String(byNode.get(a.host.id)?.last_captured_at || ''))
      || a.index - b.index)
    .map(({ host }) => host);
}

/** One line for the picker: what this host has on file. */
export function hostEvidenceLabel(row) {
  if (!row) return 'no snapshots yet';
  const count = `${row.snapshots} snapshot${row.snapshots === 1 ? '' : 's'}`;
  return row.worst_score == null ? `${count} · not analysed` : `${count} · worst risk ${row.worst_score} (${row.worst_severity})`;
}
