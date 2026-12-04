import test from 'node:test';
import assert from 'node:assert/strict';
import { rangeLabel, runChoice, runLabel, snapshotGroups, snapshotStatus, visibleRuns } from '../src/lib/snapshots.js';

const file = (id, snap, start, finish, extra = {}) => ({
  file_id: id, snapshot_id: snap, combined: false, part_of_combined: false, snapshot_files: 1, status: 'complete',
  capture_started_at: `2026-12-04T${start}:00Z`, capture_finished_at: `2026-12-04T${finish}:00Z`, snapshot_created_at: '2026-12-04T06:20:00Z',
  analysis_status: 'not_started', analysis_run_id: null, ...extra,
});

test('a range names the date, and both dates when it crosses midnight', () => {
  assert.match(rangeLabel('2026-12-04T06:03:00Z', '2026-12-04T06:19:00Z'), /^\d{1,2} \w{3} \d\d:\d\d–\d\d:\d\d$/);
  assert.match(rangeLabel('2026-12-04T23:50:00Z', '2026-12-06T00:10:00Z'), / – /);
  assert.equal(rangeLabel(null), 'time not recorded');
});

test('files of one snapshot are one group; separate snapshots are separate groups, newest first', () => {
  const evidence = [
    file(1, 'old', '00:30', '00:40', { snapshot_created_at: '2026-11-30T19:40:00Z' }),
    file(2, 'new', '06:03', '06:14', { snapshot_files: 3 }),
    file(3, 'new', '06:14', '06:17', { snapshot_files: 3 }),
    file(4, 'new', '06:17', '06:19', { snapshot_files: 3 }),
  ];
  const groups = snapshotGroups(evidence);
  assert.deepEqual(groups.map((g) => [g.snapshotId, g.files]), [['new', 3], ['old', 1]]);
  assert.equal(groups[0].from, '2026-12-04T06:03:00Z');
  assert.equal(groups[0].to, '2026-12-04T06:19:00Z');
});

test('while files are still arriving the snapshot says how many have', () => {
  const [group] = snapshotGroups([file(1, 's', '06:00', '06:05', { snapshot_files: 3 }), file(2, 's', '06:05', '06:10', { snapshot_files: 3, status: 'uploading' }), file(3, 's', '06:10', '06:15', { snapshot_files: 3, status: 'queued' })]);
  assert.equal(group.state, 'receiving');
  assert.equal(snapshotStatus(group), 'Receiving files: 1 of 3 arrived');
});

test('all files in, no combined capture yet: the page says it is combining, and offers no per-file analysis', () => {
  const [group] = snapshotGroups([file(1, 's', '06:00', '06:05', { snapshot_files: 2 }), file(2, 's', '06:05', '06:10', { snapshot_files: 2 })]);
  assert.equal(group.state, 'combining');
  assert.equal(group.main, null);
});

test('a combined capture is the snapshot’s result, and its parts are hidden from the run list', () => {
  const evidence = [
    file(1, 's', '06:00', '06:05', { snapshot_files: 2, part_of_combined: true }),
    file(2, 's', '06:05', '06:10', { snapshot_files: 2, part_of_combined: true }),
    file(3, 's', '06:00', '06:10', { snapshot_files: 2, combined: true, analysis_status: 'complete', analysis_run_id: 'run-c' }),
  ];
  const [group] = snapshotGroups(evidence);
  assert.equal(group.state, 'ready');
  assert.equal(group.main.file_id, 3);
  assert.equal(snapshotStatus(group), 'Analysed as one capture of 2 files');
  const runs = [{ run_id: 'run-c', evidence_id: 3 }, { run_id: 'run-old', evidence_id: 1 }];
  assert.deepEqual(visibleRuns(runs, evidence).map((r) => r.run_id), ['run-c']);
  assert.match(runLabel(runs[0], evidence), /^Snapshot .* · 2 files$/);
});

test('snapshots analysed file by file before this existed stay usable, with numbered labels', () => {
  const evidence = [
    file(1, 'legacy', '00:30', '00:34', { snapshot_files: 2, analysis_run_id: 'a', analysis_status: 'complete' }),
    file(2, 'legacy', '00:34', '00:38', { snapshot_files: 2, analysis_run_id: 'b', analysis_status: 'complete' }),
  ];
  assert.equal(snapshotGroups(evidence)[0].state, 'legacy');
  assert.match(runLabel({ run_id: 'b', evidence_id: 2 }, evidence), /^File 2 of 2 · /);
  assert.equal(visibleRuns([{ evidence_id: 1 }, { evidence_id: 2 }], evidence).length, 2);
});

test('a lone file reads as a plain capture', () => {
  assert.match(runLabel({ evidence_id: 7 }, [file(7, null, '06:00', '06:05')]), /^Capture /);
  assert.equal(snapshotGroups([file(7, null, '06:00', '06:05')])[0].state, 'single');
});

test('the partial-results note explains a gap in plain words, with a readable size', async () => {
  const { resultLimitMessages } = await import('../src/lib/analysis.js');
  const [note] = resultLimitMessages({ ooo_dropped_bytes: 14709712 });
  assert.match(note, /^14\.7 MB of data that came after a gap/);
  assert.doesNotMatch(note, /14709712/);
});

test('a menu entry says when the snapshot was and who it was for, and numbers repeat analyses', () => {
  const combined = { file_id: 9, combined: true, snapshot_files: 3, capture_started_at: '2026-12-04T21:53:00', capture_finished_at: '2026-12-04T21:58:00', origin: 'host' };
  const alert = { ...combined, file_id: 10, origin: 'alert', investigation_id: 1914, combined: false, snapshot_files: 1 };
  const runs = [
    { run_id: 'a', evidence_id: 9, status: 'complete', started_at: '2026-12-04T22:00:00Z' },
    { run_id: 'b', evidence_id: 9, status: 'running', started_at: '2026-12-04T22:05:00Z' },
    { run_id: 'c', evidence_id: 10, status: 'complete', started_at: '2026-12-04T22:06:00Z' },
  ];
  const evidence = [combined, alert];
  assert.equal(runChoice(runs[0], evidence, runs), '4 Dec 21:53–21:58 · by hand · 3 files · analysis 1 of 2');
  assert.equal(runChoice(runs[1], evidence, runs), '4 Dec 21:53–21:58 · by hand · 3 files · analysis 2 of 2 · running');
  assert.equal(runChoice(runs[2], evidence, runs), '4 Dec 21:53–21:58 · INV #1914');
});
