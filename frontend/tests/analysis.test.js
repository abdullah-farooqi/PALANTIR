import test from 'node:test';
import assert from 'node:assert/strict';
import { artifactLabel, artifactStatus, captureFindings, formatSpan, intelStatus, riskReason, sessionBreakdown, formatStepSeconds, serviceName, filterInvestigations, pickInvestigation, pipelineSteps, resultLimitMessages, fileCheckStatus,
  trimNote, historySummary, offsetLabel, buildStages,
} from '../src/lib/analysis.js';

test('pickInvestigation prefers capture evidence and keeps a valid selection', () => {
  const items = [{ id: 3, evidence_count: 0 }, { id: 2, evidence_count: 2 }, { id: 1, evidence_count: 1 }];
  assert.equal(pickInvestigation(items, null), 2);
  assert.equal(pickInvestigation(items, 3), 3);
  assert.equal(pickInvestigation(items, 99), 2);
  assert.equal(pickInvestigation([{ id: 5, evidence_count: 0 }], null), 5);
  assert.equal(pickInvestigation([], 1), null);
});

test('pipeline steps only report measured durations', () => {
  const steps = pipelineSteps({ status: 'running', currentStep: 'carve_artifacts', durations: { validate: 0 } });
  const byKey = Object.fromEntries(steps.map((s) => [s.key, s]));
  assert.equal(byKey.validate.state, 'done');
  assert.equal(byKey.carve_artifacts.state, 'active');
  assert.equal(byKey.score_severity.state, 'pending');
  assert.equal(byKey.score_severity.seconds, null);
  assert.equal(formatStepSeconds(null), '—');
  assert.equal(formatStepSeconds(0.001), '<0.01s');
  assert.equal(formatStepSeconds(12.345), '12.35s');
});

test('a rolled back run marks the failing step', () => {
  const steps = pipelineSteps({ status: 'rolled_back', errorStep: 'extract_flows', durations: {} });
  assert.deepEqual(steps.filter((s) => s.state === 'failed').map((s) => s.key), ['extract_flows']);
});

test('artifact labels and status describe the stored record', () => {
  assert.equal(artifactLabel({ artifact_type: 'http_request', source_uri: 'http://a/x', metadata: { method: 'GET' } }), 'GET http://a/x');
  assert.equal(artifactLabel({ artifact_type: 'http_file', filename: 'p.elf' }), 'p.elf');
  assert.equal(artifactStatus({ has_file: true, max_size_exceeded: true }), 'truncated');
  assert.equal(artifactStatus({ has_file: true, is_complete: false }), 'partial');
  assert.equal(artifactStatus({ has_file: false }), 'metadata');
});

test('capped results are spelled out and complete results say nothing', () => {
  assert.deepEqual(resultLimitMessages(null), []);
  assert.equal(resultLimitMessages({ capped_streams: 2, artifacts_dropped: 5 }).length, 2);
  assert.match(resultLimitMessages({ packets_over_connection_cap: 9 })[0], /9 packet\(s\)/);
});

test('investigations are found by number or host', () => {
  const items = [{ id: 1029, node_hostname: 'Arch' }, { id: 77, node_hostname: 'My-System' }];
  assert.deepEqual(filterInvestigations(items, 'INV #1029').map((i) => i.id), [1029]);
  assert.deepEqual(filterInvestigations(items, 'system').map((i) => i.id), [77]);
  assert.equal(filterInvestigations(items, ' ').length, 2);
});

test('a cut capture is explained first with how to fix it, and files are not claimed', () => {
  const findings = captureFindings({
    status: 'complete',
    counts: { cve_matches: 0, flows: 100 },
    capture_summary: { truncated_packets: 50, snaplen: 128, payload_bytes_on_wire: 1000, payload_bytes_captured: 90, duplicate_copies_removed: 2 },
    highlights: { http_requests: 7, files_recovered: 0, unanswered_connections: 1, internal_flows: 60 },
  });
  assert.match(findings[0].title, /only 9% of their contents/);
  assert.match(findings[0].text, /PCAP_SNAPLEN=262144/);
  assert.ok(findings.some((f) => f.title === '7 HTTP requests found' && f.tab === 'http'));
  assert.ok(!findings.some((f) => /rebuilt from HTTP/.test(f.title)));
  assert.ok(findings.some((f) => f.title === '2 duplicate packet copies ignored'));
});

test('old runs ask for a re-run and unfinished runs report nothing', () => {
  assert.equal(captureFindings({ status: 'complete', counts: {} })[0].title, 'Analysed by an older engine');
  assert.deepEqual(captureFindings({ status: 'running' }), []);
});

test('short durations stay readable and ports get a hint', () => {
  assert.deepEqual([formatSpan(0), formatSpan(0.0004), formatSpan(0.02), formatSpan(9), formatSpan(null)], ['0 ms', '1 ms', '20 ms', '9.0 s', '—']);
  assert.equal(serviceName(5432), 'PostgreSQL');
  assert.equal(serviceName(49198), '');
});

test('unchecked indicators are never reported as clean', () => {
  assert.equal(intelStatus({ intel_sources: [] }).value, 'Not checked');
  const checked = intelStatus({ intel_sources: [{ name: 'Spamhaus DROP', updated: '2026-11-30T01:00:00Z' }], metrics_summary: { iocs: { threats: 0 } } });
  assert.equal(checked.value, 'No matches');
  assert.match(checked.text, /Spamhaus DROP \(updated 2026-11-30\)/);
});

test('the risk reason only cites factors that scored, and sessions list every state', () => {
  assert.match(riskReason({ severity: { top_risk_factors: [{ title: 'context', points: 0 }] } }), /^Nothing in the checks/);
  assert.equal(riskReason({ severity: { top_risk_factors: [{ title: 'CVE x', points: 45 }] } }), 'CVE x');
  assert.equal(sessionBreakdown({ closed: 12, reset: 9, unanswered: 32, incomplete: 9, established: 7 }), '7 open at end · 12 closed · 9 reset · 32 unanswered · 9 joined mid-way');
});

test('file check results never present an unchecked file as clean', () => {
  const detail = (services, status, state = 'done') => ({ engines: { file_checks: { services, state, files: { a: { name: 'x', results: services.length ? { MalwareBazaar: { status } } : {} } } } } });
  assert.equal(fileCheckStatus({}).value, '—');
  assert.equal(fileCheckStatus(detail([], null)).value, 'Off');
  assert.equal(fileCheckStatus(detail(['MalwareBazaar'], 'failed')).value, 'Incomplete');
  assert.equal(fileCheckStatus(detail(['MalwareBazaar'], 'not_checked')).value, 'Not checked');
  assert.equal(fileCheckStatus(detail(['MalwareBazaar'], 'pending', 'pending')).value, 'Checking');
  assert.equal(fileCheckStatus(detail(['MalwareBazaar'], 'match')).value, '1 match');
  assert.equal(fileCheckStatus({ engines: { file_checks: { services: ['MalwareBazaar', 'VirusTotal'], files: { a: { results: { MalwareBazaar: { status: 'match' }, VirusTotal: { status: 'not_found' } } } } } } }).note, 'Flagged by MalwareBazaar.');
  assert.match(fileCheckStatus(detail(['MalwareBazaar'], 'not_found')).note, /does not mean safe/);
});

test('a trimmed capture says what was cut and a complete one says nothing', () => {
  const trim = { packets_seen: 1000, packets_kept: 300, copies_removed: 200, connections_cut: 1, encrypted_limit_bytes: 16384, plain_limit_bytes: 1048576 };

  assert.equal(trimNote(null), null);
  assert.match(trimNote(trim), /1 connection was cut after 16 KB \(encrypted\) or 1 MB \(unencrypted\), dropping 500 packets/);
  assert.match(trimNote({ ...trim, connections_cut: 0 }), /nothing was cut/);
});

test('host history reports what is really kept and warns when space cut it short', () => {
  const history = { covered_seconds: 2520, target_seconds: 3600, full_covered_seconds: 300, trim_enabled: true, stored_bytes: 52428800, limit_bytes: 314572800, removed_for_space: 0 };

  assert.equal(historySummary(undefined), null); // an older collector reports none
  assert.deepEqual(historySummary(history), { kept: '42 min of 60 min', full: '5 min in full detail, older traffic trimmed', space: '50 MB of 300 MB', warning: null });
  assert.match(historySummary({ ...history, removed_for_space: 3 }).warning, /less history than configured/);
});

test('timeline offsets read as before, after or at the alert', () => {
  assert.deepEqual([offsetLabel(-240), offsetLabel(30), offsetLabel(-2)], ['4 min before', '30 s after', 'at the alert']);
});

test('buildStages groups worker steps into operator stages and never invents progress', async () => {
  const { buildStages } = await import('../src/lib/analysis.js');
  const durations = { validate: 0.1, extract_flows: 0.4, reconstruct_sessions: 1.2 };
  const running = buildStages({ evidence: { status: 'complete' }, run: { status: 'running', current_step: 'carve_artifacts' }, detail: { step_durations: durations } });
  assert.deepEqual(running.map((s) => s.state), ['done', 'done', 'active', 'pending', 'pending']);
  assert.equal(running[1].seconds, 0.5);
  assert.equal(running[2].seconds, null);

  const failed = buildStages({ evidence: { status: 'complete' }, run: { status: 'failed', error_step: 'extract_iocs' }, detail: { step_durations: { ...durations, carve_artifacts: 0.2 } } });
  assert.deepEqual(failed.map((s) => s.state), ['done', 'done', 'done', 'failed', 'pending']);

  const transferring = buildStages({ evidence: { status: 'uploading' }, run: null, detail: null });
  assert.deepEqual(transferring.map((s) => s.state), ['active', 'pending', 'pending', 'pending', 'pending']);
});

test('a failed run whose error step is not a pipeline step still shows where it stopped', () => {
  const evidence = { status: 'complete' };
  for (const run of [{ status: 'failed', error_step: 'dispatch' }, { status: 'failed', error_step: null, current_step: 'validate' }]) {
    const stages = buildStages({ evidence, run, detail: { step_durations: {} } });
    assert.deepEqual(stages.filter((s) => s.state === 'failed').map((s) => s.key), ['parse']);
  }
  const ok = buildStages({ evidence, run: { status: 'failed', error_step: 'match_cve' }, detail: { step_durations: {} } });
  assert.deepEqual(ok.filter((s) => s.state === 'failed').map((s) => s.key), ['intel']);
});
