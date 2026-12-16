import test from 'node:test';
import assert from 'node:assert/strict';
import { allowlistRequest, artifactEmptyHint, notDecodedLabel, detectionLabel, artifactLabel, artifactStatus, captureFindings, formatSpan, intelStatus, riskReason, sessionBreakdown, formatStepSeconds, serviceName, filterInvestigations, resultLimitMessages, fileCheckStatus,
  trimNote, historySummary, offsetLabel, sampleGapNote, buildStages, STAGES, pipelineHeadline, defaultStage, stageForTab, parseEvidenceRoute, evidenceHash,
} from '../src/lib/analysis.js';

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

test('missing HTTP is not reported as absent when records were dropped', () => {
  const titles = (limits) => captureFindings({ status: 'complete', counts: {}, highlights: {}, metrics_summary: {}, capture_summary: {}, result_limits: limits }).map((f) => f.title);
  assert.ok(titles(null).includes('No unencrypted HTTP in this capture'));
  assert.ok(!titles({ artifacts_dropped: 5 }).includes('No unencrypted HTTP in this capture'));
  assert.ok(titles({ artifacts_dropped: 5 }).includes('No HTTP was stored, but this capture may contain some'));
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
  assert.deepEqual(historySummary(history), { kept: '42 min of 60 min', full: '5 min in full detail, older traffic trimmed', space: '52.4 MB of 315 MB', dropped: null, warning: null });
  // Files removed for space earlier is history, not a present problem: only warn when the buffer is actually near its limit.
  assert.equal(historySummary({ ...history, removed_for_space: 3 }).warning, null);
  assert.match(historySummary({ ...history, removed_for_space: 3, stored_bytes: 300000000 }).warning, /less history than configured/);
  assert.match(historySummary({ ...history, dropped_packets: 10704 }).dropped, /dropped 10,704 packets/);
});

test('timeline offsets read as before, after or at the alert', () => {
  assert.deepEqual([offsetLabel(-240), offsetLabel(30), offsetLabel(-2)], ['4 min before', '30 s after', 'at the alert']);
  assert.deepEqual([offsetLabel(3, 'anomaly'), offsetLabel(0, 'investigation start')], ['at the anomaly', 'at the start']);
});

test('a sample gap is judged against the interval the host was sampled at', () => {
  assert.equal(sampleGapNote({ largest_sample_gap_seconds: 90, typical_sample_gap_seconds: 10 }), '90 s');
  assert.equal(sampleGapNote({ largest_sample_gap_seconds: 160, typical_sample_gap_seconds: 120 }), null);
  assert.equal(sampleGapNote({ largest_sample_gap_seconds: 600 }), '10 min');
  assert.equal(sampleGapNote({ largest_sample_gap_seconds: 61 }), null);
});

test('buildStages walks trigger, capture and transfer, then the worker stages, and never invents progress', () => {
  const durations = { validate: 0.1, extract_flows: 0.4, reconstruct_sessions: 1.2 };
  const running = buildStages({ evidence: { status: 'complete' }, run: { status: 'running', current_step: 'carve_artifacts' }, detail: { step_durations: durations } });
  assert.deepEqual(running.map((s) => s.state), ['done', 'done', 'done', 'done', 'active', 'pending', 'pending']);
  assert.equal(running[3].seconds, 0.5);
  assert.equal(running[4].seconds, null);

  const failed = buildStages({ evidence: { status: 'complete' }, run: { status: 'failed', error_step: 'extract_iocs' }, detail: { step_durations: { ...durations, carve_artifacts: 0.2 } } });
  assert.deepEqual(failed.map((s) => s.state), ['done', 'done', 'done', 'done', 'done', 'failed', 'pending']);

  const states = (evidence) => buildStages({ evidence, run: null, detail: null }).slice(0, 4).map((s) => s.state);
  assert.deepEqual(states({ status: 'uploading' }), ['done', 'done', 'active', 'pending']);
  assert.deepEqual(states({ status: 'failed' }), ['done', 'done', 'failed', 'pending']);
  assert.deepEqual(states({ status: 'unavailable' }), ['done', 'failed', 'pending', 'pending']);
  assert.deepEqual(states(null), ['done', 'pending', 'pending', 'pending']);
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

test('the evidence page opens on the first unfinished stage, or the verdict', () => {
  const all = { validate: 1, extract_flows: 1, reconstruct_sessions: 1, carve_artifacts: 1, extract_iocs: 1, enrich_iocs: 1, match_cve: 1, score_severity: 1 };
  assert.equal(defaultStage(buildStages({ evidence: { status: 'complete' }, run: { status: 'complete' }, detail: { step_durations: all } })), 'score');
  assert.equal(defaultStage(buildStages({ evidence: { status: 'complete' }, run: null, detail: null })), 'parse');
  assert.equal(defaultStage(buildStages({ evidence: { status: 'complete' }, run: { status: 'complete' }, detail: { step_durations: {} } })), 'score');
  assert.equal(defaultStage(buildStages({ evidence: null, run: null, detail: null })), 'capture');
  assert.deepEqual(['flows', 'http', 'cve_matches', 'overview'].map(stageForTab), ['parse', 'rebuild', 'intel', 'score']);
});

test('evidence routes round-trip and reject anything else', () => {
  for (const route of [{ host: 611, evidence: 42, stage: 'rebuild' }, { host: 611, evidence: null, stage: 'capture' }, { host: 611, evidence: 42, stage: null }, { host: null, evidence: null, stage: null }]) {
    assert.deepEqual(parseEvidenceRoute(evidenceHash(route)), route);
  }
  assert.equal(evidenceHash({ host: 611, evidence: 42, stage: 'intel' }), '#/evidence/611/42/intel');
  assert.deepEqual(parseEvidenceRoute('#/evidence/611/42/bogus'), { host: 611, evidence: 42, stage: null });
  assert.equal(parseEvidenceRoute('#/hosts'), null);
  assert.equal(parseEvidenceRoute(''), null);
});

test('a partly finished lookup is not reported as a clean result', () => {
  const partial = intelStatus({ intel_sources: [{ name: 'AlienVault OTX', unchecked: 40 }], metrics_summary: { iocs: { threats: 0 } } });
  assert.equal(partial.value, 'No matches so far');
  assert.match(partial.text, /40 lookups did not fit in the time limit/);
  assert.equal(intelStatus({ intel_sources: [{ name: 'AlienVault OTX' }], metrics_summary: { iocs: { threats: 0 } } }).value, 'No matches');
});

test('a skipped tshark pass is reported as a partial result, with what is missing', async () => {
  const { resultLimitMessages } = await import('../src/lib/analysis.js');
  assert.deepEqual(resultLimitMessages({}), []);
  const [message] = resultLimitMessages({ tshark_pass_skipped: 1 });
  assert.match(message, /TLS server details|QUIC/);
});

test('missing certificate support is reported as a partial result, with how to fix it', async () => {
  const { resultLimitMessages } = await import('../src/lib/analysis.js');
  const [message] = resultLimitMessages({ certificates_unreadable: 1 });
  assert.match(message, /certificate/i);
  assert.match(message, /cryptography/);
});

test('the new fingerprint and login artifacts get readable labels, and never show a password field', () => {
  assert.equal(artifactLabel({ artifact_type: 'cleartext_login', metadata: { protocol: 'ftp', username: 'alice', port: 21 } }), 'ftp login: alice');
  assert.equal(artifactLabel({ artifact_type: 'tls_certificate', metadata: { subject: 'www.example.com', issuer: 'Example CA', not_after: '2030-01-01T00:00:00Z', sni: 'www.example.com' } }),
    'www.example.com, issued by Example CA, valid until 2030-01-01');
  assert.equal(artifactLabel({ artifact_type: 'tls_certificate', metadata: { subject: 'router.lan', self_signed: true, not_after: '2030-01-01T00:00:00Z', sni: 'bank.example.org' } }),
    'router.lan, self-signed, valid until 2030-01-01 (asked for bank.example.org)');
  assert.equal(artifactLabel({ artifact_type: 'tls_certificate', metadata: { dns_names: ['old.example.com'] } }), 'old.example.com (details not readable)');
  assert.equal(artifactLabel({ artifact_type: 'tls_certificate', metadata: {} }), '(certificate not readable)');
  assert.equal(artifactLabel({ artifact_type: 'ntlm_auth', metadata: { domain: 'CORP', username: 'alice', server: '10.0.0.20', protocol: 'smb' } }), 'CORP\\alice to 10.0.0.20 (smb)');
  assert.equal(artifactLabel({ artifact_type: 'ntlm_auth', metadata: { username: 'bob', server: '10.0.0.20', protocol: 'http' } }), 'bob to 10.0.0.20 (http)');
  assert.equal(artifactLabel({ artifact_type: 'ntlm_auth', metadata: { domain: 'CORP', username: 'mallory', server: '10.0.0.21', protocol: 'smb', ok: 0, failed: 2 } }), 'CORP\\mallory to 10.0.0.21 (smb): 0 ok, 2 failed');
  assert.equal(artifactLabel({ artifact_type: 'smb_session', metadata: { client: '10.0.0.5', server: '10.0.0.20', ok: 1, failed: 2, admin_shares: ['ADMIN$', 'C$'] } }), '10.0.0.5 to 10.0.0.20: 1 logged on, 2 failed, opened ADMIN$ C$');
  assert.equal(artifactLabel({ artifact_type: 'kerberos_activity', metadata: { client: '10.0.0.5', kdc: '10.0.0.10', tgs_requests: 7, rc4_only_services: ['a', 'b'], errors: { 6: 3, 24: 2 } } }), '10.0.0.5 to KDC 10.0.0.10: 7 service tickets, 2 RC4-only, 5 errors');
  assert.equal(artifactLabel({ artifact_type: 'kerberos_activity', metadata: { client: 'c', kdc: 'k' } }), 'c to KDC k: 0 service tickets, 0 RC4-only, 0 errors');
  assert.equal(artifactLabel({ artifact_type: 'arp_binding', metadata: { ip: '10.0.0.1', mac: 'aa:bb:cc:dd:ee:01' } }), '10.0.0.1 is at aa:bb:cc:dd:ee:01');
  assert.equal(artifactLabel({ artifact_type: 'dhcp_server', metadata: { server_id: '10.0.0.1', offered: ['10.0.0.50', '10.0.0.51'] } }), 'DHCP server 10.0.0.1 offering 10.0.0.50, 10.0.0.51');
  assert.equal(artifactLabel({ artifact_type: 'dhcp_server', metadata: { server_id: '10.0.0.1', offered: [] } }), 'DHCP server 10.0.0.1');
  assert.equal(artifactLabel({ artifact_type: 'ssh_hassh', metadata: { role: 'client', banner: 'SSH-2.0-OpenSSH_9.2p1' } }), 'ssh client SSH-2.0-OpenSSH_9.2p1');
  assert.equal(artifactLabel({ artifact_type: 'ssh_hassh', metadata: { role: 'server', hassh: 'b'.repeat(32) } }), `ssh server hassh ${'b'.repeat(32)}`);
  assert.equal(artifactLabel({ artifact_type: 'tls_ja4', metadata: { ja4: 't13d1516h2_aaa_bbb', alpn: ['h2', 'http/1.1'] } }), 'JA4 t13d1516h2_aaa_bbb (h2, http/1.1)');
  assert.equal(artifactLabel({ artifact_type: 'tls_ja4', metadata: { ja4: 't13d1516h2_aaa_bbb', alpn: [] } }), 'JA4 t13d1516h2_aaa_bbb');
});

test('the new network detections have plain names and unknown ones fall back to readable text', () => {
  assert.equal(detectionLabel('arp_spoofing'), 'ARP spoofing');
  assert.equal(detectionLabel('rogue_dhcp'), 'Rogue DHCP server');
  assert.equal(detectionLabel('certificate_name_mismatch'), 'Certificate for another name');
  assert.equal(detectionLabel('expired_certificate'), 'Certificate out of date');
  assert.equal(detectionLabel('self_signed_certificate'), 'Self-signed certificate');
  assert.equal(detectionLabel('weak_certificate'), 'Weak certificate');
  assert.equal(detectionLabel('kerberoasting'), 'Kerberoasting');
  assert.equal(detectionLabel('lateral_movement'), 'Lateral movement (SMB)');
  assert.equal(detectionLabel('smb_auth_failures'), 'Repeated failed logons');
  assert.equal(detectionLabel('some_new_rule'), 'some new rule');
});

test('skipped ARP packets are described as kept, other kinds as plain counts', () => {
  assert.equal(notDecodedLabel('arp', '14'), 'arp 14, kept as address records');
  assert.equal(notDecodedLabel('l2_control', '3'), 'l2 control 3');
});

test('an empty artifact filter explains itself, and falls back to the general hint', () => {
  assert.match(artifactEmptyHint('cleartext_login', 'general'), /standard ports/);
  assert.match(artifactEmptyHint('arp_binding', 'general'), /local network segment/);
  assert.match(artifactEmptyHint('tls_certificate', 'general'), /TLS 1.3 encrypts/);
  assert.match(artifactEmptyHint('ntlm_auth', 'general'), /port 445/);
  assert.match(artifactEmptyHint('kerberos_activity', 'general'), /port 88/);
  assert.equal(artifactEmptyHint('http_file', 'general'), 'general');
  assert.equal(artifactEmptyHint('', 'general'), 'general');
});

test('the new threat-list findings have plain names', () => {
  assert.equal(detectionLabel('known_bad_tls_fingerprint'), 'TLS fingerprint on a threat list');
  assert.equal(detectionLabel('known_bad_certificate'), 'Certificate of a known malware server');
  assert.equal(detectionLabel('known_bad_domain'), 'Domain on a threat list');
});

test('lists that are waiting for a key are said so and never counted as checked', () => {
  const waiting = { name: 'abuse.ch ThreatFox', covers: 'IP addresses, domains and file hashes', unavailable: 'needs a free abuse.ch Auth-Key' };
  const only = intelStatus({ intel_sources: [waiting] });
  assert.equal(only.checked, false);
  assert.equal(only.value, 'Not checked');
  assert.match(only.text, /ThreatFox/);
  assert.match(only.text, /Auth-Key/);
  const mixed = intelStatus({ intel_sources: [{ name: 'abuse.ch SSLBL JA3', covers: 'TLS client fingerprints (JA3)', updated: '2026-12-10T00:00:00Z' }, waiting], metrics_summary: { iocs: { threats: 0 } } });
  assert.equal(mixed.checked, true);
  assert.equal(mixed.short, 'abuse.ch SSLBL JA3');
  assert.match(mixed.text, /Checked against abuse\.ch SSLBL JA3 \(updated 2026-12-10\)/);
  assert.match(mixed.text, /Not available: abuse\.ch ThreatFox \(needs a free abuse\.ch Auth-Key\)/);
  assert.match(mixed.text, /Domains are not checked/); // the only list that covers them is waiting for its key
});

test('a list that covers domains removes the "domains are not checked" warning', () => {
  const covered = intelStatus({ intel_sources: [{ name: 'abuse.ch ThreatFox', covers: 'IP addresses, domains and file hashes (recent)' }], metrics_summary: { iocs: { threats: 2 } } });
  assert.equal(covered.value, '2 matches');
  assert.doesNotMatch(covered.text, /Domains are not checked|IP addresses only/);
});

test('a finished analysis proves capture and transfer happened; a lost stored file is flagged, not shown as a capture failure', () => {
  const all = { validate: 0.1, extract_flows: 0.1, reconstruct_sessions: 0.1, carve_artifacts: 0.1, extract_iocs: 0.1, enrich_iocs: 0.1, match_cve: 0.1, score_severity: 0.1 };
  const stages = buildStages({ evidence: { status: 'unavailable' }, run: { status: 'complete' }, detail: { step_durations: all } });
  const byKey = Object.fromEntries(stages.map((s) => [s.key, s]));
  assert.equal(byKey.capture.state, 'done');
  assert.equal(byKey.transfer.state, 'done');
  assert.equal(byKey.transfer.fileLost, true);
  assert.ok(stages.slice(3).every((s) => s.state === 'done' && !s.fileLost));
  // With no analysis, an unavailable capture is still a capture failure.
  const never = buildStages({ evidence: { status: 'unavailable' }, run: null, detail: null });
  assert.equal(never[1].state, 'failed');
  assert.equal(never[2].fileLost, undefined);
});

test('the last stage owns behavioural detections, because the backend runs them inside the scoring step', () => {
  const score = STAGES.find((s) => s.key === 'score');
  assert.deepEqual(score.steps, ['score_severity']);
  assert.match(score.label, /detect/i);
});

test('pipelineHeadline says what the pipeline is doing in plain words and picks a tone', () => {
  const all = { validate: 0.1, extract_flows: 0.1, reconstruct_sessions: 0.1, carve_artifacts: 0.1, extract_iocs: 0.1, enrich_iocs: 0.1, match_cve: 0.1, score_severity: 0.1 };
  const head = (evidence, run, durations = {}) => pipelineHeadline({ stages: buildStages({ evidence, run, detail: { step_durations: durations } }), run, evidence, detail: { duration_seconds: 1.5, step_durations: durations } });
  assert.deepEqual(head(null, null), { text: 'Waiting for capture evidence', tone: 'idle' });
  assert.deepEqual(head({ status: 'complete' }, null), { text: 'Capture stored · analysis not started', tone: 'idle' });
  assert.deepEqual(head({ status: 'complete' }, { status: 'pending' }), { text: 'Queued, waiting for a worker', tone: 'live' });
  assert.deepEqual(head({ status: 'complete' }, { status: 'running', current_step: 'carve_artifacts' }, { validate: 0.1, extract_flows: 0.1, reconstruct_sessions: 0.1 }), { text: 'Rebuild sessions and files in progress', tone: 'live' });
  assert.deepEqual(head({ status: 'complete' }, { status: 'failed', error_step: 'match_cve' }), { text: 'Failed at threat intelligence', tone: 'bad' });
  assert.deepEqual(head({ status: 'complete' }, { status: 'complete' }, all), { text: 'Analysis complete in 1.5s', tone: 'ok' });
  assert.deepEqual(head({ status: 'unavailable' }, { status: 'complete' }, all), { text: 'Analysis complete in 1.5s · the stored capture file is no longer on the master', tone: 'warn' });
  assert.deepEqual(head({ status: 'unavailable' }, null), { text: 'Capture failed on the host', tone: 'bad' });
});

test('counts are worded as proper plurals: "matches", "copies", never "matchs" or "copys"', () => {
  const findings = (counts) => captureFindings({ status: 'complete', counts: { cve_matches: counts }, highlights: {}, metrics_summary: {}, capture_summary: {} }).map((item) => item.title).filter((title) => /signature/.test(title));
  assert.deepEqual(findings(3), ['3 attack signature matches']);
  assert.deepEqual(findings(1), ['1 attack signature match']);
  const copies = captureFindings({ status: 'complete', counts: {}, highlights: {}, metrics_summary: {}, capture_summary: { duplicate_copies_removed: 2 } }).map((item) => item.title).join(' ');
  assert.match(copies, /2 duplicate packet copies ignored/);
});

test('an indicator can be allowlisted only when the allowlist API accepts its type and it is not already allowed', () => {
  assert.deepEqual(allowlistRequest({ ioc_type: 'ipv4', ioc_value: '10.0.0.5', is_allowlisted: false }), { pattern: '10.0.0.5', iocType: 'ipv4' });
  assert.deepEqual(allowlistRequest({ ioc_type: 'domain', ioc_value: 'Example.COM', is_allowlisted: false }), { pattern: 'Example.COM', iocType: 'domain' });
  assert.equal(allowlistRequest({ ioc_type: 'ipv4', ioc_value: '10.0.0.5', is_allowlisted: true }), null);
  for (const type of ['url', 'md5', 'ja3', 'user_agent']) assert.equal(allowlistRequest({ ioc_type: type, ioc_value: 'x', is_allowlisted: false }), null, type);
});

test('TLS fingerprints are named by kind so an analyst can tell JA3, JA3S and JA4 apart and copy the value', () => {
  assert.equal(artifactLabel({ artifact_type: 'tls_ja3', metadata: { ja3_hash: 'b386946a5a44d1ddcc843bc75336dfce' } }), 'JA3 b386946a5a44d1ddcc843bc75336dfce');
  assert.equal(artifactLabel({ artifact_type: 'tls_ja3s', metadata: { ja3s_hash: 'abc123' } }), 'JA3S abc123');
  assert.equal(artifactLabel({ artifact_type: 'tls_ja4', metadata: { ja4: 't13d1516h2_8daaf6152771_b186095e22b6', alpn: ['h2'] } }), 'JA4 t13d1516h2_8daaf6152771_b186095e22b6 (h2)');
});
