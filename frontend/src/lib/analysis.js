// Pure helpers for the PCAP analysis workspace. Everything shown comes from the API.
import { formatBytes } from './format.js';

export const ENGINE_NAME = 'Palantir Native DPI & Deep Stream Reassembly Engine';

export const PIPELINE_STEPS = [
  { key: 'validate', label: 'Validate capture' },
  { key: 'extract_flows', label: 'Parse packets & extract flows' },
  { key: 'reconstruct_sessions', label: 'Reconstruct TCP sessions' },
  { key: 'carve_artifacts', label: 'Carve artifacts' },
  { key: 'extract_iocs', label: 'Extract IOCs' },
  { key: 'enrich_iocs', label: 'Enrich IOCs' },
  { key: 'match_cve', label: 'Match CVE signatures' },
  { key: 'score_severity', label: 'Score severity' },
];

export function formatStepSeconds(seconds) {
  if (seconds == null) return '—';
  return seconds < 0.01 ? '<0.01s' : `${Number(seconds.toFixed(2))}s`;
}

// state: done | active | failed | pending. seconds is null unless the worker measured it.
export function pipelineSteps({ status, currentStep, errorStep, durations } = {}) {
  return PIPELINE_STEPS.map((step) => {
    const seconds = durations?.[step.key] ?? null;
    let state = 'pending';
    if (seconds != null) state = 'done';
    else if (status === 'running' && currentStep === step.key) state = 'active';
    else if ((status === 'failed' || status === 'rolled_back') && errorStep === step.key) state = 'failed';
    return { ...step, seconds, state };
  });
}

// Keep a valid user selection, otherwise prefer the newest investigation that has capture evidence.
export function pickInvestigation(items, selectedId) {
  if (items.some((item) => item.id === selectedId)) return selectedId;
  return (items.find((item) => item.evidence_count > 0) || items[0])?.id ?? null;
}

export function artifactLabel(artifact) {
  const meta = artifact.metadata || {};
  if (artifact.artifact_type === 'http_request') return `${meta.method || ''} ${artifact.source_uri || meta.uri || ''}`.trim();
  if (artifact.artifact_type === 'http_file') return artifact.filename || artifact.source_uri || `artifact #${artifact.id}`;
  if (artifact.artifact_type === 'http_response') return `${meta.status_code || ''} ${artifact.source_uri || '(request not captured)'}`.trim();
  if (artifact.artifact_type?.startsWith('dns_')) return meta.query_name || '—';
  if (artifact.artifact_type === 'tls_client_hello') return meta.sni || '(no SNI)';
  if (artifact.artifact_type === 'tls_certificate') {
    if (!meta.subject) return meta.dns_names?.[0] ? `${meta.dns_names[0]} (details not readable)` : '(certificate not readable)';
    const issuer = meta.self_signed ? 'self-signed' : `issued by ${meta.issuer}`;
    return `${meta.subject}, ${issuer}, valid until ${String(meta.not_after || '').slice(0, 10) || 'unknown'}${meta.sni && meta.sni !== meta.subject ? ` (asked for ${meta.sni})` : ''}`;
  }
  if (artifact.artifact_type === 'cleartext_login') return `${meta.protocol} login: ${meta.username}`;
  if (artifact.artifact_type === 'ntlm_auth') {
    const outcome = meta.ok || meta.failed ? `: ${meta.ok || 0} ok, ${meta.failed || 0} failed` : '';
    return `${meta.domain ? `${meta.domain}\\` : ''}${meta.username} to ${meta.server} (${meta.protocol})${outcome}`;
  }
  if (artifact.artifact_type === 'smb_session') {
    const shares = meta.admin_shares?.length ? `, opened ${meta.admin_shares.join(' ')}` : '';
    return `${meta.client} to ${meta.server}: ${meta.ok || 0} logged on, ${meta.failed || 0} failed${shares}`;
  }
  if (artifact.artifact_type === 'kerberos_activity') {
    const failures = Object.values(meta.errors || {}).reduce((sum, n) => sum + n, 0);
    return `${meta.client} to KDC ${meta.kdc}: ${meta.tgs_requests || 0} service tickets, ${meta.rc4_only_services?.length || 0} RC4-only, ${failures} errors`;
  }
  if (artifact.artifact_type === 'arp_binding') return `${meta.ip} is at ${meta.mac}`;
  if (artifact.artifact_type === 'dhcp_server') return `DHCP server ${meta.server_id}${meta.offered?.length ? ` offering ${meta.offered.join(', ')}` : ''}`;
  if (artifact.artifact_type === 'ssh_hassh') return `ssh ${meta.role} ${meta.banner || `hassh ${meta.hassh}`}`;
  if (artifact.artifact_type === 'tls_ja4') return meta.alpn?.length ? `${meta.ja4} (${meta.alpn.join(', ')})` : meta.ja4;
  return meta.ja3_hash || artifact.source_uri || `artifact #${artifact.id}`;
}

export function filterInvestigations(items, search) {
  const needle = search.trim().toLowerCase().replace(/^#|^inv\s*#?/, '');
  if (!needle) return items;
  return items.filter((item) => String(item.id).startsWith(needle) || (item.node_hostname || '').toLowerCase().includes(needle));
}

export function resultLimitMessages(limits) {
  return [
    limits?.artifacts_dropped && `${limits.artifacts_dropped} artifact record(s) were not stored (per-run ceiling)`,
    limits?.packets_over_connection_cap && `${limits.packets_over_connection_cap} packet(s) from connections beyond the per-run connection ceiling were not inspected`,
    limits?.capped_streams && `${limits.capped_streams} TCP stream(s) hit the memory ceiling and were only partly inspected`,
    limits?.tshark_pass_skipped && 'The second analysis pass (TLS server details, QUIC) did not run, so those findings are missing from this result',
    limits?.certificates_unreadable && 'Server certificates could not be read because the cryptography library is missing on the analysis worker, so certificate checks did not run',
    limits?.ooo_dropped_bytes && `${formatBytes(limits.ooo_dropped_bytes)} of data that came after a gap in a connection could not be placed and was left out`,
  ].filter(Boolean);
}

export function artifactStatus(artifact) {
  if (artifact.extraction_error) return 'unavailable';
  if (artifact.max_size_exceeded) return 'truncated';
  if (artifact.is_complete === false) return 'partial';
  return artifact.has_file ? 'carved' : 'metadata';
}

const SERVICE_NAMES = {
  22: 'SSH', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 123: 'NTP', 443: 'HTTPS', 445: 'SMB', 1900: 'SSDP',
  3000: 'web dev server', 3306: 'MySQL', 3389: 'RDP', 5222: 'XMPP', 5353: 'mDNS', 5432: 'PostgreSQL',
  6379: 'Redis', 8000: 'HTTP alt', 8080: 'HTTP alt', 8443: 'HTTPS alt', 20000: 'PALANTIR collector',
};

// A port number is only a hint about the protocol, so the UI shows it next to the number.
export function serviceName(port) {
  return SERVICE_NAMES[port] || '';
}

export function formatSpan(seconds) {
  if (seconds == null) return '—';
  if (seconds < 1) return `${Math.max(seconds > 0 ? 1 : 0, Math.round(seconds * 1000))} ms`;
  return seconds < 120 ? `${seconds.toFixed(1)} s` : `${Math.round(seconds / 60)} min`;
}

const pluralWord = (word) => (/(ch|sh|s|x|z)$/.test(word) ? `${word}es` : /[^aeiou]y$/.test(word) ? `${word.slice(0, -1)}ies` : `${word}s`);
const plural = (count, word) => `${count.toLocaleString('en-US')} ${count === 1 ? word : pluralWord(word)}`;

// The things an analyst should know first, most serious first. Only facts from the run detail.
export function captureFindings(detail) {
  if (!detail || detail.status !== 'complete') return [];
  const findings = [];
  const add = (tone, title, text = '', tab = null, view = null) => findings.push({ tone, title, text, tab, view });
  const capture = detail.capture_summary;
  const seen = detail.highlights || {};
  const signatures = detail.counts?.cve_matches || 0;
  const threats = detail.metrics_summary?.iocs?.threats || 0;

  if (signatures) add('danger', plural(signatures, 'attack signature match'), 'Traffic matched a known exploit pattern. This does not prove the target was compromised.', 'cve_matches');
  if (threats) add('danger', plural(threats, 'indicator') + ' flagged by threat intelligence', '', 'iocs');
  if (!capture) {
    add('warn', 'Analysed by an older engine', 'Re-run the analysis to get HTTP transactions, correct connection direction and de-duplicated counts.');
  } else if (capture.truncated_packets > 0) {
    const kept = capture.payload_bytes_on_wire ? Math.floor((100 * capture.payload_bytes_captured) / capture.payload_bytes_on_wire) : 0;
    add('danger', `Packets were cut short: only ${kept}% of their contents was recorded`,
      `${plural(capture.truncated_packets, 'packet')} cut at snaplen ${capture.snaplen}. Files cannot be rebuilt from the cut streams, and HTTP is listed from what is visible at the start of each packet. To fix future captures, set PCAP_SNAPLEN=262144 on the host collector, restart it and take a new snapshot. This capture itself cannot be repaired.`);
  }
  if (resultLimitMessages(detail.result_limits).length) add('warn', 'Results are partial', resultLimitMessages(detail.result_limits).join('; '));
  if (seen.files_recovered) add('info', plural(seen.files_recovered, 'file') + ' rebuilt from HTTP traffic', '', 'http', 'files');
  if (seen.http_requests) {
    add('info', plural(seen.http_requests, 'HTTP request') + ' found', '', 'http', 'all');
  } else if (seen.local_http_requests) {
    add('muted', `The only HTTP found (${plural(seen.local_http_requests, 'request')}) is PALANTIR's own local traffic`, 'Turn on “Show PALANTIR local traffic” in the HTTP tab to see it.', 'http', 'all');
  } else if (capture) {
    add('muted', 'No unencrypted HTTP in this capture', 'HTTPS contents are encrypted. Server names from TLS handshakes are listed under Artifacts.', 'artifacts');
  }
  if (seen.unanswered_connections) add('warn', plural(seen.unanswered_connections, 'TCP connection') + ' got no reply', 'Possible blocked port, offline service, scan, or a capture that only saw one direction.', 'connections', 'problems');
  if (seen.internal_flows) add('muted', `${seen.internal_flows.toLocaleString('en-US')} of ${(detail.counts?.flows || 0).toLocaleString('en-US')} flows look like PALANTIR's own local traffic`, 'Hidden by default in Connections and HTTP; nothing is deleted.', 'connections');
  if (capture?.duplicate_copies_removed) add('muted', `${plural(capture.duplicate_copies_removed, 'duplicate packet copy')} ignored`, 'Capturing on "any" interface records a packet once per interface it crosses.');
  return findings;
}

// What the intelligence step actually compared indicators against.
export function intelStatus(detail) {
  const all = detail?.intel_sources || [];
  const sources = all.filter((s) => !s.unavailable);
  // A list that needs a key nobody gave is named, so "no matches" is not read as "checked and clean".
  const waiting = all.filter((s) => s.unavailable);
  const waitingNote = waiting.length ? ` Not available: ${waiting.map((s) => `${s.name} (${s.unavailable})`).join('; ')}.` : '';
  if (!sources.length) {
    const text = `No threat list or intelligence service was available to this run.${waitingNote}`;
    return { checked: false, value: 'Not checked', short: `Not checked. ${text}`, text };
  }
  const names = sources.map((s) => (s.updated ? `${s.name} (updated ${s.updated.slice(0, 10)})` : s.name));
  const hits = detail?.metrics_summary?.iocs?.threats || 0;
  const onlyAddresses = sources.every((s) => s.covers === 'IP addresses');
  // Runs analysed before sources recorded what they cover may have checked domains.
  const noDomains = !onlyAddresses && sources.every((s) => s.covers) && !sources.some((s) => /domain/i.test(s.covers));
  const credits = [...new Set(sources.map((s) => s.credit).filter(Boolean))];
  const skipped = sources.reduce((total, s) => total + (s.unchecked || 0), 0);
  return {
    checked: true,
    value: hits ? `${hits} match${hits === 1 ? '' : 'es'}` : skipped ? 'No matches so far' : 'No matches',
    short: `${sources.map((s) => s.name).join(', ')}${onlyAddresses ? ' (IP addresses only)' : ''}`,
    text: `Checked against ${names.join(', ')}${onlyAddresses ? '; IP addresses only. Domains and files are not checked, apart from the harmless EICAR test file' : ''}${noDomains ? '. Domains are not checked' : ''}.${waitingNote}${skipped ? ` ${plural(skipped, 'lookup')} did not fit in the time limit, so some indicators were not checked.` : ''}${credits.length ? ` Data: ${credits.join('; ')}.` : ''}`,
  };
}

const FILE_RESULT = {
  match: ['danger', 'Match'], low_detections: ['warn', 'Few detections'], no_detections: ['muted', 'No detections'],
  not_found: ['muted', 'Not found'], not_checked: ['muted', 'Not checked'], failed: ['warn', 'Lookup failed'],
  pending: ['muted', 'Waiting'],
};

export function fileResult(result) {
  const [tone, label] = FILE_RESULT[result?.status] || FILE_RESULT.not_checked;
  return { tone, label, detail: result?.summary || result?.reason || '' };
}

// The primary check: rebuilt file hashes looked up on MalwareBazaar and VirusTotal.
export function fileCheckStatus(detail) {
  const checks = detail?.engines?.file_checks;
  const backup = 'The backup IP blocklists check addresses, not files.';
  if (!checks) return { value: '—', tone: 'muted', note: 'This run has no file check record. Re-run it to check rebuilt files.', files: [] };
  const files = Object.entries(checks.files || {}).map(([sha256, file]) => ({ sha256, ...file }));
  if (!checks.services?.length) {
    return { value: 'Off', tone: 'muted', note: `No MalwareBazaar or VirusTotal key is set, so files were not checked. ${backup}`, files: [] };
  }
  const services = checks.services.join(' and ');
  if (!files.length) return { value: '0', tone: 'muted', note: `No rebuilt files to look up on ${services}.`, files };
  const has = (status) => files.filter((f) => Object.values(f.results).some((r) => r.status === status)).length;
  if (has('match')) {
    const flagged = checks.services.filter((name) => files.some((f) => f.results[name]?.status === 'match'));
    return { value: plural(has('match'), 'match').replace('matchs', 'matches'), tone: 'danger', note: `Flagged by ${flagged.join(' and ')}.`, files };
  }
  if (checks.state === 'pending') return { value: 'Checking', tone: 'muted', note: `Looking up ${plural(files.length, 'file hash').replace('hashs', 'hashes')} on ${services}.`, files };
  if (has('failed')) return { value: 'Incomplete', tone: 'warn', note: `Some lookups failed on ${services}. ${backup}`, files };
  const answered = files.filter((f) => Object.values(f.results).some((r) => r.status !== 'not_checked')).length;
  if (!answered) return { value: 'Not checked', tone: 'muted', note: `None of the ${files.length} rebuilt files could be looked up.`, files };
  return { value: 'No matches', tone: 'muted', note: `${answered} of ${files.length} files looked up on ${services}. Not found does not mean safe.`, files };
}

export function riskReason(detail) {
  const scored = (detail?.severity?.top_risk_factors || []).filter((f) => f.points > 0);
  if (scored.length) return scored[0].title + (scored.length > 1 ? ` (+${scored.length - 1} more reason${scored.length > 2 ? 's' : ''})` : '');
  return 'Nothing in the checks that ran counts as evidence of a threat. This does not prove the traffic is safe.';
}

export function sessionBreakdown(sessions = {}) {
  return [
    ['established', 'open at end'], ['closed', 'closed'], ['reset', 'reset'], ['unanswered', 'unanswered'], ['incomplete', 'joined mid-way'],
  ].filter(([key]) => sessions[key]).map(([key, label]) => `${sessions[key]} ${label}`).join(' · ') || 'no TCP sessions';
}

/** What a trimmed capture file does and does not hold. Null for a complete file. */
export function trimNote(trim) {
  if (!trim) return null;
  const dropped = trim.packets_seen - trim.packets_kept - (trim.copies_removed || 0);
  const size = (bytes) => (bytes >= 1048576 ? `${Math.round(bytes / 1048576)} MB` : `${Math.round(bytes / 1024)} KB`);
  if (!trim.connections_cut) {
    return `Older history in compact form: nothing was cut from any connection${trim.copies_removed ? '; duplicate interface copies were removed' : ''}.`;
  }
  return `Older history, trimmed to save space: ${trim.connections_cut} connection${trim.connections_cut === 1 ? ' was' : 's were'} cut `
    + `after ${size(trim.encrypted_limit_bytes)} (encrypted) or ${size(trim.plain_limit_bytes)} (unencrypted), dropping ${dropped.toLocaleString('en-US')} packets. `
    + 'Packet and byte counts below cover only what was kept, and files larger than the limit cannot be rebuilt. The alert timeline shows the full transfer sizes.';
}

/** How much history a host really holds. Null when its collector is too old to report it. */
export function historySummary(history) {
  if (!history) return null;
  const minutes = (seconds) => (seconds < 60 ? `${Math.round(seconds)} s` : `${Math.floor(seconds / 60)} min`);
  const nearLimit = history.limit_bytes > 0 && history.stored_bytes / history.limit_bytes >= 0.9;
  return {
    kept: `${minutes(history.covered_seconds)} of ${minutes(history.target_seconds)}`,
    full: history.trim_enabled
      ? `${minutes(history.full_covered_seconds)} in full detail, older traffic trimmed`
      : 'all in full detail (trimming is off)',
    space: `${formatBytes(history.stored_bytes)} of ${formatBytes(history.limit_bytes)}`,
    dropped: history.dropped_packets > 0
      ? `The host dropped ${history.dropped_packets.toLocaleString('en-US')} packets while recording this history (it could not keep up with the traffic), so captures from it are incomplete.`
      : null,
    warning: history.removed_for_space > 0 && nearLimit
      ? 'This host is at its space limit and has removed its oldest minutes early, so it keeps less history than configured. Raise its size limit in Settings, under Collector, to keep more.'
      : null,
  };
}

/** "4 min before", "30 s after" or "at the alert". */
// anchor: what the timeline is centred on, as the API names it (alert, anomaly or investigation start).
export function offsetLabel(seconds, anchor = 'alert') {
  if (Math.abs(seconds) < 5) return anchor === 'investigation start' ? 'at the start' : anchor === 'now' ? 'just now' : `at the ${anchor}`;
  const size = Math.abs(seconds) < 60 ? `${Math.abs(seconds)} s` : `${Math.round(Math.abs(seconds) / 60)} min`;
  return `${size} ${seconds < 0 ? 'before' : 'after'}`;
}

// A gap worth reporting: well past the usual time between samples (older saved timelines assume a minute).
export function sampleGapNote(coverage) {
  const gap = coverage?.largest_sample_gap_seconds;
  const usual = coverage?.typical_sample_gap_seconds || 60;
  if (gap == null || gap <= Math.max(2.5 * usual, usual + 30)) return null;
  return gap >= 120 ? `${Math.round(gap / 60)} min` : `${gap} s`;
}

// The pipeline, one screen per stage. Worker stages own real worker steps, so nothing is guessed.
export const STAGES = [
  { key: 'trigger', label: 'Trigger', steps: [], tabs: [], explainer: 'An alert, an anomaly or a person opened this investigation. The timeline shows what the host was doing around that moment.' },
  { key: 'capture', label: 'Capture on host', steps: [], tabs: [], explainer: 'The collector records packets with tcpdump and keeps a rolling history. A snapshot cuts that history into a file for this investigation.' },
  { key: 'transfer', label: 'Transfer to master', steps: [], tabs: [], explainer: 'The capture file is copied from the collector to the master, compressed and checked against its SHA-256 hash.' },
  { key: 'parse', label: 'Parse packets and flows', steps: ['validate', 'extract_flows'], tabs: ['flows', 'connections'], explainer: 'Packets are read and grouped into flows: who talked to whom, over which protocol, and how much.' },
  { key: 'rebuild', label: 'Rebuild sessions and files', steps: ['reconstruct_sessions', 'carve_artifacts'], tabs: ['sessions', 'http', 'artifacts'], explainer: 'TCP streams are put back in order, then HTTP requests, DNS answers, TLS server names and files are pulled out of them.' },
  { key: 'intel', label: 'Threat intelligence', steps: ['extract_iocs', 'enrich_iocs', 'match_cve'], tabs: ['iocs', 'cve_matches'], explainer: 'Addresses, domains and file hashes are checked against threat lists, and payloads against built-in attack signatures.' },
  { key: 'score', label: 'Detect and score', steps: ['score_severity'], tabs: [], explainer: 'Behavioural detections (scans, floods, beaconing, tunnelling, lateral movement) run here, then everything found is weighed into one risk score with the reasons that added points.' },
];
const STEP_LABEL = Object.fromEntries(PIPELINE_STEPS.map((s) => [s.key, s.label]));

function collectorState(key, status) {
  if (!status) return 'pending';
  if (status === 'unavailable') return key === 'capture' ? 'failed' : 'pending';
  if (key === 'capture') return 'done';
  if (status === 'complete') return 'done';
  if (status === 'failed') return 'failed';
  return ['queued', 'uploading'].includes(status) ? 'active' : 'pending';
}

export function buildStages({ evidence, run, detail }) {
  const status = run?.status;
  const durations = detail?.step_durations || {};
  const failedStep = detail?.rollback_info?.error_step || run?.error_step || run?.current_step;
  const stages = STAGES.map((stage) => {
    if (stage.key === 'trigger') return { ...stage, state: 'done', seconds: null, substeps: [] };
    if (!stage.steps.length) return { ...stage, state: collectorState(stage.key, evidence?.status), seconds: null, substeps: [] };
    const substeps = stage.steps.map((key) => {
      const seconds = durations[key] ?? null;
      let state = 'pending';
      if (seconds != null) state = 'done';
      else if (status === 'complete') state = 'done'; // runs from before step timings were recorded
      else if (status === 'running' && run?.current_step === key) state = 'active';
      else if (['failed', 'rolled_back'].includes(status) && failedStep === key) state = 'failed';
      return { key, label: STEP_LABEL[key], seconds, state };
    });
    let state = 'pending';
    if (substeps.some((s) => s.state === 'failed')) state = 'failed';
    else if (substeps.every((s) => s.state === 'done')) state = 'done';
    else if (substeps.some((s) => s.state === 'active')) state = 'active';
    else if (status === 'running' && substeps.some((s) => s.state === 'done')) state = 'active';
    const measured = substeps.every((s) => s.seconds != null);
    return { ...stage, state, substeps, seconds: measured ? substeps.reduce((sum, s) => sum + s.seconds, 0) : null };
  });
  // A finished analysis proves the file was captured and moved, even if the stored copy has since gone.
  if (status === 'complete') {
    for (const stage of stages) {
      if (stage.key === 'capture' && stage.state !== 'done') stage.state = 'done';
      if (stage.key === 'transfer' && stage.state !== 'done') { stage.state = 'done'; stage.fileLost = true; }
    }
  }
  // A failure outside the worker steps (e.g. the queue refused the job) stops at the first worker stage that never ran.
  if (['failed', 'rolled_back'].includes(status) && !stages.some((s) => s.state === 'failed')) {
    const stopped = stages.find((s) => s.steps.length && s.state !== 'done');
    if (stopped) stopped.state = 'failed';
  }
  return stages;
}

/** One plain sentence for the pipeline, and how loud it should be: idle, live, ok, warn or bad. */
export function pipelineHeadline({ stages, run, evidence, detail }) {
  const failed = stages.find((s) => s.state === 'failed');
  const active = stages.find((s) => s.state === 'active');
  const lost = stages.some((s) => s.fileLost);
  const total = detail?.duration_seconds;
  if (failed) {
    if (!run && failed.key === 'capture') return { text: 'Capture failed on the host', tone: 'bad' };
    return { text: `${run?.status === 'rolled_back' ? 'Rolled back' : 'Failed'} at ${failed.label.toLowerCase()}`, tone: 'bad' };
  }
  if (run?.status === 'pending') return { text: 'Queued, waiting for a worker', tone: 'live' };
  if (active) return { text: `${active.label} in progress`, tone: 'live' };
  if (run?.status === 'running') return { text: 'Finalising results', tone: 'live' };
  if (run?.status === 'complete') {
    const base = `Analysis complete${total != null ? ` in ${formatStepSeconds(Number(total))}` : ''}`;
    return lost ? { text: `${base} · the stored capture file is no longer on the master`, tone: 'warn' } : { text: base, tone: 'ok' };
  }
  return { text: stages[1]?.state === 'done' ? 'Capture stored · analysis not started' : 'Waiting for capture evidence', tone: 'idle' };
}

// Open where the operator has something to look at: the first stage not done, or the verdict.
export function defaultStage(stages) {
  return (stages.find((s) => s.state !== 'done') || stages[stages.length - 1]).key;
}

export function stageForTab(tab) {
  return STAGES.find((s) => s.tabs.includes(tab))?.key || 'score';
}

// #/evidence[/<host id>[/<capture file id>][/<stage>]]
export function parseEvidenceRoute(hash) {
  const m = /^#\/evidence(?:\/(\d+)(?:\/(\d+))?(?:\/([a-z]+))?)?\/?$/.exec(hash || '');
  if (!m) return null;
  return {
    host: m[1] ? Number(m[1]) : null,
    evidence: m[2] ? Number(m[2]) : null,
    stage: STAGES.some((s) => s.key === m[3]) ? m[3] : null,
  };
}

export function evidenceHash({ host, evidence, stage } = {}) {
  if (!host) return '#/evidence';
  return ['#/evidence', host, evidence, stage].filter(Boolean).join('/');
}

// Each rule's plain-language name, so the table says what was found instead of a code word.
export const DETECTION_LABELS = {
  rule_match: 'Detection rule match',
  syn_flood: 'SYN flood', datagram_flood: 'UDP/ICMP flood', port_scan: 'Port scan', stealth_scan: 'Stealth scan (NULL/XMAS/FIN)',
  dns_tunnelling: 'DNS tunnelling', icmp_tunnelling: 'ICMP tunnelling', beaconing: 'Beaconing',
  disguised_executable: 'Disguised executable', exploit_attempt: 'Exploit attempt', known_malware: 'Known malware',
  threat_list_contact: 'Threat-list contact', cleartext_credentials: 'Cleartext login', arp_spoofing: 'ARP spoofing', rogue_dhcp: 'Rogue DHCP server',
  smb_auth_failures: 'Repeated failed logons', lateral_movement: 'Lateral movement (SMB)', admin_share_access: 'Admin share access',
  kerberoasting: 'Kerberoasting', kerberos_failures: 'Kerberos failures',
  expired_certificate: 'Certificate out of date', self_signed_certificate: 'Self-signed certificate',
  certificate_name_mismatch: 'Certificate for another name', weak_certificate: 'Weak certificate',
  known_bad_tls_fingerprint: 'TLS fingerprint on a threat list', known_bad_certificate: 'Certificate of a known malware server',
  known_bad_domain: 'Domain on a threat list',
};

export function detectionLabel(category) {
  return DETECTION_LABELS[category] || String(category || '').replace(/_/g, ' ');
}

// Packets the connection parser skips. ARP is still recorded, as address bindings, by the tshark pass.
export function notDecodedLabel(kind, count) {
  const name = String(kind).replace('_', ' ');
  return kind === 'arp' ? `${name} ${count}, kept as address records` : `${name} ${count}`;
}

const FILTER_HINTS = {
  tls_certificate: 'No server certificates seen. They are only readable in TLS 1.2 and older handshakes; TLS 1.3 encrypts them.',
  cleartext_login: 'No cleartext logins seen. PALANTIR looks for FTP, SMTP, POP3, IMAP and telnet logins on their standard ports; encrypted logins are not visible.',
  ssh_hassh: 'No SSH handshakes seen. They are read from the first packets of a connection, so a capture that starts mid-session may miss them.',
  tls_ja4: 'No TLS client fingerprints seen. They need the start of a TLS handshake with full packets.',
  arp_binding: 'No ARP traffic seen. ARP only appears when the capture includes the local network segment.',
  dhcp_server: 'No DHCP server replies seen in this capture.',
  ntlm_auth: 'No NTLM logons seen. They appear in SMB (port 445 or 139) and plain HTTP; encrypted traffic hides them.',
  smb_session: 'No SMB logons seen on port 445 or 139.',
  kerberos_activity: 'No Kerberos traffic seen (port 88).',
};

// The empty-list message for the chosen artifact filter; the general carving hint fits only HTTP, DNS and TLS.
export function artifactEmptyHint(filter, general) {
  return FILTER_HINTS[filter] || general;
}

// The allowlist API takes only these types; anything else is shown without an allowlist action.
const ALLOWLIST_TYPES = ['ipv4', 'ipv6', 'domain', 'port', 'sha256'];

/** What to send to add an indicator to the allowlist, or null when it cannot be (already allowed, or a type the list does not take). */
export function allowlistRequest(ioc) {
  if (ioc.is_allowlisted || !ALLOWLIST_TYPES.includes(ioc.ioc_type)) return null;
  return { pattern: String(ioc.ioc_value), iocType: ioc.ioc_type };
}
