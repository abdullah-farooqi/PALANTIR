// Structure of the Network Evidence page. The analysis API calls each list a "collection";
// the page groups them under six tabs so only one thing is on screen at a time.

export const TABS = [
  { key: 'overview', label: 'Overview' },
  { key: 'captures', label: 'Captures' },
  {
    key: 'traffic', label: 'Traffic',
    subs: [
      { key: 'connections', label: 'Connections' },
      { key: 'sessions', label: 'Sessions' },
      { key: 'flows', label: 'All flows' },
    ],
  },
  {
    key: 'web', label: 'Web & files',
    subs: [
      { key: 'http', label: 'HTTP' },
      { key: 'artifacts', label: 'Files' },
      { key: 'protocols', label: 'DNS, TLS & SSH' },
      { key: 'identity', label: 'Logins & Windows auth' },
      { key: 'network', label: 'Local network' },
    ],
  },
  {
    key: 'threats', label: 'Threats',
    subs: [
      { key: 'detections', label: 'Detections' },
      { key: 'iocs', label: 'Indicators' },
      { key: 'cve_matches', label: 'CVE matches' },
    ],
  },
  { key: 'timeline', label: 'Timeline' },
];

// Lists the server pages through. The others (HTTP, connections) load their own data.
export const COLLECTION_SUBS = ['flows', 'sessions', 'artifacts', 'protocols', 'identity', 'network', 'iocs', 'cve_matches', 'detections'];

// The artifacts list is one table of records; these views are small groups of its types, each with at most four filters.
// A chip key may name several types, comma separated; the first chip is the whole group.
export const ARTIFACT_GROUPS = {
  artifacts: {
    types: ['http_file', 'http_request', 'http_response'],
    chips: [{ key: '', label: 'All' }, { key: 'http_file', label: 'Reconstructed files' }, { key: 'http_request', label: 'Requests' }, { key: 'http_response', label: 'Responses' }],
  },
  protocols: {
    types: ['dns_query', 'dns_response', 'tls_client_hello', 'tls_server_hello', 'tls_ja3', 'tls_ja3s', 'tls_ja4', 'tls_certificate', 'ssh_hassh'],
    chips: [{ key: '', label: 'All' }, { key: 'dns_query,dns_response', label: 'DNS' }, { key: 'tls_client_hello,tls_server_hello,tls_ja3,tls_ja3s,tls_ja4', label: 'TLS fingerprints' }, { key: 'tls_certificate', label: 'Certificates' }, { key: 'ssh_hassh', label: 'SSH' }],
  },
  identity: {
    types: ['cleartext_login', 'ntlm_auth', 'smb_session', 'kerberos_activity'],
    chips: [{ key: '', label: 'All' }, { key: 'cleartext_login', label: 'Cleartext logins' }, { key: 'ntlm_auth,smb_session', label: 'NTLM & SMB' }, { key: 'kerberos_activity', label: 'Kerberos' }],
  },
  network: {
    types: ['arp_binding', 'dhcp_server'],
    chips: [{ key: '', label: 'All' }, { key: 'arp_binding', label: 'ARP' }, { key: 'dhcp_server', label: 'DHCP servers' }],
  },
};

/** The list a view reads from the server: its own name, 'artifacts' for the grouped views, or null when it loads its own data. */
export function collectionFor(sub) {
  if (ARTIFACT_GROUPS[sub]) return 'artifacts';
  return COLLECTION_SUBS.includes(sub) ? sub : null;
}

const ART = (detail, key) => detail?.metrics_summary?.artifacts?.[key];
const sum = (values) => (values.every((value) => value == null) ? null : values.reduce((total, value) => total + (value ?? 0), 0));

/** The number beside a view's name, from the run summary; null when the summary does not say. */
export function subCount(detail, run, key) {
  switch (key) {
    case 'artifacts': return ART(detail, 'http') ?? null;
    case 'protocols': return sum([ART(detail, 'dns'), ART(detail, 'tls_records'), ART(detail, 'ssh_handshakes')]);
    case 'identity': return sum([ART(detail, 'cleartext_logins'), ART(detail, 'windows_auth_records')]);
    case 'network': return ART(detail, 'local_network_records') ?? null;
    case 'detections': return detail?.severity?.factors?.detection_count ?? null;
    case 'sessions': return run?.session_count ?? null;
    case 'flows': return run?.flow_count ?? null;
    case 'iocs': return run?.ioc_count ?? null;
    case 'cve_matches': return run?.cve_match_count ?? null;
    default: return null;
  }
}

// Tabs that read an analysis run, so they need one.
export const NEEDS_RUN = ['overview', 'traffic', 'web', 'threats'];

// A shared link (#/evidence/<investigation>/<capture>/<stage>) names a pipeline stage; the page shows it as a tab.
export const TAB_FOR_STAGE = { trigger: 'timeline', capture: 'captures', transfer: 'captures', parse: 'traffic', rebuild: 'web', intel: 'threats', score: 'overview' };
export const STAGE_FOR_TAB = { timeline: 'trigger', captures: 'capture', traffic: 'parse', web: 'rebuild', threats: 'intel', overview: 'score' };

// Where a link to an older tab name now lives, e.g. "artifacts" -> Web & files / Artifacts.
export function locate(key) {
  if (key === 'overview' || !key) return { tab: 'overview', sub: null };
  const tab = TABS.find((candidate) => candidate.subs?.some((sub) => sub.key === key));
  return tab ? { tab: tab.key, sub: key } : { tab: 'overview', sub: null };
}

// What the Threats badge counts: signature matches plus indicators flagged by threat intelligence.
export function threatCount(detail) {
  const metrics = detail?.metrics_summary;
  return (metrics?.cve_matches?.total ?? 0) + (metrics?.iocs?.threats ?? 0);
}

export function defaultSubs() {
  return Object.fromEntries(TABS.filter((tab) => tab.subs).map((tab) => [tab.key, tab.subs[0].key]));
}
