// Structure of the Network Evidence page. The analysis API calls each list a "collection";
// the page groups them under six tabs so only one thing is on screen at a time.

export const TABS = [
  { key: 'overview', label: 'Overview' },
  { key: 'captures', label: 'Captures' },
  {
    key: 'traffic', label: 'Traffic',
    subs: [
      { key: 'connections', label: 'Connections' },
      { key: 'sessions', label: 'Sessions', count: 'session_count' },
      { key: 'flows', label: 'All flows', count: 'flow_count' },
    ],
  },
  {
    key: 'web', label: 'Web & files',
    subs: [
      { key: 'http', label: 'HTTP' },
      { key: 'artifacts', label: 'Artifacts', count: 'artifact_count' },
    ],
  },
  {
    key: 'threats', label: 'Threats',
    subs: [
      { key: 'detections', label: 'Detections' },
      { key: 'iocs', label: 'Indicators', count: 'ioc_count' },
      { key: 'cve_matches', label: 'CVE matches', count: 'cve_match_count' },
    ],
  },
  { key: 'timeline', label: 'Timeline' },
];

// Lists the server pages through. The others (HTTP, connections) load their own data.
export const COLLECTION_SUBS = ['flows', 'sessions', 'artifacts', 'iocs', 'cve_matches', 'detections'];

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
