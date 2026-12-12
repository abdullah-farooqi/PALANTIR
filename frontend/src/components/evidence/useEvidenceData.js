import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { snapshotGroups, visibleRuns } from '../../lib/snapshots';

// Capture files, analysis runs and the selected run's summary for one host, whoever the captures were taken for.
// Every run carries its own investigation, which the analysis routes still need.
export function useEvidenceData(host, refreshMs) {
  const id = host.id;
  const evidenceState = usePolling(() => api.getHostEvidence(id), [id], refreshMs, Boolean(id));
  const runsState = usePolling(() => api.getHostAnalysisRuns(id), [id], 5000, Boolean(id));
  const [selectedRunId, setSelectedRunId] = useState('');

  const evidence = useMemo(() => evidenceState.data?.items || [], [evidenceState.data]);
  const runs = useMemo(() => visibleRuns(runsState.data?.items || [], evidence), [runsState.data, evidence]);
  const groups = useMemo(() => snapshotGroups(evidence), [evidence]);
  // Files that were merged into a combined capture are not analysed on their own.
  const completeEvidence = useMemo(() => evidence.filter((item) => item.status === 'complete' && item.download_available && !item.part_of_combined), [evidence]);
  const inFlightEvidence = useMemo(() => evidence.find((item) => ['queued', 'uploading'].includes(item.status)), [evidence]);

  useEffect(() => { setSelectedRunId(''); }, [id]);
  // Newest run unless the person picked another.
  const selectedRun = runs.find((run) => run.run_id === selectedRunId) || runs[0] || null;
  const isActiveRun = Boolean(selectedRun && ['pending', 'running'].includes(selectedRun.status));
  const selectedEvidence = evidence.find((item) => item.file_id === selectedRun?.evidence_id) || null;

  const detailState = usePolling(
    () => (selectedRun ? api.getInvestigationAnalysisDetail(selectedRun.investigation_id, selectedRun.run_id, false) : Promise.resolve(null)),
    [id, selectedRun?.run_id],
    isActiveRun ? 5000 : 15000,
    Boolean(selectedRun),
  );

  return {
    evidenceState, runsState, detailState,
    evidence, runs, groups, completeEvidence, inFlightEvidence,
    selectedRun, selectedEvidence, isActiveRun, investigationId: selectedRun?.investigation_id ?? null,
    detail: detailState.data,
    selectRun: setSelectedRunId,
  };
}

// One of the paged lists (flows, sessions, artifacts, indicators, CVE matches) with its own search and filter.
// `types`: for a grouped view of the artifacts list, the types that belong to it (comma separated); a chip narrows within them.
export function useRunCollection({ investigationId, run, name, refreshMs, active, types = '', defaultFilter = '' }) {
  const [searchText, setSearchText] = useState('');
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('');
  const [extraPage, setExtraPage] = useState(null);
  const [selectedRecord, setSelectedRecord] = useState(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadError, setLoadError] = useState('');

  // The filter a view opens on (e.g. the threats of an indicator list); read when the view or analysis changes, not on every render.
  const openOn = useRef(defaultFilter);
  openOn.current = defaultFilter;
  useEffect(() => {
    setSearchText(''); setQuery(''); setFilter(openOn.current); setExtraPage(null); setSelectedRecord(null); setLoadError('');
  }, [investigationId, run?.run_id, name, types, defaultFilter]);
  useEffect(() => { setExtraPage(null); setSelectedRecord(null); }, [query, filter]);

  const params = useMemo(() => {
    const next = { limit: 50, q: query };
    if (name === 'flows' && filter) next.protocol = filter;
    if (name === 'sessions' && filter.startsWith('confidence:')) next.confidence = filter.slice(11);
    if (name === 'artifacts' && (filter || types)) next.artifact_type = filter || types;
    if (name === 'iocs') {
      if (filter === 'allowlisted') next.is_allowlisted = true;
      if (filter === 'threats') next.threat_match = true;
      if (filter.startsWith('type:')) next.ioc_type = filter.slice(5);
    }
    if ((name === 'cve_matches' || name === 'detections') && filter) next.severity = filter;
    return next;
  }, [name, query, filter, types]);

  const enabled = Boolean(active && run && name);
  const state = usePolling(
    () => (enabled ? api.getInvestigationAnalysisCollection(investigationId, run.run_id, name, params) : Promise.resolve(null)),
    [investigationId, run?.run_id, name, JSON.stringify(params)],
    run && ['pending', 'running'].includes(run.status) ? 5000 : refreshMs,
    enabled,
  );

  const key = `${investigationId}:${run?.run_id}:${name}:${JSON.stringify(params)}`;
  const page = extraPage?.key === key ? extraPage.data : null;
  const items = [...(state.data?.items || []), ...(page?.items || [])];
  const hasMore = page ? page.has_more : Boolean(state.data?.has_more);
  const nextCursor = page ? page.next_cursor : state.data?.next_cursor;

  async function loadMore() {
    if (!nextCursor || !run || loadingMore) return;
    setLoadingMore(true);
    setLoadError('');
    try {
      const result = await api.getInvestigationAnalysisCollection(investigationId, run.run_id, name, { ...params, cursor: nextCursor });
      setExtraPage({ key, data: { ...result, items: [...(page?.items || []), ...result.items] } });
    } catch (error) {
      setLoadError(error.message || 'Could not load more.');
    } finally {
      setLoadingMore(false);
    }
  }

  return {
    state, items, hasMore, loadMore, loadingMore, loadError,
    empty: !items.length && !state.loading && !state.error,
    searching: Boolean(query), searchText, setSearchText, filter, setFilter, selectedRecord, setSelectedRecord,
    submitSearch: (event) => { event.preventDefault(); setQuery(searchText.trim()); },
  };
}
