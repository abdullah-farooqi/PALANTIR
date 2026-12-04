import { useEffect, useMemo, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatNumber } from '../../lib/format';
import { fileCheckStatus, intelStatus, resultLimitMessages, sessionBreakdown } from '../../lib/analysis';
import { Empty, ErrorLine, Spinner } from '../ui/ui';
import { COLLECTIONS } from '../analysis/analysisShared';
import { CaptureFacts, FileChecks, Reasons, RiskSummary, Stat, TONE, grid } from '../analysis/RunSummary';
import AttentionPanel from '../analysis/AttentionPanel';
import SnaplenTruncationBanner from '../analysis/SnaplenTruncationBanner';
import HttpTransactions from '../analysis/HttpTransactions';
import Connections from '../analysis/Connections';
import StreamReassemblyInspector from '../analysis/StreamReassemblyInspector';
import ArtifactsTab from '../analysis/ArtifactsTab';
import CveMatchesTab from '../analysis/CveMatchesTab';
import FlowsTab from '../analysis/FlowsTab';
import IocsTab from '../analysis/IocsTab';

const EMPTY_HINTS = {
  flows: 'No flows match. Clear the search or filter.',
  artifacts: 'No artifacts match. Carving needs unencrypted HTTP, DNS or a TLS ClientHello with full payloads; captures taken with a short snaplen hold headers only.',
  iocs: 'No indicators match this filter.',
  cve_matches: 'No built-in CVE signature matched this capture. This does not prove the traffic is benign.',
};
// HTTP and Connections fetch their own data; the rest page through the run's collections.
const PAGED = ['flows', 'sessions', 'artifacts', 'iocs', 'cve_matches'];

function Summary({ stage, detail, open }) {
  const metrics = detail.metrics_summary || {};
  const seen = detail.highlights || {};
  const count = (value) => formatNumber(value ?? 0, 0);
  if (stage === 'parse') {
    const limits = resultLimitMessages(detail.result_limits);
    return (
      <>
        <CaptureFacts detail={detail} />
        {(detail.scope?.is_truncated || limits.length > 0) && <SnaplenTruncationBanner snaplen={detail.scope?.snaplen} isTruncated={detail.scope?.is_truncated} limits={limits} />}
        <div style={grid(190)}>
          <Stat label="Flows" value={count(metrics.flows?.total)} note={`${metrics.flows?.tcp ?? 0} TCP · ${metrics.flows?.udp ?? 0} UDP · ${metrics.flows?.icmp ?? 0} ICMP`} onClick={() => open('flows')} />
          <Stat label="Packets analysed" value={count(detail.capture_summary?.packets_analysed)} note={[
            detail.capture_summary?.truncated_packets ? `${count(detail.capture_summary.truncated_packets)} cut short by the snap length` : 'Whole packets',
            detail.capture_summary?.packets_not_decoded ? `${count(detail.capture_summary.packets_not_decoded)} of other kinds not read (ARP, IPsec, GRE…)` : '',
            detail.capture_summary?.host_dropped_packets ? `${count(detail.capture_summary.host_dropped_packets)} more were dropped by the host before capture` : '',
          ].filter(Boolean).join(' · ')} />
        </div>
      </>
    );
  }
  if (stage === 'rebuild') {
    return (
      <div style={grid(190)}>
        <Stat label="TCP sessions" value={count(metrics.sessions?.total)} note={sessionBreakdown(metrics.sessions)} onClick={() => open('sessions')} />
        <Stat label="HTTP requests" value={count(seen.http_requests)} note={seen.local_http_requests ? `plus ${count(seen.local_http_requests)} from PALANTIR itself` : 'Unencrypted HTTP only'} onClick={() => open('http', 'all')} />
        <Stat label="Rebuilt files" value={count(seen.files_recovered)} color={seen.files_recovered ? '#C6FF00' : '#FFFFFF'} note="Downloadable from HTTP transfers" onClick={() => open('http', 'files')} />
        <Stat label="Artifacts" value={count(metrics.artifacts?.total)} note={`${metrics.artifacts?.http_requests ?? 0} HTTP requests · ${metrics.artifacts?.dns ?? 0} DNS · ${metrics.artifacts?.tls_records ?? 0} TLS handshakes`} onClick={() => open('artifacts')} />
      </div>
    );
  }
  if (stage === 'intel') {
    const intel = intelStatus(detail);
    const fileCheck = fileCheckStatus(detail);
    const cves = metrics.cve_matches?.total ?? 0;
    const threats = metrics.iocs?.threats ?? 0;
    return (
      <>
        <div style={grid(190)}>
          <Stat label="Threat lists and intel" value={intel.checked ? count(threats) : '—'} color={threats ? '#E5484D' : '#FFFFFF'} note={`${intel.short} · ${count(metrics.iocs?.total)} indicators, ${count(metrics.iocs?.allowlisted)} allowlisted`} onClick={() => open('iocs')} />
          <Stat label="Attack signatures" value={count(cves)} color={cves ? '#E5484D' : '#FFFFFF'} note={cves ? (metrics.cve_matches.top_cves || [])[0] : 'No built-in CVE signature matched'} onClick={() => open('cve_matches')} />
          <Stat label="Malware file check" value={fileCheck.value} color={fileCheck.tone === 'muted' ? '#FFFFFF' : TONE[fileCheck.tone]} note={fileCheck.note} onClick={() => open('artifacts')} />
        </div>
        <p style={{ margin: 0, color: '#8B93A0', fontSize: 12, lineHeight: 1.5 }}>{intel.text}</p>
        <FileChecks check={fileCheck} />
      </>
    );
  }
  return (
    <>
      <RiskSummary detail={detail} />
      <AttentionPanel detail={detail} onOpen={open} />
      <Reasons detail={detail} onOpen={open} />
    </>
  );
}

// Stages 4–7: the stage's summary cards, then its result tabs (score has none).
export default function ResultStage({ stage, investigationId, run, detail, active, tab, tabView, onOpenTab, onPivot, onDownloadArtifact, refreshMs }) {
  const [searchText, setSearchText] = useState('');
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('');
  const [extraPage, setExtraPage] = useState(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState('');
  const [selectedRecord, setSelectedRecord] = useState(null);
  const [selectedSession, setSelectedSession] = useState(null);
  const [defangActive, setDefangActive] = useState(true);
  const current = stage.tabs.includes(tab) ? tab : stage.tabs[0];
  const paged = PAGED.includes(current);

  useEffect(() => {
    setSearchText('');
    setQuery('');
    setFilter('');
  }, [current, run.run_id]);
  useEffect(() => {
    setExtraPage(null);
    setMoreError('');
    setSelectedRecord(null);
    setSelectedSession(null);
  }, [current, run.run_id, query, filter]);

  const params = useMemo(() => {
    const out = { limit: 50, q: query };
    if (current === 'flows' && filter) out.protocol = filter;
    if (current === 'sessions' && filter.startsWith('confidence:')) out.confidence = filter.slice(11);
    if (current === 'artifacts' && filter) out.artifact_type = filter;
    if (current === 'iocs') {
      if (filter === 'allowlisted') out.is_allowlisted = true;
      if (filter === 'threats') out.is_allowlisted = false;
      if (filter.startsWith('type:')) out.ioc_type = filter.slice(5);
    }
    if (current === 'cve_matches' && filter) out.severity = filter;
    return out;
  }, [current, query, filter]);

  const collectionState = usePolling(
    () => (paged ? api.getInvestigationAnalysisCollection(investigationId, run.run_id, current, params) : Promise.resolve(null)),
    [investigationId, run.run_id, current, JSON.stringify(params)],
    active ? 5000 : refreshMs,
    paged,
  );
  const pageKey = `${run.run_id}:${current}:${JSON.stringify(params)}`;
  const page = extraPage?.key === pageKey ? extraPage.data : null;
  const items = [...(collectionState.data?.items || []), ...(page?.items || [])];
  const hasMore = page ? page.has_more : Boolean(collectionState.data?.has_more);
  const nextCursor = page ? page.next_cursor : collectionState.data?.next_cursor;
  const emptyCollection = !items.length && !collectionState.loading && !collectionState.error;

  async function loadMore() {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setMoreError('');
    try {
      const result = await api.getInvestigationAnalysisCollection(investigationId, run.run_id, current, { ...params, cursor: nextCursor });
      setExtraPage({ key: pageKey, data: { ...result, items: [...(page?.items || []), ...result.items] } });
    } catch (err) {
      setMoreError(err.message || 'Could not load more rows.');
    } finally {
      setLoadingMore(false);
    }
  }

  const submitSearch = (e) => { e.preventDefault(); setQuery(searchText.trim()); };
  const shared = { EMPTY_HINTS, collectionItems: items, detail, emptyCollection, filter, setFilter, hasMore, loadMore, loadingMore, onPivot, selectedRecord, setSelectedRecord, defangActive, setDefangActive };
  const tabs = stage.tabs.map((key) => COLLECTIONS.find((item) => item.key === key));

  return (
    <>
      {detail ? <Summary stage={stage.key} detail={detail} open={onOpenTab} /> : <Empty><Spinner /> Loading this run…</Empty>}
      {tabs.length > 0 && (
        <div>
          <div className="analysis-tabbar" role="tablist" aria-label={`${stage.label} results`}>
            {tabs.map((item) => (
              <button type="button" role="tab" aria-selected={current === item.key} key={item.key} className={current === item.key ? 'active' : ''} onClick={() => onOpenTab(item.key)}>
                {item.label}
                {item.count && <span>{formatNumber(run[item.count] ?? 0, 0)}</span>}
              </button>
            ))}
          </div>
          {paged && (collectionState.error || moreError) && <ErrorLine>{collectionState.error || moreError}</ErrorLine>}
          {current === 'flows' && <FlowsTab {...shared} collectionState={collectionState} searchText={searchText} setSearchText={setSearchText} submitSearch={submitSearch} />}
          {current === 'connections' && <Connections key={`${run.run_id}-${tabView}`} investigationId={investigationId} runId={run.run_id} refreshMs={active ? 5000 : 0} initialProblemsOnly={tabView === 'problems'} onPivot={onPivot} />}
          {current === 'sessions' && (
            <div style={{ marginTop: 14 }}>
              <StreamReassemblyInspector
                sessions={items}
                selectedSession={selectedSession || items[0]}
                onSelectSession={setSelectedSession}
                onPivot={onPivot}
                onNavigateTab={(t) => onOpenTab(t)}
                total={run.session_count}
                filter={filter}
                setFilter={setFilter}
                searchText={searchText}
                setSearchText={setSearchText}
                submitSearch={submitSearch}
                searching={Boolean(query)}
                hasMore={hasMore}
                loadMore={loadMore}
                loadingMore={loadingMore}
              />
            </div>
          )}
          {current === 'http' && <HttpTransactions key={`${run.run_id}-${tabView}`} investigationId={investigationId} runId={run.run_id} refreshMs={active ? 5000 : 0} initialView={tabView || 'all'} onDownload={onDownloadArtifact} onPivot={onPivot} />}
          {current === 'artifacts' && <ArtifactsTab {...shared} setQuarantineModalArtifact={onDownloadArtifact} />}
          {current === 'iocs' && <IocsTab {...shared} selectedRun={run} />}
          {current === 'cve_matches' && <CveMatchesTab {...shared} />}
        </div>
      )}
    </>
  );
}
