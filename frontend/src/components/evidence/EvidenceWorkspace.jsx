import { useEffect, useRef, useState } from 'react';
import { ChevronDown, FileDown, Lock, RotateCcw } from 'lucide-react';
import { api } from '../../api';
import { statusTone } from '../../lib/events';
import { formatNumber, formatRelative } from '../../lib/format';
import { CAN_WRITE } from '../../lib/role';
import { resultLimitMessages, trimNote } from '../../lib/analysis';
import { runChoice } from '../../lib/snapshots';
import { pinOf } from '../../lib/cases';
import { ARTIFACT_GROUPS, NEEDS_RUN, STAGE_FOR_TAB, TABS, TAB_FOR_STAGE, collectionFor, defaultSubs, locate, subCount, threatCount } from '../../lib/evidenceTabs';
import { Badge, ErrorLine } from '../ui/ui';
import NodeHeaderNav from '../layout/NodeHeaderNav';
import ReRunAnalysisModal from '../analysis/ReRunAnalysisModal';
import ArtifactQuarantineModal from '../analysis/ArtifactQuarantineModal';
import AnalysisToast from '../analysis/AnalysisToast';
import SnaplenTruncationBanner from '../analysis/SnaplenTruncationBanner';
import HttpTransactions from '../analysis/HttpTransactions';
import Connections from '../analysis/Connections';
import StreamReassemblyInspector from '../analysis/StreamReassemblyInspector';
import InvestigationTimeline from '../analysis/InvestigationTimeline';
import ArtifactsTab from '../analysis/ArtifactsTab';
import CveMatchesTab from '../analysis/CveMatchesTab';
import DetectionsTab from '../analysis/DetectionsTab';
import FlowsTab from '../analysis/FlowsTab';
import IocsTab from '../analysis/IocsTab';
import PinnedList from '../investigations/PinnedList';
import AnalysisGate from './AnalysisGate';
import PipelineStrip from './PipelineStrip';
import CapturesPanel from './CapturesPanel';
import OverviewPanel from './OverviewPanel';
import { useEvidenceData, useRunCollection } from './useEvidenceData';

const EMPTY_HINTS = {
  flows: 'No flows match. Clear the search or filter.',
  artifacts: 'No artifacts match. Carving needs unencrypted HTTP, DNS or a TLS ClientHello with full payloads; captures taken with a short snaplen hold headers only.',
  iocs: 'No indicators match this filter.',
  detections: 'No behavioural detections in this capture. This does not prove the traffic is benign.',
  cve_matches: 'No built-in CVE signature matched this capture. This does not prove the traffic is benign.',
};

function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

export default function EvidenceWorkspace({ host, picker, onBack, onOpenHost, route, onRoute, refreshMs, onPivot, onOpenInvestigations }) {
  const data = useEvidenceData(host, refreshMs);
  const { runs, selectedRun, selectedEvidence, detail, completeEvidence, isActiveRun, investigationId } = data;
  const origin = selectedEvidence?.origin ?? null;
  const forInvestigation = ['alert', 'anomaly'].includes(origin) ? { id: selectedEvidence.investigation_id, trigger_type: origin } : null;
  const [tab, setTab] = useState(TAB_FOR_STAGE[route?.stage] || 'overview');
  const [subs, setSubs] = useState(defaultSubs);
  const [view, setView] = useState(null);
  const [reRunOpen, setReRunOpen] = useState(false);
  const [triggering, setTriggering] = useState(false);
  const [quarantine, setQuarantine] = useState(null);
  const [defang, setDefang] = useState(true);
  const [toasts, setToasts] = useState([]);
  const [pinned, setPinned] = useState(0);
  const panel = useRef(null);
  const tabButtons = useRef({});

  // Follows the address (a link, Back or Forward): its stage picks the tab, its capture file picks the run.
  useEffect(() => {
    const next = TAB_FOR_STAGE[route?.stage];
    if (next) { setTab(next); setView(null); }
  }, [route?.stage]);
  useEffect(() => {
    const match = route?.evidence && runs.find((run) => run.evidence_id === route.evidence);
    if (match) data.selectRun(match.run_id);
  }, [route?.evidence, runs.length]); // eslint-disable-line react-hooks/exhaustive-deps
  const changeTab = (key) => { setTab(key); setView(null); onRoute?.({ stage: STAGE_FOR_TAB[key] }); };

  const sub = subs[tab];
  const name = collectionFor(sub);
  const collection = useRunCollection({ investigationId, run: selectedRun, name, refreshMs, active: Boolean(name), types: ARTIFACT_GROUPS[sub]?.types.join(',') || '', defaultFilter: name === 'iocs' && (detail?.metrics_summary?.iocs?.threats ?? 0) > 0 ? 'threats' : '' });

  const toast = (title, message, type = 'success') => {
    const id = Date.now() + Math.random();
    setToasts((all) => [...all, { id, title, message, type }]);
    setTimeout(() => setToasts((all) => all.filter((item) => item.id !== id)), 6000);
  };

  // Accepts the analysis API's own list names, so every link from an older screen still lands.
  function goTo(key, nextView = null) {
    const place = locate(key);
    changeTab(place.tab);
    if (place.sub) setSubs((all) => ({ ...all, [place.tab]: place.sub }));
    setView(nextView);
    panel.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function viewResults(fileId) {
    const match = runs.find((run) => run.evidence_id === fileId);
    if (match) data.selectRun(match.run_id);
    goTo('overview');
  }

  async function triggerAnalysis() {
    const file = completeEvidence.find((item) => item.file_id === Number(selectedRun?.evidence_id)) || completeEvidence[0];
    const target = file?.file_id;
    if (!target) return;
    setTriggering(true);
    try {
      const result = await api.triggerInvestigationAnalysis(file.investigation_id, target, true);
      toast(result.reused ? 'Analysis already exists' : 'Analysis queued', result.reused ? `Run ${result.run_id.slice(0, 10)} is already ${result.status}` : `Run ${result.run_id.slice(0, 10)} submitted to worker pool`);
      setReRunOpen(false);
      data.selectRun(result.run_id);
      goTo('overview');
      data.runsState.refresh();
    } catch (error) {
      toast('Analysis trigger failed', error.message, 'error');
    } finally {
      setTriggering(false);
    }
  }

  async function exportAs(kind) {
    try {
      if (kind === 'pdf') download(await api.exportInvestigationPdf(exportId), `palantir-${host.hostname}-${exportId}.pdf`);
      else download(new Blob([JSON.stringify(await api.exportInvestigation(exportId, 'json'), null, 2)], { type: 'application/json' }), `palantir-${host.hostname}-${exportId}.json`);
      toast(kind === 'pdf' ? 'PDF exported' : 'JSON exported', `Report for ${host.hostname} downloaded`);
    } catch (error) {
      toast(kind === 'pdf' ? 'PDF export failed' : 'JSON export failed', error.message, 'error');
    }
  }

  // The report is built from the investigation that owns the selected analysis.
  const exportId = investigationId ?? data.evidence[0]?.investigation_id ?? null;
  const choiceName = (item) => runChoice(item, data.evidence, runs);
  const failedBefore = runs.some((run) => run.evidence_id === selectedRun?.evidence_id && ['failed', 'rolled_back'].includes(run.status));
  const threats = threatCount(detail);
  const countOf = (item) => { const n = selectedRun ? subCount(detail, selectedRun, item.key) : null; return n == null ? null : formatNumber(n, 0); };
  const evidenceTrim = trimNote(selectedEvidence?.trim);
  const limits = resultLimitMessages(detail?.result_limits);
  const showBanners = ['traffic', 'web', 'threats'].includes(tab);
  const error = data.runsState.error || data.evidenceState.error || data.detailState.error || (name && collection.state.error) || collection.loadError;

  function onTabKey(event, index) {
    const last = TABS.length - 1;
    const next = { ArrowRight: index === last ? 0 : index + 1, ArrowLeft: index === 0 ? last : index - 1, Home: 0, End: last }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    changeTab(TABS[next].key);
    tabButtons.current[TABS[next].key]?.focus();
  }

  const subBar = (tabKey) => {
    const spec = TABS.find((item) => item.key === tabKey);
    return (
      <div className="ev-subtabs" role="group" aria-label={`${spec.label} views`}>
        {spec.subs.map((item) => (
          <button key={item.key} type="button" className={`chip-btn ${subs[tabKey] === item.key ? 'on' : ''}`} aria-pressed={subs[tabKey] === item.key} onClick={() => { setSubs((all) => ({ ...all, [tabKey]: item.key })); setView(null); }}>
            {item.label}{countOf(item) != null && <span className="ev-chip-count">{countOf(item)}</span>}
          </button>
        ))}
      </div>
    );
  };

  const pinToCase = async (kind, row) => {
    try {
      await api.addInvestigationPin(investigationId, pinOf(kind, row));
      setPinned((n) => n + 1);
      toast('Pinned to case', `Added to investigation #${investigationId}`);
    } catch (error) {
      toast('Could not pin', error.message, 'error');
    }
  };

  const run = selectedRun;
  const keyed = `${run?.run_id}-${view}`;
  let body;
  if (tab === 'overview') {
    body = <OverviewPanel data={data} onOpen={goTo} onReRun={() => setReRunOpen(true)} onAnalyse={triggerAnalysis} />;
  } else if (tab === 'captures') {
    body = <CapturesPanel host={host} data={data} onOpenSettings={() => onOpenHost?.(host.id, 'settings')} onViewResults={viewResults} onSelectRun={data.selectRun} onReRun={() => setReRunOpen(true)} onToast={(text) => toast('Capture', text)} />;
  } else if (tab === 'timeline') {
    body = <InvestigationTimeline nodeId={host.id} investigation={forInvestigation} at={selectedEvidence?.capture_finished_at || null} />;
  } else if (NEEDS_RUN.includes(tab) && !run) {
    body = <AnalysisGate data={data} onAnalyse={triggerAnalysis} />;
  } else {
    const refresh = isActiveRun ? 5000 : 0;
    const shared = {
      EMPTY_HINTS, collectionItems: collection.items, collectionState: collection.state, detail, emptyCollection: collection.empty,
      filter: collection.filter, hasMore: collection.hasMore, loadMore: collection.loadMore, loadingMore: collection.loadingMore, onPivot,
      selectedRecord: collection.selectedRecord, setFilter: collection.setFilter, setSelectedRecord: collection.setSelectedRecord,
      onPin: CAN_WRITE && investigationId ? pinToCase : null,
    };
    body = (
      <>
        {subBar(tab)}
        {sub === 'connections' && <Connections key={keyed} investigationId={investigationId} runId={run.run_id} refreshMs={refresh} initialProblemsOnly={view === 'problems'} onPivot={onPivot} />}
        {sub === 'sessions' && (
          <StreamReassemblyInspector
            investigationId={investigationId} runId={run.run_id}
            sessions={collection.items} selectedSession={collection.selectedRecord || collection.items[0]} onSelectSession={collection.setSelectedRecord} onPivot={onPivot} onNavigateTab={goTo}
            total={run.session_count} filter={collection.filter} setFilter={collection.setFilter}
            searchText={collection.searchText} setSearchText={collection.setSearchText} submitSearch={collection.submitSearch} searching={collection.searching}
            hasMore={collection.hasMore} loadMore={collection.loadMore} loadingMore={collection.loadingMore}
          />
        )}
        {sub === 'flows' && <FlowsTab {...shared} searchText={collection.searchText} setSearchText={collection.setSearchText} submitSearch={collection.submitSearch} />}
        {sub === 'http' && <HttpTransactions key={keyed} recordsDropped={Boolean(detail?.result_limits?.artifacts_dropped)} investigationId={investigationId} runId={run.run_id} refreshMs={refresh} initialView={view || 'all'} onDownload={setQuarantine} onPivot={onPivot} defangActive={defang} setDefangActive={setDefang} />}
        {ARTIFACT_GROUPS[sub] && <ArtifactsTab key={sub} group={sub} {...shared} defangActive={defang} setDefangActive={setDefang} setQuarantineModalArtifact={setQuarantine} />}
        {sub === 'iocs' && <IocsTab {...shared} defangActive={defang} setDefangActive={setDefang} selectedRun={run} />}
        {sub === 'detections' && <DetectionsTab {...shared} />}
        {sub === 'cve_matches' && <CveMatchesTab {...shared} />}
      </>
    );
  }

  return (
    <section aria-label="Network evidence" className="ev-workspace">
      <NodeHeaderNav
        node={host} currentView="pcap" picker={picker} onBack={onBack}
        onViewChange={(key) => { if (key !== 'pcap') onOpenHost?.(host.id, key); }}
      />
      <div className="ev-sections" role="tablist" aria-label="Network evidence sections">
        {TABS.map((item, index) => {
          const active = tab === item.key;
          return (
            <button
              key={item.key} id={`ev-tab-${item.key}`} ref={(node) => { tabButtons.current[item.key] = node; }}
              type="button" role="tab" aria-selected={active} aria-controls="ev-panel" tabIndex={active ? 0 : -1}
              className={`chip-btn ${active ? 'on' : ''}`}
              onClick={() => changeTab(item.key)} onKeyDown={(event) => onTabKey(event, index)}
            >
              {item.label}
              {item.key === 'threats' && threats > 0 && <span className="ev-chip-count bad" title={`${threats} signature or threat-intelligence match${threats === 1 ? '' : 'es'}`}>{threats}<span className="sr-only"> {threats === 1 ? 'match' : 'matches'} against signatures or threat intelligence</span></span>}
            </button>
          );
        })}
      </div>

      <PipelineStrip
        evidence={selectedEvidence || data.inFlightEvidence || completeEvidence[0] || data.evidence[0] || null}
        run={run} detail={detail} currentStage={STAGE_FOR_TAB[tab]}
        onSelectStage={(stage) => changeTab(TAB_FOR_STAGE[stage])}
        canWrite={CAN_WRITE} onReRun={() => setReRunOpen(true)}
      />

      {(runs.length > 0 || data.evidence.length > 0) && (
        <div className="ev-toolbar">
          {runs.length > 0 ? (
            <label className="ev-run">
              <span>Snapshot</span>
              <select aria-label="Snapshot to show" value={run?.run_id || ''} onChange={(event) => data.selectRun(event.target.value)}>
                {runs.map((item) => <option key={item.run_id} value={item.run_id}>{choiceName(item)} · analysed {formatRelative(item.started_at)}</option>)}
              </select>
              <ChevronDown size={13} aria-hidden="true" />
            </label>
          ) : <span className="ev-dim">No analysis has run for this host yet.</span>}
          <div className="ev-actions">
            {run && <Badge tone={statusTone(run.status)}>{run.status}</Badge>}
            {exportId && <button type="button" className="btn sm" onClick={() => exportAs('pdf')} title="Export the forensic PDF of the selected analysis"><FileDown size={13} aria-hidden="true" /> Export PDF</button>}
            {exportId && <button type="button" className="btn sm" onClick={() => exportAs('json')} title="Export the selected analysis as JSON"><FileDown size={13} aria-hidden="true" /> Export JSON</button>}
            {CAN_WRITE ? (
              completeEvidence.length > 0 && (
                <button type="button" className={`btn sm${failedBefore ? ' primary' : ''}`} onClick={() => setReRunOpen(true)} disabled={triggering}>
                  <RotateCcw size={12} aria-hidden="true" /> {triggering ? 'Queueing…' : failedBefore ? 'Retry analysis' : 'Re-run analysis'}
                </button>
              )
            ) : (
              <button type="button" className="btn sm" disabled title="Needs the admin role"><Lock size={12} aria-hidden="true" /> Re-run analysis</button>
            )}
            {onOpenInvestigations && <button type="button" className="btn sm" onClick={onOpenInvestigations}>Open Investigations</button>}
          </div>
        </div>
      )}

      {error && <ErrorLine>{error}</ErrorLine>}
      {showBanners && (
        <SnaplenTruncationBanner
          snaplen={detail?.scope?.snaplen ?? null} isTruncated={Boolean(run && detail?.scope?.is_truncated)}
          limits={run && (isActiveRun || detail) ? limits : []} trim={evidenceTrim}
        />
      )}

      <div ref={panel} id="ev-panel" role="tabpanel" aria-labelledby={`ev-tab-${tab}`} className="ev-panel">{body}</div>
      <PinnedList investigationId={investigationId} version={pinned} refreshMs={refreshMs} onToast={(text, isError) => toast('Pinned evidence', text, isError ? 'error' : 'success')} hideWhenEmpty />

      <ReRunAnalysisModal isOpen={reRunOpen} onClose={() => setReRunOpen(false)} onConfirm={() => triggerAnalysis()} isSubmitting={triggering} investigationId={investigationId} scope={detail?.scope} latestRunId={run?.run_id} />
      <ArtifactQuarantineModal
        key={quarantine?.id || 'closed'} isOpen={Boolean(quarantine)} onClose={() => setQuarantine(null)} artifact={quarantine}
        downloadUrl={quarantine ? api.investigationAnalysisArtifactDownloadUrl(investigationId, run?.run_id, quarantine.id) : ''}
        onDownloadStarted={({ fileName, sizeFormatted }) => toast('Download started', `${fileName} (${sizeFormatted}) saved to downloads`)}
        onDownloadError={(message) => toast('Artifact no longer available', message, 'error')}
      />
      <AnalysisToast toasts={toasts} onDismiss={(id) => setToasts((all) => all.filter((item) => item.id !== id))} />
    </section>
  );
}
