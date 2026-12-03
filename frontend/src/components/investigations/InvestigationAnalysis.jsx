import { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, FileDown, Lock, RotateCcw } from 'lucide-react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatNumber, formatRelative, formatTime } from '../../lib/format';
import { statusTone } from '../../lib/events';
import { CAN_WRITE } from '../../lib/role';
import { ENGINE_NAME, resultLimitMessages, trimNote } from '../../lib/analysis';
import { Badge, Empty, ErrorLine, Spinner } from '../ui/ui';
import ReRunAnalysisModal from '../analysis/ReRunAnalysisModal';
import ArtifactQuarantineModal from '../analysis/ArtifactQuarantineModal';
import AnalysisToast from '../analysis/AnalysisToast';
import SnaplenTruncationBanner from '../analysis/SnaplenTruncationBanner';
import HttpTransactions from '../analysis/HttpTransactions';
import Connections from '../analysis/Connections';
import { StateNotAnalysed, StateInFlightTransfer, StateNoCapture } from '../analysis/AnalysisEdgeStates';
import PipelineTracker from '../analysis/PipelineTracker';
import AnalysisOverviewLifecycle from '../analysis/AnalysisOverviewLifecycle';
import AnalysisOverviewHero from '../analysis/AnalysisOverviewHero';
import StreamReassemblyInspector from '../analysis/StreamReassemblyInspector';
import { COLLECTIONS, OWN_DATA_TABS, SELECT_STYLE } from '../analysis/analysisShared';
import ArtifactsTab from '../analysis/ArtifactsTab';
import CveMatchesTab from '../analysis/CveMatchesTab';
import FlowsTab from '../analysis/FlowsTab';
import IocsTab from '../analysis/IocsTab';

export default function InvestigationAnalysis({ investigation, refreshMs, onToast, onPivot, focusEvidence }) {
  const [selectedRunId, setSelectedRunId] = useState('');
  const [collection, setCollection] = useState('overview');
  const [searchText, setSearchText] = useState('');
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('');
  const [tabView, setTabView] = useState(null);
  const [extraPage, setExtraPage] = useState(null);
  const [selectedRecord, setSelectedRecord] = useState(null);
  const [selectedSessionRecord, setSelectedSessionRecord] = useState(null);
  const [triggering, setTriggering] = useState(false);
  const [reRunModalOpen, setReRunModalOpen] = useState(false);
  const [quarantineModalArtifact, setQuarantineModalArtifact] = useState(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [defangActive, setDefangActive] = useState(true);
  const [toasts, setToasts] = useState([]);

  const sectionRef = useRef(null);

  const addToast = (title, message, type = 'success') => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev, { id, title, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 6000);
  };

  const dismissToast = (id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  };

  const evidenceState = usePolling(
    () => api.getInvestigationEvidence(investigation.id),
    [investigation.id],
    refreshMs,
    Boolean(investigation.id),
  );
  const evidence = evidenceState.data?.items || [];
  const completeEvidence = useMemo(
    () => evidence.filter((item) => item.status === 'complete' && item.download_available),
    [evidence],
  );
  const inFlightEvidence = useMemo(
    () => evidence.find((item) => ['queued', 'uploading'].includes(item.status)),
    [evidence],
  );
  const [evidenceId, setEvidenceId] = useState('');

  const runsState = usePolling(
    () => api.getInvestigationAnalysisRuns(investigation.id),
    [investigation.id],
    5000,
    Boolean(investigation.id),
  );
  const runs = runsState.data?.items || [];
  const selectedRun = runs.find((run) => run.run_id === selectedRunId) || (!selectedRunId ? runs[0] : null);
  const isActiveRun = selectedRun && ['pending', 'running'].includes(selectedRun.status);

  // "View results" in the evidence table: show the newest run of that capture.
  useEffect(() => {
    const match = focusEvidence && runs.find((run) => run.evidence_id === focusEvidence.id);
    if (match) {
      setSelectedRunId(match.run_id);
      setCollection('overview');
      sectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [focusEvidence]);

  useEffect(() => {
    if (!selectedRunId && runs.length) setSelectedRunId(runs[0].run_id);
  }, [runs, selectedRunId]);

  // When a run is selected, synchronize the active capture/evidence dropdown to match that run
  useEffect(() => {
    if (selectedRun?.evidence_id) {
      setEvidenceId(String(selectedRun.evidence_id));
    }
  }, [selectedRun?.evidence_id]);

  useEffect(() => {
    setSelectedRunId('');
    setEvidenceId('');
    setCollection('overview');
    setQuery('');
    setSearchText('');
    setFilter('');
    setExtraPage(null);
    setSelectedRecord(null);
    setSelectedSessionRecord(null);
  }, [investigation.id]);

  useEffect(() => {
    if (completeEvidence.length && !evidenceId) setEvidenceId(String(completeEvidence[0].file_id));
  }, [completeEvidence, evidenceId]);

  useEffect(() => {
    setExtraPage(null);
    setSelectedRecord(null);
    setSelectedSessionRecord(null);
  }, [investigation.id, selectedRunId, collection, query, filter]);

  const detailState = usePolling(
    () => (selectedRun ? api.getInvestigationAnalysisDetail(investigation.id, selectedRun.run_id, false) : Promise.resolve(null)),
    [investigation.id, selectedRun?.run_id],
    isActiveRun ? 5000 : 15000,
    Boolean(selectedRun),
  );
  const detail = detailState.data;

  const collectionParams = useMemo(() => {
    const params = { limit: 50, q: query };
    if (collection === 'flows' && filter) params.protocol = filter;
    if (collection === 'sessions' && filter) params.state = filter;
    if (collection === 'artifacts' && filter) params.artifact_type = filter;
    if (collection === 'iocs') {
      if (filter === 'allowlisted') params.is_allowlisted = true;
      if (filter === 'threats') params.is_allowlisted = false;
      if (filter.startsWith('type:')) params.ioc_type = filter.slice(5);
    }
    if (collection === 'cve_matches' && filter) params.severity = filter;
    return params;
  }, [collection, query, filter]);

  const collectionState = usePolling(
    () =>
      selectedRun && !OWN_DATA_TABS.includes(collection)
        ? api.getInvestigationAnalysisCollection(investigation.id, selectedRun.run_id, collection, collectionParams)
        : Promise.resolve(null),
    [investigation.id, selectedRun?.run_id, collection, JSON.stringify(collectionParams)],
    isActiveRun ? 5000 : refreshMs,
    Boolean(selectedRun && !OWN_DATA_TABS.includes(collection)),
  );

  const collectionKey = `${investigation.id}:${selectedRun?.run_id}:${collection}:${JSON.stringify(collectionParams)}`;
  const page = extraPage?.key === collectionKey ? extraPage.data : null;
  const collectionItems = [...(collectionState.data?.items || []), ...(page?.items || [])];
  const hasMore = page ? page.has_more : Boolean(collectionState.data?.has_more);
  const nextCursor = page ? page.next_cursor : collectionState.data?.next_cursor;

  async function triggerAnalysis(options = {}) {
    const targetEvidence = Number(evidenceId || completeEvidence[0]?.file_id);
    if (!targetEvidence) return;
    setTriggering(true);
    try {
      const result = await api.triggerInvestigationAnalysis(investigation.id, targetEvidence, true);
      const text = result.reused ? `Run ${result.run_id.slice(0, 10)} is already ${result.status}` : `Run ${result.run_id.slice(0, 10)} submitted to worker pool`;
      onToast?.(`PCAP analysis ${result.run_id} ${result.reused ? result.status : 'queued'}`);
      addToast(result.reused ? 'Analysis already exists' : 'Analysis queued', text, 'success');
      setReRunModalOpen(false);
      setSelectedRunId(result.run_id);
      setCollection('overview');
      runsState.refresh();
    } catch (error) {
      onToast?.(error.message, true);
      addToast('Analysis trigger failed', error.message, 'error');
    } finally {
      setTriggering(false);
    }
  }

  async function loadMore() {
    if (!nextCursor || !selectedRun || loadingMore) return;
    setLoadingMore(true);
    try {
      const result = await api.getInvestigationAnalysisCollection(investigation.id, selectedRun.run_id, collection, {
        ...collectionParams,
        cursor: nextCursor,
      });
      const previous = page?.items || [];
      setExtraPage({ key: collectionKey, data: { ...result, items: [...previous, ...result.items] } });
    } catch (error) {
      onToast?.(error.message, true);
    } finally {
      setLoadingMore(false);
    }
  }

  function submitSearch(event) {
    event.preventDefault();
    setQuery(searchText.trim());
  }

  function selectCollection(key, view = null) {
    setCollection(key);
    setTabView(view);
    setFilter('');
    setQuery('');
    setSearchText('');
  }

  const captureName = (run) => {
    const item = evidence.find((entry) => entry.file_id === run.evidence_id);
    const when = item?.capture_started_at || item?.captured_at;
    return when ? `Capture ${formatTime(when)}` : `Evidence #${run.evidence_id}`;
  };

  const selectedEvidence = completeEvidence.find((item) => String(item.file_id) === String(evidenceId));
  const hasFailedRunForEvidence = runs.some(
    (r) => r.evidence_id === selectedEvidence?.file_id && ['failed', 'rolled_back'].includes(r.status),
  );

  const countFor = (item) => {
    if (!item.count) return null;
    if (selectedRun) return selectedRun[item.count] ?? 0;
    const detailKey = {
      flow_count: 'flows',
      session_count: 'sessions',
      artifact_count: 'artifacts',
      ioc_count: 'iocs',
      cve_match_count: 'cve_matches',
    }[item.count];
    return detail ? detail.counts?.[detailKey] ?? 0 : null;
  };

  const isTruncated = detail?.scope?.is_truncated ?? false;
  const snaplen = detail?.scope?.snaplen ?? null;
  const emptyCollection = !collectionItems.length && !collectionState.loading && !collectionState.error;
  const EMPTY_HINTS = {
    flows: 'No flows match. Clear the search or filter.',
    artifacts: 'No artifacts match. Carving needs unencrypted HTTP, DNS or a TLS ClientHello with full payloads; captures taken with a short snaplen hold headers only.',
    iocs: 'No indicators match this filter.',
    cve_matches: 'No built-in CVE signature matched this capture. This does not prove the traffic is benign.',
  };

  return (
    <section ref={sectionRef} className="analysis-workspace" aria-label="PCAP analysis">
      {/* Workspace Header */}
      <div className="analysis-workspace-head">
        <div>
          <div className="analysis-kicker">Packet capture forensics</div>
          <h3>Analysis results</h3>
          <p>Persisted results from the {ENGINE_NAME} for captures attached to this investigation.</p>
        </div>

        <div className="analysis-head-actions">
          {runs.length > 0 && (
            <label className="analysis-run-picker">
              <span>Run</span>
              <select
                aria-label="Analysis run"
                value={selectedRun?.run_id || ''}
                onChange={(event) => setSelectedRunId(event.target.value)}
              >
                {runs.map((r) => (
                  <option key={r.run_id} value={r.run_id}>
                    {captureName(r)} · {r.status} · analysed {formatRelative(r.started_at)} · {r.run_id.slice(0, 8)}
                  </option>
                ))}
              </select>
              <ChevronDown size={13} aria-hidden="true" />
            </label>
          )}

          {completeEvidence.length > 1 && (
            <label className="analysis-evidence-picker">
              <span>Capture</span>
              <select
                aria-label="Capture to analyze"
                style={SELECT_STYLE}
                value={evidenceId}
                onChange={(event) => {
                  const newEvId = event.target.value;
                  setEvidenceId(newEvId);
                  const matchingRun = runs.find((r) => String(r.evidence_id) === String(newEvId));
                  if (matchingRun) {
                    setSelectedRunId(matchingRun.run_id);
                  }
                }}
              >
                <option value="">Choose capture</option>
                {completeEvidence.map((item) => (
                  <option key={item.file_id} value={item.file_id}>
                    {item.filename || `Evidence #${item.file_id}`}
                  </option>
                ))}
              </select>
            </label>
          )}

          <button
            className="btn sm"
            type="button"
            onClick={async () => {
              try {
                const blob = await api.exportInvestigationPdf(investigation.id);
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `palantir-inv-${investigation.id}.pdf`;
                a.click();
                URL.revokeObjectURL(url);
                onToast?.(`Exported investigation #${investigation.id} PDF`);
                addToast('PDF exported', `Investigation #${investigation.id} report downloaded`, 'success');
              } catch (err) {
                onToast?.(err.message || 'Failed to export PDF', true);
                addToast('PDF export failed', err.message, 'error');
              }
            }}
            style={{
              background: '#14171B',
              border: '1px solid #262B32',
              color: '#C6FF00',
              display: 'inline-flex',
              alignItems: 'center',
              gap: 5,
              padding: '4px 10px',
              borderRadius: 4,
              fontSize: 12,
              fontWeight: 600,
              cursor: 'pointer',
              minHeight: 32,
            }}
            title="Export investigation forensic PDF"
          >
            <FileDown size={13} />
            <span>Export PDF</span>
          </button>
          <button
            type="button"
            className="analysis-trigger"
            title="Export the investigation and its results as JSON"
            onClick={async () => {
              try {
                const data = await api.exportInvestigation(investigation.id, 'json');
                const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
                const a = document.createElement('a');
                a.href = url;
                a.download = `palantir-inv-${investigation.id}.json`;
                a.click();
                URL.revokeObjectURL(url);
                addToast('JSON exported', `Investigation #${investigation.id} downloaded`, 'success');
              } catch (err) {
                addToast('JSON export failed', err.message, 'error');
              }
            }}
          >
            <FileDown size={13} aria-hidden="true" />
            <span>Export JSON</span>
          </button>

          {CAN_WRITE && completeEvidence.length > 0 && (
            <button
              className="analysis-trigger"
              type="button"
              onClick={() => setReRunModalOpen(true)}
              disabled={triggering || !evidenceId}
            >
              <RotateCcw size={12} style={{ display: 'inline', marginRight: 4 }} />
              {triggering ? 'Queueing…' : hasFailedRunForEvidence ? 'Retry analysis' : 'Re-run analysis'}
            </button>
          )}

          {!CAN_WRITE && (
            <div style={{ position: 'relative' }}>
              <button
                className="analysis-trigger"
                type="button"
                disabled
                style={{ opacity: 0.6, cursor: 'not-allowed', background: '#272B20', color: '#8B93A0' }}
              >
                <Lock size={12} style={{ display: 'inline', marginRight: 4 }} />
                <span>Re-run analysis</span>
              </button>
            </div>
          )}
        </div>
      </div>

      {(runsState.error || evidenceState.error || detailState.error || (collection !== 'overview' && collectionState.error)) && (
        <ErrorLine>{runsState.error || evidenceState.error || detailState.error || collectionState.error}</ErrorLine>
      )}

      {/* EDGE STATES EVALUATION */}
      {runs.length === 0 && evidence.length > 0 && (
        <PipelineTracker evidence={inFlightEvidence || completeEvidence[0] || evidence[0]} run={null} detail={null} canWrite={CAN_WRITE} onReRun={() => {}} />
      )}
      {runs.length === 0 ? (
        completeEvidence.length > 0 ? (
          <StateNotAnalysed
            evidence={completeEvidence[0]}
            onTrigger={() => triggerAnalysis()}
            canWrite={CAN_WRITE}
          />
        ) : inFlightEvidence ? (
          <StateInFlightTransfer status={inFlightEvidence.status} />
        ) : evidenceState.loading ? (
          <Empty><Spinner /> Loading capture evidence…</Empty>
        ) : (
          <StateNoCapture failed={evidence.filter((item) => ['failed', 'unavailable'].includes(item.status))} />
        )
      ) : (
        <>
          <PipelineTracker
            evidence={evidence.find((item) => item.file_id === selectedRun?.evidence_id) || evidence[0]}
            run={selectedRun}
            detail={detail}
            canWrite={CAN_WRITE}
            onReRun={() => setReRunModalOpen(true)}
          />

          {/* Active Run Selector Strip */}
          <div className="analysis-run-strip">
            {runs.slice(0, 5).map((run) => (
              <button
                type="button"
                key={run.run_id}
                className={`analysis-run-chip ${run.run_id === selectedRun?.run_id ? 'active' : ''}`}
                onClick={() => setSelectedRunId(run.run_id)}
              >
                <span className={`analysis-run-dot ${run.status}`} />
                <span className="analysis-run-name" title={`Run ${run.run_id}`}>{captureName(run)}</span>
                <Badge tone={statusTone(run.status)}>{run.status}</Badge>
                <time>{formatRelative(run.started_at)}</time>
              </button>
            ))}
          </div>

          {/* Collection Tab Bar */}
          <div className="analysis-tabbar" role="tablist" aria-label="Analysis collections">
            {COLLECTIONS.map((item) => (
              <button
                type="button"
                role="tab"
                aria-selected={collection === item.key}
                key={item.key}
                className={collection === item.key ? 'active' : ''}
                onClick={() => selectCollection(item.key)}
              >
                {item.label}
                {item.count && <span>{formatNumber(countFor(item), 0)}</span>}
              </button>
            ))}
          </div>

          {collection !== 'overview' && (isTruncated || resultLimitMessages(detail?.result_limits).length > 0) && (
            <div style={{ marginTop: 14 }}>
              <SnaplenTruncationBanner snaplen={snaplen} isTruncated={isTruncated} limits={resultLimitMessages(detail?.result_limits)} />
            </div>
          )}

          {trimNote(evidence.find((item) => item.file_id === selectedRun?.evidence_id)?.trim) && (
            <div role="note" style={{ marginTop: 14, padding: '8px 12px', border: '1px solid #785215', borderRadius: 6, background: '#211b10', color: '#F5A524', fontSize: 12 }}>
              {trimNote(evidence.find((item) => item.file_id === selectedRun.evidence_id).trim)}
            </div>
          )}

          {!detail && detailState.loading ? (
            <Empty><Spinner /> Loading selected run…</Empty>
          ) : null}

          {/* ======================================================== */}
          {/* TAB 1: OVERVIEW */}
          {/* ======================================================== */}
          {collection === 'overview' && selectedRun && (
            <div style={{ marginTop: 14 }}>
              {['running', 'pending', 'rolled_back', 'failed'].includes(selectedRun.status) ? (
                <AnalysisOverviewLifecycle
                  status={selectedRun.status}
                  runId={selectedRun.run_id}
                  currentStep={selectedRun.current_step}
                  errorStep={selectedRun.error_step}
                  stepDurations={detail?.step_durations}
                  stepProgress={detail?.step_progress}
                  rollbackInfo={detail?.rollback_info}
                  startedAt={selectedRun.started_at}
                  onReRun={() => setReRunModalOpen(true)}
                  canWrite={CAN_WRITE}
                />
              ) : (
                <AnalysisOverviewHero
                  detail={detail}
                  run={selectedRun}
                  onNavigateTab={selectCollection}
                />
              )}
            </div>
          )}

          {collection === 'http' && selectedRun && (
            <HttpTransactions
              key={`${selectedRun.run_id}-${tabView}`}
              investigationId={investigation.id}
              runId={selectedRun.run_id}
              refreshMs={isActiveRun ? 5000 : 0}
              initialView={tabView || 'all'}
              onDownload={setQuarantineModalArtifact}
              onPivot={onPivot}
            />
          )}
          {collection === 'connections' && selectedRun && (
            <Connections
              key={`${selectedRun.run_id}-${tabView}`}
              investigationId={investigation.id}
              runId={selectedRun.run_id}
              refreshMs={isActiveRun ? 5000 : 0}
              initialProblemsOnly={tabView === 'problems'}
              onPivot={onPivot}
            />
          )}

          {/* ======================================================== */}
          {/* TAB 2: FLOWS */}
          {/* ======================================================== */}
          {collection === 'flows' && selectedRun && (
            <FlowsTab EMPTY_HINTS={EMPTY_HINTS} collectionItems={collectionItems} collectionState={collectionState} detail={detail} emptyCollection={emptyCollection} filter={filter} hasMore={hasMore} loadMore={loadMore} loadingMore={loadingMore} onPivot={onPivot} searchText={searchText} selectedRecord={selectedRecord} setFilter={setFilter} setSearchText={setSearchText} setSelectedRecord={setSelectedRecord} submitSearch={submitSearch} />
          )}

          {/* ======================================================== */}
          {/* TAB 3: SESSIONS */}
          {/* ======================================================== */}
          {collection === 'sessions' && selectedRun && (
            <div style={{ marginTop: 14 }}>
              <StreamReassemblyInspector
                sessions={collectionItems}
                selectedSession={selectedSessionRecord || collectionItems[0]}
                onSelectSession={(s) => setSelectedSessionRecord(s)}
                onPivot={onPivot}
                onNavigateTab={(t) => selectCollection(t)}
              />
            </div>
          )}

          {/* ======================================================== */}
          {/* TAB 4: ARTIFACTS */}
          {/* ======================================================== */}
          {collection === 'artifacts' && selectedRun && (
            <ArtifactsTab EMPTY_HINTS={EMPTY_HINTS} collectionItems={collectionItems} defangActive={defangActive} emptyCollection={emptyCollection} filter={filter} hasMore={hasMore} loadMore={loadMore} loadingMore={loadingMore} onPivot={onPivot} selectedRecord={selectedRecord} setDefangActive={setDefangActive} setFilter={setFilter} setQuarantineModalArtifact={setQuarantineModalArtifact} setSelectedRecord={setSelectedRecord} />
          )}

          {/* ======================================================== */}
          {/* TAB 5: IOCS */}
          {/* ======================================================== */}
          {collection === 'iocs' && selectedRun && (
            <IocsTab EMPTY_HINTS={EMPTY_HINTS} collectionItems={collectionItems} defangActive={defangActive} detail={detail} emptyCollection={emptyCollection} filter={filter} hasMore={hasMore} loadMore={loadMore} loadingMore={loadingMore} onPivot={onPivot} selectedRecord={selectedRecord} selectedRun={selectedRun} setDefangActive={setDefangActive} setFilter={setFilter} setSelectedRecord={setSelectedRecord} />
          )}

          {/* ======================================================== */}
          {/* TAB 6: CVE MATCHES */}
          {/* ======================================================== */}
          {collection === 'cve_matches' && selectedRun && (
            <CveMatchesTab EMPTY_HINTS={EMPTY_HINTS} collectionItems={collectionItems} detail={detail} emptyCollection={emptyCollection} hasMore={hasMore} loadMore={loadMore} loadingMore={loadingMore} onPivot={onPivot} />
          )}
        </>
      )}

      {/* RE-RUN ANALYSIS MODAL (Frame 01) */}
      <ReRunAnalysisModal
        isOpen={reRunModalOpen}
        onClose={() => setReRunModalOpen(false)}
        onConfirm={(options) => triggerAnalysis(options)}
        isSubmitting={triggering}
        investigationId={investigation.id}
        scope={detail?.scope}
        latestRunId={selectedRun?.run_id}
      />

      {/* ARTIFACT QUARANTINE HAZARD MODAL (Frame 02) */}
      <ArtifactQuarantineModal
        key={quarantineModalArtifact?.id || 'closed'}
        isOpen={Boolean(quarantineModalArtifact)}
        onClose={() => setQuarantineModalArtifact(null)}
        artifact={quarantineModalArtifact}
        downloadUrl={
          quarantineModalArtifact
            ? api.investigationAnalysisArtifactDownloadUrl(investigation.id, selectedRun?.run_id, quarantineModalArtifact.id)
            : ''
        }
        onDownloadStarted={({ fileName, sizeFormatted }) => {
          addToast('Download started', `${fileName} (${sizeFormatted}) saved to downloads`, 'success');
        }}
        onDownloadError={(errorMessage) => {
          addToast('Artifact no longer available', errorMessage, 'error');
        }}
      />

      {/* TOAST NOTIFICATION STACK */}
      <AnalysisToast toasts={toasts} onDismiss={dismissToast} />
    </section>
  );
}
