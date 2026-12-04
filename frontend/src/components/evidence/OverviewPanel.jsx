import { CAN_WRITE } from '../../lib/role';
import { captureFindings, fileCheckStatus } from '../../lib/analysis';
import { Empty, Spinner } from '../ui/ui';
import PipelineTracker from '../analysis/PipelineTracker';
import AnalysisOverviewLifecycle from '../analysis/AnalysisOverviewLifecycle';
import AttentionPanel from '../analysis/AttentionPanel';
import { CaptureFacts, DataCounts, FileChecks, KeySignals, Reasons, RiskSummary } from '../analysis/RunSummary';
import AnalysisGate from './AnalysisGate';

// The answer first: the risk and what needs attention. The detail follows in groups.
export default function OverviewPanel({ data, onOpen, onReRun, onAnalyse }) {
  const { selectedRun: run, detail, detailState } = data;
  if (!run) return <AnalysisGate data={data} onAnalyse={onAnalyse} />;

  if (['running', 'pending', 'rolled_back', 'failed'].includes(run.status)) {
    return (
      <div className="ev-stack">
        <PipelineTracker evidence={data.selectedEvidence || data.evidence[0]} run={run} detail={detail} canWrite={CAN_WRITE} onReRun={onReRun} />
        <AnalysisOverviewLifecycle
          status={run.status} runId={run.run_id} currentStep={run.current_step} errorStep={run.error_step}
          stepDurations={detail?.step_durations} stepProgress={detail?.step_progress} rollbackInfo={detail?.rollback_info}
          startedAt={run.started_at} onReRun={onReRun} canWrite={CAN_WRITE}
        />
      </div>
    );
  }
  if (!detail) return detailState.error ? <Empty>{detailState.error}</Empty> : <Empty><Spinner /> Loading selected run…</Empty>;

  const hasFindings = captureFindings(detail).length > 0;
  return (
    <div className="ev-stack">
      <div className={`ev-split ${hasFindings ? '' : 'single'}`}>
        <RiskSummary detail={detail} />
        <AttentionPanel detail={detail} onOpen={onOpen} />
      </div>

      <h3 className="ev-section">Key checks</h3>
      <KeySignals detail={detail} onOpen={onOpen} />
      <FileChecks check={fileCheckStatus(detail)} />

      <h3 className="ev-section">What was captured</h3>
      <DataCounts detail={detail} onOpen={onOpen} />

      <h3 className="ev-section">Why, and where it came from</h3>
      <div className="ev-split even">
        <Reasons detail={detail} onOpen={onOpen} />
        <CaptureFacts detail={detail} />
      </div>
    </div>
  );
}
