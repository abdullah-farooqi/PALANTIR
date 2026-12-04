import { CAN_WRITE } from '../../lib/role';
import { Empty, Spinner } from '../ui/ui';
import { snapshotStatus, snapshotTitle } from '../../lib/snapshots';
import PipelineTracker from '../analysis/PipelineTracker';
import { StateInFlightTransfer, StateNoCapture, StateNotAnalysed } from '../analysis/AnalysisEdgeStates';

// What to show on a tab that needs an analysis run when there is none yet, and why.
export default function AnalysisGate({ data, onAnalyse }) {
  const { evidence, completeEvidence, inFlightEvidence, evidenceState, runsState, groups } = data;
  if (runsState.loading && !runsState.data) return <Empty><Spinner /> Checking for an analysis…</Empty>;
  if (runsState.error && !runsState.data) {
    return (
      <section role="alert" className="ev-card ev-state">
        <h3 className="ev-state-title">Could not check whether this host has been analysed</h3>
        <div className="ev-state-text"><p>{runsState.error}</p></div>
        <div className="ev-state-actions"><button type="button" className="btn sm" onClick={runsState.refresh}>Try again</button></div>
      </section>
    );
  }
  const busy = groups.find((group) => ['receiving', 'combining'].includes(group.state));
  if (busy) {
    return (
      <div className="ev-card" role="status">
        <h3 className="ev-card-title"><Spinner /> {snapshotTitle(busy)}</h3>
        <p className="ev-note">{snapshotStatus(busy)}. The files are analysed together as one capture, so the results appear here as soon as they are combined.</p>
      </div>
    );
  }
  return (
    <div className="ev-stack">
      {evidence.length > 0 && (
        <PipelineTracker evidence={inFlightEvidence || completeEvidence[0] || evidence[0]} run={null} detail={null} canWrite={CAN_WRITE} onReRun={() => {}} />
      )}
      {completeEvidence.length > 0 ? (
        <StateNotAnalysed evidence={completeEvidence[0]} onTrigger={onAnalyse} canWrite={CAN_WRITE} />
      ) : inFlightEvidence ? (
        <StateInFlightTransfer status={inFlightEvidence.status} />
      ) : evidenceState.loading ? (
        <Empty><Spinner /> Loading capture evidence…</Empty>
      ) : (
        <StateNoCapture failed={evidence.filter((item) => ['failed', 'unavailable'].includes(item.status))} />
      )}
    </div>
  );
}
