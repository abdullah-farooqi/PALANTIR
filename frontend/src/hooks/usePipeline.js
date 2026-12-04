import { useMemo } from 'react';
import { api } from '../api';
import { buildStages } from '../lib/analysis';
import { usePolling } from './usePolling';

// Everything the stepper needs for one investigation and one capture file: evidence, its runs and the chosen run's detail.
export function usePipeline({ investigationId, evidenceId = null, runId = null, refreshMs }) {
  const evidenceState = usePolling(() => api.getInvestigationEvidence(investigationId), [investigationId], refreshMs, Boolean(investigationId));
  const runsState = usePolling(() => api.getInvestigationAnalysisRuns(investigationId), [investigationId], 5000, Boolean(investigationId));
  const evidence = evidenceState.data?.items || [];
  // No capture in the URL means the newest one; a capture that is not in the list stays unselected.
  const selected = evidence.find((item) => item.file_id === evidenceId) || (evidenceId == null ? evidence[0] : null) || null;
  const runs = (runsState.data?.items || []).filter((run) => selected && run.evidence_id === selected.file_id);
  const run = runs.find((item) => item.run_id === runId) || runs[0] || null;
  const active = Boolean(run && ['pending', 'running'].includes(run.status));
  const detailState = usePolling(
    () => (run ? api.getInvestigationAnalysisDetail(investigationId, run.run_id, false) : Promise.resolve(null)),
    [investigationId, run?.run_id],
    active ? 5000 : 15000,
    Boolean(run),
  );
  const detail = detailState.data?.run_id && run && detailState.data.run_id !== run.run_id ? null : detailState.data;
  const stages = useMemo(() => buildStages({ evidence: selected, run, detail }), [selected, run, detail]);
  const ready = Boolean(evidenceState.data && runsState.data && (!run || detail));
  return { evidenceState, runsState, detailState, evidence, selected, runs, run, active, detail, stages, ready };
}
