import { usePipeline } from '../../hooks/usePipeline';
import { evidenceHash } from '../../lib/analysis';
import StageStepper from './StageStepper';

// The investigation's newest capture as a compact stepper; each step opens that stage in Network Evidence.
export default function PipelineLinks({ investigation, refreshMs }) {
  const p = usePipeline({ investigationId: investigation.id, refreshMs });
  const evidence = p.selected?.file_id ?? null;
  return (
    <section aria-label="Evidence pipeline" style={{ marginBottom: 12 }}>
      <div style={{ color: '#8B93A0', fontSize: 12, marginBottom: 4 }}>
        {p.evidence.length > 1 ? `Newest of ${p.evidence.length} captures. ` : ''}Select a stage to open it in Network Evidence.
      </div>
      <StageStepper compact stages={p.stages} hrefFor={(stage) => evidenceHash({ host: investigation.node_id, evidence, stage })} />
    </section>
  );
}
