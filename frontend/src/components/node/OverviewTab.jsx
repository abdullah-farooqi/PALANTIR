import { Empty, ErrorLine } from '../ui/ui';
import NodeHeaderNav from '../layout/NodeHeaderNav';
import { CpuBox } from './overview/CpuBox';
import { DisksBox } from './overview/DisksBox';
import { MemBox } from './overview/MemBox';
import { NetBox } from './overview/NetBox';
import { ProcBox } from './overview/ProcBox';

export default function OverviewTab({ node, state, range, setRange, onBack, onChangeView, onToast, onRefresh }) {
  const data = state.data;
  if (state.loading && !data) return <Empty><span className="spinner" /> loading telemetry…</Empty>;
  if (!data) return <ErrorLine>{state.error || 'No data'}</ErrorLine>;
  return (
    <>
      <NodeHeaderNav
        node={node}
        currentView="overview"
        onViewChange={onChangeView}
        onBack={onBack}
      />
      {state.error && <ErrorLine warn>refresh failed: {state.error}</ErrorLine>}
      <div className="grid-overview" style={{ marginTop: 6 }}>
        <div className="a-cpu"><CpuBox data={data} range={range} setRange={setRange} /></div>
        <div className="a-mem">
          <div className="two-col" style={{ gap: 14 }}>
            <MemBox data={data} />
            <DisksBox data={data} nodeId={node?.id} />
          </div>
        </div>
        <div className="a-net"><NetBox data={data} /></div>
        <ProcBox data={data} nodeId={node?.id} onToast={onToast} onRefresh={onRefresh} updatedAt={state.updatedAt} />
      </div>
    </>
  );
}
