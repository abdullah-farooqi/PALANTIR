import { describeTrigger } from '../../lib/events';
import { formatDateTime } from '../../lib/format';
import InvestigationTimeline from '../analysis/InvestigationTimeline';
import { Facts } from './Facts';

export default function TriggerStage({ investigation }) {
  return (
    <>
      <Facts items={[
        ['Opened by', describeTrigger(investigation)],
        ['Host', investigation.node_hostname || `Node #${investigation.node_id}`],
        ['Queued at', formatDateTime(investigation.queued_at)],
        ['Telemetry summary job', investigation.status],
      ]} />
      <InvestigationTimeline investigation={investigation} />
    </>
  );
}
