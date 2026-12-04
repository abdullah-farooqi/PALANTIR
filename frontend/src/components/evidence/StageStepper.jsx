import { Check, X } from 'lucide-react';
import { formatStepSeconds } from '../../lib/analysis';

function StageMark({ state, index }) {
  return (
    <span className={`pipe-mark ${state}`} aria-hidden="true">
      {state === 'done' ? <Check size={12} strokeWidth={2} /> : state === 'failed' ? <X size={12} strokeWidth={2} /> : state === 'active' ? <span className="pipe-spin" /> : index + 1}
    </span>
  );
}

const STATE_TEXT = { done: 'done', active: 'in progress', failed: 'failed', pending: 'not started' };

// Each stage is a link (hrefFor) or a button (onSelect); the current one is marked for screen readers too.
export default function StageStepper({ stages, current, onSelect, hrefFor, compact = false }) {
  return (
    <nav aria-label="Pipeline stages">
      <ol className={`pipe-stages stepper ${compact ? 'compact' : ''}`}>
        {stages.map((stage, index) => {
          const time = stage.state === 'done' ? (stage.seconds != null ? formatStepSeconds(stage.seconds) : 'done') : stage.state === 'pending' ? '' : STATE_TEXT[stage.state];
          const body = (
            <>
              <StageMark state={stage.state} index={index} />
              <span className="pipe-label">{stage.label}</span>
              {!compact && <span className="pipe-time">{time}</span>}
              <span className="sr-only">, {STATE_TEXT[stage.state]}</span>
            </>
          );
          const props = { className: 'pipe-step', 'aria-current': stage.key === current ? 'step' : undefined, title: `${stage.label}: ${STATE_TEXT[stage.state]}` };
          return (
            <li key={stage.key} className={`pipe-stage ${stage.state} ${stage.key === current ? 'current' : ''}`}>
              {hrefFor ? <a href={hrefFor(stage.key)} {...props}>{body}</a> : <button type="button" onClick={() => onSelect(stage.key)} {...props}>{body}</button>}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
