import { useState } from 'react';
import { Check, Copy } from 'lucide-react';

// Commands the person can copy and run. Shown only as suggestions: nothing is run for them.
export function CommandList({ items }) {
  const [copied, setCopied] = useState(null);
  const copy = async (command) => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(command);
      setTimeout(() => setCopied(null), 1500);
    } catch (err) {
      // clipboard blocked: the command is still on screen to select
    }
  };
  return (
    <ol className="err-steps">
      {items.map((item) => (
        <li key={item.cmd}>
          <div className="err-cmd">
            <code>{item.cmd}</code>
            <button type="button" className="btn sm" onClick={() => copy(item.cmd)} aria-label={`Copy ${item.cmd}`}>
              {copied === item.cmd ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />} {copied === item.cmd ? 'Copied' : 'Copy'}
            </button>
          </div>
          <p>{item.note}</p>
        </li>
      ))}
    </ol>
  );
}

// A whole-section failure: what happened, what to try, and a way to try again.
export default function ErrorPanel({ title, children, onRetry, commands, tone = 'bad' }) {
  return (
    <section role="alert" className={`ev-card err-panel ${tone}`}>
      <h3 className="err-title">{title}</h3>
      <div className="err-text">{children}</div>
      {commands && commands.length > 0 && <CommandList items={commands} />}
      {onRetry && <div className="err-actions"><button type="button" className="btn sm" onClick={onRetry}>Try again</button></div>}
    </section>
  );
}
