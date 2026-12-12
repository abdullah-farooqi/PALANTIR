import { useEffect, useState } from 'react';
import { api } from '../../api';
import { asciiText, hexDump, streamSummary } from '../../lib/streamView';

const WHO = { client: 'Client sent', server: 'Server sent' };

/** What each side of one connection said, read back from the stored capture when asked. Shown as text, never interpreted. */
export default function StreamPanel({ investigationId, runId, session }) {
  const [view, setView] = useState(null);
  const [state, setState] = useState('idle'); // idle | loading | error
  const [error, setError] = useState('');
  const [mode, setMode] = useState('ascii');

  useEffect(() => { setView(null); setState('idle'); setError(''); }, [session?.id, runId]);

  async function load() {
    setState('loading'); setError('');
    try {
      setView(await api.getSessionStream(investigationId, runId, session.id));
      setState('idle');
    } catch (err) {
      setError(err.message || 'The stream could not be read.');
      setState('error');
    }
  }

  return (
    <section className="ev-card stream-panel" aria-label={`Stream of session ${session.id}`}>
      <header className="ev-card-head">
        <h3 className="ev-card-title">Stream</h3>
        <div className="ev-actions">
          {view && (
            <div role="group" aria-label="Stream display">
              {['ascii', 'hex'].map((key) => (
                <button key={key} type="button" className={`chip-btn ${mode === key ? 'on' : ''}`} aria-pressed={mode === key} onClick={() => setMode(key)}>{key === 'ascii' ? 'Text' : 'Hex'}</button>
              ))}
            </div>
          )}
          <button type="button" className="btn sm" onClick={load} disabled={state === 'loading'}>
            {state === 'loading' ? 'Reading the capture…' : view ? 'Read again' : 'Show what was sent'}
          </button>
        </div>
      </header>
      {!view && state !== 'error' && <p className="ev-dim">Reads this connection back out of the stored capture. Shown as text only; nothing in it is run or rendered.</p>}
      {state === 'error' && <p role="alert" className="ev-crit-text">{error}</p>}
      {view && (
        <>
          <p className="ev-dim" role="status">{streamSummary(view)}. In capture order, so reordered packets appear as they were seen.</p>
          {view.segments.map((segment, index) => (
            <div key={index} className={`stream-seg ${segment.direction}`}>
              <div className="stream-who">{WHO[segment.direction]} · {segment.size} B</div>
              <pre className="stream-body" tabIndex={0}>{mode === 'ascii' ? asciiText(segment.data_b64) : hexDump(segment.data_b64)}</pre>
            </div>
          ))}
        </>
      )}
    </section>
  );
}
