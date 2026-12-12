import { useState } from 'react';
import { formatBytes } from '../../lib/format';

const SHOWN = 8;

function Risk({ row }) {
  if (row.risk == null) return <span className="ev-dim">{row.runStatus ? row.runStatus.replaceAll('_', ' ') : 'not analysed'}</span>;
  return <span className={`snap-risk ${row.severity}`}><strong>{row.risk}</strong> {row.severity}</span>;
}

/** Every snapshot of the host as one row, worst risk first, so the one that matters is found without opening a menu. */
export default function SnapshotList({ rows, selectedRunId, onSelect }) {
  const [all, setAll] = useState(false);
  if (!rows.length) return null;
  const shown = all ? rows : rows.slice(0, SHOWN);
  return (
    <section className="ev-card" aria-labelledby="ev-snaps-title">
      <header className="ev-card-head">
        <h3 id="ev-snaps-title" className="ev-card-title">All snapshots <span className="ev-dim">({rows.length}, worst risk first)</span></h3>
      </header>
      <div className="ev-table-wrap">
        <table className="ev-table snap-table">
          <thead>
            <tr><th scope="col">Snapshot</th><th scope="col">Taken for</th><th scope="col">Files</th><th scope="col">Size</th><th scope="col">Risk</th><th scope="col">Status</th></tr>
          </thead>
          <tbody>
            {shown.map((row) => {
              const current = row.runId != null && row.runId === selectedRunId;
              return (
                <tr key={row.key} className={current ? 'sel' : ''}>
                  <td>
                    {row.runId
                      ? <button type="button" className="link-btn" aria-current={current ? 'true' : undefined} onClick={() => onSelect(row.runId)}>{row.title}</button>
                      : <span>{row.title}</span>}
                  </td>
                  <td>{row.origin}</td>
                  <td className="ev-mono">{row.files}</td>
                  <td className="ev-mono">{row.size == null ? '—' : formatBytes(row.size)}</td>
                  <td><Risk row={row} /></td>
                  <td>{row.state}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {rows.length > SHOWN && (
        <p className="ev-note"><button type="button" className="link-btn" aria-expanded={all} onClick={() => setAll((value) => !value)}>{all ? `Show the worst ${SHOWN} only` : `Show all ${rows.length} snapshots`}</button></p>
      )}
    </section>
  );
}
