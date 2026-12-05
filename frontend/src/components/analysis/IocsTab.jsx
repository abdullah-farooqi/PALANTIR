import { Chips, Empty } from '../ui/ui';
import { rowKeys } from '../../lib/a11y';
import { stamp, defang } from './analysisShared';

const intelText = (match) => match?.description
  || (Array.isArray(match?.providers) ? match.providers.map((p) => p.provider).filter(Boolean).join(' & ') : '')
  || 'Threat list match';

export default function IocsTab({ EMPTY_HINTS, collectionItems, defangActive, detail, emptyCollection, filter, hasMore, loadMore, loadingMore, onPivot, selectedRecord, selectedRun, setDefangActive, setFilter, setSelectedRecord }) {
  const sums = detail?.metrics_summary?.iocs || {};
  const total = sums.total ?? selectedRun?.ioc_count ?? 0;
  const allowlisted = sums.allowlisted ?? 0;
  const threats = sums.threats ?? 0;

  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
      <p className="inv-summary">
        {total} indicators · <span className={threats ? 'is-bad' : ''}>{threats} matched a threat list</span> · {allowlisted} allowlisted.
        <span className="inv-dim"> Edit the allowlist in Settings; changes apply to later analyses.</span>
      </p>

      <div className="evt-toolbar">
        {/* The server filters on the allowlist flag only, so the choices say exactly that. */}
        <Chips
          value={filter}
          onChange={setFilter}
          options={[
            { value: '', label: `All (${total})` },
            { value: 'threats', label: `Not allowlisted (${Math.max(0, total - allowlisted)})` },
            { value: 'allowlisted', label: `Allowlisted (${allowlisted})` },
          ]}
        />
        <label className="ioc-defang">
          <input type="checkbox" checked={defangActive} onChange={(e) => setDefangActive(e.target.checked)} />
          Show in safe form (example[.]com)
        </label>
      </div>

      <div className="analysis-table-wrap">
        <table className="analysis-table">
          <thead>
            <tr>
              <th scope="col">Type</th>
              <th scope="col">Indicator</th>
              <th scope="col">Result</th>
              <th scope="col">Added</th>
            </tr>
          </thead>
          <tbody>
            {collectionItems.map((ioc) => {
              const isThreat = !ioc.is_allowlisted && ioc.threat_intel_match;
              return (
                <tr key={ioc.id} className={selectedRecord?.id === ioc.id ? 'selected' : ''} {...rowKeys(() => setSelectedRecord(ioc))}>
                  <td className="inv-dim">{ioc.ioc_type}</td>
                  <td>
                    <button type="button" className="inv-pivot cell-mono" title="Look this up across captures" onClick={(e) => { e.stopPropagation(); onPivot?.(ioc.ioc_value, ioc.ioc_type); }}>
                      {defangActive ? defang(ioc.ioc_value) : ioc.ioc_value}
                    </button>
                  </td>
                  <td>
                    {ioc.is_allowlisted
                      ? <span className="state-pill ok"><i aria-hidden="true" />Allowlisted</span>
                      : isThreat
                        ? <span className="state-pill bad"><i aria-hidden="true" />{intelText(ioc.threat_intel_match)}</span>
                        : <span className="state-pill neutral"><i aria-hidden="true" />No match</span>}
                  </td>
                  <td className="inv-dim">{stamp(ioc.created_at)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {emptyCollection && <Empty>{EMPTY_HINTS.iocs}</Empty>}

      {hasMore && (
        <button className="analysis-load-more" type="button" onClick={loadMore} disabled={loadingMore}>
          {loadingMore ? 'Loading…' : 'Load next page'}
        </button>
      )}

      {selectedRecord && (
        <div className="analysis-record-detail">
          <div>
            <strong>Indicator #{selectedRecord.id}</strong>
            <button type="button" onClick={() => setSelectedRecord(null)}>Close</button>
          </div>
          <pre>{JSON.stringify(selectedRecord, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}
