import { useState } from 'react';
import { Flag, Lock, ShieldCheck } from 'lucide-react';
import { api } from '../../api';
import { allowlistRequest } from '../../lib/analysis';
import { CAN_WRITE } from '../../lib/role';
import ConfirmDialog from '../ui/ConfirmDialog';
import { Empty } from '../ui/ui';
import { rowKeys } from '../../lib/a11y';
import { stamp, defang } from './analysisShared';

export default function IocsTab({ EMPTY_HINTS, collectionItems, defangActive, detail, emptyCollection, filter, hasMore, loadMore, loadingMore, onPivot, selectedRecord, selectedRun, setDefangActive, setFilter, setSelectedRecord }) {
  const [toAllow, setToAllow] = useState(null);
  const [busy, setBusy] = useState(false);
  const [allowError, setAllowError] = useState('');
  async function confirmAllow() {
    const request = allowlistRequest(toAllow);
    if (!request) return;
    setBusy(true); setAllowError('');
    try {
      await api.addIocAllowlist(request.pattern, request.iocType, `Allowed from analysis ${selectedRun?.run_id?.slice(0, 8) || ''}`.trim());
      setToAllow(null);
    } catch (error) {
      setAllowError(error.message || 'The allowlist did not accept this indicator.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
                  {/* Summary Strip */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, padding: 12, background: '#212121', border: '1px solid #3C3C3C', borderRadius: 8, marginBottom: 12 }}>
                    <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                      <div style={{ background: '#12110D', border: '1px solid #3C3C3C', borderRadius: 6, padding: '4px 10px', display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span style={{ fontSize: 12, fontWeight: 600, color: '#FFFFFF' }}>{detail?.metrics_summary?.iocs?.total ?? selectedRun?.ioc_count ?? 0} IOCs</span>
                        <span style={{ fontSize: 12, color: '#B5B5B5', }}>Detected</span>
                      </div>
                      {(detail?.metrics_summary?.iocs?.threats ?? 0) > 0 ? (
                        <div style={{ background: 'rgba(255, 82, 82, 0.2)', border: '1px solid rgba(255, 82, 82, 0.5)', borderRadius: 6, padding: '4px 10px', display: 'flex', alignItems: 'center', gap: 6, color: '#FF8A80' }}>
                          <Flag size={12} style={{ color: '#FF5252' }} />
                          <span style={{ fontSize: 12, fontWeight: 600 }}>{detail.metrics_summary.iocs.threats} threat{detail.metrics_summary.iocs.threats === 1 ? '' : 's'}</span>
                        </div>
                      ) : (
                        <div title="No indicator matched a threat list" style={{ background: 'rgba(76, 175, 80, 0.1)', border: '1px solid rgba(76, 175, 80, 0.4)', borderRadius: 6, padding: '4px 10px', display: 'flex', alignItems: 'center', gap: 6, color: '#4CAF50' }}>
                          <ShieldCheck size={12} aria-hidden="true" />
                          <span style={{ fontSize: 12, fontWeight: 600 }}>No threats found</span>
                        </div>
                      )}
                      <div style={{ background: '#12110D', border: '1px solid #3C3C3C', borderRadius: 6, padding: '4px 10px', display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span style={{ fontSize: 12, fontWeight: 600, color: '#2196F3' }}>{detail?.metrics_summary?.iocs?.allowlisted ?? 0} allowlisted</span>
                        <span style={{ fontSize: 12, color: '#B5B5B5', }}>Suppressed</span>
                      </div>
                    </div>
    
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, color: '#B5B5B5', fontFamily: "'JetBrains Mono', monospace" }}>
                      <Lock size={13} />
                      <span>Manage the allowlist in Settings (Alt+8). Changes apply to later analyses.</span>
                    </div>
                  </div>
    
                  {/* Filters & Defanged toggle */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        onClick={() => setFilter('threats')}
                        style={{
                          padding: '4px 10px',
                          borderRadius: 4,
                          border: filter === 'threats' ? '1px solid #FF5252' : '1px solid #3C3C3C',
                          background: filter === 'threats' ? 'rgba(255, 82, 82, 0.15)' : 'transparent',
                          color: filter === 'threats' ? '#FF8A80' : '#B5B5B5',
                          fontSize: 12,
                          fontWeight: 600,
                          cursor: 'pointer',
                        }}
                      >
                        Threats ({detail?.metrics_summary?.iocs?.threats ?? 0})
                      </button>
                      <button
                        type="button"
                        onClick={() => setFilter('allowlisted')}
                        style={{
                          padding: '4px 10px',
                          borderRadius: 4,
                          border: filter === 'allowlisted' ? '1px solid #2196F3' : '1px solid #3C3C3C',
                          background: filter === 'allowlisted' ? '#212121' : 'transparent',
                          color: filter === 'allowlisted' ? '#2196F3' : '#B5B5B5',
                          fontSize: 12,
                          fontWeight: 600,
                          cursor: 'pointer',
                        }}
                      >
                        Allowlisted ({detail?.metrics_summary?.iocs?.allowlisted ?? 0})
                      </button>
                      <button
                        type="button"
                        onClick={() => setFilter('')}
                        style={{
                          padding: '4px 10px',
                          borderRadius: 4,
                          border: !filter ? '1px solid #2196F3' : '1px solid #3C3C3C',
                          background: !filter ? '#212121' : 'transparent',
                          color: !filter ? '#2196F3' : '#B5B5B5',
                          fontSize: 12,
                          fontWeight: 600,
                          cursor: 'pointer',
                        }}
                      >
                        All ({detail?.metrics_summary?.iocs?.total ?? selectedRun?.ioc_count ?? 0})
                      </button>
                    </div>
    
                    <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: '#FFFFFF', cursor: 'pointer', fontFamily: "'JetBrains Mono', monospace" }}>
                      <input
                        type="checkbox"
                        checked={defangActive}
                        onChange={(e) => setDefangActive(e.target.checked)}
                        style={{ accentColor: '#2196F3' }}
                      />
                      <span>Defanged display (<span style={{ color: '#2196F3' }}>[.]</span>)</span>
                    </label>
                  </div>
    
                  {/* IOCs Table */}
                  <div className="analysis-table-wrap">
                    <table className="analysis-table">
                      <thead>
                        <tr>
                          <th scope="col">Type</th>
                          <th scope="col">Indicator (Defanged)</th>
                          <th scope="col">Status</th>
                          <th scope="col">Threat Intel Match</th>
                          <th scope="col">Added</th>
                          <th scope="col" style={{ textAlign: 'right' }}>Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {collectionItems.map((ioc) => {
                          const displayVal = defangActive ? defang(ioc.ioc_value) : ioc.ioc_value;
                          const isThreat = !ioc.is_allowlisted && ioc.threat_intel_match;
    
                          return (
                            <tr
                              key={ioc.id}
                              className={selectedRecord?.id === ioc.id ? 'selected' : ''}
                              {...rowKeys(() => setSelectedRecord(ioc))}
                            >
                              <td>
                                <span style={{ padding: '2px 6px', borderRadius: 3, background: '#212121', border: '1px solid #3C3C3C', color: '#B5B5B5', fontSize: 12, }}>
                                  {ioc.ioc_type}
                                </span>
                              </td>
                              <td>
                                <span
                                  style={{ color: '#FFFFFF', fontFamily: 'JetBrains Mono, monospace', fontWeight: 600, cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2 }}
                                  onClick={(e) => { e.stopPropagation(); onPivot?.(ioc.ioc_value, ioc.ioc_type); }}
                                  title="Pivot in Forensic Drawer"
                                >
                                  {displayVal}
                                </span>
                              </td>
                              <td>
                                <span style={{ padding: '2px 6px', borderRadius: 3, background: ioc.is_allowlisted ? 'rgba(33, 150, 243, 0.1)' : 'rgba(255, 82, 82, 0.2)', color: ioc.is_allowlisted ? '#2196F3' : '#FF8A80', fontSize: 12, fontWeight: 600 }}>
                                  {ioc.is_allowlisted ? 'ALLOWLISTED' : (isThreat ? 'THREAT-LIST MATCH' : 'NOT ON A THREAT LIST')}
                                </span>
                              </td>
                              <td>
                                <span style={{ color: isThreat ? '#FF8A80' : '#B5B5B5' }}>
                                  {isThreat
                                    ? (ioc.threat_intel_match?.description
                                      || (Array.isArray(ioc.threat_intel_match?.providers)
                                        ? ioc.threat_intel_match.providers.map((p) => p.provider).filter(Boolean).join(' & ')
                                        : 'Threat intel match'))
                                    : 'No intel match recorded'}
                                </span>
                              </td>
                              <td>{stamp(ioc.created_at)}</td>
                              <td style={{ textAlign: 'right' }}>
                                <button
                                  type="button"
                                  onClick={(e) => { e.stopPropagation(); onPivot?.(ioc.ioc_value, ioc.ioc_type); }}
                                  style={{ background: 'transparent', border: 0, color: '#FFFFFF', fontSize: 12, cursor: 'pointer', textDecoration: 'underline' }}
                                >
                                  Pivot
                                </button>
                                {CAN_WRITE && allowlistRequest(ioc) && (
                                  <button
                                    type="button"
                                    onClick={(e) => { e.stopPropagation(); setAllowError(''); setToAllow(ioc); }}
                                    style={{ marginLeft: 10, background: 'transparent', border: 0, color: '#FFFFFF', fontSize: 12, cursor: 'pointer', textDecoration: 'underline' }}
                                    aria-label={`Allowlist ${ioc.ioc_value}`}
                                  >
                                    Allowlist
                                  </button>
                                )}
                              </td>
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
                  {toAllow && (
                    <ConfirmDialog
                      title="Allowlist this indicator?" danger={false} confirmLabel="Add to allowlist" busyLabel="Adding…" busy={busy}
                      facts={[['Type', toAllow.ioc_type], ['Indicator', toAllow.ioc_value]]}
                      onConfirm={confirmAllow} onClose={() => setToAllow(null)}
                    >
                      <p>Later analyses will stop flagging this indicator, on every host. This analysis keeps its findings; re-run it to apply the change. You can remove the entry in Settings.</p>
                      {allowError && <p role="alert" className="ev-crit-text">{allowError}</p>}
                    </ConfirmDialog>
                  )}
                </div>
  );
}
