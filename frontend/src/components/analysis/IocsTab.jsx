import { Flag, Lock, ShieldCheck } from 'lucide-react';
import { Empty } from '../ui/ui';
import { clickable, rowKeys } from '../../lib/a11y';
import { stamp, defang } from './analysisShared';

export default function IocsTab({ EMPTY_HINTS, collectionItems, defangActive, detail, emptyCollection, filter, hasMore, loadMore, loadingMore, onPivot, selectedRecord, selectedRun, setDefangActive, setFilter, setSelectedRecord }) {
  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
                  {/* Summary Strip */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, padding: 12, background: '#14171B', border: '1px solid #262B32', borderRadius: 8, marginBottom: 12 }}>
                    <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                      <div style={{ background: '#0D0E10', border: '1px solid #343537', borderRadius: 6, padding: '4px 10px', display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span style={{ fontSize: 12, fontWeight: 600, color: '#FFFFFF' }}>{detail?.metrics_summary?.iocs?.total ?? selectedRun?.ioc_count ?? 0} IOCs</span>
                        <span style={{ fontSize: 12, color: '#8B93A0', }}>Detected</span>
                      </div>
                      {(detail?.metrics_summary?.iocs?.threats ?? 0) > 0 ? (
                        <div style={{ background: 'rgba(229, 72, 77, 0.2)', border: '1px solid rgba(229, 72, 77, 0.5)', borderRadius: 6, padding: '4px 10px', display: 'flex', alignItems: 'center', gap: 6, color: '#FFA4A7' }}>
                          <Flag size={12} style={{ color: '#E5484D' }} />
                          <span style={{ fontSize: 12, fontWeight: 600 }}>{detail.metrics_summary.iocs.threats} threat{detail.metrics_summary.iocs.threats === 1 ? '' : 's'}</span>
                        </div>
                      ) : (
                        <div title="No indicator matched a threat list" style={{ background: 'rgba(76, 195, 138, 0.1)', border: '1px solid rgba(76, 195, 138, 0.4)', borderRadius: 6, padding: '4px 10px', display: 'flex', alignItems: 'center', gap: 6, color: '#4CC38A' }}>
                          <ShieldCheck size={12} aria-hidden="true" />
                          <span style={{ fontSize: 12, fontWeight: 600 }}>No threats found</span>
                        </div>
                      )}
                      <div style={{ background: '#0D0E10', border: '1px solid #343537', borderRadius: 6, padding: '4px 10px', display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span style={{ fontSize: 12, fontWeight: 600, color: '#C6FF00' }}>{detail?.metrics_summary?.iocs?.allowlisted ?? 0} allowlisted</span>
                        <span style={{ fontSize: 12, color: '#8B93A0', }}>Suppressed</span>
                      </div>
                    </div>
    
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, color: '#8B93A0', fontFamily: "'JetBrains Mono', monospace" }}>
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
                          border: filter === 'threats' ? '1px solid #E5484D' : '1px solid #343537',
                          background: filter === 'threats' ? 'rgba(229, 72, 77, 0.15)' : 'transparent',
                          color: filter === 'threats' ? '#FFA4A7' : '#8B93A0',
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
                          border: filter === 'allowlisted' ? '1px solid #C6FF00' : '1px solid #343537',
                          background: filter === 'allowlisted' ? '#1F2022' : 'transparent',
                          color: filter === 'allowlisted' ? '#C6FF00' : '#8B93A0',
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
                          border: !filter ? '1px solid #C6FF00' : '1px solid #343537',
                          background: !filter ? '#1F2022' : 'transparent',
                          color: !filter ? '#C6FF00' : '#8B93A0',
                          fontSize: 12,
                          fontWeight: 600,
                          cursor: 'pointer',
                        }}
                      >
                        All ({detail?.metrics_summary?.iocs?.total ?? selectedRun?.ioc_count ?? 0})
                      </button>
                    </div>
    
                    <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: '#E8EAED', cursor: 'pointer', fontFamily: "'JetBrains Mono', monospace" }}>
                      <input
                        type="checkbox"
                        checked={defangActive}
                        onChange={(e) => setDefangActive(e.target.checked)}
                        style={{ accentColor: '#C6FF00' }}
                      />
                      <span>Defanged display (<span style={{ color: '#C6FF00' }}>[.]</span>)</span>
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
                                <span style={{ padding: '2px 6px', borderRadius: 3, background: '#1F2022', border: '1px solid #343537', color: '#8B93A0', fontSize: 12, }}>
                                  {ioc.ioc_type}
                                </span>
                              </td>
                              <td>
                                <span
                                  style={{ color: '#C6FF00', fontFamily: 'JetBrains Mono, monospace', fontWeight: 600, cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2 }}
                                  {...clickable((e) => { e.stopPropagation(); onPivot?.(ioc.ioc_value, ioc.ioc_type); })}
                                  title="Pivot in Forensic Drawer"
                                >
                                  {displayVal}
                                </span>
                              </td>
                              <td>
                                <span style={{ padding: '2px 6px', borderRadius: 3, background: ioc.is_allowlisted ? 'rgba(198, 255, 0, 0.1)' : 'rgba(229, 72, 77, 0.2)', color: ioc.is_allowlisted ? '#C6FF00' : '#FFA4A7', fontSize: 12, fontWeight: 600 }}>
                                  {ioc.is_allowlisted ? 'ALLOWLISTED' : (isThreat ? 'INTEL MATCH' : 'OPEN')}
                                </span>
                              </td>
                              <td>
                                <span style={{ color: isThreat ? '#FFA4A7' : '#8B93A0' }}>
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
                                  style={{ background: 'transparent', border: 0, color: '#C6FF00', fontSize: 12, cursor: 'pointer', textDecoration: 'underline' }}
                                >
                                  Pivot
                                </button>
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
                </div>
  );
}
