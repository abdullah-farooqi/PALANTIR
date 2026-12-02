import { ArrowRight, ShieldAlert } from 'lucide-react';
import { Empty } from '../ui/ui';
import { clickable } from '../../lib/a11y';

export default function CveMatchesTab({ EMPTY_HINTS, collectionItems, detail, emptyCollection, hasMore, loadMore, loadingMore, onPivot }) {
  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
                  {/* Operational Disclaimer Banner */}
                  <div
                    style={{
                      padding: 12,
                      background: '#14171B',
                      border: '1px solid #262B32',
                      borderRadius: 6,
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      marginBottom: 14,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 12, color: '#E8EAED' }}>
                      <ShieldAlert size={18} style={{ color: '#E5484D', flexShrink: 0 }} />
                      <div>
                        <strong style={{ color: '#FFFFFF' }}>Passive signature detection.</strong> A match indicates traffic matches an exploit signature pattern; it does not confirm the target host was successfully compromised.
                      </div>
                    </div>
                    <span style={{ fontSize: 12, fontFamily: "'JetBrains Mono', monospace", color: '#8B93A0', background: '#0D0E10', border: '1px solid #262B32', padding: '2px 6px', borderRadius: 4 }}>
                      {detail?.engines?.ruleset || 'Built-in signatures'}
                    </span>
                  </div>
    
                  {/* Match Cards List */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                    {collectionItems.map((cve) => {
                      const isCrit = cve.severity === 'critical';
                      const scoreFormatted = cve.cvss_score != null ? Number(cve.cvss_score).toFixed(1) : '—';
                      const matched = cve.matched_data || {};
    
                      return (
                        <div
                          key={cve.id}
                          style={{
                            background: '#14171B',
                            border: isCrit ? '1px solid #E5484D' : '1px solid #F5A524',
                            borderRadius: 8,
                            padding: 16,
                            display: 'flex',
                            flexDirection: 'column',
                            gap: 12,
                          }}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
                              {/* CVSS Score Block */}
                              <div
                                style={{
                                  background: '#0D0E10',
                                  border: isCrit ? '1px solid rgba(229, 72, 77, 0.6)' : '1px solid rgba(245, 165, 36, 0.6)',
                                  borderRadius: 6,
                                  padding: '6px 12px',
                                  textAlign: 'center',
                                  minWidth: 54,
                                }}
                              >
                                <span style={{ fontSize: 12, color: '#8B93A0', display: 'block' }}>CVSS</span>
                                <span style={{ fontSize: 22, fontWeight: 600, color: isCrit ? '#E5484D' : '#F5A524', fontFamily: "'JetBrains Mono', monospace" }}>
                                  {scoreFormatted}
                                </span>
                              </div>
    
                              <div>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                  <span
                                    style={{ fontSize: 16, fontWeight: 600, color: '#FFFFFF', fontFamily: "'JetBrains Mono', monospace", cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2 }}
                                    {...clickable(() => onPivot?.(cve.cve_id, 'CVE'))}
                                    title="Correlate in Pivot Forensic Drawer"
                                  >
                                    {cve.cve_id}
                                  </span>
                                  <span style={{ padding: '2px 6px', borderRadius: 4, background: isCrit ? 'rgba(229, 72, 77, 0.2)' : 'rgba(245, 165, 36, 0.2)', color: isCrit ? '#FFA4A7' : '#F5A524', fontSize: 12, fontWeight: 600, }}>
                                    {cve.severity || 'unrated'}
                                  </span>
                                </div>
                                <div style={{ fontSize: 13, color: '#E8EAED', marginTop: 3 }}>
                                  {cve.description || matched.title || 'No description recorded'}
                                </div>
                              </div>
                            </div>
    
                            <span style={{ fontSize: 12, padding: '3px 8px', borderRadius: 4, background: '#0D0E10', border: '1px solid #343537', color: '#F5A524', fontFamily: "'JetBrains Mono', monospace" }}>
                              Confidence: {cve.confidence || '—'}
                            </span>
                          </div>
    
                          {/* Evidence Chips */}
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, fontSize: 12, fontFamily: "'JetBrains Mono', monospace" }}>
                            <span style={{ background: '#0D0E10', border: '1px solid #262B32', borderRadius: 4, padding: '3px 8px', color: '#8B93A0' }}>
                              Match Type: <strong style={{ color: '#FFFFFF' }}>{cve.match_type || '—'}</strong>
                            </span>
                            {matched.title && (
                              <span style={{ background: '#0D0E10', border: '1px solid #262B32', borderRadius: 4, padding: '3px 8px', color: '#8B93A0' }}>
                                Signature: <strong style={{ color: '#C6FF00' }}>{matched.title}</strong>
                              </span>
                            )}
                          </div>
                          {matched.matched_sample && (
                            <pre style={{ margin: 0, background: '#0D0E10', border: '1px solid #262B32', borderRadius: 4, padding: '6px 10px', fontSize: 12, color: '#FFA4A7', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                              {matched.matched_sample}
                            </pre>
                          )}
    
                          {/* Card Footer */}
                          <div style={{ borderTop: '1px solid #262B32', paddingTop: 10, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <span style={{ fontSize: 12, color: '#8B93A0', fontFamily: "'JetBrains Mono', monospace" }}>
                              {matched.location ? `Matched in ${matched.location}` : 'Match location not recorded'}
                            </span>
                            <button
                              type="button"
                              onClick={() => onPivot?.(cve.cve_id, 'CVE')}
                              style={{
                                background: '#1F2022',
                                border: '1px solid #343537',
                                borderRadius: 4,
                                padding: '4px 10px',
                                color: '#C6FF00',
                                fontSize: 12,
                                fontWeight: 600,
                                cursor: 'pointer',
                                display: 'flex',
                                alignItems: 'center',
                                gap: 4,
                              }}
                            >
                              <span>Correlate in Pivot Drawer</span>
                              <ArrowRight size={12} />
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                  {emptyCollection && <Empty>{EMPTY_HINTS.cve_matches}</Empty>}
    
                  {hasMore && (
                    <button className="analysis-load-more" type="button" onClick={loadMore} disabled={loadingMore}>
                      {loadingMore ? 'Loading…' : 'Load next page'}
                    </button>
                  )}
                </div>
  );
}
