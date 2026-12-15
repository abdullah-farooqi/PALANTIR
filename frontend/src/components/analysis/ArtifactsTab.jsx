import { formatBytes } from '../../lib/format';
import { artifactEmptyHint, artifactLabel, artifactStatus } from '../../lib/analysis';
import { Badge, Empty } from '../ui/ui';
import { rowKeys } from '../../lib/a11y';
import { ARTIFACT_GROUPS } from '../../lib/evidenceTabs';
import { defang, ARTIFACT_STATUS_COLORS } from './analysisShared';

export default function ArtifactsTab({ group = 'artifacts', EMPTY_HINTS, collectionItems, defangActive, emptyCollection, filter, hasMore, loadMore, loadingMore, onPin, onPivot, selectedRecord, setDefangActive, setFilter, setQuarantineModalArtifact, setSelectedRecord }) {
  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
                  {/* Segmented Protocol Bar & Defang Controls */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12, padding: '8px 12px', background: '#212121', border: '1px solid #3C3C3C', borderRadius: 6 }}>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      {(ARTIFACT_GROUPS[group] || ARTIFACT_GROUPS.artifacts).chips.map((protoItem) => {
                        const isActive = filter === protoItem.key;
                        return (
                          <button
                            key={protoItem.key}
                            type="button"
                            onClick={() => setFilter(protoItem.key)}
                            style={{
                              padding: '4px 10px',
                              borderRadius: 4,
                              border: isActive ? '1px solid #2196F3' : '1px solid #3C3C3C',
                              background: isActive ? '#212121' : 'transparent',
                              color: isActive ? '#2196F3' : '#B5B5B5',
                              fontSize: 12,
                              fontWeight: 600,
                              cursor: 'pointer',
                            }}
                          >
                            {protoItem.label}
                          </button>
                        );
                      })}
                    </div>
    
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: '#FFFFFF', cursor: 'pointer', fontFamily: "'JetBrains Mono', monospace" }}>
                        <input
                          type="checkbox"
                          checked={defangActive}
                          onChange={(e) => setDefangActive(e.target.checked)}
                          style={{ accentColor: '#2196F3' }}
                        />
                        <span>Defanged display (<span style={{ color: '#2196F3' }}>hxxp://</span> / <span style={{ color: '#2196F3' }}>[.]</span>)</span>
                      </label>
                    </div>
                  </div>
    
                  {/* Artifacts Table */}
                  <div className="analysis-table-wrap">
                    <table className="analysis-table">
                      <thead>
                        <tr>
                          <th scope="col">Type</th>
                          <th scope="col">File / Request / Name</th>
                          <th scope="col">MIME (detected / declared)</th>
                          <th scope="col">Size</th>
                          <th scope="col">SHA-256</th>
                          <th scope="col">Stream / Flow</th>
                          <th scope="col">Status</th>
                          <th scope="col" style={{ textAlign: 'right' }}>Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {collectionItems.map((art) => {
                          const isFile = art.artifact_type === 'http_file';
                          const rawName = artifactLabel(art);
                          const state = artifactStatus(art);
    
                          return (
                            <tr
                              key={art.id}
                              className={selectedRecord?.id === art.id ? 'selected' : ''}
                              {...rowKeys(() => setSelectedRecord(art))}
                            >
                              <td>
                                <button
                                  type="button"
                                  aria-label={`Show details of artifact ${art.id}`}
                                  style={{
                                    padding: '2px 6px',
                                    borderRadius: 3,
                                    background: isFile ? '#212121' : '#212121',
                                    border: isFile ? '1px solid #2196F3' : '1px solid #3C3C3C',
                                    color: isFile ? '#2196F3' : '#FFFFFF',
                                    fontSize: 12,
                                    fontWeight: isFile ? 700 : 500,
                                    cursor: 'pointer',
                                  }}
                                >
                                  {art.artifact_type?.replaceAll('_', ' ')}
                                </button>
                              </td>
                              <td style={{ maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={rawName}>
                                <span style={{ color: isFile ? '#2196F3' : '#FFFFFF', fontWeight: isFile ? 600 : 400 }}>{defangActive && !isFile ? defang(rawName) : rawName}</span>
                                {art.metadata?.direction === 'upload' && <span style={{ color: '#B5B5B5', fontSize: 12, marginLeft: 6 }}>uploaded</span>}
                                {(art.yara_rules || []).length > 0 && <Badge tone="red" title="Matched a YARA rule you loaded">YARA: {art.yara_rules.join(', ')}</Badge>}
                              </td>
                              <td>
                                <div>{art.detected_type || '—'}</div>
                                <div style={{ color: '#B5B5B5', fontSize: 12 }}>{art.content_type || 'not declared'}</div>
                              </td>
                              <td style={{ color: '#FFFFFF', fontWeight: 600 }}>{formatBytes(art.size_bytes)}</td>
                              <td>
                                {art.sha256 ? (
                                  <button
                                    type="button"
                                    style={{ background: 'transparent', border: 0, padding: 0, color: '#FFFFFF', cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2, font: 'inherit' }}
                                    onClick={(e) => { e.stopPropagation(); onPivot?.(art.sha256, 'SHA256'); }}
                                    title={art.sha256}
                                  >
                                    {art.sha256.slice(0, 14)}…
                                  </button>
                                ) : '—'}
                              </td>
                              <td style={{ whiteSpace: 'nowrap' }}>
                                {art.session_id ? `stream #${art.session_id}` : 'no TCP stream'}
                                <div style={{ color: '#B5B5B5', fontSize: 12 }}>{art.flow_id ? `flow #${art.flow_id}` : '—'}</div>
                              </td>
                              <td>
                                <span style={{ color: ARTIFACT_STATUS_COLORS[state], fontSize: 12, fontWeight: 600, }} title={art.extraction_error || undefined}>
                                  {state}
                                </span>
                              </td>
                              <td style={{ textAlign: 'right' }}>
                                {art.has_file ? (
                                  <button
                                    type="button"
                                    aria-label={`Download ${rawName}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setQuarantineModalArtifact(art);
                                    }}
                                    style={{
                                      background: 'rgba(33, 150, 243, 0.1)',
                                      border: '1px solid #2196F3',
                                      color: '#2196F3',
                                      padding: '3px 8px',
                                      borderRadius: 4,
                                      fontSize: 12,
                                      fontWeight: 600,
                                      cursor: 'pointer',
                                    }}
                                  >
                                    Download
                                  </button>
                                ) : (
                                  <span style={{ color: '#B5B5B5', fontSize: 12 }}>no file</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  {emptyCollection && <Empty>{artifactEmptyHint(filter, EMPTY_HINTS.artifacts)}</Empty>}
    
                  {hasMore && (
                    <button className="analysis-load-more" type="button" onClick={loadMore} disabled={loadingMore}>
                      {loadingMore ? 'Loading…' : 'Load next page'}
                    </button>
                  )}
    
                  {selectedRecord && (
                    <div className="analysis-record-detail">
                      <div>
                        <strong>Artifact #{selectedRecord.id}</strong>
                        <button type="button" onClick={() => setSelectedRecord(null)}>Close</button>
                      </div>
                      {onPin && <div className="ev-actions"><button type="button" className="btn sm primary" onClick={() => onPin('artifact', selectedRecord)}>Pin to case</button></div>}
                      <pre>{JSON.stringify(selectedRecord, null, 2)}</pre>
                    </div>
                  )}
                </div>
  );
}
