import { Filter, Search } from 'lucide-react';
import { formatBytes, formatNumber } from '../../lib/format';
import { formatSpan } from '../../lib/analysis';
import { Empty } from '../ui/ui';
import { rowKeys } from '../../lib/a11y';
import { stamp, formatFlags } from './analysisShared';

export default function FlowsTab({ EMPTY_HINTS, collectionItems, collectionState, detail, emptyCollection, filter, hasMore, loadMore, loadingMore, onPivot, searchText, selectedRecord, setFilter, setSearchText, setSelectedRecord, submitSearch }) {
  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
                  {/* Filter and Search Bar */}
                  <div className="analysis-filter-row">
                    <form className="analysis-search" onSubmit={submitSearch}>
                      <Search size={14} />
                      <input
                        aria-label="Search flows"
                        value={searchText}
                        onChange={(e) => setSearchText(e.target.value)}
                        placeholder="Search flow IP, port, protocol or Community ID…"
                      />
                      <button type="submit">Search</button>
                    </form>
    
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                      <button
                        type="button"
                        onClick={() => setFilter('')}
                        style={{
                          padding: '4px 8px',
                          borderRadius: 4,
                          border: !filter ? '1px solid #2196F3' : '1px solid #3C3C3C',
                          background: !filter ? '#212121' : 'transparent',
                          color: !filter ? '#2196F3' : '#B5B5B5',
                          fontSize: 12,
                          fontFamily: "'JetBrains Mono', monospace",
                          cursor: 'pointer',
                        }}
                      >
                        All protocols
                      </button>
                      <button
                        type="button"
                        onClick={() => setFilter('tcp')}
                        style={{
                          padding: '4px 8px',
                          borderRadius: 4,
                          border: filter === 'tcp' ? '1px solid #2196F3' : '1px solid #3C3C3C',
                          background: filter === 'tcp' ? '#212121' : 'transparent',
                          color: filter === 'tcp' ? '#2196F3' : '#B5B5B5',
                          fontSize: 12,
                          fontFamily: "'JetBrains Mono', monospace",
                          cursor: 'pointer',
                        }}
                      >
                        TCP ({detail?.metrics_summary?.flows?.tcp ?? 0})
                      </button>
                      <button
                        type="button"
                        onClick={() => setFilter('udp')}
                        style={{
                          padding: '4px 8px',
                          borderRadius: 4,
                          border: filter === 'udp' ? '1px solid #2196F3' : '1px solid #3C3C3C',
                          background: filter === 'udp' ? '#212121' : 'transparent',
                          color: filter === 'udp' ? '#2196F3' : '#B5B5B5',
                          fontSize: 12,
                          fontFamily: "'JetBrains Mono', monospace",
                          cursor: 'pointer',
                        }}
                      >
                        UDP ({detail?.metrics_summary?.flows?.udp ?? 0})
                      </button>
                    </div>
    
                    <span className="analysis-record-count">
                      {formatNumber(collectionState.data?.total_count, 0)} flows
                    </span>
                  </div>
    
                  {/* Flows Table */}
                  <div className="analysis-table-wrap">
                    <table className="analysis-table">
                      <thead>
                        <tr>
                          <th scope="col">Protocol</th>
                          <th scope="col">Client → Server</th>
                          <th scope="col">Packets (sent / received)</th>
                          <th scope="col">Bytes (sent / received)</th>
                          <th scope="col">TCP Flags</th>
                          <th scope="col">First Seen</th>
                          <th scope="col">Duration</th>
                        </tr>
                      </thead>
                      <tbody>
                        {collectionItems.map((row) => (
                          <tr
                            key={row.id}
                            className={selectedRecord?.id === row.id ? 'selected' : ''}
                            {...rowKeys(() => setSelectedRecord(row))}
                          >
                            <td>
                              <span style={{ padding: '2px 6px', borderRadius: 3, background: '#212121', border: '1px solid #3C3C3C', color: row.protocol?.toLowerCase() === 'tcp' ? '#2196F3' : '#FFFFFF', fontWeight: 600 }}>
                                {row.protocol?.toUpperCase()}
                              </span>
                            </td>
                            <td>
                              <span style={{ fontFamily: 'JetBrains Mono, monospace' }}>
                                <span
                                  style={{ color: '#FFFFFF', cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2 }}
                                  onClick={(e) => { e.stopPropagation(); onPivot?.(row.src_ip, 'IPv4'); }}
                                  title="Correlate in Pivot Forensic Drawer"
                                >
                                  {row.src_ip}
                                </span>
                                {row.src_port != null ? `:${row.src_port}` : ''}
                                <span style={{ color: '#B5B5B5', margin: '0 6px' }}>→</span>
                                <span
                                  style={{ color: '#FFFFFF', cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2 }}
                                  onClick={(e) => { e.stopPropagation(); onPivot?.(row.dst_ip, 'IPv4'); }}
                                  title="Correlate in Pivot Forensic Drawer"
                                >
                                  {row.dst_ip}
                                </span>
                                {row.dst_port != null ? `:${row.dst_port}` : ''}
                              </span>
                            </td>
                            <td>
                              <span style={{ color: '#FFFFFF' }}>→ {formatNumber(row.packet_count, 0)}</span>
                              <span style={{ color: '#B5B5B5', marginLeft: 6 }}>← {formatNumber(row.reverse_packet_count || 0, 0)}</span>
                            </td>
                            <td>
                              <span style={{ color: '#FFFFFF' }}>→ {formatBytes(row.byte_count)}</span>
                              <span style={{ color: '#B5B5B5', marginLeft: 6 }}>← {formatBytes(row.reverse_byte_count || 0)}</span>
                            </td>
                            <td>
                              <span style={{ color: '#B5B5B5', fontSize: 12 }}>
                                {formatFlags(row.flags)}
                              </span>
                            </td>
                            <td>{stamp(row.first_seen)}</td>
                            <td>{formatSpan(row.duration_seconds)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {emptyCollection && <Empty>{EMPTY_HINTS.flows}</Empty>}
    
                  {hasMore && (
                    <button className="analysis-load-more" type="button" onClick={loadMore} disabled={loadingMore}>
                      {loadingMore ? 'Loading…' : 'Load next page'}
                    </button>
                  )}
    
                  {selectedRecord && (
                    <div className="analysis-record-detail">
                      <div>
                        <strong>Flow Record #{selectedRecord.id}</strong>
                        <button type="button" onClick={() => setSelectedRecord(null)}>Close</button>
                      </div>
                      <div className="ev-actions">
                        {selectedRecord.community_id && <button type="button" className="btn sm" title={selectedRecord.community_id} onClick={() => navigator.clipboard?.writeText(selectedRecord.community_id)}>Copy Community ID</button>}
                        {selectedRecord.src_ip && <button type="button" className="btn sm" onClick={() => onPivot?.(selectedRecord.src_ip, 'IPv4')}>Pivot on {selectedRecord.src_ip}</button>}
                        {selectedRecord.dst_ip && <button type="button" className="btn sm" onClick={() => onPivot?.(selectedRecord.dst_ip, 'IPv4')}>Pivot on {selectedRecord.dst_ip}</button>}
                      </div>
                      <pre>{JSON.stringify(selectedRecord, null, 2)}</pre>
                    </div>
                  )}
                </div>
  );
}
