import { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  LogIn,
  LogOut,
  Package,
  RefreshCw,
  Search,
} from 'lucide-react';
import { formatBytes, formatDateTime, formatNumber } from '../../lib/format';
import { clickable } from '../../lib/a11y';

export default function StreamReassemblyInspector({
  sessions = [],
  selectedSession,
  onSelectSession,
  onPivot,
  onNavigateTab,
}) {
  const [filterMode, setFilterMode] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');

  const active = selectedSession || sessions[0] || null;

  const filteredSessions = sessions.filter((s) => {
    if (filterMode === 'good' && (s.reassembly_quality == null || s.reassembly_quality < 0.7)) return false;
    if (filterMode === 'low' && (s.reassembly_quality ?? 1) >= 0.7) return false;
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const matchIp = (s.src_ip || '').toLowerCase().includes(q) || (s.dst_ip || '').toLowerCase().includes(q);
      const matchPort = String(s.src_port || '').includes(q) || String(s.dst_port || '').includes(q);
      const matchState = (s.state || '').toLowerCase().includes(q);
      if (!matchIp && !matchPort && !matchState) return false;
    }
    return true;
  });

  const percent = (value) => (value == null ? null : Math.round(value * 100));
  const qualityScore = percent(active?.reassembly_quality);
  const isLowQuality = qualityScore != null && qualityScore < 70;
  const issues = active
    ? [
        active.missing_bytes > 0 && `${formatBytes(active.missing_bytes)} missing in sequence gaps`,
        active.retransmit_bytes > 0 && `${formatBytes(active.retransmit_bytes)} retransmitted`,
        active.ooo_bytes > 0 && `${formatBytes(active.ooo_bytes)} arrived out of order`,
        active.payload_truncated && 'packets were truncated by the capture snaplen',
        active.is_midstream && 'capture started mid-connection',
      ].filter(Boolean)
    : [];
  const observedEvents = active
    ? [
        active.client_isn != null && { icon: LogIn, title: 'SYN', detail: `ISN ${active.client_isn}` },
        active.server_isn != null && { icon: RefreshCw, title: 'SYN/ACK', detail: `ISN ${active.server_isn}` },
        active.handshake_complete && { icon: CheckCircle2, title: 'Handshake', detail: 'SYN and SYN/ACK seen' },
        { icon: Package, title: 'Payload', detail: formatBytes(active.total_bytes || 0) },
        active.close_reason && { icon: LogOut, title: active.close_reason.toUpperCase(), detail: 'Close observed' },
      ].filter(Boolean)
    : [];

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 340px), 1fr))', gap: 16, alignItems: 'start', fontFamily: "'Space Grotesk', sans-serif" }}>
      {/* LEFT LIST PANE */}
      <div style={{ background: '#14171B', border: '1px solid #262B32', borderRadius: 8, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
        {/* Header & Controls */}
        <div style={{ padding: '12px 14px', borderBottom: '1px solid #262B32', background: '#101215', display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 13, fontWeight: 700, color: '#FFFFFF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              TCP Sessions
            </span>
            <span style={{ fontSize: 11, fontFamily: "'JetBrains Mono', monospace", color: '#8D9479', background: '#0D0E10', border: '1px solid #262B32', padding: '2px 6px', borderRadius: 4 }}>
              {sessions.length} total
            </span>
          </div>

          {/* Filter Chips */}
          <div style={{ display: 'flex', gap: 6, overflowX: 'auto', paddingBottom: 2 }}>
            <button
              type="button"
              onClick={() => setFilterMode('all')}
              style={{
                fontSize: 11,
                fontFamily: "'JetBrains Mono', monospace",
                padding: '3px 8px',
                borderRadius: 4,
                border: filterMode === 'all' ? '1px solid #C6FF00' : '1px solid #262B32',
                background: filterMode === 'all' ? '#1F2022' : 'transparent',
                color: filterMode === 'all' ? '#C6FF00' : '#8B93A0',
                cursor: 'pointer',
                whiteSpace: 'nowrap',
              }}
            >
              All ({sessions.length})
            </button>
            <button
              type="button"
              onClick={() => setFilterMode('good')}
              style={{
                fontSize: 11,
                fontFamily: "'JetBrains Mono', monospace",
                padding: '3px 8px',
                borderRadius: 4,
                border: filterMode === 'good' ? '1px solid #C6FF00' : '1px solid #262B32',
                background: filterMode === 'good' ? '#1F2022' : 'transparent',
                color: filterMode === 'good' ? '#C6FF00' : '#8B93A0',
                cursor: 'pointer',
                whiteSpace: 'nowrap',
              }}
            >
              Good quality
            </button>
            <button
              type="button"
              onClick={() => setFilterMode('low')}
              style={{
                fontSize: 11,
                fontFamily: "'JetBrains Mono', monospace",
                padding: '3px 8px',
                borderRadius: 4,
                border: filterMode === 'low' ? '1px solid #E5484D' : '1px solid #262B32',
                background: filterMode === 'low' ? 'rgba(229, 72, 77, 0.15)' : 'transparent',
                color: filterMode === 'low' ? '#FFB4AB' : '#8B93A0',
                cursor: 'pointer',
                whiteSpace: 'nowrap',
              }}
            >
              Low confidence
            </button>
          </div>

          {/* Search box */}
          <div style={{ position: 'relative' }}>
            <Search size={13} style={{ position: 'absolute', left: 8, top: 9, color: '#8D9479' }} />
            <input
              type="text"
              placeholder="Search session IP, port or state..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              style={{
                width: '100%',
                boxSizing: 'border-box',
                background: '#0D0E10',
                border: '1px solid #262B32',
                borderRadius: 4,
                padding: '6px 8px 6px 26px',
                color: '#FFFFFF',
                fontSize: 11,
                fontFamily: "'JetBrains Mono', monospace",
                outline: 'none',
              }}
            />
          </div>
        </div>

        {/* Sessions List */}
        <div style={{ display: 'flex', flexDirection: 'column', maxHeight: 600, overflowY: 'auto' }}>
          {filteredSessions.map((s) => {
            const isSelected = active?.id === s.id;
            const sQuality = percent(s.reassembly_quality);
            const sLow = sQuality != null && sQuality < 70;

            return (
              <div
                key={s.id}
                {...clickable(() => onSelectSession(s))}
                style={{
                  padding: '12px 14px',
                  borderBottom: '1px solid #1F2022',
                  borderLeft: isSelected ? '4px solid #C6FF00' : '4px solid transparent',
                  background: isSelected ? 'rgba(198, 255, 0, 0.05)' : 'transparent',
                  cursor: 'pointer',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 4,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: 12, fontWeight: 700, color: isSelected ? '#C6FF00' : '#FFFFFF', fontFamily: "'JetBrains Mono', monospace" }}>
                    {s.src_ip}:{s.src_port} → {s.dst_ip}:{s.dst_port}
                  </span>
                  <span style={{ fontSize: 11, color: '#8D9479', fontFamily: "'JetBrains Mono', monospace" }}>
                    #{s.id}
                  </span>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11, color: '#8B93A0', fontFamily: "'JetBrains Mono', monospace" }}>
                  <span>State: <strong style={{ color: '#FFFFFF' }}>{s.state}</strong></span>
                  <span>·</span>
                  <span>{formatBytes(s.total_bytes || 0)}</span>
                  <span>·</span>
                  <span>{s.duration_seconds != null ? `${s.duration_seconds.toFixed(1)}s` : '—'}</span>
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 4 }}>
                  <span style={{ fontSize: 11, padding: '2px 6px', borderRadius: 3, background: '#0D0E10', border: '1px solid #262B32', color: '#BFC7D5', fontFamily: "'JetBrains Mono', monospace" }}>
                    Confidence: {s.confidence || '—'}
                  </span>
                  <span style={{ fontSize: 11, padding: '2px 6px', borderRadius: 3, background: sLow ? 'rgba(229, 72, 77, 0.15)' : 'rgba(198, 255, 0, 0.1)', color: sLow ? '#FFB4AB' : '#C6FF00', fontFamily: "'JetBrains Mono', monospace", fontWeight: 600 }}>
                    Quality {sQuality != null ? `${sQuality}%` : '—'}
                  </span>
                </div>
              </div>
            );
          })}
          {filteredSessions.length === 0 && (
            <div style={{ padding: 14, fontSize: 12, color: '#8D9479' }}>
              {sessions.length ? 'No session matches this filter.' : 'No TCP sessions were reconstructed from this capture.'}
            </div>
          )}
        </div>
      </div>

      {/* RIGHT DETAIL PANEL */}
      {active ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Truncation warning if snaplen is 128 */}
          {active.snaplen <= 128 && (
            <div
              style={{
                padding: '10px 14px',
                borderRadius: 6,
                background: 'rgba(147, 0, 10, 0.15)',
                border: '1px solid rgba(229, 72, 77, 0.4)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <AlertTriangle size={16} style={{ color: '#E5484D' }} />
                <span style={{ fontSize: 12, color: '#FFB4AB', fontWeight: 600 }}>
                  Capture truncated (snaplen {active.snaplen}). Payload content is incomplete; reassembly confidence degraded.
                </span>
              </div>
              <span style={{ fontSize: 11, fontFamily: "'JetBrains Mono', monospace", color: '#E5484D', background: '#0D0E10', padding: '2px 6px', borderRadius: 4 }}>
                SNAPLEN {active.snaplen}B
              </span>
            </div>
          )}

          {/* Session Header Card */}
          <div style={{ background: '#14171B', border: '1px solid #262B32', borderRadius: 8, padding: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 10 }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span style={{ fontSize: 16, fontWeight: 700, color: '#FFFFFF', fontFamily: "'JetBrains Mono', monospace" }}>
                    <span
                      style={{ color: '#C6FF00', cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2 }}
                      {...clickable(() => onPivot?.(active.src_ip, 'IPv4'))}
                      title="Pivot in Forensic Drawer"
                    >
                      {active.src_ip}
                    </span>
                    :{active.src_port} →{' '}
                    <span
                      style={{ color: '#C6FF00', cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2 }}
                      {...clickable(() => onPivot?.(active.dst_ip, 'IPv4'))}
                      title="Pivot in Forensic Drawer"
                    >
                      {active.dst_ip}
                    </span>
                    :{active.dst_port}
                  </span>
                </div>
                <div style={{ display: 'flex', gap: 10, fontSize: 11, color: '#8D9479', fontFamily: "'JetBrains Mono', monospace", marginTop: 4 }}>
                  <span>Session #{active.id}</span>
                  <span>·</span>
                  <span>State: <strong style={{ color: '#FFFFFF' }}>{active.state}</strong></span>
                  <span>·</span>
                  <span>Confidence: <strong style={{ color: '#C6FF00' }}>{active.confidence || '—'}</strong></span>
                </div>
              </div>

              <button
                type="button"
                onClick={() => onPivot?.(active.src_ip, 'IPv4')}
                style={{
                  background: '#1F2022',
                  border: '1px solid #343537',
                  borderRadius: 4,
                  padding: '6px 12px',
                  color: '#C6FF00',
                  fontSize: 11,
                  fontWeight: 600,
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 6,
                }}
              >
                <span>Pivot Session</span>
                <ArrowRight size={12} />
              </button>
            </div>

            {/* Quality Score Bar */}
            <div style={{ background: '#0D0E10', border: '1px solid #262B32', borderRadius: 6, padding: 12, display: 'flex', alignItems: 'center', gap: 14 }}>
              <div style={{ textAlign: 'center', minWidth: 80, borderRight: '1px solid #1F2022', paddingRight: 14 }}>
                <div style={{ fontSize: 20, fontWeight: 800, color: isLowQuality ? '#E5484D' : '#C6FF00', fontFamily: "'JetBrains Mono', monospace" }}>
                  {qualityScore != null ? `${qualityScore}%` : '—'}
                </div>
                <div style={{ fontSize: 11, color: '#8D9479', textTransform: 'uppercase' }}>
                  {qualityScore == null ? 'Not measured' : isLowQuality ? 'Low Quality' : 'Good Quality'}
                </div>
              </div>
              <div style={{ fontSize: 12, color: '#BFC7D5', lineHeight: 1.4 }}>
                {issues.length ? `${issues.join('; ')}.` : 'No gaps, retransmissions or truncation recorded for this stream.'}
              </div>
            </div>
          </div>

          {/* Reassembly Summary Cards */}
          <div style={{ background: '#14171B', border: '1px solid #262B32', borderRadius: 8, padding: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 12, fontWeight: 700, color: '#FFFFFF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                Reassembly Summary
              </span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))', gap: 8, fontFamily: "'JetBrains Mono', monospace" }}>
              <div style={{ background: '#0D0E10', border: '1px solid #262B32', borderRadius: 6, padding: 10 }}>
                <div style={{ fontSize: 11, color: '#8D9479', textTransform: 'uppercase' }}>ISN Client</div>
                <div style={{ fontSize: 12, fontWeight: 700, color: '#FFFFFF', marginTop: 2 }}>{active.client_isn ?? 'not captured'}</div>
              </div>
              <div style={{ background: '#0D0E10', border: '1px solid #262B32', borderRadius: 6, padding: 10 }}>
                <div style={{ fontSize: 11, color: '#8D9479', textTransform: 'uppercase' }}>ISN Server</div>
                <div style={{ fontSize: 12, fontWeight: 700, color: '#FFFFFF', marginTop: 2 }}>{active.server_isn ?? 'not captured'}</div>
              </div>
              <div style={{ background: '#0D0E10', border: '1px solid #262B32', borderRadius: 6, padding: 10 }}>
                <div style={{ fontSize: 11, color: '#8D9479', textTransform: 'uppercase' }}>Reassembled</div>
                <div style={{ fontSize: 12, fontWeight: 700, color: '#C6FF00', marginTop: 2 }}>{formatBytes(active.reassembled_bytes ?? 0)}</div>
              </div>
              <div style={{ background: '#0D0E10', border: '1px solid #262B32', borderRadius: 6, padding: 10 }}>
                <div style={{ fontSize: 11, color: '#8D9479', textTransform: 'uppercase' }}>Gaps / Missing</div>
                <div style={{ fontSize: 12, fontWeight: 700, color: active.missing_bytes > 0 ? '#E5484D' : '#C6FF00', marginTop: 2 }}>
                  {formatBytes(active.missing_bytes ?? 0)}
                </div>
              </div>
            </div>
          </div>

          {/* Observed TCP events */}
          <div style={{ background: '#14171B', border: '1px solid #262B32', borderRadius: 8, padding: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: '#FFFFFF', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Observed TCP Events
            </span>
            <div style={{ background: '#0D0E10', border: '1px solid #262B32', borderRadius: 6, padding: '16px 12px', display: 'flex', alignItems: 'center', overflowX: 'auto', gap: 22 }}>
              {observedEvents.map(({ icon: Icon, title, detail }) => (
                <div key={title} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', minWidth: 90, textAlign: 'center', fontFamily: "'JetBrains Mono', monospace" }}>
                  <Icon size={16} style={{ color: '#C6FF00', marginBottom: 4 }} />
                  <span style={{ fontSize: 11, fontWeight: 700, color: '#FFFFFF' }}>{title}</span>
                  <span style={{ fontSize: 11, color: '#8D9479' }}>{detail}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <div style={{ padding: 40, textAlign: 'center', color: '#8D9479', fontFamily: "'JetBrains Mono', monospace" }}>
          Select a session from the left rail to inspect stream reassembly details.
        </div>
      )}
    </div>
  );
}
