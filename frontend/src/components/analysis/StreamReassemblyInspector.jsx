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
import StreamPanel from './StreamPanel';

export default function StreamReassemblyInspector({
  investigationId,
  runId,
  sessions = [],
  selectedSession,
  onSelectSession,
  onPivot,
  onNavigateTab,
  total,
  filter = '',
  setFilter,
  searchText = '',
  setSearchText,
  submitSearch,
  searching = false,
  hasMore = false,
  loadMore,
  loadingMore = false,
}) {
  // A capture can hold tens of thousands of sessions: filters and search run on the server, rows load a page at a time.
  const active = selectedSession || sessions[0] || null;
  const narrowed = Boolean(filter || searching);
  const chip = (value, label, tone = '#2196F3') => {
    const on = filter === value;
    return (
      <button
        type="button"
        aria-pressed={on}
        onClick={() => setFilter(value)}
        style={{ fontSize: 12, fontFamily: "'JetBrains Mono', monospace", padding: '3px 8px', borderRadius: 4, border: `1px solid ${on ? tone : '#3C3C3C'}`, background: on ? '#212121' : 'transparent', color: on ? tone : '#B5B5B5', cursor: 'pointer', whiteSpace: 'nowrap' }}
      >
        {label}
      </button>
    );
  };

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
      <div style={{ background: '#212121', border: '1px solid #3C3C3C', borderRadius: 8, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
        {/* Header & Controls */}
        <div style={{ padding: '12px 14px', borderBottom: '1px solid #3C3C3C', background: '#12110D', display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 13, fontWeight: 600, color: '#FFFFFF', }}>
              TCP Sessions
            </span>
            <span style={{ fontSize: 12, fontFamily: "'JetBrains Mono', monospace", color: '#B5B5B5', background: '#12110D', border: '1px solid #3C3C3C', padding: '2px 6px', borderRadius: 4 }}>
              {narrowed ? `${formatNumber(sessions.length, 0)}${hasMore ? '+' : ''} match` : total != null ? `${formatNumber(sessions.length, 0)} of ${formatNumber(total, 0)} loaded` : `${formatNumber(sessions.length, 0)} loaded`}
            </span>
          </div>

          <div style={{ display: 'flex', gap: 6, overflowX: 'auto', paddingBottom: 2 }} role="group" aria-label="Filter sessions by confidence">
            {chip('', 'All')}
            {chip('confidence:high', 'High confidence')}
            {chip('confidence:low', 'Low confidence', '#FF5252')}
          </div>

          {/* Search box */}
          <form role="search" onSubmit={submitSearch} style={{ position: 'relative' }}>
            <Search size={13} style={{ position: 'absolute', left: 8, top: 9, color: '#B5B5B5' }} />
            <input
              type="search"
              aria-label="Search sessions by IP, port, state or confidence (press Enter)"
              placeholder="Search IP, port or state, then press Enter"
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              style={{
                width: '100%',
                boxSizing: 'border-box',
                background: '#12110D',
                border: '1px solid #3C3C3C',
                borderRadius: 4,
                padding: '6px 8px 6px 26px',
                color: '#FFFFFF',
                fontSize: 12,
                fontFamily: "'JetBrains Mono', monospace",
                outline: 'none',
              }}
            />
          </form>
        </div>

        {/* Sessions List */}
        <div style={{ display: 'flex', flexDirection: 'column', maxHeight: 600, overflowY: 'auto' }}>
          {sessions.map((s) => {
            const isSelected = active?.id === s.id;
            const sQuality = percent(s.reassembly_quality);
            const sLow = sQuality != null && sQuality < 70;

            return (
              <div
                key={s.id}
                {...clickable(() => onSelectSession(s))}
                style={{
                  padding: '12px 14px',
                  borderBottom: '1px solid #212121',
                  boxShadow: isSelected ? 'inset 0 0 0 1px #2196F3' : 'none',
                  background: isSelected ? 'rgba(33, 150, 243, 0.05)' : 'transparent',
                  cursor: 'pointer',
                  display: 'flex',
                  flexDirection: 'column',
                  flexShrink: 0, // rows sit in a fixed-height scroller; shrinking them made the rows overlap
                  gap: 4,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: 12, fontWeight: 600, color: isSelected ? '#2196F3' : '#FFFFFF', fontFamily: "'JetBrains Mono', monospace" }}>
                    {s.src_ip}:{s.src_port} → {s.dst_ip}:{s.dst_port}
                  </span>
                  <span style={{ fontSize: 12, color: '#B5B5B5', fontFamily: "'JetBrains Mono', monospace" }}>
                    #{s.id}
                  </span>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, color: '#B5B5B5', fontFamily: "'JetBrains Mono', monospace" }}>
                  <span>State: <strong style={{ color: '#FFFFFF' }}>{s.state}</strong></span>
                  <span>·</span>
                  <span>{formatBytes(s.total_bytes || 0)}</span>
                  <span>·</span>
                  <span>{s.duration_seconds != null ? `${s.duration_seconds.toFixed(1)}s` : '—'}</span>
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 4 }}>
                  <span style={{ fontSize: 12, padding: '2px 6px', borderRadius: 3, background: '#12110D', border: '1px solid #3C3C3C', color: '#FFFFFF', fontFamily: "'JetBrains Mono', monospace" }}>
                    Confidence: {s.confidence || '—'}
                  </span>
{(sQuality == null || sQuality < 100) && (
                  <span style={{ fontSize: 12, padding: '2px 6px', borderRadius: 3, background: sLow ? 'rgba(255, 82, 82, 0.15)' : 'rgba(33, 150, 243, 0.1)', color: sLow ? '#FF8A80' : '#2196F3', fontFamily: "'JetBrains Mono', monospace", fontWeight: 600 }}>
                    Quality {sQuality != null ? `${sQuality}%` : '—'}
                  </span>
                  )}
                </div>
              </div>
            );
          })}
          {sessions.length === 0 && (
            <div style={{ padding: 14, fontSize: 12, color: '#B5B5B5' }}>
              {narrowed ? 'No session matches this filter or search.' : 'No TCP sessions were reconstructed from this capture.'}
            </div>
          )}
          {hasMore && (
            <button type="button" className="btn sm" onClick={loadMore} disabled={loadingMore} style={{ flexShrink: 0, margin: 10 }}>
              {loadingMore ? 'Loading…' : 'Load more sessions'}
            </button>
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
                border: '1px solid rgba(255, 82, 82, 0.4)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <AlertTriangle size={16} style={{ color: '#FF5252' }} />
                <span style={{ fontSize: 12, color: '#FF8A80', fontWeight: 600 }}>
                  Capture truncated (snaplen {active.snaplen}). Payload content is incomplete; reassembly confidence degraded.
                </span>
              </div>
              <span style={{ fontSize: 12, fontFamily: "'JetBrains Mono', monospace", color: '#FF5252', background: '#12110D', padding: '2px 6px', borderRadius: 4 }}>
                SNAPLEN {active.snaplen}B
              </span>
            </div>
          )}

          {/* Session Header Card */}
          <div style={{ background: '#212121', border: '1px solid #3C3C3C', borderRadius: 8, padding: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 10 }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span style={{ fontSize: 16, fontWeight: 600, color: '#FFFFFF', fontFamily: "'JetBrains Mono', monospace" }}>
                    <span
                      style={{ color: '#2196F3', cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2 }}
                      {...clickable(() => onPivot?.(active.src_ip, 'IPv4'))}
                      title="Pivot in Forensic Drawer"
                    >
                      {active.src_ip}
                    </span>
                    :{active.src_port} →{' '}
                    <span
                      style={{ color: '#2196F3', cursor: 'pointer', textDecoration: 'underline', textUnderlineOffset: 2 }}
                      {...clickable(() => onPivot?.(active.dst_ip, 'IPv4'))}
                      title="Pivot in Forensic Drawer"
                    >
                      {active.dst_ip}
                    </span>
                    :{active.dst_port}
                  </span>
                </div>
                <div style={{ display: 'flex', gap: 10, fontSize: 12, color: '#B5B5B5', fontFamily: "'JetBrains Mono', monospace", marginTop: 4 }}>
                  <span>Session #{active.id}</span>
                  <span>·</span>
                  <span>State: <strong style={{ color: '#FFFFFF' }}>{active.state}</strong></span>
                  <span>·</span>
                  <span>Confidence: <strong style={{ color: '#2196F3' }}>{active.confidence || '—'}</strong></span>
                </div>
              </div>

              <button
                type="button"
                onClick={() => onPivot?.(active.src_ip, 'IPv4')}
                style={{
                  background: '#212121',
                  border: '1px solid #3C3C3C',
                  borderRadius: 4,
                  padding: '6px 12px',
                  color: '#2196F3',
                  fontSize: 12,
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
            <div style={{ background: '#12110D', border: '1px solid #3C3C3C', borderRadius: 6, padding: 12, display: 'flex', alignItems: 'center', gap: 14 }}>
              <div style={{ textAlign: 'center', minWidth: 80, borderRight: '1px solid #212121', paddingRight: 14 }}>
                <div style={{ fontSize: 20, fontWeight: 600, color: isLowQuality ? '#FF5252' : '#2196F3', fontFamily: "'JetBrains Mono', monospace" }}>
                  {qualityScore != null ? `${qualityScore}%` : '—'}
                </div>
                <div style={{ fontSize: 12, color: '#B5B5B5', }}>
                  {qualityScore == null ? 'Not measured' : isLowQuality ? 'Low Quality' : 'Good Quality'}
                </div>
              </div>
              <div style={{ fontSize: 12, color: '#FFFFFF', lineHeight: 1.4 }}>
                {issues.length ? `${issues.join('; ')}.` : 'No gaps, retransmissions or truncation recorded for this stream.'}
              </div>
            </div>
          </div>

          {/* Reassembly Summary Cards */}
          <div style={{ background: '#212121', border: '1px solid #3C3C3C', borderRadius: 8, padding: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 12, fontWeight: 600, color: '#FFFFFF', }}>
                Reassembly Summary
              </span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))', gap: 8, fontFamily: "'JetBrains Mono', monospace" }}>
              <div style={{ background: '#12110D', border: '1px solid #3C3C3C', borderRadius: 6, padding: 10 }}>
                <div style={{ fontSize: 12, color: '#B5B5B5', }}>ISN Client</div>
                <div style={{ fontSize: 12, fontWeight: 600, color: '#FFFFFF', marginTop: 2 }}>{active.client_isn ?? 'not captured'}</div>
              </div>
              <div style={{ background: '#12110D', border: '1px solid #3C3C3C', borderRadius: 6, padding: 10 }}>
                <div style={{ fontSize: 12, color: '#B5B5B5', }}>ISN Server</div>
                <div style={{ fontSize: 12, fontWeight: 600, color: '#FFFFFF', marginTop: 2 }}>{active.server_isn ?? 'not captured'}</div>
              </div>
              <div style={{ background: '#12110D', border: '1px solid #3C3C3C', borderRadius: 6, padding: 10 }}>
                <div style={{ fontSize: 12, color: '#B5B5B5', }}>Reassembled</div>
                <div style={{ fontSize: 12, fontWeight: 600, color: '#2196F3', marginTop: 2 }}>{formatBytes(active.reassembled_bytes ?? 0)}</div>
              </div>
              <div style={{ background: '#12110D', border: '1px solid #3C3C3C', borderRadius: 6, padding: 10 }}>
                <div style={{ fontSize: 12, color: '#B5B5B5', }}>Gaps / Missing</div>
                <div style={{ fontSize: 12, fontWeight: 600, color: active.missing_bytes > 0 ? '#FF5252' : '#2196F3', marginTop: 2 }}>
                  {formatBytes(active.missing_bytes ?? 0)}
                </div>
              </div>
            </div>
          </div>

          {investigationId && runId && <StreamPanel investigationId={investigationId} runId={runId} session={active} />}

          {/* Observed TCP events */}
          <div style={{ background: '#212121', border: '1px solid #3C3C3C', borderRadius: 8, padding: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <span style={{ fontSize: 12, fontWeight: 600, color: '#FFFFFF', }}>
              Observed TCP Events
            </span>
            <div style={{ background: '#12110D', border: '1px solid #3C3C3C', borderRadius: 6, padding: '16px 12px', display: 'flex', alignItems: 'center', overflowX: 'auto', gap: 22 }}>
              {observedEvents.map(({ icon: Icon, title, detail }) => (
                <div key={title} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', minWidth: 90, textAlign: 'center', fontFamily: "'JetBrains Mono', monospace" }}>
                  <Icon size={16} style={{ color: '#2196F3', marginBottom: 4 }} />
                  <span style={{ fontSize: 12, fontWeight: 600, color: '#FFFFFF' }}>{title}</span>
                  <span style={{ fontSize: 12, color: '#B5B5B5' }}>{detail}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <div style={{ padding: 40, textAlign: 'center', color: '#B5B5B5', fontFamily: "'JetBrains Mono', monospace" }}>
          Select a session from the left rail to inspect stream reassembly details.
        </div>
      )}
    </div>
  );
}
