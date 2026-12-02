import { useMemo } from 'react';
import { Box, Empty } from '../../ui/ui';
import { processSummary, systemSummary } from '../../../lib/metrics';
import { formatBytes } from '../../../lib/format';

// ------------------------------------------------------------------ [2] mem + disks
function SegmentedBar({ pct, tone = 'usage', height = 10, style = {} }) {
  const p = Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : 0;
  return (
    <div className={`meter ${tone}`} style={{ height, borderRadius: 3, flex: 1, ...style }} role="progressbar" aria-valuenow={p} aria-valuemin={0} aria-valuemax={100}>
      <i style={{ left: `${p}%` }} />
    </div>
  );
}

function MultiSegmentRamBar({ usedPct = 0, height = 10 }) {
  const uPct = Math.max(0, Math.min(100, usedPct));
  return (
    <div
      style={{
        position: 'relative',
        height,
        width: '100%',
        background: '#0D0E10',
        borderRadius: 3,
        overflow: 'hidden',
        WebkitMaskImage: 'repeating-linear-gradient(90deg, #000 0 4px, transparent 4px 6px)',
        maskImage: 'repeating-linear-gradient(90deg, #000 0 4px, transparent 4px 6px)',
      }}
    >
      <div style={{ position: 'absolute', top: 0, bottom: 0, left: 0, width: `${uPct}%`, background: '#4CC38A' }} />
    </div>
  );
}

export function MemBox({ data }) {
  const sys = useMemo(() => systemSummary(data.latest), [data.latest]);
  const proc = useMemo(() => processSummary(data.latest), [data.latest]);
  const { mem, swap } = sys;

  const hasMem = mem.total !== null && mem.total > 0 && mem.used !== null;
  const total = hasMem ? mem.total : 1;
  // `used` is "total - available": it already EXCLUDES reclaimable cache, so the cache is drawn on top of it.
  const usedPct = hasMem ? Math.min(100, (mem.used / total) * 100) : 0;
  const buffCache = (mem.buffers || 0) + (mem.cached || 0);
  const buffCachePct = hasMem ? Math.min(100 - usedPct, (buffCache / total) * 100) : 0;
  const memTotalPct = hasMem ? Math.min(100, Math.round(mem.pct ?? usedPct)) : null;

  const topRamApps = useMemo(() => {
    const rawList = proc.host && proc.host.length > 0 ? proc.host : proc.apps || [];
    if (rawList.length === 0) return [];

    const map = new Map();
    rawList.forEach((item) => {
      const prog = item.name || 'unknown';
      const memVal = item.rss ?? item.mem ?? 0;
      if (!map.has(prog)) {
        map.set(prog, 0);
      }
      map.set(prog, map.get(prog) + memVal);
    });

    const combined = [];
    map.forEach((totalRss, name) => {
      if (totalRss > 0) combined.push({ name, rss: totalRss });
    });

    return combined.sort((a, b) => b.rss - a.rss).slice(0, 4);
  }, [proc.host, proc.apps]);

  const maxAppRss = useMemo(() => Math.max(1, ...topRamApps.map((a) => a.rss || 0)), [topRamApps]);

  return (
    <Box n={2} title="Memory" hot style={{ height: '100%' }}>
      <div style={{ display: 'flex', flexDirection: 'column', height: '100%', justifyContent: 'space-between', gap: 12 }}>
        {/* Upper Section: RAM & Swap */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10, height: 110, justifyContent: 'center' }}>
          {!hasMem ? <Empty>No data available</Empty> : (
          <>
          {/* RAM Header & Bar */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', marginBottom: 4 }}>
              <span style={{ color: '#E8EAED' }}>
                Total: <span style={{ color: '#fff' }}>{formatBytes(mem.total)}</span> &nbsp; Used: <span style={{ color: '#E8EAED' }}>{formatBytes(mem.used)}</span> ({memTotalPct}%)
              </span>
              <span style={{ color: '#8B93A0' }}>
                Avail: <span style={{ color: '#E8EAED' }}>{formatBytes(mem.available)}</span>
              </span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <MultiSegmentRamBar usedPct={memTotalPct ?? usedPct} height={10} />
              <span style={{ color: '#4CC38A', fontFamily: 'JetBrains Mono, monospace', fontWeight: 600, fontSize: 12, minWidth: 32, textAlign: 'right' }}>
                {memTotalPct}%
              </span>
            </div>
          </div>

          {/* Swap Header & Bar */}
          {swap.total === null ? (
            <div style={{ fontSize: 12, fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', color: '#8B93A0' }}>Swap: no data available</div>
          ) : swap.total === 0 ? (
            <div style={{ fontSize: 12, fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', color: '#8B93A0' }}>Swap: not configured</div>
          ) : (
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', marginBottom: 4 }}>
              <span style={{ color: '#8B93A0' }}>
                Swap: <span style={{ color: '#E8EAED' }}>{formatBytes(swap.used)} / {formatBytes(swap.total)}</span>
              </span>
              <span style={{ color: swap.pct > 70 ? '#E5484D' : '#8B93A0' }}>
                {swap.pct !== null ? `${Math.round(swap.pct)}%` : '—'}
              </span>
            </div>
            <SegmentedBar pct={swap.pct || 0} tone={swap.pct > 70 ? 'usage' : 'cool'} height={8} />
          </div>
          )}
          </>
          )}
        </div>

        {/* Lower Section: TOP APPS BY RAM */}
        <div style={{ borderTop: '1px solid #1D2126', paddingTop: 10 }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: '#8B93A0', marginBottom: 8 }}>
            Top apps by RAM
          </div>
          {topRamApps.length === 0 ? (
            <Empty>No data available</Empty>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {topRamApps.map((a, idx) => {
                const pctVal = Math.min(100, Math.max(0, (a.rss / maxAppRss) * 100));
                return (
                  <div key={`${a.name}-${idx}`} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, width: '100%' }}>
                    <span style={{ color: '#E8EAED', fontWeight: 600, width: 140, flexShrink: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={a.name}>
                      {a.name}
                    </span>
                    <div style={{ flex: 1, minWidth: 40 }}>
                      <SegmentedBar pct={pctVal} tone="cool" height={5} />
                    </div>
                    <span style={{ color: '#E8EAED', fontFamily: 'JetBrains Mono, monospace', fontWeight: 600, fontSize: 12, width: 60, textAlign: 'right', flexShrink: 0 }}>
                      {formatBytes(a.rss)}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </Box>
  );
}
