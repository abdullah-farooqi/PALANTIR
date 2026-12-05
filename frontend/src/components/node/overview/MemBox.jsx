import { useMemo } from 'react';
import { Box, Empty, Meter } from '../../ui/ui';
import { processSummary, systemSummary } from '../../../lib/metrics';
import { formatBytes } from '../../../lib/format';

// ------------------------------------------------------------------ [2] mem + disks
export function MemBox({ data }) {
  const sys = useMemo(() => systemSummary(data.latest), [data.latest]);
  const proc = useMemo(() => processSummary(data.latest), [data.latest]);
  const { mem, swap } = sys;

  const hasMem = mem.total !== null && mem.total > 0 && mem.used !== null;
  const total = hasMem ? mem.total : 1;
  const usedPct = hasMem ? Math.min(100, (mem.used / total) * 100) : 0;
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

  return (
    <Box title="Memory">
      <div className="ov-col">
        {!hasMem ? <Empty>No memory reading yet.</Empty> : (
          <div className="ov-usage">
            <div className="ov-usage-head"><span className="ov-big">{memTotalPct}%</span><span className="ov-muted">{formatBytes(mem.used)} of {formatBytes(mem.total)} used</span></div>
            <Meter pct={memTotalPct ?? usedPct} tone="usage" label="Memory used" />
            <div className="ov-muted">{formatBytes(mem.available)} available</div>
          </div>
        )}
        {hasMem && (
          <div className="ov-usage">
            {swap.total === null ? <div className="ov-muted">Swap: no reading</div>
              : swap.total === 0 ? <div className="ov-muted">Swap: not configured</div>
              : (
                <>
                  <div className="ov-usage-head"><span className="ov-key">Swap</span><span className="ov-muted">{formatBytes(swap.used)} of {formatBytes(swap.total)} · {swap.pct !== null ? `${Math.round(swap.pct)}%` : '—'}</span></div>
                  <Meter pct={swap.pct || 0} tone="usage" label="Swap used" />
                </>
              )}
          </div>
        )}
        <section className="ov-section" aria-labelledby="ov-topram-title">
          <h3 id="ov-topram-title" className="ov-side-title">Top apps by memory</h3>
          {topRamApps.length === 0 ? <Empty>No process data.</Empty> : (
            <ul className="ov-list">
              {topRamApps.map((a) => (
                <li key={a.name}><span className="ov-name" title={a.name}>{a.name}</span><span className="ov-num">{formatBytes(a.rss)}</span></li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </Box>
  );
}
