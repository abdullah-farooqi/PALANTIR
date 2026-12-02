import { useEffect, useMemo, useRef, useState } from 'react';
import { Box, Chips, Empty, Meter } from '../../ui/ui';
import { RANGES, processSummary, seriesToPoints, systemSummary } from '../../../lib/metrics';
import { formatPercent, formatNumber } from '../../../lib/format';

// ------------------------------------------------------------------ [1] cpu
function StackedCpuGraph({ points = [], range, height = 215 }) {
  const wrap = useRef(null);
  const canvas = useRef(null);
  const [width, setWidth] = useState(300);
  const GUTTER_W = 42; // Dedicated left-side Y-axis gutter
  const TOP_OFFSET = 16; // Top padding
  const BOTTOM_OFFSET = 18; // Bottom padding for X-axis time labels

  useEffect(() => {
    if (!wrap.current) return undefined;
    const ro = new ResizeObserver((entries) => {
      const w = Math.floor(entries[0].contentRect.width);
      if (w > 0) setWidth(w);
    });
    ro.observe(wrap.current);
    return () => ro.disconnect();
  }, []);

  const { scaleMax, ticks } = useMemo(() => {
    const rawMax = Math.max(0, ...points.map((p) => p.v || 0));
    if (rawMax <= 2) return { scaleMax: 2, ticks: [0, 0.5, 1, 1.5, 2] };
    if (rawMax <= 5) return { scaleMax: 5, ticks: [0, 1.25, 2.5, 3.75, 5] };
    if (rawMax <= 10) return { scaleMax: 10, ticks: [0, 2.5, 5, 7.5, 10] };
    if (rawMax <= 15) return { scaleMax: 15, ticks: [0, 5, 10, 15] };
    if (rawMax <= 20) return { scaleMax: 20, ticks: [0, 5, 10, 15, 20] };
    if (rawMax <= 30) return { scaleMax: 30, ticks: [0, 10, 20, 30] };
    if (rawMax <= 50) return { scaleMax: 50, ticks: [0, 12.5, 25, 37.5, 50] };
    if (rawMax <= 75) return { scaleMax: 75, ticks: [0, 25, 50, 75] };
    return { scaleMax: 100, ticks: [0, 25, 50, 75, 100] };
  }, [points]);

  const rangeMs = range && range.ms ? range.ms : 10 * 60e3;

  useEffect(() => {
    const el = canvas.current;
    if (!el) return;
    const dpr = window.devicePixelRatio || 1;
    el.width = width * dpr;
    el.height = height * dpr;
    el.style.height = `${height}px`;
    const ctx = el.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const chartW = Math.max(10, width - GUTTER_W);
    const chartH = height - TOP_OFFSET - BOTTOM_OFFSET;
    const CELL = 4;
    const cols = Math.floor(chartW / CELL);
    const totalRows = Math.floor(chartH / CELL);
    const dotW = CELL - 1;
    const dotH = CELL - 1;

    // Subtle grid lines rendered dynamically based on ticks
    ctx.strokeStyle = 'rgba(33, 38, 45, 0.35)';
    ctx.lineWidth = 1;
    ticks.slice(1, -1).forEach((tickVal) => {
      const pct = tickVal / scaleMax;
      const y = TOP_OFFSET + Math.floor(chartH * (1 - pct));
      ctx.beginPath();
      ctx.setLineDash([4, 4]);
      ctx.moveTo(GUTTER_W, y);
      ctx.lineTo(width, y);
      ctx.stroke();
    });
    ctx.setLineDash([]);

    // Time window alignment: [now - rangeMs, now]
    const now = Date.now();
    const tStart = now - rangeMs;
    const tEnd = now;
    const span = tEnd - tStart;

    // Expected sampling gap between data points for this range:
    const expectedGapMs = range && range.bucket ? range.bucket * 1000 * 2.2 : 8000;

    // Ensure sorted ascending by timestamp
    const sorted = [...points].sort((a, b) => a.t - b.t);

    for (let c = 0; c < cols; c += 1) {
      const colStart = tStart + (c / cols) * span;
      const colEnd = tStart + ((c + 1) / cols) * span;
      const colMid = (colStart + colEnd) / 2;

      let sumV = 0;
      let sumSys = 0;
      let sumIowait = 0;
      let count = 0;

      for (let i = 0; i < sorted.length; i += 1) {
        const p = sorted[i];
        if (p.t >= colStart && p.t < colEnd) {
          sumV += (p.v || 0);
          sumSys += (typeof p.sys === 'number' ? p.sys : (p.v || 0) * 0.25);
          sumIowait += (typeof p.iowait === 'number' ? p.iowait : 0);
          count += 1;
        } else if (p.t >= colEnd) {
          break;
        }
      }

      let pt = null;
      if (count > 0) {
        pt = {
          v: sumV / count,
          sys: sumSys / count,
          iowait: sumIowait / count,
        };
      } else if (sorted.length > 0) {
        let low = 0;
        let high = sorted.length - 1;
        while (low <= high) {
          const mid = Math.floor((low + high) / 2);
          if (sorted[mid].t < colMid) low = mid + 1;
          else high = mid - 1;
        }
        const candidates = [];
        if (high >= 0) candidates.push(sorted[high]);
        if (low < sorted.length) candidates.push(sorted[low]);

        if (candidates.length > 0) {
          const nearest = candidates.reduce((best, curr) =>
            Math.abs(curr.t - colMid) < Math.abs(best.t - colMid) ? curr : best
          );
          if (Math.abs(nearest.t - colMid) <= expectedGapMs) {
            pt = {
              v: nearest.v || 0,
              sys: typeof nearest.sys === 'number' ? nearest.sys : (nearest.v || 0) * 0.25,
              iowait: typeof nearest.iowait === 'number' ? nearest.iowait : 0,
            };
          }
        }
      }

      const totalV = pt ? Math.min(scaleMax, Math.max(0, pt.v || 0)) : 0;
      const sysV = pt && typeof pt.sys === 'number' ? pt.sys : totalV * 0.25;
      const iowaitV = pt && typeof pt.iowait === 'number' ? pt.iowait : 0;
      const usrV = Math.max(0, totalV - sysV - iowaitV);

      const totalFilled = totalV > 0 ? Math.max(1, Math.round((totalV / scaleMax) * totalRows)) : 0;
      const usrFilled = usrV > 0 ? Math.round((usrV / scaleMax) * totalRows) : 0;
      const sysFilled = sysV > 0 ? Math.round((sysV / scaleMax) * totalRows) : 0;

      for (let r = 0; r < totalRows; r += 1) {
        const y = TOP_OFFSET + totalRows * CELL - (r + 1) * CELL;
        if (r < totalFilled) {
          if (r < usrFilled) {
            ctx.fillStyle = '#22c55e'; // User Space (emerald green)
          } else if (r < usrFilled + sysFilled) {
            ctx.fillStyle = '#06b6d4'; // Kernel / System (cyan / teal)
          } else {
            ctx.fillStyle = '#f59e0b'; // I/O Wait (amber)
          }
        } else {
          ctx.fillStyle = '#0D0E10'; // Unfilled dot cell
        }
        ctx.fillRect(GUTTER_W + c * CELL, y, dotW, dotH);
      }
    }
  }, [points, width, height, scaleMax, ticks, rangeMs]);

  const formatTick = (val) => (val % 1 === 0 ? `${val}%` : `${Number(val.toFixed(2))}%`);
  const chartH = height - TOP_OFFSET - BOTTOM_OFFSET;

  const midLabel = useMemo(() => {
    if (!range || !range.key) return '-5m';
    if (range.key === '10m') return '-5m';
    if (range.key === '1h') return '-30m';
    if (range.key === '6h') return '-3h';
    if (range.key === '24h') return '-12h';
    return '-50%';
  }, [range]);

  return (
    <div className="graph-wrap" ref={wrap} style={{ height, position: 'relative' }}>
      <canvas ref={canvas} />
      {/* Dedicated Y-Axis Labels Column inside Gutter */}
      <div style={{ position: 'absolute', top: TOP_OFFSET, left: 0, width: GUTTER_W - 4, height: chartH, pointerEvents: 'none', fontFamily: 'JetBrains Mono, monospace' }}>
        {ticks.map((tVal, idx) => {
          const isMax = idx === ticks.length - 1;
          const isMin = idx === 0;
          const pct = (tVal / scaleMax) * 100;
          return (
            <span
              key={tVal}
              style={{
                position: 'absolute',
                bottom: `${pct}%`,
                right: 4,
                transform: 'translateY(50%)',
                color: isMax || isMin ? '#4CC38A' : '#8B93A0',
                fontSize: 12,
                fontWeight: isMax || isMin ? 800 : 600,
              }}
            >
              {formatTick(tVal)}
            </span>
          );
        })}
      </div>
      {/* Dedicated X-Axis Time Labels Row */}
      <div
        style={{
          position: 'absolute',
          bottom: 2,
          left: GUTTER_W,
          right: 0,
          display: 'flex',
          justifyContent: 'space-between',
          fontSize: 12,
          color: '#8B93A0',
          fontFamily: 'JetBrains Mono, monospace',
          pointerEvents: 'none',
          paddingRight: 6,
        }}
      >
        <span>-{range?.label || '10m'}</span>
        <span>{midLabel}</span>
        <span>now</span>
      </div>
    </div>
  );
}

export function CpuBox({ data, range, setRange }) {
  const sys = useMemo(() => systemSummary(data.latest), [data.latest]);
  const proc = useMemo(() => processSummary(data.latest), [data.latest]);
  const points = useMemo(() => seriesToPoints(data.cpu && data.cpu.items, 'cpu_pct'), [data.cpu]);
  const values = useMemo(() => points.map((p) => p.v), [points]);
  const peak = values.length ? Math.max(...values) : null;
  const avg = values.length ? values.reduce((a, b) => a + b, 0) / values.length : null;
  const topCpu = useMemo(() => {
    const rawList = proc.host && proc.host.length > 0 ? proc.host : proc.apps || [];
    if (rawList.length === 0) return [];

    const map = new Map();
    rawList.forEach((item) => {
      const prog = item.name || 'unknown';
      if (item.cpu === null || item.cpu === undefined) return; // not measured yet: never counted as 0
      const cpuVal = item.cpu;
      const memVal = item.rss ?? item.mem ?? 0;
      if (!map.has(prog)) {
        map.set(prog, { cpu: 0, mem: 0 });
      }
      const existing = map.get(prog);
      existing.cpu += cpuVal;
      existing.mem += memVal;
    });

    const combined = [];
    map.forEach((val, name) => {
      combined.push({ name, cpu: Math.min(100.0, val.cpu), mem: val.mem });
    });

    // Rank strictly by instantaneous CPU % first, then by Memory footprint
    combined.sort((a, b) => b.cpu - a.cpu || b.mem - a.mem);
    return combined.slice(0, 6);
  }, [proc.host, proc.apps]);

  const maxAppCpu = useMemo(() => Math.max(1, ...topCpu.map((a) => a.cpu || 0)), [topCpu]);

  const coreCount = sys.cores || (sys.cpuCoresPct && sys.cpuCoresPct.length) || 0;
  const coresList = useMemo(() => {
    if (sys.cpuCoresPct && sys.cpuCoresPct.length > 0) {
      return sys.cpuCoresPct.map((pct, idx) => ({ id: idx + 1, pct: Math.min(100, Math.max(0, pct)) }));
    }
    return [];
  }, [sys.cpuCoresPct]);

  const coresLabel = coreCount > 0 ? ` (${coreCount} Cores)` : '';
  const cpuHeaderTitle = sys.cpuModel ? `CPU • ${sys.cpuModel}${coresLabel}` : `CPU${coresLabel}`;

  // Legend and time controls placed cleanly inline in Box controls
  const controls = (
    <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
      <Chips value={range.key} onChange={(k) => setRange(RANGES.find((r) => r.key === k))} options={RANGES.map((r) => ({ value: r.key, label: r.label }))} />
      <div style={{ display: 'flex', gap: 12, fontSize: 12, fontWeight: 600, marginLeft: 6, }}>
        <span style={{ color: '#4CC38A' }}>■ usr</span>
        <span style={{ color: '#E8EAED' }}>■ sys</span>
        <span style={{ color: '#F5A524' }}>■ iowait</span>
      </div>
    </div>
  );

  const l1 = sys.load[0] !== undefined ? formatNumber(sys.load[0], 2) : '—';
  const l5 = sys.load[1] !== undefined ? formatNumber(sys.load[1], 2) : '—';
  const l15 = sys.load[2] !== undefined ? formatNumber(sys.load[2], 2) : '—';

  return (
    <Box
      n={1}
      title={cpuHeaderTitle}
      controls={controls}
      hot
    >
      <div className="cpu-split">
        {/* Left Column (~50%): Stacked Main Timeline Graph */}
        <div style={{ display: 'flex', flexDirection: 'column', height: '100%', justifyContent: 'space-between' }}>
          {points.length === 0 ? (
            <Empty>No data available</Empty>
          ) : (
            <StackedCpuGraph points={points} range={range} height={215} />
          )}
        </div>

        {/* Middle Column (~25%): Core Matrix Grid */}
        <div style={{ display: 'flex', flexDirection: 'column', height: '100%', justifyContent: 'space-between', background: 'rgba(13, 14, 16, 0.5)', border: '1px solid #1D2126', borderRadius: 8, padding: '10px 12px' }}>
          <div>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#8B93A0', marginBottom: 8 }}>
              CORES{coreCount > 0 ? ` (${coreCount})` : ''}
            </div>
            {coresList.length === 0 && <Empty>No data available</Empty>}
            <div style={{ display: 'grid', gridTemplateColumns: coreCount > 8 ? 'repeat(2, 1fr)' : '1fr', gap: '4px 10px', maxHeight: 165, overflowY: 'auto', paddingRight: 2 }}>
              {coresList.map((c) => (
                <div key={c.id} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12 }}>
                  <span style={{ color: '#8B93A0', fontFamily: 'JetBrains Mono, monospace', minWidth: 26, fontWeight: 600 }}>
                    C{String(c.id).padStart(2, '0')}
                  </span>
                  <Meter pct={c.pct} tone="usage" style={{ height: 6, margin: '0 6px' }} />
                  <span style={{ color: c.pct > 75 ? '#E5484D' : '#E8EAED', fontFamily: 'JetBrains Mono, monospace', fontSize: 12, minWidth: 32, textAlign: 'right', fontWeight: 600 }}>
                    {Math.round(c.pct)}%
                  </span>
                </div>
              ))}
            </div>
          </div>
          <div style={{ borderTop: '1px solid #1D2126', paddingTop: 8, marginTop: 8, fontSize: 12, fontFamily: 'JetBrains Mono, monospace' }}>
            <div style={{ color: '#8B93A0', display: 'flex', alignItems: 'center', gap: 6, width: '100%', marginBottom: 5 }}>
              <span style={{ color: '#8B93A0', fontWeight: 600 }}>Load:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, flex: 1, justifyContent: 'flex-end' }}>
                <span style={{ color: '#E8EAED', fontWeight: 600 }}>
                  {l1} <span style={{ color: '#8B93A0', fontWeight: 400, fontSize: 12 }}>(1m)</span>
                </span>
                <span style={{ color: '#E8EAED', fontWeight: 600 }}>
                  {l5} <span style={{ color: '#8B93A0', fontWeight: 400, fontSize: 12 }}>(5m)</span>
                </span>
                <span style={{ color: '#E8EAED', fontWeight: 600 }}>
                  {l15} <span style={{ color: '#8B93A0', fontWeight: 400, fontSize: 12 }}>(15m)</span>
                </span>
              </div>
            </div>
            <div style={{ color: '#8B93A0', display: 'flex', justifyContent: 'space-between', width: '100%', flexWrap: 'nowrap', whiteSpace: 'nowrap' }}>
              <span>Current: <span style={{ color: '#E8EAED', fontWeight: 600 }}>{sys.cpuPct != null ? formatPercent(sys.cpuPct, 0) : '—'}</span></span>
              <span>Avg: <span style={{ color: '#E8EAED', fontWeight: 600 }}>{formatPercent(avg, 0)}</span></span>
              <span>Max: <span style={{ color: '#F5A524', fontWeight: 600 }}>{formatPercent(peak, 0)}</span></span>
            </div>
          </div>
        </div>

        {/* Right Column (~25%): Top Apps by CPU */}
        <div style={{ display: 'flex', flexDirection: 'column', height: '100%', justifyContent: 'space-between', background: 'rgba(13, 14, 16, 0.5)', border: '1px solid #1D2126', borderRadius: 8, padding: '10px 12px' }}>
          <div>
            <div style={{ fontSize: 12, fontWeight: 600, color: '#8B93A0', marginBottom: 8 }}>
              Top apps by CPU
            </div>
            {topCpu.length === 0 ? (
              <Empty>No data available</Empty>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {topCpu.map((a) => {
                  const pctVal = Math.min(100, Math.max(0, a.cpu || 0));
                  return (
                    <div key={a.name} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, width: '100%' }}>
                      <span style={{ color: '#E8EAED', fontWeight: 600, width: 140, flexShrink: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={a.name}>
                        {a.name}
                      </span>
                      <div style={{ flex: 1, minWidth: 40 }}>
                        <Meter pct={pctVal} tone="cool" style={{ height: 5 }} />
                      </div>
                      <span style={{ color: '#E8EAED', fontFamily: 'JetBrains Mono, monospace', fontWeight: 600, fontSize: 12, width: 46, textAlign: 'right', flexShrink: 0 }}>
                        {a.cpu > 0 && a.cpu < 0.1 ? a.cpu.toFixed(2) : formatNumber(a.cpu, 1)}%
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </Box>
  );
}

