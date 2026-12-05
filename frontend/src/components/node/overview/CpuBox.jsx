import { useEffect, useMemo, useRef, useState } from 'react';
import { Box, Chips, Empty, Meter } from '../../ui/ui';
import { RANGES, processSummary, seriesToPoints, systemSummary } from '../../../lib/metrics';
import { formatPercent, formatNumber } from '../../../lib/format';

// ------------------------------------------------------------------ [1] cpu
function StackedCpuGraph({ points = [], range, height = 215, label }) {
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

    // The API reports total cpu_pct only, so the graph shows one series (no invented user/system split).
    for (let c = 0; c < cols; c += 1) {
      const colStart = tStart + (c / cols) * span;
      const colEnd = tStart + ((c + 1) / cols) * span;
      const colMid = (colStart + colEnd) / 2;

      let sum = 0;
      let count = 0;
      for (let i = 0; i < sorted.length; i += 1) {
        const p = sorted[i];
        if (p.t >= colStart && p.t < colEnd) {
          sum += p.v || 0;
          count += 1;
        } else if (p.t >= colEnd) {
          break;
        }
      }

      let v = null;
      if (count > 0) {
        v = sum / count;
      } else if (sorted.length > 0) {
        let low = 0;
        let high = sorted.length - 1;
        while (low <= high) {
          const mid = Math.floor((low + high) / 2);
          if (sorted[mid].t < colMid) low = mid + 1;
          else high = mid - 1;
        }
        const candidates = [sorted[high], sorted[low]].filter(Boolean);
        if (candidates.length > 0) {
          const nearest = candidates.reduce((best, curr) => (Math.abs(curr.t - colMid) < Math.abs(best.t - colMid) ? curr : best));
          if (Math.abs(nearest.t - colMid) <= expectedGapMs) v = nearest.v || 0;
        }
      }

      const total = v === null ? 0 : Math.min(scaleMax, Math.max(0, v));
      const filled = total > 0 ? Math.max(1, Math.round((total / scaleMax) * totalRows)) : 0;
      for (let r = 0; r < totalRows; r += 1) {
        const y = TOP_OFFSET + totalRows * CELL - (r + 1) * CELL;
        ctx.fillStyle = r < filled ? '#4CC38A' : '#0D0E10';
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
      <canvas ref={canvas} role="img" aria-label={label} />
      <div aria-hidden="true" style={{ position: 'absolute', top: TOP_OFFSET, left: 0, width: GUTTER_W - 4, height: chartH, pointerEvents: 'none', fontFamily: 'JetBrains Mono, monospace' }}>
        {ticks.map((tVal) => {
          const pct = (tVal / scaleMax) * 100;
          return (
            <span
              key={tVal}
              style={{
                position: 'absolute',
                bottom: `${pct}%`,
                right: 4,
                transform: 'translateY(50%)',
                color: '#8B93A0',
                fontSize: 12,
              }}
            >
              {formatTick(tVal)}
            </span>
          );
        })}
      </div>
      <div
        aria-hidden="true"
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

  const coreCount = sys.cores || (sys.cpuCoresPct && sys.cpuCoresPct.length) || 0;
  const coresList = useMemo(() => {
    if (sys.cpuCoresPct && sys.cpuCoresPct.length > 0) {
      return sys.cpuCoresPct.map((pct, idx) => ({ id: idx + 1, pct: Math.min(100, Math.max(0, pct)) }));
    }
    return [];
  }, [sys.cpuCoresPct]);

  const l1 = sys.load[0] !== undefined ? formatNumber(sys.load[0], 2) : '—';
  const l5 = sys.load[1] !== undefined ? formatNumber(sys.load[1], 2) : '—';
  const l15 = sys.load[2] !== undefined ? formatNumber(sys.load[2], 2) : '—';
  const nowPct = sys.cpuPct != null ? formatPercent(sys.cpuPct, 0) : '—';
  const span = range?.label || '10m';
  const graphLabel = `CPU use over the last ${span}: now ${nowPct}, average ${formatPercent(avg, 0)}, peak ${formatPercent(peak, 0)}.`;
  const model = [sys.cpuModel, coreCount > 0 ? `${coreCount} cores` : null].filter(Boolean).join(' · ');

  return (
    <Box
      title="CPU"
      controls={<Chips value={range.key} onChange={(k) => setRange(RANGES.find((r) => r.key === k))} options={RANGES.map((r) => ({ value: r.key, label: r.label, title: `Show the last ${r.label}` }))} />}
      right={model || null}
    >
      <div className="ov-cpu">
        <div className="ov-cpu-graph">
          <dl className="ov-stats">
            <div><dt>Now</dt><dd>{nowPct}</dd></div>
            <div><dt>Average ({span})</dt><dd>{formatPercent(avg, 0)}</dd></div>
            <div><dt>Peak ({span})</dt><dd>{formatPercent(peak, 0)}</dd></div>
            <div><dt>Load 1 / 5 / 15 min</dt><dd>{l1} · {l5} · {l15}</dd></div>
          </dl>
          {points.length === 0 ? <Empty>No CPU history for this range yet.</Empty> : <StackedCpuGraph points={points} range={range} height={190} label={graphLabel} />}
        </div>

        <section className="ov-side" aria-labelledby="ov-cores-title">
          <h3 id="ov-cores-title" className="ov-side-title">Per core</h3>
          {coresList.length === 0 ? <Empty>No per-core data.</Empty> : (
            <ul className={`ov-cores ${coresList.length > 8 ? 'is-two-col' : ''}`}>
              {coresList.map((c) => (
                <li key={c.id}>
                  <span className="ov-key">Core {c.id}</span>
                  <Meter pct={c.pct} tone="usage" label={`Core ${c.id}`} />
                  <span className="ov-num">{Math.round(c.pct)}%</span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="ov-side" aria-labelledby="ov-topcpu-title">
          <h3 id="ov-topcpu-title" className="ov-side-title">Top apps by CPU</h3>
          {topCpu.length === 0 ? <Empty>No process data.</Empty> : (
            <ul className="ov-list">
              {topCpu.map((a) => (
                <li key={a.name}>
                  <span className="ov-name" title={a.name}>{a.name}</span>
                  <span className="ov-num">{a.cpu > 0 && a.cpu < 0.1 ? a.cpu.toFixed(2) : formatNumber(a.cpu, 1)}%</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </Box>
  );
}
