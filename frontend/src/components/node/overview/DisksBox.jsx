import { useEffect, useMemo, useState } from 'react';
import { Box, Empty } from '../../ui/ui';
import { storageFromSeries, storageSummary } from '../../../lib/metrics';
import { formatBytes, formatCount, formatRate } from '../../../lib/format';

export function DisksBox({ data, nodeId }) {
  const st = useMemo(() => storageSummary(data.latest), [data.latest]);
  const diskIo = st.diskIo || [];

  // Compute real-time rates and IOPS from snapshot deltas across storageSeries
  const ioRates = useMemo(() => {
    if (st.ioNow) return st.ioNow;
    const items = data.storageSeries && data.storageSeries.items ? data.storageSeries.items : [];
    return storageFromSeries(items);
  }, [data.storageSeries, st.ioNow]);

  const readRate = ioRates.readRate;
  const writeRate = ioRates.writeRate;
  const iops = ioRates.iops;
  const busyPct = ioRates.busyPct;

  // Track real peak read and write rates observed (persisted per node in localStorage)
  const storageKey = nodeId ? `palantir.peakIo.${nodeId}` : 'palantir.peakIo.default';

  const [peakRead, setPeakRead] = useState(() => {
    try {
      const saved = JSON.parse(window.localStorage.getItem(storageKey) || '{}');
      return typeof saved.read === 'number' && saved.read > 0 ? saved.read : null;
    } catch {
      return null;
    }
  });

  const [peakWrite, setPeakWrite] = useState(() => {
    try {
      const saved = JSON.parse(window.localStorage.getItem(storageKey) || '{}');
      return typeof saved.write === 'number' && saved.write > 0 ? saved.write : null;
    } catch {
      return null;
    }
  });

  useEffect(() => {
    if (typeof readRate === 'number' && readRate > 0) {
      setPeakRead((prev) => {
        const next = prev === null ? readRate : Math.max(prev, readRate);
        try {
          const saved = JSON.parse(window.localStorage.getItem(storageKey) || '{}');
          window.localStorage.setItem(storageKey, JSON.stringify({ ...saved, read: next }));
        } catch {}
        return next;
      });
    }
  }, [readRate, storageKey]);

  useEffect(() => {
    if (typeof writeRate === 'number' && writeRate > 0) {
      setPeakWrite((prev) => {
        const next = prev === null ? writeRate : Math.max(prev, writeRate);
        try {
          const saved = JSON.parse(window.localStorage.getItem(storageKey) || '{}');
          window.localStorage.setItem(storageKey, JSON.stringify({ ...saved, write: next }));
        } catch {}
        return next;
      });
    }
  }, [writeRate, storageKey]);

  const fsList = st.filesystems || [];

  return (
    <Box n={3} title="Disks" hot style={{ height: '100%' }}>
      <div style={{ display: 'flex', flexDirection: 'column', height: '100%', justifyContent: 'space-between', gap: 12 }}>
        {/* Upper Section: Mount Point Storage Usage */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, minHeight: 112, maxHeight: 160, justifyContent: 'flex-start', overflowY: 'auto', paddingRight: 2 }}>
          {fsList.length === 0 ? (
            <Empty>No data available</Empty>
          ) : (
            fsList.slice(0, 3).map((f) => {
              const tot = f.total ?? f.totalBytes ?? null;
              const usd = f.used ?? f.usedBytes ?? null;
              const fre = f.free ?? f.freeBytes ?? null;
              let p = f.pct;
              if ((p === null || p === undefined) && tot && usd !== null) p = Math.min(100, (usd / tot) * 100);
              const pctVal = p !== null && p !== undefined ? Math.round(p) : null;

              const barColor = '#C6FF00';
              const textColor = '#C6FF00';

              return (
                <div key={f.mount + f.device}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', marginBottom: 2 }}>
                    <span style={{ color: '#E8EAED' }}>
                      {f.mount} {f.fs && <span style={{ color: '#8B93A0', fontWeight: 500 }}>({f.fs})</span>}
                    </span>
                    <span style={{ color: textColor }}>
                      {formatBytes(usd)} / {formatBytes(tot)}
                    </span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    {/* Segmented bar with custom fill color matching system palette */}
                    <div
                      role="progressbar"
                      aria-valuenow={pctVal}
                      aria-valuemin={0}
                      aria-valuemax={100}
                      style={{
                        position: 'relative',
                        height: 7,
                        borderRadius: 3,
                        flex: 1,
                        background: '#0D0E10',
                        overflow: 'hidden',
                        WebkitMaskImage: 'repeating-linear-gradient(90deg, #000 0 4px, transparent 4px 6px)',
                        maskImage: 'repeating-linear-gradient(90deg, #000 0 4px, transparent 4px 6px)',
                      }}
                    >
                      <div style={{ position: 'absolute', top: 0, bottom: 0, left: 0, width: `${pctVal ?? 0}%`, background: barColor }} />
                    </div>
                    <span style={{ color: textColor, fontFamily: 'JetBrains Mono, monospace', fontWeight: 600, fontSize: 12, minWidth: 32, textAlign: 'right' }}>
                      {pctVal !== null ? `${pctVal}%` : '—'}
                    </span>
                  </div>
                  <div style={{ fontSize: 12, color: '#8B93A0', fontFamily: 'JetBrains Mono, monospace', marginTop: 3, display: 'flex', justifyContent: 'space-between' }}>
                    <span>Free: <span style={{ color: '#8B93A0', fontWeight: 600 }}>{formatBytes(fre)}</span></span>
                    <span>Total: <span style={{ color: '#8B93A0', fontWeight: 600 }}>{formatBytes(tot)}</span></span>
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Lower Section: Real-Time Disk I/O Activity */}
        <div style={{ borderTop: '1px solid #1D2126', paddingTop: 10 }}>
          <div style={{ fontSize: 12, fontWeight: 600, color: '#8B93A0', marginBottom: 8 }}>
            I/O ACTIVITY
          </div>
          {diskIo.length === 0 ? (
            <Empty>No data available</Empty>
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12, textAlign: 'left', fontFamily: 'JetBrains Mono, monospace' }}>
              {/* Column 1: READ */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                <span style={{ fontSize: 12, fontWeight: 600, color: '#8B93A0', }}>Read</span>
                <span style={{ fontSize: 13, fontWeight: 600, color: '#E8EAED' }}>
                  {typeof readRate === 'number' ? formatRate(readRate) : '—'}
                </span>
                <span style={{ fontSize: 12, color: '#8B93A0', fontWeight: 500 }}>
                  {peakRead && peakRead > 0 ? `peak: ${formatRate(peakRead)}` : 'peak: —'}
                </span>
              </div>

              {/* Column 2: WRITE */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                <span style={{ fontSize: 12, fontWeight: 600, color: '#8B93A0', }}>Write</span>
                <span style={{ fontSize: 13, fontWeight: 600, color: '#F5A524' }}>
                  {typeof writeRate === 'number' ? formatRate(writeRate) : '—'}
                </span>
                <span style={{ fontSize: 12, color: '#8B93A0', fontWeight: 500 }}>
                  {peakWrite && peakWrite > 0 ? `peak: ${formatRate(peakWrite)}` : 'peak: —'}
                </span>
              </div>

              {/* Column 3: IOPS */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                <span style={{ fontSize: 12, fontWeight: 600, color: '#8B93A0', }}>Iops</span>
                <span style={{ fontSize: 13, fontWeight: 600, color: '#4CC38A' }}>
                  {typeof iops === 'number' ? `${formatCount(Math.round(iops))} ops/s` : '—'}
                </span>
                <span style={{ fontSize: 12, color: '#8B93A0', fontWeight: 500 }}>
                  {typeof busyPct === 'number' ? `busy: ${busyPct}%` : 'busy: —'}
                </span>
              </div>
            </div>
          )}
        </div>
      </div>
    </Box>
  );
}
