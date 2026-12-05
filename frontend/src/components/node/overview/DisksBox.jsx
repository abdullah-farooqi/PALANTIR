import { useEffect, useMemo, useState } from 'react';
import { Box, Empty, Meter } from '../../ui/ui';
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
  const shown = fsList.slice(0, 3);
  const peakTitle = 'Highest rate this browser has seen for this host';

  return (
    <Box title="Disks">
      <div className="ov-col">
        {shown.length === 0 ? <Empty>No filesystem reading yet.</Empty> : shown.map((f) => {
          const tot = f.total ?? f.totalBytes ?? null;
          const usd = f.used ?? f.usedBytes ?? null;
          const fre = f.free ?? f.freeBytes ?? null;
          let p = f.pct;
          if ((p === null || p === undefined) && tot && usd !== null) p = Math.min(100, (usd / tot) * 100);
          const pctVal = p !== null && p !== undefined ? Math.round(p) : null;
          return (
            <div className="ov-usage" key={f.mount + f.device}>
              <div className="ov-usage-head">
                <span className="ov-key ov-name" title={f.device || f.mount}>{f.mount}{f.fs && <span className="ov-muted"> {f.fs}</span>}</span>
                <span className="ov-num">{pctVal !== null ? `${pctVal}%` : '—'}</span>
              </div>
              <Meter pct={pctVal ?? 0} tone="usage" label={`${f.mount} used`} />
              <div className="ov-muted">{formatBytes(usd)} of {formatBytes(tot)} used · {formatBytes(fre)} free</div>
            </div>
          );
        })}
        {fsList.length > shown.length && <div className="ov-muted">{fsList.length - shown.length} more in Inventory → Storage &amp; I/O</div>}

        <section className="ov-section" aria-labelledby="ov-io-title">
          <h3 id="ov-io-title" className="ov-side-title">Disk activity</h3>
          {diskIo.length === 0 ? <Empty>No disk activity reading yet.</Empty> : (
            <dl className="ov-stats is-three">
              <div><dt>Read</dt><dd>{typeof readRate === 'number' ? formatRate(readRate) : '—'}</dd><small title={peakTitle}>peak {peakRead ? formatRate(peakRead) : '—'}</small></div>
              <div><dt>Write</dt><dd>{typeof writeRate === 'number' ? formatRate(writeRate) : '—'}</dd><small title={peakTitle}>peak {peakWrite ? formatRate(peakWrite) : '—'}</small></div>
              <div><dt>Operations</dt><dd>{typeof iops === 'number' ? `${formatCount(Math.round(iops))}/s` : '—'}</dd><small>{typeof busyPct === 'number' ? `${busyPct}% busy` : 'busy —'}</small></div>
            </dl>
          )}
        </section>
      </div>
    </Box>
  );
}
