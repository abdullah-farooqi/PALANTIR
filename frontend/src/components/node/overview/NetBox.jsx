import { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp } from 'lucide-react';
import { Box, Empty, DotGraph } from '../../ui/ui';
import { agentData, isVirtualIface, networkNow, networkFromSeries } from '../../../lib/metrics';
import { formatBytes, formatRate } from '../../../lib/format';

// ------------------------------------------------------------------ [4] NETWORK
export function NetBox({ data }) {
  const [iface, setIface] = useState('all');
  const net = useMemo(() => networkFromSeries(data.net && data.net.items, iface), [data.net, iface]);
  const now = useMemo(() => networkNow(data.latest), [data.latest]);
  const rxV = net.points.map((p) => p.rx);
  const txV = net.points.map((p) => p.tx);
  const hasPoints = net.points.length > 1;
  const last = net.points[net.points.length - 1];
  const rxNow = now && now.rx !== null && iface === 'all' ? now.rx : hasPoints ? last.rx : null;
  const txNow = now && now.tx !== null && iface === 'all' ? now.tx : hasPoints ? last.tx : null;
  const rxTop = rxV.length ? Math.max(...rxV) : null;
  const txTop = txV.length ? Math.max(...txV) : null;

  // Extract interface list from time series or latest live agent payload directly
  const names = useMemo(() => {
    if (net.names && net.names.length > 0) {
      const physical = net.names.filter((n) => !isVirtualIface(n) && n !== 'lo');
      return physical.length ? physical : net.names;
    }
    const agentNet = agentData(data.latest, 'network');
    if (agentNet && agentNet.interfaces && typeof agentNet.interfaces === 'object') {
      const keys = Object.keys(agentNet.interfaces).filter((n) => !isVirtualIface(n) && n !== 'lo');
      if (keys.length > 0) return keys;
    }
    return [];
  }, [net.names, data.latest]);

  // Dynamic Peak calculation for auto-scaling Y-axis (scale strictly to non-zero network traffic)
  const maxRxTx = Math.max(0, ...rxV, ...txV);
  const peakVal = maxRxTx > 0 ? maxRxTx : 1;
  const scale = peakVal * 1.15;
  const isWifi = (n) => /^(wlan|wlo|wlp|wls)/i.test(n);
  const ifaceLabel = (n) => `${n} (${isWifi(n) ? 'Wi-Fi' : /^(eth|enp|eno|ens)/i.test(n) ? 'wired' : 'other'})`;
  const shownIn = iface === 'all' ? 'All physical interfaces' : ifaceLabel(iface);

  return (
    <Box
      title="Network"
      controls={names.length > 0 ? (
        <select className="ov-select" value={iface} onChange={(e) => setIface(e.target.value)} aria-label="Network interface">
          <option value="all">All interfaces</option>
          {names.map((n) => <option key={n} value={n}>{ifaceLabel(n)}</option>)}
        </select>
      ) : null}
    >
      <div className="ov-col">
        <dl className="ov-stats">
          <div><dt><ArrowDown size={12} aria-hidden="true" /> Download now</dt><dd>{formatRate(rxNow)}</dd><small>peak {formatRate(rxTop)}</small><small>{formatBytes(net.totals.totalRx ?? (now && now.totalRx))} total</small></div>
          <div><dt><ArrowUp size={12} aria-hidden="true" /> Upload now</dt><dd>{formatRate(txNow)}</dd><small>peak {formatRate(txTop)}</small><small>{formatBytes(net.totals.totalTx ?? (now && now.totalTx))} total</small></div>
        </dl>
        {hasPoints ? (
          <div className="ov-net-graph" role="img" aria-label={`${shownIn}: download above the line, upload below. Peak download ${formatRate(rxTop)}, peak upload ${formatRate(txTop)}.`}>
            <div className="ov-legend" aria-hidden="true"><span className="is-down">■ Download</span><span className="is-up">■ Upload</span></div>
            <DotGraph values={rxV} mirror={txV} max={scale} height={110} palette="down" mirrorPalette="up" />
          </div>
        ) : <Empty>Bandwidth needs two readings; it appears after the next refresh.</Empty>}
        <div className="ov-muted">{shownIn}</div>
      </div>
    </Box>
  );
}
