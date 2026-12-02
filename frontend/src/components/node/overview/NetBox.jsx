import { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp } from 'lucide-react';
import { Box, Chips, Empty, DotGraph } from '../../ui/ui';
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
    if (net.names && net.names.length > 0) return net.names.slice(0, 6);
    const agentNet = agentData(data.latest, 'network');
    if (agentNet && agentNet.interfaces && typeof agentNet.interfaces === 'object') {
      const keys = Object.keys(agentNet.interfaces).filter((n) => !isVirtualIface(n) && n !== 'lo');
      if (keys.length > 0) return keys.slice(0, 6);
    }
    return [];
  }, [net.names, data.latest]);

  // Dynamic Peak calculation for auto-scaling Y-axis (scale strictly to non-zero network traffic)
  const maxRxTx = Math.max(0, ...rxV, ...txV);
  const peakVal = maxRxTx > 0 ? maxRxTx : 1;
  const scale = peakVal * 1.15;
  const GUTTER_W = 54;

  // Active interface details detection (prioritize physical Wi-Fi/Ethernet from collector names)
  const physicalIfaceName = useMemo(() => {
    if (names.length === 0) return null;
    // Find wireless interface first if present (wlo1, wlan0, wlp3s0, etc.)
    const wifiMatch = names.find((n) => /^(wlan|wlo|wlp|wls)/i.test(n));
    if (wifiMatch) return wifiMatch;
    // Otherwise return first non-loopback/non-virtual physical interface name
    const ethMatch = names.find((n) => /^(eth|enp|eno|ens)/i.test(n));
    return ethMatch || names[0];
  }, [names]);

  const activeIfaceName = iface === 'all' ? physicalIfaceName : iface;
  const isWifi = !!activeIfaceName && /^(wlan|wlo|wlp|wls)/i.test(activeIfaceName);
  const ifaceTypeLabel = !activeIfaceName ? null : isWifi ? 'Wi-Fi Wireless' : 'Wired';

  return (
    <Box
      n={4}
      title="Network"
      hot
      controls={
        names.length > 0 ? (
          <Chips value={iface} onChange={setIface} options={[{ value: 'all', label: 'all' }, ...names.map((n) => ({ value: n, label: n }))]} />
        ) : null
      }
    >
      <div className="cpu-split" style={{ gridTemplateColumns: 'minmax(0, 3fr) minmax(0, 2fr)', gap: 16 }}>
        {/* Left Column: Bidirectional Mirrored Timeline Graph */}
        <div style={{ display: 'flex', flexDirection: 'column', height: '100%', justifyContent: 'space-between' }}>
          {hasPoints ? (
            <div style={{ position: 'relative', height: 130 }}>
              {/* Clean Legend Header */}
              <div style={{ position: 'absolute', top: 2, left: GUTTER_W, display: 'flex', gap: 14, fontSize: 12, fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', zIndex: 3 }}>
                <span style={{ color: '#E8EAED' }}>■ Download</span>
                <span style={{ color: '#4CC38A' }}>■ Upload</span>
              </div>

              {/* Y-Axis Label Column inside Gutter */}
              <div style={{ position: 'absolute', top: 0, left: 0, width: GUTTER_W - 4, height: '100%', pointerEvents: 'none', fontFamily: 'JetBrains Mono, monospace' }}>
                <span style={{ position: 'absolute', top: 2, right: 4, color: '#E8EAED', fontSize: 12, fontWeight: 600 }}>
                  {formatRate(rxTop)}
                </span>
                <span style={{ position: 'absolute', top: '50%', right: 4, transform: 'translateY(-50%)', color: '#8B93A0', fontSize: 12, fontWeight: 600 }}>
                  0 KB/s
                </span>
                <span style={{ position: 'absolute', bottom: 2, right: 4, color: '#4CC38A', fontSize: 12, fontWeight: 600 }}>
                  {formatRate(txTop)}
                </span>
              </div>

              <DotGraph values={rxV} mirror={txV} max={scale} height={130} palette="down" mirrorPalette="up" gutterW={GUTTER_W} />
            </div>
          ) : (
            <Empty>
              No data available
            </Empty>
          )}
        </div>

        {/* Right Column: Two-Column Telemetry Comparison Card */}
        <div style={{ display: 'flex', flexDirection: 'column', height: '100%', justifyContent: 'space-between', background: 'rgba(13, 14, 16, 0.5)', border: '1px solid #1D2126', borderRadius: 8, padding: '10px 14px', fontFamily: 'JetBrains Mono, monospace' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: 16 }}>
            {/* Column 1: Download (IN) */}
            <div>
              <div style={{ fontSize: 12, fontWeight: 600, color: '#E8EAED', marginBottom: 8, display: 'flex', alignItems: 'center', gap: 4 }}>
                <ArrowDown size={12} strokeWidth={1.5} aria-hidden="true" /> Download (in)
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: '#8B93A0' }}>Current:</span>
                  <span style={{ color: '#E8EAED', fontWeight: 600 }}>{formatRate(rxNow)}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: '#8B93A0' }}>Peak:</span>
                  <span style={{ color: '#E8EAED', fontWeight: 600 }}>{formatRate(rxTop)}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: '#8B93A0' }}>Total:</span>
                  <span style={{ color: '#8B93A0', fontWeight: 600 }}>{formatBytes(net.totals.totalRx ?? (now && now.totalRx))}</span>
                </div>
              </div>
            </div>

            {/* Column 2: Upload (OUT) */}
            <div>
              <div style={{ fontSize: 12, fontWeight: 600, color: '#8B93A0', marginBottom: 8, display: 'flex', alignItems: 'center', gap: 4 }}>
                <ArrowUp size={12} strokeWidth={1.5} aria-hidden="true" /> Upload (out)
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: '#8B93A0' }}>Current:</span>
                  <span style={{ color: '#E8EAED', fontWeight: 600 }}>{formatRate(txNow)}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: '#8B93A0' }}>Peak:</span>
                  <span style={{ color: '#E8EAED', fontWeight: 600 }}>{formatRate(txTop)}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: '#8B93A0' }}>Total:</span>
                  <span style={{ color: '#8B93A0', fontWeight: 600 }}>{formatBytes(net.totals.totalTx ?? (now && now.totalTx))}</span>
                </div>
              </div>
            </div>
          </div>

          {/* Interface Footer Line */}
          <div style={{ borderTop: '1px solid #1D2126', paddingTop: 8, marginTop: 8, fontSize: 12, color: '#8B93A0', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span>
              Interface: <span style={{ color: '#E8EAED', fontWeight: 600 }}>{activeIfaceName || '—'}</span>
            </span>
            <span style={{ color: '#8B93A0' }}>
              {ifaceTypeLabel ? `(${ifaceTypeLabel})` : ''}
            </span>
          </div>
        </div>
      </div>
    </Box>
  );
}
