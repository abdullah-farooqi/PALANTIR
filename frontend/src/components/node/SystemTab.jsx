import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatAgo, formatBytes, formatCount, formatNumber } from '../../lib/format';
import { agentData, agentPayload } from '../../lib/metrics';
import {
  blockDevices, collectorRows, cpuTimes, diagnosticsRows, firewallSummary, interfaceRows, machineFacts, memoryRows, pressureRows, protocolHealth, raidSummary,
} from '../../lib/systemDetails';
import { Empty, ErrorLine, Meter } from '../ui/ui';
import NodeHeaderNav from '../layout/NodeHeaderNav';

const DIAGNOSTICS_REFRESH_MS = 30_000;
const CPU_COLORS = { user: '#38bdf8', system: '#a78bfa', softirq: '#F5A524', iowait: '#E5484D', nice: '#4CC38A', irq: '#fb7185', steal: '#f97316', idle: '#262B32' };

function Card({ title, note, wide, children }) {
  return (
    <section className={`ev-card sys-card ${wide ? 'wide' : ''}`} aria-label={title}>
      <h3 className="ev-card-title">{title}{note && <span className="ev-dim sys-note">{note}</span>}</h3>
      {children}
    </section>
  );
}

function Facts({ rows, empty }) {
  if (!rows.length) return <p className="ev-dim">{empty}</p>;
  return (
    <dl className="sys-facts">
      {rows.map((row) => (
        <div key={row.label} className={`sys-fact ${row.tone || ''}`} title={row.hint || undefined}>
          <dt>{row.label}</dt>
          <dd>{row.value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ProcessorCard({ system }) {
  const times = cpuTimes(system);
  const cpu = (system && system.cpu) || {};
  const load = Array.isArray(cpu.load_average) ? cpu.load_average.map((n) => formatNumber(n, 2)).join(', ') : null;
  const cores = Array.isArray(cpu.per_core_percent) ? cpu.per_core_percent : [];
  return (
    <Card title="Processor time" note="share of the last sampling window">
      {times.length ? (
        <>
          <div className="sys-stack" role="img" aria-label={`Processor time: ${times.filter((t) => t.key !== 'idle').map((t) => `${t.label} ${t.pct}%`).join(', ')}`}>
            {times.filter((t) => t.pct > 0.2).map((t) => <i key={t.key} style={{ width: `${t.pct}%`, background: CPU_COLORS[t.key] }} title={`${t.label}: ${t.pct}%`} />)}
          </div>
          <ul className="sys-legend">
            {times.map((t) => <li key={t.key} className={t.tone}><i style={{ background: CPU_COLORS[t.key] }} />{t.label}<b>{formatNumber(t.pct, 1)}%</b></li>)}
          </ul>
        </>
      ) : <p className="ev-dim">The collector did not report processor time.</p>}
      {load && <Facts rows={[{ label: 'Load average (1, 5, 15 min)', value: `${load} on ${cpu.logical_cores || '?'} cores` }]} />}
      {cores.length > 0 && (
        <div className="sys-cores" aria-label="Busy share of each core">
          {cores.map((pct, i) => <div key={i} className="sys-core"><span>core {i}</span><Meter pct={pct} label={`core ${i}`} /><b>{formatNumber(pct, 0)}%</b></div>)}
        </div>
      )}
    </Card>
  );
}

function MemoryCard({ system }) {
  const rows = memoryRows(system);
  const pressure = pressureRows(system);
  return (
    <Card title="Memory and swap">
      {rows.length ? (
        <ul className="sys-mem">
          {rows.map((r) => (
            <li key={r.label}>
              <span>{r.label}</span>
              <Meter pct={r.pct} tone={r.label === 'In use' || r.label === 'Swap used' ? 'usage' : 'down'} label={r.label} />
              <b>{r.text || `${formatBytes(r.bytes)} · ${formatNumber(r.pct, 1)}%`}</b>
            </li>
          ))}
        </ul>
      ) : <p className="ev-dim">The collector did not report memory.</p>}
      <Facts rows={pressure} empty="" />
    </Card>
  );
}

function ProtocolCard({ network }) {
  const groups = protocolHealth(network);
  const problems = groups.reduce((n, g) => n + g.rows.filter((r) => r.tone).length, 0);
  return (
    <Card title="Network protocol health" note={`counted since the host started${problems ? ` · ${problems} to look at` : ''}`} wide>
      {groups.length ? (
        <div className="sys-protocols">
          {groups.map((g) => (
            <div key={g.title} className="sys-proto" role="group" aria-label={g.title}>
              <h4>{g.title}</h4>
              <Facts rows={g.rows} empty="" />
            </div>
          ))}
        </div>
      ) : <p className="ev-dim">The collector did not report protocol counters (they come from /proc/net/snmp).</p>}
    </Card>
  );
}

function InterfacesCard({ network }) {
  const rows = interfaceRows(network);
  return (
    <Card title="Network interfaces" note={rows.length ? `${rows.filter((r) => r.trouble).length} with errors or drops` : ''} wide>
      {rows.length ? (
        <table className="sys-table">
          <thead><tr><th>Interface</th><th>State</th><th>Addresses</th><th>Hardware address</th><th>MTU</th><th>Speed</th><th>Traffic</th><th>Errors</th><th>Drops</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.name} className={r.trouble ? 'warn' : ''}>
                <td><code>{r.name}</code> <span className="ev-dim">{r.kind}</span></td><td><span className={`sys-state ${r.tone}`}>{r.state}</span></td>
                <td>{r.addresses}</td><td>{r.mac}</td><td>{r.mtu}</td><td>{r.speed}</td><td>{r.traffic}</td><td>{r.errors}</td><td>{r.drops}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : <p className="ev-dim">The collector did not report any network interfaces.</p>}
    </Card>
  );
}

function FirewallCard({ network }) {
  const fw = firewallSummary(network);
  return (
    <Card title="Firewall" wide>
      <p className={`sys-raid ${fw.tone}`}>{fw.headline}</p>
      {fw.baseChains.length > 0 && (
        <table className="sys-table">
          <thead><tr><th>Entry point</th><th>Hook</th><th>Default</th><th>Rules</th></tr></thead>
          <tbody>
            {fw.baseChains.map((c) => (
              <tr key={c.name} className={c.tone} title={c.tone ? 'Accepts everything by default and has no rule that stops anything' : undefined}>
                <td><code>{c.name}</code></td><td>{c.hook}</td><td>{c.policy}</td><td>{formatCount(c.rules)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {fw.tables.length > 0 && <Facts rows={fw.tables.map((t) => ({ label: t.name, value: `${formatCount(t.chains)} chains, ${formatCount(t.rules)} rules` }))} />}
    </Card>
  );
}

function StorageCard({ storage }) {
  const devices = blockDevices(storage);
  const raid = raidSummary(storage);
  return (
    <Card title="Storage hardware" wide>
      {devices.length ? (
        <table className="sys-table">
          <thead><tr><th>Device</th><th>Type</th><th>Model</th><th>Size</th><th>Busy</th><th>Avg read</th><th>Avg write</th><th>Read</th><th>Written</th></tr></thead>
          <tbody>
            {devices.map((d) => (
              <tr key={d.name} className={d.tone}>
                <td><code>{d.name}</code></td><td>{d.media}</td><td>{d.model}</td><td>{d.size}</td>
                <td>{d.busy === null ? '—' : `${formatNumber(d.busy, 1)}%`}</td><td>{d.readLatency}</td><td>{d.writeLatency}</td><td>{d.read}</td><td>{d.written}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : <p className="ev-dim">The collector did not report any block devices.</p>}
      <p className={`sys-raid ${raid.tone}`}><b>RAID</b> {raid.text}</p>
      {raid.arrays.length > 0 && <Facts rows={raid.arrays.map((a) => ({ label: a.name, value: `${a.level || 'array'}, ${a.state || 'state unknown'}`, tone: /degrad|fail/i.test(a.state || '') ? 'bad' : '' }))} />}
    </Card>
  );
}

function CollectorCard({ rows }) {
  return (
    <Card title="Collector health" note="what each part of the host's collector last did" wide>
      {rows.length ? (
        <table className="sys-table">
          <thead><tr><th>Part</th><th>State</th><th>Last success</th><th>Last attempt</th><th>Version</th><th>Why not</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.category} className={r.tone === 'bad' ? 'bad' : r.tone === 'warn' ? 'warn' : ''}>
                <td>{r.label}</td><td><span className={`sys-state ${r.tone}`}>{r.words}</span></td>
                <td>{r.lastSuccess ? formatAgo(r.lastSuccess) : 'never'}</td><td>{r.lastAttempt ? formatAgo(r.lastAttempt) : 'never'}</td>
                <td>{r.version}</td><td>{r.reason || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : <p className="ev-dim">No collection status is stored for this host yet.</p>}
    </Card>
  );
}

function DiagnosticsCard({ diagnostics }) {
  const rows = diagnosticsRows(diagnostics.data);
  return (
    <Card title="What the agent can read" note="the agent's own check, refreshed every 30 s">
      {diagnostics.error && !rows.length ? <ErrorLine>{diagnostics.error}</ErrorLine> : null}
      {diagnostics.loading && !rows.length ? <p className="ev-dim"><span className="spinner" /> asking the agent…</p> : <Facts rows={rows} empty="" />}
    </Card>
  );
}

export default function SystemTab({ node, state, onBack, onChangeView }) {
  const diagnostics = usePolling(() => api.getNodeDiagnostics(node.id), [node?.id], DIAGNOSTICS_REFRESH_MS, Boolean(node?.id));
  const data = state.data;
  const nav = <NodeHeaderNav node={node} currentView="system" onViewChange={onChangeView} onBack={onBack} />;
  if (state.loading && !data) return <>{nav}<Empty><span className="spinner" /> loading the system details…</Empty></>;
  if (!data) return <>{nav}<ErrorLine>{state.error || 'No data'}</ErrorLine></>;

  const latest = data.latest;
  const system = agentData(latest, 'system');
  const envelopes = { system: agentPayload(latest, 'system'), storage: agentPayload(latest, 'storage'), network: agentPayload(latest, 'network') };
  const collector = collectorRows(data.status, envelopes);
  const attention = collector.filter((r) => r.tone === 'bad' || r.tone === 'warn').length + pressureRows(system).filter((r) => r.tone).length;
  return (
    <>
      {nav}
      {state.error && <ErrorLine warn>refresh failed: {state.error}</ErrorLine>}
      <div className="inv-summary">
        <span><strong>{collector.filter((r) => r.tone === 'ok').length}</strong> collector parts working</span>
        <span><strong className={attention ? 'bad' : ''}>{attention}</strong> need attention</span>
        <span className="inv-filter ev-dim">hardware, pressure, protocol counters and collector health for this host</span>
      </div>
      <div className="cap-grid sys-grid">
        <Card title="Machine"><Facts rows={machineFacts(system)} empty="The collector did not report the machine's details." /></Card>
        <ProcessorCard system={system} />
        <MemoryCard system={system} />
        <DiagnosticsCard diagnostics={diagnostics} />
        <ProtocolCard network={agentData(latest, 'network')} />
        <InterfacesCard network={agentData(latest, 'network')} />
        <FirewallCard network={agentData(latest, 'network')} />
        <StorageCard storage={agentData(latest, 'storage')} />
        <CollectorCard rows={collector} />
      </div>
    </>
  );
}
