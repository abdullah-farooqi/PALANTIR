// Plain-language views of what the host's collector reports about the machine itself: hardware, time spent, memory
// pressure, network protocol counters, storage hardware and the collector's own health. Pure functions, no fetching.
import { formatBytes, formatCount, formatDuration, formatNumber } from './format.js';

const obj = (value) => (value && typeof value === 'object' && !Array.isArray(value) ? value : {});
const num = (value) => (Number.isFinite(Number(value)) && value !== null && value !== '' ? Number(value) : null);
const fact = (label, value, tone = '') => ({ label, value, tone });

// ---- machine ------------------------------------------------------------------------------------------------------

export function machineFacts(system) {
  if (!system) return [];
  const os = obj(system.os_release);
  const cpu = obj(system.cpu);
  const virtual = obj(system.virtualization);
  const physical = num(cpu.physical_cores);
  const logical = num(cpu.logical_cores);
  const cores = physical && logical && logical > physical ? `${physical} cores (${logical} threads)` : `${physical || logical || '?'} cores`;
  const battery = (Array.isArray(system.batteries) ? system.batteries : [])
    .map((b) => `${b.name}: ${formatNumber(b.percent, 0)}% (${String(b.status || 'unknown').toLowerCase()})`).join('; ');
  const sensors = (Array.isArray(system.temperatures) ? system.temperatures : []).length;
  const uptime = num(system.uptime_seconds);
  const runsOn = virtual.is_virtual
    ? `a virtual machine (${[virtual.hypervisor || virtual.product, virtual.vendor].filter(Boolean).join(', ') || 'hypervisor unknown'})`
    : 'physical hardware';
  return [
    fact('Host name', system.hostname || 'unknown'),
    fact('Operating system', os.PRETTY_NAME || os.NAME || 'unknown'),
    fact('Kernel', system.kernel || 'unknown'),
    fact('Architecture', system.architecture || 'unknown'),
    fact('Processor', `${cpu.model || 'unknown processor'}, ${cores}`),
    fact('Runs on', runsOn),
    fact('Up for', uptime === null ? 'unknown' : formatDuration(uptime * 1000)),
    fact('Battery', battery || 'none'),
    fact('Temperature sensors', sensors ? `${sensors} reporting` : 'none reported'),
  ];
}

// ---- cpu and memory ------------------------------------------------------------------------------------------------

const CPU_LABELS = {
  user: 'Programs', system: 'Kernel', softirq: 'Network and timers (soft interrupts)', iowait: 'Waiting for disk',
  nice: 'Low-priority programs', irq: 'Hardware interrupts', steal: 'Taken by the hypervisor', idle: 'Idle',
};
const CPU_ORDER = ['user', 'system', 'softirq', 'iowait', 'nice', 'irq', 'steal'];
const CPU_WARN = { iowait: 20, steal: 10 }; // percent of time; below this it is ordinary

export function cpuTimes(system) {
  const times = obj(obj(system).cpu).times;
  if (!times || typeof times !== 'object') return [];
  const rows = CPU_ORDER.filter((key) => num(times[key]) !== null).map((key) => ({ key, label: CPU_LABELS[key], pct: num(times[key]), tone: num(times[key]) >= (CPU_WARN[key] || Infinity) ? 'warn' : '' }));
  rows.sort((a, b) => b.pct - a.pct || CPU_ORDER.indexOf(a.key) - CPU_ORDER.indexOf(b.key));
  if (num(times.idle) !== null) rows.push({ key: 'idle', label: CPU_LABELS.idle, pct: num(times.idle), tone: '' });
  return rows;
}

export function memoryRows(system) {
  const memory = obj(obj(system).memory);
  const swap = obj(obj(system).swap);
  const total = num(memory.total_bytes);
  if (!total) return [];
  const share = (bytes) => (num(bytes) === null ? null : Math.round((bytes / total) * 1000) / 10);
  const rows = [
    { label: 'In use', bytes: memory.used_bytes, pct: num(memory.percent) ?? share(memory.used_bytes) },
    { label: 'Available to programs', bytes: memory.available_bytes, pct: share(memory.available_bytes) },
    { label: 'Cache', bytes: memory.cached_bytes, pct: share(memory.cached_bytes) },
    { label: 'Buffers', bytes: memory.buffers_bytes, pct: share(memory.buffers_bytes) },
    { label: 'Kernel data (slab)', bytes: memory.slab_bytes, pct: share(memory.slab_bytes) },
    { label: 'Recently used', bytes: memory.active_bytes, pct: share(memory.active_bytes) },
    { label: 'Not recently used', bytes: memory.inactive_bytes, pct: share(memory.inactive_bytes) },
    { label: 'Completely free', bytes: memory.free_bytes, pct: share(memory.free_bytes) },
  ].filter((row) => num(row.bytes) !== null);
  if (num(swap.total_bytes)) rows.push({ label: 'Swap used', bytes: swap.used_bytes, pct: num(swap.percent), text: `${formatBytes(swap.used_bytes)} of ${formatBytes(swap.total_bytes)}` });
  return rows;
}

export function pressureRows(system) {
  const vm = obj(obj(system).vmstat);
  const rows = [];
  const add = (label, key, tone, hint) => num(vm[key]) !== null && rows.push({ label, value: formatCount(vm[key]), tone: num(vm[key]) > 0 ? tone : '', hint });
  add('Programs killed for lack of memory', 'oom_kill', 'bad', 'Since boot. Anything above zero means the machine ran out of memory.');
  add('Memory written to swap', 'pswpout', 'warn', 'Pages pushed out to disk since boot; a lot means too little memory.');
  add('Memory read back from swap', 'pswpin', 'warn', 'Pages brought back from disk since boot.');
  if (num(vm.pgmajfault) !== null) rows.push({ label: 'Memory read from disk (major faults)', value: formatCount(vm.pgmajfault), tone: '', hint: 'Normal while programs start; only a steady climb is a concern.' });
  return rows;
}

// ---- network protocol counters --------------------------------------------------------------------------------------

// [counter, plain label, how it is judged]: 'any' warns on a non-zero count, 'retrans' compares with segments sent, '' only shows it.
const PROTOCOLS = [
  ['TCP', 'Tcp', [['ActiveOpens', 'Connections opened by this host'], ['PassiveOpens', 'Connections accepted'], ['CurrEstab', 'Open now'],
    ['InSegs', 'Segments received'], ['OutSegs', 'Segments sent'], ['RetransSegs', 'Segments sent again', 'retrans'],
    ['AttemptFails', 'Connections that never opened', 'any'], ['EstabResets', 'Connections reset by the other side', 'any'],
    ['OutRsts', 'Resets sent', ''], ['InErrs', 'Damaged segments received', 'any'], ['InCsumErrors', 'Segments failing the checksum', 'any']]],
  ['UDP', 'Udp', [['InDatagrams', 'Datagrams received'], ['OutDatagrams', 'Datagrams sent'], ['NoPorts', 'Datagrams for a closed port', ''],
    ['InErrors', 'Damaged datagrams received', 'any'], ['RcvbufErrors', 'Datagrams dropped for a full buffer', 'any'],
    ['SndbufErrors', 'Datagrams not sent for a full buffer', 'any']]],
  ['ICMP', 'Icmp', [['InMsgs', 'Messages received'], ['OutMsgs', 'Messages sent'], ['InDestUnreachs', '"Unreachable" replies received', ''], ['InErrors', 'Damaged messages received', 'any']]],
  ['IP', 'Ip', [['InReceives', 'Packets received'], ['InDelivers', 'Packets delivered to programs'], ['OutRequests', 'Packets sent'],
    ['InHdrErrors', 'Packets with a damaged header', 'any'], ['InAddrErrors', 'Packets with a wrong address', 'any'], ['InDiscards', 'Received packets dropped', 'any'],
    ['OutDiscards', 'Packets dropped before sending', 'any'], ['OutNoRoutes', 'Packets with no route', 'any'],
    ['ReasmFails', 'Fragments that could not be put together', 'any'], ['FragFails', 'Packets that could not be fragmented', 'any']]],
];
const RETRANS_WARN = 0.02; // a fiftieth of segments sent again is the usual line between noise and a lossy path
const RETRANS_BAD = 0.05;

export function protocolHealth(network) {
  const counters = obj(obj(network).protocol_counters);
  return PROTOCOLS.flatMap(([title, key, wanted]) => {
    const group = obj(counters[key]);
    const rows = wanted.filter(([name]) => num(group[name]) !== null && num(group[name]) >= 0).map(([name, label, judge]) => {
      const value = num(group[name]);
      let tone = '';
      if (judge === 'any' && value > 0) tone = 'warn';
      if (judge === 'retrans' && num(group.OutSegs)) {
        const share = value / group.OutSegs;
        tone = share >= RETRANS_BAD ? 'bad' : share >= RETRANS_WARN ? 'warn' : '';
      }
      return { label, value: formatCount(value), tone };
    });
    return rows.length ? [{ title, rows }] : [];
  });
}

// ---- storage ---------------------------------------------------------------------------------------------------------

const latency = (ms, count) => (num(count) > 0 && num(ms) !== null ? `${formatNumber(ms / count, 1)} ms` : '—');
const BUSY_WARN = 80;

export function blockDevices(storage) {
  const io = Object.fromEntries((Array.isArray(obj(storage).disk_io) ? storage.disk_io : []).map((d) => [d.device, d]));
  return (Array.isArray(obj(storage).block_devices) ? storage.block_devices : []).map((d) => {
    const stats = obj(io[d.name]);
    const media = d.rotational ? 'Hard disk' : 'SSD';
    return {
      name: d.name, kind: d.kind, model: d.model || '—', size: formatBytes(d.size_bytes),
      media: d.removable ? `Removable ${media.toLowerCase()}` : media, removable: Boolean(d.removable),
      busy: num(stats.busy_pct), readLatency: latency(stats.read_time_ms, stats.read_count), writeLatency: latency(stats.write_time_ms, stats.write_count),
      read: formatBytes(stats.read_bytes), written: formatBytes(stats.write_bytes),
      tone: num(stats.busy_pct) >= BUSY_WARN ? 'warn' : '',
    };
  });
}

export function raidSummary(storage) {
  const status = obj(obj(storage).raid_status);
  if (!status.state) return { tone: 'off', text: 'Not reported', arrays: [] };
  const arrays = (Array.isArray(obj(obj(storage).raid_details).arrays) ? storage.raid_details.arrays : []).map((a) => ({ name: a.name, state: a.state, level: a.level }));
  const bad = /degrad|fail|inactive|recover|resync/i.test(`${status.state} ${arrays.map((a) => a.state).join(' ')}`);
  if (status.state === 'unsupported') return { tone: 'off', text: status.reason || 'No software RAID found', arrays };
  return { tone: bad ? 'bad' : 'ok', text: status.reason || `RAID ${status.state}`, arrays };
}

// ---- the collector ----------------------------------------------------------------------------------------------------

const STATE_TONE = { available: 'ok', stale: 'warn', unknown: 'warn', not_configured: 'off', unsupported: 'off', unavailable: 'bad', permission_denied: 'bad' };
const STATE_WORDS = { available: 'Working', stale: 'Out of date', unknown: 'Not heard from', not_configured: 'Not set up', unsupported: 'Not supported', unavailable: 'Not working', permission_denied: 'Needs permission' };

/**
 * One row per category the host's collector gathers.
 * `status`: the API's collection-status answer ({ categories: [...] }); `envelopes`: { category: newest collector payload }, for versions.
 */
export function collectorRows(status, envelopes) {
  const versions = obj(envelopes);
  return (Array.isArray(obj(status).categories) ? status.categories : []).map((c) => {
    const env = obj(versions[c.category]);
    return {
      category: c.category, label: c.label || c.category, state: c.status || 'unknown', words: STATE_WORDS[c.status] || String(c.status || 'unknown').replaceAll('_', ' '),
      tone: STATE_TONE[c.status] || 'warn', reason: c.error_message || '',
      version: env.collector_version ? `${env.collector_version} (schema ${env.schema_version || '?'})` : '—',
      lastSuccess: c.last_success_at || null, lastAttempt: c.last_attempt_at || null,
    };
  }).sort((a, b) => (a.tone === 'ok') - (b.tone === 'ok') || a.category.localeCompare(b.category));
}

const list = (names) => names.join(', ');

export function diagnosticsRows(diag) {
  if (!diag || typeof diag !== 'object') return [];
  const readable = obj(diag.readable);
  const yes = (label, ok) => fact(label, ok ? 'yes' : 'no', ok ? '' : 'bad');
  const sampler = (label, s, extra) => {
    const state = obj(s);
    const text = state.running ? `running${extra(state)}` : `stopped${state.last_error ? `: ${state.last_error}` : ''}`;
    return fact(label, text, state.running ? '' : 'bad');
  };
  const sockets = Object.entries(obj(diag.sockets));
  const found = sockets.filter(([, f]) => f).map(([n]) => n);
  const notFound = sockets.filter(([, f]) => !f).map(([n]) => n);
  const tools = Object.entries(obj(diag.tools));
  const missing = tools.filter(([, found]) => !found).map(([name]) => name);
  return [
    fact('Agent version', diag.agent_version || 'unknown'),
    yes('Can read CPU counters', readable.cpu_counters),
    yes('Can read network counters', readable.network_counters),
    yes('Can read host mounts', readable.mounts),
    yes('Can read the system journal', readable.journal),
    sampler('CPU sampler', diag.cpu_sampler, (s) => `, ${formatCount(s.samples_buffered)} samples buffered`),
    sampler('Process rate sampler', diag.rate_sampler, (s) => (s.fresh ? `, ${formatCount(s.processes_measured)} processes measured` : ', not fresh')),
    fact('Container and VM sockets', `${list(found) || 'none'} found${notFound.length ? `; ${list(notFound)} missing` : ''}`),
    fact('Tools installed', `${list(tools.filter(([, f]) => f).map(([n]) => n)) || 'none'}${missing.length ? `; missing: ${list(missing)}` : ''}`),
    fact('Network interfaces seen', (Array.isArray(diag.interfaces) ? diag.interfaces : []).join(', ') || 'none'),
    fact('Agent token', diag.token_configured ? 'set' : 'not set', diag.token_configured ? '' : 'warn'),
  ];
}

// ---- containers -------------------------------------------------------------------------------------------

/** Network, disk and process figures of one container, as short text. `networks`: the container's network names. */
export function containerIo(metrics, networks) {
  const m = obj(metrics);
  const rx = num(m.net_rx_bytes);
  const tx = num(m.net_tx_bytes);
  const read = num(m.block_read_bytes);
  const written = num(m.block_write_bytes);
  const shared = Array.isArray(networks) && networks.includes('host');
  return {
    net: rx !== null || tx !== null ? `${formatBytes(rx || 0)} in · ${formatBytes(tx || 0)} out` : shared ? 'shared with the host' : '—',
    disk: read !== null || written !== null ? `${formatBytes(read || 0)} read · ${formatBytes(written || 0)} written` : '—',
    pids: num(m.pids) !== null ? formatCount(m.pids) : '—',
  };
}

// ---- network interfaces and firewall ------------------------------------------------------------------------------------

const speedText = (mbps) => (num(mbps) > 0 ? (mbps >= 1000 ? `${formatNumber(mbps / 1000, 1)} Gb/s` : `${formatNumber(mbps, 0)} Mb/s`) : '—');
const isLoopback = (i) => i.is_loopback === true || i.kind === 'loopback' || i.name === 'lo';

export function interfaceRows(network) {
  const n = obj(network);
  const source = Array.isArray(n.interface_rows) ? n.interface_rows : Object.entries(obj(n.interfaces)).map(([name, i]) => ({ name, ...obj(i) }));
  return source.filter((i) => i && typeof i === 'object' && i.name).map((i) => {
    const addresses = (Array.isArray(i.addresses) ? i.addresses : []).filter((a) => a && a.address)
      .sort((a, b) => (a.family === 'ipv4' ? 0 : 1) - (b.family === 'ipv4' ? 0 : 1)).map((a) => a.address);
    const errors = (num(i.errors_in) || 0) + (num(i.errors_out) || 0);
    const drops = (num(i.drops_in) || 0) + (num(i.drops_out) || 0);
    const loop = isLoopback(i);
    return {
      name: i.name, kind: i.kind || '—', state: i.state || 'unknown', loopback: loop,
      tone: loop ? 'off' : i.state === 'up' ? 'ok' : 'warn',
      mac: i.mac && !/^(00:){5}00$/.test(i.mac) ? i.mac : '—', mtu: num(i.mtu) !== null ? String(i.mtu) : '—', speed: speedText(i.speed_mbps),
      addresses: addresses.length ? `${addresses.slice(0, 3).join(', ')}${addresses.length > 3 ? ` (+${addresses.length - 3} more)` : ''}` : 'none',
      traffic: `${formatBytes(i.bytes_recv)} in · ${formatBytes(i.bytes_sent)} out`, errors: formatCount(errors), drops: formatCount(drops), trouble: errors > 0 || drops > 0,
    };
  }).sort((a, b) => a.loopback - b.loopback || a.name.localeCompare(b.name));
}

const BASE_CHAIN_WATCH = new Set(['input', 'forward']); // an accept-everything default here, with no rule to stop anything, is worth a look

export function firewallSummary(network) {
  const fw = obj(obj(network).firewall);
  const none = (tone, headline) => ({ tone, headline, tables: [], baseChains: [] });
  if (!fw.status) return none('off', 'The collector did not report the firewall');
  if (fw.status !== 'available') return none('bad', `The firewall could not be read${fw.reason ? `: ${fw.reason}` : ''}`);
  const items = obj(fw.ruleset).nftables;
  if (!Array.isArray(items)) return none('warn', 'The firewall ruleset was in an unexpected form');
  const tables = new Map();
  const chains = new Map();
  let version = '';
  items.forEach((item) => {
    const o = obj(item);
    if (o.metainfo && obj(o.metainfo).version) version = String(obj(o.metainfo).version);
    const t = obj(o.table);
    if (t.name) tables.set(`${t.family} ${t.name}`, { name: `${t.family} ${t.name}`, chains: 0, rules: 0 });
    const c = obj(o.chain);
    if (c.name && c.table) chains.set(`${c.family} ${c.table} ${c.name}`, { ...c, key: `${c.family} ${c.table} ${c.name}`, rules: 0 });
  });
  let ruleCount = 0;
  items.forEach((item) => {
    const r = obj(obj(item).rule);
    if (!r.chain) return;
    ruleCount += 1;
    const chain = chains.get(`${r.family} ${r.table} ${r.chain}`);
    if (chain) chain.rules += 1;
  });
  chains.forEach((chain) => {
    const table = tables.get(`${chain.family} ${chain.table}`);
    if (table) { table.chains += 1; table.rules += chain.rules; }
  });
  if (!tables.size && !ruleCount) return none('warn', 'No firewall rules are loaded');
  const baseChains = [...chains.values()].filter((c) => c.hook).map((c) => {
    const policy = c.policy || 'accept';
    return { name: c.key, hook: c.hook, policy, rules: c.rules, tone: policy === 'accept' && c.rules === 0 && BASE_CHAIN_WATCH.has(c.hook) ? 'warn' : '' };
  });
  return {
    tone: 'ok', headline: `nftables${version ? ` ${version}` : ''}: ${tables.size} tables, ${chains.size} chains, ${ruleCount} rules`,
    tables: [...tables.values()], baseChains,
  };
}
