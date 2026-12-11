import test from 'node:test';
import assert from 'node:assert/strict';
import {
  blockDevices, collectorRows, containerIo, firewallSummary, interfaceRows, cpuTimes, diagnosticsRows, machineFacts, memoryRows, pressureRows, protocolHealth, raidSummary,
} from '../src/lib/systemDetails.js';

const SYSTEM = {
  hostname: 'PALANTIR-Debian', kernel: '6.12.113+deb13-amd64', architecture: 'x86_64', uptime_seconds: 10898.4,
  os_release: { PRETTY_NAME: 'Debian GNU/Linux 13 (trixie)', VERSION_CODENAME: 'trixie', DEBIAN_VERSION_FULL: '13.7' },
  cpu: { model: '13th Gen Intel(R) Core(TM) i7-1355U', logical_cores: 3, physical_cores: 3, per_core_percent: [0.98, 0.78, 59.5],
         load_average: [0.31, 0.24, 0.15], times: { user: 0.46, system: 0.13, nice: 0, idle: 99.21, iowait: 0.07, irq: 0, softirq: 0.13, steal: 0 } },
  memory: { total_bytes: 2069250048, used_bytes: 884637696, available_bytes: 1184612352, cached_bytes: 803905536, buffers_bytes: 52420608, slab_bytes: 104538112, active_bytes: 1183490048, inactive_bytes: 176250880, free_bytes: 492015616 },
  swap: { total_bytes: 1154478080, used_bytes: 0, percent: 0 },
  vmstat: { pswpin: 0, pswpout: 0, oom_kill: 0, pgmajfault: 4896 },
  virtualization: { vendor: 'innotek GmbH', product: 'VirtualBox', hypervisor: 'VirtualBox', is_virtual: true },
  batteries: [{ name: 'BAT0', status: 'Discharging', percent: 53 }], temperatures: [],
};

const row = (rows, label) => rows.find((r) => r.label === label);

test('machine facts name the system, the hardware and what it runs on', () => {
  const facts = machineFacts(SYSTEM);
  assert.equal(row(facts, 'Operating system').value, 'Debian GNU/Linux 13 (trixie)');
  assert.equal(row(facts, 'Kernel').value, '6.12.113+deb13-amd64');
  assert.equal(row(facts, 'Processor').value, '13th Gen Intel(R) Core(TM) i7-1355U, 3 cores');
  assert.equal(row(facts, 'Runs on').value, 'a virtual machine (VirtualBox, innotek GmbH)');
  assert.equal(row(facts, 'Up for').value, '3h 1m');
  assert.equal(row(facts, 'Battery').value, 'BAT0: 53% (discharging)');
  assert.equal(row(facts, 'Temperature sensors').value, 'none reported');
});

test('machine facts say so when the host is physical, has no battery and the data is missing', () => {
  const facts = machineFacts({ ...SYSTEM, virtualization: { is_virtual: false }, batteries: [], uptime_seconds: 90 });
  assert.equal(row(facts, 'Runs on').value, 'physical hardware');
  assert.equal(row(facts, 'Battery').value, 'none');
  assert.equal(row(facts, 'Up for').value, '1m 30s');
  assert.deepEqual(machineFacts(null), []);
  assert.equal(row(machineFacts({}), 'Operating system').value, 'unknown');
});

test('hyper-threaded processors show physical and logical cores', () => {
  const facts = machineFacts({ ...SYSTEM, cpu: { ...SYSTEM.cpu, physical_cores: 2, logical_cores: 4 } });
  assert.equal(row(facts, 'Processor').value, '13th Gen Intel(R) Core(TM) i7-1355U, 2 cores (4 threads)');
});

test('cpu time is listed busiest first with idle last, and the sum is kept honest', () => {
  const rows = cpuTimes(SYSTEM);
  assert.deepEqual(rows.map((r) => r.key), ['user', 'system', 'softirq', 'iowait', 'nice', 'irq', 'steal', 'idle']);
  assert.equal(rows.at(-1).pct, 99.21);
  assert.equal(rows.find((r) => r.key === 'iowait').label, 'Waiting for disk');
});

test('steal time and waiting for disk are flagged only when they are large', () => {
  const calm = cpuTimes(SYSTEM);
  assert.ok(calm.every((r) => r.tone === ''));
  const busy = cpuTimes({ cpu: { times: { user: 10, system: 5, iowait: 30, steal: 12, idle: 43 } } });
  assert.equal(busy.find((r) => r.key === 'iowait').tone, 'warn');
  assert.equal(busy.find((r) => r.key === 'steal').tone, 'warn');
  assert.deepEqual(cpuTimes(null), []);
});

test('memory rows are shares of the total, and cached memory is not counted as used', () => {
  const rows = memoryRows(SYSTEM);
  assert.equal(row(rows, 'In use').pct, 42.8);
  assert.equal(row(rows, 'Available to programs').pct, 57.2);
  assert.equal(row(rows, 'Cache').bytes, 803905536);
  assert.equal(row(rows, 'Swap used').text, '0 B of 1.15 GB');
  assert.deepEqual(memoryRows(null), []);
});

test('pressure rows warn about killed programs and swapping, not about ordinary page faults', () => {
  assert.ok(pressureRows(SYSTEM).every((r) => r.tone === ''));
  const bad = pressureRows({ ...SYSTEM, vmstat: { pswpin: 10, pswpout: 4000, oom_kill: 2, pgmajfault: 4896 } });
  assert.equal(row(bad, 'Programs killed for lack of memory').tone, 'bad');
  assert.equal(row(bad, 'Memory written to swap').tone, 'warn');
  assert.equal(row(pressureRows(SYSTEM), 'Memory read from disk (major faults)').value, '4,896');
});

const NETWORK = { protocol_counters: {
  Tcp: { ActiveOpens: 100, PassiveOpens: 50, CurrEstab: 7, InSegs: 5000, OutSegs: 1000, RetransSegs: 60, AttemptFails: 3, EstabResets: 2, OutRsts: 9, InErrs: 0, InCsumErrors: 0 },
  Udp: { InDatagrams: 40, OutDatagrams: 30, NoPorts: 5, InErrors: 0, RcvbufErrors: 4, SndbufErrors: 0 },
  Icmp: { InMsgs: 10, OutMsgs: 12, InErrors: 0, InDestUnreachs: 3 },
  Ip: { InReceives: 9000, InDelivers: 8990, OutRequests: 8000, InHdrErrors: 0, InAddrErrors: 1, InDiscards: 0, OutDiscards: 50, OutNoRoutes: 40, ReasmFails: 0, FragFails: 0 },
} };

test('protocol health groups the counters in plain words and marks the troubled ones', () => {
  const groups = protocolHealth(NETWORK);
  assert.deepEqual(groups.map((g) => g.title), ['TCP', 'UDP', 'ICMP', 'IP']);
  const tcp = groups[0].rows;
  assert.equal(row(tcp, 'Segments sent again').value, '60');
  assert.equal(row(tcp, 'Segments sent again').tone, 'bad'); // 6% of what was sent
  assert.equal(row(tcp, 'Connections that never opened').tone, 'warn');
  assert.equal(row(tcp, 'Open now').tone, '');
  assert.equal(row(groups[1].rows, 'Datagrams dropped for a full buffer').tone, 'warn');
  assert.equal(row(groups[1].rows, 'Datagrams for a closed port').tone, '');
  assert.equal(row(groups[3].rows, 'Packets with no route').tone, 'warn');
  assert.equal(row(groups[3].rows, 'Packets with a wrong address').tone, 'warn');
});

test('a little retransmission is not a problem, and a missing group is skipped', () => {
  const quiet = protocolHealth({ protocol_counters: { Tcp: { OutSegs: 100000, RetransSegs: 50 } } });
  assert.equal(row(quiet[0].rows, 'Segments sent again').tone, '');
  assert.deepEqual(protocolHealth({ protocol_counters: {} }), []);
  assert.deepEqual(protocolHealth(null), []);
  assert.deepEqual(protocolHealth({ protocol_counters: { Tcp: 'x', Udp: { NoPorts: 'abc', InDatagrams: -1 } } }), []); // nothing readable is left
  assert.deepEqual(protocolHealth({ protocol_counters: { Tcp: 'x', Udp: { NoPorts: 'abc', InDatagrams: 4 } } }).map((g) => g.title), ['UDP']);
});

const STORAGE = {
  block_devices: [{ kind: 'disk', name: 'sda', model: 'VBOX HARDDISK', removable: false, rotational: true, size_bytes: 21474836480 },
                  { kind: 'disk', name: 'nvme0n1', model: 'Samsung', removable: false, rotational: false, size_bytes: 512110190592 },
                  { kind: 'disk', name: 'sdb', model: 'USB', removable: true, rotational: true, size_bytes: 8000000000 }],
  disk_io: [{ device: 'sda', busy_pct: 0.2, read_count: 17099, write_count: 42668, read_time_ms: 11099, write_time_ms: 37960, read_bytes: 817369088, write_bytes: 604516352, read_iops: 0, write_iops: 0.8 },
            { device: 'nvme0n1', busy_pct: 91, read_count: 0, write_count: 100, read_time_ms: 0, write_time_ms: 5000, read_bytes: 0, write_bytes: 5, read_iops: 0, write_iops: 9 }],
  raid_status: { state: 'unsupported', reason: 'No software RAID arrays were found in /proc/mdstat.' }, raid_details: { arrays: [], detected: false },
};

test('block devices say what kind of storage each is and how it is doing', () => {
  const devices = blockDevices(STORAGE);
  assert.deepEqual(devices.map((d) => d.name), ['sda', 'nvme0n1', 'sdb']);
  assert.equal(devices[0].media, 'Hard disk');
  assert.equal(devices[1].media, 'SSD');
  assert.equal(devices[2].media, 'Removable hard disk');
  assert.equal(devices[0].size, '21.5 GB');
  assert.equal(devices[0].readLatency, '0.6 ms');
  assert.equal(devices[0].writeLatency, '0.9 ms');
  assert.equal(devices[1].readLatency, '—');
  assert.equal(devices[1].tone, 'warn'); // busy 91%
  assert.equal(devices[2].readLatency, '—'); // no counters for it
  assert.deepEqual(blockDevices(null), []);
});

test('raid is reported plainly, with the reason when there is none', () => {
  assert.deepEqual(raidSummary(STORAGE), { tone: 'off', text: 'No software RAID arrays were found in /proc/mdstat.', arrays: [] });
  const degraded = raidSummary({ raid_status: { state: 'degraded' }, raid_details: { detected: true, arrays: [{ name: 'md0', state: 'degraded', level: 'raid1' }] } });
  assert.equal(degraded.tone, 'bad');
  assert.equal(degraded.arrays[0].name, 'md0');
  assert.equal(raidSummary(null).text, 'Not reported');
});

const STATUS = { categories: [
  { category: 'system', label: 'System', status: 'available', last_attempt_at: '2026-12-10T17:01:25Z', last_success_at: '2026-12-10T17:01:25Z', error_message: null },
  { category: 'services', label: 'Services', status: 'unavailable', last_attempt_at: '2026-12-10T17:01:20Z', last_success_at: '2026-12-09T10:00:00Z', error_message: 'no D-Bus socket' },
  { category: 'vms', label: 'Virtual machines', status: 'not_configured', last_attempt_at: null, last_success_at: null, error_message: null },
  { category: 'network', label: 'Network', status: 'stale', last_attempt_at: null, last_success_at: '2026-12-10T10:00:00Z', error_message: null },
] };
const ENVELOPES = { system: { collector_version: '0.1.0', schema_version: '1.0' } };

test('collector rows show each category, worst first, with the reason and the versions where known', () => {
  const rows = collectorRows(STATUS, ENVELOPES);
  assert.deepEqual(rows.map((r) => r.category), ['network', 'services', 'vms', 'system']); // everything that is not working first
  const services = rows.find((r) => r.category === 'services');
  assert.deepEqual([services.words, services.tone, services.reason], ['Not working', 'bad', 'no D-Bus socket']);
  assert.equal(rows.find((r) => r.category === 'system').version, '0.1.0 (schema 1.0)');
  assert.equal(rows.find((r) => r.category === 'vms').tone, 'off');
  assert.equal(rows.find((r) => r.category === 'network').tone, 'warn');
  assert.equal(rows.find((r) => r.category === 'network').version, '—');
  assert.deepEqual(collectorRows(null, null), []);
});

const DIAG = {
  agent_version: '0.1.0', readable: { cpu_counters: true, network_counters: true, mounts: false, journal: true },
  cpu_sampler: { running: true, samples_buffered: 900, current_cpu_pct: 1.5, last_error: null },
  rate_sampler: { running: false, fresh: false, processes_measured: 0, last_error: 'boom' },
  interfaces: ['eth0'], token_configured: true, sockets: { docker: true, lxd: false, libvirt: false, dbus: true },
  tools: { tcpdump: true, nft: false }, virtualization: { is_virtual: true },
};

test('diagnostics rows turn the agent self-check into things to read and to fix', () => {
  const rows = diagnosticsRows(DIAG);
  assert.equal(row(rows, 'Can read host mounts').tone, 'bad');
  assert.equal(row(rows, 'Can read host mounts').value, 'no');
  assert.equal(row(rows, 'Process rate sampler').value, 'stopped: boom');
  assert.equal(row(rows, 'Process rate sampler').tone, 'bad');
  assert.equal(row(rows, 'CPU sampler').value, 'running, 900 samples buffered');
  assert.equal(row(rows, 'Container and VM sockets').value, 'docker, dbus found; lxd, libvirt missing');
  assert.equal(row(rows, 'Tools installed').value, 'tcpdump; missing: nft');
  assert.equal(row(rows, 'Agent version').value, '0.1.0');
  assert.deepEqual(diagnosticsRows(null), []);
});

test('container io shows traffic, disk activity and process count, and says when the network is shared with the host', () => {
  const busy = containerIo({ pids: 14, net_rx_bytes: 5000, net_tx_bytes: 2000000, block_read_bytes: 0, block_write_bytes: 214749184 }, ['bridge']);
  assert.deepEqual(busy, { net: '5.00 KB in · 2.00 MB out', disk: '0 B read · 215 MB written', pids: '14' });
  assert.equal(containerIo({ net_rx_bytes: null, net_tx_bytes: null }, ['host']).net, 'shared with the host');
  assert.equal(containerIo({ net_rx_bytes: null, net_tx_bytes: null }, []).net, '—');
  assert.deepEqual(containerIo(null, null), { net: '—', disk: '—', pids: '—' });
  assert.equal(containerIo({ pids: 'x', block_read_bytes: 'y' }, []).pids, '—');
});

const IFACES = { interface_rows: [
  { name: 'lo', kind: 'loopback', state: 'unknown', is_loopback: true, mac: '00:00:00:00:00:00', mtu: 65536, addresses: [{ family: 'ipv4', address: '127.0.0.1', netmask: '255.0.0.0' }], bytes_recv: 100, bytes_sent: 100, packets_recv: 1, packets_sent: 1, errors_in: 0, errors_out: 0, drops_in: 0, drops_out: 0 },
  { name: 'enp0s3', kind: 'ethernet', state: 'up', is_loopback: false, mac: '08:00:27:b7:51:91', mtu: 1500, speed_mbps: 1000,
    addresses: [{ family: 'ipv6', address: 'fe80::1', netmask: 'ffff:ffff:ffff:ffff::' }, { family: 'ipv4', address: '10.0.2.15', netmask: '255.255.255.0' }, { family: 'ipv6', address: 'fd00::2', netmask: 'ffff:ffff:ffff:ffff::' }, { family: 'ipv6', address: 'fd00::3', netmask: 'ffff:ffff:ffff:ffff::' }],
    bytes_recv: 2325225, bytes_sent: 188878, packets_recv: 2317, packets_sent: 1918, errors_in: 2, errors_out: 0, drops_in: 0, drops_out: 5 },
  { name: 'enp0s8', kind: 'ethernet', state: 'down', mac: '08:00:27:aa:bb:cc', mtu: 1500, addresses: [], bytes_recv: 0, bytes_sent: 0, errors_in: 0, errors_out: 0, drops_in: 0, drops_out: 0 },
] };

test('interface rows give address, hardware, speed and trouble for each interface, real ones first', () => {
  const rows = interfaceRows(IFACES);
  assert.deepEqual(rows.map((r) => r.name), ['enp0s3', 'enp0s8', 'lo']);
  const eth = rows[0];
  assert.equal(eth.addresses, '10.0.2.15, fe80::1, fd00::2 (+1 more)'); // IPv4 first, three shown
  assert.deepEqual([eth.mac, eth.mtu, eth.speed, eth.state, eth.tone], ['08:00:27:b7:51:91', '1500', '1 Gb/s', 'up', 'ok']);
  assert.deepEqual([eth.traffic, eth.errors, eth.drops], ['2.33 MB in · 189 KB out', '2', '5']);
  assert.equal(eth.trouble, true);
  assert.equal(rows[1].tone, 'warn'); // down
  assert.equal(rows[1].addresses, 'none');
  assert.equal(rows[1].speed, '—');
  assert.equal(rows[2].tone, 'off');
  assert.equal(rows[2].mac, '—'); // an all-zero address is not a hardware address
  assert.deepEqual(interfaceRows(null), []);
  assert.deepEqual(interfaceRows({ interfaces: { eth0: { state: 'up', mtu: 1500, addresses: [] } } }).map((r) => r.name), ['eth0']);
});

const NFT = { status: 'available', ruleset: { nftables: [
  { metainfo: { version: '1.1.3' } },
  { table: { family: 'inet', name: 'filter' } },
  { chain: { family: 'inet', table: 'filter', name: 'input', type: 'filter', hook: 'input', prio: 0, policy: 'drop' } },
  { chain: { family: 'inet', table: 'filter', name: 'forward', type: 'filter', hook: 'forward', prio: 0, policy: 'accept' } },
  { chain: { family: 'inet', table: 'filter', name: 'helper' } },
  { rule: { family: 'inet', table: 'filter', chain: 'input', expr: [] } },
  { rule: { family: 'inet', table: 'filter', chain: 'input', expr: [] } },
  { rule: { family: 'inet', table: 'filter', chain: 'helper', expr: [] } },
  { table: { family: 'ip', name: 'nat' } },
  { chain: { family: 'ip', table: 'nat', name: 'DOCKER' } },
] } };

test('firewall summary counts tables, chains and rules and shows the default of each base chain', () => {
  const fw = firewallSummary({ firewall: NFT });
  assert.deepEqual([fw.tone, fw.headline], ['ok', 'nftables 1.1.3: 2 tables, 4 chains, 3 rules']);
  assert.deepEqual(fw.tables.map((t) => [t.name, t.chains, t.rules]), [['inet filter', 3, 3], ['ip nat', 1, 0]]);
  assert.deepEqual(fw.baseChains.map((c) => [c.name, c.hook, c.policy, c.rules]), [['inet filter input', 'input', 'drop', 2], ['inet filter forward', 'forward', 'accept', 0]]);
  assert.equal(fw.baseChains[1].tone, 'warn'); // forwards everything by default and has no rule to stop it
  assert.equal(fw.baseChains[0].tone, '');
});

test('firewall summary says plainly when there is no ruleset, no permission or no data', () => {
  assert.deepEqual([firewallSummary({ firewall: { status: 'available', ruleset: { nftables: [{ metainfo: { version: '1.1' } }] } } }).tone, firewallSummary({ firewall: { status: 'available', ruleset: { nftables: [{ metainfo: {} }] } } }).headline], ['warn', 'No firewall rules are loaded']);
  assert.deepEqual([firewallSummary({ firewall: { status: 'unavailable', reason: 'nft needs root' } }).tone, firewallSummary({ firewall: { status: 'unavailable', reason: 'nft needs root' } }).headline], ['bad', 'The firewall could not be read: nft needs root']);
  assert.equal(firewallSummary(null).headline, 'The collector did not report the firewall');
  assert.equal(firewallSummary({ firewall: { status: 'available', ruleset: { nftables: 'x' } } }).tone, 'warn');
  assert.equal(firewallSummary({ firewall: { status: 'available', ruleset: { nftables: [null, 5, { table: 'x' }, { chain: null }] } } }).tables.length, 0);
});
