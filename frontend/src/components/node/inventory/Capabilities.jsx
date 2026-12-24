import { Empty } from '../../ui/ui';

// What the collector on the host can read, in the words a person would use.
const INFO = {
  system: 'CPU, memory and uptime', storage: 'Disks and their activity', network: 'Interfaces and traffic', services: 'Services (systemd, OpenRC, runit or SysV)',
  processes: 'Running processes', connections: 'Open network connections', firewall: 'Firewall rules', logs: 'System and application logs',
  cpu_sampling: 'Per-second CPU history', packet_capture: 'Network packet capture',
  docker: 'Docker containers: list, start, stop, restart, logs', podman: 'Podman containers', containerd: 'containerd containers', lxc: 'LXC containers', lxd: 'LXD containers', kubernetes: 'Kubernetes pods',
  libvirt: 'KVM virtual machines (libvirt)', proxmox: 'Proxmox virtual machines', virtualbox: 'VirtualBox virtual machines', qemu_processes: 'QEMU processes',
};
const GROUPS = [
  ['Host data', ['system', 'storage', 'network', 'services', 'processes', 'connections', 'firewall', 'logs', 'cpu_sampling', 'packet_capture']],
  ['Containers', ['docker', 'podman', 'containerd', 'lxc', 'lxd', 'kubernetes']],
  ['Virtual machines', ['libvirt', 'proxmox', 'virtualbox', 'qemu_processes']],
];
const STATUS = {
  available: { label: 'Working', tone: 'ok' },
  not_configured: { label: 'Not set up', tone: 'off' },
  unsupported: { label: 'Not supported', tone: 'off' },
  permission_denied: { label: 'Needs permission', tone: 'bad' },
  unavailable: { label: 'Not working', tone: 'bad' },
};
const statusOf = (item) => STATUS[(item && item.status) || ''] || { label: ((item && item.status) || 'unknown').replaceAll('_', ' '), tone: 'warn' };

function Row({ name, item }) {
  const { label, tone } = statusOf(item);
  const reason = tone === 'ok' ? null : item?.reason;
  return (
    <li className={`cap-row ${tone}`} title={item?.source ? `source: ${item.source}` : undefined}>
      <i aria-hidden="true" />
      <div className="cap-main">
        <span className="cap-name">{name.replaceAll('_', ' ')}</span>
        <span className="cap-info">{INFO[name] || item?.source || ''}</span>
        {reason && <span className="cap-reason">{reason}</span>}
        {item?.buffer_seconds ? <span className="cap-info">keeps {item.buffer_seconds}s, every {item.interval_seconds}s</span> : null}
      </div>
      <span className={`cap-status ${tone}`}>{label}</span>
    </li>
  );
}

export function Capabilities({ caps }) {
  const entries = Object.entries(caps || {});
  if (entries.length === 0) return <Empty>No collector capabilities stored for this node yet.</Empty>;

  const known = new Set(GROUPS.flatMap(([, names]) => names));
  const groups = [
    ...GROUPS.map(([title, names]) => [title, names.filter((n) => caps[n]).map((n) => [n, caps[n]])]),
    ['Other', entries.filter(([name]) => !known.has(name))],
  ].filter(([, list]) => list.length > 0);
  const count = (tone) => entries.filter(([, item]) => statusOf(item).tone === tone).length;
  const attention = count('bad') + count('warn');

  return (
    <div className="cap">
      <div className="inv-summary">
        <span><strong className="ok">{count('ok')}</strong> working</span>
        <span><strong>{count('off')}</strong> not set up</span>
        <span><strong className={attention ? 'bad' : ''}>{attention}</strong> need attention</span>
        <span className="inv-filter ev-dim">what this host&apos;s collector can read</span>
      </div>
      <div className="cap-grid">
        {groups.map(([title, list]) => (
          <section key={title} className="ev-card cap-card" aria-label={title}>
            <h3 className="ev-card-title">{title} <span className="ev-count">{list.length}</span></h3>
            <ul className="cap-list">
              {[...list].sort((a, b) => (statusOf(a[1]).tone === 'ok' ? 0 : 1) - (statusOf(b[1]).tone === 'ok' ? 0 : 1)).map(([name, item]) => <Row key={name} name={name} item={item} />)}
            </ul>
          </section>
        ))}
      </div>
    </div>
  );
}
