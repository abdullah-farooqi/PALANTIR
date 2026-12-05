import { Empty } from '../../ui/ui';
import { StatePill } from './shared';

const human = (v) => String(v || 'unknown').replace(/_/g, ' ');

// What each collector feature reads, in plain words (from GitHub main).
const INFO = {
  system: 'CPU, memory and uptime', storage: 'Disks and their activity', network: 'Interfaces and traffic', services: 'systemd services',
  processes: 'Running processes', connections: 'Open network connections', firewall: 'Firewall rules', logs: 'System and application logs',
  cpu_sampling: 'Per-second CPU history', packet_capture: 'Network packet capture',
  docker: 'Docker containers', podman: 'Podman containers', containerd: 'containerd containers', lxc: 'LXC containers', lxd: 'LXD containers', kubernetes: 'Kubernetes pods',
  libvirt: 'KVM virtual machines (libvirt)', proxmox: 'Proxmox virtual machines', virtualbox: 'VirtualBox virtual machines', qemu_processes: 'QEMU processes',
};

function Extra({ item }) {
  const parts = [];
  if (item?.source) parts.push(`source ${item.source}`);
  if (Array.isArray(item?.sources)) parts.push(`sources ${item.sources.join(', ')}`);
  else if (item?.sources && typeof item.sources === 'object') {
    parts.push(Object.entries(item.sources).map(([k, on]) => `${k} ${on ? 'active' : 'inactive'}`).join(', '));
  }
  if (item?.buffer_seconds) parts.push(`buffer ${item.buffer_seconds}s, every ${item.interval_seconds}s`);
  return parts.length ? <span className="inv-dim">{parts.join(' · ')}</span> : null;
}

export function Capabilities({ caps }) {
  const entries = Object.entries(caps || {}).sort(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) return <Empty>No collector capabilities stored for this host yet.</Empty>;

  const ok = entries.filter(([, item]) => item?.status === 'available');
  const off = entries.filter(([, item]) => item?.status !== 'available');

  return (
    <>
      <p className="inv-summary">
        {entries.length} features checked · {ok.length} available · {off.length} not available
      </p>

      {off.length > 0 && (
        <>
          <h3 className="inv-heading">Not available</h3>
          <ul className="inv-caps">
            {off.map(([name, item]) => (
              <li key={name}>
                <span className="cell-mono inv-cap-name">{name}</span>
                <StatePill state={human(item?.status)} />
                {INFO[name] && <span className="inv-dim">{INFO[name]}</span>}
                <span className="inv-cap-why">{item?.reason || 'No reason reported.'}</span>
                <Extra item={item} />
              </li>
            ))}
          </ul>
        </>
      )}

      <h3 className="inv-heading">Available</h3>
      <ul className="inv-caps is-ok">
        {ok.map(([name, item]) => (
          <li key={name}>
            <span className="cell-mono inv-cap-name">{name}</span>
            {INFO[name] && <span className="inv-dim">{INFO[name]}</span>}
            <Extra item={item} />
          </li>
        ))}
      </ul>
    </>
  );
}
