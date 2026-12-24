/** Where Tab must jump to keep focus inside a dialog; null lets the browser move normally. */
export function nextFocusIndex(current, count, backwards) {
  if (count === 0) return -1;
  if (current === -1) return backwards ? count - 1 : 0;
  if (backwards && current === 0) return count - 1;
  if (!backwards && current === count - 1) return 0;
  return null;
}

/** Alt+1 to Alt+8 open screens in sidebar order; Alt+9 opens the command palette. */
const SCREEN_KEYS = ['fleet-overview', 'fleet', 'events', 'logs', 'investigations', 'pcap', 'agent', 'settings'];

export function shortcutFor(event) {
  const match = /^(?:Digit|Numpad)([1-9])$/.exec(event.code || '');
  if (!event.altKey || event.ctrlKey || event.metaKey || !match) return null;
  return match[1] === '9' ? 'palette' : SCREEN_KEYS[Number(match[1]) - 1];
}

/** What the shell may say about the connection. Old data must never read as healthy. */
export function connectionState(fleet) {
  if (!fleet?.error) return null;
  return fleet.data ? 'lost' : 'down';
}

const orMissing = (value) => (value === null || value === undefined || value === '' ? 'not reported' : String(value));
const megabytes = (bytes) => (typeof bytes === 'number' ? `${Math.round(bytes / 1048576)} MB` : null);

/** Only what the host reported about a container; nothing is filled in. */
export function containerFacts(container, hostname) {
  return [
    ['Host', orMissing(hostname)],
    ['Container', orMissing(container.name || container.id)],
    ['ID', orMissing(container.id)],
    ['Runtime', orMissing(container.runtime)],
    ['State', orMissing(container.state || container.status)],
    ['Image', orMissing(container.image)],
    ['Memory in use', orMissing(megabytes(container.metrics?.memory_usage_bytes))],
  ];
}

export function vmFacts(vm, hostname) {
  return [
    ['Host', orMissing(hostname)],
    ['Virtual machine', orMissing(vm.name || vm.vmid)],
    ['Hypervisor', orMissing(vm.runtime || vm.source)],
    ['State', orMissing(vm.state || vm.status)],
    ['Memory in use', orMissing(megabytes(vm.memory_used_bytes ?? vm.memory_bytes))],
  ];
}

/** The text a person must type before an investigation is deleted: its host, or its number. */
export function deleteConfirmation(investigation, hostname) {
  return hostname || investigation.node_hostname || `delete ${investigation.id}`;
}

/** Only alerts can be acknowledged. Anomaly ids come from another table and may repeat alert ids. */
export function acknowledgeable(events) {
  return events.filter((event) => event.event_type === 'alert' && !event.acknowledged_at);
}

/** Why a threshold cannot be edited here, or null when it can. */
export function thresholdLock(threshold, canWrite) {
  if (threshold.evaluated === false) return 'Not checked yet: no worker evaluates this value, so changing it would have no effect.';
  return canWrite ? null : 'Changing thresholds needs the admin role.';
}

const CONSOLE_BADGES = {
  SYS_OK: { label: 'Nothing urgent found', tone: 'green' },
  SYS_WARN: { label: 'Critical alerts recorded', tone: 'red' },
  NET_WARN: { label: 'Findings to review', tone: 'yellow' },
  NO_HITS: { label: 'No matches (not proof of safety)', tone: 'dim' },
  NO_DATA: { label: 'No data to answer from', tone: 'dim' },
  NOT_ANSWERED: { label: 'Question not understood', tone: 'yellow' },
};

/** An unknown or missing code is never shown as healthy. */
export function consoleBadge(code) {
  return CONSOLE_BADGES[code] || { label: code || 'Unknown', tone: 'yellow' };
}

function onActivate(handler) {
  return (event) => {
    if (event.target !== event.currentTarget || (event.key !== 'Enter' && event.key !== ' ')) return;
    event.preventDefault();
    handler(event);
  };
}

/** Makes a text or block that acts like a button work from the keyboard. */
export function clickable(handler) {
  return { role: 'button', tabIndex: 0, onClick: handler, onKeyDown: onActivate(handler) };
}

/** A table row that opens details: focusable, and still a row to screen readers. */
export function rowKeys(handler) {
  return { tabIndex: 0, onClick: handler, onKeyDown: onActivate(handler) };
}

// [words in os-release, label, icon, icon to use if that one fails, css class]; the order matters.
const DISTROS = [
  [['kali'], 'Kali Linux', 'kali', 'debian'], [['mint', 'linuxmint'], 'Linux Mint', 'mint', 'ubuntu'], [['manjaro'], 'Manjaro', 'manjaro', 'arch'],
  [['pop'], 'Pop!_OS', 'pop', 'ubuntu'], [['arch'], 'Arch Linux', 'arch', 'linux'], [['ubuntu'], 'Ubuntu', 'ubuntu', 'linux'],
  [['debian'], 'Debian', 'debian', 'linux'], [['fedora', 'rhel', 'centos', 'rocky', 'almalinux'], 'RedHat/Fedora', 'fedora', 'linux', 'redhat'],
  [['alpine'], 'Alpine', 'alpine', 'linux'],
  // No icon files for these yet: the proper name, with the generic Linux icon.
  [['amzn', 'amazon'], 'Amazon Linux', 'linux', 'linux'], [['opensuse', 'suse', 'sles'], 'SUSE', 'linux', 'linux'],
];

/**
 * The distribution from what is recorded about the host: the os-release it reports now, otherwise
 * the OS type saved when it was registered (all there is for a host that has sent nothing).
 * A hostname is never used to guess one.
 */
export function distroFor(release, savedType) {
  const match = (text) => {
    const words = new Set(text.toLowerCase().split(/[^a-z]+/));
    return DISTROS.find(([names]) => names.some((name) => words.has(name)));
  };
  // ID_LIKE names a relative (Mint is "like" Ubuntu), so it only counts when the host's own names do not.
  const found = match([release?.ID, release?.NAME, release?.PRETTY_NAME].join(' '))
    || match(release?.ID_LIKE || '') || match(savedType || '');
  const [, label, icon, fallback, badge] = found || [null, 'Linux OS', 'linux', 'linux'];
  return { label, img: `/img/${icon}.png`, fallbackImg: `/img/${fallback}.png`, badgeClass: badge || icon };
}
