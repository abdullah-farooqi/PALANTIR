// Wording for the facts GET /fleet/hosts sends per host (cloud, reboot_required, time_synchronized).
// Pure functions so node --test can check them without a browser.

const PROVIDER_NAMES = {
  aws: 'AWS',
  gcp: 'Google Cloud',
  azure: 'Azure',
  oracle: 'Oracle Cloud',
  digitalocean: 'DigitalOcean',
  hetzner: 'Hetzner',
  vultr: 'Vultr',
  alibaba: 'Alibaba Cloud',
};

const text = (value) => (typeof value === 'string' && value ? value : null);

/** "AWS · t3.micro · ap-southeast-2", or null when the host is not known to be in a cloud. */
export function cloudLabel(cloud) {
  const provider = text(cloud?.provider);
  if (!provider) return null;
  const parts = [PROVIDER_NAMES[provider] || provider, text(cloud.instance_type), text(cloud.region)];
  return parts.filter(Boolean).join(' · ');
}

/**
 * Warnings worth a line on the card. Only a definite answer counts: null means the host could not tell
 * (no reboot marker on RHEL, an unsupported clock check), and that is not a problem to show.
 */
export function hostNotices(host) {
  const notices = [];
  if (host?.reboot_required === true) {
    notices.push({ key: 'reboot', text: 'Reboot pending', title: 'Updates are installed but need a reboot to take effect.' });
  }
  if (host?.time_synchronized === false) {
    notices.push({ key: 'clock', text: 'Clock not synchronised', title: 'The host clock is not synchronised, so its timestamps and logs may be off.' });
  }
  return notices;
}
