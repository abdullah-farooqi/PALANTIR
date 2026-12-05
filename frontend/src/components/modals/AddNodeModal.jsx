import { useState } from 'react';
import { api } from '../../api';
import { useDialog } from '../../hooks/useDialog';
import { X } from 'lucide-react';
import { Spinner } from '../ui/ui';

const formatUrl = (ip, defaultPort = 20000) => {
  if (!ip) return '';
  const clean = ip.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  if (clean.includes(':')) {
    return `http://${clean}`;
  }
  return `http://${clean}:${defaultPort}`;
};

const NAME_OK = /^[a-zA-Z0-9_.-]+$/;

// Field errors appear after the first submit, next to the field, and are announced.
function check(hostname, hostIp) {
  const errors = {};
  if (!hostname.trim()) errors.hostname = 'Enter a name for this host.';
  else if (!NAME_OK.test(hostname.trim())) errors.hostname = 'Use letters, numbers, dots, dashes or underscores only (no spaces).';
  const ip = hostIp.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  if (!ip) errors.hostIp = 'Enter the address of the machine running the collector.';
  else if (/\s/.test(ip)) errors.hostIp = 'The address cannot contain spaces.';
  return errors;
}

export default function AddNodeModal({ onClose, onCreated }) {
  const [hostname, setHostname] = useState('');
  const [hostIp, setHostIp] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [tried, setTried] = useState(false);
  const dialogRef = useDialog(true, onClose);
  const errors = tried ? check(hostname, hostIp) : {};

  async function submit(e) {
    e.preventDefault();
    setError('');
    setTried(true);
    const found = check(hostname, hostIp);
    if (Object.keys(found).length) {
      document.getElementById(found.hostname ? 'n-host' : 'n-ip')?.focus();
      return;
    }
    const cleanIp = hostIp.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    setSubmitting(true);
    try {
      onCreated(await api.registerNode({ hostname: hostname.trim(), collector_url: formatUrl(cleanIp, 20000), os_type: 'linux' }));
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="confirm-backdrop" onMouseDown={(e) => e.target === e.currentTarget && !submitting && onClose()}>
      <form className="confirm-dialog an-dialog" onSubmit={submit} noValidate ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby="an-title">
        <div className="confirm-head">
          <h2 id="an-title">Register a host</h2>
          <button type="button" className="confirm-close" onClick={onClose} disabled={submitting} aria-label="Close without registering"><X size={16} aria-hidden="true" /></button>
        </div>
        <p className="settings-lead">The PALANTIR collector must already be running on the machine. The server checks that it can reach it before saving.</p>

        {error && <p className="qc-error" role="alert">Could not register the host: {error}</p>}

        <label className="an-field" htmlFor="n-host">
          <span>Host name</span>
          <input id="n-host" data-autofocus value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="e.g. prod-server-01" autoComplete="off" spellCheck={false}
            aria-invalid={errors.hostname ? true : undefined} aria-describedby={errors.hostname ? 'n-host-err' : undefined} />
          {errors.hostname && <small id="n-host-err" className="qc-error">{errors.hostname}</small>}
        </label>

        <label className="an-field" htmlFor="n-ip">
          <span>Collector address</span>
          <input id="n-ip" value={hostIp} onChange={(e) => setHostIp(e.target.value)} placeholder="e.g. 192.168.1.50" autoComplete="off" spellCheck={false}
            aria-invalid={errors.hostIp ? true : undefined} aria-describedby={`n-ip-help${errors.hostIp ? ' n-ip-err' : ''}`} />
          {errors.hostIp && <small id="n-ip-err" className="qc-error">{errors.hostIp}</small>}
          <small id="n-ip-help" className="inv-dim">Port 20000 is used unless you add one. For a VM behind NAT (VirtualBox, VMware, WSL2, Hyper-V), add the forwarded port, e.g. 192.168.1.50:20001.</small>
        </label>

        <div className="confirm-actions">
          <button type="button" className="btn" onClick={onClose} disabled={submitting}>Cancel</button>
          <button type="submit" className="ev-primary" disabled={submitting}>{submitting ? <><Spinner /> Checking the collector…</> : 'Register host'}</button>
        </div>
      </form>
    </div>
  );
}
