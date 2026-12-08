import { useState } from 'react';
import { api } from '../../api';
import { useDialog } from '../../hooks/useDialog';
import { Spinner } from '../ui/ui';

const formatUrl = (ip, defaultPort = 20000) => {
  if (!ip) return '';
  const clean = ip.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  if (clean.includes(':')) {
    return `http://${clean}`;
  }
  return `http://${clean}:${defaultPort}`;
};

export default function AddNodeModal({ onClose, onCreated }) {
  const [hostname, setHostname] = useState('');
  const [hostIp, setHostIp] = useState('');
  const [hostKey, setHostKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const dialogRef = useDialog(true, onClose);

  async function submit(e) {
    e.preventDefault();
    setError('');

    const cleanIp = hostIp.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    const payload = {
      hostname: hostname.trim(),
      collector_url: formatUrl(cleanIp, 20000),
      os_type: 'linux',
      ...(hostKey.trim() && { agent_token: hostKey.trim() }),
    };

    setSubmitting(true);
    try {
      onCreated(await api.registerNode(payload));
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-back" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <form
        className="box modal hot"
        onSubmit={submit}
        ref={dialogRef}
        role="dialog"
        aria-label="Register a host"
        aria-modal="true"
        style={{
          maxWidth: '560px',
          padding: '24px 22px 18px',
          background: '#070c08',
          borderColor: '#21262D',
          borderRadius: '14px',
          boxShadow: '0 0 35px rgba(33, 38, 45, 0.4)'
        }}
      >
        <div className="box-title" style={{ fontSize: '14px' }}>
          <span className="t-edge">┐</span>
          <span className="t-chip"><span className="t-name" style={{ fontSize: '15px', color: '#4CC38A' }}>Register Host Node</span></span>
          <span className="t-edge">┌</span>
          <span className="t-line" />
          <span className="t-right" style={{ fontSize: '12px', color: '#8B93A0' }}>esc to close</span>
        </div>

        {error && <div className="banner" style={{ marginBottom: 14, fontSize: '13.5px' }}>{error}</div>}

        <div style={{ display: 'grid', gap: 18, marginTop: 6 }}>
          <div>
            <label className="lbl" htmlFor="n-host" style={{ fontSize: '14px', fontWeight: '600', color: '#8B93A0', marginBottom: '6px' }}>
              Hostname / Label
            </label>
            <input
              id="n-host"
              data-autofocus
              className="in"
              style={{ width: '100%', padding: '10px 14px', fontSize: '14.5px', borderRadius: '8px', background: '#000', borderColor: '#262B32', color: '#fff' }}
              required
              pattern="[a-zA-Z0-9_.\-]+"
              placeholder="e.g. prod-server-01"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
            />
          </div>

          <div>
            <label className="lbl" htmlFor="n-ip" style={{ fontSize: '14px', fontWeight: '600', color: '#8B93A0', marginBottom: '6px' }}>
              Target Host IP / Port
            </label>
            <input
              id="n-ip"
              className="in"
              style={{ width: '100%', padding: '10px 14px', fontSize: '14.5px', borderRadius: '8px', background: '#000', borderColor: '#262B32', color: '#fff' }}
              required
              placeholder="e.g. 192.168.1.50 or 192.168.1.50:20001"
              value={hostIp}
              onChange={(e) => setHostIp(e.target.value)}
            />
            <div style={{ fontSize: '12px', color: '#8B93A0', marginTop: '6px', lineHeight: '1.4' }}>
              Direct hosts use port <span style={{ color: '#4CC38A' }}>20000</span> by default. For NAT VMs (VirtualBox, VMware, WSL2, Hyper-V), append your forwarded port (e.g. <span style={{ color: '#E8EAED' }}>192.168.1.50:20001</span>).
            </div>
          </div>

          <div>
            <label className="lbl" htmlFor="n-key" style={{ fontSize: '14px', fontWeight: '600', color: '#8B93A0', marginBottom: '6px' }}>
              Host key (optional)
            </label>
            <input
              id="n-key"
              type="password"
              autoComplete="off"
              className="in"
              style={{ width: '100%', padding: '10px 14px', fontSize: '14.5px', borderRadius: '8px', background: '#000', borderColor: '#262B32', color: '#fff' }}
              minLength={32}
              pattern="[A-Za-z0-9._\-]+"
              value={hostKey}
              onChange={(e) => setHostKey(e.target.value)}
            />
            <div style={{ fontSize: '12px', color: '#8B93A0', marginTop: '6px', lineHeight: '1.4' }}>
              Only if the host setup printed a command to show its key. Leave empty for hosts that use the master's shared key.
            </div>
          </div>

          <div className="row" style={{ justifyContent: 'space-between', marginTop: 8, alignItems: 'center' }}>
            <button
              type="button"
              className="btn"
              onClick={onClose}
              style={{ padding: '8px 20px', fontSize: '14px', fontWeight: '600', borderRadius: '8px', borderColor: '#30363D', color: '#8B93A0' }}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="btn primary"
              disabled={submitting}
              style={{ padding: '8px 24px', fontSize: '14px', fontWeight: 600, borderRadius: '8px', background: '#4CC38A', color: '#000', boxShadow: '0 0 15px rgba(76, 195, 138, 0.3)' }}
            >
              {submitting ? <><Spinner /> Connecting…</> : 'Register Host'}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
