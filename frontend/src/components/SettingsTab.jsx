import React, { useEffect, useState } from 'react';
import { api } from '../api';
import { REFRESH_OPTIONS } from './Layout';
import { Box, Dot, Empty, ErrorLine, Spinner } from './ui';
import { AGENT } from '../lib/metrics';
import { formatRelative } from '../lib/format';
import { statusTone } from '../lib/events';
import { thresholdLock } from '../lib/a11y';
import { CAN_WRITE } from '../lib/role';
import AllowlistPanel from './AllowlistPanel';

function EmailRow({ label, emails, save: saveEmails, onSaved, onToast }) {
  const [saved, setSaved] = useState(emails.join(', '));
  const [value, setValue] = useState(saved);
  const [saving, setSaving] = useState(false);

  const save = async (event) => {
    event.preventDefault();
    setSaving(true);
    try {
      const result = await saveEmails(value.split(',').map((a) => a.trim()).filter(Boolean));
      const next = result.emails.join(', ');
      setSaved(next);
      setValue(next);
      onSaved && onSaved(result.emails);
      onToast && onToast(`Saved alert emails for ${label}`);
    } catch (err) {
      onToast && onToast(err.message || 'Failed to save alert emails', true);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={save} className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
      <span style={{ minWidth: 140, overflowWrap: 'anywhere' }}>{label}</span>
      <input
        className="in"
        type="text"
        aria-label={`Alert emails for ${label}`}
        placeholder="Email address (separate several with commas)"
        value={value}
        onChange={(e) => setValue(e.target.value)}
        disabled={!CAN_WRITE}
        style={{ flex: '1 1 240px' }}
      />
      {CAN_WRITE && (
        <button className="btn primary sm" type="submit" disabled={saving || value === saved}>
          {saving ? 'Saving…' : 'Save'}
        </button>
      )}
    </form>
  );
}

function SenderForm({ status, onSaved, onToast }) {
  const [form, setForm] = useState({
    email: status.from_address,
    password: '',
    host: status.smtp_host || 'smtp.gmail.com',
    port: status.smtp_port || 587,
    login: status.smtp_login === status.from_address ? '' : status.smtp_login,
  });
  const [saving, setSaving] = useState(false);
  const set = (key) => (e) => setForm((current) => ({ ...current, [key]: e.target.value }));

  const save = async (event) => {
    event.preventDefault();
    setSaving(true);
    try {
      await api.setAlertSender({ ...form, port: Number(form.port) });
      setForm((current) => ({ ...current, password: '' }));
      onToast && onToast('Saved the sender account. Send a test email to check it.');
      await onSaved();
    } catch (err) {
      onToast && onToast(err.message || 'Failed to save the sender account', true);
    } finally {
      setSaving(false);
    }
  };

  const field = (key, label, props) => (
    <label className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
      <span style={{ minWidth: 140 }}>{label}</span>
      <input className="in" value={form[key]} onChange={set(key)} disabled={!CAN_WRITE} style={{ flex: '1 1 240px' }} {...props} />
    </label>
  );

  return (
    <form onSubmit={save} style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <b>Sender account</b>
      {field('email', 'Email address', { type: 'email', required: true, autoComplete: 'off' })}
      {field('password', 'App password', {
        type: 'password',
        autoComplete: 'new-password',
        placeholder: status.sender_saved ? 'Saved. Leave empty to keep it' : 'Required',
      })}
      <details>
        <summary className="tone-dim">Mail server (only change this if you do not use Gmail)</summary>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, paddingTop: 6 }}>
          {field('host', 'Server', { type: 'text', required: true })}
          {field('port', 'Port (465 uses SSL, others STARTTLS)', { type: 'number', min: 1, max: 65535, required: true })}
          {field('login', 'Login, if not the email', { type: 'text', autoComplete: 'off' })}
        </div>
      </details>
      <div className="tone-dim">The password is stored encrypted and is never shown again.</div>
      {CAN_WRITE && (
        <div>
          <button className="btn primary sm" type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save sender'}</button>
        </div>
      )}
    </form>
  );
}

function NotificationsCard({ onToast }) {
  const [status, setStatus] = useState(null);
  const [error, setError] = useState('');
  const [sending, setSending] = useState(false);

  const load = () => api.getNotificationStatus()
    .then(setStatus)
    .catch((err) => setError(err.message || 'Failed to load notification status'));
  useEffect(() => { load(); }, []);

  const sendTest = async () => {
    setSending(true);
    try {
      const result = await api.sendTestNotification();
      onToast && onToast(result.delivered ? 'Test email accepted by the SMTP server' : `Test email failed: ${result.error}`, !result.delivered);
    } catch (err) {
      onToast && onToast(err.message || 'Test email failed', true);
    } finally {
      setSending(false);
    }
  };

  const [tone, label] = !status ? ['dim', '']
    : !status.configured ? ['yellow', 'Not configured']
      : status.enabled ? ['green', 'On'] : ['yellow', 'Off (ALERT_EMAIL_ENABLED is false)'];

  return (
    <Box n={5} title="ALERT NOTIFICATIONS" hot>
      <div style={{ padding: '6px 4px', fontSize: 12, display: 'flex', flexDirection: 'column', gap: 8 }}>
        {error && <ErrorLine warn>{error}</ErrorLine>}
        {!status && !error && <div><Spinner /> <span className="tone-dim">loading…</span></div>}
        {status && (
          <>
            <div className="row" style={{ gap: 6 }}><Dot tone={tone} />Critical alert email: {label}</div>
            <div className="tone-dim" style={{ overflowWrap: 'anywhere' }}>
              From: {status.from_address || '—'} via {status.smtp_host ? `${status.smtp_host}:${status.smtp_port}` : '—'}
              {!status.sender_saved && status.from_address ? ' (from .env)' : ''}<br />
              Emails a problem after {status.sustain_seconds}s critical (or if it keeps flipping); resolved after{' '}
              {status.resolve_seconds}s quiet. Admin updates are grouped over {status.summary_seconds}s; owners get at most{' '}
              {status.owner_max_per_hour} emails an hour.
            </div>
            {status.sender_error && <ErrorLine warn>{status.sender_error}</ErrorLine>}
            <SenderForm status={status} onSaved={load} onToast={onToast} />
            <EmailRow
              label="Fleet admin"
              emails={status.recipients}
              save={api.setAlertRecipients}
              onSaved={(recipients) => setStatus((current) => ({ ...current, recipients }))}
              onToast={onToast}
            />
            <div className="tone-dim">Receives grouped summaries for every host. The test email goes here.</div>
            <div className="row" style={{ gap: 10, flexWrap: 'wrap' }}>
              <button className="btn primary sm" onClick={sendTest} disabled={!CAN_WRITE || !status.configured || !status.recipients.length || sending}>
                {sending ? 'Sending…' : 'Send Test Email'}
              </button>
              {!CAN_WRITE && <span className="tone-dim">Read-only dashboard: set PALANTIR_UI_ROLE=admin to edit and test.</span>}
            </div>
            <div style={{ borderTop: '1px solid #142e1a', paddingTop: 8 }}>
              <b>Node owners</b>
              <div className="tone-dim" style={{ marginBottom: 6 }}>Each address is emailed about its own host only. It does not grant dashboard access.</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {status.nodes.length === 0 ? <Empty>No nodes registered.</Empty>
                  : status.nodes.map((n) => (
                  <EmailRow
                    key={n.id}
                    label={n.hostname}
                    emails={n.emails}
                    save={(emails) => api.setNodeAlertEmails(n.id, emails)}
                    onToast={onToast}
                  />
                ))}
              </div>
            </div>
          </>
        )}
      </div>
    </Box>
  );
}

export default function SettingsTab({ node, data, fleet, refreshMs, setRefreshMs, onRefresh, refreshing, onBack, onToast }) {
  const [thresholds, setThresholds] = useState([]);
  const [loadingThresholds, setLoadingThresholds] = useState(false);
  const [savingId, setSavingId] = useState(null);
  const [editValues, setEditValues] = useState({});
  const [singleKeys, setSingleKeys] = useState(() => {
    try { return window.localStorage.getItem('palantir.singleKeys') !== 'off'; } catch { return true; }
  });
  const toggleSingleKeys = (on) => {
    setSingleKeys(on);
    try { window.localStorage.setItem('palantir.singleKeys', on ? 'on' : 'off'); } catch { /* kept for this visit only */ }
  };

  useEffect(() => {
    let mounted = true;
    setLoadingThresholds(true);
    api.getThresholds()
      .then((items) => {
        if (!mounted) return;
        setThresholds(items || []);
        const initial = {};
        (items || []).forEach((t) => {
          initial[t.id] = { warn: t.warning_val, crit: t.critical_val };
        });
        setEditValues(initial);
      })
      .catch((err) => {
        if (!mounted) return;
        onToast && onToast(err.message || 'Failed to load alert thresholds', true);
      })
      .finally(() => {
        if (mounted) setLoadingThresholds(false);
      });
    return () => { mounted = false; };
  }, [onToast]);

  const handleSaveThreshold = async (id) => {
    const vals = editValues[id];
    if (!vals) return;
    const warn = parseFloat(vals.warn);
    const crit = parseFloat(vals.crit);
    if (Number.isNaN(warn) || Number.isNaN(crit)) {
      onToast && onToast('Threshold values must be valid numbers', true);
      return;
    }
    if (warn > crit) {
      onToast && onToast('The warning level cannot be above the critical level', true);
      return;
    }
    if (warn < 0 || crit < 0) {
      onToast && onToast('Threshold values cannot be negative', true);
      return;
    }
    setSavingId(id);
    try {
      const updated = await api.updateThreshold(id, { warning_val: warn, critical_val: crit });
      setThresholds((prev) => prev.map((t) => (t.id === id ? updated : t)));
      onToast && onToast(`Updated ${updated.id.toUpperCase()} threshold (Warning: ${warn}%, Critical: ${crit}%)`);
    } catch (err) {
      onToast && onToast(err.message || 'Failed to save threshold', true);
    } finally {
      setSavingId(null);
    }
  };

  const cats = (data && data.status && data.status.categories) || [];
  const ops = fleet?.data?.ops;
  const healthCards = [
    { label: 'API', health: ops?.api },
    { label: 'PostgreSQL', health: ops?.database },
    { label: 'Redis', health: ops?.redis },
    { label: 'Celery workers', health: ops?.celery?.workers },
    { label: 'Beat scheduler', health: ops?.celery?.beat_dispatch },
    { label: 'Metrics collection', health: ops?.tasks?.metrics_collection },
    { label: 'Anomaly evaluation', health: ops?.tasks?.anomaly_evaluation },
  ];
  const age = (iso) => (iso ? formatRelative(iso) : '—');

  const cell = (c, source) => {
    const s = (c.sources || []).find((x) => x.source === source);
    if (!s) return <span className="tone-dim">—</span>;
    const tone = statusTone(s.status);
    return (
      <span title={`${s.status}${s.error_message ? ` — ${s.error_message}` : ''}`} className="row" style={{ gap: 5 }}>
        <Dot tone={tone} />
        <span className={tone === 'dim' ? 'tone-dim' : ''}>{s.status === 'available' ? age(s.last_success_at) : s.status.replace('_', ' ')}</span>
      </span>
    );
  };

  return (
    <div style={{ maxWidth: 1200, margin: '0 auto', display: 'flex', flexDirection: 'column', gap: 14 }}>
      {/* Top Header Bar matching Cyber Theme */}
      <div
        className="overview-header-bar"
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '10px 16px',
          background: '#080d09',
          borderRadius: 10,
          border: '1.5px solid #193822',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
          {onBack && (
            <button
              className="btn primary"
              onClick={onBack}
              title="Go back"
              style={{
                width: 38,
                height: 38,
                padding: 0,
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
                borderRadius: 8,
                fontSize: 20,
                fontWeight: 'bold',
              }}
            >
              <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <line x1="19" y1="12" x2="5" y2="12"></line>
                <polyline points="12 19 5 12 12 5"></polyline>
              </svg>
            </button>
          )}
          <span style={{ fontSize: '1.25rem', fontWeight: 800, color: '#fff' }}>
            SYSTEM SETTINGS
          </span>
          <span className="tone-dim" style={{ fontSize: '0.9rem', fontFamily: 'JetBrains Mono, monospace' }}>
            CONFIGURATION & SENSORS
          </span>
        </div>

      </div>

      {/* Grid: Alert Thresholds & Telemetry Refresh */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 520px), 1fr))', gap: 14 }}>
        {/* Box 1: Alert Thresholds */}
        <Box
          n={1}
          title="ALERT THRESHOLDS"
          hot
        >
          <div style={{ padding: '6px 4px' }}>
            <p style={{ color: '#7a9680', fontSize: '12px', marginTop: 0, marginBottom: 14 }}>
              CPU and memory levels at which every host raises a warning or critical alert. An alert can start an investigation and fetch captures.
            </p>

            {loadingThresholds ? (
              <div style={{ padding: 20, textAlign: 'center' }}>
                <Spinner /> <span className="tone-dim">loading thresholds…</span>
              </div>
            ) : thresholds.length === 0 ? (
              <Empty>No configurable thresholds found.</Empty>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {thresholds.map((t) => {
                  const currentVals = editValues[t.id] || { warn: t.warning_val, crit: t.critical_val };
                  const isDirty =
                    Number(currentVals.warn) !== Number(t.warning_val) ||
                    Number(currentVals.crit) !== Number(t.critical_val);
                  const isSaving = savingId === t.id;
                  const lock = thresholdLock(t, CAN_WRITE);

                  return (
                    <div
                      key={t.id}
                      style={{
                        background: '#0d1710',
                        border: isDirty ? '1px solid #39e569' : '1px solid #193822',
                        borderRadius: 8,
                        padding: '12px 14px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 10,
                        transition: 'border 0.2s ease',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                        <div>
                          <span
                            style={{
                              color: '#22d3ee',
                              fontWeight: 800,
                              fontSize: 12,
                              fontFamily: 'JetBrains Mono, monospace',
                              textTransform: 'uppercase',
                              marginRight: 8,
                            }}
                          >
                            {t.id}
                          </span>
                          <span style={{ color: '#e2e8f0', fontWeight: 600, fontSize: 12 }}>
                            {t.name}
                          </span>
                        </div>
                        <span className="tone-dim" style={{ fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}>
                          chart: {t.chart}
                        </span>
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
                        {/* WARNING threshold input */}
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span
                            style={{
                              background: 'rgba(251, 191, 36, 0.14)',
                              border: '1px solid #78350f',
                              color: '#fbbf24',
                              fontSize: 11,
                              fontWeight: 800,
                              padding: '2px 6px',
                              borderRadius: 4,
                            }}
                          >
                            WARN ≥
                          </span>
                          <input
                            type="number"
                            aria-label={`${t.name}: warning level in ${t.units}`}
                            disabled={Boolean(lock)}
                            className="in"
                            style={{
                              width: 72,
                              background: '#040805',
                              border: '1px solid #1c3823',
                              padding: '4px 8px',
                              color: '#fff',
                              borderRadius: 6,
                              fontFamily: 'JetBrains Mono, monospace',
                              fontSize: 12,
                            }}
                            value={currentVals.warn}
                            onChange={(e) => {
                              const val = e.target.value;
                              setEditValues((prev) => ({
                                ...prev,
                                [t.id]: { ...prev[t.id], warn: val },
                              }));
                            }}
                          />
                          <span className="tone-dim">{t.units}</span>
                        </div>

                        {/* CRITICAL threshold input */}
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span
                            style={{
                              background: 'rgba(239, 68, 68, 0.14)',
                              border: '1px solid #7f1d1d',
                              color: '#f87171',
                              fontSize: 11,
                              fontWeight: 800,
                              padding: '2px 6px',
                              borderRadius: 4,
                            }}
                          >
                            CRIT ≥
                          </span>
                          <input
                            type="number"
                            aria-label={`${t.name}: critical level in ${t.units}`}
                            disabled={Boolean(lock)}
                            className="in"
                            style={{
                              width: 72,
                              background: '#040805',
                              border: '1px solid #1c3823',
                              padding: '4px 8px',
                              color: '#fff',
                              borderRadius: 6,
                              fontFamily: 'JetBrains Mono, monospace',
                              fontSize: 12,
                            }}
                            value={currentVals.crit}
                            onChange={(e) => {
                              const val = e.target.value;
                              setEditValues((prev) => ({
                                ...prev,
                                [t.id]: { ...prev[t.id], crit: val },
                              }));
                            }}
                          />
                          <span className="tone-dim">{t.units}</span>
                        </div>

                        {/* Save Action Button */}
                        <div style={{ marginLeft: 'auto' }}>
                          <button
                            className="btn primary sm"
                            disabled={!isDirty || isSaving || Boolean(lock)}
                            onClick={() => handleSaveThreshold(t.id)}
                            style={{
                              padding: '4px 12px',
                              fontSize: 11,
                              borderRadius: 6,
                              opacity: !isDirty ? 0.45 : 1,
                              cursor: !isDirty ? 'default' : 'pointer',
                            }}
                          >
                            {isSaving ? 'Saving…' : isDirty ? 'Apply Changes' : 'Saved'}
                          </button>
                        </div>
                      </div>

                      {lock && <div className="threshold-lock">{lock}</div>}

                      {t.description && (
                        <div style={{ fontSize: 11, color: '#8B93A0' }}>
                          {t.description}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </Box>

        {/* Box 2: Telemetry Refresh Settings */}
        <Box
          n={2}
          title="SCREEN REFRESH"
          hot
        >
          <div style={{ padding: '6px 4px' }}>
            <p style={{ color: '#7a9680', fontSize: '12px', marginTop: 0, marginBottom: 14 }}>
              How often this browser reloads what it shows. It does not change how often the server collects from hosts, and nothing is reloaded while this tab is hidden.
            </p>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(110px, 1fr))', gap: 10, marginBottom: 16 }}>
              {REFRESH_OPTIONS.map((option) => {
                const isSelected = refreshMs === option.value;
                return (
                  <button
                    key={option.value}
                    type="button"
                    onClick={() => setRefreshMs(option.value)}
                    style={{
                      background: isSelected ? 'rgba(57, 229, 105, 0.12)' : '#0d1710',
                      border: isSelected ? '1.5px solid #39e569' : '1px solid #1c3823',
                      borderRadius: 8,
                      padding: '12px 8px',
                      cursor: 'pointer',
                      textAlign: 'center',
                      transition: 'all 0.15s ease',
                      boxShadow: isSelected ? '0 0 10px rgba(57, 229, 105, 0.2)' : 'none',
                    }}
                  >
                    <div style={{ fontSize: 16, fontWeight: 800, color: isSelected ? '#39e569' : '#fff', marginBottom: 2 }}>
                      {option.label}
                    </div>
                    <div style={{ fontSize: 11, color: isSelected ? '#a3e635' : '#6a8a71', fontWeight: 600 }}>
                      {option.value === 0 ? 'Manual Only' : `${option.value / 1000}s Interval`}
                    </div>
                  </button>
                );
              })}
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: 14, borderTop: '1px solid #142e1a' }}>
              <span style={{ color: '#8aa690', fontSize: 12 }}>Reload this screen now:</span>
              <button
                className="btn primary sm"
                onClick={onRefresh}
                style={{ padding: '6px 14px', fontSize: 12, borderRadius: 6 }}
              >
                {refreshing ? 'Reloading…' : 'Reload now'}
              </button>
            </div>
            <label className="settings-switch">
              <input type="checkbox" checked={singleKeys} onChange={(e) => toggleSingleKeys(e.target.checked)} />
              <span>Single-key shortcuts (1–4, r, t, a, [ ]). Switch off if you use speech input. Alt+1 to Alt+9, Ctrl+K, / and Esc keep working.</span>
            </label>
          </div>
        </Box>
      </div>

      <AllowlistPanel onToast={onToast} />

      {/* Box 3: Host Telemetry Sources Status (when a node is selected) */}
      {node && (
        <Box
          n={3}
          title="COLLECTOR STATUS & SOURCES"
          hot
          right={<span className="tone-dim">{node.hostname}</span>}
        >
          <div style={{ padding: '6px 4px' }}>
            <p style={{ color: '#7a9680', fontSize: '12px', marginTop: 0, marginBottom: 12 }}>
              Status of telemetry categories actively collected by the PALANTIR host collector on <b>{node.hostname}</b>.
            </p>

            {data && data.errors && data.errors.status && <ErrorLine warn>collection-status: {data.errors.status}</ErrorLine>}

            {cats.length === 0 ? (
              <Empty>No collection status telemetry available yet.</Empty>
            ) : (
              <div className="box-scroll" style={{ overflowX: 'auto', marginBottom: 14 }}>
                <table className="tbl">
                  <thead>
                    <tr>
                      <th />
                      {cats.map((c) => <th key={c.category}>{c.label || c.category}</th>)}
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td className="tone-dim" style={{ fontWeight: 700, color: '#a3c4aa' }}>collector</td>
                      {cats.map((c) => <td key={c.category}>{cell(c, AGENT)}</td>)}
                    </tr>
                  </tbody>
                </table>
              </div>
            )}

            <div style={{ paddingTop: 10, borderTop: '1px solid #142e1a', color: '#8B93A0', fontSize: 11.5, fontFamily: 'JetBrains Mono, monospace' }}>
              <div>
                last contact: <span style={{ color: '#d8dee9' }}>{formatRelative(node.last_seen_at)}</span> • last collection: <span style={{ color: '#d8dee9' }}>{formatRelative(node.last_collection_at)}</span>
              </div>
              <div style={{ marginTop: 4 }}>
                collector endpoint: <span style={{ color: '#06b6d4' }}>{node.collector_url || 'not configured'}</span>
              </div>
            </div>
          </div>
        </Box>
      )}

      {/* Box 4: Background Workers & Operational Health */}
      {fleet?.data && (
        <Box
          n={4}
          title="BACKGROUND PIPELINE & OPERATIONAL HEALTH"
          hot
          right={<span className="tone-dim">{ops?.status?.toUpperCase() || 'HEALTH UNKNOWN'}</span>}
        >
          <div style={{ padding: '6px 4px' }}>
            <p style={{ color: '#7a9680', fontSize: '12px', marginTop: 0, marginBottom: 14 }}>
              Status of backend core services, message brokers, and background worker task dispatchers.
            </p>

            <div className="settings-health-grid">
              {healthCards.map(({ label, health }) => {
                const status = health?.status || 'unknown';
                const tone = ['healthy', 'running'].includes(status) ? 'green' : ['stale', 'unknown'].includes(status) ? 'yellow' : 'red';
                return (
                  <div className="settings-health-card" key={label} title={health?.error_code || undefined}>
                    <span>{label}</span>
                    <span className={`settings-health-status ${tone}`}><Dot tone={tone} />{status.toUpperCase()}</span>
                  </div>
                );
              })}
              <div className="settings-health-card">
                <span>Queue depth{ops?.celery?.default_queue ? ` · ${ops.celery.default_queue}` : ''}</span>
                <strong>{ops?.celery?.queue_depth ?? '—'}</strong>
              </div>
            </div>
          </div>
        </Box>
      )}

      <NotificationsCard onToast={onToast} />
    </div>
  );
}
