import React, { useEffect, useState } from 'react';
import { api } from '../../api';
import { REFRESH_OPTIONS } from '../layout/Layout';
import { Box, Dot, Empty, ErrorLine, Spinner } from '../ui/ui';
import { AGENT } from '../../lib/metrics';
import { formatRelative } from '../../lib/format';
import { statusTone } from '../../lib/events';
import { thresholdLock } from '../../lib/a11y';
import { CAN_WRITE } from '../../lib/role';
import AllowlistPanel from './AllowlistPanel';

const INPUT_STYLE = {
  width: 72,
  background: '#0A0B0D',
  border: '1px solid #21262D',
  padding: '4px 8px',
  color: '#fff',
  borderRadius: 6,
  fontFamily: 'JetBrains Mono, monospace',
  fontSize: 12,
};

export default function SettingsTab({ node, data, fleet, refreshMs, setRefreshMs, onRefresh, refreshing, onBack, onToast }) {
  const [thresholds, setThresholds] = useState([]);
  const [loadingThresholds, setLoadingThresholds] = useState(false);
  const [savingId, setSavingId] = useState(null);
  const [editValues, setEditValues] = useState({});
  const [metrics, setMetrics] = useState([]);
  const [newRule, setNewRule] = useState({ name: '', metric_key: '', warn: '', crit: '' });
  const [adding, setAdding] = useState(false);
  const [interval, setIntervalValue] = useState(null);
  const [intervalDraft, setIntervalDraft] = useState('');
  const [savingInterval, setSavingInterval] = useState(false);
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
    api.getThresholdMetrics().then((items) => mounted && setMetrics(items || [])).catch(() => {});
    api.getCollectionSettings()
      .then((cfg) => { if (mounted) { setIntervalValue(cfg.interval_seconds); setIntervalDraft(String(cfg.interval_seconds)); } })
      .catch((err) => mounted && onToast && onToast(err.message || 'Failed to load the collection interval', true));
    return () => { mounted = false; };
  }, [onToast]);

  const handleAddThreshold = async () => {
    const warn = parseFloat(newRule.warn);
    const crit = parseFloat(newRule.crit);
    if (!newRule.name.trim() || !newRule.metric_key || Number.isNaN(warn) || Number.isNaN(crit)) {
      onToast && onToast('Give the threshold a name, a metric and both levels', true);
      return;
    }
    if (warn > crit) {
      onToast && onToast('The warning level cannot be above the critical level', true);
      return;
    }
    setAdding(true);
    try {
      const created = await api.createThreshold({ name: newRule.name.trim(), metric_key: newRule.metric_key, warning_val: warn, critical_val: crit });
      setThresholds((prev) => [...prev, created]);
      setEditValues((prev) => ({ ...prev, [created.id]: { warn: created.warning_val, crit: created.critical_val } }));
      setNewRule({ name: '', metric_key: '', warn: '', crit: '' });
      onToast && onToast(`Added ${created.name}`);
    } catch (err) {
      onToast && onToast(err.message || 'Failed to add threshold', true);
    } finally {
      setAdding(false);
    }
  };

  const handleDeleteThreshold = async (t) => {
    setSavingId(t.id);
    try {
      await api.deleteThreshold(t.id);
      setThresholds((prev) => prev.filter((x) => x.id !== t.id));
      onToast && onToast(`Deleted ${t.name}; any alert it raised is cleared`);
    } catch (err) {
      onToast && onToast(err.message || 'Failed to delete threshold', true);
    } finally {
      setSavingId(null);
    }
  };

  const handleSaveInterval = async () => {
    const seconds = Number(intervalDraft);
    if (!Number.isInteger(seconds) || seconds < 10 || seconds > 120) {
      onToast && onToast('The collection interval must be a whole number from 10 to 120 seconds', true);
      return;
    }
    setSavingInterval(true);
    try {
      const cfg = await api.updateCollectionSettings({ interval_seconds: seconds });
      setIntervalValue(cfg.interval_seconds);
      onToast && onToast(`Hosts are now collected every ${cfg.interval_seconds}s`);
    } catch (err) {
      onToast && onToast(err.message || 'Failed to save the collection interval', true);
    } finally {
      setSavingInterval(false);
    }
  };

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
      onToast && onToast(`Updated ${updated.name} (warning ${warn} ${updated.units}, critical ${crit} ${updated.units})`);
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
          border: '1.5px solid #21262D',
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
          <span style={{ fontSize: '1.25rem', fontWeight: 600, color: '#fff' }}>
            System settings
          </span>
          <span className="tone-dim" style={{ fontSize: '0.9rem', fontFamily: 'JetBrains Mono, monospace' }}>
            Configuration & sensors
          </span>
        </div>

      </div>

      {/* Grid: Alert Thresholds & Telemetry Refresh */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 520px), 1fr))', gap: 14 }}>
        {/* Box 1: Alert Thresholds */}
        <Box
          n={1}
          title="Alert thresholds"
          hot
        >
          <div style={{ padding: '6px 4px' }}>
            <p style={{ color: '#8B93A0', fontSize: '12px', marginTop: 0, marginBottom: 14 }}>
              Levels at which every host raises a warning or critical alert. Add a threshold on any listed metric. An alert can start an investigation and fetch captures.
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
                        background: '#101215',
                        border: isDirty ? '1px solid #4CC38A' : '1px solid #21262D',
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
                              color: '#E8EAED',
                              fontWeight: 600,
                              fontSize: 12,
                              fontFamily: 'JetBrains Mono, monospace',
                              marginRight: 8,
                            }}
                          >
                            {t.id}
                          </span>
                          <span style={{ color: '#E8EAED', fontWeight: 600, fontSize: 12 }}>
                            {t.name}
                          </span>
                        </div>
                        <span className="tone-dim" style={{ fontSize: 12, fontFamily: 'JetBrains Mono, monospace' }}>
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
                              color: '#F5A524',
                              fontSize: 12,
                              fontWeight: 600,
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
                              background: '#0A0B0D',
                              border: '1px solid #21262D',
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
                              background: 'rgba(229, 72, 77, 0.14)',
                              border: '1px solid #3A1F21',
                              color: '#E5484D',
                              fontSize: 12,
                              fontWeight: 600,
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
                              background: '#0A0B0D',
                              border: '1px solid #21262D',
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
                              fontSize: 12,
                              borderRadius: 6,
                              opacity: !isDirty ? 0.45 : 1,
                              cursor: !isDirty ? 'default' : 'pointer',
                            }}
                          >
                            {isSaving ? 'Saving…' : isDirty ? 'Apply Changes' : 'Saved'}
                          </button>
                          <button
                            className="btn sm"
                            disabled={isSaving || !CAN_WRITE}
                            onClick={() => handleDeleteThreshold(t)}
                            aria-label={`Delete threshold ${t.name}`}
                            style={{ padding: '4px 12px', fontSize: 12, borderRadius: 6, marginLeft: 8 }}
                          >
                            Delete
                          </button>
                        </div>
                      </div>

                      {lock && <div className="threshold-lock">{lock}</div>}

                      {t.description && (
                        <div style={{ fontSize: 12, color: '#8B93A0' }}>
                          {t.description}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            {CAN_WRITE && (
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginTop: 14, paddingTop: 14, borderTop: '1px solid #1D2126' }}>
                <input
                  className="in"
                  aria-label="New threshold name"
                  placeholder="Name, e.g. high load"
                  maxLength={64}
                  value={newRule.name}
                  onChange={(e) => setNewRule((r) => ({ ...r, name: e.target.value }))}
                  style={{ ...INPUT_STYLE, width: 170 }}
                />
                <select
                  className="in"
                  aria-label="Metric to watch"
                  value={newRule.metric_key}
                  onChange={(e) => setNewRule((r) => ({ ...r, metric_key: e.target.value }))}
                  style={{ ...INPUT_STYLE, width: 210 }}
                >
                  <option value="">Metric…</option>
                  {metrics.map((m) => <option key={m.key} value={m.key}>{m.label} ({m.units})</option>)}
                </select>
                <input type="number" className="in" aria-label="New threshold warning level" placeholder="warn ≥"
                  value={newRule.warn} onChange={(e) => setNewRule((r) => ({ ...r, warn: e.target.value }))} style={INPUT_STYLE} />
                <input type="number" className="in" aria-label="New threshold critical level" placeholder="crit ≥"
                  value={newRule.crit} onChange={(e) => setNewRule((r) => ({ ...r, crit: e.target.value }))} style={INPUT_STYLE} />
                <button className="btn primary sm" disabled={adding} onClick={handleAddThreshold} style={{ padding: '4px 12px', fontSize: 12, borderRadius: 6 }}>
                  {adding ? 'Adding…' : 'Add threshold'}
                </button>
              </div>
            )}
          </div>
        </Box>

        {/* Box 2: Telemetry Refresh Settings */}
        <Box
          n={2}
          title="Screen refresh"
          hot
        >
          <div style={{ padding: '6px 4px' }}>
            <p style={{ color: '#8B93A0', fontSize: '12px', marginTop: 0, marginBottom: 14 }}>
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
                      background: isSelected ? 'rgba(76, 195, 138, 0.12)' : '#101215',
                      border: isSelected ? '1.5px solid #4CC38A' : '1px solid #21262D',
                      borderRadius: 8,
                      padding: '12px 8px',
                      cursor: 'pointer',
                      textAlign: 'center',
                      transition: 'all 0.15s ease',
                      boxShadow: isSelected ? '0 0 10px rgba(76, 195, 138, 0.2)' : 'none',
                    }}
                  >
                    <div style={{ fontSize: 16, fontWeight: 600, color: isSelected ? '#4CC38A' : '#fff', marginBottom: 2 }}>
                      {option.label}
                    </div>
                    <div style={{ fontSize: 12, color: isSelected ? '#a3e635' : '#6a8a71', fontWeight: 600 }}>
                      {option.value === 0 ? 'Manual Only' : `${option.value / 1000}s Interval`}
                    </div>
                  </button>
                );
              })}
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: 14, borderTop: '1px solid #1D2126' }}>
              <span style={{ color: '#8aa690', fontSize: 12 }}>Reload this screen now:</span>
              <button
                className="btn primary sm"
                onClick={onRefresh}
                style={{ padding: '6px 14px', fontSize: 12, borderRadius: 6 }}
              >
                {refreshing ? 'Reloading…' : 'Reload now'}
              </button>
            </div>
            <div style={{ paddingTop: 14, marginTop: 14, borderTop: '1px solid #1D2126' }}>
              <p style={{ color: '#8B93A0', fontSize: '12px', marginTop: 0, marginBottom: 10 }}>
                How often the server collects every host, from 10 to 120 seconds. Shorter means fresher stats, more load on the hosts and more database space.
              </p>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <input
                  type="number"
                  className="in"
                  min={10}
                  max={120}
                  step={1}
                  aria-label="Host collection interval in seconds"
                  disabled={!CAN_WRITE || interval === null}
                  value={intervalDraft}
                  onChange={(e) => setIntervalDraft(e.target.value)}
                  style={INPUT_STYLE}
                />
                <span className="tone-dim">seconds</span>
                <button
                  className="btn primary sm"
                  disabled={!CAN_WRITE || savingInterval || interval === null || Number(intervalDraft) === interval}
                  onClick={handleSaveInterval}
                  style={{ padding: '4px 12px', fontSize: 12, borderRadius: 6, marginLeft: 'auto' }}
                >
                  {savingInterval ? 'Saving…' : 'Save interval'}
                </button>
              </div>
              {!CAN_WRITE && <div className="threshold-lock">Changing the collection interval needs the admin role.</div>}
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
          title="Collector status & sources"
          hot
          right={<span className="tone-dim">{node.hostname}</span>}
        >
          <div style={{ padding: '6px 4px' }}>
            <p style={{ color: '#8B93A0', fontSize: '12px', marginTop: 0, marginBottom: 12 }}>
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
                      <td className="tone-dim" style={{ fontWeight: 600, color: '#8B93A0' }}>collector</td>
                      {cats.map((c) => <td key={c.category}>{cell(c, AGENT)}</td>)}
                    </tr>
                  </tbody>
                </table>
              </div>
            )}

            <div style={{ paddingTop: 10, borderTop: '1px solid #1D2126', color: '#8B93A0', fontSize: 12, fontFamily: 'JetBrains Mono, monospace' }}>
              <div>
                last contact: <span style={{ color: '#E8EAED' }}>{formatRelative(node.last_seen_at)}</span> • last collection: <span style={{ color: '#E8EAED' }}>{formatRelative(node.last_collection_at)}</span>
              </div>
              <div style={{ marginTop: 4 }}>
                collector endpoint: <span style={{ color: '#E8EAED' }}>{node.collector_url || 'not configured'}</span>
              </div>
            </div>
          </div>
        </Box>
      )}

      {/* Box 4: Background Workers & Operational Health */}
      {fleet?.data && (
        <Box
          n={4}
          title="Background pipeline & operational health"
          hot
          right={<span className="tone-dim">{ops?.status ? ops.status.charAt(0).toUpperCase() + ops.status.slice(1) : 'Health unknown'}</span>}
        >
          <div style={{ padding: '6px 4px' }}>
            <p style={{ color: '#8B93A0', fontSize: '12px', marginTop: 0, marginBottom: 14 }}>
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
    </div>
  );
}
