import { useEffect, useRef, useState } from 'react';
import { api } from '../../api';
import { REFRESH_OPTIONS } from '../layout/Layout';
import { Badge, Dot, Empty, ErrorLine, Spinner } from '../ui/ui';
import { AGENT } from '../../lib/metrics';
import { formatAgo } from '../../lib/format';
import { humanizeName, statusTone } from '../../lib/events';
import { thresholdLock } from '../../lib/a11y';
import { CAN_WRITE } from '../../lib/role';
import ConfirmDialog from '../ui/ConfirmDialog';
import AllowlistPanel from './AllowlistPanel';
import CaptureHistoryCard from './CaptureHistoryCard';

const TABS = [
  { key: 'thresholds', label: 'Alert thresholds' },
  { key: 'screen', label: 'Screen & shortcuts' },
  { key: 'allowlist', label: 'IOC allowlist' },
  { key: 'collector', label: 'Collector' },
  { key: 'health', label: 'System health' },
];

const HEALTHY = ['healthy', 'running'];

function Card({ id, title, right, children }) {
  return (
    <section className="ev-card" aria-labelledby={id}>
      <header className="ev-card-head">
        <h3 id={id} className="ev-card-title">{title}</h3>
        {right}
      </header>
      {children}
    </section>
  );
}

export default function SettingsTab({ node, data, fleet, refreshMs, setRefreshMs, onRefresh, refreshing, onBack, onToast }) {
  const [tab, setTab] = useState('thresholds');
  const tabButtons = useRef({});
  const [thresholds, setThresholds] = useState([]);
  const [loadingThresholds, setLoadingThresholds] = useState(false);
  const [savingId, setSavingId] = useState(null);
  const [editValues, setEditValues] = useState({});
  const [metrics, setMetrics] = useState([]);
  const [newRule, setNewRule] = useState({ name: '', metric_key: '', warn: '', crit: '' });
  const [adding, setAdding] = useState(false);
  const [pendingDelete, setPendingDelete] = useState(null);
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
        (items || []).forEach((t) => { initial[t.id] = { warn: t.warning_val, crit: t.critical_val }; });
        setEditValues(initial);
      })
      .catch((err) => { if (mounted) onToast && onToast(err.message || 'Failed to load alert thresholds', true); })
      .finally(() => { if (mounted) setLoadingThresholds(false); });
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
      setPendingDelete(null);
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
    if (Number.isNaN(warn) || Number.isNaN(crit)) { onToast && onToast('Threshold values must be valid numbers', true); return; }
    if (warn > crit) { onToast && onToast('The warning level cannot be above the critical level', true); return; }
    if (warn < 0 || crit < 0) { onToast && onToast('Threshold values cannot be negative', true); return; }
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
  const needAttention = fleet?.data ? healthCards.filter(({ health }) => !HEALTHY.includes(health?.status || 'unknown')).length : 0;
  const age = (iso) => (iso ? formatAgo(iso) : '—');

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

  function onTabKey(event, index) {
    const last = TABS.length - 1;
    const next = { ArrowRight: index === last ? 0 : index + 1, ArrowLeft: index === 0 ? last : index - 1, Home: 0, End: last }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    setTab(TABS[next].key);
    tabButtons.current[TABS[next].key]?.focus();
  }

  const setValue = (id, field, value) => setEditValues((prev) => ({ ...prev, [id]: { ...prev[id], [field]: value } }));

  const thresholdsPanel = (
    <Card id="set-thresholds" title={<>Alert thresholds <span className="ev-count">{thresholds.length}</span></>}>
      <p className="ev-note" style={{ marginTop: 0, marginBottom: 12 }}>
        Levels at which every host raises a warning or critical alert. Add a threshold on any listed metric. An alert can start an investigation and fetch captures.
      </p>
      {loadingThresholds ? (
        <p className="ev-note"><Spinner /> loading thresholds…</p>
      ) : thresholds.length === 0 ? (
        <Empty>No configurable thresholds found.</Empty>
      ) : (
        <div className="ev-table-wrap">
          <table className="ev-table set-table">
            <caption className="sr-only">Alert thresholds</caption>
            <thead>
              <tr>
                <th scope="col">Rule</th>
                <th scope="col">Chart</th>
                <th scope="col"><span className="set-warn">Warning at or above</span></th>
                <th scope="col"><span className="set-crit">Critical at or above</span></th>
                <th scope="col">Apply</th>
                <th scope="col"><span className="sr-only">Delete</span></th>
              </tr>
            </thead>
            <tbody>
              {thresholds.map((t) => {
                const current = editValues[t.id] || { warn: t.warning_val, crit: t.critical_val };
                const dirty = Number(current.warn) !== Number(t.warning_val) || Number(current.crit) !== Number(t.critical_val);
                const saving = savingId === t.id;
                const lock = thresholdLock(t, CAN_WRITE);
                const title = humanizeName(t.name) || t.name;
                return (
                  <tr key={t.id} className={dirty ? 'ev-row-active' : ''}>
                    <td className="ev-file">
                      <div><strong>{title}</strong> <span className="ev-mono ev-dim">{t.id}</span></div>
                      {t.description && <div className="ev-dim">{t.description}</div>}
                      {lock && <div className="threshold-lock">{lock}</div>}
                    </td>
                    <td className="ev-mono ev-dim">{t.chart}</td>
                    <td>
                      <label className="set-field">
                        <input type="number" aria-label={`${title}: warning level in ${t.units}`} disabled={Boolean(lock)} value={current.warn} onChange={(e) => setValue(t.id, 'warn', e.target.value)} />
                        <span className="ev-dim">{t.units}</span>
                      </label>
                    </td>
                    <td>
                      <label className="set-field">
                        <input type="number" aria-label={`${title}: critical level in ${t.units}`} disabled={Boolean(lock)} value={current.crit} onChange={(e) => setValue(t.id, 'crit', e.target.value)} />
                        <span className="ev-dim">{t.units}</span>
                      </label>
                    </td>
                    <td>
                      <button type="button" className={`btn sm ${dirty ? 'primary' : ''}`} disabled={!dirty || saving || Boolean(lock)} onClick={() => handleSaveThreshold(t.id)}>
                        {saving ? 'Saving…' : dirty ? 'Apply changes' : 'Saved'}
                      </button>
                    </td>
                    <td>
                      <button type="button" className="btn sm" disabled={saving || !CAN_WRITE} onClick={() => setPendingDelete(t)} aria-label={`Delete threshold ${title}`}>Delete</button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {CAN_WRITE && (
        <div className="ev-actions" style={{ marginTop: 14, paddingTop: 14, borderTop: '1px solid var(--line, #3C3C3C)' }}>
          <label className="set-field"><input type="text" aria-label="New threshold name" placeholder="Name, e.g. high load" maxLength={64} value={newRule.name} onChange={(e) => setNewRule((r) => ({ ...r, name: e.target.value }))} style={{ width: 170 }} /></label>
          <select className="ev-select" aria-label="Metric to watch" value={newRule.metric_key} onChange={(e) => setNewRule((r) => ({ ...r, metric_key: e.target.value }))}>
            <option value="">Metric…</option>
            {metrics.map((m) => <option key={m.key} value={m.key}>{m.label} ({m.units})</option>)}
          </select>
          <label className="set-field"><input type="number" aria-label="New threshold warning level" placeholder="warn ≥" value={newRule.warn} onChange={(e) => setNewRule((r) => ({ ...r, warn: e.target.value }))} /></label>
          <label className="set-field"><input type="number" aria-label="New threshold critical level" placeholder="crit ≥" value={newRule.crit} onChange={(e) => setNewRule((r) => ({ ...r, crit: e.target.value }))} /></label>
          <button type="button" className="btn sm primary" disabled={adding} onClick={handleAddThreshold}>{adding ? 'Adding…' : 'Add threshold'}</button>
        </div>
      )}
      {pendingDelete && (
        <ConfirmDialog
          title="Delete this threshold?" confirmLabel="Delete threshold" busyLabel="Deleting…" busy={savingId === pendingDelete.id}
          facts={[['Threshold', humanizeName(pendingDelete.name) || pendingDelete.name]]}
          onConfirm={() => handleDeleteThreshold(pendingDelete)} onClose={() => setPendingDelete(null)}
        >
          <p>Every host stops being checked against it, and any alert it has raised is cleared. This cannot be undone; you would add the threshold again by hand.</p>
        </ConfirmDialog>
      )}
    </Card>
  );

  const intervalCard = (
    <Card id="set-interval" title="Host collection interval">
      <p className="ev-note" style={{ marginTop: 0, marginBottom: 12 }}>
        How often the server collects every host, from 10 to 120 seconds. Shorter means fresher stats, more load on the hosts and more database space.
      </p>
      <div className="ev-actions">
        <label className="set-field">
          <input type="number" min={10} max={120} step={1} aria-label="Host collection interval in seconds" disabled={!CAN_WRITE || interval === null} value={intervalDraft} onChange={(e) => setIntervalDraft(e.target.value)} />
          <span className="ev-dim">seconds</span>
        </label>
        <button type="button" className="btn sm primary" disabled={!CAN_WRITE || savingInterval || interval === null || Number(intervalDraft) === interval} onClick={handleSaveInterval}>
          {savingInterval ? 'Saving…' : 'Save interval'}
        </button>
      </div>
      {!CAN_WRITE && <div className="threshold-lock">Changing the collection interval needs the admin role.</div>}
    </Card>
  );

  const screenPanel = (
    <div className="ev-stack">
      <Card id="set-refresh" title="Screen refresh">
        <p className="ev-note" style={{ marginTop: 0, marginBottom: 12 }}>
          How often this browser reloads what it shows. It does not change how often the server collects from hosts, and nothing is reloaded while this tab is hidden.
        </p>
        <div className="ev-subtabs" role="group" aria-label="Refresh interval" style={{ marginBottom: 10 }}>
          {REFRESH_OPTIONS.map((option) => (
            <button key={option.value} type="button" className={`chip-btn ${refreshMs === option.value ? 'on' : ''}`} aria-pressed={refreshMs === option.value} onClick={() => setRefreshMs(option.value)}>
              {option.label}
            </button>
          ))}
        </div>
        <p className="ev-dim" style={{ margin: '0 0 12px' }}>
          {refreshMs === 0 ? 'Paused: this screen only reloads when you press Reload now.' : `This screen reloads every ${refreshMs / 1000} seconds.`}
        </p>
        <div className="ev-actions">
          <button type="button" className="btn sm primary" onClick={onRefresh}>{refreshing ? 'Reloading…' : 'Reload now'}</button>
        </div>
      </Card>
      <Card id="set-keys" title="Keyboard shortcuts">
        <label className="settings-switch" style={{ marginTop: 0 }}>
          <input type="checkbox" checked={singleKeys} onChange={(e) => toggleSingleKeys(e.target.checked)} />
          <span>Single-key shortcuts (1–4, r, t, a, [ ]). Switch off if you use speech input. Alt+1 to Alt+9, Ctrl+K, / and Esc keep working.</span>
        </label>
      </Card>
    </div>
  );

  const collectorCard = node ? (
    <Card id="set-collector" title="Collector status & sources" right={<span className="ev-dim ev-mono">{node.hostname}</span>}>
      <p className="ev-note" style={{ marginTop: 0, marginBottom: 12 }}>
        Status of telemetry categories actively collected by the PALANTIR host collector on <b>{node.hostname}</b>.
      </p>
      {data && data.errors && data.errors.status && <ErrorLine warn>collection-status: {data.errors.status}</ErrorLine>}
      {cats.length === 0 ? (
        <Empty>No collection status telemetry available yet.</Empty>
      ) : (
        <div className="ev-table-wrap" style={{ marginBottom: 14 }}>
          <table className="ev-table">
            <thead>
              <tr>
                <th scope="col"><span className="sr-only">Source</span></th>
                {cats.map((c) => <th key={c.category} scope="col">{c.label || c.category}</th>)}
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row" className="ev-dim">collector</th>
                {cats.map((c) => <td key={c.category}>{cell(c, AGENT)}</td>)}
              </tr>
            </tbody>
          </table>
        </div>
      )}
      <dl className="ev-facts">
        <div className="ev-fact"><dt>Last contact</dt><dd>{node.last_seen_at ? formatAgo(node.last_seen_at) : '—'}</dd></div>
        <div className="ev-fact"><dt>Last collection</dt><dd>{node.last_collection_at ? formatAgo(node.last_collection_at) : '—'}</dd></div>
        <div className="ev-fact"><dt>Collector endpoint</dt><dd>{node.collector_url || 'not configured'}</dd></div>
      </dl>
    </Card>
  ) : (
    <Card id="set-collector" title="Collector status & sources">
      <Empty>No host is selected. Open Hosts, choose a host, then come back here to see its collector status.</Empty>
    </Card>
  );

  const collectorPanel = <div className="ev-stack"><CaptureHistoryCard node={node} onToast={onToast} />{intervalCard}{collectorCard}</div>;

  const healthPanel = fleet?.data ? (
    <Card
      id="set-health"
      title="Background pipeline & operational health"
      right={<Badge tone={ops?.status === 'healthy' ? 'green' : ops?.status ? 'yellow' : 'dim'}>{ops?.status ? ops.status.charAt(0).toUpperCase() + ops.status.slice(1) : 'Health unknown'}</Badge>}
    >
      <p className="ev-note" style={{ marginTop: 0, marginBottom: 12 }}>
        Status of backend core services, message brokers, and background worker task dispatchers.
      </p>
      <div className="settings-health-grid">
        {healthCards.map(({ label, health }) => {
          const status = health?.status || 'unknown';
          const tone = HEALTHY.includes(status) ? 'green' : ['stale', 'unknown'].includes(status) ? 'yellow' : 'red';
          return (
            <div className="settings-health-card" key={label} title={health?.error_code || undefined}>
              <span>{label}</span>
              <span className={`settings-health-status ${tone}`}><Dot tone={tone} />{status.toUpperCase()}</span>
            </div>
          );
        })}
        <div className="settings-health-card">
          <span>Tasks waiting</span>
          <strong>{ops?.celery?.queue_depth ?? '—'}</strong>
          <small>{Object.entries(ops?.celery?.queue_depths || {}).map(([queue, n]) => `${queue} ${n}`).join(' · ')}</small>
        </div>
      </div>
    </Card>
  ) : (
    <Card id="set-health" title="Background pipeline & operational health">
      <Empty>{fleet?.error ? `Health is unavailable: ${fleet.error}` : <><Spinner /> Loading health…</>}</Empty>
    </Card>
  );

  const panels = { thresholds: thresholdsPanel, screen: screenPanel, allowlist: <AllowlistPanel onToast={onToast} />, collector: collectorPanel, health: healthPanel };

  return (
    <div className="ev-workspace">
      <div className="node-header-nav ev-header">
        <div className="node-header-identity">
          {onBack && (
            <button type="button" className="node-header-back" onClick={onBack} aria-label="Go back" title="Go back">
              <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <line x1="19" y1="12" x2="5" y2="12" />
                <polyline points="12 19 5 12 12 5" />
              </svg>
            </button>
          )}
          <span className="node-header-hostname">Settings</span>
          <span className="node-header-address">Configuration &amp; sensors</span>
        </div>
        <div className="node-header-tabs" role="tablist" aria-label="Settings sections">
          {TABS.map((item, index) => {
            const active = tab === item.key;
            return (
              <button
                key={item.key} id={`set-tab-${item.key}`} ref={(el) => { tabButtons.current[item.key] = el; }}
                type="button" role="tab" aria-selected={active} aria-controls="set-panel" tabIndex={active ? 0 : -1}
                className={`node-header-tab ${active ? 'active' : ''}`}
                onClick={() => setTab(item.key)} onKeyDown={(event) => onTabKey(event, index)}
              >
                {item.label}
                {item.key === 'health' && needAttention > 0 && <span className="ev-tab-count bad" title={`${needAttention} service${needAttention === 1 ? '' : 's'} not healthy`}>{needAttention}</span>}
              </button>
            );
          })}
        </div>
      </div>
      <div id="set-panel" role="tabpanel" aria-labelledby={`set-tab-${tab}`} className="ev-panel">{panels[tab]}</div>
    </div>
  );
}
