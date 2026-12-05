import { useEffect, useState } from 'react';
import { api } from '../../api';
import { REFRESH_OPTIONS } from '../layout/Layout';
import { Box, Dot, Empty, ErrorLine, Spinner } from '../ui/ui';
import { AGENT } from '../../lib/metrics';
import { formatRelative } from '../../lib/format';
import { statusTone } from '../../lib/events';
import { thresholdLock } from '../../lib/a11y';
import { CAN_WRITE } from '../../lib/role';
import AllowlistPanel from './AllowlistPanel';
import CaptureHistoryCard from './CaptureHistoryCard';
import ConfirmDialog from '../ui/ConfirmDialog';
import { levelProblem, newThresholdProblem } from './thresholdRules';


export default function SettingsTab({ node, data, fleet, refreshMs, setRefreshMs, onRefresh, refreshing, onBack, onToast }) {
  const [thresholds, setThresholds] = useState([]);
  const [loadingThresholds, setLoadingThresholds] = useState(false);
  const [savingId, setSavingId] = useState(null);
  const [editValues, setEditValues] = useState({});
  const [metrics, setMetrics] = useState([]);
  const [newRule, setNewRule] = useState({ name: '', metric_key: '', warn: '', crit: '' });
  const [adding, setAdding] = useState(false);
  const [pendingDelete, setPendingDelete] = useState(null);
  const [addError, setAddError] = useState('');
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
    const problem = newThresholdProblem(newRule);
    if (problem) {
      setAddError(problem);
      return;
    }
    const warn = parseFloat(newRule.warn);
    const crit = parseFloat(newRule.crit);
    setAddError('');
    setAdding(true);
    try {
      const created = await api.createThreshold({ name: newRule.name.trim(), metric_key: newRule.metric_key, warning_val: warn, critical_val: crit });
      setThresholds((prev) => [...prev, created]);
      setEditValues((prev) => ({ ...prev, [created.id]: { warn: created.warning_val, crit: created.critical_val } }));
      setNewRule({ name: '', metric_key: '', warn: '', crit: '' });
      onToast && onToast(`Added ${created.name}`);
    } catch (err) {
      setAddError(`Could not add the threshold: ${err.message || 'the server refused it'}.`);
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
    const problem = levelProblem(vals.warn, vals.crit);
    if (problem) {
      onToast && onToast(problem, true);
      return;
    }
    const warn = parseFloat(vals.warn);
    const crit = parseFloat(vals.crit);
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

  const SECTIONS = [
    ['set-thresholds', 'Alert thresholds'],
    ['set-collection', 'Host collection'],
    ['set-history-section', 'Packet history'],
    ['set-allowlist', 'Allowlist'],
    ...(node ? [['set-collector', 'Collector status']] : []),
    ...(fleet?.data ? [['set-health', 'Server health']] : []),
    ['set-browser', 'This browser'],
  ];

  return (
    <div className="settings-page">
      <section className="fleet-page-heading">
        <div>
          <h1>Settings</h1>
          <p>Alert levels, how often hosts are collected, which indicators are expected, and the health of the PALANTIR server.</p>
        </div>
      </section>

      <nav className="settings-jump" aria-label="Settings sections">
        {SECTIONS.map(([id, label]) => <a key={id} href={`#${id}`} onClick={(e) => { e.preventDefault(); document.getElementById(id)?.scrollIntoView({ block: 'start' }); document.getElementById(id)?.focus({ preventScroll: true }); }}>{label}</a>)}
      </nav>

      <section id="set-thresholds" tabIndex={-1} className="settings-section" aria-labelledby="set-thresholds-h">
        <Box title={<span id="set-thresholds-h">Alert thresholds</span>}>
          <p className="settings-lead">Every host raises a warning or critical alert when a metric reaches these levels. Warning and critical alerts start an investigation, which takes a packet capture.</p>

          {loadingThresholds ? (
            <Empty><Spinner /> Loading thresholds…</Empty>
          ) : (
            // One table, so every row's inputs line up under the same column whatever its unit.
            <div className="th-wrap">
              <table className="th-table" aria-labelledby="set-thresholds-h">
                <colgroup><col /><col className="th-col-num" /><col className="th-col-num" /><col className="th-col-unit" /><col className="th-col-act" /></colgroup>
                <thead>
                  <tr>
                    <th scope="col">Threshold</th>
                    <th scope="col" className="is-warn">Warning at</th>
                    <th scope="col" className="is-crit">Critical at</th>
                    <th scope="col">Unit</th>
                    <th scope="col"><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {thresholds.length === 0 && (
                    <tr><td colSpan={5} className="inv-dim">No thresholds yet{CAN_WRITE ? '. Add one in the last row.' : '.'}</td></tr>
                  )}
                  {thresholds.map((t) => {
                    const currentVals = editValues[t.id] || { warn: t.warning_val, crit: t.critical_val };
                    const isDirty = Number(currentVals.warn) !== Number(t.warning_val) || Number(currentVals.crit) !== Number(t.critical_val);
                    const isSaving = savingId === t.id;
                    const lock = thresholdLock(t, CAN_WRITE);
                    const setVal = (k) => (e) => { const val = e.target.value; setEditValues((prev) => ({ ...prev, [t.id]: { ...prev[t.id], [k]: val } })); };
                    return (
                      <tr key={t.id} className={isDirty ? 'is-dirty' : ''}>
                        <th scope="row" className="th-name">
                          <b className="cell-mono" title={`Chart: ${t.chart}`}>{t.name}</b>
                          {t.description && <span className="inv-dim">{t.description}</span>}
                          {lock && <span className="threshold-lock">{lock}</span>}
                          {isDirty && <span className="th-changed">Not saved yet</span>}
                        </th>
                        <td data-label="Warning at">
                          <input type="number" min={0} inputMode="decimal" disabled={Boolean(lock)} value={currentVals.warn} onChange={setVal('warn')} aria-label={`${t.name}: warning at, in ${t.units}`} />
                        </td>
                        <td data-label="Critical at">
                          <input type="number" min={0} inputMode="decimal" disabled={Boolean(lock)} value={currentVals.crit} onChange={setVal('crit')} aria-label={`${t.name}: critical at, in ${t.units}`} />
                        </td>
                        <td className="th-unit" data-label="Unit">{t.units}</td>
                        <td className="th-actions">
                          {isDirty ? (
                            <>
                              <button type="button" className="ev-primary" disabled={isSaving || Boolean(lock)} onClick={() => handleSaveThreshold(t.id)}>{isSaving ? 'Saving…' : 'Save'}</button>
                              <button type="button" className="ev-action" disabled={isSaving} onClick={() => setEditValues((prev) => ({ ...prev, [t.id]: { warn: t.warning_val, crit: t.critical_val } }))}>Undo</button>
                            </>
                          ) : CAN_WRITE && (
                            <button type="button" className="btn-quiet-danger" disabled={isSaving} onClick={() => setPendingDelete(t)} aria-label={`Delete threshold ${t.name}`}>Delete</button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
                {CAN_WRITE && (
                  <tfoot>
                    <tr className="th-new">
                      <th scope="row" className="th-name">
                        <span className="th-new-title">Add a threshold</span>
                        <span className="th-new-fields">
                          <input form="th-add-form" maxLength={64} placeholder="Name, e.g. high_load" aria-label="New threshold: name" value={newRule.name} onChange={(e) => setNewRule((r) => ({ ...r, name: e.target.value }))} />
                          <select form="th-add-form" aria-label="New threshold: metric" value={newRule.metric_key} onChange={(e) => setNewRule((r) => ({ ...r, metric_key: e.target.value }))}>
                            <option value="">Choose a metric…</option>
                            {metrics.map((m) => <option key={m.key} value={m.key}>{m.label}</option>)}
                          </select>
                        </span>
                      </th>
                      <td data-label="Warning at"><input form="th-add-form" type="number" min={0} inputMode="decimal" aria-label="New threshold: warning at" value={newRule.warn} onChange={(e) => setNewRule((r) => ({ ...r, warn: e.target.value }))} /></td>
                      <td data-label="Critical at"><input form="th-add-form" type="number" min={0} inputMode="decimal" aria-label="New threshold: critical at" value={newRule.crit} onChange={(e) => setNewRule((r) => ({ ...r, crit: e.target.value }))} /></td>
                      <td className="th-unit" data-label="Unit">{metrics.find((m) => m.key === newRule.metric_key)?.units || '—'}</td>
                      <td className="th-actions"><button type="submit" form="th-add-form" className="ev-primary" disabled={adding} aria-describedby={addError ? 'th-add-error' : undefined}>{adding ? 'Adding…' : 'Add'}</button></td>
                    </tr>
                    <tr className="th-add-error"><td colSpan={5}><span id="th-add-error" role="alert">{addError}</span></td></tr>
                  </tfoot>
                )}
              </table>
              {CAN_WRITE && <form id="th-add-form" noValidate onSubmit={(e) => { e.preventDefault(); handleAddThreshold(); }} />}
            </div>
          )}
        </Box>
      </section>

      <section id="set-collection" tabIndex={-1} className="settings-section" aria-labelledby="set-collection-h">
        <Box title={<span id="set-collection-h">Host collection</span>}>
          <p className="settings-lead">How often the server collects every host, from 10 to 120 seconds. Shorter means fresher readings, but more load on the hosts and more database space.</p>
          <form className="th-add-fields" noValidate onSubmit={(e) => { e.preventDefault(); handleSaveInterval(); }}>
            <label className="lf-field"><span>Collect every</span>
              <span className="th-input"><input type="number" min={10} max={120} step={1} disabled={!CAN_WRITE || interval === null} value={intervalDraft} onChange={(e) => setIntervalDraft(e.target.value)} style={{ width: 90 }} /><small>seconds</small></span>
            </label>
            <button type="submit" className="ev-primary" disabled={!CAN_WRITE || savingInterval || interval === null || Number(intervalDraft) === interval}>{savingInterval ? 'Saving…' : 'Save'}</button>
          </form>
          {!CAN_WRITE && <p className="threshold-lock">Changing the collection interval needs the admin role.</p>}
        </Box>
      </section>

      <section id="set-history-section" tabIndex={-1} className="settings-section" aria-label="Packet history">
        <CaptureHistoryCard node={node} onToast={onToast} />
      </section>

      <section id="set-allowlist" tabIndex={-1} className="settings-section" aria-label="Allowlist">
        <AllowlistPanel onToast={onToast} />
      </section>

      {node && (
        <section id="set-collector" tabIndex={-1} className="settings-section" aria-labelledby="set-collector-h">
          <Box title={<span id="set-collector-h">Collector status</span>} right={<span className="evt-count">{node.hostname}</span>}>
            <p className="settings-lead">When the collector on {node.hostname} last delivered each kind of reading.</p>
            {data && data.errors && data.errors.status && <ErrorLine warn>Could not read the collection status: {data.errors.status}</ErrorLine>}
            {cats.length === 0 ? (
              <Empty>No collection status reported yet.</Empty>
            ) : (
              <ul className="settings-cats">
                {cats.map((c) => <li key={c.category}><span className="inv-dim">{c.label || c.category}</span>{cell(c, AGENT)}</li>)}
              </ul>
            )}
            <dl className="invd-facts">
              <div><dt>Last contact</dt><dd>{formatRelative(node.last_seen_at)}</dd></div>
              <div><dt>Last collection</dt><dd>{formatRelative(node.last_collection_at)}</dd></div>
              <div><dt>Collector address</dt><dd className="cell-mono">{node.collector_url || 'Not configured'}</dd></div>
            </dl>
          </Box>
        </section>
      )}

      {fleet?.data && (
        <section id="set-health" tabIndex={-1} className="settings-section" aria-labelledby="set-health-h">
          <Box title={<span id="set-health-h">Server health</span>} right={<span className="evt-count">{ops?.status ? ops.status.charAt(0).toUpperCase() + ops.status.slice(1) : 'Unknown'}</span>}>
            <p className="settings-lead">The PALANTIR server, its database and queue, and the background jobs that collect hosts and look for anomalies.</p>
            <div className="settings-health-grid">
              {healthCards.map(({ label, health }) => {
                const status = health?.status || 'unknown';
                const tone = ['healthy', 'running'].includes(status) ? 'green' : ['stale', 'unknown'].includes(status) ? 'yellow' : 'red';
                return (
                  <div className="settings-health-card" key={label} title={health?.error_code || undefined}>
                    <span>{label}</span>
                    <span className={`settings-health-status ${tone}`}><Dot tone={tone} />{status.charAt(0).toUpperCase() + status.slice(1)}</span>
                  </div>
                );
              })}
              <div className="settings-health-card">
                <span>Jobs waiting{ops?.celery?.default_queue ? ` (${ops.celery.default_queue})` : ''}</span>
                <strong>{ops?.celery?.queue_depth ?? '—'}</strong>
              </div>
            </div>
          </Box>
        </section>
      )}

      <section id="set-browser" tabIndex={-1} className="settings-section" aria-labelledby="set-browser-h">
        <Box title={<span id="set-browser-h">This browser</span>}>
          <p className="settings-lead">Saved in this browser only. Screens stop reloading while the tab is hidden.</p>
          <div className="settings-row">
            <span id="set-refresh-label">Reload screens every</span>
            <div className="hosts-filters" role="group" aria-labelledby="set-refresh-label">
              {REFRESH_OPTIONS.map((option) => (
                <button key={option.value} type="button" className="hosts-filter" aria-pressed={refreshMs === option.value} onClick={() => setRefreshMs(option.value)}>
                  {option.value === 0 ? 'Never (manual)' : option.label}
                </button>
              ))}
            </div>
          </div>
          <label className="settings-switch">
            <input type="checkbox" checked={singleKeys} onChange={(e) => toggleSingleKeys(e.target.checked)} />
            <span>Single-key shortcuts (1–4, r, t, a, [ ]). Turn off if you use speech input. Alt+1 to Alt+9, Ctrl+K, / and Esc always work.</span>
          </label>
        </Box>
      </section>

      {pendingDelete && (
        <ConfirmDialog
          title={`Delete threshold ${pendingDelete.name}?`}
          facts={[['Metric', pendingDelete.chart], ['Warning at', `${pendingDelete.warning_val} ${pendingDelete.units}`], ['Critical at', `${pendingDelete.critical_val} ${pendingDelete.units}`]]}
          confirmLabel="Delete threshold" busyLabel="Deleting…" busy={savingId === pendingDelete.id}
          onConfirm={async () => { await handleDeleteThreshold(pendingDelete); setPendingDelete(null); }}
          onClose={() => setPendingDelete(null)}
        >
          <p>Hosts stop raising this alert, and any alert it is raising now is cleared. Past alerts and investigations are kept.</p>
        </ConfirmDialog>
      )}
    </div>
  );
}
