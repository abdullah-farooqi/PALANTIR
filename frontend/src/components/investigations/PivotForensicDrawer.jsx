import { useEffect, useState } from 'react';
import { ArrowLeft, Check, Copy, Filter, X } from 'lucide-react';
import { api } from '../../api';
import { useDialog } from '../../hooks/useDialog';
import { formatDateTime } from '../../lib/format';
import { Spinner } from '../ui/ui';

// Mirrors the server rules: CRITICAL = high-severity CVE match, WARNING = CVE or threat-intel hit,
// NEUTRAL = allowlisted or private address, INFO = nothing known against it.
const LEVEL = {
  CRITICAL: { label: 'High risk', tone: 'bad' },
  WARNING: { label: 'Suspicious', tone: 'warn' },
  NEUTRAL: { label: 'Expected', tone: 'ok' },
  INFO: { label: 'No threat found', tone: 'neutral' },
};

function Section({ title, count, children }) {
  return (
    <section className="pv-section">
      <h3>{title}{count !== undefined && <span className="pv-count">{count}</span>}</h3>
      {children}
    </section>
  );
}

export default function PivotForensicDrawer({ isOpen, onClose, initialQuery = '', initialType = '', onFilterAllViews, onToast }) {
  const [history, setHistory] = useState([]);
  const [current, setCurrent] = useState({ query: '', type: '' });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [data, setData] = useState(null);
  const [copied, setCopied] = useState(null);

  useEffect(() => {
    if (isOpen && initialQuery) {
      const first = { query: initialQuery, type: initialType };
      setHistory([]);
      setCurrent(first);
      fetchPivot(first.query, first.type);
    }
  }, [isOpen, initialQuery, initialType]);

  async function fetchPivot(q, type) {
    if (!q) return;
    setLoading(true);
    setError('');
    setData(null);
    try {
      setData(await api.getPivotForensics(q, type));
    } catch (err) {
      setError(err.message || 'The lookup failed.');
    } finally {
      setLoading(false);
    }
  }

  function drillDown(nextQuery, nextType) {
    if (!nextQuery || nextQuery === current.query) return;
    setHistory((prev) => [...prev, current]);
    const next = { query: nextQuery, type: nextType };
    setCurrent(next);
    fetchPivot(next.query, next.type);
  }

  function goBack() {
    if (history.length === 0) return;
    const prev = history[history.length - 1];
    setHistory((h) => h.slice(0, -1));
    setCurrent(prev);
    fetchPivot(prev.query, prev.type);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(label);
      setTimeout(() => setCopied(null), 1500);
      onToast?.(`Copied ${label} value`);
    } catch {
      onToast?.('Could not copy. Select the value and copy it by hand.', true);
    }
  }

  const dialogRef = useDialog(isOpen, onClose);
  if (!isOpen) return null;

  const defanged = data?.defanged || current.query;
  const original = data?.query || current.query;
  const type = data?.type || current.type || 'Indicator';
  const level = LEVEL[data?.threat_level] || { label: 'Not rated', tone: 'off' };
  const flows = data?.flows || [];
  const peer = (flow) => (flow.dst?.split(':')[0] !== current.query ? flow.dst : flow.src)?.split(':')[0];

  return (
    <>
      {/* Mouse convenience only; Escape and the Close button are the accessible ways out. */}
      <div className="pv-backdrop" aria-hidden="true" onClick={onClose} />

      <aside className="pv-drawer" ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby="pv-title">
        <header className="pv-head">
          <div className="pv-top">
            {history.length > 0 ? (
              <button type="button" className="ev-action" onClick={goBack}>
                <ArrowLeft size={14} aria-hidden="true" /> Back to {history[history.length - 1].query}
              </button>
            ) : <span className="pv-kicker">Look up across captures</span>}
            <button type="button" className="pv-close" onClick={onClose} aria-label="Close lookup" title="Close (Esc)">
              <X size={16} aria-hidden="true" />
            </button>
          </div>

          <p className="pv-meta"><span>{type}</span><span className={`state-pill ${level.tone}`}><i aria-hidden="true" />{level.label}</span></p>
          <h2 id="pv-title" className="pv-title">{defanged}</h2>

          <div className="pv-actions">
            <button type="button" className="ev-action" onClick={() => copyText(defanged, 'defanged')} title="Safe to paste in chat or tickets: dots and schemes are neutralised">
              {copied === 'defanged' ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />} Copy safe form
            </button>
            <button type="button" className="ev-action" onClick={() => copyText(original, 'original')}>
              {copied === 'original' ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />} Copy original
            </button>
            {onFilterAllViews && (
              <button type="button" className="ev-primary" onClick={() => { onFilterAllViews(original); onToast?.(`Filtering every screen by ${defanged}`); }}>
                <Filter size={13} aria-hidden="true" /> Filter all screens
              </button>
            )}
          </div>
        </header>

        <div className="pv-body" aria-busy={loading}>
          {loading ? (
            <p className="pv-note"><Spinner /> Searching stored capture results…</p>
          ) : error ? (
            <div className="pv-error" role="alert">
              <p>{error}</p>
              <button type="button" className="ev-action" onClick={() => fetchPivot(current.query, current.type)}>Try again</button>
            </div>
          ) : (
            <>
              <dl className="pv-facts">
                <div><dt>Classification</dt><dd>{data?.classification || '—'}</dd></div>
                <div><dt>First seen</dt><dd>{data?.first_seen ? formatDateTime(data.first_seen) : '—'}</dd></div>
                <div><dt>Last seen</dt><dd>{data?.last_seen ? formatDateTime(data.last_seen) : '—'}</dd></div>
              </dl>

              <Section title="Network flows" count={flows.length}>
                {flows.length === 0 ? <p className="pv-note">No flow in the stored captures involves this value.</p> : (
                  <ul className="pv-list">
                    {flows.map((flow, i) => {
                      const next = peer(flow);
                      return (
                        <li key={flow.id || i}>
                          <div className="pv-row">
                            <span className="cell-mono">{flow.src} → {flow.dst}</span>
                            <span className="pv-tag">{flow.protocol}</span>
                          </div>
                          <div className="pv-row pv-sub">
                            <span>{flow.timestamp} · {flow.volume}</span>
                            {next && next !== current.query && <button type="button" className="inv-pivot" onClick={() => drillDown(next, 'IPv4')}>Look up {next}</button>}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </Section>

              {data?.sessions?.length > 0 && (
                <Section title="Reassembled TCP sessions" count={data.sessions.length}>
                  <ul className="pv-list">
                    {data.sessions.map((s, i) => (
                      <li key={i} className="pv-row">
                        <span>Session #{s.session_id} · {s.state} · {s.reassembled_bytes || 0} bytes</span>
                        <span className="inv-dim">{s.confidence ? `${s.confidence} confidence` : ''}</span>
                      </li>
                    ))}
                  </ul>
                </Section>
              )}

              {data?.cves?.length > 0 && (
                <Section title="Known vulnerabilities (CVE)" count={data.cves.length}>
                  <ul className="pv-list">
                    {data.cves.map((cve, i) => (
                      <li key={i}>
                        <div className="pv-row">
                          <button type="button" className="inv-pivot" onClick={() => drillDown(cve.cve_id, 'CVE')}>{cve.cve_id}</button>
                          <span className="is-bad">CVSS {cve.cvss_score ?? '—'}</span>
                        </div>
                        <p className="pv-sub">{cve.description || 'No description recorded.'}</p>
                      </li>
                    ))}
                  </ul>
                </Section>
              )}

              {data?.nodes?.length > 0 && (
                <Section title="Hosts with matching captures" count={data.nodes.length}>
                  <div className="pv-hosts">
                    {data.nodes.map((n) => (
                      <button key={n.id} type="button" className="ev-action" onClick={() => drillDown(n.hostname, 'Host')}>{n.hostname}</button>
                    ))}
                  </div>
                </Section>
              )}
            </>
          )}
        </div>
      </aside>
    </>
  );
}
