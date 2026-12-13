// Cards that describe one analysis run; each pipeline stage shows the ones that belong to it.
import { useState } from 'react';
import { ArrowRight, Check, Copy } from 'lucide-react';
import { formatDuration, formatNumber } from '../../lib/format';
import { fileCheckStatus, fileResult, intelStatus, notDecodedLabel, riskReason, sessionBreakdown } from '../../lib/analysis';

export const PANEL = { background: '#212121', border: '1px solid #3C3C3C', borderRadius: 6, padding: 16 };
const MONO = { fontFamily: "'JetBrains Mono', monospace" };
const MUTED = { color: '#B5B5B5', fontSize: 12, lineHeight: 1.45 };
const HEADING = { margin: '0 0 10px', fontSize: 13, fontWeight: 600, color: '#FFFFFF' };
const SEVERITY = { critical: '#FF5252', high: '#FF5252', medium: '#FB8C00', low: '#B5B5B5', info: '#5A5A5A' };
export const grid = (min) => ({ display: 'grid', gridTemplateColumns: `repeat(auto-fit, minmax(min(100%, ${min}px), 1fr))`, gap: 12 });

export function Stat({ label, value, note, color = '#FFFFFF', onClick }) {
  const Tag = onClick ? 'button' : 'div';
  return (
    <Tag
      {...(onClick ? { type: 'button', onClick, 'aria-label': `View ${label}` } : {})}
      style={{ ...PANEL, padding: 14, textAlign: 'left', color: 'inherit', cursor: onClick ? 'pointer' : 'default', display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 }}
    >
      <span style={{ ...MUTED, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        {label}
        {onClick && <ArrowRight size={14} style={{ color: '#2196F3' }} aria-hidden="true" />}
      </span>
      <span style={{ ...MONO, fontSize: 24, fontWeight: 600, color }}>{value}</span>
      <span style={MUTED}>{note}</span>
    </Tag>
  );
}

// Same cut-offs as compute_severity in the backend.
const BANDS = [['Low', 0, 40, '#5A5A5A'], ['Medium', 40, 70, '#FB8C00'], ['High', 70, 90, '#FF5252'], ['Critical', 90, 100, '#B71C1C']];

// The verdict in one strip: the score, what it means, and where it sits on the scale.
export function RiskSummary({ detail }) {
  const severity = detail?.severity;
  const color = SEVERITY[severity?.overall_severity] || '#B5B5B5';
  const score = severity?.hero_score;
  const marker = Number.isFinite(Number(score)) ? Math.max(0, Math.min(100, Number(score))) : null;
  return (
    <section aria-label="Risk summary" style={{ ...PANEL, border: `1px solid ${color}`, background: `${color}14`, display: 'flex', gap: 24, alignItems: 'center', flexWrap: 'wrap', padding: '16px 20px' }}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 6 }}>
        <span style={{ ...MONO, fontSize: 40, fontWeight: 600, color: '#FFFFFF', lineHeight: 1 }}>{score ?? '—'}</span>
        <span style={MUTED}>/ 100 risk</span>
        <span style={{ ...MONO, marginLeft: 8, fontSize: 12, fontWeight: 600, padding: '3px 9px', borderRadius: 4, border: `1px solid ${color}`, background: `${color}33`, color: '#FFFFFF', textTransform: 'capitalize' }}>
          {severity?.overall_severity || 'not scored'}
        </span>
      </div>
      <div style={{ flex: '1 1 320px', minWidth: 0 }}>
        <p style={{ margin: 0, color: '#FFFFFF', fontSize: 13, lineHeight: 1.5 }}>{severity ? riskReason(detail) : 'This run has no risk score.'}</p>
        {marker !== null && (
          <div role="img" aria-label={`Risk ${marker} out of 100`} style={{ marginTop: 10 }}>
            <div style={{ position: 'relative', display: 'flex', height: 8, gap: 2 }}>
              {BANDS.map(([name, from, to, band]) => <span key={name} style={{ flex: to - from, background: band, opacity: 0.55, borderRadius: 2 }} />)}
              <span style={{ position: 'absolute', top: -4, bottom: -4, left: `${marker}%`, width: 3, marginLeft: -1, background: '#FFFFFF', borderRadius: 1 }} />
            </div>
            <div style={{ display: 'flex', marginTop: 4, ...MUTED }}>
              {BANDS.map(([name, from, to]) => <span key={name} style={{ flex: to - from }}>{name}</span>)}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

export function Reasons({ detail, onOpen }) {
  const factors = detail?.severity?.top_risk_factors || [];
  const row = (factor, index) => (  // runs scored before the reasons were merged can repeat a title
    <li key={`${index}:${factor.title}`} style={{ display: 'flex', gap: 10, alignItems: 'flex-start', padding: '8px 0', borderTop: '1px solid #212121' }}>
      <span style={{ ...MONO, fontSize: 12, minWidth: 40, textAlign: 'right', color: factor.points ? SEVERITY[factor.severity] || '#FB8C00' : '#B5B5B5' }}>
        {factor.points ? `+${factor.points}` : '0'}
      </span>
      <span style={{ flex: 1, minWidth: 0, fontSize: 12, lineHeight: 1.5, color: factor.points ? '#FFFFFF' : '#FFFFFF', overflowWrap: 'anywhere' }}>{factor.title}</span>
      <button type="button" className="btn sm" aria-label={`View: ${factor.title}`} onClick={() => onOpen(factor.target_tab)} style={{ flexShrink: 0 }}>View</button>
    </li>
  );
  const scored = factors.filter((f) => f.points > 0);
  const context = factors.filter((f) => !f.points);
  const list = { listStyle: 'none', margin: 0, padding: 0 };
  return (
    <section style={PANEL}>
      <h3 style={HEADING}>How the score was reached</h3>
      {scored.length ? <ul style={list}>{scored.map(row)}</ul> : <p style={MUTED}>No factor added points.</p>}
      {context.length > 0 && (
        <details style={{ marginTop: 12 }}>
          <summary style={{ ...MUTED, cursor: 'pointer', fontWeight: 600 }}>{context.length} more observation{context.length === 1 ? '' : 's'} that added no points</summary>
          <ul style={list}>{context.map(row)}</ul>
        </details>
      )}
    </section>
  );
}

export const TONE = { danger: '#FF5252', warn: '#FB8C00', muted: '#FFFFFF' };

const RESULT_TONE = { danger: 'bad', warn: 'warn', muted: 'off' };

// One cell of the file check: what a service said about one file hash, as a coloured box.
function ServiceResult({ result }) {
  if (!result) return <span className="ev-dim">—</span>;
  const shown = fileResult(result);
  const tone = shown.label === 'No detections' ? 'ok' : RESULT_TONE[shown.tone] || 'off';
  return (
    <div className="fc-result">
      <span className={`fc-chip ${tone}`}>{shown.label}</span>
      <span className="fc-detail">
        {shown.detail}{result.label ? ` ${result.label}` : ''}
        {result.link && <> <a href={result.link} target="_blank" rel="noreferrer noopener">report</a></>}
      </span>
    </div>
  );
}

export function FileChecks({ check }) {
  if (!check.files.length) return null;
  const services = [...new Set(check.files.flatMap((file) => Object.keys(file.results || {})))];
  const flagged = check.files.filter((file) => Object.values(file.results || {}).some((r) => ['danger', 'warn'].includes(fileResult(r).tone))).length;
  const columns = `minmax(220px, 2fr) repeat(${services.length}, minmax(170px, 1fr))`;
  return (
    <section style={PANEL} aria-label="Rebuilt file checks">
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap', marginBottom: 6 }}>
        <h3 style={{ ...HEADING, margin: 0 }}>Rebuilt files checked by hash</h3>
        <span className={`fc-chip ${flagged ? 'bad' : 'ok'}`}>{flagged ? `${flagged} of ${check.files.length} flagged` : `${check.files.length} checked, none flagged`}</span>
      </div>
      <p style={{ ...MUTED, margin: '0 0 10px' }}>{check.note}</p>
      <div className="fc-table" role="table">
        <div className="fc-row fc-head" role="row" style={{ gridTemplateColumns: columns }}>
          <span role="columnheader">File</span>
          {services.map((service) => <span key={service} role="columnheader">{service}</span>)}
        </div>
        {check.files.map((file) => (
          <div key={file.sha256} className="fc-row" role="row" style={{ gridTemplateColumns: columns }}>
            <div role="cell" className="fc-file">
              <div className="fc-name">{file.name}</div>
              <code title={file.sha256}>{file.sha256.slice(0, 20)}…</code>
            </div>
            {services.map((service) => <div role="cell" key={service}><ServiceResult result={file.results?.[service]} /></div>)}
          </div>
        ))}
      </div>
    </section>
  );
}

export function CaptureFacts({ detail }) {
  const [copied, setCopied] = useState(false);
  const scope = detail?.scope || {};
  const capture = detail?.capture_summary;
  const facts = [
    ['Capture file', scope.filename || '—'],
    ['Stored size', scope.size_formatted || '—'],
    ['Time covered', scope.capture_duration_seconds != null ? formatDuration(scope.capture_duration_seconds * 1000) : '—'],
    ['Packets analysed', capture ? formatNumber(capture.packets_analysed, 0) : '—'],
    ['Packet length kept', capture?.truncated_packets ? `cut at ${scope.snaplen} bytes` : capture ? 'whole packets' : scope.snaplen ? `${scope.snaplen} bytes` : '—'],
  ];
  return (
    <section style={PANEL}>
      <h3 style={HEADING}>About this capture</h3>
      <dl style={{ ...grid(190), margin: 0 }}>
        {facts.map(([name, value]) => (
          <div key={name} style={{ minWidth: 0 }}>
            <dt style={MUTED}>{name}</dt>
            <dd style={{ ...MONO, margin: '2px 0 0', fontSize: 12, color: '#FFFFFF', overflowWrap: 'anywhere' }}>{value}</dd>
          </div>
        ))}
      </dl>
      {scope.sha256 && (
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 12, flexWrap: 'wrap' }}>
          <span style={MUTED}>SHA-256</span>
          <code style={{ ...MONO, fontSize: 12, color: '#FFFFFF', overflowWrap: 'anywhere' }}>{scope.sha256}</code>
          <button type="button" className="btn sm" onClick={() => { navigator.clipboard.writeText(scope.sha256); setCopied(true); setTimeout(() => setCopied(false), 1500); }} style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? 'Copied' : 'Copy hash'}
          </button>
        </div>
      )}
    </section>
  );
}

// The checks that decide whether anything needs action.
export function KeySignals({ detail, onOpen }) {
  const metrics = detail.metrics_summary || {};
  const seen = detail.highlights || {};
  const intel = intelStatus(detail);
  const fileCheck = fileCheckStatus(detail);
  const cves = metrics.cve_matches?.total ?? 0;
  const threats = metrics.iocs?.threats ?? 0;
  const count = (value) => formatNumber(value ?? 0, 0);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
    <div style={grid(190)}>
      <Stat label="Attack signatures" value={count(cves)} color={cves ? '#FF5252' : '#FFFFFF'} note={cves ? (metrics.cve_matches.top_cves || [])[0] : 'No built-in CVE signature matched'} onClick={() => onOpen('cve_matches')} />
      <Stat label="Malware file check" value={fileCheck.value} color={fileCheck.tone === 'muted' ? '#FFFFFF' : TONE[fileCheck.tone]} note={fileCheck.note} onClick={() => onOpen('artifacts')} />
      <Stat label="Threat lists and intel" value={intel.checked ? count(threats) : '—'} color={threats ? '#FF5252' : '#FFFFFF'} note={intel.short} onClick={() => onOpen('iocs')} />
      <Stat label="HTTP requests" value={count(seen.http_requests)} note={seen.local_http_requests ? `plus ${count(seen.local_http_requests)} from PALANTIR itself` : 'Unencrypted HTTP only'} onClick={() => onOpen('http', 'all')} />
      <Stat label="Rebuilt files" value={count(seen.files_recovered)} color={seen.files_recovered ? '#4CAF50' : '#FFFFFF'} note="Downloadable from HTTP transfers" onClick={() => onOpen('http', 'files')} />
    </div>
      <p style={{ ...MUTED, margin: 0 }}>{intel.text}</p>
    </div>
  );
}

// How much was found, by kind.
export function DataCounts({ detail, onOpen }) {
  const metrics = detail.metrics_summary || {};
  const capture = detail.capture_summary;
  const count = (value) => formatNumber(value ?? 0, 0);
  return (
    <div style={grid(190)}>
      <Stat label="Flows" value={count(metrics.flows?.total)} note={`${metrics.flows?.tcp ?? 0} TCP · ${metrics.flows?.udp ?? 0} UDP · ${metrics.flows?.icmp ?? 0} ICMP`} onClick={() => onOpen('connections')} />
      <Stat label="Packets analysed" value={count(capture?.packets_analysed)} note={[
        capture?.truncated_packets ? `${count(capture.truncated_packets)} cut short by the snap length` : 'Whole packets',
        capture?.packets_not_decoded ? `${count(capture.packets_not_decoded)} of other kinds not read as connections (${Object.entries(capture.not_decoded_by_kind || {}).map(([kind, n]) => notDecodedLabel(kind, count(n))).join(', ') || 'ARP, IPsec, GRE…'})` : '',
        capture?.host_dropped_packets ? `${count(capture.host_dropped_packets)} more were dropped by the host before capture` : '',
      ].filter(Boolean).join(' · ')} />
      <Stat label="TCP sessions" value={count(metrics.sessions?.total)} note={sessionBreakdown(metrics.sessions)} onClick={() => onOpen('sessions')} />
      <Stat label="Artifacts" value={count(metrics.artifacts?.total)} note={`${metrics.artifacts?.http_requests ?? 0} HTTP requests · ${metrics.artifacts?.http_responses ?? 0} responses · ${metrics.artifacts?.dns ?? 0} DNS · ${metrics.artifacts?.tls_records ?? 0} TLS handshake records${metrics.artifacts?.cleartext_logins ? ` · ${metrics.artifacts.cleartext_logins} cleartext logins` : ''}${metrics.artifacts?.local_network_records ? ` · ${metrics.artifacts.local_network_records} ARP/DHCP records` : ''}${metrics.artifacts?.windows_auth_records ? ` · ${metrics.artifacts.windows_auth_records} Windows logon records` : ''}`} onClick={() => onOpen('artifacts')} />
      <Stat label="Indicators" value={count(metrics.iocs?.total)} note={`Addresses, domains, URLs and hashes · ${metrics.iocs?.allowlisted ?? 0} allowlisted`} onClick={() => onOpen('iocs')} />
    </div>
  );
}

