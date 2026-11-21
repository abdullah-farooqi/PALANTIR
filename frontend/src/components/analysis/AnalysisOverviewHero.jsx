import { useState } from 'react';
import { ArrowRight, Check, Copy } from 'lucide-react';
import { formatDuration, formatNumber } from '../../lib/format';
import { ENGINE_NAME, fileCheckStatus, fileResult, formatStepSeconds, intelStatus, pipelineSteps, riskReason, sessionBreakdown } from '../../lib/analysis';
import AttentionPanel from './AttentionPanel';

const PANEL = { background: '#14171B', border: '1px solid #262B32', borderRadius: 8, padding: 16 };
const MONO = { fontFamily: "'JetBrains Mono', monospace" };
const MUTED = { color: '#8B93A0', fontSize: 12, lineHeight: 1.45 };
const HEADING = { margin: '0 0 10px', fontSize: 13, fontWeight: 700, color: '#FFFFFF' };
const SEVERITY = { critical: '#E5484D', high: '#E5484D', medium: '#F5A524', low: '#8D9479', info: '#4A515B' };
const grid = (min) => ({ display: 'grid', gridTemplateColumns: `repeat(auto-fit, minmax(min(100%, ${min}px), 1fr))`, gap: 12 });

function Stat({ label, value, note, color = '#FFFFFF', onClick }) {
  const Tag = onClick ? 'button' : 'div';
  return (
    <Tag
      {...(onClick ? { type: 'button', onClick, 'aria-label': `View ${label}` } : {})}
      style={{ ...PANEL, padding: 14, textAlign: 'left', color: 'inherit', cursor: onClick ? 'pointer' : 'default', display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 }}
    >
      <span style={{ ...MUTED, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        {label}
        {onClick && <ArrowRight size={14} style={{ color: '#C6FF00' }} aria-hidden="true" />}
      </span>
      <span style={{ ...MONO, fontSize: 24, fontWeight: 700, color }}>{value}</span>
      <span style={MUTED}>{note}</span>
    </Tag>
  );
}

function RiskSummary({ detail }) {
  const severity = detail?.severity;
  const color = SEVERITY[severity?.overall_severity] || '#8D9479';
  const score = severity?.hero_score;
  return (
    <section aria-label="Risk summary" style={{ ...PANEL, borderLeft: `4px solid ${color}`, display: 'flex', gap: 18, alignItems: 'center', flexWrap: 'wrap' }}>
      <div style={{ textAlign: 'center', minWidth: 92 }}>
        <div style={{ ...MONO, fontSize: 36, fontWeight: 800, color: '#FFFFFF', lineHeight: 1 }}>{score ?? '—'}</div>
        <div style={MUTED}>risk out of 100</div>
      </div>
      <div style={{ flex: 1, minWidth: 220 }}>
        <span style={{ ...MONO, fontSize: 12, fontWeight: 700, padding: '2px 8px', borderRadius: 4, border: `1px solid ${color}`, background: `${color}33`, color: '#FFFFFF', textTransform: 'uppercase' }}>
          {severity?.overall_severity || 'not scored'}
        </span>
        <p style={{ margin: '8px 0 0', color: '#E3E2E5', fontSize: 13, lineHeight: 1.5 }}>{severity ? riskReason(detail) : 'This run has no risk score.'}</p>
      </div>
    </section>
  );
}

function Reasons({ detail, onOpen }) {
  const factors = detail?.severity?.top_risk_factors || [];
  const row = (factor) => (
    <li key={factor.title} style={{ display: 'flex', gap: 10, alignItems: 'flex-start', padding: '8px 0', borderTop: '1px solid #1F2022' }}>
      <span style={{ ...MONO, fontSize: 12, minWidth: 40, textAlign: 'right', color: factor.points ? SEVERITY[factor.severity] || '#F5A524' : '#8B93A0' }}>
        {factor.points ? `+${factor.points}` : '0'}
      </span>
      <span style={{ flex: 1, minWidth: 0, fontSize: 12, lineHeight: 1.5, color: factor.points ? '#FFFFFF' : '#BFC7D5', overflowWrap: 'anywhere' }}>{factor.title}</span>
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
        <>
          <h4 style={{ ...MUTED, margin: '14px 0 4px', fontWeight: 700 }}>Also observed (adds no points)</h4>
          <ul style={list}>{context.map(row)}</ul>
        </>
      )}
    </section>
  );
}

const TONE = { danger: '#E5484D', warn: '#F5A524', muted: '#BFC7D5' };

function FileChecks({ check }) {
  if (!check.files.length) return null;
  return (
    <section style={PANEL} aria-label="Rebuilt file checks">
      <h3 style={HEADING}>Rebuilt files checked by hash</h3>
      <p style={{ ...MUTED, margin: '0 0 6px' }}>{check.note}</p>
      <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {check.files.map((file) => (
          <li key={file.sha256} style={{ padding: '8px 0', borderTop: '1px solid #1F2022' }}>
            <div style={{ fontSize: 12, color: '#FFFFFF', overflowWrap: 'anywhere' }}>{file.name}</div>
            <code style={{ ...MONO, fontSize: 11, color: '#8B93A0', overflowWrap: 'anywhere' }}>{file.sha256}</code>
            {Object.entries(file.results).map(([service, result]) => {
              const shown = fileResult(result);
              return (
                <div key={service} style={{ fontSize: 12, lineHeight: 1.6, color: TONE[shown.tone] }}>
                  {service}: <strong>{shown.label}</strong>{shown.detail ? ` · ${shown.detail}` : ''}{result.label ? ` · ${result.label}` : ''}
                  {result.link && <> · <a href={result.link} target="_blank" rel="noreferrer noopener" style={{ color: '#22D3EE' }}>report</a></>}
                </div>
              );
            })}
          </li>
        ))}
      </ul>
    </section>
  );
}

function CaptureFacts({ detail }) {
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
      <p style={{ ...MUTED, margin: '12px 0 0' }}>{intelStatus(detail).text}</p>
      {scope.sha256 && (
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 12, flexWrap: 'wrap' }}>
          <span style={MUTED}>SHA-256</span>
          <code style={{ ...MONO, fontSize: 12, color: '#E3E2E5', overflowWrap: 'anywhere' }}>{scope.sha256}</code>
          <button type="button" className="btn sm" onClick={() => { navigator.clipboard.writeText(scope.sha256); setCopied(true); setTimeout(() => setCopied(false), 1500); }} style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? 'Copied' : 'Copy hash'}
          </button>
        </div>
      )}
    </section>
  );
}

function Pipeline({ detail, run }) {
  const steps = pipelineSteps({ status: run?.status, durations: detail?.step_durations });
  const skippedIntel = !(detail?.intel_sources || []).length;
  return (
    <details style={PANEL}>
      <summary style={{ cursor: 'pointer', fontSize: 13, color: '#FFFFFF', fontWeight: 700 }}>
        Analysis steps · {(run?.status || detail?.status || '—')}
        <span style={{ ...MUTED, fontWeight: 400 }}> · total {detail?.duration_seconds != null ? `${detail.duration_seconds}s` : '—'}</span>
      </summary>
      <ol style={{ ...grid(240), listStyle: 'none', padding: 0, margin: '12px 0 0' }}>
        {steps.map((step, index) => (
          <li key={step.key} style={{ display: 'flex', justifyContent: 'space-between', gap: 10, fontSize: 12, color: '#E3E2E5' }}>
            <span>{index + 1}. {step.label}</span>
            <span style={{ ...MONO, color: '#8D9479' }}>
              {step.key === 'enrich_iocs' && skippedIntel && step.state === 'done' ? 'no source' : step.state === 'done' ? formatStepSeconds(step.seconds) : 'not recorded'}
            </span>
          </li>
        ))}
      </ol>
      <p style={{ ...MUTED, marginBottom: 0 }}>
        {detail?.engines?.display_string || ENGINE_NAME}{detail?.engines?.ruleset ? ` · ${detail.engines.ruleset}` : ''}
      </p>
    </details>
  );
}

export default function AnalysisOverviewHero({ detail, run, onNavigateTab }) {
  if (!detail) return null;
  const metrics = detail.metrics_summary || {};
  const seen = detail.highlights || {};
  const intel = intelStatus(detail);
  const fileCheck = fileCheckStatus(detail);
  const cves = metrics.cve_matches?.total ?? 0;
  const threats = metrics.iocs?.threats ?? 0;
  const open = (tab, view) => onNavigateTab?.(tab, view);
  const count = (value) => formatNumber(value ?? 0, 0);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14, fontFamily: "'Space Grotesk', sans-serif" }}>
      <RiskSummary detail={detail} />

      <div style={grid(190)}>
        <Stat label="Attack signatures" value={count(cves)} color={cves ? '#E5484D' : '#FFFFFF'} note={cves ? (metrics.cve_matches.top_cves || [])[0] : 'No built-in CVE signature matched'} onClick={() => open('cve_matches')} />
        <Stat label="Malware file check" value={fileCheck.value} color={fileCheck.tone === 'muted' ? '#FFFFFF' : TONE[fileCheck.tone]} note={fileCheck.note} onClick={() => open('artifacts')} />
        <Stat label="Threat lists and intel" value={intel.checked ? count(threats) : '—'} color={threats ? '#E5484D' : '#FFFFFF'} note={intel.short} onClick={() => open('iocs')} />
        <Stat label="HTTP requests" value={count(seen.http_requests)} note={seen.local_http_requests ? `plus ${count(seen.local_http_requests)} from PALANTIR itself` : 'Unencrypted HTTP only'} onClick={() => open('http', 'all')} />
        <Stat label="Rebuilt files" value={count(seen.files_recovered)} color={seen.files_recovered ? '#C6FF00' : '#FFFFFF'} note="Downloadable from HTTP transfers" onClick={() => open('http', 'files')} />
      </div>

      <AttentionPanel detail={detail} onOpen={open} />

      <FileChecks check={fileCheck} />

      <div style={grid(190)}>
        <Stat label="Flows" value={count(metrics.flows?.total)} note={`${metrics.flows?.tcp ?? 0} TCP · ${metrics.flows?.udp ?? 0} UDP · ${metrics.flows?.icmp ?? 0} ICMP`} onClick={() => open('connections')} />
        <Stat label="TCP sessions" value={count(metrics.sessions?.total)} note={sessionBreakdown(metrics.sessions)} onClick={() => open('sessions')} />
        <Stat label="Artifacts" value={count(metrics.artifacts?.total)} note={`${metrics.artifacts?.http_requests ?? 0} HTTP requests · ${metrics.artifacts?.http_responses ?? 0} responses · ${metrics.artifacts?.dns ?? 0} DNS · ${metrics.artifacts?.tls_records ?? 0} TLS handshake records`} onClick={() => open('artifacts')} />
        <Stat label="Indicators" value={count(metrics.iocs?.total)} note={`Addresses, domains, URLs and hashes · ${metrics.iocs?.allowlisted ?? 0} allowlisted`} onClick={() => open('iocs')} />
      </div>

      <Reasons detail={detail} onOpen={open} />
      <CaptureFacts detail={detail} />
      <Pipeline detail={detail} run={run} />
    </div>
  );
}
