// Helpers for alerts, anomalies, logs and investigations.

export function severityTone(sev) {
  const s = String(sev || '').toUpperCase();
  if (s === 'CRITICAL') return 'red';
  if (s === 'WARNING') return 'yellow';
  if (s === 'CLEAR') return 'green';
  return 'dim';
}

export function logTone(sev) {
  const s = String(sev || '').toLowerCase();
  if (['emerg', 'emergency', 'alert', 'crit', 'critical', 'err', 'error', 'fatal'].includes(s)) return 'red';
  if (['warn', 'warning'].includes(s)) return 'yellow';
  if (['notice', 'info'].includes(s)) return 'cyan';
  return 'dim';
}

export function statusTone(status) {
  switch (status) {
    case 'complete':
    case 'available':
    case 'healthy':
    case 'reachable':
      return 'green';
    case 'running':
    case 'queued':
    case 'pending':
    case 'stale':
    case 'partial':
      return 'yellow';
    case 'failed':
    case 'collection_error':
    case 'unreachable':
    case 'unavailable':
    case 'degraded':
      return 'red';
    default:
      return 'dim';
  }
}

export function describeTrigger(inv) {
  if (inv.trigger_type === 'anomaly') return inv.trigger_id ? `anomaly #${inv.trigger_id}` : 'anomaly';
  if (inv.trigger_type === 'alert') return inv.trigger_id ? `alert #${inv.trigger_id}` : 'alert';
  return 'manual';
}

// ---- Plain-language wording for the Fleet overview ----

const WORDS = { cpu: 'CPU', ram: 'RAM', io: 'I/O', ip: 'IP', tcp: 'TCP', udp: 'UDP', http: 'HTTP', dns: 'DNS', oom: 'OOM', vm: 'VM', ssh: 'SSH', tls: 'TLS', gpu: 'GPU', swap: 'swap' };

// "high_cpu_utilization" -> "High CPU utilization"
export function humanizeName(name) {
  const words = String(name || '').replace(/[_.-]+/g, ' ').trim().split(/\s+/).filter(Boolean);
  if (!words.length) return '';
  const text = words.map((word) => WORDS[word.toLowerCase()] || word.toLowerCase()).join(' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const CONTEXT_NAMES = { 'system.cpu': 'CPU', 'system.load': 'system load', 'system.ram': 'memory', 'system.io': 'disk activity', 'system.net': 'network', 'system.swap': 'swap' };

// What happened, in a sentence. Alerts keep their rule name; anomalies list what looked unusual.
export function eventHeadline(event) {
  if (event.event_type === 'alert') return humanizeName(event.alert_name || event.chart) || 'Alert';
  const parts = (event.contexts || []).map((context) => CONTEXT_NAMES[context] || humanizeName(context.replace(/^system\./, '')));
  return parts.length ? `Unusual ${parts.join(' and ')}` : 'Unusual activity';
}

// The label and colour for an event. CLEAR means the problem went away, so it is not shown as a warning.
export function eventStatus(event) {
  if (event.event_type !== 'alert') return { label: 'Anomaly', tone: 'anomaly', hint: 'Behaviour that differs from this host’s normal' };
  const severity = String(event.severity || '').toUpperCase();
  if (severity === 'CRITICAL') return { label: 'Critical', tone: 'critical', hint: 'Needs action now' };
  if (severity === 'CLEAR') return { label: 'Recovered', tone: 'good', hint: 'The problem is over' };
  return { label: 'Warning', tone: 'warning', hint: 'Needs a look soon' };
}

// "93.2 %" from the reading the alert carried.
export function eventReading(event) {
  if (event.value == null || Number.isNaN(Number(event.value))) return '';
  const value = Math.round(Number(event.value) * 10) / 10;
  return `${value}${event.units === '%' || !event.units ? '%' : ` ${event.units}`}`;
}

export const REACHABILITY = {
  unreachable: { label: 'Unreachable', tone: 'critical', hint: 'No data has arrived from this host for too long' },
  stale: { label: 'Stale', tone: 'warning', hint: 'Its latest data is older than expected' },
  reachable: { label: 'Reachable', tone: 'good', hint: 'Reporting normally' },
};

export function hostStatus(reachability) {
  return REACHABILITY[reachability] || { label: 'Unknown', tone: 'neutral', hint: 'Status not reported' };
}

// How an investigation began, as a phrase.
export function triggerPhrase(inv) {
  if (inv.trigger_type === 'anomaly') return inv.trigger_id ? `Triggered by anomaly #${inv.trigger_id}` : 'Triggered by an anomaly';
  if (inv.trigger_type === 'alert') return inv.trigger_id ? `Triggered by alert #${inv.trigger_id}` : 'Triggered by an alert';
  return 'Started manually';
}

const INVESTIGATION = {
  complete: { label: 'Complete', tone: 'good', verb: 'Finished', at: 'completed_at' },
  failed: { label: 'Failed', tone: 'critical', verb: 'Failed', at: 'completed_at' },
  running: { label: 'Running', tone: 'warning', verb: 'Started', at: 'started_at' },
  queued: { label: 'Queued', tone: 'warning', verb: 'Queued', at: 'queued_at' },
};

export function investigationStatus(inv) {
  const known = INVESTIGATION[String(inv.status || '').toLowerCase()];
  const base = known || { label: humanizeName(inv.status) || 'Unknown', tone: 'neutral', verb: 'Updated', at: 'queued_at' };
  return { label: base.label, tone: base.tone, verb: base.verb, when: inv[base.at] || inv.completed_at || inv.started_at || inv.queued_at };
}
