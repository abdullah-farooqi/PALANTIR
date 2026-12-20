// All backend calls live here, so components never deal with fetch() directly.
//
// Browser -> /api/v1/*  -> (Vite proxy in dev, Caddy in production) -> FastAPI :8000
// The proxy adds the Bearer token. The browser never holds an API token.
//
// Endpoints used (all documented in BACKEND_UI_SCOPE_AND_LIMITATIONS.md):
//   GET    /nodes                                   node inventory (legacy list)
//   POST   /nodes                                   register node            (admin)
//   DELETE /nodes/{id}                              deactivate node          (admin)
//   POST   /nodes/{id}/approve                      start polling a self-enrolled host (admin)
//   GET    /nodes/{id}/metrics/{category}/series    retention-bounded history (raw or time-bucketed);
//                                                   with limit=1 it doubles as "newest snapshot of one source"
//   GET    /nodes/{id}/collection-status            per category x source freshness
//   GET    /nodes/{id}/alerts | /alerts/active | /anomalies
//   GET    /events                                  fleet alert+anomaly feed (cursor paged)
//   GET    /logs                                    fleet log search (cursor paged)
//   GET    /investigations/search | POST /investigations
//   GET    /fleet/summary  /health/operations       fleet + pipeline health
//   GET    /fleet/hosts                             every grid card's readings, and hosts waiting for approval
import { describeFailure, reportDown, reportUp } from './lib/connection.js';

const BASE = (import.meta.env?.VITE_API_BASE || '') + '/api/v1';

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

function readDetail(body) {
  if (!body) return '';
  const d = body.detail;
  if (typeof d === 'string') return d;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join('; ');
  if (d && typeof d === 'object') return d.message || JSON.stringify(d);
  return '';
}

function qs(params) {
  const sp = new URLSearchParams();
  Object.entries(params || {}).forEach(([k, v]) => {
    if (v === null || v === undefined || v === '') return;
    sp.set(k, String(v));
  });
  const s = sp.toString();
  return s ? `?${s}` : '';
}

async function request(path, options = {}, { base = BASE, signal } = {}) {
  let res;
  try {
    res = await fetch(base + path, {
      headers: { 'Content-Type': 'application/json' },
      signal,
      redirect: 'manual', // the API never redirects; an expired sign-in at the front door does
      ...options,
    });
    if (res.type === 'opaqueredirect') window.location.reload();
  } catch (err) {
    if (err && err.name === 'AbortError') throw err;
    reportDown();
    throw new ApiError(describeFailure(0), 0);
  }

  if (!res.ok) {
    let detail = '';
    let answered = false;
    try {
      detail = readDetail(await res.json());
      answered = true; // JSON with a detail comes from the API itself, so the server is up
    } catch (err) {
      // not JSON: the proxy's own error page when nothing answers, or Caddy's text
    }
    if (answered || res.status < 500) reportUp();
    else reportDown();
    throw new ApiError(describeFailure(res.status, detail), res.status);
  }
  reportUp();
  if (res.status === 204) return null;
  return res.json();
}

export const api = {
  // ---- nodes -------------------------------------------------------------
  listNodes: () => request('/nodes'),
  registerNode: (node) => request('/nodes', { method: 'POST', body: JSON.stringify(node) }),
  deleteNode: (id) => request(`/nodes/${id}`, { method: 'DELETE' }),
  approveNode: (id) => request(`/nodes/${id}/approve`, { method: 'POST' }),
  getCollectionStatus: (id) => request(`/nodes/${id}/collection-status`),
  // What the host's collector can and cannot read right now (samplers, readable sources, sockets, tools).
  getNodeDiagnostics: (id) => request(`/nodes/${id}/diagnostics`),

  // ---- telemetry ---------------------------------------------------------
  // Heavy: newest snapshot + up to 200 recent rows for all 8 categories. Not used for polling.
  // params: since, until (ISO with tz), source, limit (<=1000), cursor, bucket_seconds (10..86400)
  getSeries: (id, category, params) => request(`/nodes/${id}/metrics/${category}/series${qs(params)}`),

  // ---- alerts / anomalies --------------------------------------------------
  getActiveAlerts: (id) => request(`/nodes/${id}/alerts/active`),
  // params: event_type(all|alert|anomaly), node_id, severity, min_score, since, until, limit, cursor
  getEvents: (params) => request(`/events${qs(params)}`),

  // ---- logs ----------------------------------------------------------------
  // params: node_id, q, service, pid, source, severity, since, until, limit, cursor
  getLogs: (params) => request(`/logs${qs(params)}`),

  // ---- investigations -------------------------------------------------------
  // params: node_id, status, trigger_type, since, until, limit, cursor
  searchInvestigations: (params) => request(`/investigations/search${qs(params)}`),
  triggerInvestigation: (nodeId, triggerType = 'manual', triggerId = null) =>
    request('/investigations', {
      method: 'POST',
      body: JSON.stringify({ node_id: nodeId, trigger_type: triggerType, trigger_id: triggerId }),
    }),
  deleteInvestigation: (id) => request(`/investigations/${id}`, { method: 'DELETE' }),
  // body: any of case_status (new|in_progress|closed), assignee (null clears it), tags (list)
  updateInvestigationCase: (id, body) => request(`/investigations/${id}/case`, { method: 'PATCH', body: JSON.stringify(body) }),
  getInvestigationNotes: (id) => request(`/investigations/${id}/comments`),
  addInvestigationNote: (id, body) => request(`/investigations/${id}/comments`, { method: 'POST', body: JSON.stringify({ body }) }),
  getInvestigationPins: (id) => request(`/investigations/${id}/pins`),
  addInvestigationPin: (id, pin) => request(`/investigations/${id}/pins`, { method: 'POST', body: JSON.stringify(pin) }),
  removeInvestigationPin: (id, pinId) => request(`/investigations/${id}/pins/${pinId}`, { method: 'DELETE' }),
  getInvestigationEvidence: (id) => request(`/investigations/${id}/evidence`),
  combineSnapshot: (id, snapshotId) => request(`/investigations/${id}/snapshots/${snapshotId}/combine`, { method: 'POST' }),
  // ---- network evidence by host ---------------------------------------------
  getHostsEvidenceSummary: () => request('/nodes/evidence-summary'),
  getHostEvidence: (nodeId) => request(`/nodes/${nodeId}/evidence`),
  getHostAnalysisRuns: (nodeId) => request(`/nodes/${nodeId}/analysis`),
  captureHostEvidence: (nodeId, historyMinutes) =>
    request(`/nodes/${nodeId}/evidence/capture${qs({ history_minutes: historyMinutes })}`, { method: 'POST' }),
  // One file as the request body, so the browser can report progress. onProgress gets 0..1.
  uploadHostCapture: (nodeId, file, onProgress) => new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${BASE}/nodes/${nodeId}/evidence/upload${qs({ filename: file.name })}`);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress?.(e.loaded / e.total); };
    xhr.onerror = () => { reportDown(); reject(new ApiError(describeFailure(0), 0)); };
    xhr.onload = () => {
      let body = null;
      try { body = JSON.parse(xhr.responseText); } catch (err) { /* the proxy's own error page */ }
      if (xhr.status >= 200 && xhr.status < 300) { reportUp(); resolve(body); return; }
      if (body || xhr.status < 500) reportUp(); else reportDown();
      reject(new ApiError(describeFailure(xhr.status, readDetail(body)), xhr.status));
    };
    xhr.send(file);
  }),
  // Saved filter views of an analysis table. filters: small object of strings, numbers or booleans.
  listViews: (tab) => request(`/views${qs({ tab })}`),
  saveView: (view) => request('/views', { method: 'POST', body: JSON.stringify(view) }),
  deleteView: (id) => request(`/views/${id}`, { method: 'DELETE' }),
  getHostTimeline: (nodeId, { at, investigationId } = {}) =>
    request(`/nodes/${nodeId}/timeline${qs({ at, investigation_id: investigationId })}`),
  retryInvestigationEvidenceTransfer: (id, fileId) =>
    request(`/investigations/${id}/evidence/${encodeURIComponent(fileId)}/retry`, { method: 'POST' }),
  investigationEvidenceDownloadUrl: (id, fileId) =>
    `${BASE}/investigations/${id}/evidence/${encodeURIComponent(fileId)}/download`,
  getNodeCaptureStatus: (id) => request(`/nodes/${id}/capture/status`),
  setNodeCaptureFilter: (id, filter) => request(`/nodes/${id}/capture/filter`, { method: 'PUT', body: JSON.stringify({ filter }) }),
  setNodeCaptureSettings: (id, body) => request(`/nodes/${id}/capture/settings`, { method: 'PUT', body: JSON.stringify(body) }),
  startNodeCapture: (id) => request(`/nodes/${id}/capture/start`, { method: 'POST' }),
  stopNodeCapture: (id) => request(`/nodes/${id}/capture/stop`, { method: 'POST' }),
  getInvestigationAnalysisRuns: (id) => request(`/investigations/${id}/analysis`),
  getInvestigationAnalysisDetail: (id, runId, includeRecords = false) =>
    request(`/investigations/${id}/analysis/${encodeURIComponent(runId)}${qs({ include_records: includeRecords })}`),
  getInvestigationAnalysisCollection: (id, runId, collection, params = {}) =>
    request(`/investigations/${id}/analysis/${encodeURIComponent(runId)}/collections/${encodeURIComponent(collection)}${qs(params)}`),
  getSessionStream: (id, runId, sessionId, maxBytes) =>
    request(`/investigations/${id}/analysis/${encodeURIComponent(runId)}/sessions/${sessionId}/stream${qs({ max_bytes: maxBytes })}`),
  triggerInvestigationAnalysis: (id, evidenceId, force = false) =>
    request(`/investigations/${id}/analysis/trigger${qs({ evidence_id: evidenceId, force })}`, { method: 'POST' }),
  getAnalysisHttp: (id, runId, params = {}) =>
    request(`/investigations/${id}/analysis/${runId}/http${qs(params)}`),
  getAnalysisConnections: (id, runId, params = {}) =>
    request(`/investigations/${id}/analysis/${runId}/connections${qs(params)}`),
  investigationAnalysisArtifactDownloadUrl: (id, runId, artifactId) =>
    `${BASE}/investigations/${id}/analysis/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(artifactId)}/download`,
  getPivotForensics: (query, iocType = null, runId = null, investigationId = null) =>
    request(`/investigations/forensics/pivot${qs({ query, ioc_type: iocType, run_id: runId, investigation_id: investigationId })}`),
  getIocAllowlist: () => request('/investigations/allowlist'),
  addIocAllowlist: (pattern, iocType, description = '') =>
    request('/investigations/allowlist', { method: 'POST', body: JSON.stringify({ pattern, ioc_type: iocType, description }) }),
  deleteIocAllowlist: (id) => request(`/investigations/allowlist/${id}`, { method: 'DELETE' }),
  exportInvestigation: (id, format = 'json') => request(`/investigations/${id}/export${qs({ format })}`),
  exportInvestigationPdf: async (id) => {
    let res;
    try {
      res = await fetch(`${BASE}/investigations/${id}/export${qs({ format: 'pdf' })}`, { headers: { Accept: 'application/pdf' } });
    } catch (err) {
      reportDown();
      throw new ApiError(describeFailure(0), 0);
    }
    if (!res.ok) {
      let detail = '';
      try {
        detail = readDetail(await res.json());
      } catch (err) {
        // non-JSON error body
      }
      throw new ApiError(describeFailure(res.status, detail), res.status);
    }
    return res.blob();
  },
  // ---- copilot --------------------------------------------------------------
  getCopilotPresets: () => request('/copilot/presets'),
  queryCopilot: (prompt, host = null) =>
    request('/copilot/query', { method: 'POST', body: JSON.stringify({ prompt, host }) }),
  // ---- alert rules & export -------------------------------------------------
  getDetectionRules: () => request('/events/rules'),
  acknowledgeEvents: (eventIds) =>
    request('/events/acknowledge', { method: 'POST', body: JSON.stringify({ event_ids: eventIds }) }),
  // filters: node_id, since, until, limit. The reply says `truncated` (STIX: `x_palantir_truncated`) when more matched.
  exportEvents: (format = 'json', filters = {}) => request(`/events/export${qs({ format, ...filters })}`),

  // ---- fleet / health --------------------------------------------------------
  getFleetSummary: () => request('/fleet/summary'),
  getFleetHosts: () => request('/fleet/hosts'),
  getFleetTelemetry: (limit = 10) => request(`/fleet/telemetry${qs({ limit })}`),
  triggerIngest: () => request('/fleet/refresh', { method: 'POST' }),
  getOpsHealth: () => request('/health/operations'),
  // ---- system settings -------------------------------------------------------
  getThresholds: () => request('/settings/thresholds'),
  updateThreshold: (id, data) => request(`/settings/thresholds/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  createThreshold: (data) => request('/settings/thresholds', { method: 'POST', body: JSON.stringify(data) }),
  deleteThreshold: (id) => request(`/settings/thresholds/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  getThresholdMetrics: () => request('/settings/metrics'),
  getCollectionSettings: () => request('/settings/collection'),
  updateCollectionSettings: (data) => request('/settings/collection', { method: 'PUT', body: JSON.stringify(data) }),
  // ---- process / container / vm management ----------------------------------
  // `proc` is the row the operator clicked; its start time and name stop a reused process number being signalled.
  killProcess: (nodeId, proc, signalType = 'SIGTERM', tree = false) =>
    request(`/nodes/${nodeId}/processes/${proc.pid}/kill${qs({
      signal_type: signalType, tree: tree || undefined, expected_start_time: proc.startedAt, expected_process_name: proc.name,
    })}`, { method: 'POST' }),
  stopContainer: (nodeId, containerId, timeoutSeconds = 10) =>
    request(`/nodes/${nodeId}/containers/${encodeURIComponent(containerId)}/stop${qs({ timeout_seconds: timeoutSeconds })}`, { method: 'POST' }),
  startContainer: (nodeId, containerId) =>
    request(`/nodes/${nodeId}/containers/${encodeURIComponent(containerId)}/start`, { method: 'POST' }),
  restartContainer: (nodeId, containerId, timeoutSeconds = 10) =>
    request(`/nodes/${nodeId}/containers/${encodeURIComponent(containerId)}/restart${qs({ timeout_seconds: timeoutSeconds })}`, { method: 'POST' }),
  getContainerLogs: (nodeId, containerId, tail = 200) =>
    request(`/nodes/${nodeId}/containers/${encodeURIComponent(containerId)}/logs${qs({ tail })}`),
  stopVm: (nodeId, vmId, force = false) =>
    request(`/nodes/${nodeId}/vms/${encodeURIComponent(vmId)}/stop${qs({ force })}`, { method: 'POST' }),
  startVm: (nodeId, vmId) =>
    request(`/nodes/${nodeId}/vms/${encodeURIComponent(vmId)}/start`, { method: 'POST' }),
  restartVm: (nodeId, vmId, force = false) =>
    request(`/nodes/${nodeId}/vms/${encodeURIComponent(vmId)}/restart${qs({ force })}`, { method: 'POST' }),
  // Process liveness probe (not under /api/v1, not authenticated).
};

