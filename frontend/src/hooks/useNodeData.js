import { api } from '../api.js';
import { AGENT, CATEGORIES, seriesParams } from '../lib/metrics.js';
import { usePolling } from './usePolling.js';

const NET_MIN_MS = 30 * 60e3;
const NET_MAX_MS = 2 * 60 * 60e3;

// Inventory sections -> collector category that feeds them.
const SECTION_CATEGORY = { services: 'services', containers: 'containers', vms: 'vms', sockets: 'connections', storage: 'storage' };

/**
 * Which snapshots a view needs. The `connections` category can hold thousands of sockets
 * per snapshot, so we ask /series for just the newest snapshot (limit=1) of the categories on screen.
 */
function plan(view, section) {
  if (view === 'overview') return { agent: ['system', 'storage', 'processes', 'network'], cpu: true, net: true };
  if (view === 'system') return { agent: ['system', 'storage', 'network'], cpu: false, net: false };
  if (view === 'inventory') return { agent: SECTION_CATEGORY[section] ? [SECTION_CATEGORY[section]] : [], cpu: false, net: false };
  return { agent: [], cpu: false, net: false };
}

function newest(nodeId, category, source) {
  return api
    // Let the API apply its configured retention window so stale hosts can still show
    // their most recent stored snapshot with its original collection timestamp.
    .getSeries(nodeId, category, { source, kind: 'full', limit: 1 })
    .then((r) => (r.items && r.items[0]) || null);
}

// Rebuilds the { category: { ...typed, sources:{'palantir-agent':[payload]} } } shape lib/metrics.js reads.
function assemble(agent) {
  const latest = {};
  CATEGORIES.forEach((cat) => {
    const entry = { sources: {} };
    const a = agent[cat];
    if (a) {
      Object.assign(entry, a.metrics || {});
      entry.collected_at = a.collected_at;
      entry.sources[AGENT] = [a.data];
    }
    latest[cat] = entry;
  });
  return latest;
}

/**
 * Everything one node's screens need, fetched in parallel (single failures don't blank the UI):
 *   latest   newest snapshots (see plan())              GET /nodes/{id}/metrics/{cat}/series?limit=1
 *   cpu      CPU history, raw or bucketed by `range`    GET /nodes/{id}/metrics/system/series
 *   net      collector counters -> bandwidth history    GET /nodes/{id}/metrics/network/series
 *   status   category x source freshness                GET /nodes/{id}/collection-status
 *   active   open WARNING/CRITICAL alerts               GET /nodes/{id}/alerts/active
 */
export function useNodeData(nodeId, range, refreshMs, view = 'overview', section = 'services') {
  return usePolling(
    async () => {
      const p = plan(view, section);
      const tasks = [];
      if (['overview', 'settings', 'system'].includes(view)) {
        tasks.push({ name: 'status', run: () => api.getCollectionStatus(nodeId) });
      }
      if (view === 'events') {
        tasks.push({ name: 'active', run: () => api.getActiveAlerts(nodeId) });
      }
      tasks.push(...p.agent.map((c) => ({ name: `agent:${c}`, run: () => newest(nodeId, c, AGENT) })));
      if (p.cpu) {
        tasks.push({
          name: 'cpu',
          // CPU history uses the collector's per-second samples, without mixing in full snapshots.
          run: () => api.getSeries(nodeId, 'system', seriesParams(range, { source: AGENT, kind: 'samples' })),
        });
      }
      if (p.net) {
        const netMs = Math.max(NET_MIN_MS, Math.min(range.ms, NET_MAX_MS));
        tasks.push({
          name: 'net',
          run: () => api.getSeries(nodeId, 'network', { source: AGENT, kind: 'full', limit: 120, since: new Date(Date.now() - netMs).toISOString() }),
        });
      }
      if (view === 'overview') {
        tasks.push({
          name: 'storageSeries',
          run: () => api.getSeries(nodeId, 'storage', { source: AGENT, kind: 'full', limit: 5 }),
        });
      }

      if (tasks.length === 0) {
        return { errors: {}, view, section, latest: assemble({}) };
      }

      const results = await Promise.allSettled(tasks.map((t) => t.run()));
      if (results.length && results.every((r) => r.status === 'rejected')) throw results[0].reason;

      const out = { errors: {}, view, section };
      const agent = {};
      results.forEach((r, i) => {
        const name = tasks[i].name;
        if (r.status === 'rejected') {
          out.errors[name] = r.reason && r.reason.message;
          return;
        }
        if (name.startsWith('agent:')) agent[name.slice(6)] = r.value;
        else out[name] = r.value;
      });
      out.latest = assemble(agent);
      return out;
    },
    [nodeId, range.key, view, view === 'inventory' ? section : ''],
    refreshMs,
    !!nodeId
  );
}

const PART_NAMES = { status: 'collection status', active: 'active alerts', cpu: 'CPU history', net: 'network history', storageSeries: 'disk history' };

/** One line per request that failed while others answered: the charts it fed would otherwise just look empty. */
export function failedParts(errors) {
  return Object.entries(errors || {}).map(([name, message]) => (
    `Could not load ${PART_NAMES[name] || `${name.replace(/^agent:/, '')} readings`}: ${message}`
  ));
}

/** A grid card's CPU sparkline: the last 5 minutes of per-second samples. Its numbers come from GET /fleet/hosts. */
export function fetchCpuHistory(nodeId) {
  const since = new Date(Date.now() - 5 * 60e3).toISOString();
  return api.getSeries(nodeId, 'system', { source: AGENT, kind: 'samples', since, limit: 300 }).then((r) => r.items || []);
}
