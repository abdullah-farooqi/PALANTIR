import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { useDebounced } from '../../hooks/useDebounced';
import { describeTrigger } from '../../lib/events';
import { formatDateTime } from '../../lib/format';
import { filterInvestigations, pickInvestigation } from '../../lib/analysis';
import { Badge, Box, Empty, ErrorLine, Spinner } from '../ui/ui';
import NetworkEvidence from '../investigations/NetworkEvidence';

export default function PcapTab({ onOpenInvestigations, refreshMs, onPivot }) {
  const [includeEmpty, setIncludeEmpty] = useState(false);
  const [search, setSearch] = useState('');
  const query = useDebounced(search.trim(), 300);
  // The server searches, so older investigations are found however many newer ones exist.
  const state = usePolling(
    () => api.searchInvestigations({ limit: 500, has_evidence: includeEmpty || query ? undefined : true, q: query || undefined }),
    [includeEmpty, Boolean(query)],
    refreshMs,
    true,
  );
  const investigations = state.data?.items || [];
  const { refresh } = state;
  useEffect(() => { refresh(); }, [query, refresh]);
  const shown = filterInvestigations(investigations, search);
  const [selectedId, setSelectedId] = useState(null);
  useEffect(() => {
    if (state.loading) return;
    const next = pickInvestigation(investigations, selectedId);
    if (next !== selectedId) setSelectedId(next);
  }, [investigations, selectedId, state.loading]);
  const selected = investigations.find((item) => item.id === selectedId) || null;

  return (
    <div className="flex flex-col gap-4">
      <section className="bg-[#14171B] border border-[#262B32] p-4 rounded-[4px] flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="font-mono text-xs text-[#8B93A0] r">Network Evidence</div>
          <h1 className="font-mono font-bold text-sm text-[#E8EAED] mt-1">Captured files linked to investigations</h1>
          <p className="text-xs text-[#8B93A0] mt-2 mb-0">Capture metadata and download status come from the collector and master evidence store.</p>
        </div>
        {onOpenInvestigations && (
          <button type="button" className="btn sm" onClick={onOpenInvestigations} style={{ minHeight: 40 }}>
            Open Investigations
          </button>
        )}
      </section>

      {state.error && <ErrorLine>{state.error}</ErrorLine>}
      {state.loading && !state.data ? (
        <Empty><Spinner /> loading investigations…</Empty>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          <Box className="min-w-0 xl:col-span-3" title="Investigations" right={<span className="font-mono text-xs text-[#8B93A0]">{shown.length} RECORDS</span>}>
            <input
              type="search"
              aria-label="Find an investigation by number or host"
              placeholder="Find by number or host"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full h-9 px-3 mb-2 bg-[#0A0B0D] border border-[#262B32] rounded text-xs font-mono text-[#E8EAED] focus:border-[#C6FF00] focus:outline-none"
            />
            <label className="flex items-center gap-2 text-xs text-[#8B93A0] mb-2 cursor-pointer">
              <input type="checkbox" checked={includeEmpty} onChange={(e) => setIncludeEmpty(e.target.checked)} style={{ accentColor: '#C6FF00' }} />
              Include investigations without captures{search.trim() ? ' (search always includes them)' : ''}
            </label>
            <div className="flex flex-col gap-1.5 max-h-[calc(100vh-250px)] overflow-y-auto">
              {shown.length === 0 && (
                <Empty>{search.trim() || investigations.length ? 'No investigation matches your search.' : 'No investigation has a capture yet. Take a snapshot from an investigation.'}</Empty>
              )}
              {shown.map((item) => {
                const active = selectedId === item.id;
                return (
                  <button
                    type="button"
                    key={item.id}
                    aria-pressed={active}
                    onClick={() => setSelectedId(item.id)}
                    className="text-left rounded border px-3 py-2.5 focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#C6FF00]"
                    style={{ background: active ? '#1B1F24' : '#0A0B0D', borderColor: active ? '#4c6b20' : '#262B32', color: '#E8EAED' }}
                  >
                    <span className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-[#C6FF00]">INV #{item.id}</span>
                      <Badge tone={item.status === 'complete' ? 'green' : item.status === 'failed' ? 'red' : 'yellow'}>{item.status}</Badge>
                    </span>
                    <span className="block mt-1 text-xs">{item.node_hostname || `Node #${item.node_id}`}</span>
                    <span className="block mt-1 font-mono text-[11px] text-[#8B93A0]">{describeTrigger(item)} · {formatDateTime(item.queued_at)}</span>
                    <span className="block mt-1 font-mono text-[11px]" style={{ color: item.evidence_count > 0 ? '#C6FF00' : '#8B93A0' }}>
                      {item.evidence_count > 0 ? `${item.evidence_count} capture file${item.evidence_count === 1 ? '' : 's'}` : 'no capture evidence'}
                    </span>
                  </button>
                );
              })}
            </div>
          </Box>
          <Box className="min-w-0 xl:col-span-9" title={selected ? `Investigation #${selected.id}` : 'NETWORK EVIDENCE'}>
            {selected ? <NetworkEvidence key={selected.id} investigation={selected} refreshMs={refreshMs} showAnalysis onPivot={onPivot} /> : <Empty>Select an investigation to view network evidence.</Empty>}
          </Box>
        </div>
      )}
    </div>
  );
}
