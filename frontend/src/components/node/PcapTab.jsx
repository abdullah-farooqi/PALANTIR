import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { useDebounced } from '../../hooks/useDebounced';
import { useHashRoute } from '../../hooks/useHashRoute';
import { describeTrigger } from '../../lib/events';
import { formatDateTime } from '../../lib/format';
import { evidenceHash, filterInvestigations, parseEvidenceRoute } from '../../lib/analysis';
import { Badge, Box, Empty, ErrorLine, Spinner } from '../ui/ui';
import EvidencePipeline from '../evidence/EvidencePipeline';

function InvestigationList({ refreshMs, onOpenInvestigations }) {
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

  return (
    <div className="flex flex-col gap-4">
      <section className="bg-[#14171B] border border-[#262B32] p-4 rounded-[4px] flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="font-mono text-xs text-[#8B93A0]">Network Evidence</div>
          <h1 className="font-mono font-bold text-sm text-[#E8EAED] mt-1">Pick an investigation to walk its capture pipeline</h1>
          <p className="text-xs text-[#8B93A0] mt-2 mb-0">Trigger → capture on host → transfer to master → parse → rebuild → threat intelligence → score. Each stage has its own screen.</p>
        </div>
        {onOpenInvestigations && <button type="button" className="btn sm" onClick={onOpenInvestigations} style={{ minHeight: 40 }}>Open Investigations</button>}
      </section>

      <Box title="Investigations" right={<span className="font-mono text-xs text-[#8B93A0]">{shown.length} RECORDS</span>}>
        <div className="flex flex-wrap items-center gap-4 mb-3">
          <input
            type="search"
            aria-label="Find an investigation by number or host"
            placeholder="Find by number or host"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-72 max-w-full h-9 px-3 bg-[#0A0B0D] border border-[#262B32] rounded text-xs font-mono text-[#E8EAED] focus:border-[#C6FF00] focus:outline-none"
          />
          <label className="flex items-center gap-2 text-xs text-[#8B93A0] cursor-pointer">
            <input type="checkbox" checked={includeEmpty} onChange={(e) => setIncludeEmpty(e.target.checked)} style={{ accentColor: '#C6FF00' }} />
            Include investigations without captures{search.trim() ? ' (search always includes them)' : ''}
          </label>
        </div>
        {state.error && <ErrorLine>{state.error}</ErrorLine>}
        {state.loading && !state.data ? (
          <Empty><Spinner /> loading investigations…</Empty>
        ) : shown.length === 0 ? (
          <Empty>{search.trim() || investigations.length ? 'No investigation matches your search.' : 'No investigation has a capture yet. Take a snapshot from an investigation.'}</Empty>
        ) : (
          <ul className="grid gap-2 m-0 p-0 list-none" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(240px, 1fr))' }}>
            {shown.map((item) => (
              <li key={item.id}>
                <a
                  href={evidenceHash({ inv: item.id })}
                  className="block rounded border px-3 py-2.5 no-underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#C6FF00] hover:border-[#4c6b20]"
                  style={{ background: '#0A0B0D', borderColor: '#262B32', color: '#E8EAED' }}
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
                </a>
              </li>
            ))}
          </ul>
        )}
      </Box>
    </div>
  );
}

export default function PcapTab({ onOpenInvestigations, refreshMs, onPivot }) {
  const [hash, setHash] = useHashRoute();
  const route = parseEvidenceRoute(hash) || { inv: null, evidence: null, stage: null };
  // Search by number is an exact match, so a shared link opens any investigation, with or without captures.
  const state = usePolling(() => api.searchInvestigations({ q: String(route.inv), limit: 5 }), [route.inv], refreshMs, Boolean(route.inv));
  const investigation = state.data?.items?.find((item) => item.id === route.inv) || null;

  if (!route.inv) return <InvestigationList refreshMs={refreshMs} onOpenInvestigations={onOpenInvestigations} />;
  if (state.error) return <ErrorLine>{state.error}</ErrorLine>;
  if (!investigation) {
    return state.data
      ? <Empty>Investigation #{route.inv} was not found. <a href="#/evidence" style={{ color: '#C6FF00' }}>Back to the list</a></Empty>
      : <Empty><Spinner /> Loading investigation #{route.inv}…</Empty>;
  }
  return <EvidencePipeline key={investigation.id} investigation={investigation} route={route} navigate={(next) => setHash(evidenceHash(next))} refreshMs={refreshMs} onPivot={onPivot} />;
}
