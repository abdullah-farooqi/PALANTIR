import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { useDebounced } from '../../hooks/useDebounced';
import { useHashRoute } from '../../hooks/useHashRoute';
import { evidenceHash, filterInvestigations, parseEvidenceRoute, pickInvestigation } from '../../lib/analysis';
import { Empty, ErrorLine, Spinner } from '../ui/ui';
import EvidenceWorkspace from './EvidenceWorkspace';
import InvestigationPicker from './InvestigationPicker';

// Network Evidence: one investigation at a time, split into tabs.
export default function EvidencePage({ onOpenInvestigations, refreshMs, onPivot }) {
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
  // A shared link opens that investigation and tab; choosing one here updates the address, so Back and refresh work.
  const [hash, setHash] = useHashRoute();
  const route = parseEvidenceRoute(hash) || { inv: null, evidence: null, stage: null };
  const [selectedId, setSelectedId] = useState(route.inv);
  useEffect(() => { if (route.inv && route.inv !== selectedId) setSelectedId(route.inv); }, [route.inv]); // eslint-disable-line react-hooks/exhaustive-deps
  const [kept, setKept] = useState(null);
  const listed = investigations.find((item) => item.id === selectedId) || null;
  // A link can name an investigation without captures, or one older than the list: look it up by number.
  const lookup = usePolling(() => api.searchInvestigations({ q: String(selectedId), limit: 5 }), [selectedId], refreshMs, Boolean(route.inv) && !listed);
  const found = listed || (route.inv === selectedId ? lookup.data?.items?.find((item) => item.id === selectedId) : null) || null;
  const choose = (id) => { setSelectedId(id); setHash(evidenceHash({ inv: id })); };
  useEffect(() => { if (found) setKept(found); }, [found]);
  const searching = Boolean(search.trim());
  useEffect(() => {
    // Choose one only when none is open. After that the person's choice stays, even while the list
    // reloads (a stale or empty search result must not switch it or close the picker).
    if (state.loading || selectedId != null) return;
    const next = pickInvestigation(investigations, selectedId);
    if (next !== selectedId) setSelectedId(next);
  }, [investigations, selectedId, state.loading]);
  const selected = found || (selectedId != null && kept?.id === selectedId ? kept : null);

  // Only before anything has been shown: a reload while searching must not replace the open picker.
  if (state.loading && !state.data && !kept) return <Empty><Spinner /> loading investigations…</Empty>;
  return (
    <div className="ev-page">
      {state.error && <ErrorLine>{state.error}</ErrorLine>}
      {selected ? (
        <EvidenceWorkspace
          key={selected.id}
          investigation={selected}
          route={route.inv === selected.id ? route : null}
          onRoute={(next) => setHash(evidenceHash({ inv: selected.id, evidence: next.evidence ?? route.evidence, stage: next.stage }))}
          refreshMs={refreshMs}
          onPivot={onPivot}
          onOpenInvestigations={onOpenInvestigations}
          picker={(
            <InvestigationPicker
              current={selected} items={investigations} shown={shown}
              search={search} onSearch={setSearch} includeEmpty={includeEmpty} onIncludeEmpty={setIncludeEmpty} onSelect={choose}
            />
          )}
        />
      ) : (
        <div className="ev-empty">
          <Empty>{search.trim() ? 'No investigation matches your search.' : 'No investigation has a capture yet. Take a snapshot from an investigation to see its network evidence here.'}</Empty>
          <div className="ev-actions" style={{ justifyContent: 'center', marginTop: 10 }}>
            {searching && <button type="button" className="btn sm" onClick={() => setSearch('')}>Clear search</button>}
            {!includeEmpty && <button type="button" className="btn sm" onClick={() => setIncludeEmpty(true)}>Show investigations without captures</button>}
            {onOpenInvestigations && <button type="button" className="btn sm" onClick={onOpenInvestigations}>Open Investigations</button>}
          </div>
        </div>
      )}
    </div>
  );
}
