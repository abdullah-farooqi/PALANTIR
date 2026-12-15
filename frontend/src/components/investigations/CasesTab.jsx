import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { caseLabel, caseTone, filterByCase } from '../../lib/cases';
import { statusTone, describeTrigger } from '../../lib/events';
import { formatDateTime } from '../../lib/format';
import { Badge, Box, Chips, DataTable, Empty, ErrorLine, Spinner } from '../ui/ui';
import CaseBlock from './CaseBlock';

const WRAP = { overflowWrap: 'anywhere' };

// Case work on its own page: every investigation with its status, owner and tags, and the notes of the one picked.
export default function CasesTab({ refreshMs, focusId, onToast, onOpenInvestigation }) {
  const [filter, setFilter] = useState('open');
  const [selected, setSelected] = useState(null);
  const state = usePolling(() => api.searchInvestigations({ limit: 200 }), [], refreshMs, true);
  const loaded = state.data ? state.data.items : [];
  const items = filterByCase(loaded, filter);
  useEffect(() => { if (focusId) setSelected(focusId); }, [focusId]);
  useEffect(() => { if (!selected && items.length > 0) setSelected(items[0].id); }, [items, selected]);
  const current = loaded.find((i) => i.id === selected) || null; // stays shown when saving moves it out of this list

  const cols = [
    { key: 'id', label: 'ID', num: true, render: (r) => <strong style={{ fontFamily: 'JetBrains Mono, monospace' }}>#{r.id}</strong> },
    { key: 'host', label: 'Host', value: (r) => r.node_hostname || '', render: (r) => <span style={WRAP}>{r.node_hostname || `Node #${r.node_id}`}</span> },
    { key: 'case_status', label: 'Case', render: (r) => <Badge tone={caseTone(r.case_status)}>{caseLabel(r.case_status)}</Badge> },
    { key: 'assignee', label: 'Assignee', value: (r) => r.assignee || '', render: (r) => <span style={WRAP}>{r.assignee || '—'}</span> },
    { key: 'tags', label: 'Tags', value: (r) => (r.tags || []).join(', '), render: (r) => <span style={WRAP}>{(r.tags || []).join(', ') || '—'}</span> },
    { key: 'status', label: 'Investigation', render: (r) => <Badge tone={statusTone(r.status)}>{r.status}</Badge> },
  ];

  return (
    <div className="two-col investigation-layout" style={{ alignItems: 'start' }}>
      <Box
        title="Cases"
        hot
        controls={<Chips value={filter} onChange={setFilter} options={[{ value: 'open', label: 'Open' }, { value: 'closed', label: 'Closed' }, { value: 'all', label: 'All' }]} />}
        right={<span style={{ color: '#B5B5B5', fontSize: 12 }}>{items.length} shown of {loaded.length}</span>}
      >
        {state.error && <ErrorLine>{state.error}</ErrorLine>}
        {state.loading && !state.data ? <Empty><Spinner /> loading cases…</Empty> : (
          <DataTable columns={cols} rows={items} rowKey={(r) => r.id} onRowClick={(r) => setSelected(r.id)} selectedKey={selected}
            initialSort={{ key: 'id', dir: 'desc' }} empty="No cases here. Every investigation is a case: change the filter to see closed ones." />
        )}
      </Box>
      <Box title={current ? `CASE #${current.id}` : 'CASE DETAILS'} right={current ? <Badge tone={caseTone(current.case_status)}>{caseLabel(current.case_status)}</Badge> : ''}>
        {!current ? <Empty>Select a case to see its owner, tags and notes.</Empty> : (
          <>
            <p style={{ color: '#FFFFFF', fontSize: 12.5, margin: '0 0 10px', ...WRAP }}>
              {current.node_hostname || `Node #${current.node_id}`} · {describeTrigger(current)} · opened {formatDateTime(current.queued_at)}
              {current.summary ? ` · ${current.summary}` : ''}
            </p>
            <CaseBlock key={current.id} inv={current} refreshMs={refreshMs} onChanged={state.refresh} onToast={onToast} />
            <button type="button" className="btn sm" onClick={() => onOpenInvestigation(current.id)}>Open investigation #{current.id}</button>
          </>
        )}
      </Box>
    </div>
  );
}
