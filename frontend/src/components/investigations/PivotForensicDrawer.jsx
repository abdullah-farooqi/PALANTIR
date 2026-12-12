import { useEffect, useState } from 'react';
import {
  Activity, AlertTriangle, ArrowLeft, Check, Copy, ExternalLink,
  Eye, FileText, Filter, Globe, Hash, Layers, Lock, Network,
  RefreshCw, Shield, ShieldAlert, Terminal, X,
} from 'lucide-react';
import { api } from '../../api';
import { useDialog } from '../../hooks/useDialog';
import { clickable } from '../../lib/a11y';

export default function PivotForensicDrawer({
  isOpen,
  onClose,
  initialQuery = '',
  initialType = '',
  onFilterAllViews,
  onToast,
}) {
  const [history, setHistory] = useState([]);
  const [current, setCurrent] = useState({ query: '', type: '' });
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState(null);
  const [copiedType, setCopiedType] = useState(null);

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
    setData(null);
    try {
      const res = await api.getPivotForensics(q, type);
      setData(res);
    } catch (err) {
      onToast?.(err.message || 'Failed to fetch pivot forensics', true);
    } finally {
      setLoading(false);
    }
  }

  function handleDrillDown(nextQuery, nextType) {
    if (!nextQuery || nextQuery === current.query) return;
    setHistory((prev) => [...prev, current]);
    const nextItem = { query: nextQuery, type: nextType };
    setCurrent(nextItem);
    fetchPivot(nextItem.query, nextItem.type);
  }

  function handleBack() {
    if (history.length === 0) return;
    const prev = history[history.length - 1];
    setHistory((h) => h.slice(0, -1));
    setCurrent(prev);
    fetchPivot(prev.query, prev.type);
  }

  function copyText(text, label) {
    navigator.clipboard.writeText(text);
    setCopiedType(label);
    setTimeout(() => setCopiedType(null), 1500);
    onToast?.(`Copied ${label} to clipboard`);
  }

  const dialogRef = useDialog(isOpen, onClose);

  if (!isOpen) return null;

  const defanged = data?.defanged || current.query;
  const original = data?.query || current.query;
  const threatLevel = data?.threat_level || 'UNKNOWN';
  const isCritical = threatLevel === 'CRITICAL';
  const isSuspicious = threatLevel === 'WARNING';

  return (
    <>
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-[#1E1E1E]/70 backdrop-blur-[2px] z-40 transition-opacity"
        onClick={onClose}
      />

      {/* Slide-over Drawer (540px wide) */}
      <aside
        className="fixed top-12 right-0 bottom-0 w-[540px] max-w-[95vw] bg-[#212121] border-l border-[#3C3C3C] shadow-2xl z-50 flex flex-col justify-between overflow-hidden animate-in slide-in-from-right duration-200 select-none text-[#FFFFFF]"
        ref={dialogRef}
        aria-label="Indicator pivot"
        role="dialog"
        aria-modal="true"
      >
        {/* Header & Traversal Breadcrumbs */}
        <div className="flex flex-col border-b border-[#3C3C3C] bg-[#2B2B2B]">
          {/* Breadcrumb Traversal Bar */}
          <div className="h-10 px-4 flex items-center justify-between border-b border-[#3C3C3C]/60 bg-[#1E1E1E] font-mono text-xs">
            <div className="flex items-center gap-2 text-[#B5B5B5]">
              {history.length > 0 && (
                <button
                  type="button"
                  onClick={handleBack}
                  className="flex items-center gap-1 text-[#FFFFFF] hover:text-[#2196F3] px-1.5 py-0.5 rounded bg-[#212121] border border-[#3C3C3C]"
                >
                  <ArrowLeft size={12} />
                  <span>Back</span>
                </button>
              )}
              <span className="text-[#2196F3] font-semibold truncate max-w-[140px]">
                {data?.type || current.type || 'Entity'} ({defanged})
              </span>
            </div>
            <div className="flex items-center gap-2 text-[11px]">
              <span className="text-[#B5B5B5] ">DEPTH: {history.length + 1}</span>
              <span className="text-[#3C3C3C]" aria-hidden="true">•</span>
              <span className="text-[#2196F3] font-mono">Pivot forensics</span>
            </div>
          </div>

          {/* Title & Dismiss */}
          <div className="p-4 flex flex-col gap-3">
            <div className="flex items-start justify-between gap-3">
              <div className="flex flex-col">
                <div className="flex items-center gap-2 mb-1">
                  <span className="text-[11px] font-mono font-semibold px-1.5 py-0.5 bg-[#212121] text-[#B5B5B5] rounded border border-[#3C3C3C]">
                    {data?.type || current.type || 'Indicator'}
                  </span>
                  <span
                    className={`text-[11px] font-mono font-semibold uppercase px-1.5 py-0.5 rounded border flex items-center gap-1 ${
                      isCritical
                        ? 'bg-[#FF5252]/15 text-[#FF5252] border-[#FF5252]/40'
                        : isSuspicious
                        ? 'bg-[#FB8C00]/15 text-[#FB8C00] border-[#FB8C00]/40'
                        : 'bg-[#212121] text-[#B5B5B5] border-[#3C3C3C]'
                    }`}
                  >
                    <ShieldAlert size={12} />
                    {threatLevel}
                  </span>
                </div>
                <h2 className="font-mono text-xl font-bold text-[#2196F3] select-all">
                  {defanged}
                </h2>
              </div>
              <button
                type="button"
                onClick={onClose}
                className="w-7 h-7 rounded bg-[#212121] border border-[#3C3C3C] text-[#B5B5B5] hover:text-[#FFFFFF] hover:bg-[#3C3C3C] flex items-center justify-center transition-colors"
                title="Close drawer (Esc)"
              >
                <X size={16} />
              </button>
            </div>

            {/* Quick Action Toolbar */}
            <div className="grid grid-cols-3 gap-2 pt-1 font-mono text-xs">
              <button
                type="button"
                onClick={() => copyText(defanged, 'defanged')}
                className="h-8 px-2 rounded bg-[#212121] border border-[#3C3C3C] hover:border-[#B5B5B5] text-[#FFFFFF] flex items-center justify-center gap-1.5 transition-colors"
              >
                {copiedType === 'defanged' ? <Check size={13} className="text-[#2196F3]" /> : <Copy size={13} />}
                <span>{copiedType === 'defanged' ? 'Copied!' : 'Copy defanged'}</span>
              </button>
              <button
                type="button"
                onClick={() => copyText(original, 'original')}
                className="h-8 px-2 rounded bg-[#212121] border border-[#3C3C3C] hover:border-[#B5B5B5] text-[#FFFFFF] flex items-center justify-center gap-1.5 transition-colors"
              >
                {copiedType === 'original' ? <Check size={13} className="text-[#2196F3]" /> : <Copy size={13} />}
                <span>{copiedType === 'original' ? 'Copied!' : 'Copy original'}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  onFilterAllViews?.(original);
                  onToast?.(`Filtered all views for ${defanged}`);
                }}
                className="h-8 px-2 rounded bg-[#2196F3] hover:bg-[#42A5F5] text-[#1E1E1E] font-bold flex items-center justify-center gap-1.5 transition-colors"
              >
                <Filter size={13} />
                <span>Filter all views</span>
              </button>
            </div>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-4 font-mono text-xs">
          {loading ? (
            <div className="flex items-center justify-center py-12 text-[#B5B5B5]">
              <RefreshCw size={18} className="animate-spin mr-2 text-[#2196F3]" />
              Correlating stored PCAP results…
            </div>
          ) : (
            <>
              {/* Entity Summary & Metadata Strip */}
              <div className="bg-[#1E1E1E] border border-[#3C3C3C] rounded p-3 space-y-2.5">
                <div className="flex items-center justify-between border-b border-[#3C3C3C]/60 pb-2">
                  <span className="text-[#B5B5B5] font-sans font-semibold text-[11px]">
                    Classification
                  </span>
                  <span className="text-[#FFFFFF] font-semibold text-right">
                    {data?.classification || '—'}
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-2 border-b border-[#3C3C3C]/60 pb-2 text-[11px]">
                  <div>
                    <span className="text-[#B5B5B5] block text-[11px]">First seen (utc)</span>
                    <span className="text-[#FFFFFF]">{data?.first_seen ? data.first_seen.slice(11, 19) : '—'}</span>
                  </div>
                  <div>
                    <span className="text-[#B5B5B5] block text-[11px]">Last seen (utc)</span>
                    <span className="text-[#FFFFFF]">{data?.last_seen ? data.last_seen.slice(11, 19) : '—'}</span>
                  </div>
                </div>
                <div className="flex items-center justify-between border-b border-[#3C3C3C]/60 pb-2">
                  <span className="text-[#B5B5B5] font-sans font-semibold text-[11px]">
                    Threat Level
                  </span>
                  <div className="flex items-center gap-1.5">
                    <span className={`px-1.5 py-0.5 rounded text-[11px] font-bold ${isCritical ? 'bg-[#FF5252]/20 text-[#FF5252]' : 'bg-[#FB8C00]/20 text-[#FB8C00]'}`}>
                      {threatLevel}
                    </span>
                  </div>
                </div>
              </div>

              {/* SECTION A: CORRELATED FLOWS */}
              <div className="bg-[#2B2B2B] border border-[#3C3C3C] rounded overflow-hidden">
                <div className="h-8 px-3 bg-[#212121] border-b border-[#3C3C3C] flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Network size={14} className="text-[#2196F3]" />
                    <span className="font-sans font-semibold text-xs ">
                      Correlated Flows
                    </span>
                  </div>
                  <span className="px-1.5 py-0.5 rounded bg-[#1E1E1E] text-[#2196F3] border border-[#2196F3]/40 text-[11px]">
                    {data?.flows?.length || 0} total
                  </span>
                </div>
                <div className="divide-y divide-[#3C3C3C]/50 bg-[#212121]">
                  {data?.flows?.length === 0 ? (
                    <div className="p-3 text-center text-[#B5B5B5]">No direct flows recorded.</div>
                  ) : (
                    data?.flows?.map((flow, i) => (
                      <div
                        key={flow.id || i}
                        className="p-2.5 flex flex-col gap-1 hover:bg-[#2B2B2B] cursor-pointer transition-colors"
                        {...clickable(() => {
                          const nextIp = flow.dst?.split(':')[0] || flow.src?.split(':')[0];
                          if (nextIp && nextIp !== current.query) handleDrillDown(nextIp, 'IPv4');
                        })}
                      >
                        <div className="flex items-center justify-between text-[#B5B5B5]">
                          <span className="text-[#FFFFFF] font-semibold">
                            {flow.timestamp} · Flow #{flow.id}
                          </span>
                          <span className="text-[11px] font-bold px-1.5 py-0.5 rounded bg-[#3C3C3C] text-[#B5B5B5] ">
                            {flow.protocol}
                          </span>
                        </div>
                        <div className="text-[#FFFFFF] truncate">
                          <span className="text-[#B5B5B5]">{flow.src}</span> → <span className="text-[#2196F3] font-bold">{flow.dst}</span>
                        </div>
                        <div className="flex items-center justify-between text-[11px] text-[#B5B5B5]">
                          <span>Volume: {flow.volume}</span>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* SECTION B: CORRELATED SESSIONS */}
              {data?.sessions && data.sessions.length > 0 && (
                <div className="bg-[#2B2B2B] border border-[#3C3C3C] rounded overflow-hidden">
                  <div className="h-8 px-3 bg-[#212121] border-b border-[#3C3C3C] flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Layers size={14} className="text-[#2196F3]" />
                      <span className="font-sans font-semibold text-xs ">
                        Reassembled TCP Sessions
                      </span>
                    </div>
                    <span className="px-1.5 py-0.5 rounded bg-[#1E1E1E] text-[#B5B5B5] text-[11px]">
                      {data.sessions.length}
                    </span>
                  </div>
                  <div className="p-2 space-y-1.5">
                    {data.sessions.map((s, idx) => (
                      <div key={idx} className="p-2 bg-[#1E1E1E] rounded border border-[#3C3C3C]/60 flex items-center justify-between">
                        <div>
                          <div className="text-[#FFFFFF] font-medium">Session #{s.session_id} · {s.state}</div>
                          <div className="text-[#B5B5B5] text-[11px]">Reassembled: {s.reassembled_bytes || 0} bytes</div>
                        </div>
                        <span className="text-[#2196F3] font-bold text-[11px]">{s.confidence || '—'}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* SECTION C: CORRELATED CVE MATCHES */}
              {data?.cves && data.cves.length > 0 && (
                <div className="bg-[#2B2B2B] border border-[#3C3C3C] rounded overflow-hidden">
                  <div className="h-8 px-3 bg-[#212121] border-b border-[#3C3C3C] flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Shield size={14} className="text-[#FF5252]" />
                      <span className="font-sans font-semibold text-xs ">
                        Matched CVE Vulnerabilities
                      </span>
                    </div>
                    <span className="px-1.5 py-0.5 rounded bg-[#FF5252]/20 text-[#FF5252] text-[11px]">
                      {data.cves.length}
                    </span>
                  </div>
                  <div className="p-2 space-y-1.5">
                    {data.cves.map((cve, idx) => (
                      <div
                        key={idx}
                        className="p-2 bg-[#1E1E1E] rounded border border-[#3C3C3C]/60 flex items-center justify-between cursor-pointer hover:border-[#2196F3]"
                        {...clickable(() => handleDrillDown(cve.cve_id, 'CVE'))}
                      >
                        <div>
                          <div className="text-[#2196F3] font-bold">{cve.cve_id}</div>
                          <div className="text-[#B5B5B5] text-[11px] truncate max-w-[280px]">
                            {cve.description || 'No description recorded'}
                          </div>
                        </div>
                        <span className="text-[#FF5252] font-bold text-xs">CVSS {cve.cvss_score ?? '—'}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* SECTION D: COMMUNICATING FLEET NODES */}
              {data?.nodes && data.nodes.length > 0 && (
                <div className="bg-[#2B2B2B] border border-[#3C3C3C] rounded overflow-hidden">
                  <div className="h-8 px-3 bg-[#212121] border-b border-[#3C3C3C] flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Terminal size={14} className="text-[#2196F3]" />
                      <span className="font-sans font-semibold text-xs ">
                        Hosts With Matching Captures
                      </span>
                    </div>
                    <span className="px-1.5 py-0.5 rounded bg-[#1E1E1E] text-[#B5B5B5] text-[11px]">
                      {data.nodes.length}
                    </span>
                  </div>
                  <div className="p-2 flex flex-wrap gap-1.5">
                    {data.nodes.map((n) => (
                      <span
                        key={n.id}
                        className="px-2 py-1 bg-[#1E1E1E] border border-[#3C3C3C] rounded text-xs text-[#FFFFFF] hover:text-[#2196F3] hover:border-[#2196F3] cursor-pointer flex items-center gap-1.5"
                        {...clickable(() => handleDrillDown(n.hostname, 'Host'))}
                      >
                        <span className="w-1.5 h-1.5 rounded-full bg-[#2196F3]" />
                        {n.hostname}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>

      </aside>
    </>
  );
}
