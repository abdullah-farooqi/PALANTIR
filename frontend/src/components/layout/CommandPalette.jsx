import { useEffect, useRef, useState } from 'react';
import { useDialog } from '../../hooks/useDialog';
import {
  Activity, AlertTriangle, ArrowRight, CornerDownLeft, FileDown,
  LayoutDashboard, Logs, Plus, Search, Server, Settings2, ShieldCheck,
  Sparkles, X,
} from 'lucide-react';

export default function CommandPalette({
  isOpen,
  onClose,
  nodes = [],
  onSelectNode,
  onChangeView,
  onAddNode,
  onTriggerIngest,
  onExportAlerts,
}) {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef(null);

  useEffect(() => {
    if (isOpen) {
      setQuery('');
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [isOpen]);

  const dialogRef = useDialog(isOpen, onClose);

  if (!isOpen) return null;

  const q = query.toLowerCase().trim();

  // Navigation commands
  const navCommands = [
    { id: 'nav-fleet-overview', label: 'Go to Fleet Overview', group: 'Navigation', icon: LayoutDashboard, action: () => { onChangeView('fleet-overview'); onClose(); } },
    { id: 'nav-hosts', label: 'Go to Hosts Fleet Grid / Table', group: 'Navigation', icon: Server, action: () => { onChangeView('fleet'); onClose(); } },
    { id: 'nav-alerts', label: 'Go to Alerts & Events Triage', group: 'Navigation', icon: AlertTriangle, action: () => { onChangeView('events'); onClose(); } },
    { id: 'nav-logs', label: 'Go to Live Fleet Logs', group: 'Navigation', icon: Logs, action: () => { onChangeView('logs'); onClose(); } },
    { id: 'nav-investigations', label: 'Go to Security Investigations', group: 'Navigation', icon: ShieldCheck, action: () => { onChangeView('investigations'); onClose(); } },
    { id: 'nav-cases', label: 'Go to Cases (status, owner, notes)', group: 'Navigation', icon: ClipboardList, action: () => { onChangeView('cases'); onClose(); } },
    { id: 'nav-pcap', label: 'Go to Network Evidence & PCAP', group: 'Navigation', icon: Activity, action: () => { onChangeView('pcap'); onClose(); } },
    { id: 'nav-copilot', label: 'Go to Query Console (rule-based)', group: 'Navigation', icon: Sparkles, action: () => { onChangeView('agent'); onClose(); } },
    { id: 'nav-settings', label: 'Go to System Settings', group: 'Navigation', icon: Settings2, action: () => { onChangeView('settings'); onClose(); } },
  ];

  // Actions commands
  const actionCommands = [
    { id: 'act-add-node', label: 'Register New Host Node', group: 'Actions', icon: Plus, action: () => { onAddNode?.(); onClose(); } },
    { id: 'act-ingest', label: 'Trigger Telemetry Ingest', group: 'Actions', icon: Activity, action: () => { onTriggerIngest?.(); onClose(); } },
    { id: 'act-export', label: 'Export Fleet Alerts (STIX 2.1)', group: 'Actions', icon: FileDown, action: () => { onExportAlerts?.(); onClose(); } },
  ];

  // Node commands
  const nodeCommands = nodes.map((node) => ({
    id: `node-${node.id}`,
    label: `Jump to Host: ${node.hostname}`,
    sub: `${node.collector_url || 'no-collector'} · OS: ${node.os_type || 'not reported'}`,
    group: 'Hosts',
    icon: Server,
    action: () => {
      onSelectNode(node.id);
      onClose();
    },
  }));

  const allItems = [
    ...nodeCommands.filter((c) => !q || c.label.toLowerCase().includes(q) || (c.sub && c.sub.toLowerCase().includes(q))),
    ...navCommands.filter((c) => !q || c.label.toLowerCase().includes(q)),
    ...actionCommands.filter((c) => !q || c.label.toLowerCase().includes(q)),
  ];

  function handleInputKeyDown(e) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((prev) => (allItems.length ? (prev + 1) % allItems.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((prev) => (allItems.length ? (prev - 1 + allItems.length) % allItems.length : 0));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (allItems[selectedIndex]) {
        allItems[selectedIndex].action();
      }
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-20 bg-black/75 backdrop-blur-sm"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="w-full max-w-xl bg-[#212121] border border-[#3C3C3C] rounded-lg shadow-2xl overflow-hidden flex flex-col animate-in fade-in zoom-in-95 duration-100"
        ref={dialogRef}
        aria-label="Command palette"
        role="dialog"
        aria-modal="true"
      >
        <div className="flex items-center px-4 py-3 border-b border-[#3C3C3C] bg-[#2B2B2B]">
          <span className="font-mono text-[#2196F3] font-bold text-sm mr-2">&gt;_</span>
          <Search size={16} className="text-[#B5B5B5] mr-2" />
          <input
            ref={inputRef}
            type="text"
            aria-label="Search commands and hosts"
            className="flex-1 bg-transparent border-none text-[#FFFFFF] font-mono text-sm placeholder:text-[#B5B5B5] focus:outline-none"
            placeholder="Quick command or jump to host... (e.g. web-01, copilot, alerts)"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            onKeyDown={handleInputKeyDown}
          />
          <kbd className="px-1.5 py-0.5 text-[11px] font-mono bg-[#1E1E1E] border border-[#3C3C3C] text-[#B5B5B5] rounded">
            Esc
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {allItems.length === 0 ? (
            <div className="px-4 py-8 text-center text-[#B5B5B5] font-mono text-xs">
              No matching hosts, views, or commands found.
            </div>
          ) : (
            allItems.map((item, idx) => {
              const Icon = item.icon;
              const isSelected = idx === selectedIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={item.action}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  className={`w-full text-left px-3 py-2 rounded flex items-center justify-between text-xs font-sans transition-colors ${
                    isSelected
                      ? 'bg-[#2196F3]/10 text-[#2196F3] border-l-2 border-[#2196F3]'
                      : 'text-[#FFFFFF] hover:bg-[#2B2B2B]'
                  }`}
                >
                  <div className="flex items-center gap-2.5 truncate">
                    <Icon size={15} className={isSelected ? 'text-[#2196F3]' : 'text-[#B5B5B5]'} />
                    <span className="font-medium truncate">{item.label}</span>
                    {item.sub && (
                      <span className="text-[11px] font-mono text-[#B5B5B5] truncate">({item.sub})</span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 text-[#B5B5B5]">
                    <span className="text-[11px] font-mono bg-[#1E1E1E] px-1.5 py-0.5 rounded border border-[#3C3C3C]">
                      {item.group}
                    </span>
                    {isSelected && <CornerDownLeft size={12} className="text-[#2196F3]" />}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="px-4 py-2 bg-[#1E1E1E] border-t border-[#3C3C3C] flex items-center justify-between text-[11px] font-mono text-[#B5B5B5]">
          <div className="flex items-center gap-3">
            <span>↑↓ Navigate</span>
            <span>↵ Select</span>
            <span>Esc Dismiss</span>
          </div>
          <span className="text-[#2196F3]">PALANTIR command palette</span>
        </div>
      </div>
    </div>
  );
}
