import { useEffect, useState } from 'react';
import { Check, Filter, Layers, Search, Shield, Sliders, X } from 'lucide-react';
import { api } from '../../api';
import { useDialog } from '../../hooks/useDialog';

export default function RuleMatrixModal({ isOpen, onClose, onToast }) {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');

  useEffect(() => {
    if (isOpen) {
      loadRules();
    }
  }, [isOpen]);

  async function loadRules() {
    setLoading(true);
    try {
      const res = await api.getDetectionRules();
      setRules(res.rules || []);
    } catch (err) {
      onToast?.(err.message || 'Failed to load detection rules', true);
    } finally {
      setLoading(false);
    }
  }

  const dialogRef = useDialog(isOpen, onClose);

  if (!isOpen) return null;

  const filteredRules = rules.filter((r) => {
    const matchesQ =
      !query ||
      r.name.toLowerCase().includes(query.toLowerCase()) ||
      r.condition.toLowerCase().includes(query.toLowerCase()) ||
      r.chart.toLowerCase().includes(query.toLowerCase());
    const matchesCat = categoryFilter === 'all' || r.category === categoryFilter;
    return matchesQ && matchesCat;
  });

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#1E1E1E]/85 backdrop-blur-[2px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="w-full max-w-4xl bg-[#212121] border border-[#3C3C3C] rounded-lg shadow-2xl overflow-hidden flex flex-col max-h-[85vh] font-sans"
        ref={dialogRef}
        aria-label="Detection rules"
        role="dialog"
        aria-modal="true"
      >
        {/* Header */}
        <div className="h-12 px-6 bg-[#2B2B2B] border-b border-[#3C3C3C] flex items-center justify-between select-none">
          <div className="flex items-center space-x-2.5">
            <div className="w-6 h-6 rounded bg-[#3C3C3C] flex items-center justify-center text-[#2196F3]">
              <Sliders size={15} />
            </div>
            <h2 className="text-[#FFFFFF] font-semibold text-sm ">
              What PALANTIR checks{loading ? '' : ` (${rules.length})`}
            </h2>
          </div>
          <button
            onClick={onClose}
            aria-label="Close"
            className="text-[#B5B5B5] hover:text-[#FFFFFF] hover:bg-[#3C3C3C] p-1 rounded transition-colors"
          >
            <X size={16} />
          </button>
        </div>

        {/* Filter bar */}
        <div className="p-4 bg-[#2B2B2B]/50 border-b border-[#3C3C3C] flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="relative flex-1 max-w-md">
            <Search size={14} className="absolute left-3 top-2.5 text-[#B5B5B5]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search rules (e.g. memory, CVE-2021)"
              aria-label="Search rules"
              className="w-full h-8 pl-8 pr-3 bg-[#1E1E1E] border border-[#3C3C3C] rounded text-[#FFFFFF] font-mono text-xs focus:border-[#2196F3] focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-1 font-mono text-xs">
            {['all', ...new Set(rules.map((r) => r.category))].map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`h-7 px-2.5 rounded transition-colors uppercase text-[11px] font-semibold ${
                  categoryFilter === cat
                    ? 'bg-[#2196F3] text-[#1E1E1E]'
                    : 'bg-[#212121] border border-[#3C3C3C] text-[#B5B5B5] hover:text-[#FFFFFF]'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
        </div>

        {/* Rules Table */}
        <div className="flex-1 overflow-auto p-4" tabIndex={0}>
          <div className="bg-[#1E1E1E] border border-[#3C3C3C] rounded overflow-hidden">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="h-8 bg-[#2B2B2B] border-b border-[#3C3C3C] text-[#B5B5B5] font-mono text-[11px]">
                  <th className="px-3 py-1">Rule Name</th>
                  <th className="px-3 py-1">Category</th>
                  <th className="px-3 py-1">Metric / Chart</th>
                  <th className="px-3 py-1">Severity</th>
                  <th className="px-3 py-1">Condition Threshold</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#3C3C3C]/60 font-mono text-xs text-[#FFFFFF]">
                {loading ? (
                  <tr>
                    <td colSpan={5} className="text-center py-8 text-[#B5B5B5]">
                      Loading detection rule matrix…
                    </td>
                  </tr>
                ) : filteredRules.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-center py-8 text-[#B5B5B5]">
                      No rules matched the filter criteria.
                    </td>
                  </tr>
                ) : (
                  filteredRules.map((r) => {
                    const isCrit = r.severity === 'CRITICAL';
                    return (
                      <tr key={r.id} className="h-9 hover:bg-[#2B2B2B] transition-colors">
                        <td className="px-3 py-1.5 font-semibold text-[#FFFFFF]">
                          <div>{r.name}</div>
                          <div className="text-[11px] text-[#B5B5B5] font-sans font-normal max-w-xs">
                            {r.description}
                          </div>
                        </td>
                        <td className="px-3 py-1.5 text-[11px] text-[#B5B5B5]">{r.category}</td>
                        <td className="px-3 py-1.5 text-[#2196F3]">{r.chart}</td>
                        <td className="px-3 py-1.5">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[11px] font-bold ${
                              isCrit ? 'bg-[#FF5252]/20 text-[#FF8A80]' : 'bg-[#FB8C00]/20 text-[#FB8C00]'
                            }`}
                          >
                            {r.severity}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-[#FFFFFF] font-bold">{r.condition}</td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Footer */}
        <div className="h-12 px-6 bg-[#2B2B2B] border-t border-[#3C3C3C] flex items-center justify-between text-xs font-mono text-[#B5B5B5]">
          <span>Showing {filteredRules.length} of {rules.length}. There is no intrusion detection engine such as Suricata.</span>
          <button
            type="button"
            onClick={onClose}
            className="h-8 px-4 rounded bg-[#2196F3] text-[#1E1E1E] font-bold hover:bg-[#42A5F5]"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
