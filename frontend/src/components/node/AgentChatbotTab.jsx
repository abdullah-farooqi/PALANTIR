import { useState } from 'react';
import { RefreshCw, Send } from 'lucide-react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatDateTime } from '../../lib/format';
import { consoleBadge } from '../../lib/a11y';
import { Badge, Box, Empty, ErrorLine } from '../ui/ui';

export default function AgentChatbotTab({ onToast }) {
  const presetState = usePolling(() => api.getCopilotPresets(), [], 0, true);
  const presets = presetState.data?.presets || [];
  const [inputText, setInputText] = useState('');
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState([]);

  async function runQuery(promptText) {
    const prompt = promptText.trim();
    if (!prompt || loading) return;
    setLoading(true);
    try {
      const answer = await api.queryCopilot(prompt);
      setMessages((prev) => [...prev, { prompt, answer }]);
      setInputText('');
    } catch (err) {
      onToast?.(err.message || 'Query failed', true);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex flex-col gap-4 text-[#FFFFFF]">
      <header>
        <h1 className="m-0" style={{ font: "600 20px/1.2 'Space Grotesk', sans-serif" }}>Query console</h1>
        <p className="text-xs text-[#B5B5B5] mt-2 mb-0" style={{ maxWidth: 820 }}>
          {presetState.data?.engine === 'llm_routed_sql'
            ? `A language model (${presetState.data.model}) reads your question only to choose a query. Your typed question is sent to its configured endpoint; stored data is not. `
            : 'Rule-based, not an AI model. Keywords in your question select the query, and nothing is sent to external services. '}
          Every answer comes from a fixed, read-only database query over stored alerts and PCAP analysis results.
        </p>
      </header>

      {presetState.error && <ErrorLine>{presetState.error}</ErrorLine>}
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          runQuery(inputText);
        }}
      >
        <input
          aria-label="Question"
          value={inputText}
          onChange={(e) => setInputText(e.target.value)}
          placeholder="e.g. show CVE matches, or an IP address, domain or hash"
          className="flex-1 h-10 px-3 bg-[#212121] border border-[#3C3C3C] rounded text-xs font-mono focus:border-[#2196F3]"
        />
        <button type="submit" className="btn sm primary" disabled={loading || !inputText.trim()} style={{ minHeight: 40, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <Send size={13} /> Run query
        </button>
      </form>
      <div className="flex flex-wrap gap-2">
        {presets.map((preset) => (
          <button key={preset.id} type="button" className="btn sm" disabled={loading} onClick={() => runQuery(preset.prompt)} style={{ minHeight: 40 }}>
            {preset.label}
          </button>
        ))}
      </div>

      <Box title="Results">
        <div className="flex flex-col gap-3" aria-live="polite">
          {messages.length === 0 && !loading && <Empty>Choose a preset or ask about alerts, IOCs, CVE matches or PCAP findings.</Empty>}
          {[...messages].reverse().map(({ prompt, answer }, index) => (
            <article key={messages.length - index} className="border-t border-[#3C3C3C] pt-3 text-xs first:border-t-0 first:pt-0">
              <div className="font-mono text-[#FFFFFF] mb-2" style={{ fontWeight: 600 }}>&gt; {prompt}</div>
              <p className="leading-relaxed mt-0">{answer.narrative}</p>
              {answer.matches?.length > 0 && (
                <ul className="font-mono pl-4">
                  {answer.matches.map((match) => (
                    <li key={match.id}>{match.label}{match.detail ? ` · ${match.detail}` : ''}</li>
                  ))}
                </ul>
              )}
              <div className="flex flex-wrap items-center gap-2 text-[#B5B5B5]">
                <Badge tone={consoleBadge(answer.diagnostic_badge).tone}>{consoleBadge(answer.diagnostic_badge).label}</Badge>
                <span>{answer.diagnostic_observation}</span>
                <span>· host {answer.target_host}</span>
                <span>· routed by {answer.engine === 'llm_routed_sql' ? answer.model : 'keywords'}</span>
                <span>· tables: {answer.evidence_sources?.join(', ') || 'none read'}</span>
                <span>· {formatDateTime(answer.timestamp)}</span>
              </div>
            </article>
          ))}
          {loading && <div className="text-xs text-[#B5B5B5] font-mono flex items-center gap-2"><RefreshCw size={14} className="animate-spin" /> Querying stored results…</div>}
        </div>
      </Box>
    </div>
  );
}
