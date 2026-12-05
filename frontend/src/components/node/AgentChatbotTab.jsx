import { useState } from 'react';
import { RefreshCw, Send } from 'lucide-react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatDateTime } from '../../lib/format';
import { consoleBadge } from '../../lib/a11y';
import { Badge, Box, Empty, ErrorLine } from '../ui/ui';

export default function AgentChatbotTab() {
  const presetState = usePolling(() => api.getCopilotPresets(), [], 0, true);
  const presets = presetState.data?.presets || [];
  const [inputText, setInputText] = useState('');
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState([]);

  const [error, setError] = useState('');

  async function runQuery(promptText) {
    const prompt = promptText.trim();
    if (!prompt || loading) return;
    setLoading(true);
    setError('');
    try {
      const answer = await api.queryCopilot(prompt);
      setMessages((prev) => [{ prompt, answer }, ...prev]);
      setInputText('');
    } catch (err) {
      // The question stays in the box so it can be fixed and sent again.
      setError(`“${prompt}” could not be answered: ${err.message || 'the query failed'}.`);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="fleet-grid-wrapper qc-page">
      <section className="fleet-page-heading">
        <div>
          <h1>Query Console</h1>
          <p>
            Ask about stored alerts and capture results in plain words. Every answer comes from a fixed, read-only database query.{' '}
            {presetState.data?.engine === 'llm_routed_sql'
              ? `A language model (${presetState.data.model}) only picks the query: your question is sent to it, your stored data is not.`
              : 'Keywords in your question pick the query; nothing is sent to an outside service.'}
          </p>
        </div>
      </section>

      <form className="qc-form" onSubmit={(e) => { e.preventDefault(); runQuery(inputText); }}>
        <label htmlFor="qc-input" className="sr-only">Question</label>
        <input
          id="qc-input"
          type="search"
          value={inputText}
          onChange={(e) => setInputText(e.target.value)}
          placeholder="e.g. show CVE matches, or an IP address, domain or hash"
          aria-describedby={error ? 'qc-error' : undefined}
          aria-invalid={error ? true : undefined}
        />
        <button type="submit" className="ev-primary" disabled={loading || !inputText.trim()}>
          <Send size={13} aria-hidden="true" /> {loading ? 'Asking…' : 'Ask'}
        </button>
      </form>
      {error && <p id="qc-error" className="qc-error" role="alert">{error}</p>}

      {presetState.error && <ErrorLine>Suggestions could not be loaded: {presetState.error}</ErrorLine>}
      {presets.length > 0 && (
        <div className="qc-presets">
          <span className="ev-group-label">Try</span>
          {presets.map((preset) => (
            <button key={preset.id} type="button" className="ev-action" disabled={loading} onClick={() => runQuery(preset.prompt)}>{preset.label}</button>
          ))}
        </div>
      )}

      <Box title="Answers" right={messages.length > 0 && <button type="button" className="ev-action" onClick={() => setMessages([])}>Clear</button>}>
        <div className="qc-answers" aria-live="polite">
          {loading && <p className="pv-note"><RefreshCw size={14} className="animate-spin" aria-hidden="true" /> Searching stored results…</p>}
          {messages.length === 0 && !loading && <Empty>Answers appear here, newest first. Pick a suggestion above or type a question.</Empty>}
          {messages.map(({ prompt, answer }, index) => {
            const badge = consoleBadge(answer.diagnostic_badge);
            return (
              <article key={messages.length - index} className="qc-answer">
                <h2 className="qc-q">{prompt}</h2>
                <p className="qc-a">{answer.narrative}</p>
                {answer.matches?.length > 0 && (
                  <ul className="qc-matches">
                    {answer.matches.map((match) => <li key={match.id}>{match.label}{match.detail ? <span className="inv-dim"> · {match.detail}</span> : null}</li>)}
                  </ul>
                )}
                <p className="qc-meta">
                  <Badge tone={badge.tone}>{badge.label}</Badge>
                  {answer.diagnostic_observation && <span>{answer.diagnostic_observation}</span>}
                </p>
                <p className="qc-meta inv-dim">
                  Host {answer.target_host} · picked by {answer.engine === 'llm_routed_sql' ? answer.model : 'keywords'} · read {answer.evidence_sources?.join(', ') || 'no tables'} · {formatDateTime(answer.timestamp)}
                </p>
              </article>
            );
          })}
        </div>
      </Box>
    </div>
  );
}
