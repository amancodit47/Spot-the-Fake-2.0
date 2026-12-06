import { useState, type FormEvent } from 'react';
import { AlertCircle, BookOpen, Loader2, Send, Sparkles } from 'lucide-react';
import { askCyberAnalyst, type AssistantChatResponse } from '../services/gaaiApi';

const QUICK_PROMPTS = [
  'Why was the most recent banking website or email marked suspicious?',
  'What is the difference between phishing and domain spoofing?',
  'Summarize all high-risk incidents and recommended administrator actions.',
  'How do UPI collect-request and OTP scams operate?',
];

export default function AIAnalyst() {
  const [question, setQuestion] = useState('');
  const [includeReport, setIncludeReport] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [history, setHistory] = useState<Array<{ q: string; res: AssistantChatResponse }>>([]);

  async function ask(text: string) {
    if (!text.trim()) return;
    setError('');
    setLoading(true);
    try {
      const res = await askCyberAnalyst({ question: text.trim(), include_report: includeReport });
      setHistory(prev => [{ q: text.trim(), res }, ...prev]);
      setQuestion('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'AI Analyst is unavailable.');
    } finally {
      setLoading(false);
    }
  }

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    void ask(question);
  }

  return (
    <section className="page-wrap">
      <div className="page-heading">
        <div>
          <div className="eyebrow">GENERATIVE AI + RAG</div>
          <h1>AI Cybersecurity Analyst</h1>
          <p>Evidence-grounded threat explanations, MITRE ATT&amp;CK guidance, and incident briefs retrieved from internal assessments and curated playbooks.</p>
        </div>
      </div>

      <div className="panel scan-panel">
        <form onSubmit={onSubmit}>
          <label htmlFor="rag-question">Ask the grounded security analyst</label>
          <div className="input-row">
            <input
              id="rag-question"
              type="text"
              placeholder="e.g. Why was this banking website marked as suspicious?"
              value={question}
              onChange={e => setQuestion(e.target.value)}
              disabled={loading}
            />
            <button type="submit" className="button primary" disabled={loading || !question.trim()}>
              {loading ? <Loader2 className="spin" size={16} /> : <Send size={16} />}
              <span>{loading ? 'Retrieving...' : 'Ask Analyst'}</span>
            </button>
          </div>
          <div className="mm-options-row">
            <label className="checkbox-inline">
              <input type="checkbox" checked={includeReport} onChange={e => setIncludeReport(e.target.checked)} />
              <span>Generate downloadable Markdown investigation brief</span>
            </label>
          </div>
        </form>
        <div className="chip-row">
          {QUICK_PROMPTS.map(prompt => (
            <button key={prompt} type="button" className="prompt-chip" onClick={() => void ask(prompt)} disabled={loading}>
              <Sparkles size={13} /> {prompt}
            </button>
          ))}
        </div>
      </div>

      {error && <div className="notice error" role="alert"><AlertCircle size={17} /><span>{error}</span></div>}

      {history.length === 0 && !loading && (
        <div className="empty-state">
          <span className="empty-icon"><BookOpen size={22} /></span>
          <h2>Grounded RAG Analyst Ready</h2>
          <p>Responses separate verified database evidence from AI synthesis and cite exact assessment, incident, MITRE, or playbook IDs.</p>
        </div>
      )}

      <div className="result-stack">
        {history.map((item, idx) => (
          <article key={idx} className="panel">
            <div className="panel-heading">
              <div>
                <span className="eyebrow">QUESTION</span>
                <h3>{item.q}</h3>
              </div>
              <span className="status-chip status-ok">{item.res.provider}</span>
            </div>
            <pre className="analyst-answer">{item.res.answer}</pre>

            <div className="result-grid">
              <div>
                <h4>Verified Evidence Retrieved</h4>
                <ul className="reason-list">
                  {item.res.verified_evidence.map((ev, i) => <li key={i}><span className="reason-dot" /><span>{ev}</span></li>)}
                </ul>
              </div>
              <div>
                <h4>Grounded Citations ({item.res.citations.length})</h4>
                <ul className="reason-list">
                  {item.res.citations.map(c => (
                    <li key={c.source_id}><span className="reason-dot" /><span><strong>[{c.source_id}]</strong> {c.title} (sim {c.score.toFixed(2)})</span></li>
                  ))}
                </ul>
              </div>
            </div>

            <p className="field-note">{item.res.ai_interpretation} · {item.res.uncertainty_notes[0]}</p>
            {item.res.generated_report && (
              <details className="mm-details">
                <summary>View Markdown Investigation Brief</summary>
                <pre className="analyst-answer">{item.res.generated_report}</pre>
              </details>
            )}
          </article>
        ))}
      </div>
    </section>
  );
}
