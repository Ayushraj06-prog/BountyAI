import React, { useState } from 'react';
import type {
  AiAnalysisStructuredOutput,
  AiProviderType,
  FindingRecord,
  ProgramSummary,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface AiResearchPanelProps {
  programs: ProgramSummary[];
  findings: FindingRecord[];
  selectedProgramId: string | null;
  initialFindingId?: string | null;
  onSelectProgram: (id: string) => void;
  onRefreshGlobal: () => Promise<void>;
}

const SAMPLE_HTTP = `GET /v2/invoices/10492?expand=customer HTTP/1.1
Host: api.acmecloud.example
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LWEifQ.secretSignatureWillBeRedacted
Origin: https://untrusted-origin.example

HTTP/1.1 200 OK
Content-Type: application/json
Access-Control-Allow-Origin: https://untrusted-origin.example
Access-Control-Allow-Credentials: true

{"invoiceId": 10492, "ownerAccount": "test-account-b", "customerEmail": "qa-b@acmecloud.example"}`;

export const AiResearchPanel: React.FC<AiResearchPanelProps> = ({
  programs,
  findings,
  selectedProgramId,
  initialFindingId,
  onSelectProgram,
  onRefreshGlobal,
}) => {
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;
  const [provider, setProvider] = useState<AiProviderType>('gemini');
  const [model, setModel] = useState('gemini-4-hydrogen');
  const [findingId, setFindingId] = useState(initialFindingId ?? '');
  const [prompt, setPrompt] = useState(
    'Analyze this HTTP request/response pair for authorization, CORS, and sensitive data exposure hypotheses. Separate observed evidence from interpretation and recommend safe manual verification steps.',
  );
  const [httpExchange, setHttpExchange] = useState(SAMPLE_HTTP);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<AiAnalysisStructuredOutput | null>(null);

  const handleProviderChange = (next: AiProviderType) => {
    setProvider(next);
    setModel(next === 'gemini' ? 'gemini-4-hydrogen' : 'llama3.1:8b');
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !prompt.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const result = await api.analyzeWithAi({
        programId: activeProgram.id,
        provider,
        model,
        prompt,
        httpExchange: httpExchange.trim() || undefined,
        findingId: findingId || undefined,
      });
      setAnalysis(result);
      await onRefreshGlobal();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI analysis request failed');
    } finally {
      setLoading(false);
    }
  };

  const programFindings = findings.filter((f) => f.programId === activeProgram?.id);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">AI Research Center</h1>
        <p className="mt-1 text-sm text-slate-600">
          Structured defensive analysis via server-side Cloud AI or local Ollama inference. All
          credentials, cookies, and tokens are redacted server-side before model dispatch, and target
          content is isolated against prompt injection.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6">
          <h2 className="text-base font-semibold text-slate-900 mb-4">Evidence Analysis Request</h2>
          <form onSubmit={handleAnalyze} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Program</label>
              <select
                value={activeProgram?.id ?? ''}
                onChange={(e) => onSelectProgram(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
              >
                {programs.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">AI Backend</label>
                <select
                  value={provider}
                  onChange={(e) => handleProviderChange(e.target.value as AiProviderType)}
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
                >
                  <option value="gemini">Cloud AI (Gemini)</option>
                  <option value="ollama">Local AI (Ollama)</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Model</label>
                <input
                  type="text"
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Linked Finding (optional)
              </label>
              <select
                value={findingId}
                onChange={(e) => setFindingId(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
              >
                <option value="">None (Standalone HTTP analysis)</option>
                {programFindings.map((f) => (
                  <option key={f.id} value={f.id}>
                    [{f.severity}] {f.title}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Research Question
              </label>
              <textarea
                rows={3}
                required
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                className="w-full p-3 text-xs border border-slate-200 rounded-lg"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-slate-700">
                  Supplied HTTP Request / Response (auto-redacted server-side)
                </label>
                <button
                  type="button"
                  onClick={() => setHttpExchange(SAMPLE_HTTP)}
                  className="text-xs text-[#1D4ED8] hover:underline"
                >
                  Reset sample
                </button>
              </div>
              <textarea
                rows={6}
                value={httpExchange}
                onChange={(e) => setHttpExchange(e.target.value)}
                className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
              />
            </div>

            {error && (
              <p className="text-xs text-[#B91C1C] bg-red-50 border border-red-200 rounded-md p-3">
                {error}
              </p>
            )}

            <button
              type="submit"
              disabled={loading || !activeProgram}
              className="w-full px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg"
            >
              {loading ? 'Running Redacted Structured Analysis...' : 'Run AI Research Analysis'}
            </button>
          </form>
        </section>

        {/* Structured Epistemic Output */}
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-slate-200">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Structured Technical Reasoning
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                JSON-schema validated output separating observed facts from hypotheses
              </p>
            </div>
            {analysis && (
              <span className="text-xs font-mono tabular-nums text-[#B45309] font-semibold">
                {analysis.epistemicClassification} · Conf {Math.round(analysis.confidenceScore * 100)}%
              </span>
            )}
          </div>

          {analysis ? (
            <div className="space-y-5 text-xs">
              <p className="text-sm text-slate-900 leading-relaxed">{analysis.summary}</p>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <h3 className="font-semibold text-slate-900 mb-1.5">Observed Evidence</h3>
                  <ul className="list-disc pl-4 text-slate-700 space-y-1">
                    {analysis.observedEvidence.map((item, i) => (
                      <li key={i}>{item}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="font-semibold text-slate-900 mb-1.5">AI Interpretation</h3>
                  <ul className="list-disc pl-4 text-slate-700 space-y-1">
                    {analysis.aiInterpretation.map((item, i) => (
                      <li key={i}>{item}</li>
                    ))}
                  </ul>
                </div>
              </div>

              {analysis.hypotheses.length > 0 && (
                <div className="space-y-2">
                  <h3 className="font-semibold text-slate-900">Ranked Hypotheses (Unverified)</h3>
                  <div className="divide-y divide-slate-200 border border-slate-200 rounded-md">
                    {analysis.hypotheses.map((h, i) => (
                      <div key={i} className="p-3 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-slate-900">{h.title}</span>
                          <span className="font-mono text-slate-600 shrink-0">
                            {h.cweId} · {h.likelihood}
                          </span>
                        </div>
                        <p className="text-slate-600">{h.reasoning}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <h3 className="font-semibold text-slate-900 mb-1.5">False-Positive Indicators</h3>
                  <ul className="list-disc pl-4 text-slate-600 space-y-1">
                    {analysis.falsePositiveIndicators.map((item, i) => (
                      <li key={i}>{item}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="font-semibold text-slate-900 mb-1.5">Missing Evidence</h3>
                  <ul className="list-disc pl-4 text-[#B45309] space-y-1">
                    {analysis.missingEvidence.map((item, i) => (
                      <li key={i}>{item}</li>
                    ))}
                  </ul>
                </div>
              </div>

              <div>
                <h3 className="font-semibold text-slate-900 mb-1.5">
                  Safe Manual Verification Steps
                </h3>
                <ol className="list-decimal pl-4 text-slate-700 space-y-1">
                  {analysis.safeManualVerificationSteps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>

              <div>
                <h3 className="font-semibold text-slate-900 mb-1.5">Remediation Guidance</h3>
                <ul className="list-disc pl-4 text-slate-700 space-y-1">
                  {analysis.remediationGuidance.map((rem, i) => (
                    <li key={i}>{rem}</li>
                  ))}
                </ul>
              </div>

              <p className="pt-3 border-t border-slate-200 text-[11px] text-slate-500 font-mono">
                Provider: {analysis.providerUsed} ({analysis.modelUsed}) · Redaction enforced ·{' '}
                {analysis.safetyDisclaimer}
              </p>
            </div>
          ) : (
            <div className="py-12 text-center text-sm text-slate-500">
              Submit an HTTP request/response or linked finding on the left to generate a redacted,
              structured analysis.
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
