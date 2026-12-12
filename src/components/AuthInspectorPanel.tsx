import React, { useState } from 'react';
import type { AuthorizationDecision, ProgramSummary } from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface AuthInspectorPanelProps {
  programs: ProgramSummary[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefresh: () => Promise<void>;
}

interface PresetScenario {
  label: string;
  programSlug: string;
  target: string;
  resolvedIps: string;
  redirectChain: string;
}

const PRESETS: PresetScenario[] = [
  {
    label: 'Valid wildcard subdomain',
    programSlug: 'acme-cloud-financial',
    target: 'https://portal.acmecloud.example/api/v1/profile',
    resolvedIps: '198.51.100.42',
    redirectChain: '',
  },
  {
    label: 'Excluded PCI host',
    programSlug: 'acme-cloud-financial',
    target: 'https://payments-internal.acmecloud.example/settle',
    resolvedIps: '198.51.100.55',
    redirectChain: '',
  },
  {
    label: 'Wildcard boundary spoof',
    programSlug: 'acme-cloud-financial',
    target: 'https://notacmecloud.example/login',
    resolvedIps: '',
    redirectChain: '',
  },
  {
    label: 'Cloud metadata SSRF',
    programSlug: 'acme-cloud-financial',
    target: 'http://169.254.169.254/latest/meta-data/',
    resolvedIps: '',
    redirectChain: '',
  },
  {
    label: 'DNS rebinding to 127.0.0.1',
    programSlug: 'acme-cloud-financial',
    target: 'https://rebind.acmecloud.example/internal',
    resolvedIps: '127.0.0.1',
    redirectChain: '',
  },
  {
    label: 'Open redirect out-of-scope',
    programSlug: 'acme-cloud-financial',
    target: 'https://portal.acmecloud.example/redirect?next=external',
    resolvedIps: '',
    redirectChain: 'https://accounts.thirdparty-outside.example/callback',
  },
  {
    label: 'Local Juice Shop lab',
    programSlug: 'local-owasp-juice-shop',
    target: 'http://127.0.0.1:3001/rest/products/search?q=apple',
    resolvedIps: '127.0.0.1',
    redirectChain: '',
  },
];

export const AuthInspectorPanel: React.FC<AuthInspectorPanelProps> = ({
  programs,
  selectedProgramId,
  onSelectProgram,
  onRefresh,
}) => {
  const activeProgram =
    programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;

  const [target, setTarget] = useState('https://portal.acmecloud.example/api/v1/profile');
  const [method, setMethod] = useState('GET');
  const [resolvedIpsInput, setResolvedIpsInput] = useState('198.51.100.42');
  const [redirectChainInput, setRedirectChainInput] = useState('');
  const [consumeBudget, setConsumeBudget] = useState(false);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [decision, setDecision] = useState<AuthorizationDecision | null>(null);

  const runCheck = async (overrides?: {
    programId?: string;
    target?: string;
    resolvedIps?: string;
    redirectChain?: string;
  }) => {
    const progId = overrides?.programId ?? activeProgram?.id;
    if (!progId) return;

    const targetValue = overrides?.target ?? target;
    const ipsRaw = overrides?.resolvedIps ?? resolvedIpsInput;
    const redirectsRaw = overrides?.redirectChain ?? redirectChainInput;

    const resolvedIps = ipsRaw
      .split(/[,\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const redirectChain = redirectsRaw
      .split(/\n+/)
      .map((s) => s.trim())
      .filter(Boolean);

    setChecking(true);
    setError(null);
    try {
      const result = await api.checkAuthorization({
        programId: progId,
        target: targetValue,
        method,
        resolvedIps,
        redirectChain,
        consumeBudget,
      });
      setDecision(result);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authorization evaluation failed');
    } finally {
      setChecking(false);
    }
  };

  const applyPreset = (preset: PresetScenario) => {
    const matchedProgram = programs.find((p) => p.slug === preset.programSlug) ?? activeProgram;
    if (matchedProgram) {
      onSelectProgram(matchedProgram.id);
    }
    setTarget(preset.target);
    setResolvedIpsInput(preset.resolvedIps);
    setRedirectChainInput(preset.redirectChain);
    void runCheck({
      programId: matchedProgram?.id,
      target: preset.target,
      resolvedIps: preset.resolvedIps,
      redirectChain: preset.redirectChain,
    });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          Authorization Engine Inspector
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Evaluate any target URL, hostname, resolved DNS IP, or redirect chain against the
          deterministic, non-AI authorization gate. Every evaluation is logged to SQLite.
        </p>
      </div>

      {/* Quick Verification Presets */}
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
        <p className="text-xs font-medium text-slate-500">Verification Scenarios</p>
        <div className="flex flex-wrap gap-2">
          {PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => applyPreset(preset)}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors whitespace-nowrap"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Input Form */}
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6">
          <h2 className="text-base font-semibold text-slate-900 mb-4">Target Evaluation Input</h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runCheck();
            }}
            className="space-y-4"
          >
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Program Policy</label>
              <select
                value={activeProgram?.id ?? ''}
                onChange={(e) => onSelectProgram(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              >
                {programs.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.authorizationStatus})
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-4 gap-3">
              <div className="col-span-1">
                <label className="block text-xs font-medium text-slate-700 mb-1">Method</label>
                <select
                  value={method}
                  onChange={(e) => setMethod(e.target.value)}
                  className="w-full px-2.5 py-2 text-sm font-mono border border-slate-200 rounded-lg bg-white"
                >
                  <option value="GET">GET</option>
                  <option value="HEAD">HEAD</option>
                  <option value="OPTIONS">OPTIONS</option>
                  <option value="POST">POST</option>
                  <option value="PUT">PUT</option>
                  <option value="DELETE">DELETE</option>
                </select>
              </div>
              <div className="col-span-3">
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Target URL, Domain, or IP
                </label>
                <input
                  type="text"
                  required
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder="https://api.acmecloud.example/v1/users"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Resolved DNS IPs (optional, comma-separated)
              </label>
              <input
                type="text"
                value={resolvedIpsInput}
                onChange={(e) => setResolvedIpsInput(e.target.value)}
                placeholder="e.g., 198.51.100.42 or 127.0.0.1 to test DNS rebinding"
                className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Redirect Destinations (optional, one URL per line)
              </label>
              <textarea
                rows={3}
                value={redirectChainInput}
                onChange={(e) => setRedirectChainInput(e.target.value)}
                placeholder="https://next-hop.example.com/callback"
                className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              />
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={consumeBudget}
                onChange={(e) => setConsumeBudget(e.target.checked)}
                className="rounded border-slate-300 text-[#1D4ED8]"
              />
              <span>Consume 1 unit from program rate-limit window and request budget</span>
            </label>

            {error && <p className="text-xs text-[#B91C1C]">{error}</p>}

            <button
              type="submit"
              disabled={checking || !activeProgram}
              className="w-full px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors"
            >
              {checking ? 'Evaluating Policy...' : 'Evaluate Authorization'}
            </button>
          </form>
        </section>

        {/* Decision Output */}
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg p-6 space-y-5">
          <div className="flex items-center justify-between pb-4 border-b border-slate-200">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Deterministic Verdict</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Evaluated strictly by code rules; AI models cannot override this decision
              </p>
            </div>
            {decision && (
              <span
                className={`text-sm font-bold font-mono ${
                  decision.verdict === 'ALLOWED'
                    ? 'text-[#15803D]'
                    : decision.verdict === 'REQUIRES_HUMAN_APPROVAL'
                      ? 'text-[#B45309]'
                      : 'text-[#B91C1C]'
                }`}
              >
                {decision.verdict}
              </span>
            )}
          </div>

          {decision ? (
            <div className="space-y-5">
              <div className="space-y-1.5">
                <p className="text-xs font-mono text-slate-500">{decision.reasonCode}</p>
                <p className="text-sm text-slate-900 font-medium">{decision.reason}</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 py-4 border-y border-slate-200 text-xs">
                <div>
                  <p className="text-slate-500">Matched Rule</p>
                  <p className="mt-1 font-mono text-slate-900 truncate">
                    {decision.matchedRule
                      ? `${decision.matchedRule.action} ${decision.matchedRule.pattern}`
                      : 'None'}
                  </p>
                </div>
                <div>
                  <p className="text-slate-500">Rate Limit Remaining</p>
                  <p className="mt-1 font-mono tabular-nums text-slate-900">
                    {decision.rateLimitRemaining} req/min
                  </p>
                </div>
                <div>
                  <p className="text-slate-500">Budget Remaining</p>
                  <p className="mt-1 font-mono tabular-nums text-slate-900">
                    {decision.requestBudgetRemaining.toLocaleString()} requests
                  </p>
                </div>
              </div>

              {decision.hopEvaluations.length > 0 && (
                <div className="space-y-2">
                  <p className="text-xs font-medium text-slate-500">
                    Hop-by-Hop Verification ({decision.hopEvaluations.length})
                  </p>
                  <div className="divide-y divide-slate-200 border border-slate-200 rounded-md">
                    {decision.hopEvaluations.map((hop, idx) => (
                      <div key={idx} className="p-3 text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-slate-900 truncate">
                            {idx === 0 ? 'Primary: ' : `Redirect #${idx}: `}
                            {hop.target}
                          </span>
                          <span
                            className={`font-mono font-semibold shrink-0 ${
                              hop.verdict === 'ALLOWED'
                                ? 'text-[#15803D]'
                                : hop.verdict === 'REQUIRES_HUMAN_APPROVAL'
                                  ? 'text-[#B45309]'
                                  : 'text-[#B91C1C]'
                            }`}
                          >
                            {hop.verdict}
                          </span>
                        </div>
                        <p className="text-slate-600">{hop.reason}</p>
                        <p className="font-mono text-[11px] text-slate-400">
                          {hop.reasonCode}
                          {hop.ssrfBlocked ? ' · SSRF / network guard triggered' : ''}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {decision.ambiguityWarnings.length > 0 && (
                <div className="pt-3 border-t border-slate-200 space-y-1">
                  <p className="text-xs font-medium text-[#B45309]">
                    Unresolved Policy Ambiguities on Program
                  </p>
                  <ul className="list-disc pl-5 text-xs text-slate-600 space-y-1">
                    {decision.ambiguityWarnings.map((warn, i) => (
                      <li key={i}>{warn}</li>
                    ))}
                  </ul>
                </div>
              )}

              <p className="text-xs text-slate-400 font-mono tabular-nums">
                Audit Log ID: {decision.auditLogId} · Checked at {decision.checkedAt}
              </p>
            </div>
          ) : (
            <div className="py-12 text-center text-sm text-slate-500">
              Select a verification scenario or enter a target URL on the left to inspect the
              authorization engine decision.
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
