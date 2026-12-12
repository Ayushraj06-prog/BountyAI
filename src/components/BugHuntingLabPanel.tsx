import React, { useEffect, useState } from 'react';
import type {
  AccessControlDiffResult,
  AttackSurfacePriorities,
  EndpointImportResult,
  FindingRecord,
  FindingSeverity,
  HttpSecurityInspectResult,
  JsBundleAnalysisResult,
  ParameterLeadBucket,
  ProgramSummary,
  SecurityCheckIssue,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';
import {
  GraphqlAnalyzerTab,
  OwaspChecklistTab,
  SurfaceDiffTab,
} from './ProLabExtensions.tsx';

interface BugHuntingLabPanelProps {
  programs: ProgramSummary[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefreshGlobal: () => Promise<void>;
  onOpenFindings: () => void;
}

type LabTab =
  | 'priorities'
  | 'diff'
  | 'http_jwt'
  | 'js_miner'
  | 'graphql'
  | 'surface_diff'
  | 'checklists';

const SAMPLE_DIFF_BASELINE = `HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: private, no-store

{
  "invoiceId": 10492,
  "tenantId": "org_alpha_01",
  "ownerAccount": "researcher-acct-a",
  "customerEmail": "acct-a@acmecloud.example",
  "iban": "DE89370400440532013000",
  "amountCents": 148000,
  "status": "paid"
}`;

const SAMPLE_DIFF_COMPARISON = `HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: private, no-store

{
  "invoiceId": 10492,
  "tenantId": "org_alpha_01",
  "ownerAccount": "researcher-acct-a",
  "customerEmail": "acct-a@acmecloud.example",
  "iban": "DE89370400440532013000",
  "amountCents": 148000,
  "status": "paid"
}`;

// Unsigned / missing-exp test JWT sample (strictly synthetic test fixture)
const SAMPLE_HTTP_JWT = `HTTP/1.1 200 OK
Server: nginx/1.25.3
X-Powered-By: Express
Content-Type: application/json
Access-Control-Allow-Origin: https://untrusted-audit.example
Access-Control-Allow-Credentials: true
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'
Set-Cookie: session_id=synthetic_test_session_123; Path=/
Authorization: Bearer eyJhbGciOiJIUzI1NiIsImtpZCI6ImtleS12MSJ9.eyJzdWIiOiJ0ZXN0LXVzZXItYSIsInJvbGUiOiJ1c2VyIn0.syntheticSignatureForTesting

{"error":"PG::Error: syntax error at or near input","debug":true}`;

const SAMPLE_JS_BUNDLE = `// Webpack chunk excerpt from frontend application
const API_BASE = '/api/v2';
async function fetchBillingAudit(orgId) {
  return axios.get(\`/v2/internal/orgs/\${orgId}/billing-export\`);
}
async function promoteMember(userId) {
  if (window.featureFlags.allowAdminPanel && currentUser.isAdmin) {
    return fetch('/api/v2/admin/users/' + userId + '/role', { method: 'PATCH' });
  }
}
const GQL_INVOICES = \`query GetTenantInvoices($id: ID!) { invoices(id: $id) { id total } }\`;
const EXPORT_BUCKET = "https://acmecloud-exports-prod.s3.amazonaws.com/reports/";
window.addEventListener('message', (event) => {
  document.getElementById('preview').innerHTML = event.data.htmlPreview;
  if (event.data.redirectUrl) {
    window.location.href = event.data.redirectUrl;
  }
});`;

function severityClass(sev: FindingSeverity): string {
  switch (sev) {
    case 'CRITICAL':
    case 'HIGH':
      return 'text-[#B91C1C] font-semibold';
    case 'MEDIUM':
      return 'text-[#B45309] font-semibold';
    case 'LOW':
      return 'text-[#1D4ED8] font-medium';
    default:
      return 'text-slate-600';
  }
}

const BUCKET_LABELS: Record<ParameterLeadBucket, string> = {
  IDOR_OBJECT_REF: 'IDOR / Object-Ref',
  SSRF_REDIRECT: 'SSRF / Redirect',
  AUTH_PRIVILEGE: 'Auth / Privilege',
  FILE_PATH_TEMPLATE: 'File / Path / Template',
  QUERY_FILTER: 'Query / Filter',
};

export const BugHuntingLabPanel: React.FC<BugHuntingLabPanelProps> = ({
  programs,
  selectedProgramId,
  onSelectProgram,
  onRefreshGlobal,
  onOpenFindings,
}) => {
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;
  const [tab, setTab] = useState<LabTab>('priorities');

  // 1. Priorities & Chains state
  const [priorities, setPriorities] = useState<AttackSurfacePriorities | null>(null);
  const [loadingPriorities, setLoadingPriorities] = useState(false);

  // 2. Access Control Diff state
  const [diffEndpoint, setDiffEndpoint] = useState('https://api.acmecloud.example/v2/invoices/10492');
  const [diffMethod, setDiffMethod] = useState<'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'>('GET');
  const [baselineLabel, setBaselineLabel] = useState('Account A (Owner)');
  const [comparisonLabel, setComparisonLabel] = useState('Account B (Other User)');
  const [baselineRaw, setBaselineRaw] = useState(SAMPLE_DIFF_BASELINE);
  const [comparisonRaw, setComparisonRaw] = useState(SAMPLE_DIFF_COMPARISON);
  const [diffResult, setDiffResult] = useState<AccessControlDiffResult | null>(null);
  const [diffPromoted, setDiffPromoted] = useState<FindingRecord | null>(null);
  const [diffError, setDiffError] = useState<string | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);

  // 3. HTTP / JWT / CORS / CSP Inspector state
  const [inspectEndpoint, setInspectEndpoint] = useState('https://api.acmecloud.example/v2/invoices/10492');
  const [suppliedOrigin, setSuppliedOrigin] = useState('https://untrusted-audit.example');
  const [inspectRaw, setInspectRaw] = useState(SAMPLE_HTTP_JWT);
  const [inspectResult, setInspectResult] = useState<HttpSecurityInspectResult | null>(null);
  const [inspectNotice, setInspectNotice] = useState<string | null>(null);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [inspectLoading, setInspectLoading] = useState(false);

  // 4. JS Bundle & Shadow API Miner state
  const [jsSource, setJsSource] = useState(SAMPLE_JS_BUNDLE);
  const [jsBaseOrigin, setJsBaseOrigin] = useState('https://api.acmecloud.example');
  const [jsImportRoutes, setJsImportRoutes] = useState(false);
  const [jsResult, setJsResult] = useState<JsBundleAnalysisResult | null>(null);
  const [jsImportRes, setJsImportRes] = useState<EndpointImportResult | null>(null);
  const [jsError, setJsError] = useState<string | null>(null);
  const [jsLoading, setJsLoading] = useState(false);

  const loadPriorities = async (programId: string) => {
    setLoadingPriorities(true);
    try {
      const data = await api.getAttackSurfacePriorities(programId);
      setPriorities(data);
    } finally {
      setLoadingPriorities(false);
    }
  };

  useEffect(() => {
    if (activeProgram) {
      void loadPriorities(activeProgram.id);
    }
  }, [activeProgram?.id]);

  const handleRunDiff = async (promoteToFinding: boolean) => {
    if (!activeProgram) return;
    setDiffLoading(true);
    setDiffError(null);
    setDiffPromoted(null);
    try {
      const res = await api.diffAccessControl({
        programId: activeProgram.id,
        endpointUrl: diffEndpoint,
        httpMethod: diffMethod,
        baselineLabel,
        comparisonLabel,
        baselineResponseRaw: baselineRaw,
        comparisonResponseRaw: comparisonRaw,
        promoteToFinding,
      });
      setDiffResult(res.diff);
      setDiffPromoted(res.promotedFinding);
      if (res.promotedFinding) {
        await Promise.all([loadPriorities(activeProgram.id), onRefreshGlobal()]);
      }
    } catch (err) {
      setDiffError(err instanceof Error ? err.message : 'Access control diff failed');
    } finally {
      setDiffLoading(false);
    }
  };

  const handleInspectHttp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !inspectRaw.trim()) return;
    setInspectLoading(true);
    setInspectError(null);
    setInspectNotice(null);
    try {
      const res = await api.inspectHttpSecurity({
        programId: activeProgram.id,
        endpointUrl: inspectEndpoint.trim() || undefined,
        suppliedOrigin: suppliedOrigin.trim() || undefined,
        rawInput: inspectRaw,
      });
      setInspectResult(res);
    } catch (err) {
      setInspectError(err instanceof Error ? err.message : 'HTTP/JWT inspection failed');
    } finally {
      setInspectLoading(false);
    }
  };

  const handlePromoteHttpIssue = async (issue: SecurityCheckIssue) => {
    if (!activeProgram || !inspectEndpoint.trim()) {
      setInspectError('Specify an authorized endpoint URL above before promoting to a finding.');
      return;
    }
    setInspectError(null);
    setInspectNotice(null);
    try {
      const { finding, isDuplicate } = await api.createFinding({
        programId: activeProgram.id,
        title: issue.title,
        affectedEndpoint: inspectEndpoint.trim(),
        vulnerabilityCategory:
          issue.area === 'CORS'
            ? 'CORS Misconfiguration'
            : issue.area === 'JWT'
              ? 'Authentication Weakness'
              : issue.area === 'COOKIE'
                ? 'Session Management'
                : issue.area === 'LEAKAGE'
                  ? 'Information Disclosure'
                  : 'Security Header Weakness',
        severity: issue.severity,
        confidenceScore: 0.72,
        cweId: issue.cweId,
        technicalExplanation: `${issue.technicalReason}\n\nObserved: ${issue.observedValue}\nSafe verification: ${issue.safeVerification}`,
        remediation: issue.remediation,
      });
      setInspectNotice(
        isDuplicate
          ? `Matching finding already exists (${finding.id}).`
          : `Created UNVERIFIED finding "${finding.title}" for manual triage.`,
      );
      await Promise.all([loadPriorities(activeProgram.id), onRefreshGlobal()]);
    } catch (err) {
      setInspectError(err instanceof Error ? err.message : 'Failed to promote finding');
    }
  };

  const handleAnalyzeJs = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !jsSource.trim()) return;
    setJsLoading(true);
    setJsError(null);
    setJsImportRes(null);
    try {
      const res = await api.analyzeJsBundle({
        programId: activeProgram.id,
        jsSource,
        baseOrigin: jsBaseOrigin.trim() || undefined,
        importRoutesToInventory: jsImportRoutes,
      });
      setJsResult(res.analysis);
      setJsImportRes(res.importResult);
      if (res.importResult) {
        await Promise.all([loadPriorities(activeProgram.id), onRefreshGlobal()]);
      }
    } catch (err) {
      setJsError(err instanceof Error ? err.message : 'JavaScript bundle analysis failed');
    } finally {
      setJsLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Bug Hunting Workbench
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            High-signal passive research engines for real vulnerability discovery: risk-ranked
            attack-surface prioritization, dual-account IDOR/BOLA response diffing, JWT/CORS/CSP
            auditing, and client JavaScript shadow-API mining.
          </p>
        </div>

        <select
          value={activeProgram?.id ?? ''}
          onChange={(e) => onSelectProgram(e.target.value)}
          className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
        >
          {programs.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      </div>

      {/* Mode Switcher */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3">
        {(
          [
            ['priorities', 'Priority & Attack Chains'],
            ['diff', 'Access Control Diff (IDOR / BOLA)'],
            ['http_jwt', 'JWT, CORS & Header Inspector'],
            ['js_miner', 'JS & Shadow API Miner'],
            ['graphql', 'GraphQL Analyzer'],
            ['surface_diff', "What's New (Surface Diff)"],
            ['checklists', 'OWASP Checklists'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`px-4 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
              tab === id
                ? 'bg-[#0F172A] text-white'
                : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: PRIORITIES & CORRELATED ATTACK CHAINS */}
      {tab === 'priorities' && (
        <div className="space-y-6">
          {loadingPriorities || !priorities ? (
            <div className="bg-white border border-slate-200 rounded-lg p-6 text-sm text-slate-500">
              Correlating attack-surface targets, shadow routes, and parameter leads...
            </div>
          ) : (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="bg-white border border-slate-200 rounded-lg p-5">
                  <p className="text-xs font-medium text-slate-500">Endpoints Analyzed</p>
                  <p className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900">
                    {priorities.totalEndpointsAnalyzed}
                  </p>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-5">
                  <p className="text-xs font-medium text-slate-500">High-Priority Targets (60+)</p>
                  <p className="mt-2 text-2xl font-bold font-mono tabular-nums text-[#B91C1C]">
                    {priorities.highPriorityCount}
                  </p>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-5">
                  <p className="text-xs font-medium text-slate-500">Shadow / Undocumented APIs</p>
                  <p className="mt-2 text-2xl font-bold font-mono tabular-nums text-[#B45309]">
                    {priorities.shadowApiCount}
                  </p>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-5">
                  <p className="text-xs font-medium text-slate-500">Correlated Attack Chains</p>
                  <p className="mt-2 text-2xl font-bold font-mono tabular-nums text-[#1D4ED8]">
                    {priorities.attackChains.length}
                  </p>
                </div>
              </div>

              {/* Parameter Lead Buckets */}
              <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-3">
                <h2 className="text-base font-semibold text-slate-900">
                  High-Value Parameter Surface
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
                  {priorities.parameterSummary.map((item) => (
                    <div key={item.bucket} className="border-t border-slate-200 pt-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-slate-900">
                          {BUCKET_LABELS[item.bucket]}
                        </span>
                        <span className="text-xs font-mono tabular-nums text-[#1D4ED8] font-semibold">
                          {item.count}
                        </span>
                      </div>
                      <p className="mt-1.5 text-[11px] font-mono text-slate-500 break-words">
                        {item.topParams.length > 0 ? item.topParams.join(', ') : 'None observed yet'}
                      </p>
                    </div>
                  ))}
                </div>
              </section>

              {/* Multi-Signal Correlated Chains */}
              <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200">
                  <h2 className="text-base font-semibold text-slate-900">
                    Correlated Multi-Signal Investigation Chains
                  </h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Hypotheses synthesized across endpoints, OpenAPI schemas, shadow drift, and findings
                  </p>
                </div>
                <div className="divide-y divide-slate-200">
                  {priorities.attackChains.map((chain) => (
                    <div key={chain.id} className="p-6 space-y-2.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="text-sm font-semibold text-slate-900">{chain.title}</h3>
                        <span className={`font-mono ${severityClass(chain.severity)}`}>
                          {chain.severity} · {chain.cweId} · Conf {Math.round(chain.confidence * 100)}%
                        </span>
                      </div>
                      <p className="text-slate-700 leading-relaxed">{chain.hypothesis}</p>
                      <p className="font-mono text-[11px] text-slate-500">
                        Signals: {chain.signals.join(' · ')}
                      </p>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
                        <div>
                          <p className="font-semibold text-slate-800 mb-1">Affected Endpoints</p>
                          <ul className="list-disc pl-4 font-mono text-[11px] text-slate-600 space-y-0.5">
                            {chain.affectedEndpoints.map((ep) => (
                              <li key={ep} className="break-all">{ep}</li>
                            ))}
                          </ul>
                        </div>
                        <div>
                          <p className="font-semibold text-slate-800 mb-1">Safe Manual Verification Plan</p>
                          <ul className="list-disc pl-4 text-slate-700 space-y-0.5">
                            {chain.safeManualPlan.map((step, i) => (
                              <li key={i}>{step}</li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    </div>
                  ))}
                  {priorities.attackChains.length === 0 && (
                    <div className="p-6 text-sm text-slate-500 text-center">
                      Import endpoints, OpenAPI specs, or JS bundles to synthesize multi-signal attack chains.
                    </div>
                  )}
                </div>
              </section>

              {/* Risk-Ranked Endpoints */}
              <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
                  <h2 className="text-base font-semibold text-slate-900">
                    Priority-Ranked Investigation Queue
                  </h2>
                  <span className="text-xs font-mono tabular-nums text-slate-500">
                    Top {priorities.prioritizedTargets.length} targets
                  </span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                        <th className="py-3 px-6">Score</th>
                        <th className="py-3 px-4">Endpoint</th>
                        <th className="py-3 px-4">Risk Signals</th>
                        <th className="py-3 px-6">Next Manual Check</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 text-xs align-top">
                      {priorities.prioritizedTargets.map((target) => (
                        <tr key={target.endpointId} className="hover:bg-slate-50/70">
                          <td className="py-3 px-6 font-mono tabular-nums whitespace-nowrap">
                            <span
                              className={
                                target.priorityScore >= 70
                                  ? 'text-[#B91C1C] font-bold'
                                  : target.priorityScore >= 45
                                    ? 'text-[#B45309] font-semibold'
                                    : 'text-slate-600'
                              }
                            >
                              {target.priorityScore}/100
                            </span>
                          </td>
                          <td className="py-3 px-4">
                            <p className="font-mono font-medium text-slate-900 break-all">
                              {target.httpMethod} {target.url}
                            </p>
                            <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                              {[
                                target.isShadowApi ? 'SHADOW API' : null,
                                target.objectRefRisk ? 'OBJECT-REF' : null,
                                target.isAuthRoute ? 'AUTH ROUTE' : null,
                              ]
                                .filter(Boolean)
                                .join(' · ') || 'STANDARD'}
                            </p>
                          </td>
                          <td className="py-3 px-4 text-slate-600">
                            {target.reasons.join(' · ') || 'Baseline attack surface'}
                          </td>
                          <td className="py-3 px-6 text-slate-700">
                            {target.recommendedChecks[0]}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}
        </div>
      )}

      {/* TAB 2: ACCESS CONTROL DIFF (IDOR / BOLA / BFLA) */}
      {tab === 'diff' && (
        <div className="space-y-6">
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Dual-Account Access Control Differential Analyzer
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Compare HTTP/JSON responses captured from two authorized test accounts to detect
                  BOLA/IDOR, BFLA privilege gaps, and excessive PII exposure.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setBaselineRaw(SAMPLE_DIFF_BASELINE);
                  setComparisonRaw(SAMPLE_DIFF_COMPARISON);
                }}
                className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-md"
              >
                Load Sample IDOR Capture
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
              <div className="md:col-span-2">
                <label className="block text-xs font-medium text-slate-700 mb-1">Method</label>
                <select
                  value={diffMethod}
                  onChange={(e) =>
                    setDiffMethod(e.target.value as 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE')
                  }
                  className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg bg-white"
                >
                  {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
              </div>
              <div className="md:col-span-10">
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Authorized Endpoint URL
                </label>
                <input
                  type="text"
                  value={diffEndpoint}
                  onChange={(e) => setDiffEndpoint(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="space-y-2">
                <input
                  type="text"
                  value={baselineLabel}
                  onChange={(e) => setBaselineLabel(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs font-semibold border border-slate-200 rounded-md"
                />
                <textarea
                  rows={8}
                  value={baselineRaw}
                  onChange={(e) => setBaselineRaw(e.target.value)}
                  placeholder="Paste baseline HTTP response or JSON body..."
                  className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
                />
              </div>
              <div className="space-y-2">
                <input
                  type="text"
                  value={comparisonLabel}
                  onChange={(e) => setComparisonLabel(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs font-semibold border border-slate-200 rounded-md"
                />
                <textarea
                  rows={8}
                  value={comparisonRaw}
                  onChange={(e) => setComparisonRaw(e.target.value)}
                  placeholder="Paste comparison (Account B / Low-Priv / Unauth) HTTP response or JSON body..."
                  className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={diffLoading || !activeProgram}
                onClick={() => void handleRunDiff(false)}
                className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg"
              >
                {diffLoading ? 'Comparing Responses...' : 'Run Differential Analysis'}
              </button>
              <button
                type="button"
                disabled={diffLoading || !activeProgram}
                onClick={() => void handleRunDiff(true)}
                className="px-4 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 disabled:opacity-50 rounded-lg"
              >
                Analyze &amp; Promote to Unverified Finding
              </button>
              {diffError && <span className="text-xs text-[#B91C1C]">{diffError}</span>}
              {diffPromoted && (
                <button
                  type="button"
                  onClick={onOpenFindings}
                  className="text-xs font-medium text-[#15803D] hover:underline"
                >
                  Finding created ({diffPromoted.id}) — View in Vulnerabilities
                </button>
              )}
            </div>
          </section>

          {diffResult && (
            <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200">
                <div>
                  <h3 className="text-base font-semibold text-slate-900">
                    Verdict: {diffResult.verdict}
                  </h3>
                  <p className="mt-1 text-slate-600">{diffResult.summary}</p>
                </div>
                <span className={`font-mono tabular-nums ${severityClass(diffResult.recommendedSeverity)}`}>
                  {diffResult.recommendedSeverity} · {diffResult.cweId} · Overlap{' '}
                  {Math.round(diffResult.keyOverlapRatio * 100)}% · Identical{' '}
                  {Math.round(diffResult.identicalValueRatio * 100)}%
                </span>
              </div>

              {diffResult.sensitiveFieldsExposed.length > 0 && (
                <div>
                  <h4 className="font-semibold text-slate-900 mb-2">
                    Sensitive / Boundary Fields Observed in Comparison Response
                  </h4>
                  <div className="overflow-x-auto border border-slate-200 rounded-md">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="border-b border-slate-200 text-slate-500">
                          <th className="py-2 px-3">JSON Path</th>
                          <th className="py-2 px-3">Category</th>
                          <th className="py-2 px-3">Redacted Sample</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 font-mono text-[11px]">
                        {diffResult.sensitiveFieldsExposed.map((f) => (
                          <tr key={f.path}>
                            <td className="py-2 px-3 font-semibold text-slate-900">{f.path}</td>
                            <td className="py-2 px-3 text-[#B91C1C]">{f.category}</td>
                            <td className="py-2 px-3 text-slate-600">{f.sampleRedacted}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <h4 className="font-semibold text-slate-900 mb-1">Observed Facts</h4>
                  <ul className="list-disc pl-4 text-slate-700 space-y-1">
                    {diffResult.observedFacts.map((f, i) => <li key={i}>{f}</li>)}
                  </ul>
                </div>
                <div>
                  <h4 className="font-semibold text-slate-900 mb-1">False-Positive Checks</h4>
                  <ul className="list-disc pl-4 text-[#B45309] space-y-1">
                    {diffResult.falsePositiveChecks.map((f, i) => <li key={i}>{f}</li>)}
                  </ul>
                </div>
                <div>
                  <h4 className="font-semibold text-slate-900 mb-1">Safe Verification Steps</h4>
                  <ul className="list-disc pl-4 text-slate-700 space-y-1">
                    {diffResult.safeVerificationSteps.map((s, i) => <li key={i}>{s}</li>)}
                  </ul>
                </div>
              </div>
            </section>
          )}
        </div>
      )}

      {/* TAB 3: JWT, CORS, CSP & HEADER INSPECTOR */}
      {tab === 'http_jwt' && (
        <div className="space-y-6">
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Deep HTTP Response, JWT, CORS &amp; CSP Auditor
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Paste any raw HTTP response or bearer JWT to deterministically audit cryptographic
                  hygiene, CORS credentials reflection, CSP weaknesses, cookie flags, and stack-trace leaks.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setInspectRaw(SAMPLE_HTTP_JWT)}
                className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-md"
              >
                Load Sample Capture
              </button>
            </div>

            <form onSubmit={handleInspectHttp} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Endpoint URL (used if promoting an issue to Findings)
                  </label>
                  <input
                    type="text"
                    value={inspectEndpoint}
                    onChange={(e) => setInspectEndpoint(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Supplied Origin Header (optional, for CORS reflection check)
                  </label>
                  <input
                    type="text"
                    value={suppliedOrigin}
                    onChange={(e) => setSuppliedOrigin(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                  />
                </div>
              </div>

              <textarea
                rows={7}
                value={inspectRaw}
                onChange={(e) => setInspectRaw(e.target.value)}
                placeholder="Paste raw HTTP response headers/body or a standalone JWT..."
                className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
              />

              <div className="flex flex-wrap items-center gap-4">
                <button
                  type="submit"
                  disabled={inspectLoading || !activeProgram}
                  className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg"
                >
                  {inspectLoading ? 'Auditing Capture...' : 'Inspect HTTP & JWT Security'}
                </button>
                {inspectError && <span className="text-xs text-[#B91C1C]">{inspectError}</span>}
                {inspectNotice && <span className="text-xs text-[#15803D]">{inspectNotice}</span>}
              </div>
            </form>
          </section>

          {inspectResult && (
            <div className="space-y-6">
              {inspectResult.jwtsDecoded.length > 0 && (
                <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-3">
                  <h3 className="text-sm font-semibold text-slate-900">
                    Decoded JWTs (Signatures Redacted)
                  </h3>
                  {inspectResult.jwtsDecoded.map((jwt, i) => (
                    <div key={i} className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                      <div>
                        <p className="font-mono text-slate-500 mb-1">
                          Header · alg={jwt.algorithm} · exp={jwt.expiresAt ?? 'MISSING'}
                        </p>
                        <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md font-mono overflow-x-auto">
                          {JSON.stringify(jwt.header, null, 2)}
                        </pre>
                      </div>
                      <div>
                        <p className="font-mono text-slate-500 mb-1">Payload Claims (Redacted)</p>
                        <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md font-mono overflow-x-auto">
                          {JSON.stringify(jwt.payloadRedacted, null, 2)}
                        </pre>
                      </div>
                    </div>
                  ))}
                </section>
              )}

              <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
                  <div>
                    <h3 className="text-base font-semibold text-slate-900">
                      Detected Security Weaknesses ({inspectResult.issues.length})
                    </h3>
                    <p className="text-xs text-slate-500 mt-0.5">{inspectResult.summary}</p>
                  </div>
                  <span className="text-sm font-mono tabular-nums font-semibold text-slate-900">
                    Header Score: {inspectResult.securityHeaderScore}/100
                  </span>
                </div>

                <div className="divide-y divide-slate-200">
                  {inspectResult.issues.map((issue) => (
                    <div key={issue.id} className="p-5 space-y-2 text-xs">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <p className="font-semibold text-slate-900">{issue.title}</p>
                          <p className="font-mono text-[11px] text-slate-500 mt-0.5">
                            {issue.area} · {issue.cweId} · Observed: {issue.observedValue}
                          </p>
                        </div>
                        <div className="flex items-center gap-3 shrink-0">
                          <span className={`font-mono ${severityClass(issue.severity)}`}>
                            {issue.severity}
                          </span>
                          <button
                            type="button"
                            onClick={() => void handlePromoteHttpIssue(issue)}
                            className="px-2.5 py-1 text-xs font-medium text-[#1D4ED8] border border-slate-200 hover:bg-slate-50 rounded"
                          >
                            Promote to Finding
                          </button>
                        </div>
                      </div>
                      <p className="text-slate-700">{issue.technicalReason}</p>
                      <p className="text-slate-600">
                        <span className="font-semibold text-slate-800">Safe Check:</span>{' '}
                        {issue.safeVerification}
                      </p>
                      <p className="text-slate-600">
                        <span className="font-semibold text-slate-800">Remediation:</span>{' '}
                        {issue.remediation}
                      </p>
                    </div>
                  ))}
                  {inspectResult.issues.length === 0 && (
                    <div className="p-6 text-center text-sm text-[#15803D]">
                      No security anomalies detected in this capture.
                    </div>
                  )}
                </div>
              </section>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: JAVASCRIPT & SHADOW API MINER */}
      {tab === 'js_miner' && (
        <div className="space-y-6">
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  JavaScript Bundle &amp; Shadow API Static Miner
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Statically extract undocumented API/admin routes (cross-checked against OpenAPI),
                  GraphQL operations, DOM/postMessage sinks with line numbers, cloud buckets, and
                  client-side role flags.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setJsSource(SAMPLE_JS_BUNDLE)}
                className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-md"
              >
                Load Sample Webpack Chunk
              </button>
            </div>

            <form onSubmit={handleAnalyzeJs} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-end">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Authorized Base Origin (for importing extracted routes)
                  </label>
                  <input
                    type="text"
                    value={jsBaseOrigin}
                    onChange={(e) => setJsBaseOrigin(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                  />
                </div>
                <label className="inline-flex items-center gap-2 text-xs text-slate-700 pb-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={jsImportRoutes}
                    onChange={(e) => setJsImportRoutes(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Also import in-scope routes into Endpoint Inventory (via AuthorizationEngine)</span>
                </label>
              </div>

              <textarea
                rows={8}
                value={jsSource}
                onChange={(e) => setJsSource(e.target.value)}
                placeholder="Paste JavaScript source, chunk bundle, or frontend route definitions..."
                className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
              />

              <div className="flex flex-wrap items-center gap-4">
                <button
                  type="submit"
                  disabled={jsLoading || !activeProgram}
                  className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg"
                >
                  {jsLoading ? 'Mining JavaScript...' : 'Analyze JavaScript Bundle'}
                </button>
                {jsError && <span className="text-xs text-[#B91C1C]">{jsError}</span>}
                {jsImportRes && (
                  <span className="text-xs font-mono text-[#15803D]">
                    Imported {jsImportRes.importedEndpoints} authorized route(s) · Rejected{' '}
                    {jsImportRes.rejectedOutOfScope} out-of-scope
                  </span>
                )}
              </div>
            </form>
          </section>

          {jsResult && (
            <div className="space-y-6">
              <p className="text-xs font-mono text-slate-700 bg-white border border-slate-200 rounded-lg px-5 py-3">
                {jsResult.summary}
              </p>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
                {/* Extracted Routes */}
                <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-900">
                      Extracted API &amp; App Routes
                    </h3>
                    <span className="text-xs font-mono text-[#B45309]">
                      {jsResult.shadowRouteCount} undocumented
                    </span>
                  </div>
                  <div className="divide-y divide-slate-100 text-xs">
                    {jsResult.routes.map((r, i) => (
                      <div key={i} className="p-4 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-slate-900 break-all">
                            {r.methodHint} {r.path}
                          </span>
                          <span className="font-mono text-[11px] shrink-0 text-[#B45309]">
                            L{r.line}
                            {r.isShadowUndocumented ? ' · SHADOW' : ''}
                            {r.isAuthOrAdmin ? ' · PRIVILEGED' : ''}
                          </span>
                        </div>
                        <p className="font-mono text-[11px] text-slate-500 truncate">{r.context}</p>
                      </div>
                    ))}
                    {jsResult.routes.length === 0 && (
                      <p className="p-5 text-slate-500">No API paths matched in snippet.</p>
                    )}
                  </div>
                </section>

                {/* Client Sinks */}
                <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-900">
                      DOM, postMessage &amp; Client-Gate Sinks
                    </h3>
                    <span className="text-xs font-mono text-slate-500">{jsResult.sinks.length}</span>
                  </div>
                  <div className="divide-y divide-slate-100 text-xs">
                    {jsResult.sinks.map((s, i) => (
                      <div key={i} className="p-4 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-slate-900">{s.sink}</span>
                          <span className={`font-mono shrink-0 ${severityClass(s.severity)}`}>
                            {s.severity} · {s.cweId} · L{s.line}
                          </span>
                        </div>
                        <p className="font-mono text-[11px] text-slate-600 bg-slate-50 px-2 py-1 rounded">
                          {s.snippet}
                        </p>
                        <p className="text-slate-600">{s.guidance}</p>
                      </div>
                    ))}
                    {jsResult.sinks.length === 0 && (
                      <p className="p-5 text-slate-500">No high-interest client sinks detected.</p>
                    )}
                  </div>
                </section>
              </div>

              {(jsResult.graphqlOperations.length > 0 ||
                jsResult.cloudReferences.length > 0 ||
                jsResult.featureFlags.length > 0) && (
                <section className="bg-white border border-slate-200 rounded-lg p-6 grid grid-cols-1 md:grid-cols-3 gap-6 text-xs">
                  <div>
                    <h4 className="font-semibold text-slate-900 mb-2">
                      GraphQL Operations ({jsResult.graphqlOperations.length})
                    </h4>
                    <ul className="space-y-1 font-mono text-[11px] text-slate-700">
                      {jsResult.graphqlOperations.map((g, i) => (
                        <li key={i}>{g.type} {g.name} (L{g.line})</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <h4 className="font-semibold text-slate-900 mb-2">
                      Cloud Storage References ({jsResult.cloudReferences.length})
                    </h4>
                    <ul className="space-y-1 font-mono text-[11px] text-slate-700 break-all">
                      {jsResult.cloudReferences.map((c, i) => (
                        <li key={i}>[{c.provider}] {c.reference} (L{c.line})</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <h4 className="font-semibold text-slate-900 mb-2">
                      Feature Flags / Role Keys ({jsResult.featureFlags.length})
                    </h4>
                    <ul className="space-y-1 font-mono text-[11px] text-slate-700">
                      {jsResult.featureFlags.map((f, i) => (
                        <li key={i}>{f.name} (L{f.line})</li>
                      ))}
                    </ul>
                  </div>
                </section>
              )}
            </div>
          )}
        </div>
      )}

      {tab === 'graphql' && activeProgram && (
        <GraphqlAnalyzerTab
          programId={activeProgram.id}
          onRefreshGlobal={onRefreshGlobal}
          onOpenFindings={onOpenFindings}
        />
      )}

      {tab === 'surface_diff' && activeProgram && (
        <SurfaceDiffTab programId={activeProgram.id} />
      )}

      {tab === 'checklists' && activeProgram && (
        <OwaspChecklistTab programId={activeProgram.id} />
      )}
    </div>
  );
};
