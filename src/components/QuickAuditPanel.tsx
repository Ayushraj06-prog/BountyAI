import React, { useState } from 'react';
import { ArrowRight, ShieldCheck, Upload } from 'lucide-react';
import type {
  AutoTriageResult,
  FindingSeverity,
  PassiveLiveAuditResult,
  ProgramSummary,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface QuickAuditPanelProps {
  programs: ProgramSummary[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefreshGlobal: () => Promise<void>;
  onNavigate: (section: 'hunting' | 'vulnerabilities' | 'reports' | 'scope') => void;
}

const SAMPLE_HAR_BUNDLE = JSON.stringify(
  {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'GET',
            url: 'https://api.acmecloud.example/v2/invoices/10492?expand=customer&redirect=/billing',
          },
          response: { status: 200 },
        },
        {
          request: {
            method: 'POST',
            url: 'https://api.acmecloud.example/v2/admin/export-users?role=admin',
          },
          response: { status: 200 },
        },
        {
          request: {
            method: 'GET',
            url: 'https://payments-internal.acmecloud.example/secret-pci',
          },
          response: { status: 403 },
        },
      ],
    },
  },
  null,
  2,
);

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

export const QuickAuditPanel: React.FC<QuickAuditPanelProps> = ({
  programs,
  selectedProgramId,
  onSelectProgram,
  onRefreshGlobal,
  onNavigate,
}) => {
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;
  const [tab, setTab] = useState<'triage' | 'passive'>('triage');

  // Auto-Triage File Pipeline state
  const [fileName, setFileName] = useState('');
  const [rawContent, setRawContent] = useState('');
  const [baseOrigin, setBaseOrigin] = useState('https://api.acmecloud.example');
  const [runAgentsWorkflow, setRunAgentsWorkflow] = useState(true);
  const [triageLoading, setTriageLoading] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);
  const [triageResult, setTriageResult] = useState<AutoTriageResult | null>(null);

  // Safe Passive Site Audit state
  const [targetUrl, setTargetUrl] = useState('https://portal.acmecloud.example');
  const [checkRobots, setCheckRobots] = useState(true);
  const [promoteFindings, setPromoteFindings] = useState(true);
  const [passiveLoading, setPassiveLoading] = useState(false);
  const [passiveError, setPassiveError] = useState<string | null>(null);
  const [passiveResult, setPassiveResult] = useState<PassiveLiveAuditResult | null>(null);

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 500_000) {
      setTriageError('File exceeds 500 KB limit. Trim or split large exports before uploading.');
      return;
    }
    setTriageError(null);
    setFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      setRawContent(typeof reader.result === 'string' ? reader.result : '');
    };
    reader.readAsText(file);
  };

  const handleRunAutoTriage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !rawContent.trim()) return;
    setTriageLoading(true);
    setTriageError(null);
    try {
      const res = await api.runAutoTriage({
        programId: activeProgram.id,
        fileName: fileName || undefined,
        rawContent,
        baseOrigin: baseOrigin.trim() || undefined,
        runAgentsWorkflow,
      });
      setTriageResult(res);
      await onRefreshGlobal();
    } catch (err) {
      setTriageError(err instanceof Error ? err.message : 'Auto-triage failed');
    } finally {
      setTriageLoading(false);
    }
  };

  const handleRunPassiveAudit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !targetUrl.trim()) return;
    setPassiveLoading(true);
    setPassiveError(null);
    try {
      const res = await api.runPassiveAudit({
        programId: activeProgram.id,
        targetUrl: targetUrl.trim(),
        checkRobotsAndSecurityTxt: checkRobots,
        promoteIssuesToFindings: promoteFindings,
      });
      setPassiveResult(res);
      await onRefreshGlobal();
    } catch (err) {
      setPassiveError(err instanceof Error ? err.message : 'Passive audit failed');
    } finally {
      setPassiveLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Quick Audit &amp; Auto-Triage
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Drop any browser HAR, OpenAPI spec, JS bundle, or scanner export to run the full
            intelligence pipeline in one click—or run a read-only passive check on an explicitly
            authorized URL.
          </p>
        </div>

        <select
          value={activeProgram?.id ?? ''}
          onChange={(e) => onSelectProgram(e.target.value)}
          className="px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
        >
          {programs.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} ({p.authorizationStatus})
            </option>
          ))}
        </select>
      </div>

      {/* Tab Switcher */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3">
        <button
          type="button"
          onClick={() => setTab('triage')}
          className={`px-4 py-2 text-xs font-medium rounded-lg transition-colors ${
            tab === 'triage'
              ? 'bg-[#0F172A] text-white'
              : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
          }`}
        >
          Drop-a-File Auto-Triage (Recommended)
        </button>
        <button
          type="button"
          onClick={() => setTab('passive')}
          className={`px-4 py-2 text-xs font-medium rounded-lg transition-colors ${
            tab === 'passive'
              ? 'bg-[#0F172A] text-white'
              : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
          }`}
        >
          Safe Passive Live Audit (Read-Only)
        </button>
      </div>

      {/* TAB 1: DROP-A-FILE AUTO-TRIAGE */}
      {tab === 'triage' && (
        <div className="space-y-6">
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  One-Click Drop-a-File Auto-Triage
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Automatically detects HAR, OpenAPI, Subfinder, httpx, Katana, Nuclei, OWASP ZAP,
                  Burp JSON, or JavaScript bundles, enforces scope, runs all 8 agents, and ranks
                  your top bug leads.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setFileName('sample-capture.har');
                  setRawContent(SAMPLE_HAR_BUNDLE);
                }}
                className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-md"
              >
                Load Sample HAR Capture
              </button>
            </div>

            <form onSubmit={handleRunAutoTriage} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-end">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Upload Export File (.har, .json, .js, .txt — max 500 KB)
                  </label>
                  <label className="flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium text-slate-700 bg-slate-50 hover:bg-slate-100 border border-dashed border-slate-300 rounded-lg cursor-pointer">
                    <Upload className="w-4 h-4 text-[#1D4ED8]" />
                    <span>{fileName ? `Loaded: ${fileName}` : 'Choose a file from your computer'}</span>
                    <input
                      type="file"
                      accept=".har,.json,.js,.mjs,.txt,.ndjson,.log"
                      onChange={handleFileUpload}
                      className="hidden"
                    />
                  </label>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Base Origin (only needed if uploading relative JS paths)
                  </label>
                  <input
                    type="text"
                    value={baseOrigin}
                    onChange={(e) => setBaseOrigin(e.target.value)}
                    placeholder="https://api.yourdomain.com"
                    className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                  />
                </div>
              </div>

              <textarea
                rows={6}
                value={rawContent}
                onChange={(e) => setRawContent(e.target.value)}
                placeholder="Or paste any HAR, OpenAPI JSON, Subfinder/httpx/Katana list, Nuclei/ZAP/Burp JSON, or JavaScript snippet here..."
                className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
              />

              <div className="flex flex-wrap items-center justify-between gap-4">
                <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={runAgentsWorkflow}
                    onChange={(e) => setRunAgentsWorkflow(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Automatically run 8-Agent Intelligence Workflow after import</span>
                </label>

                <button
                  type="submit"
                  disabled={triageLoading || !activeProgram || !rawContent.trim()}
                  className="px-5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg whitespace-nowrap"
                >
                  {triageLoading ? 'Running Full Auto-Triage...' : 'Run One-Click Auto-Triage'}
                </button>
              </div>

              {triageError && <p className="text-xs text-[#B91C1C]">{triageError}</p>}
            </form>
          </section>

          {triageResult && (
            <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200">
                <div>
                  <h3 className="text-base font-semibold text-slate-900">
                    Auto-Triage Complete · Format: {triageResult.detectedKind.toUpperCase()}
                  </h3>
                  <p className="mt-1 text-slate-600">{triageResult.summary}</p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('hunting')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg whitespace-nowrap"
                >
                  <span>Explore Top Leads in Bug Hunting Lab</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-5 gap-4 font-mono tabular-nums">
                <div>
                  <p className="text-slate-500 font-sans">Assets Added</p>
                  <p className="mt-1 text-lg font-bold text-slate-900">
                    {triageResult.assetsImported}
                  </p>
                </div>
                <div>
                  <p className="text-slate-500 font-sans">Endpoints Added</p>
                  <p className="mt-1 text-lg font-bold text-slate-900">
                    {triageResult.endpointsImported}
                  </p>
                </div>
                <div>
                  <p className="text-slate-500 font-sans">Findings Added</p>
                  <p className="mt-1 text-lg font-bold text-[#B45309]">
                    {triageResult.findingsImported}
                  </p>
                </div>
                <div>
                  <p className="text-slate-500 font-sans">Out-of-Scope Blocked</p>
                  <p className="mt-1 text-lg font-bold text-[#B91C1C]">
                    {triageResult.rejectedOutOfScope}
                  </p>
                </div>
                <div>
                  <p className="text-slate-500 font-sans">Agent Tasks Run</p>
                  <p className="mt-1 text-lg font-bold text-[#15803D]">
                    {triageResult.workflowTasksCompleted}
                  </p>
                </div>
              </div>

              {triageResult.priorities.prioritizedTargets.length > 0 && (
                <div>
                  <h4 className="font-semibold text-slate-900 mb-2">
                    Top Prioritized Investigation Leads
                  </h4>
                  <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                    {triageResult.priorities.prioritizedTargets.slice(0, 5).map((t) => (
                      <div key={t.endpointId} className="p-3 flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="font-mono font-semibold text-slate-900 break-all">
                            {t.httpMethod} {t.url}
                          </p>
                          <p className="text-slate-600 mt-0.5">{t.recommendedChecks[0]}</p>
                        </div>
                        <span className="font-mono tabular-nums font-bold text-[#B91C1C] shrink-0">
                          {t.priorityScore}/100
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </section>
          )}
        </div>
      )}

      {/* TAB 2: SAFE PASSIVE LIVE AUDIT */}
      {tab === 'passive' && (
        <div className="space-y-6">
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div className="flex items-start gap-3">
              <ShieldCheck className="w-5 h-5 text-[#15803D] shrink-0 mt-0.5" />
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Authorized Read-Only Passive Site Audit
                </h2>
                <p className="text-xs text-slate-600 mt-0.5 leading-relaxed">
                  Performs a single benign read-only HTTP GET against a URL strictly allowed by your
                  program&apos;s Scope Rules. Every DNS IP and redirect hop is checked against the
                  Authorization Engine and SSRF/private-IP blocklist. Active exploitation, fuzzing,
                  and attack payloads are strictly disabled.
                </p>
              </div>
            </div>

            <form onSubmit={handleRunPassiveAudit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Authorized Target URL (must match an active ALLOW rule in Scope Studio)
                </label>
                <input
                  type="url"
                  required
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  placeholder="https://yourdomain.com"
                  className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                />
              </div>

              <div className="flex flex-wrap items-center gap-6 text-xs text-slate-700">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={checkRobots}
                    onChange={(e) => setCheckRobots(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Also check /.well-known/security.txt &amp; /robots.txt (read-only)</span>
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={promoteFindings}
                    onChange={(e) => setPromoteFindings(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Save detected header/CORS/CSP weaknesses as UNVERIFIED findings</span>
                </label>
              </div>

              <div className="flex flex-wrap items-center gap-4">
                <button
                  type="submit"
                  disabled={passiveLoading || !activeProgram}
                  className="px-5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg"
                >
                  {passiveLoading ? 'Running Safe Passive Check...' : 'Run Safe Passive Audit'}
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('scope')}
                  className="text-xs font-medium text-[#1D4ED8] hover:underline"
                >
                  Need to add your domain to scope first?
                </button>
              </div>

              {passiveError && (
                <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-[#B91C1C]">
                  {passiveError}
                </div>
              )}
            </form>
          </section>

          {passiveResult && (
            <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200">
                <div>
                  <h3 className="text-base font-semibold text-slate-900">
                    HTTP {passiveResult.statusCode} · {passiveResult.finalUrl}
                  </h3>
                  <p className="mt-1 font-mono text-[11px] text-slate-500">
                    Resolved IPs: {passiveResult.resolvedIps.join(', ')} · security.txt:{' '}
                    {passiveResult.securityTxtFound ? 'Present' : 'Not found'} ·{' '}
                    {passiveResult.scriptUrlsDiscovered.length} script(s) ·{' '}
                    {passiveResult.promotedFindingsCount} finding(s) added
                  </p>
                </div>
                <span className="text-sm font-mono tabular-nums font-semibold text-slate-900">
                  Header Score: {passiveResult.httpInspection.securityHeaderScore}/100
                </span>
              </div>

              <div className="space-y-2">
                <h4 className="font-semibold text-slate-900">
                  Passive Security Observations ({passiveResult.httpInspection.issues.length})
                </h4>
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                  {passiveResult.httpInspection.issues.map((issue) => (
                    <div key={issue.id} className="p-3.5 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-900">{issue.title}</span>
                        <span className={`font-mono shrink-0 ${severityClass(issue.severity)}`}>
                          {issue.severity} · {issue.cweId}
                        </span>
                      </div>
                      <p className="text-slate-600">{issue.technicalReason}</p>
                      <p className="text-slate-500">Remediation: {issue.remediation}</p>
                    </div>
                  ))}
                  {passiveResult.httpInspection.issues.length === 0 && (
                    <p className="p-4 text-[#15803D]">
                      No header, cookie, CORS, or error-leakage weaknesses detected.
                    </p>
                  )}
                </div>
              </div>

              {passiveResult.robotsPathsDiscovered.length > 0 && (
                <div>
                  <h4 className="font-semibold text-slate-900 mb-1">
                    Paths Mentioned in robots.txt ({passiveResult.robotsPathsDiscovered.length})
                  </h4>
                  <p className="font-mono text-[11px] text-slate-600">
                    {passiveResult.robotsPathsDiscovered.join(' · ')}
                  </p>
                </div>
              )}
            </section>
          )}
        </div>
      )}
    </div>
  );
};
