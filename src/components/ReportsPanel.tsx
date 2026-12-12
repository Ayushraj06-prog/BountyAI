import React, { useEffect, useState } from 'react';
import type {
  BountySubmissionRecord,
  BountySubmissionStats,
  BountySubmissionStatus,
  FindingRecord,
  FindingSeverity,
  ProgramSummary,
  ReportExportFormat,
  ReportRecord,
  ReportTemplateType,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface ReportsPanelProps {
  programs: ProgramSummary[];
  findings: FindingRecord[];
  selectedProgramId: string | null;
  initialFindingId?: string | null;
  onSelectProgram: (id: string) => void;
  onRefreshGlobal: () => Promise<void>;
}

const SUBMISSION_STATUSES: BountySubmissionStatus[] = [
  'DRAFT',
  'SUBMITTED',
  'TRIAGED',
  'RESOLVED',
  'DUPLICATE',
  'INFORMATIVE',
  'NA',
];

function statusTone(status: BountySubmissionStatus): string {
  if (status === 'RESOLVED') return 'text-[#15803D] font-semibold';
  if (status === 'TRIAGED') return 'text-[#1D4ED8] font-semibold';
  if (status === 'SUBMITTED') return 'text-[#B45309] font-medium';
  if (status === 'DUPLICATE' || status === 'INFORMATIVE' || status === 'NA') {
    return 'text-slate-500';
  }
  return 'text-slate-700';
}

export const ReportsPanel: React.FC<ReportsPanelProps> = ({
  programs,
  findings,
  selectedProgramId,
  initialFindingId,
  onSelectProgram,
  onRefreshGlobal,
}) => {
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;
  const programFindings = findings.filter((f) => f.programId === activeProgram?.id);

  const [panelTab, setPanelTab] = useState<'generator' | 'tracker'>('generator');

  // Report Generator state
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [findingId, setFindingId] = useState(initialFindingId ?? '');
  const [exportFormat, setExportFormat] = useState<ReportExportFormat>('MARKDOWN');
  const [template, setTemplate] = useState<ReportTemplateType>('HACKERONE');
  const [preconditions, setPreconditions] = useState(
    'Two separate authorized researcher-owned test accounts within program scope.',
  );
  const [reproStepsText, setReproStepsText] = useState(
    'Authenticate as Test Account A and capture an authorized session token.\nRequest a resource identifier owned by Test Account B on the documented endpoint.\nVerify whether the API enforces server-side object ownership checks.',
  );
  const [securityImpact, setSecurityImpact] = useState('');
  const [generating, setGenerating] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Bounty & Submission Tracker state
  const [submissions, setSubmissions] = useState<BountySubmissionRecord[]>([]);
  const [stats, setStats] = useState<BountySubmissionStats>({
    totalSubmissions: 0,
    triagedOrResolved: 0,
    resolvedCount: 0,
    duplicateOrInformative: 0,
    acceptanceRatePct: 0,
    totalBountyUsd: 0,
  });
  const [filterAllPrograms, setFilterAllPrograms] = useState(true);
  const [subFindingId, setSubFindingId] = useState('');
  const [subPlatform, setSubPlatform] = useState('HackerOne');
  const [subRef, setSubRef] = useState('');
  const [subTitle, setSubTitle] = useState('');
  const [subVrt, setSubVrt] = useState('');
  const [subSeverity, setSubSeverity] = useState<FindingSeverity>('HIGH');
  const [subStatus, setSubStatus] = useState<BountySubmissionStatus>('SUBMITTED');
  const [subBountyUsd, setSubBountyUsd] = useState('0');
  const [subNotes, setSubNotes] = useState('');
  const [subSaving, setSubSaving] = useState(false);
  const [subError, setSubError] = useState<string | null>(null);
  const [bountyDrafts, setBountyDrafts] = useState<Record<string, string>>({});

  useEffect(() => {
    if (initialFindingId && programFindings.some((f) => f.id === initialFindingId)) {
      setFindingId(initialFindingId);
    } else if (!findingId && programFindings[0]) {
      setFindingId(programFindings[0].id);
    }
  }, [initialFindingId, activeProgram?.id, findings.length]);

  const loadReports = async (programId: string) => {
    const list = await api.listReports(programId);
    setReports(list);
    setSelectedReportId((prev) =>
      prev && list.some((r) => r.id === prev) ? prev : (list[0]?.id ?? null),
    );
  };

  const loadSubmissions = async (programId?: string) => {
    const data = await api.listSubmissions(programId);
    setSubmissions(data.submissions);
    setStats(data.stats);
    const nextDrafts: Record<string, string> = {};
    for (const s of data.submissions) {
      nextDrafts[s.id] = String(s.bountyUsd);
    }
    setBountyDrafts(nextDrafts);
  };

  useEffect(() => {
    if (activeProgram) void loadReports(activeProgram.id);
  }, [activeProgram?.id]);

  useEffect(() => {
    void loadSubmissions(filterAllPrograms ? undefined : activeProgram?.id);
  }, [filterAllPrograms, activeProgram?.id]);

  const activeReport = reports.find((r) => r.id === selectedReportId) ?? reports[0] ?? null;

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!findingId || !activeProgram) return;
    setGenerating(true);
    setError(null);
    try {
      const steps = reproStepsText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const created = await api.generateReport({
        findingId,
        exportFormat,
        template,
        preconditions: preconditions.trim() || undefined,
        reproductionSteps: steps.length > 0 ? steps : undefined,
        securityImpact: securityImpact.trim() || undefined,
      });
      await Promise.all([loadReports(activeProgram.id), onRefreshGlobal()]);
      setSelectedReportId(created.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report generation failed');
    } finally {
      setGenerating(false);
    }
  };

  const handleCopyReport = async (report: ReportRecord) => {
    try {
      await navigator.clipboard.writeText(report.content);
      setCopiedId(report.id);
      window.setTimeout(() => setCopiedId(null), 1800);
    } catch {
      setError('Unable to copy to clipboard in this browser context.');
    }
  };

  const handleDownload = (report: ReportRecord) => {
    const ext =
      report.exportFormat === 'HTML'
        ? 'html'
        : report.exportFormat === 'JSON'
          ? 'json'
          : 'md';
    const mime =
      report.exportFormat === 'HTML'
        ? 'text/html;charset=utf-8'
        : report.exportFormat === 'JSON'
          ? 'application/json;charset=utf-8'
          : 'text/markdown;charset=utf-8';
    const blob = new Blob([report.content], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${report.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 48)}.${ext}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const handlePrefillSubmissionFromFinding = (selectedId: string) => {
    setSubFindingId(selectedId);
    const found = programFindings.find((f) => f.id === selectedId);
    if (!found) return;
    setSubTitle(found.title);
    setSubSeverity(found.severity);
    setSubVrt(found.vulnerabilityCategory);
    if (activeProgram?.platform) {
      setSubPlatform(activeProgram.platform);
    }
  };

  const handleCreateSubmission = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !subTitle.trim()) return;
    setSubSaving(true);
    setSubError(null);
    try {
      await api.createSubmission({
        programId: activeProgram.id,
        findingId: subFindingId || null,
        platform: subPlatform,
        externalRef: subRef.trim() || undefined,
        title: subTitle.trim(),
        vrtCategory: subVrt.trim() || undefined,
        severity: subSeverity,
        status: subStatus,
        bountyUsd: Number(subBountyUsd) || 0,
        notes: subNotes.trim() || undefined,
      });
      setSubTitle('');
      setSubRef('');
      setSubVrt('');
      setSubBountyUsd('0');
      setSubNotes('');
      setSubFindingId('');
      await loadSubmissions(filterAllPrograms ? undefined : activeProgram.id);
    } catch (err) {
      setSubError(err instanceof Error ? err.message : 'Unable to log submission');
    } finally {
      setSubSaving(false);
    }
  };

  const handleUpdateSubmission = async (
    id: string,
    patch: Partial<{ status: BountySubmissionStatus; bountyUsd: number }>,
  ) => {
    setSubError(null);
    try {
      await api.updateSubmission(id, patch);
      await loadSubmissions(filterAllPrograms ? undefined : activeProgram?.id);
    } catch (err) {
      setSubError(err instanceof Error ? err.message : 'Unable to update submission');
    }
  };

  const handleDeleteSubmission = async (id: string) => {
    setSubError(null);
    try {
      await api.deleteSubmission(id);
      await loadSubmissions(filterAllPrograms ? undefined : activeProgram?.id);
    } catch (err) {
      setSubError(err instanceof Error ? err.message : 'Unable to delete submission');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Reports &amp; Bounty Tracker
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Generate HackerOne-ready and Bugcrowd VRT-mapped disclosure reports, then track every
            submission lifecycle, triage acceptance rate, and payout in one workspace.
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

      {/* Top-Level Tab Switcher */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3">
        <button
          type="button"
          onClick={() => setPanelTab('generator')}
          className={`px-4 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
            panelTab === 'generator'
              ? 'bg-[#0F172A] text-white'
              : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
          }`}
        >
          Report Generator (HackerOne / Bugcrowd VRT)
        </button>
        <button
          type="button"
          onClick={() => setPanelTab('tracker')}
          className={`px-4 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
            panelTab === 'tracker'
              ? 'bg-[#0F172A] text-white'
              : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
          }`}
        >
          Bounty &amp; Submission Tracker ({stats.totalSubmissions})
        </button>
      </div>

      {panelTab === 'generator' && (
        <>
          {/* Report Builder */}
          <section className="bg-white border border-slate-200 rounded-lg p-6">
            <h2 className="text-base font-semibold text-slate-900 mb-4">Generate Report</h2>
            <form onSubmit={handleGenerate} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
                <div className="md:col-span-6">
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Target Finding
                  </label>
                  <select
                    value={findingId}
                    onChange={(e) => setFindingId(e.target.value)}
                    required
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="">Select a finding...</option>
                    {programFindings.map((f) => (
                      <option key={f.id} value={f.id}>
                        [{f.severity} · {f.validationStatus}] {f.title}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="md:col-span-3">
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Platform Template
                  </label>
                  <select
                    value={template}
                    onChange={(e) => setTemplate(e.target.value as ReportTemplateType)}
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="HACKERONE">HackerOne Ready</option>
                    <option value="BUGCROWD">Bugcrowd + VRT Mapping</option>
                    <option value="STANDARD">Standard Disclosure</option>
                  </select>
                </div>

                <div className="md:col-span-3">
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Export Format
                  </label>
                  <select
                    value={exportFormat}
                    onChange={(e) => setExportFormat(e.target.value as ReportExportFormat)}
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="MARKDOWN">Markdown (.md)</option>
                    <option value="HTML">HTML (.html)</option>
                    <option value="JSON">Structured JSON (.json)</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Preconditions
                  </label>
                  <textarea
                    rows={3}
                    value={preconditions}
                    onChange={(e) => setPreconditions(e.target.value)}
                    className="w-full p-2.5 text-xs border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Reproduction Steps (one per line)
                  </label>
                  <textarea
                    rows={3}
                    value={reproStepsText}
                    onChange={(e) => setReproStepsText(e.target.value)}
                    className="w-full p-2.5 text-xs border border-slate-200 rounded-lg"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4">
                <input
                  type="text"
                  value={securityImpact}
                  onChange={(e) => setSecurityImpact(e.target.value)}
                  placeholder="Optional custom security impact statement..."
                  className="flex-1 min-w-[260px] px-3 py-2 text-xs border border-slate-200 rounded-lg"
                />
                <button
                  type="submit"
                  disabled={generating || !findingId}
                  className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg whitespace-nowrap"
                >
                  {generating ? 'Compiling Report...' : 'Generate Report'}
                </button>
              </div>
              {error && <p className="text-xs text-[#B91C1C]">{error}</p>}
            </form>
          </section>

          {/* Report History & Preview */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <section className="lg:col-span-4 bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900">Generated Reports</h2>
                <span className="text-xs font-mono tabular-nums text-slate-500">
                  {reports.length}
                </span>
              </div>
              <div className="divide-y divide-slate-100">
                {reports.map((r) => (
                  <button
                    key={r.id}
                    type="button"
                    onClick={() => setSelectedReportId(r.id)}
                    className={`w-full text-left px-5 py-3.5 transition-colors ${
                      activeReport?.id === r.id ? 'bg-slate-50' : 'hover:bg-slate-50/60'
                    }`}
                  >
                    <p className="text-sm font-medium text-slate-900 truncate">{r.title}</p>
                    <p className="mt-1 text-xs font-mono text-slate-500">
                      {r.exportFormat} · {r.validationStatus} ·{' '}
                      {new Date(r.createdAt).toLocaleDateString()}
                    </p>
                  </button>
                ))}
                {reports.length === 0 && (
                  <div className="p-6 text-center text-sm text-slate-500">
                    No reports generated for this program yet.
                  </div>
                )}
              </div>
            </section>

            <section className="lg:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
              {activeReport ? (
                <>
                  <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-900">{activeReport.title}</h3>
                      <p className="text-xs font-mono text-slate-500 mt-0.5">
                        Format: {activeReport.exportFormat} · Validation:{' '}
                        {activeReport.validationStatus} ·{' '}
                        {new Date(activeReport.createdAt).toLocaleString()}
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => void handleCopyReport(activeReport)}
                        className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                      >
                        {copiedId === activeReport.id ? 'Copied' : 'Copy Text'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDownload(activeReport)}
                        className="px-3.5 py-1.5 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md whitespace-nowrap"
                      >
                        Download {activeReport.exportFormat}
                      </button>
                    </div>
                  </div>

                  <div className="p-6">
                    {activeReport.exportFormat === 'HTML' ? (
                      <iframe
                        title={`Report preview: ${activeReport.title}`}
                        sandbox=""
                        srcDoc={activeReport.content}
                        className="w-full h-[520px] border border-slate-200 rounded-md bg-white"
                      />
                    ) : (
                      <pre className="p-4 bg-slate-50 border border-slate-200 rounded-md text-xs font-mono text-slate-800 overflow-x-auto max-h-[520px] whitespace-pre-wrap">
                        {activeReport.content}
                      </pre>
                    )}
                  </div>
                </>
              ) : (
                <div className="p-10 text-center text-sm text-slate-500">
                  Select a report on the left or generate a new disclosure report above.
                </div>
              )}
            </section>
          </div>
        </>
      )}

      {panelTab === 'tracker' && (
        <div className="space-y-6">
          {/* KPI Strip */}
          <section className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="bg-white border border-slate-200 rounded-lg p-5">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">
                Total Bounties Earned
              </p>
              <p className="mt-1.5 text-2xl font-mono tabular-nums font-bold text-[#15803D]">
                ${stats.totalBountyUsd.toLocaleString()}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-5">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">
                Triaged / Resolved
              </p>
              <p className="mt-1.5 text-2xl font-mono tabular-nums font-bold text-slate-900">
                {stats.triagedOrResolved}{' '}
                <span className="text-xs font-normal text-slate-500">
                  ({stats.resolvedCount} resolved)
                </span>
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-5">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">
                Acceptance Rate
              </p>
              <p className="mt-1.5 text-2xl font-mono tabular-nums font-bold text-[#1D4ED8]">
                {stats.acceptanceRatePct}%
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-5">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">
                Logged Submissions
              </p>
              <p className="mt-1.5 text-2xl font-mono tabular-nums font-bold text-slate-900">
                {stats.totalSubmissions}
              </p>
            </div>
          </section>

          {/* Log New Submission Form */}
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-base font-semibold text-slate-900">Log Bounty Submission</h2>
              <div className="flex items-center gap-2 text-xs">
                <label className="inline-flex items-center gap-1.5 text-slate-600 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={filterAllPrograms}
                    onChange={(e) => setFilterAllPrograms(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  Show submissions across all programs
                </label>
              </div>
            </div>

            <form onSubmit={handleCreateSubmission} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                <div className="md:col-span-4">
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Prefill from Finding (Optional)
                  </label>
                  <select
                    value={subFindingId}
                    onChange={(e) => handlePrefillSubmissionFromFinding(e.target.value)}
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-md bg-white"
                  >
                    <option value="">Manual entry...</option>
                    {programFindings.map((f) => (
                      <option key={f.id} value={f.id}>
                        [{f.severity}] {f.title}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="md:col-span-5">
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Submission Title
                  </label>
                  <input
                    type="text"
                    required
                    value={subTitle}
                    onChange={(e) => setSubTitle(e.target.value)}
                    placeholder="e.g. Cross-tenant IDOR on /v2/invoices/{id}"
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-md"
                  />
                </div>

                <div className="md:col-span-3">
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Platform &amp; Report ID
                  </label>
                  <div className="flex gap-1.5">
                    <select
                      value={subPlatform}
                      onChange={(e) => setSubPlatform(e.target.value)}
                      className="w-1/2 px-2 py-2 text-xs border border-slate-200 rounded-md bg-white"
                    >
                      <option value="HackerOne">HackerOne</option>
                      <option value="Bugcrowd">Bugcrowd</option>
                      <option value="Intigriti">Intigriti</option>
                      <option value="YesWeHack">YesWeHack</option>
                      <option value="Direct / Private">Direct</option>
                    </select>
                    <input
                      type="text"
                      value={subRef}
                      onChange={(e) => setSubRef(e.target.value)}
                      placeholder="#2489102"
                      className="w-1/2 px-2 py-2 text-xs font-mono border border-slate-200 rounded-md"
                    />
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                <div className="md:col-span-4">
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    VRT / Category
                  </label>
                  <input
                    type="text"
                    value={subVrt}
                    onChange={(e) => setSubVrt(e.target.value)}
                    placeholder="e.g. Broken Access Control > IDOR"
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-md"
                  />
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs font-medium text-slate-700 mb-1">Severity</label>
                  <select
                    value={subSeverity}
                    onChange={(e) => setSubSeverity(e.target.value as FindingSeverity)}
                    className="w-full px-2.5 py-2 text-xs border border-slate-200 rounded-md bg-white"
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                    <option value="INFO">INFO</option>
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs font-medium text-slate-700 mb-1">Status</label>
                  <select
                    value={subStatus}
                    onChange={(e) => setSubStatus(e.target.value as BountySubmissionStatus)}
                    className="w-full px-2.5 py-2 text-xs border border-slate-200 rounded-md bg-white"
                  >
                    {SUBMISSION_STATUSES.map((st) => (
                      <option key={st} value={st}>
                        {st}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Bounty ($USD)
                  </label>
                  <input
                    type="number"
                    min={0}
                    step="1"
                    value={subBountyUsd}
                    onChange={(e) => setSubBountyUsd(e.target.value)}
                    className="w-full px-2.5 py-2 text-xs font-mono tabular-nums border border-slate-200 rounded-md"
                  />
                </div>
                <div className="md:col-span-2 flex items-end">
                  <button
                    type="submit"
                    disabled={subSaving || !subTitle.trim() || !activeProgram}
                    className="w-full px-3 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md disabled:opacity-50 whitespace-nowrap"
                  >
                    {subSaving ? 'Saving...' : 'Log Submission'}
                  </button>
                </div>
              </div>

              <input
                type="text"
                value={subNotes}
                onChange={(e) => setSubNotes(e.target.value)}
                placeholder="Optional triage notes or retest feedback (auto-redacted)..."
                className="w-full px-3 py-2 text-xs border border-slate-200 rounded-md"
              />
              {subError && <p className="text-xs text-[#B91C1C]">{subError}</p>}
            </form>
          </section>

          {/* Submissions Ledger Table */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900">Submission Ledger</h3>
              <span className="text-xs font-mono tabular-nums text-slate-500">
                {submissions.length} records
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-2.5">Submission &amp; Program</th>
                    <th className="px-4 py-2.5">Platform / Ref</th>
                    <th className="px-4 py-2.5">Severity</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Bounty ($USD)</th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {submissions.map((sub) => (
                    <tr key={sub.id} className="align-middle">
                      <td className="px-4 py-3">
                        <p className="font-medium text-slate-900">{sub.title}</p>
                        <p className="text-[11px] text-slate-500 mt-0.5">
                          {sub.programName ?? sub.programId}
                          {sub.vrtCategory ? ` · ${sub.vrtCategory}` : ''}
                        </p>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-700 whitespace-nowrap">
                        {sub.platform}
                        {sub.externalRef ? ` · ${sub.externalRef}` : ''}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-700 whitespace-nowrap">
                        {sub.severity}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <select
                          value={sub.status}
                          onChange={(e) =>
                            void handleUpdateSubmission(sub.id, {
                              status: e.target.value as BountySubmissionStatus,
                            })
                          }
                          className={`px-2 py-1 text-xs border border-slate-200 rounded bg-white ${statusTone(sub.status)}`}
                        >
                          {SUBMISSION_STATUSES.map((st) => (
                            <option key={st} value={st}>
                              {st}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <input
                            type="number"
                            min={0}
                            step="1"
                            value={bountyDrafts[sub.id] ?? String(sub.bountyUsd)}
                            onChange={(e) =>
                              setBountyDrafts((prev) => ({ ...prev, [sub.id]: e.target.value }))
                            }
                            className="w-24 px-2 py-1 text-xs font-mono tabular-nums border border-slate-200 rounded"
                          />
                          <button
                            type="button"
                            onClick={() =>
                              void handleUpdateSubmission(sub.id, {
                                bountyUsd: Number(bountyDrafts[sub.id]) || 0,
                              })
                            }
                            className="px-2 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-200 rounded hover:bg-slate-50"
                          >
                            Save
                          </button>
                        </div>
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => void handleDeleteSubmission(sub.id)}
                          className="text-xs text-[#B91C1C] hover:underline"
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                  {submissions.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                        No bounty submissions logged yet. Use the form above to track your
                        HackerOne, Bugcrowd, or private program reports and payouts.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
