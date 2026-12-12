import React, { useEffect, useState } from 'react';
import type {
  FindingRecord,
  ProgramSummary,
  ReportExportFormat,
  ReportRecord,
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

  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);

  const [findingId, setFindingId] = useState(initialFindingId ?? '');
  const [exportFormat, setExportFormat] = useState<ReportExportFormat>('MARKDOWN');
  const [preconditions, setPreconditions] = useState(
    'Two separate authorized researcher-owned test accounts within program scope.',
  );
  const [reproStepsText, setReproStepsText] = useState(
    'Authenticate as Test Account A and capture an authorized session token.\nRequest a resource identifier owned by Test Account B on the documented endpoint.\nVerify whether the API enforces server-side object ownership checks.',
  );
  const [securityImpact, setSecurityImpact] = useState('');
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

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

  useEffect(() => {
    if (activeProgram) void loadReports(activeProgram.id);
  }, [activeProgram?.id]);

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

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Vulnerability Report Generator
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Generate disclosure-ready reports in Markdown, escaped HTML, and structured JSON with
            redacted evidence, CWE/CVSS classification, and explicit validation status banners.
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

      {/* Report Builder */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <h2 className="text-base font-semibold text-slate-900 mb-4">Generate Report</h2>
        <form onSubmit={handleGenerate} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2">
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

            <div>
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
              <label className="block text-xs font-medium text-slate-700 mb-1">Preconditions</label>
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
            <span className="text-xs font-mono tabular-nums text-slate-500">{reports.length}</span>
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
                    Format: {activeReport.exportFormat} · Validation: {activeReport.validationStatus}{' '}
                    · {new Date(activeReport.createdAt).toLocaleString()}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => handleDownload(activeReport)}
                  className="px-3.5 py-1.5 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md whitespace-nowrap"
                >
                  Download {activeReport.exportFormat}
                </button>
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
    </div>
  );
};
