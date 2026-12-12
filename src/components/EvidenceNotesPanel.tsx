import React, { useEffect, useState } from 'react';
import type {
  EvidenceRecord,
  EvidenceType,
  FindingRecord,
  ProgramSummary,
  ResearchNoteRecord,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface EvidenceNotesPanelProps {
  programs: ProgramSummary[];
  findings: FindingRecord[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefreshGlobal: () => Promise<void>;
}

const SAMPLE_REQ = `GET /v2/invoices/10492 HTTP/1.1
Host: api.acmecloud.example
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LWEifQ.signatureToRedact
Cookie: session=abc123secretvalue`;

const SAMPLE_RES = `HTTP/1.1 200 OK
Content-Type: application/json
X-Request-Id: req-99410

{"invoiceId": 10492, "status": "paid", "ownerAccount": "test-account-b"}`;

export const EvidenceNotesPanel: React.FC<EvidenceNotesPanelProps> = ({
  programs,
  findings,
  selectedProgramId,
  onSelectProgram,
  onRefreshGlobal,
}) => {
  const activeProgram = programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;
  const [activeTab, setActiveTab] = useState<'evidence' | 'notes'>('evidence');

  const [evidenceList, setEvidenceList] = useState<EvidenceRecord[]>([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);
  const [notes, setNotes] = useState<ResearchNoteRecord[]>([]);

  // Evidence creation state
  const [evTitle, setEvTitle] = useState('');
  const [evType, setEvType] = useState<EvidenceType>('HTTP_EXCHANGE');
  const [evFindingId, setEvFindingId] = useState('');
  const [evRequest, setEvRequest] = useState('');
  const [evResponse, setEvResponse] = useState('');
  const [evArtifactPath, setEvArtifactPath] = useState('');
  const [evNotice, setEvNotice] = useState<string | null>(null);
  const [evError, setEvError] = useState<string | null>(null);
  const [savingEv, setSavingEv] = useState(false);

  // Note creation state
  const [noteTitle, setNoteTitle] = useState('');
  const [noteFindingId, setNoteFindingId] = useState('');
  const [noteTags, setNoteTags] = useState('triage, manual-check');
  const [noteBody, setNoteBody] = useState('');
  const [savingNote, setSavingNote] = useState(false);

  const loadData = async (programId: string) => {
    const [ev, nt] = await Promise.all([api.listEvidence(programId), api.listNotes(programId)]);
    setEvidenceList(ev);
    setSelectedEvidenceId((prev) => (prev && ev.some((e) => e.id === prev) ? prev : (ev[0]?.id ?? null)));
    setNotes(nt);
  };

  useEffect(() => {
    if (activeProgram) void loadData(activeProgram.id);
  }, [activeProgram?.id]);

  const programFindings = findings.filter((f) => f.programId === activeProgram?.id);
  const selectedEvidence =
    evidenceList.find((e) => e.id === selectedEvidenceId) ?? evidenceList[0] ?? null;

  const handleSaveEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !evTitle.trim()) return;
    setSavingEv(true);
    setEvError(null);
    setEvNotice(null);
    try {
      const res = await api.createEvidence({
        programId: activeProgram.id,
        findingId: evFindingId || undefined,
        evidenceType: evType,
        title: evTitle.trim(),
        requestRaw: evRequest,
        responseRaw: evResponse,
        artifactPath: evArtifactPath.trim() || undefined,
      });
      setEvNotice(
        res.isDuplicate
          ? `Duplicate evidence detected via SHA-256 hash (${res.evidence.sha256Hash.slice(0, 12)}). Returned existing record.`
          : `Evidence vaulted with automatic redaction and SHA-256 digest ${res.evidence.sha256Hash.slice(0, 12)}.`,
      );
      setEvTitle('');
      setEvRequest('');
      setEvResponse('');
      setEvArtifactPath('');
      await Promise.all([loadData(activeProgram.id), onRefreshGlobal()]);
      setSelectedEvidenceId(res.evidence.id);
    } catch (err) {
      setEvError(err instanceof Error ? err.message : 'Failed to store evidence');
    } finally {
      setSavingEv(false);
    }
  };

  const handleSaveNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProgram || !noteTitle.trim() || !noteBody.trim()) return;
    setSavingNote(true);
    try {
      await api.createNote({
        programId: activeProgram.id,
        findingId: noteFindingId || undefined,
        title: noteTitle.trim(),
        body: noteBody.trim(),
        tags: noteTags
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
      });
      setNoteTitle('');
      setNoteBody('');
      await loadData(activeProgram.id);
    } finally {
      setSavingNote(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Evidence Vault &amp; Research Notes
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Store HTTP exchanges, logs, and screenshot references with automatic credential
            redaction, SHA-256 integrity hashing, and duplicate prevention.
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
      <div className="flex items-center gap-2 border-b border-slate-200 pb-3">
        <button
          type="button"
          onClick={() => setActiveTab('evidence')}
          className={`px-4 py-2 text-xs font-medium rounded-lg transition-colors ${
            activeTab === 'evidence'
              ? 'bg-[#0F172A] text-white'
              : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
          }`}
        >
          Evidence Vault ({evidenceList.length})
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('notes')}
          className={`px-4 py-2 text-xs font-medium rounded-lg transition-colors ${
            activeTab === 'notes'
              ? 'bg-[#0F172A] text-white'
              : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
          }`}
        >
          Research Notes ({notes.length})
        </button>
      </div>

      {activeTab === 'evidence' ? (
        <div className="space-y-6">
          {/* Capture Evidence Form */}
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-900">Capture New Evidence</h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Bearer tokens, JWTs, cookies, and API keys are automatically redacted before persistence.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setEvTitle('Cross-tenant invoice response capture (Account A)');
                  setEvRequest(SAMPLE_REQ);
                  setEvResponse(SAMPLE_RES);
                }}
                className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-md"
              >
                Load Sample HTTP Capture
              </button>
            </div>

            <form onSubmit={handleSaveEvidence} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Title</label>
                  <input
                    type="text"
                    required
                    value={evTitle}
                    onChange={(e) => setEvTitle(e.target.value)}
                    placeholder="e.g. GET /v2/invoices/10492 cross-account test"
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Evidence Type</label>
                  <select
                    value={evType}
                    onChange={(e) => setEvType(e.target.value as EvidenceType)}
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="HTTP_EXCHANGE">HTTP Exchange</option>
                    <option value="SCREENSHOT">Screenshot Reference</option>
                    <option value="SCANNER_OUTPUT">Scanner Output</option>
                    <option value="LOG_SNIPPET">Log Snippet</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Linked Finding (optional)
                  </label>
                  <select
                    value={evFindingId}
                    onChange={(e) => setEvFindingId(e.target.value)}
                    className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="">Unlinked program evidence</option>
                    {programFindings.map((f) => (
                      <option key={f.id} value={f.id}>
                        [{f.severity}] {f.title}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Raw Request (auto-redacted)
                  </label>
                  <textarea
                    rows={4}
                    value={evRequest}
                    onChange={(e) => setEvRequest(e.target.value)}
                    placeholder="Paste HTTP request..."
                    className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Raw Response / Log (auto-redacted)
                  </label>
                  <textarea
                    rows={4}
                    value={evResponse}
                    onChange={(e) => setEvResponse(e.target.value)}
                    placeholder="Paste HTTP response or scanner snippet..."
                    className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4">
                <input
                  type="text"
                  value={evArtifactPath}
                  onChange={(e) => setEvArtifactPath(e.target.value)}
                  placeholder="Optional screenshot/artifact reference path (e.g. evidence/invoice-idor.png)"
                  className="flex-1 min-w-[260px] px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                />
                <button
                  type="submit"
                  disabled={savingEv || !activeProgram || !evTitle.trim()}
                  className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg whitespace-nowrap"
                >
                  {savingEv ? 'Hashing & Vaulting...' : 'Store Redacted Evidence'}
                </button>
              </div>

              {evError && <p className="text-xs text-[#B91C1C]">{evError}</p>}
              {evNotice && <p className="text-xs text-[#15803D]">{evNotice}</p>}
            </form>
          </section>

          {/* Evidence Browser */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900">Vaulted Artifacts</h2>
                <span className="text-xs font-mono tabular-nums text-slate-500">
                  {evidenceList.length}
                </span>
              </div>
              <div className="divide-y divide-slate-100">
                {evidenceList.map((ev) => (
                  <button
                    key={ev.id}
                    type="button"
                    onClick={() => setSelectedEvidenceId(ev.id)}
                    className={`w-full text-left px-5 py-3.5 transition-colors ${
                      selectedEvidence?.id === ev.id ? 'bg-slate-50' : 'hover:bg-slate-50/60'
                    }`}
                  >
                    <p className="text-sm font-medium text-slate-900">{ev.title}</p>
                    <p className="mt-1 text-xs font-mono text-slate-500">
                      {ev.evidenceType} · SHA256:{ev.sha256Hash.slice(0, 12)} ·{' '}
                      {new Date(ev.capturedAt).toLocaleDateString()}
                    </p>
                  </button>
                ))}
                {evidenceList.length === 0 && (
                  <div className="p-6 text-center text-sm text-slate-500">
                    No evidence vaulted for this program yet.
                  </div>
                )}
              </div>
            </section>

            <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg p-6 space-y-4">
              {selectedEvidence ? (
                <>
                  <div className="pb-3 border-b border-slate-200">
                    <h3 className="text-base font-semibold text-slate-900">
                      {selectedEvidence.title}
                    </h3>
                    <p className="mt-1 text-xs font-mono text-slate-500 break-all">
                      SHA-256: {selectedEvidence.sha256Hash}
                    </p>
                    <p className="mt-1 text-xs text-[#15803D] font-medium">
                      Redaction enforced · Captured {new Date(selectedEvidence.capturedAt).toLocaleString()}
                    </p>
                  </div>

                  {selectedEvidence.artifactPath && (
                    <div className="text-xs">
                      <span className="font-semibold text-slate-700">Artifact Reference: </span>
                      <span className="font-mono text-slate-600">{selectedEvidence.artifactPath}</span>
                    </div>
                  )}

                  {selectedEvidence.redactedRequest && (
                    <div>
                      <h4 className="text-xs font-semibold text-slate-900 mb-1">Redacted Request</h4>
                      <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md text-xs font-mono text-slate-800 overflow-x-auto whitespace-pre-wrap">
                        {selectedEvidence.redactedRequest}
                      </pre>
                    </div>
                  )}

                  {selectedEvidence.redactedResponse && (
                    <div>
                      <h4 className="text-xs font-semibold text-slate-900 mb-1">Redacted Response</h4>
                      <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md text-xs font-mono text-slate-800 overflow-x-auto whitespace-pre-wrap">
                        {selectedEvidence.redactedResponse}
                      </pre>
                    </div>
                  )}
                </>
              ) : (
                <p className="text-sm text-slate-500 text-center py-8">
                  Select an artifact to inspect redacted content and integrity metadata.
                </p>
              )}
            </section>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Create Note */}
          <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6">
            <h2 className="text-base font-semibold text-slate-900 mb-4">Add Research Note</h2>
            <form onSubmit={handleSaveNote} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Title</label>
                <input
                  type="text"
                  required
                  value={noteTitle}
                  onChange={(e) => setNoteTitle(e.target.value)}
                  placeholder="e.g. Manual IDOR verification plan"
                  className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Linked Finding (optional)
                </label>
                <select
                  value={noteFindingId}
                  onChange={(e) => setNoteFindingId(e.target.value)}
                  className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg bg-white"
                >
                  <option value="">General program note</option>
                  {programFindings.map((f) => (
                    <option key={f.id} value={f.id}>
                      [{f.severity}] {f.title}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Tags (comma-separated)
                </label>
                <input
                  type="text"
                  value={noteTags}
                  onChange={(e) => setNoteTags(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Notes</label>
                <textarea
                  rows={5}
                  required
                  value={noteBody}
                  onChange={(e) => setNoteBody(e.target.value)}
                  placeholder="Record observations, test account boundaries, and manual hypotheses..."
                  className="w-full p-3 text-xs border border-slate-200 rounded-lg"
                />
              </div>

              <button
                type="submit"
                disabled={savingNote || !activeProgram}
                className="w-full px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg"
              >
                {savingNote ? 'Saving Note...' : 'Save Research Note'}
              </button>
            </form>
          </section>

          {/* Notes List */}
          <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
            <div className="px-6 py-4 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">Research Log</h2>
              <span className="text-xs font-mono tabular-nums text-slate-500">
                {notes.length} notes
              </span>
            </div>
            {notes.map((n) => (
              <article key={n.id} className="p-6 space-y-2">
                <div className="flex items-start justify-between gap-4">
                  <h3 className="text-sm font-semibold text-slate-900">{n.title}</h3>
                  <span className="text-xs font-mono tabular-nums text-slate-400 shrink-0">
                    {new Date(n.createdAt).toLocaleString()}
                  </span>
                </div>
                <p className="text-xs text-slate-700 whitespace-pre-line leading-relaxed">{n.body}</p>
                {n.tags.length > 0 && (
                  <p className="text-[11px] font-mono text-slate-500">
                    Tags: {n.tags.join(' · ')}
                  </p>
                )}
              </article>
            ))}
            {notes.length === 0 && (
              <div className="p-8 text-center text-sm text-slate-500">
                No research notes saved for this program yet.
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
};
