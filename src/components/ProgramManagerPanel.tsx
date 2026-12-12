import React, { useState } from 'react';
import { Check, FileText, Trash2 } from 'lucide-react';
import type {
  AuthorizationStatus,
  PolicyParseResult,
  ProgramSummary,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';
import { PlatformImportCard } from './PlatformImportCard.tsx';

interface ProgramManagerPanelProps {
  programs: ProgramSummary[];
  selectedProgramId: string | null;
  onSelectProgram: (id: string) => void;
  onRefresh: () => Promise<void>;
  showCreateModal: boolean;
  onCloseCreateModal: () => void;
  onOpenScopeStudio: (programId: string) => void;
}

const SAMPLE_POLICY = `In-Scope Assets:
- *.app.finbank.example
- api.finbank.example
- https://portal.finbank.example/v2/
- 203.0.113.0/24

Out-of-Scope Exclusions:
- legacy-admin.app.finbank.example
- *.staging.finbank.example

Testing Restrictions:
- Do not perform denial of service, brute force, or automated credential attacks.
- Maximum 45 requests per minute per researcher.
- Partner-hosted SSO gateways may be tested on a case-by-case basis with prior written approval.`;

export const ProgramManagerPanel: React.FC<ProgramManagerPanelProps> = ({
  programs,
  selectedProgramId,
  onSelectProgram,
  onRefresh,
  showCreateModal,
  onCloseCreateModal,
  onOpenScopeStudio,
}) => {
  const activeProgram =
    programs.find((p) => p.id === selectedProgramId) ?? programs[0] ?? null;

  // Create Program Form State
  const [name, setName] = useState('');
  const [platform, setPlatform] = useState('Direct / Private');
  const [description, setDescription] = useState('');
  const [authorizationStatus, setAuthorizationStatus] = useState<AuthorizationStatus>('DRAFT');
  const [rateLimitPerMinute, setRateLimitPerMinute] = useState(60);
  const [requestBudget, setRequestBudget] = useState(5000);
  const [allowLocalLab, setAllowLocalLab] = useState(false);
  const [safeHarborUrl, setSafeHarborUrl] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Policy Import State
  const [policyDraft, setPolicyDraft] = useState('');
  const [parsePreview, setParsePreview] = useState<PolicyParseResult | null>(null);
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);
  const [showPlatformImporter, setShowPlatformImporter] = useState(true);

  const handleCreateProgram = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSubmitting(true);
    try {
      const created = await api.createProgram({
        name,
        platform,
        description,
        authorizationStatus,
        rateLimitPerMinute,
        requestBudget,
        allowLocalLab,
        safeHarborUrl,
      });
      await onRefresh();
      onSelectProgram(created.id);
      setName('');
      setDescription('');
      setSafeHarborUrl('');
      setAllowLocalLab(false);
      setAuthorizationStatus('DRAFT');
      onCloseCreateModal();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to create program');
    } finally {
      setSubmitting(false);
    }
  };

  const handleStatusChange = async (programId: string, status: AuthorizationStatus) => {
    await api.updateProgram(programId, { authorizationStatus: status });
    await onRefresh();
  };

  const handleLocalLabToggle = async (programId: string, nextValue: boolean) => {
    await api.updateProgram(programId, { allowLocalLab: nextValue });
    await onRefresh();
  };

  const handleResetBudget = async (programId: string) => {
    await api.updateProgram(programId, { requestsConsumed: 0 });
    await onRefresh();
  };

  const handleDeleteProgram = async (programId: string) => {
    await api.deleteProgram(programId);
    setDeleteConfirmId(null);
    await onRefresh();
  };

  const handlePreviewParse = async () => {
    if (!activeProgram || !policyDraft.trim()) return;
    setPolicyBusy(true);
    setPolicyNotice(null);
    try {
      const preview = await api.parsePolicyPreview(activeProgram.id, policyDraft);
      setParsePreview(preview);
    } catch (err) {
      setPolicyNotice(err instanceof Error ? err.message : 'Policy parse failed');
    } finally {
      setPolicyBusy(false);
    }
  };

  const handleImportPolicy = async () => {
    if (!activeProgram || !policyDraft.trim()) return;
    setPolicyBusy(true);
    setPolicyNotice(null);
    try {
      const result = await api.importPolicy(activeProgram.id, policyDraft, true);
      setParsePreview(result.parsed);
      setPolicyNotice(
        `Saved policy v${result.policy.version}: added ${result.addedRules.length} scope rule(s), skipped ${result.skippedDuplicates} duplicate(s), opened ${result.createdApprovals} human approval item(s).`,
      );
      await onRefresh();
    } catch (err) {
      setPolicyNotice(err instanceof Error ? err.message : 'Policy import failed');
    } finally {
      setPolicyBusy(false);
    }
  };

  const handleResolveFlag = async (programId: string, flagId: string) => {
    await api.resolveAmbiguityFlag(programId, flagId);
    await onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Program &amp; Policy Manager
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Import live programs directly from HackerOne &amp; Bugcrowd, or maintain manual
            authorization records, rate limits, request budgets, and parsed policy restrictions.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setShowPlatformImporter((prev) => !prev)}
          className="px-4 py-2 text-xs font-medium text-[#1D4ED8] bg-white border border-slate-200 hover:bg-slate-50 rounded-lg whitespace-nowrap shrink-0 self-start md:self-auto"
        >
          {showPlatformImporter
            ? 'Hide HackerOne / Bugcrowd Sync'
            : 'Import from HackerOne / Bugcrowd'}
        </button>
      </div>

      {showPlatformImporter && (
        <PlatformImportCard
          activeProgram={activeProgram}
          onImported={async (res) => {
            await onRefresh();
            onSelectProgram(res.program.id);
          }}
          onOpenScopeStudio={onOpenScopeStudio}
        />
      )}

      {/* Inline Create Program Form (triggered from Top Bar "New Program") */}
      {showCreateModal && (
        <section className="bg-white border border-slate-300 rounded-lg p-6">
          <div className="flex items-center justify-between pb-4 mb-5 border-b border-slate-200">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Register Bug Bounty Program</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Programs start in Draft by default until explicit written authorization is confirmed.
              </p>
            </div>
            <button
              type="button"
              onClick={onCloseCreateModal}
              className="text-xs font-medium text-slate-500 hover:text-slate-900 px-2 py-1"
            >
              Cancel
            </button>
          </div>

          <form onSubmit={handleCreateProgram} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Program Name</label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g., Meridian Cloud Security"
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Platform / Source</label>
                <input
                  type="text"
                  value={platform}
                  onChange={(e) => setPlatform(e.target.value)}
                  placeholder="HackerOne / Bugcrowd / Direct"
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Authorization Status</label>
                <select
                  value={authorizationStatus}
                  onChange={(e) => setAuthorizationStatus(e.target.value as AuthorizationStatus)}
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                >
                  <option value="DRAFT">Draft (Deny all)</option>
                  <option value="AUTHORIZED">Authorized (Enforce scope)</option>
                  <option value="PAUSED">Paused (Deny all)</option>
                  <option value="REVOKED">Revoked (Deny all)</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Rate Limit (requests / min)
                </label>
                <input
                  type="number"
                  min={1}
                  max={10000}
                  value={rateLimitPerMinute}
                  onChange={(e) => setRateLimitPerMinute(Number(e.target.value))}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Session Request Budget
                </label>
                <input
                  type="number"
                  min={1}
                  max={1000000}
                  value={requestBudget}
                  onChange={(e) => setRequestBudget(Number(e.target.value))}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Safe Harbor Policy URL (optional)
                </label>
                <input
                  type="url"
                  value={safeHarborUrl}
                  onChange={(e) => setSafeHarborUrl(e.target.value)}
                  placeholder="https://security.example.com/policy"
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Description</label>
              <textarea
                rows={2}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Authorized engagement summary and scope overview..."
                className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              />
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-2">
              <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={allowLocalLab}
                  onChange={(e) => setAllowLocalLab(e.target.checked)}
                  className="rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
                />
                <span>
                  Allow loopback local lab targets (strictly for intentionally vulnerable local apps like Juice Shop)
                </span>
              </label>

              <div className="flex items-center gap-3">
                {formError && <span className="text-xs text-[#B91C1C]">{formError}</span>}
                <button
                  type="submit"
                  disabled={submitting}
                  className="px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
                >
                  {submitting ? 'Creating...' : 'Create Program'}
                </button>
              </div>
            </div>
          </form>
        </section>
      )}

      {/* Two-Column Split: Program List + Active Program Policy Details */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left List */}
        <section className="lg:col-span-4 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Registered Programs</h2>
            <span className="text-xs font-mono tabular-nums text-slate-500">{programs.length}</span>
          </div>
          <div className="divide-y divide-slate-100">
            {programs.map((program) => {
              const selected = activeProgram?.id === program.id;
              return (
                <button
                  key={program.id}
                  type="button"
                  onClick={() => {
                    onSelectProgram(program.id);
                    setParsePreview(null);
                    setPolicyNotice(null);
                  }}
                  className={`w-full text-left px-5 py-4 transition-colors ${
                    selected ? 'bg-slate-50' : 'hover:bg-slate-50/60'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-slate-900 truncate">
                      {program.name}
                    </span>
                    <span
                      className={`text-xs font-medium shrink-0 ${
                        program.authorizationStatus === 'AUTHORIZED'
                          ? 'text-[#15803D]'
                          : program.authorizationStatus === 'REVOKED'
                            ? 'text-[#B91C1C]'
                            : 'text-[#B45309]'
                      }`}
                    >
                      {program.authorizationStatus}
                    </span>
                  </div>
                  <div className="mt-1 text-xs text-slate-500 flex items-center gap-1.5 flex-wrap">
                    <span>{program.platform}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      {program.allowRuleCount} allow / {program.excludeRuleCount} excl
                    </span>
                    {program.unresolvedAmbiguityCount > 0 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-[#B45309] font-medium">
                          {program.unresolvedAmbiguityCount} ambiguous
                        </span>
                      </>
                    )}
                  </div>
                </button>
              );
            })}
            {programs.length === 0 && (
              <div className="p-6 text-sm text-slate-500 text-center">
                No programs configured. Click New Program above to create your first engagement.
              </div>
            )}
          </div>
        </section>

        {/* Right Detail Workspace */}
        <section className="lg:col-span-8 space-y-6">
          {activeProgram ? (
            <>
              <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                  <div>
                    <h2 className="text-lg font-semibold text-slate-900">{activeProgram.name}</h2>
                    <p className="text-xs text-slate-500 mt-0.5">
                      {activeProgram.platform} · Slug:{' '}
                      <span className="font-mono text-slate-700">{activeProgram.slug}</span>
                    </p>
                    {activeProgram.description && (
                      <p className="mt-2 text-sm text-slate-600">{activeProgram.description}</p>
                    )}
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => onOpenScopeStudio(activeProgram.id)}
                      className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                    >
                      Edit Scope Rules
                    </button>
                    {deleteConfirmId === activeProgram.id ? (
                      <button
                        type="button"
                        onClick={() => handleDeleteProgram(activeProgram.id)}
                        className="px-3 py-1.5 text-xs font-medium text-white bg-[#B91C1C] hover:bg-red-800 rounded-md whitespace-nowrap"
                      >
                        Confirm Delete
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setDeleteConfirmId(activeProgram.id)}
                        aria-label="Delete program"
                        className="p-1.5 text-slate-400 hover:text-[#B91C1C] rounded-md"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                </div>

                {/* Controls Row */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-4 border-t border-slate-200">
                  <div>
                    <label className="block text-xs font-medium text-slate-500 mb-1.5">
                      Authorization State
                    </label>
                    <select
                      value={activeProgram.authorizationStatus}
                      onChange={(e) =>
                        handleStatusChange(activeProgram.id, e.target.value as AuthorizationStatus)
                      }
                      className="w-full px-3 py-1.5 text-sm border border-slate-200 rounded-md bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    >
                      <option value="DRAFT">DRAFT (All targets denied)</option>
                      <option value="AUTHORIZED">AUTHORIZED (Scope enforced)</option>
                      <option value="PAUSED">PAUSED (All targets denied)</option>
                      <option value="REVOKED">REVOKED (All targets denied)</option>
                    </select>
                  </div>

                  <div>
                    <p className="text-xs font-medium text-slate-500 mb-1.5">Rate Limit &amp; Budget</p>
                    <p className="text-sm font-mono tabular-nums text-slate-900">
                      {activeProgram.rateLimitPerMinute} req/min ·{' '}
                      {activeProgram.requestsConsumed}/{activeProgram.requestBudget}
                    </p>
                    {activeProgram.requestsConsumed > 0 && (
                      <button
                        type="button"
                        onClick={() => handleResetBudget(activeProgram.id)}
                        className="mt-1 text-xs text-[#1D4ED8] hover:underline"
                      >
                        Reset consumed counter
                      </button>
                    )}
                  </div>

                  <div>
                    <p className="text-xs font-medium text-slate-500 mb-1.5">Loopback Lab Mode</p>
                    <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={activeProgram.allowLocalLab}
                        onChange={(e) =>
                          handleLocalLabToggle(activeProgram.id, e.target.checked)
                        }
                        className="rounded border-slate-300 text-[#1D4ED8]"
                      />
                      <span>
                        {activeProgram.allowLocalLab
                          ? 'Enabled (127.0.0.1 / localhost allowed if in scope)'
                          : 'Disabled (all loopback blocked)'}
                      </span>
                    </label>
                  </div>
                </div>

                {/* Current Policy Ambiguity Flags & Restrictions */}
                {activeProgram.latestPolicy && (
                  <div className="pt-4 border-t border-slate-200 space-y-4">
                    <div className="flex items-center justify-between">
                      <h3 className="text-sm font-semibold text-slate-900">
                        Active Policy v{activeProgram.latestPolicy.version}
                      </h3>
                      <span
                        className={`text-xs font-medium ${
                          activeProgram.latestPolicy.reviewStatus === 'APPROVED'
                            ? 'text-[#15803D]'
                            : 'text-[#B45309]'
                        }`}
                      >
                        {activeProgram.latestPolicy.reviewStatus === 'APPROVED'
                          ? 'Review approved'
                          : 'Human review required'}
                      </span>
                    </div>

                    {activeProgram.latestPolicy.testingRestrictions.length > 0 && (
                      <div>
                        <p className="text-xs font-medium text-slate-500 mb-1.5">
                          Extracted Testing Restrictions
                        </p>
                        <ul className="space-y-1 text-xs text-slate-700 list-disc pl-5">
                          {activeProgram.latestPolicy.testingRestrictions.map((item, idx) => (
                            <li key={idx}>{item}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {activeProgram.latestPolicy.ambiguityFlags.length > 0 && (
                      <div>
                        <p className="text-xs font-medium text-slate-500 mb-2">
                          Ambiguous Policy Language Flags
                        </p>
                        <div className="divide-y divide-slate-200 border border-slate-200 rounded-md">
                          {activeProgram.latestPolicy.ambiguityFlags.map((flag) => (
                            <div
                              key={flag.id}
                              className="p-3 flex items-start justify-between gap-4 bg-white"
                            >
                              <div className="space-y-1 min-w-0">
                                <p className="text-xs font-medium text-slate-900">
                                  <span
                                    className={
                                      flag.resolved
                                        ? 'text-[#15803D]'
                                        : flag.severity === 'HIGH'
                                          ? 'text-[#B91C1C]'
                                          : 'text-[#B45309]'
                                    }
                                  >
                                    {flag.resolved ? 'Resolved' : `${flag.severity} ambiguity`}
                                  </span>
                                  {' · '}
                                  &ldquo;{flag.excerpt}&rdquo;
                                </p>
                                <p className="text-xs text-slate-600">{flag.reason}</p>
                              </div>
                              {!flag.resolved && (
                                <button
                                  type="button"
                                  onClick={() => handleResolveFlag(activeProgram.id, flag.id)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md whitespace-nowrap shrink-0"
                                >
                                  <Check className="w-3.5 h-3.5" />
                                  <span>Mark Reviewed</span>
                                </button>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Deterministic Policy Parser & Importer */}
              <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <h3 className="text-base font-semibold text-slate-900">
                      Policy Parser &amp; Scope Importer
                    </h3>
                    <p className="text-xs text-slate-500 mt-0.5">
                      Paste raw program policy prose to extract allowlists, exclusions, testing
                      restrictions, and ambiguous clauses before committing.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setPolicyDraft(SAMPLE_POLICY)}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap shrink-0"
                  >
                    <FileText className="w-3.5 h-3.5" />
                    <span>Load Sample Policy</span>
                  </button>
                </div>

                <textarea
                  rows={7}
                  value={policyDraft}
                  onChange={(e) => setPolicyDraft(e.target.value)}
                  placeholder="Paste In-Scope domains, Out-of-Scope exclusions, and Testing Restrictions..."
                  className="w-full p-3 text-xs font-mono border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />

                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    disabled={policyBusy || !policyDraft.trim()}
                    onClick={handlePreviewParse}
                    className="px-4 py-2 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
                  >
                    Preview Extracted Rules
                  </button>
                  <button
                    type="button"
                    disabled={policyBusy || !policyDraft.trim()}
                    onClick={handleImportPolicy}
                    className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
                  >
                    Import Policy &amp; Apply Rules
                  </button>
                  {policyNotice && <span className="text-xs text-slate-700">{policyNotice}</span>}
                </div>

                {parsePreview && (
                  <div className="pt-4 border-t border-slate-200 space-y-3 text-xs">
                    <div className="font-medium text-slate-900 font-mono tabular-nums">
                      Parsed preview: {parsePreview.candidates.length} scope candidate(s) ·{' '}
                      {parsePreview.testingRestrictions.length} restriction(s) ·{' '}
                      {parsePreview.ambiguityFlags.length} ambiguity flag(s)
                    </div>
                    {parsePreview.candidates.length > 0 && (
                      <div className="overflow-x-auto border border-slate-200 rounded-md">
                        <table className="w-full text-left border-collapse">
                          <thead>
                            <tr className="border-b border-slate-200 bg-slate-50 text-slate-500">
                              <th className="py-2 px-3">Action</th>
                              <th className="py-2 px-3">Rule Type</th>
                              <th className="py-2 px-3">Normalized Pattern</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100 font-mono">
                            {parsePreview.candidates.map((cand, i) => (
                              <tr key={i}>
                                <td
                                  className={`py-2 px-3 font-medium ${
                                    cand.action === 'EXCLUDE' ? 'text-[#B91C1C]' : 'text-[#15803D]'
                                  }`}
                                >
                                  {cand.action}
                                </td>
                                <td className="py-2 px-3 text-slate-600">{cand.ruleType}</td>
                                <td className="py-2 px-3 text-slate-900">{cand.normalizedPattern}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </>
          ) : (
            <div className="bg-white border border-slate-200 rounded-lg p-8 text-center text-sm text-slate-500">
              Select a program on the left or create a new program to inspect and import policies.
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
