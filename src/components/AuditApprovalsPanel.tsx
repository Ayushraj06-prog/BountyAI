import React, { useState } from 'react';
import type { ApprovalRequest, AuditLogEntry, ProgramSummary } from '../shared/types.ts';
import { api } from '../lib/api.ts';

interface AuditApprovalsPanelProps {
  programs: ProgramSummary[];
  approvals: ApprovalRequest[];
  auditLogs: AuditLogEntry[];
  onRefresh: () => Promise<void>;
}

function outcomeClass(outcome: string): string {
  switch (outcome) {
    case 'ALLOWED':
    case 'APPROVED':
    case 'SUCCESS':
      return 'text-[#15803D] font-medium';
    case 'PENDING':
    case 'REQUIRES_HUMAN_APPROVAL':
      return 'text-[#B45309] font-medium';
    case 'DENIED':
    case 'REJECTED':
    case 'ERROR':
      return 'text-[#B91C1C] font-medium';
    default:
      return 'text-slate-600';
  }
}

export const AuditApprovalsPanel: React.FC<AuditApprovalsPanelProps> = ({
  programs,
  approvals,
  auditLogs,
  onRefresh,
}) => {
  const [activeTab, setActiveTab] = useState<'approvals' | 'audit'>('approvals');
  const [decisionNotes, setDecisionNotes] = useState<Record<string, string>>({});
  const [auditOutcomeFilter, setAuditOutcomeFilter] = useState<string>('ALL');
  const [auditProgramFilter, setAuditProgramFilter] = useState<string>('ALL');

  // New approval gate request form
  const [newProgramId, setNewProgramId] = useState(programs[0]?.id ?? '');
  const [newType, setNewType] = useState<ApprovalRequest['requestType']>('SCOPE_EXCEPTION');
  const [newTitle, setNewTitle] = useState('');
  const [newTargetRef, setNewTargetRef] = useState('');
  const [newDetails, setNewDetails] = useState('');
  const [creating, setCreating] = useState(false);

  const handleDecision = async (id: string, decision: 'APPROVED' | 'REJECTED') => {
    await api.decideApproval(id, decision, decisionNotes[id] ?? '');
    await onRefresh();
  };

  const handleCreateApproval = async (e: React.FormEvent) => {
    e.preventDefault();
    const programId = newProgramId || programs[0]?.id;
    if (!programId) return;
    setCreating(true);
    try {
      await api.createApproval({
        programId,
        requestType: newType,
        title: newTitle,
        targetRef: newTargetRef,
        details: newDetails,
      });
      setNewTitle('');
      setNewTargetRef('');
      setNewDetails('');
      await onRefresh();
    } finally {
      setCreating(false);
    }
  };

  const filteredLogs = auditLogs.filter((entry) => {
    if (auditOutcomeFilter !== 'ALL' && entry.outcome !== auditOutcomeFilter) return false;
    if (auditProgramFilter !== 'ALL' && entry.programId !== auditProgramFilter) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Human Approvals &amp; Security Audit Ledger
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Review pending authorization gates and inspect redacted, immutable audit logs stored in
            SQLite.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start">
          <button
            type="button"
            onClick={() => setActiveTab('approvals')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeTab === 'approvals'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Approval Queue ({approvals.filter((a) => a.status === 'PENDING').length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('audit')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeTab === 'audit'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Audit Trail ({auditLogs.length})
          </button>
        </div>
      </div>

      {activeTab === 'approvals' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
            <div className="px-6 py-4">
              <h2 className="text-base font-semibold text-slate-900">Approval Requests</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Pending approvals matching a hostname or scope rule block execution with
                REQUIRES_HUMAN_APPROVAL.
              </p>
            </div>

            {approvals.map((req) => (
              <div key={req.id} className="p-6 space-y-3">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">{req.title}</h3>
                    <p className="text-xs text-slate-500 mt-0.5">
                      {req.programName} · {req.requestType}
                      {req.targetRef ? (
                        <>
                          {' · Ref: '}
                          <span className="font-mono text-slate-700">{req.targetRef}</span>
                        </>
                      ) : null}
                    </p>
                  </div>
                  <span className={`text-xs font-mono shrink-0 ${outcomeClass(req.status)}`}>
                    {req.status}
                  </span>
                </div>

                <p className="text-xs text-slate-700 leading-relaxed">{req.details}</p>

                {req.status === 'PENDING' ? (
                  <div className="pt-2 flex flex-col sm:flex-row gap-2">
                    <input
                      type="text"
                      value={decisionNotes[req.id] ?? ''}
                      onChange={(e) =>
                        setDecisionNotes((prev) => ({ ...prev, [req.id]: e.target.value }))
                      }
                      placeholder="Optional reviewer justification..."
                      className="flex-1 px-3 py-1.5 text-xs border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => handleDecision(req.id, 'APPROVED')}
                        className="px-3 py-1.5 text-xs font-medium text-white bg-[#15803D] hover:bg-green-800 rounded-md whitespace-nowrap"
                      >
                        Approve
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDecision(req.id, 'REJECTED')}
                        className="px-3 py-1.5 text-xs font-medium text-white bg-[#B91C1C] hover:bg-red-800 rounded-md whitespace-nowrap"
                      >
                        Reject
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-slate-500 font-mono tabular-nums">
                    Decided by {req.decidedBy} · {req.decidedAt}
                    {req.decisionNotes ? ` · "${req.decisionNotes}"` : ''}
                  </p>
                )}
              </div>
            ))}

            {approvals.length === 0 && (
              <div className="p-8 text-center text-sm text-slate-500">
                No approval requests recorded yet.
              </div>
            )}
          </section>

          <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6">
            <h2 className="text-base font-semibold text-slate-900">Create Approval Gate</h2>
            <p className="text-xs text-slate-500 mt-0.5 mb-4">
              Gate a specific hostname or scope pattern so target evaluations pause for human sign-off.
            </p>

            <form onSubmit={handleCreateApproval} className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Program</label>
                <select
                  value={newProgramId || programs[0]?.id || ''}
                  onChange={(e) => setNewProgramId(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
                >
                  {programs.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Request Type</label>
                <select
                  value={newType}
                  onChange={(e) => setNewType(e.target.value as ApprovalRequest['requestType'])}
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg bg-white"
                >
                  <option value="SCOPE_EXCEPTION">Scope Exception</option>
                  <option value="AMBIGUOUS_POLICY">Ambiguous Policy Review</option>
                  <option value="LOCAL_LAB_ENABLE">Local Lab Enablement</option>
                  <option value="BUDGET_OVERRIDE">Request Budget Override</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Title</label>
                <input
                  type="text"
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="e.g., Hold checkout.acmecloud.example pending sign-off"
                  className="w-full px-3 py-2 text-sm border border-slate-200 rounded-lg"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Target Host or Rule Reference (optional)
                </label>
                <input
                  type="text"
                  value={newTargetRef}
                  onChange={(e) => setNewTargetRef(e.target.value)}
                  placeholder="e.g., checkout.acmecloud.example"
                  className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-lg"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Rationale</label>
                <textarea
                  rows={3}
                  required
                  value={newDetails}
                  onChange={(e) => setNewDetails(e.target.value)}
                  placeholder="Explain why human verification is required before proceeding..."
                  className="w-full px-3 py-2 text-xs border border-slate-200 rounded-lg"
                />
              </div>

              <button
                type="submit"
                disabled={creating || programs.length === 0}
                className="w-full px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg"
              >
                {creating ? 'Submitting...' : 'Submit Approval Request'}
              </button>
            </form>
          </section>
        </div>
      ) : (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center gap-3">
            <select
              value={auditProgramFilter}
              onChange={(e) => setAuditProgramFilter(e.target.value)}
              className="px-3 py-1.5 text-xs border border-slate-200 rounded-md bg-white"
            >
              <option value="ALL">All Programs</option>
              {programs.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>

            <select
              value={auditOutcomeFilter}
              onChange={(e) => setAuditOutcomeFilter(e.target.value)}
              className="px-3 py-1.5 text-xs border border-slate-200 rounded-md bg-white"
            >
              <option value="ALL">All Outcomes</option>
              <option value="ALLOWED">Allowed</option>
              <option value="DENIED">Denied</option>
              <option value="REQUIRES_HUMAN_APPROVAL">Requires Human Approval</option>
              <option value="SUCCESS">Success</option>
            </select>

            <span className="text-xs font-mono tabular-nums text-slate-500 ml-auto">
              Showing {filteredLogs.length} record(s)
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-6">Timestamp</th>
                  <th className="py-2.5 px-4">Action</th>
                  <th className="py-2.5 px-4">Program</th>
                  <th className="py-2.5 px-4">Resource</th>
                  <th className="py-2.5 px-4">Details</th>
                  <th className="py-2.5 px-6 text-right">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-6 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                      {new Date(log.createdAt).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-800 whitespace-nowrap">
                      {log.action}
                    </td>
                    <td className="py-2.5 px-4 text-slate-600 whitespace-nowrap">
                      {log.programName ?? 'System'}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-700 max-w-[240px] truncate">
                      {log.resourceId ?? '—'}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-500 max-w-[280px] truncate">
                      {JSON.stringify(log.details)}
                    </td>
                    <td className={`py-2.5 px-6 text-right whitespace-nowrap ${outcomeClass(log.outcome)}`}>
                      {log.outcome}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
