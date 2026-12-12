import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight } from 'lucide-react';
import type { AuditLogEntry, OverviewMetrics, ProgramSummary } from '../shared/types.ts';
import type { NavSection } from './Layout.tsx';

interface OverviewPanelProps {
  metrics: OverviewMetrics | null;
  programs: ProgramSummary[];
  recentLogs: AuditLogEntry[];
  loading: boolean;
  onNavigate: (section: NavSection, programId?: string) => void;
}

function statusTextClass(status: string): string {
  switch (status) {
    case 'AUTHORIZED':
    case 'ALLOWED':
    case 'SUCCESS':
      return 'text-[#15803D] font-medium';
    case 'DRAFT':
    case 'PAUSED':
    case 'REQUIRES_HUMAN_APPROVAL':
      return 'text-[#B45309] font-medium';
    case 'REVOKED':
    case 'DENIED':
    case 'ERROR':
      return 'text-[#B91C1C] font-medium';
    default:
      return 'text-slate-600';
  }
}

function formatStatusLabel(status: string): string {
  return status
    .toLowerCase()
    .split('_')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}

function formatShortTime(iso: string): string {
  try {
    return new Date(iso).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export const OverviewPanel: React.FC<OverviewPanelProps> = ({
  metrics,
  programs,
  recentLogs,
  loading,
  onNavigate,
}) => {
  if (loading && !metrics) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 bg-white border border-slate-200 rounded-lg animate-pulse" />
          ))}
        </div>
        <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Authorization &amp; Research Control Plane
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Phase 1 foundation enforcing explicit program authorization, strict scope boundaries,
            network safety guards, and immutable audit logging across {metrics?.schemaTableCount ?? 18}{' '}
            provisioned database tables.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('authorization')}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-[#1D4ED8] bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap"
          >
            <span>Test Authorization Gate</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* 4-Column KPI Strip (single flat surface divided cleanly) */}
      <section className="bg-white border border-slate-200 rounded-lg grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Authorized Programs</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.authorizedPrograms ?? 0}
            <span className="text-sm font-normal text-slate-400">
              {' '}
              / {metrics?.totalPrograms ?? 0}
            </span>
          </p>
          <p className="mt-1 text-xs text-slate-500">Deny-by-default for non-authorized</p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Active Scope Rules</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {(metrics?.totalAllowRules ?? 0) + (metrics?.totalExcludeRules ?? 0)}
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {metrics?.totalAllowRules ?? 0} allow · {metrics?.totalExcludeRules ?? 0} exclude
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Authorization Checks</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.totalAuthChecks ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            <span className="text-[#15803D]">{metrics?.allowedAuthChecks ?? 0} allowed</span>
            {' · '}
            <span className="text-[#B91C1C]">{metrics?.deniedAuthChecks ?? 0} denied</span>
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Pending Human Reviews</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.pendingApprovals ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {metrics?.unresolvedAmbiguities ?? 0} policy ambiguities flagged
          </p>
        </div>
      </section>

      {/* Main 2-Column Split: Authorization Activity Chart + Programs Quick Table */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6 flex flex-col">
          <div className="flex items-center justify-between gap-4 mb-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Authorization Decisions</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Daily evaluations recorded in SQLite audit ledger
              </p>
            </div>
          </div>

          <div className="flex-1 min-h-[220px]">
            {metrics && metrics.checkHistoryByDay.length > 0 ? (
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={metrics.checkHistoryByDay} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                  <XAxis
                    dataKey="day"
                    tick={{ fontSize: 11, fill: '#64748B' }}
                    axisLine={{ stroke: '#E2E8F0' }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fontSize: 11, fill: '#64748B' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#FFFFFF',
                      borderColor: '#E2E8F0',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="allowed" name="Allowed" stackId="a" fill="#15803D" radius={[0, 0, 0, 0]} />
                  <Bar dataKey="denied" name="Denied" stackId="a" fill="#B91C1C" radius={[0, 0, 0, 0]} />
                  <Bar
                    dataKey="approvalRequired"
                    name="Approval Required"
                    stackId="a"
                    fill="#B45309"
                    radius={[3, 3, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-[220px] flex items-center justify-center text-sm text-slate-500">
                Run checks in the Authorization Inspector to populate activity.
              </div>
            )}
          </div>
        </section>

        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden flex flex-col">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Program Authorization Registry</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Active rate limits, request budgets, and scope rule counts
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('programs')}
              className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
            >
              Manage all
            </button>
          </div>

          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-6">Program</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4 text-right">Rules</th>
                  <th className="py-2.5 px-6 text-right">Budget Used</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {programs.map((program) => (
                  <tr
                    key={program.id}
                    onClick={() => onNavigate('scope', program.id)}
                    className="hover:bg-slate-50 cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-6">
                      <div className="font-medium text-slate-900">{program.name}</div>
                      <div className="text-xs text-slate-500">
                        {program.platform}
                        {program.allowLocalLab ? ' · Local lab enabled' : ''}
                      </div>
                    </td>
                    <td className={`py-3 px-4 text-xs ${statusTextClass(program.authorizationStatus)}`}>
                      {formatStatusLabel(program.authorizationStatus)}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-700">
                      {program.allowRuleCount} / -{program.excludeRuleCount}
                    </td>
                    <td className="py-3 px-6 text-right font-mono tabular-nums text-xs text-slate-700">
                      {program.requestsConsumed.toLocaleString()} / {program.requestBudget.toLocaleString()}
                    </td>
                  </tr>
                ))}
                {programs.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-sm text-slate-500">
                      No programs registered yet. Create a program to begin configuring scope policies.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Recent Immutable Audit Trail */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Recent Security Audit Events</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Every target check, scope modification, and policy review is recorded with credential redaction
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
          >
            View full ledger
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-6">Timestamp</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-4">Program</th>
                <th className="py-2.5 px-4">Target / Resource</th>
                <th className="py-2.5 px-6 text-right">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {recentLogs.slice(0, 8).map((entry) => (
                <tr key={entry.id} className="hover:bg-slate-50/70">
                  <td className="py-2.5 px-6 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                    {formatShortTime(entry.createdAt)}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-800 whitespace-nowrap">
                    {entry.action}
                  </td>
                  <td className="py-2.5 px-4 text-slate-600 truncate max-w-[180px]">
                    {entry.programName ?? 'System'}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-700 truncate max-w-[320px]">
                    {entry.resourceId ?? '—'}
                  </td>
                  <td className={`py-2.5 px-6 text-right whitespace-nowrap ${statusTextClass(entry.outcome)}`}>
                    {formatStatusLabel(entry.outcome)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
