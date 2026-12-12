import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, CheckCircle2, HelpCircle } from 'lucide-react';
import type { AuditLogEntry, OverviewMetrics, ProgramSummary } from '../shared/types.ts';
import type { NavSection } from './Layout.tsx';

interface OverviewPanelProps {
  metrics: OverviewMetrics | null;
  programs: ProgramSummary[];
  recentLogs: AuditLogEntry[];
  loading: boolean;
  onNavigate: (section: NavSection, programId?: string) => void;
  onOpenHelp: (prompt?: string) => void;
}

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#991B1B',
  HIGH: '#DC2626',
  MEDIUM: '#D97706',
  LOW: '#1D4ED8',
  INFO: '#64748B',
};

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
  onOpenHelp,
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

  const quickSteps: Array<{
    step: number;
    title: string;
    detail: string;
    section: NavSection;
    cta: string;
    done: boolean;
  }> = [
    {
      step: 1,
      title: 'Pick Program & Scope',
      detail: 'Confirm allowed domains and exclusions.',
      section: 'scope',
      cta: 'Check Scope',
      done: (metrics?.authorizedPrograms ?? 0) > 0,
    },
    {
      step: 2,
      title: 'Quick Audit / Drop File',
      detail: 'Drop a HAR/OpenAPI/JS file or run a safe passive check.',
      section: 'quick_audit',
      cta: 'Quick Audit',
      done: (metrics?.totalAssets ?? 0) > 0 && (metrics?.totalEndpoints ?? 0) > 0,
    },
    {
      step: 3,
      title: 'Hunt for Real Bugs',
      detail: 'Run Priority Queue, IDOR Diff, JWT & JS Miner.',
      section: 'hunting',
      cta: 'Open Lab',
      done: (metrics?.potentialFindings ?? 0) > 0,
    },
    {
      step: 4,
      title: 'Verify & Save Evidence',
      detail: 'Triage alerts, ask AI, and vault captures.',
      section: 'vulnerabilities',
      cta: 'Triage',
      done: (metrics?.validatedFindings ?? 0) > 0,
    },
    {
      step: 5,
      title: 'Export Clean Report',
      detail: 'Download Markdown, HTML, or JSON report.',
      section: 'reports',
      cta: 'Build Report',
      done: (metrics?.totalReports ?? 0) > 0,
    },
  ];

  return (
    <div className="space-y-8">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Vulnerability Intelligence Overview
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Follow the 5-step guided workflow below or ask the Help Agent anytime if you get stuck.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() =>
              onOpenHelp(
                'Walk me through how to use BountyAI step by step to find my first real bug safely.',
              )
            }
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-[#1D4ED8] bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap"
          >
            <HelpCircle className="w-4 h-4" />
            <span>Guided Walkthrough</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('hunting')}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg transition-colors whitespace-nowrap"
          >
            <span>Start Bug Hunting</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* 5-Step Easy Quick Start Workflow */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Quick Start Workflow (5 Simple Steps)
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Click any step below to jump straight in — sample data is preloaded so you can try everything right away.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('upload_guide')}
              className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
            >
              How to export &amp; upload files (Step-by-step)
            </button>
            <span aria-hidden="true" className="text-slate-300">
              ·
            </span>
            <span className="text-xs font-mono tabular-nums text-[#15803D] font-medium">
              {quickSteps.filter((s) => s.done).length} / 5 steps have data
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {quickSteps.map((item) => (
            <button
              key={item.step}
              type="button"
              onClick={() => onNavigate(item.section)}
              className="text-left p-4 border border-slate-200 rounded-lg hover:border-[#1D4ED8] hover:bg-slate-50/70 transition-colors flex flex-col justify-between gap-3"
            >
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono font-semibold text-slate-500">
                    Step {item.step}
                  </span>
                  {item.done && <CheckCircle2 className="w-4 h-4 text-[#15803D] shrink-0" />}
                </div>
                <p className="text-sm font-semibold text-slate-900">{item.title}</p>
                <p className="text-xs text-slate-600 leading-relaxed">{item.detail}</p>
              </div>
              <span className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8]">
                <span>{item.cta}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </span>
            </button>
          ))}
        </div>
      </section>

      {/* Primary 4-Column KPI Strip */}
      <section className="bg-white border border-slate-200 rounded-lg grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <button
          type="button"
          onClick={() => onNavigate('programs')}
          className="p-5 text-left hover:bg-slate-50/70 transition-colors"
        >
          <p className="text-xs font-medium text-slate-500">Authorized Programs</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.authorizedPrograms ?? 0}
            <span className="text-sm font-normal text-slate-400"> / {metrics?.totalPrograms ?? 0}</span>
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {metrics?.totalAllowRules ?? 0} allow · {metrics?.totalExcludeRules ?? 0} exclude
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('assets')}
          className="p-5 text-left hover:bg-slate-50/70 transition-colors"
        >
          <p className="text-xs font-medium text-slate-500">Authorized Assets &amp; Endpoints</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.totalAssets ?? 0}
            <span className="text-sm font-normal text-slate-400"> assets</span>
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {metrics?.totalEndpoints ?? 0} endpoints · {metrics?.totalApiEndpoints ?? 0} APIs
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('vulnerabilities')}
          className="p-5 text-left hover:bg-slate-50/70 transition-colors"
        >
          <p className="text-xs font-medium text-slate-500">Findings &amp; Validation</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.potentialFindings ?? 0}
            <span className="text-sm font-normal text-slate-400"> tracked</span>
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            <span className="text-[#15803D]">{metrics?.validatedFindings ?? 0} human-validated</span>
            {' · '}
            {metrics?.totalReports ?? 0} reports
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('audit')}
          className="p-5 text-left hover:bg-slate-50/70 transition-colors"
        >
          <p className="text-xs font-medium text-slate-500">Governance &amp; Agents</p>
          <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.completedAgentTasks ?? 0}
            <span className="text-sm font-normal text-slate-400"> agent runs</span>
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {metrics?.pendingApprovals ?? 0} pending approvals · {metrics?.totalEvidence ?? 0} evidence
          </p>
        </button>
      </section>

      {/* Two Charts Row: Findings Severity Distribution + Authorization Gate Decisions */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-lg p-6 flex flex-col">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Findings by Severity</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Includes unverified hypotheses and human-validated findings
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('vulnerabilities')}
              className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
            >
              Inspect findings
            </button>
          </div>
          <div className="flex-1 min-h-[210px]">
            <ResponsiveContainer width="100%" height={210}>
              <BarChart
                data={metrics?.findingsBySeverity ?? []}
                margin={{ top: 8, right: 8, left: -20, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                <XAxis
                  dataKey="severity"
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
                <Bar dataKey="count" name="Findings" radius={[4, 4, 0, 0]}>
                  {(metrics?.findingsBySeverity ?? []).map((entry) => (
                    <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity] ?? '#64748B'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="lg:col-span-6 bg-white border border-slate-200 rounded-lg p-6 flex flex-col">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Authorization Gate Activity</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                {metrics?.allowedAuthChecks ?? 0} allowed · {metrics?.deniedAuthChecks ?? 0} denied
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('authorization')}
              className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
            >
              Test target
            </button>
          </div>
          <div className="flex-1 min-h-[210px]">
            <ResponsiveContainer width="100%" height={210}>
              <BarChart
                data={metrics?.checkHistoryByDay ?? []}
                margin={{ top: 8, right: 8, left: -20, bottom: 0 }}
              >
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
                <Bar dataKey="allowed" name="Allowed" stackId="a" fill="#15803D" />
                <Bar dataKey="denied" name="Denied" stackId="a" fill="#B91C1C" />
                <Bar dataKey="approvalRequired" name="Approval Required" stackId="a" fill="#B45309" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      {/* Programs Quick Registry + Recent Audit Trail */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">Programs</h2>
            <button
              type="button"
              onClick={() => onNavigate('programs')}
              className="text-xs font-medium text-[#1D4ED8] hover:underline"
            >
              Manage
            </button>
          </div>
          <div className="divide-y divide-slate-100">
            {programs.map((program) => (
              <button
                key={program.id}
                type="button"
                onClick={() => onNavigate('assets', program.id)}
                className="w-full text-left px-6 py-3.5 hover:bg-slate-50 transition-colors flex items-center justify-between gap-4"
              >
                <div className="min-w-0">
                  <p className="text-sm font-medium text-slate-900 truncate">{program.name}</p>
                  <p className="text-xs text-slate-500 font-mono tabular-nums">
                    {program.allowRuleCount} allow · {program.excludeRuleCount} excl ·{' '}
                    {program.requestsConsumed}/{program.requestBudget} req
                  </p>
                </div>
                <span className={`text-xs shrink-0 ${statusTextClass(program.authorizationStatus)}`}>
                  {formatStatusLabel(program.authorizationStatus)}
                </span>
              </button>
            ))}
          </div>
        </section>

        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">Recent Research &amp; Audit Activity</h2>
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="text-xs font-medium text-[#1D4ED8] hover:underline"
            >
              Full ledger
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-5">Time</th>
                  <th className="py-2.5 px-3">Action</th>
                  <th className="py-2.5 px-3">Target / Resource</th>
                  <th className="py-2.5 px-5 text-right">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {recentLogs.slice(0, 7).map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-5 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                      {formatShortTime(entry.createdAt)}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-800 whitespace-nowrap">
                      {entry.action}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600 truncate max-w-[220px]">
                      {entry.resourceId ?? '—'}
                    </td>
                    <td className={`py-2.5 px-5 text-right whitespace-nowrap ${statusTextClass(entry.outcome)}`}>
                      {formatStatusLabel(entry.outcome)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
};
