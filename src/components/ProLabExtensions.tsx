import React, { useEffect, useState } from 'react';
import type {
  ChecklistStatus,
  EndpointChecklistResponse,
  EndpointRecord,
  FindingRecord,
  FindingSeverity,
  GraphqlAnalysisResult,
  SurfaceDiffResult,
  SurfaceSnapshotSummary,
} from '../shared/types.ts';
import { api } from '../lib/api.ts';

function severityTextClass(sev: FindingSeverity): string {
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

const SAMPLE_GRAPHQL_SDL = `type Query {
  me: User
  invoice(invoiceId: ID!): Invoice
  organizationAuditLogs(orgId: ID!): [AuditEvent!]!
}

type Mutation {
  updateUserProfile(userId: ID!, displayName: String!): User
  promoteUserToAdmin(userId: ID!, role: String!): User
  exportOrganizationBilling(orgId: ID!): ExportJob
}

type User {
  id: ID!
  email: String!
  passwordHash: String
  apiKey: String
  isAdmin: Boolean!
  organization: Organization
}

type Organization {
  id: ID!
  name: String!
  members: [User!]!
  invoices: [Invoice!]!
}

type Invoice {
  id: ID!
  iban: String
  totalCents: Int!
  owner: User
}

type AuditEvent {
  id: ID!
  ipAddress: String
  actor: User
}`;

const SAMPLE_INTROSPECTION_JSON = JSON.stringify(
  {
    data: {
      __schema: {
        queryType: { name: 'Query' },
        mutationType: { name: 'Mutation' },
        subscriptionType: null,
        types: [
          {
            kind: 'OBJECT',
            name: 'Query',
            fields: [
              {
                name: 'getAccountById',
                args: [{ name: 'accountId', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'ID' } } }],
                type: { kind: 'OBJECT', name: 'Account' },
              },
              {
                name: 'listTeamMembers',
                args: [{ name: 'teamId', type: { kind: 'SCALAR', name: 'ID' } }],
                type: { kind: 'LIST', ofType: { kind: 'OBJECT', name: 'Account' } },
              },
            ],
          },
          {
            kind: 'OBJECT',
            name: 'Mutation',
            fields: [
              {
                name: 'impersonateUser',
                args: [{ name: 'userId', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'ID' } } }],
                type: { kind: 'OBJECT', name: 'SessionToken' },
              },
              {
                name: 'deleteOrganization',
                args: [{ name: 'orgId', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'ID' } } }],
                type: { kind: 'SCALAR', name: 'Boolean' },
              },
            ],
          },
          {
            kind: 'OBJECT',
            name: 'Account',
            fields: [
              { name: 'id', args: [], type: { kind: 'SCALAR', name: 'ID' } },
              { name: 'email', args: [], type: { kind: 'SCALAR', name: 'String' } },
              { name: 'mfaSecret', args: [], type: { kind: 'SCALAR', name: 'String' } },
              { name: 'manager', args: [], type: { kind: 'OBJECT', name: 'Account' } },
            ],
          },
          {
            kind: 'OBJECT',
            name: 'SessionToken',
            fields: [
              { name: 'accessToken', args: [], type: { kind: 'SCALAR', name: 'String' } },
              { name: 'refreshToken', args: [], type: { kind: 'SCALAR', name: 'String' } },
            ],
          },
        ],
      },
    },
  },
  null,
  2,
);

// ============================================================================
// 1. GRAPHQL SCHEMA & INTROSPECTION ANALYZER TAB
// ============================================================================
export const GraphqlAnalyzerTab: React.FC<{
  programId: string;
  onRefreshGlobal: () => Promise<void>;
  onOpenFindings: () => void;
}> = ({ programId, onRefreshGlobal, onOpenFindings }) => {
  const [endpointUrl, setEndpointUrl] = useState('https://api.acmecloud.example/graphql');
  const [rawSchema, setRawSchema] = useState(SAMPLE_GRAPHQL_SDL);
  const [result, setResult] = useState<GraphqlAnalysisResult | null>(null);
  const [promoted, setPromoted] = useState<FindingRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runAnalysis = async (promoteLeadsToFindings: boolean) => {
    if (!rawSchema.trim()) return;
    setLoading(true);
    setError(null);
    setPromoted([]);
    try {
      const res = await api.analyzeGraphqlSchema({
        programId,
        endpointUrl: endpointUrl.trim() || undefined,
        rawSchema,
        promoteLeadsToFindings,
      });
      setResult(res.analysis);
      setPromoted(res.promotedFindings);
      if (res.promotedFindings.length > 0) {
        await onRefreshGlobal();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'GraphQL schema analysis failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              GraphQL Introspection &amp; SDL Security Analyzer
            </h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Paste a GraphQL Introspection JSON response or <span className="font-mono">.graphql</span>{' '}
              schema to passively flag privileged mutations (BFLA), object-reference arguments
              (IDOR/BOLA), sensitive schema fields, and circular nesting cycles.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setRawSchema(SAMPLE_GRAPHQL_SDL)}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 whitespace-nowrap"
            >
              Load Sample SDL
            </button>
            <button
              type="button"
              onClick={() => setRawSchema(SAMPLE_INTROSPECTION_JSON)}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 whitespace-nowrap"
            >
              Load Sample Introspection JSON
            </button>
          </div>
        </div>

        <div className="space-y-3">
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">
              GraphQL Endpoint URL (for finding references)
            </label>
            <input
              type="text"
              value={endpointUrl}
              onChange={(e) => setEndpointUrl(e.target.value)}
              placeholder="https://api.example.com/graphql"
              className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-400"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Introspection JSON or GraphQL SDL Schema
            </label>
            <textarea
              value={rawSchema}
              onChange={(e) => setRawSchema(e.target.value)}
              rows={10}
              placeholder='Paste {"data":{"__schema":...}} or type Query { ... }'
              className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-400"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={loading || !rawSchema.trim()}
              onClick={() => void runAnalysis(false)}
              className="px-4 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md disabled:opacity-50 whitespace-nowrap"
            >
              {loading ? 'Analyzing Schema...' : 'Analyze GraphQL Schema'}
            </button>
            <button
              type="button"
              disabled={loading || !rawSchema.trim()}
              onClick={() => void runAnalysis(true)}
              className="px-4 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50 whitespace-nowrap"
            >
              Analyze &amp; Promote High-Risk Leads to Findings
            </button>
          </div>

          {error && (
            <p className="text-xs text-[#B91C1C] bg-red-50 border border-red-200 rounded-md px-3 py-2">
              {error}
            </p>
          )}

          {promoted.length > 0 && (
            <div className="flex items-center justify-between gap-3 text-xs text-emerald-900 bg-emerald-50 border border-emerald-200 rounded-md px-3 py-2">
              <span>
                Promoted {promoted.length} UNVERIFIED GraphQL review lead(s) to Findings for manual
                verification.
              </span>
              <button
                type="button"
                onClick={onOpenFindings}
                className="font-semibold underline whitespace-nowrap shrink-0"
              >
                Open Findings
              </button>
            </div>
          )}
        </div>
      </section>

      {result && (
        <div className="space-y-6">
          <section className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">Format</p>
              <p className="mt-1 text-sm font-mono font-semibold text-slate-900">
                {result.formatDetected === 'INTROSPECTION_JSON' ? 'Introspection JSON' : 'SDL'}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">Schema Types</p>
              <p className="mt-1 text-xl font-mono tabular-nums font-bold text-slate-900">
                {result.typeCount}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">
                Queries / Mutations
              </p>
              <p className="mt-1 text-xl font-mono tabular-nums font-bold text-slate-900">
                {result.queryCount} / {result.mutationCount}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">High-Risk Leads</p>
              <p className="mt-1 text-xl font-mono tabular-nums font-bold text-[#B91C1C]">
                {result.highRiskLeads.length}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">
                Sensitive Fields / Cycles
              </p>
              <p className="mt-1 text-xl font-mono tabular-nums font-bold text-[#B45309]">
                {result.sensitiveTypeFields.length} / {result.circularNestingPaths.length}
              </p>
            </div>
          </section>

          <p className="text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded-lg px-4 py-3">
            {result.summary}
          </p>

          {/* Operations Table */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900">
                Root GraphQL Operations &amp; Authorization Risk Analysis
              </h3>
              <span className="text-xs font-mono tabular-nums text-slate-500">
                {result.operations.length} operations
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-2.5">Type</th>
                    <th className="px-4 py-2.5">Operation &amp; Arguments</th>
                    <th className="px-4 py-2.5">Return</th>
                    <th className="px-4 py-2.5">Risk</th>
                    <th className="px-4 py-2.5">Flags &amp; Safe Verification Hint</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {result.operations.map((op) => (
                    <tr key={`${op.kind}:${op.name}`} className="align-top">
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                        {op.kind}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-900">
                        <div className="font-semibold">{op.name}</div>
                        {op.args.length > 0 && (
                          <div className="mt-1 text-[11px] text-slate-500">
                            (
                            {op.args.map((a, idx) => (
                              <span
                                key={a.name}
                                className={a.isObjectRef ? 'text-[#B91C1C] font-semibold' : ''}
                              >
                                {idx > 0 ? ', ' : ''}
                                {a.name}: {a.type}
                              </span>
                            ))}
                            )
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-700 whitespace-nowrap">
                        {op.returnType}
                      </td>
                      <td
                        className={`px-4 py-3 font-mono text-[11px] whitespace-nowrap ${severityTextClass(op.riskSeverity)}`}
                      >
                        {op.riskSeverity}
                      </td>
                      <td className="px-4 py-3 space-y-1">
                        {op.riskFlags.length > 0 && (
                          <p className="font-medium text-slate-800">{op.riskFlags.join(' · ')}</p>
                        )}
                        <p className="text-slate-600">{op.safeCheckHint}</p>
                      </td>
                    </tr>
                  ))}
                  {result.operations.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-6 text-slate-500 text-center">
                        No root Query, Mutation, or Subscription operations detected in this schema.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900">
                  Sensitive Schema Fields (Excessive Data Review)
                </h3>
                <span className="text-xs font-mono tabular-nums text-slate-500">
                  {result.sensitiveTypeFields.length}
                </span>
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {result.sensitiveTypeFields.map((sf, i) => (
                  <div key={i} className="px-5 py-3 flex items-center justify-between gap-3">
                    <span className="font-mono font-medium text-slate-900">
                      {sf.typeName}.{sf.fieldName}
                    </span>
                    <span className="text-slate-600 text-right">{sf.category}</span>
                  </div>
                ))}
                {result.sensitiveTypeFields.length === 0 && (
                  <p className="p-5 text-slate-500">No sensitive field names detected.</p>
                )}
              </div>
            </section>

            <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900">
                  Circular Type Nesting Paths (Depth-Limit Check)
                </h3>
                <span className="text-xs font-mono tabular-nums text-slate-500">
                  {result.circularNestingPaths.length}
                </span>
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {result.circularNestingPaths.map((path, i) => (
                  <div key={i} className="px-5 py-3 font-mono text-slate-800">
                    {path}
                  </div>
                ))}
                {result.circularNestingPaths.length === 0 && (
                  <p className="p-5 text-slate-500">No circular type references detected.</p>
                )}
              </div>
            </section>
          </div>
        </div>
      )}
    </div>
  );
};

// ============================================================================
// 2. "WHAT'S NEW" SCOPE & ATTACK-SURFACE DIFFING TAB
// ============================================================================
export const SurfaceDiffTab: React.FC<{
  programId: string;
}> = ({ programId }) => {
  const [snapshots, setSnapshots] = useState<SurfaceSnapshotSummary[]>([]);
  const [selectedBaselineId, setSelectedBaselineId] = useState<string>('');
  const [diff, setDiff] = useState<SurfaceDiffResult | null>(null);
  const [newLabel, setNewLabel] = useState('');
  const [loading, setLoading] = useState(false);
  const [capturing, setCapturing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async (baselineId?: string) => {
    setLoading(true);
    setError(null);
    try {
      const [snaps, diffRes] = await Promise.all([
        api.listSnapshots(programId),
        api.diffSurface(programId, baselineId || undefined),
      ]);
      setSnapshots(snaps);
      setDiff(diffRes);
      if (!baselineId && diffRes.baselineSnapshot) {
        setSelectedBaselineId(diffRes.baselineSnapshot.id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load surface diff');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setSelectedBaselineId('');
    void loadData();
  }, [programId]);

  const handleCapture = async (e: React.FormEvent) => {
    e.preventDefault();
    setCapturing(true);
    setError(null);
    try {
      const snap = await api.captureSnapshot(programId, newLabel.trim() || undefined);
      setNewLabel('');
      setSelectedBaselineId(snap.id);
      await loadData(snap.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to capture snapshot');
    } finally {
      setCapturing(false);
    }
  };

  const handleSelectBaseline = async (id: string) => {
    setSelectedBaselineId(id);
    await loadData(id);
  };

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              &ldquo;What&apos;s New&rdquo; Scope &amp; Attack-Surface Diffing
            </h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Freeze baseline snapshots of your program&apos;s scope rules, discovered assets, and
              endpoints. Whenever you re-sync HackerOne/Bugcrowd or import fresh recon, immediately
              spot newly launched hosts and endpoints before other hunters.
            </p>
          </div>

          <form onSubmit={handleCapture} className="flex flex-wrap items-center gap-2 shrink-0">
            <input
              type="text"
              value={newLabel}
              onChange={(e) => setNewLabel(e.target.value)}
              placeholder="Baseline label (e.g. Week 1 Sync)"
              className="px-3 py-2 text-xs border border-slate-200 rounded-md w-56 focus:outline-none focus:ring-1 focus:ring-slate-400"
            />
            <button
              type="submit"
              disabled={capturing}
              className="px-4 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-md disabled:opacity-50 whitespace-nowrap"
            >
              {capturing ? 'Capturing...' : 'Capture Baseline Snapshot'}
            </button>
          </form>
        </div>

        {snapshots.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-100 text-xs">
            <div className="flex items-center gap-2">
              <span className="text-slate-600 font-medium">Compare Current Surface Against:</span>
              <select
                value={selectedBaselineId}
                onChange={(e) => void handleSelectBaseline(e.target.value)}
                className="px-3 py-1.5 text-xs border border-slate-200 rounded-md bg-white"
              >
                {snapshots.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label} ({s.scopeCount} scope · {s.assetCount} assets · {s.endpointCount}{' '}
                    endpoints)
                  </option>
                ))}
              </select>
            </div>
            <button
              type="button"
              disabled={loading}
              onClick={() => void loadData(selectedBaselineId || undefined)}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 whitespace-nowrap"
            >
              {loading ? 'Refreshing...' : 'Refresh Diff'}
            </button>
          </div>
        )}

        {error && (
          <p className="text-xs text-[#B91C1C] bg-red-50 border border-red-200 rounded-md px-3 py-2">
            {error}
          </p>
        )}
      </section>

      {diff && (
        <div className="space-y-6">
          <section className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">Current Scope</p>
              <p className="mt-1 text-xl font-mono tabular-nums font-bold text-slate-900">
                {diff.currentCounts.scopeCount}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">Current Assets</p>
              <p className="mt-1 text-xl font-mono tabular-nums font-bold text-slate-900">
                {diff.currentCounts.assetCount}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">
                Current Endpoints
              </p>
              <p className="mt-1 text-xl font-mono tabular-nums font-bold text-slate-900">
                {diff.currentCounts.endpointCount}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">Newly Added</p>
              <p className="mt-1 text-xl font-mono tabular-nums font-bold text-emerald-700">
                +{diff.totalAdded}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">Removed</p>
              <p className="mt-1 text-xl font-mono tabular-nums font-bold text-[#B91C1C]">
                -{diff.totalRemoved}
              </p>
            </div>
          </section>

          <p className="text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded-lg px-4 py-3">
            {diff.summary}
          </p>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {(
              [
                ['Scope Rules Delta', diff.addedScopeRules, diff.removedScopeRules],
                ['Assets & Hosts Delta', diff.addedAssets, diff.removedAssets],
                ['Endpoints & Routes Delta', diff.addedEndpoints, diff.removedEndpoints],
              ] as const
            ).map(([title, added, removed]) => (
              <section
                key={title}
                className="bg-white border border-slate-200 rounded-lg overflow-hidden"
              >
                <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-slate-900">{title}</h3>
                  <span className="text-[11px] font-mono tabular-nums text-slate-500">
                    +{added.length} / -{removed.length}
                  </span>
                </div>
                <div className="p-4 space-y-3 text-xs font-mono max-h-80 overflow-y-auto">
                  {added.length === 0 && removed.length === 0 && (
                    <p className="font-sans text-slate-500">No changes detected.</p>
                  )}
                  {added.map((item) => (
                    <div
                      key={`add-${item}`}
                      className="text-emerald-800 bg-emerald-50/70 px-2.5 py-1.5 rounded break-all"
                    >
                      + {item}
                    </div>
                  ))}
                  {removed.map((item) => (
                    <div
                      key={`rem-${item}`}
                      className="text-[#B91C1C] bg-red-50/70 px-2.5 py-1.5 rounded break-all"
                    >
                      - {item}
                    </div>
                  ))}
                </div>
              </section>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

// ============================================================================
// 3. INTERACTIVE OWASP WSTG / API TOP 10 CHECKLISTS TAB
// ============================================================================
const STATUS_OPTIONS: Array<{ value: ChecklistStatus; label: string }> = [
  { value: 'TODO', label: 'To Do' },
  { value: 'PASSED', label: 'Passed' },
  { value: 'FLAGGED', label: 'Flagged' },
  { value: 'NA', label: 'N/A' },
];

export const OwaspChecklistTab: React.FC<{
  programId: string;
}> = ({ programId }) => {
  const [endpoints, setEndpoints] = useState<EndpointRecord[]>([]);
  const [selectedEndpointId, setSelectedEndpointId] = useState<string>('');
  const [checklist, setChecklist] = useState<EndpointChecklistResponse | null>(null);
  const [draftNotes, setDraftNotes] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(false);
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const loadEndpoints = async () => {
      setLoading(true);
      setError(null);
      setChecklist(null);
      try {
        const res = await api.listEndpoints(programId);
        if (!active) return;
        setEndpoints(res.endpoints);
        const firstId = res.endpoints[0]?.id ?? '';
        setSelectedEndpointId(firstId);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load endpoints');
      } finally {
        if (active) setLoading(false);
      }
    };
    void loadEndpoints();
    return () => {
      active = false;
    };
  }, [programId]);

  useEffect(() => {
    if (!selectedEndpointId) {
      setChecklist(null);
      return;
    }
    let active = true;
    const loadChecklist = async () => {
      setLoading(true);
      setError(null);
      try {
        const data = await api.getEndpointChecklist(programId, selectedEndpointId);
        if (!active) return;
        setChecklist(data);
        const nextDrafts: Record<string, string> = {};
        for (const item of data.items) {
          nextDrafts[item.checkKey] = item.notes;
        }
        setDraftNotes(nextDrafts);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load checklist');
      } finally {
        if (active) setLoading(false);
      }
    };
    void loadChecklist();
    return () => {
      active = false;
    };
  }, [programId, selectedEndpointId]);

  const handleSaveItem = async (
    item: EndpointChecklistResponse['items'][number],
    status: ChecklistStatus,
    notesOverride?: string,
  ) => {
    if (!selectedEndpointId) return;
    setSavingKey(item.checkKey);
    setError(null);
    try {
      const updated = await api.updateEndpointChecklist(programId, selectedEndpointId, {
        checkKey: item.checkKey,
        category: item.category,
        title: item.title,
        guidance: item.guidance,
        status,
        notes: notesOverride ?? draftNotes[item.checkKey] ?? item.notes,
      });
      setChecklist(updated);
      const nextDrafts: Record<string, string> = {};
      for (const it of updated.items) {
        nextDrafts[it.checkKey] = it.notes;
      }
      setDraftNotes(nextDrafts);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save checklist status');
    } finally {
      setSavingKey(null);
    }
  };

  const completionPct =
    checklist && checklist.totalCount > 0
      ? Math.round((checklist.completedCount / checklist.totalCount) * 100)
      : 0;

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Interactive OWASP WSTG &amp; API Top 10 Testing Checklists
            </h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Each discovered endpoint automatically receives a tailored manual testing checklist
              (IDOR/BOLA, BFLA, Mass Assignment, CSRF, Auth/OAuth, and SSRF/Redirect checks) saved
              to your workspace.
            </p>
          </div>
          {endpoints.length > 0 && (
            <select
              value={selectedEndpointId}
              onChange={(e) => setSelectedEndpointId(e.target.value)}
              className="px-3 py-2 text-xs font-mono border border-slate-200 rounded-md bg-white max-w-md"
            >
              {endpoints.map((ep) => (
                <option key={ep.id} value={ep.id}>
                  {ep.httpMethod} {ep.url}
                </option>
              ))}
            </select>
          )}
        </div>

        {endpoints.length === 0 && !loading && (
          <p className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded-md p-4">
            No endpoints recorded for this program yet. Import a HAR, OpenAPI spec, Burp XML, or run
            Quick Audit to populate endpoints and unlock tailored OWASP checklists.
          </p>
        )}

        {error && (
          <p className="text-xs text-[#B91C1C] bg-red-50 border border-red-200 rounded-md px-3 py-2">
            {error}
          </p>
        )}
      </section>

      {checklist && (
        <div className="space-y-4">
          <section className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <p className="text-xs font-mono text-slate-900 font-semibold break-all">
                {checklist.httpMethod} {checklist.endpointUrl}
              </p>
              <p className="text-xs text-slate-500">
                <span className="font-mono tabular-nums font-semibold text-slate-800">
                  {checklist.completedCount}/{checklist.totalCount}
                </span>{' '}
                checks reviewed ({completionPct}%) ·{' '}
                <span className="font-mono tabular-nums font-semibold text-[#B91C1C]">
                  {checklist.flaggedCount} flagged
                </span>
              </p>
            </div>
            <div className="w-full sm:w-52 h-2 bg-slate-100 rounded-full overflow-hidden">
              <div
                className="h-full bg-[#0F172A] transition-all"
                style={{ width: `${completionPct}%` }}
              />
            </div>
          </section>

          <div className="space-y-3">
            {checklist.items.map((item) => {
              const isSaving = savingKey === item.checkKey;
              return (
                <section
                  key={item.checkKey}
                  className="bg-white border border-slate-200 rounded-lg p-5 space-y-3"
                >
                  <div className="flex flex-col md:flex-row md:items-start justify-between gap-3">
                    <div className="space-y-1">
                      <p className="text-[11px] font-mono text-slate-500">
                        {item.category} · {item.owaspRef}
                      </p>
                      <h3 className="text-sm font-semibold text-slate-900">{item.title}</h3>
                      <p className="text-xs text-slate-600">{item.guidance}</p>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      {STATUS_OPTIONS.map((opt) => {
                        const active = item.status === opt.value;
                        const activeStyle =
                          opt.value === 'FLAGGED'
                            ? 'bg-[#B91C1C] text-white border-[#B91C1C]'
                            : opt.value === 'PASSED'
                              ? 'bg-emerald-700 text-white border-emerald-700'
                              : 'bg-[#0F172A] text-white border-[#0F172A]';
                        return (
                          <button
                            key={opt.value}
                            type="button"
                            disabled={isSaving}
                            onClick={() => void handleSaveItem(item, opt.value)}
                            className={`px-2.5 py-1 text-[11px] font-medium rounded border transition-colors whitespace-nowrap ${
                              active
                                ? activeStyle
                                : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                            }`}
                          >
                            {opt.label}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  <div className="flex flex-col sm:flex-row gap-2 pt-2 border-t border-slate-100">
                    <input
                      type="text"
                      value={draftNotes[item.checkKey] ?? ''}
                      onChange={(e) =>
                        setDraftNotes((prev) => ({ ...prev, [item.checkKey]: e.target.value }))
                      }
                      placeholder="Researcher verification notes (secrets/tokens auto-redacted on save)..."
                      className="flex-1 px-3 py-1.5 text-xs border border-slate-200 rounded-md focus:outline-none focus:ring-1 focus:ring-slate-400"
                    />
                    <button
                      type="button"
                      disabled={isSaving}
                      onClick={() =>
                        void handleSaveItem(item, item.status, draftNotes[item.checkKey] ?? '')
                      }
                      className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      {isSaving ? 'Saving...' : 'Save Note'}
                    </button>
                  </div>
                </section>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
