import React, { useState } from 'react';
import {
  DATABASE_SCHEMA_SPECS,
  FOLDER_STRUCTURE_TREE,
  MULTI_AGENT_SPECS,
  PHASE_ROADMAP,
} from '../shared/architectureData.ts';

type DesignTab = 'overview' | 'schema' | 'agents' | 'security' | 'roadmap';

export const ArchitectureReviewPanel: React.FC = () => {
  const [tab, setTab] = useState<DesignTab>('overview');

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Architecture Design Review &amp; Implementation Plan
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Complete system blueprint, 18-table relational schema, multi-agent boundaries, security
            invariants, and 9-phase progressive roadmap.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start">
          {(
            [
              ['overview', 'Architecture & Tree'],
              ['schema', '18-Table Schema'],
              ['agents', 'Multi-Agent Model'],
              ['security', 'Security Layer'],
              ['roadmap', 'Phase Plan'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                tab === id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {tab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <section className="lg:col-span-6 bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <h2 className="text-base font-semibold text-slate-900">Layered Control Architecture</h2>
            <div className="divide-y divide-slate-200 text-sm">
              <div className="py-3">
                <p className="font-semibold text-slate-900">01. Researcher Web Console</p>
                <p className="text-xs text-slate-600 mt-1">
                  React + Vite + Tailwind workbench communicating strictly via Zod-validated JSON
                  endpoints under /api/*.
                </p>
              </div>
              <div className="py-3">
                <p className="font-semibold text-slate-900">02. Deterministic Authorization Gate</p>
                <p className="text-xs text-slate-600 mt-1">
                  Independent non-AI security layer enforcing exact/wildcard scope, exclusion
                  precedence, SSRF/DNS IP blocks, redirect chain validation, rate limits, request
                  budgets, and human approvals.
                </p>
              </div>
              <div className="py-3">
                <p className="font-semibold text-slate-900">03. Central Multi-Agent Orchestrator</p>
                <p className="text-xs text-slate-600 mt-1">
                  Task dependency DAG coordinating Program, Asset, Endpoint, Vulnerability, API,
                  AI Research, Evidence, and Report agents (Phases 2–7).
                </p>
              </div>
              <div className="py-3">
                <p className="font-semibold text-slate-900">04. Unified LLM Provider Layer</p>
                <p className="text-xs text-slate-600 mt-1">
                  Server-side abstraction supporting local Ollama inference and Cloud AI with strict
                  JSON schemas, credential redaction, and prompt-injection isolation (Phase 5).
                </p>
              </div>
              <div className="py-3">
                <p className="font-semibold text-slate-900">05. Persistence &amp; Audit Ledger</p>
                <p className="text-xs text-slate-600 mt-1">
                  Embedded SQLite WAL database with 18 normalized tables, parameterized queries, and
                  PostgreSQL-compatible DDL for future horizontal scaling.
                </p>
              </div>
            </div>
          </section>

          <section className="lg:col-span-6 bg-white border border-slate-200 rounded-lg p-6 space-y-3">
            <h2 className="text-base font-semibold text-slate-900">Modular Folder Structure</h2>
            <pre className="p-4 bg-slate-950 text-slate-100 rounded-md text-xs font-mono overflow-x-auto leading-relaxed">
              {FOLDER_STRUCTURE_TREE}
            </pre>
          </section>
        </div>
      )}

      {tab === 'schema' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="text-base font-semibold text-slate-900">
              Complete 18-Table Relational Schema
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              All 18 tables are provisioned in Phase 1 with foreign keys, check constraints, and
              query indexes.
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-6">Table</th>
                  <th className="py-2.5 px-4">Active Phase</th>
                  <th className="py-2.5 px-4">Domain Responsibility</th>
                  <th className="py-2.5 px-6">Key Columns</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {DATABASE_SCHEMA_SPECS.map((tbl) => (
                  <tr key={tbl.name} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-6 font-mono font-semibold text-slate-900 whitespace-nowrap">
                      {tbl.name}
                    </td>
                    <td className="py-2.5 px-4 text-slate-600 whitespace-nowrap">{tbl.phase}</td>
                    <td className="py-2.5 px-4 text-slate-700">{tbl.purpose}</td>
                    <td className="py-2.5 px-6 font-mono text-slate-500">{tbl.keyColumns}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === 'agents' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="text-base font-semibold text-slate-900">
              Specialized Multi-Agent Interaction Protocol
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Every agent operates on typed inputs/outputs and cannot bypass AuthorizationEngine or
              promote unverified observations to confirmed findings.
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-6">Agent</th>
                  <th className="py-2.5 px-4">Phase</th>
                  <th className="py-2.5 px-4">Inputs</th>
                  <th className="py-2.5 px-4">Outputs</th>
                  <th className="py-2.5 px-6">Safety Boundary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {MULTI_AGENT_SPECS.map((agent) => (
                  <tr key={agent.name} className="hover:bg-slate-50/70">
                    <td className="py-3 px-6 font-semibold text-slate-900 whitespace-nowrap">
                      {agent.name}
                    </td>
                    <td className="py-3 px-4 text-slate-600 whitespace-nowrap">{agent.phase}</td>
                    <td className="py-3 px-4 text-slate-700">{agent.inputs}</td>
                    <td className="py-3 px-4 text-slate-700">{agent.outputs}</td>
                    <td className="py-3 px-6 text-slate-600">{agent.safetyBoundary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === 'security' && (
        <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Security &amp; Authorization Invariants
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Enforced deterministically in Phase 1 before any downstream recon or AI agent runs.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs text-slate-700">
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-900">Scope &amp; Boundary Rules</h3>
              <ul className="list-disc pl-5 space-y-1.5">
                <li>Deny-by-default: programs in DRAFT, PAUSED, or REVOKED reject all targets.</li>
                <li>Explicit EXCLUDE rules are evaluated before ALLOW rules and always win.</li>
                <li>
                  Wildcard matching enforces strict DNS label boundaries (*.example.com rejects
                  notexample.com, example.com.evil.test, and apex example.com unless separately
                  listed).
                </li>
                <li>
                  URL prefix matching enforces exact scheme, host, effective port, and path-segment
                  boundaries (/v2 does not match /v20).
                </li>
              </ul>
            </div>

            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-900">SSRF, DNS &amp; Redaction Guards</h3>
              <ul className="list-disc pl-5 space-y-1.5">
                <li>
                  Rejects non-HTTP(S) schemes (file:, javascript:, data:, gopher:) and embedded
                  user:pass@ credentials.
                </li>
                <li>
                  Blocks loopback, RFC1918 private subnets, link-local / cloud metadata
                  (169.254.169.254), CGNAT, and IPv4-mapped IPv6 bypasses (::ffff:127.0.0.1) on both
                  hostnames and resolved DNS IPs.
                </li>
                <li>
                  Controlled loopback lab flag (allow_local_lab) only permits explicit loopback
                  targets for local vulnerable training apps, never LAN or cloud metadata.
                </li>
                <li>
                  Every hop in a redirect chain is independently validated; credentials, cookies,
                  JWTs, and API keys are automatically redacted prior to audit logging.
                </li>
              </ul>
            </div>
          </div>
        </section>
      )}

      {tab === 'roadmap' && (
        <section className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
          {PHASE_ROADMAP.map((item) => (
            <div key={item.phase} className="p-6 space-y-2">
              <div className="flex items-center justify-between gap-4">
                <h3 className="text-sm font-semibold text-slate-900">
                  Phase {item.phase}. {item.title}
                </h3>
                <span
                  className={`text-xs font-mono font-semibold ${
                    item.status === 'Completed' ? 'text-[#15803D]' : 'text-slate-500'
                  }`}
                >
                  {item.status}
                </span>
              </div>
              <ul className="list-disc pl-5 text-xs text-slate-600 space-y-1">
                {item.deliverables.map((d, i) => (
                  <li key={i}>{d}</li>
                ))}
              </ul>
              <p className="text-xs text-slate-500 pt-1">
                <span className="font-medium text-slate-700">Exit criteria:</span>{' '}
                {item.exitCriteria}
              </p>
            </div>
          ))}
        </section>
      )}
    </div>
  );
};
