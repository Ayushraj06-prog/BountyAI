# BountyAI — System Architecture & Phase 1 Design Review

## 1. Detailed System Architecture

BountyAI is architected as a modular, safety-first, multi-agent vulnerability intelligence platform with strict separation between **authorization enforcement**, **data persistence**, **specialized analysis agents**, **LLM inference**, and **the researcher web console**.

```
+-------------------------------------------------------------------------+
|                    React + Vite + Tailwind Web Console                  |
|  Overview | Program Manager | Scope Studio | Auth Inspector | Audit Log |
+------------------------------------+------------------------------------+
                                     | REST JSON API (/api/*)
+------------------------------------v------------------------------------+
|                   API Gateway & Request Validation Layer                |
|        Express + Zod Schema Validation + Security Headers + Audit       |
+------------------------------------+------------------------------------+
                                     |
          +--------------------------+--------------------------+
          |                                                     |
+---------v-----------------------+   +-------------------------v---------+
|   Authorization & Safety Layer  |   |   Central Multi-Agent Orchestrator|
|   (Mandatory Gate — Non-AI)     |   |   (Phase 6 — Sequential/Parallel) |
| - Exact & Wildcard Scope Engine |   | - Program Intelligence Agent      |
| - Explicit Exclusion Precedence |   | - Asset Intelligence Agent        |
| - SSRF / Private IP / DNS Guard |   | - Endpoint Intelligence Agent     |
| - Redirect Chain Validator      |   | - Vulnerability Intelligence Agent|
| - Rate Limits & Request Budgets |   | - API Security Intelligence Agent |
| - Human Approval Gate           |   | - AI Research Analyst (Phase 5)   |
| - Sensitive Data Redactor       |   | - Evidence & Report Agents        |
+---------+-----------------------+   +-------------------------+---------+
          |                                                     |
          +--------------------------+--------------------------+
                                     |
          +--------------------------v--------------------------+
          |           Persistence & Audit Storage Layer         |
          |  SQLite (WAL Mode, 18 Normalized Tables, Prepared)  |
          |  PostgreSQL-ready ANSI SQL schema for future scale  |
          +-----------------------------------------------------+
```

### Architectural Invariants
1. **Non-Bypassable Authorization Boundary**: Every external target check, asset import validation, or proposed research action passes through the deterministic `AuthorizationEngine`. No LLM output or agent task can mutate or override authorization rules.
2. **Evidence Epistemic Separation**: All platform data models distinguish *Observed Evidence*, *AI Interpretation*, *Hypothesis*, *Unverified Finding*, and *Human-Validated Finding*.
3. **Untrusted Target Content Isolation**: Imported HTTP traffic, HTML, JavaScript, and policy prose are treated strictly as untrusted data. Credentials, cookies, tokens, and API keys are redacted prior to storage or external model dispatch.
4. **Controlled Passive/Imported Analysis Only**: BountyAI never provides unrestricted autonomous exploitation, arbitrary shell execution, brute-force workflows, credential attacks, or DoS tooling. Active verification testing is gated behind explicit local-lab authorization (`allow_local_lab`).

---

## 2. Complete Modular Folder Structure (Phases 1–9)

```
/
├── docs/
│   └── ARCHITECTURE.md                 # Complete design review & phase roadmap
├── data/                               # Local SQLite database storage (gitignored)
├── server.ts                           # Full-stack Express + Vite middleware entrypoint
├── src/
│   ├── shared/
│   │   ├── types.ts                    # Shared domain types, enums & API contracts
│   │   └── architectureData.ts         # Structured architecture & roadmap metadata
│   ├── server/
│   │   ├── config.ts                   # Validated environment configuration (Zod)
│   │   ├── db/
│   │   │   ├── schema.ts               # Complete 18-table ANSI/SQLite DDL schema
│   │   │   ├── database.ts             # SQLite connection manager, migrations & seeding
│   │   │   └── repositories/
│   │   │       ├── programRepository.ts
│   │   │       ├── approvalRepository.ts
│   │   │       └── auditRepository.ts
│   │   ├── security/
│   │   │   ├── redaction.ts            # Credential, token & cookie redaction engine
│   │   │   ├── ipUtils.ts              # IPv4/IPv6/CIDR parsing & SSRF private-range checks
│   │   │   ├── scopeParser.ts          # Deterministic scope & policy text parser + ambiguity detector
│   │   │   └── authorizationEngine.ts  # Non-AI target, redirect, rate-limit & budget gate
│   │   ├── services/
│   │   │   └── programService.ts       # Program lifecycle, policy import & budget orchestration
│   │   ├── routes/
│   │   │   ├── programs.ts             # /api/programs/* REST endpoints
│   │   │   ├── authorization.ts        # /api/authorization/* evaluation & redirect endpoints
│   │   │   ├── approvals.ts            # /api/approvals/* human approval workflow endpoints
│   │   │   └── audit.ts                # /api/audit-logs & /api/overview endpoints
│   │   ├── agents/                     # [Phases 2–7] Specialized Intelligence Agents
│   │   ├── orchestrator/               # [Phase 6] Central Task Queue & Event Bus
│   │   └── ai/                         # [Phase 5] Unified LLM Abstraction (Ollama + Cloud)
│   ├── components/
│   │   ├── Layout.tsx                  # Fixed sidebar + 3-zone top bar + content frame
│   │   ├── OverviewPanel.tsx           # Phase 1 Control Plane metrics & recent activity
│   │   ├── ProgramManagerPanel.tsx     # Program CRUD, policy import & ambiguity triage
│   │   ├── ScopeStudioPanel.tsx        # Scope rules, exclusions, CIDR & wildcard builder
│   │   ├── AuthInspectorPanel.tsx      # Real-time target & redirect authorization tester
│   │   ├── AuditApprovalsPanel.tsx     # Immutable audit trail & human approval workflow
│   │   └── ArchitectureReviewPanel.tsx # Interactive 6-section design & roadmap viewer
│   ├── lib/
│   │   └── api.ts                      # Typed frontend API client
│   ├── App.tsx                         # Main application controller
│   ├── main.tsx                        # React mount point
│   └── index.css                       # Tailwind v4 + typography system
└── tests/
    ├── scopeParser.test.ts             # Wildcard, CIDR, URL, policy & ambiguity tests
    ├── authorizationEngine.test.ts     # Boundary, exclusion, SSRF, redirect, budget tests
    ├── programManager.test.ts          # SQLite persistence, CRUD & audit integrity tests
    └── redaction.test.ts               # Secret, cookie & bearer redaction tests
```

---

## 3. Complete 18-Table Database Design

All 18 domain tables are provisioned in Phase 1 using portable ANSI SQLite DDL (with `PRAGMA foreign_keys = ON` and `PRAGMA journal_mode = WAL`), cleanly portable to PostgreSQL:

| # | Table | Primary Purpose | Key Relationships |
|---|-------|----------------|-------------------|
| 1 | `users` | Authorized researchers, reviewers, and admins with RBAC roles | Referenced by `audit_logs`, `approval_requests`, `research_notes` |
| 2 | `programs` | Bug bounty programs, platform metadata, authorization status, rate limits, request budgets, local-lab flag | Parent of `program_policies`, `scope_rules`, `assets`, `scan_sessions`, `findings` |
| 3 | `program_policies` | Versioned policy text, testing restrictions JSON, extracted ambiguity flags, human review status | `program_id -> programs.id` |
| 4 | `scope_rules` | Explicit `ALLOW` / `EXCLUDE` rules (`DOMAIN`, `WILDCARD_DOMAIN`, `URL_PREFIX`, `IP_CIDR`, `API_HOST`), normalized patterns, notes | `program_id -> programs.id` |
| 5 | `assets` | Normalized asset inventory records with deduplication keys | `program_id -> programs.id` |
| 6 | `domains` | Apex & discovered subdomains with DNS metadata and CT provenance | `program_id`, `asset_id` |
| 7 | `hosts` | Resolved IP addresses, open service metadata, HTTP probe snapshots | `program_id`, `asset_id` |
| 8 | `technologies` | Detected frameworks, WAFs, servers, CMSs, and versions | `asset_id -> assets.id` |
| 9 | `endpoints` | Discovered URLs, HTTP methods, query params, form fields, auth indicators | `program_id`, `asset_id` |
| 10 | `api_endpoints` | Parsed OpenAPI / observed API schemas, sensitive field flags, object-ref markers | `program_id`, `endpoint_id` |
| 11 | `scan_sessions` | Imported reconnaissance & analysis session tracking + consumed request counts | `program_id -> programs.id` |
| 12 | `agent_tasks` | Central orchestrator task queue, dependencies, state machine, retries, budgets | `program_id`, `session_id` |
| 13 | `findings` | Structured potential/validated vulnerabilities with epistemic status, CWE, CVSS, duplicate fingerprint | `program_id`, `endpoint_id` |
| 14 | `evidence` | Redacted HTTP requests/responses, screenshots, SHA-256 integrity hashes, timestamps | `program_id`, `finding_id` |
| 15 | `approval_requests` | Human-in-the-loop approval gates for ambiguous policy items or elevated actions | `program_id`, `requested_by`, `decided_by` |
| 16 | `reports` | Generated Markdown / HTML / JSON vulnerability reports & export history | `program_id`, `finding_id` |
| 17 | `audit_logs` | Immutable security audit trail of all authorization checks, policy edits, and approvals | `program_id`, `actor_id` |
| 18 | `research_notes` | Researcher hypotheses, manual verification logs, and knowledge-base entries | `program_id`, `finding_id`, `author_id` |

---

## 4. Multi-Agent Interaction Design

The Central Orchestrator (implemented in Phase 6 over the `agent_tasks` table) coordinates 8 specialized agents through a typed message contract:

1. **Program Intelligence Agent**: Parses program policies, flags ambiguous wording, emits structured `ScopeRule` candidates for human approval.
2. **Asset Intelligence Agent**: Normalizes Subfinder/Amass/httpx/DNS/CT imports, deduplicates hosts, builds the asset relationship graph.
3. **Endpoint Intelligence Agent**: Parses Katana/Burp/ZAP/OpenAPI/HAR exports, extracts parameters, classifies auth/API routes.
4. **Vulnerability Intelligence Agent**: Correlates scanner observations, checks false-positive heuristics, maps missing evidence.
5. **API Security Intelligence Agent**: Compares OpenAPI specs against observed API traffic, flags object-reference & schema drift anomalies.
6. **AI Research Analyst**: Operates behind the unified LLM abstraction (Ollama local + Cloud AI), produces JSON-schema-validated hypotheses with strict epistemic labels and prompt-injection framing.
7. **Evidence Intelligence Agent**: Redacts credentials, hashes evidence payloads for integrity, links artifacts to findings.
8. **Report Generation Agent**: Compiles verified findings + redacted evidence into Markdown, HTML, and JSON reports with CWE/CVSS guidance.

### Task Lifecycle State Machine
`QUEUED -> AUTH_CHECK -> (AWAITING_APPROVAL ->) RUNNING -> VALIDATING_OUTPUT -> COMPLETED | FAILED | CANCELLED`

Every transition writes an immutable record to `audit_logs`.

---

## 5. Security & Authorization Architecture

1. **Deny-by-Default Evaluation Order**:
   - Step 1: Program exists & authorization status is `AUTHORIZED` (not `DRAFT`, `PAUSED`, or `REVOKED`).
   - Step 2: URL / target syntax validation (reject `javascript:`, `file:`, `data:`, `gopher:`, embedded `user:pass@` credentials).
   - Step 3: SSRF & IP/DNS protection — block loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), unspecified (`0.0.0.0/8`, `::`), and IPv4-mapped IPv6 bypasses (`::ffff:127.0.0.1`), unless the program explicitly enables `allow_local_lab` for local vulnerable training targets.
   - Step 4: Explicit `EXCLUDE` rules evaluated **before** `ALLOW` rules — exclusions always win.
   - Step 5: Explicit `ALLOW` rules evaluated with strict DNS label boundaries (`*.example.com` matches `sub.example.com` and `a.b.example.com`, never `notexample.com`, `example.com.attacker.test`, or apex `example.com` unless explicitly allowed).
   - Step 6: Redirect chain validation — every redirect hop is independently validated through Steps 2–5.
   - Step 7: Per-program rate-limit window and request-budget verification.
   - Step 8: Ambiguity / restriction check — if policy contains unreviewed ambiguous flags affecting the target class, verdict escalates to `REQUIRES_HUMAN_APPROVAL`.
2. **Sensitive Data Redaction**: Automatic regex + key-based scrubbing of `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, JWTs, Bearer tokens, and secret query parameters before persistence or external dispatch.
3. **Database & API Hardening**: 100% parameterized prepared SQL statements, Zod request schema validation, strict CORS/origin handling, and zero arbitrary command execution.

---

## 6. Phase-Wise Implementation Plan

- **Phase 1 — Foundation (Current — Implemented & Verified)**: Folder architecture, validated configuration, 18-table SQLite database, Program Manager, deterministic Scope & Policy Parser with ambiguity detection, Authorization Engine (wildcards, exclusions, CIDR, SSRF, redirects, rate limits, request budgets), Sensitive Data Redaction, Approval Workflow, Audit Logging, Phase 1 React Console, and comprehensive automated unit tests.
- **Phase 2 — Asset Intelligence**: Importers for Subfinder, Amass, httpx, DNS, and CT datasets; technology fingerprinting; duplicate detection; asset graph.
- **Phase 3 — Endpoint Intelligence**: Parsers for Katana, Burp Suite, OWASP ZAP, OpenAPI, and HAR; query/form parameter extraction; endpoint relationship graphs.
- **Phase 4 — Vulnerability Intelligence**: Nuclei/ZAP/Burp finding ingestion, vulnerability taxonomy, false-positive heuristics, evidence correlation.
- **Phase 5 — AI Intelligence**: Unified LLM provider abstraction (Ollama local + Cloud AI via server-side Gemini / OpenAI-compatible interface), JSON schema validation, prompt-injection defense, confidence calibration.
- **Phase 6 — Multi-Agent Orchestration**: Agent registry, persistent task queue, dependency DAG, cancellation, timeouts, event bus.
- **Phase 7 — Evidence & Reporting**: Evidence vault with integrity hashes, screenshot handling, CWE/CVSS calculator, Markdown/HTML/JSON report generator.
- **Phase 8 — Advanced Dashboard & Analytics**: Attack-surface relationship graph visualization, AI Research Center, Agent Control Center, Recharts analytics.
- **Phase 9 — Testing & Hardening**: Integration tests against intentionally vulnerable local lab apps, security regression suite, performance profiling, deployment documentation.
