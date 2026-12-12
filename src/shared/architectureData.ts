export interface SchemaTableSpec {
  name: string;
  phase: string;
  purpose: string;
  keyColumns: string;
}

export interface AgentSpec {
  name: string;
  phase: string;
  inputs: string;
  outputs: string;
  safetyBoundary: string;
}

export interface PhaseSpec {
  phase: number;
  title: string;
  status: 'Completed' | 'Planned';
  deliverables: string[];
  exitCriteria: string;
}

export const DATABASE_SCHEMA_SPECS: SchemaTableSpec[] = [
  { name: 'users', phase: 'Phase 1', purpose: 'Authorized researchers, reviewers, and RBAC roles', keyColumns: 'id, email, display_name, role, is_active' },
  { name: 'programs', phase: 'Phase 1', purpose: 'Bug bounty program authorization root records, rate limits & budgets', keyColumns: 'id, slug, authorization_status, rate_limit_per_minute, request_budget, allow_local_lab' },
  { name: 'program_policies', phase: 'Phase 1', purpose: 'Versioned policy prose, extracted restrictions, and ambiguity flags', keyColumns: 'id, program_id, version, raw_policy_text, ambiguity_flags_json, review_status' },
  { name: 'scope_rules', phase: 'Phase 1', purpose: 'Explicit ALLOW and EXCLUDE scope matchers (domain, wildcard, URL, CIDR)', keyColumns: 'id, program_id, action, rule_type, normalized_pattern, is_active' },
  { name: 'assets', phase: 'Phase 2', purpose: 'Normalized authorized asset inventory with deduplication constraints', keyColumns: 'id, program_id, asset_type, normalized_identifier, source_tool' },
  { name: 'domains', phase: 'Phase 2', purpose: 'Apex and discovered subdomains with DNS records and CT provenance', keyColumns: 'id, program_id, asset_id, fqdn, apex_domain, dns_records_json' },
  { name: 'hosts', phase: 'Phase 2', purpose: 'Resolved IP addresses, ports, and normalized HTTP metadata', keyColumns: 'id, program_id, asset_id, ip_address, ports_json, http_metadata_json' },
  { name: 'technologies', phase: 'Phase 2', purpose: 'Detected application stacks, servers, WAFs, and versions', keyColumns: 'id, asset_id, name, category, version, confidence' },
  { name: 'endpoints', phase: 'Phase 3', purpose: 'Discovered web URLs, methods, query parameters, forms, auth markers', keyColumns: 'id, program_id, url, http_method, query_params_json, is_auth_route' },
  { name: 'api_endpoints', phase: 'Phase 3', purpose: 'Parsed OpenAPI and observed API schemas with sensitive-field flags', keyColumns: 'id, program_id, endpoint_id, operation_id, object_ref_risk' },
  { name: 'scan_sessions', phase: 'Phase 2', purpose: 'Imported discovery and analysis session tracking with request budgets', keyColumns: 'id, program_id, session_name, status, requests_used' },
  { name: 'agent_tasks', phase: 'Phase 6', purpose: 'Central orchestrator persistent task queue, dependencies, and retries', keyColumns: 'id, program_id, agent_name, status, depends_on_task_id, retry_count' },
  { name: 'findings', phase: 'Phase 4', purpose: 'Structured vulnerability hypotheses & validated findings with CWE/CVSS', keyColumns: 'id, program_id, severity, confidence_score, epistemic_status, duplicate_fingerprint' },
  { name: 'evidence', phase: 'Phase 7', purpose: 'Redacted HTTP exchanges, screenshots, and SHA-256 integrity hashes', keyColumns: 'id, program_id, finding_id, evidence_type, sha256_hash, redaction_applied' },
  { name: 'approval_requests', phase: 'Phase 1', purpose: 'Human-in-the-loop approval gates for ambiguous policy or scope exceptions', keyColumns: 'id, program_id, request_type, target_ref, status, decided_by' },
  { name: 'reports', phase: 'Phase 7', purpose: 'Generated Markdown, HTML, and JSON vulnerability reports', keyColumns: 'id, program_id, finding_id, export_format, validation_status' },
  { name: 'audit_logs', phase: 'Phase 1', purpose: 'Immutable redacted ledger of authorization decisions and policy edits', keyColumns: 'id, program_id, actor_id, action, outcome, details_json, created_at' },
  { name: 'research_notes', phase: 'Phase 7', purpose: 'Researcher hypotheses, manual verification logs, and knowledge base', keyColumns: 'id, program_id, finding_id, author_id, title, body' },
];

export const MULTI_AGENT_SPECS: AgentSpec[] = [
  {
    name: 'Program Intelligence Agent',
    phase: 'Phase 1',
    inputs: 'Raw policy text, program metadata, exclusion lists',
    outputs: 'Normalized ScopeRule candidates, restriction lists, ambiguity flags',
    safetyBoundary: 'Cannot self-approve ambiguous language; opens ApprovalRequest for human review.',
  },
  {
    name: 'Asset Intelligence Agent',
    phase: 'Phase 2',
    inputs: 'Subfinder, Amass, httpx, DNS, and CT log exports',
    outputs: 'Deduplicated Assets, Domains, Hosts, Technologies, and relationship graph',
    safetyBoundary: 'Every imported host is filtered through AuthorizationEngine before persistence.',
  },
  {
    name: 'Endpoint Intelligence Agent',
    phase: 'Phase 3',
    inputs: 'Katana, Burp Suite, OWASP ZAP, OpenAPI, and HAR exports',
    outputs: 'Normalized Endpoints, parameters, auth routes, and endpoint graph',
    safetyBoundary: 'Read-only parsing of imported artifacts; credentials redacted at ingest.',
  },
  {
    name: 'Vulnerability Intelligence Agent',
    phase: 'Phase 4',
    inputs: 'Nuclei JSON, ZAP/Burp findings, endpoint and technology metadata',
    outputs: 'Correlated hypotheses, false-positive indicators, safe manual verification steps',
    safetyBoundary: 'Never marks scanner output as confirmed without human validation.',
  },
  {
    name: 'API Security Intelligence Agent',
    phase: 'Phase 3 / 5',
    inputs: 'OpenAPI specs and observed API HTTP exchanges',
    outputs: 'Schema drift diffs, sensitive-field exposure notes, object-reference leads',
    safetyBoundary: 'Passive schema comparison only; no automated active fuzzing.',
  },
  {
    name: 'AI Research Analyst',
    phase: 'Phase 5',
    inputs: 'Redacted HTTP traffic, correlated evidence, program context',
    outputs: 'JSON-schema-validated hypotheses with epistemic labels and safe next steps',
    safetyBoundary: 'Treats target content as untrusted data; secrets scrubbed before LLM dispatch.',
  },
  {
    name: 'Evidence Intelligence Agent',
    phase: 'Phase 7',
    inputs: 'HTTP request/response captures, screenshots, verification logs',
    outputs: 'Redacted, SHA-256-hashed evidence items linked to findings',
    safetyBoundary: 'Mandatory secret redaction and duplicate hash detection.',
  },
  {
    name: 'Report Generation Agent',
    phase: 'Phase 7',
    inputs: 'Validated findings, linked redacted evidence, CWE/CVSS metadata',
    outputs: 'Exportable Markdown, HTML, and JSON vulnerability reports',
    safetyBoundary: 'Explicitly prints validation status so unverified hypotheses cannot masquerade as confirmed bugs.',
  },
];

export const PHASE_ROADMAP: PhaseSpec[] = [
  {
    phase: 1,
    title: 'Foundation & Authorization Layer',
    status: 'Completed',
    deliverables: [
      'Modular full-stack folder structure and Zod-validated configuration',
      '18-table SQLite WAL database schema with parameterized repositories',
      'Program Manager CRUD, versioned policy storage, and ambiguity detection',
      'Deterministic Scope Parser (wildcards, URL prefixes, CIDRs, exclusions)',
      'Non-AI Authorization Engine (SSRF/IP/DNS guard, redirect chain validation, rate limits, budgets, human approvals)',
      'Sensitive-data redaction engine, immutable audit logs, and passing unit test suite',
    ],
    exitCriteria: 'All unit tests pass for scope boundaries, exclusion precedence, SSRF protection, redirect validation, budgets, and redaction.',
  },
  {
    phase: 2,
    title: 'Asset Intelligence',
    status: 'Completed',
    deliverables: [
      'Importers for Subfinder, Amass, httpx, DNS, and CT log datasets',
      'Technology classification and asset deduplication pipeline',
      'Asset relationship graph backed by domains, hosts, and technologies tables',
    ],
    exitCriteria: 'Imported recon datasets normalize cleanly and reject out-of-scope assets via Phase 1 AuthorizationEngine.',
  },
  {
    phase: 3,
    title: 'Endpoint & API Intelligence',
    status: 'Completed',
    deliverables: [
      'Parsers for Katana, Burp Suite XML/JSON, OWASP ZAP, OpenAPI, and HAR files',
      'Query parameter, form field, and authentication route classification',
      'Endpoint similarity and relationship graph indexing',
    ],
    exitCriteria: 'OpenAPI and HAR exports produce structured endpoint inventories with automatic credential redaction.',
  },
  {
    phase: 4,
    title: 'Vulnerability Intelligence',
    status: 'Completed',
    deliverables: [
      'Nuclei JSON and scanner report ingestion with duplicate fingerprinting',
      'False-positive indicator checks and missing-evidence diagnostics',
      'Technology-aware finding prioritization and epistemic state enforcement',
    ],
    exitCriteria: 'Scanner outputs map accurately to hypotheses without falsely promoting unverified findings.',
  },
  {
    phase: 5,
    title: 'AI Intelligence & LLM Abstraction',
    status: 'Completed',
    deliverables: [
      'Common LLM provider interface supporting local Ollama and server-side Cloud AI',
      'Structured JSON schema validation, retry backoff, and prompt-injection framing',
      'AI Research Analyst workspace distinguishing evidence, interpretation, and hypotheses',
    ],
    exitCriteria: 'AI outputs pass strict schema validation and never leak redacted credentials.',
  },
  {
    phase: 6,
    title: 'Multi-Agent Orchestration',
    status: 'Completed',
    deliverables: [
      'Central Orchestrator with Agent Registry and persistent task dependency DAG',
      'Sequential and parallel dataset analysis queues with cancellation and timeouts',
      'Human-in-the-loop pause/resume integration with ApprovalRequests',
    ],
    exitCriteria: 'Multi-step workflows execute, pause for human approval, cancel safely, and log every state transition.',
  },
  {
    phase: 7,
    title: 'Evidence Vault & Reporting',
    status: 'Completed',
    deliverables: [
      'Redacted HTTP exchange viewer, screenshot attachments, and SHA-256 integrity verification',
      'CWE classification and CVSS-assisted severity calculator',
      'Markdown, HTML, and JSON vulnerability report generator and export history',
    ],
    exitCriteria: 'Reports export cleanly with full reproduction steps, redacted evidence, and explicit validation status.',
  },
  {
    phase: 8,
    title: 'Advanced Research Dashboard & Analytics',
    status: 'Completed',
    deliverables: [
      'Interactive attack-surface relationship graph explorer',
      'AI Research Center, Agent Control Center, and Evidence Manager views',
      'Historical finding correlation and research knowledge base search',
    ],
    exitCriteria: 'End-to-end researcher workflow operates smoothly across all intelligence modules.',
  },
  {
    phase: 9,
    title: 'Testing, Local Lab Integration & Hardening',
    status: 'Completed',
    deliverables: [
      'Integration tests against intentionally vulnerable local lab applications',
      'Security regression suite (SSRF, injection, redaction, auth bypass checks)',
      'PostgreSQL migration verification, Docker Compose stack, and operational docs',
    ],
    exitCriteria: 'Full unit, integration, and security test suites pass with zero critical findings.',
  },
];

export const FOLDER_STRUCTURE_TREE = `bountyai/
├── docs/
│   └── ARCHITECTURE.md                 # Design review, 18-table schema & 9-phase roadmap
├── server.ts                           # Full-stack Express + Vite server (port 3000)
├── src/
│   ├── shared/
│   │   ├── types.ts                    # Shared domain interfaces & API contracts
│   │   └── architectureData.ts         # Structured schema, agent & roadmap registry
│   ├── server/
│   │   ├── config.ts                   # Zod-validated environment configuration
│   │   ├── app.ts                      # Composable Express API application factory
│   │   ├── db/
│   │   │   ├── schema.ts               # Complete 18-table SQLite WAL DDL schema
│   │   │   ├── database.ts             # Connection manager, migrations & local-lab seed
│   │   │   └── repositories/           # Parameterized SQL repositories
│   │   │       ├── programRepository.ts
│   │   │       ├── approvalRepository.ts
│   │   │       └── auditRepository.ts
│   │   ├── security/
│   │   │   ├── redaction.ts            # Credential, JWT, cookie & query secret redactor
│   │   │   ├── ipUtils.ts              # IPv4/IPv6/CIDR math & SSRF range classifier
│   │   │   ├── scopeParser.ts          # Wildcard, URL, CIDR & policy ambiguity parser
│   │   │   └── authorizationEngine.ts  # Non-AI target, redirect, rate-limit & budget gate
│   │   ├── services/
│   │   │   └── programService.ts       # Program lifecycle & policy import orchestration
│   │   └── routes/
│   │       └── api.ts                  # Zod-validated REST endpoints (/api/*)
│   ├── components/                     # Phase 1 React + Tailwind Research Console
│   └── lib/
│       └── api.ts                      # Typed frontend API client
└── tests/                              # Automated Phase 1 unit & integration tests
    ├── scopeParser.test.ts
    ├── authorizationEngine.test.ts
    ├── programManager.test.ts
    └── redaction.test.ts`;
