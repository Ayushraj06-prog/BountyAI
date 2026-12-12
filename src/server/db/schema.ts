/**
 * Complete 18-table BountyAI relational schema (SQLite WAL, ANSI/PostgreSQL-portable).
 * Provisioned upfront in Phase 1 so Phases 2-9 plug in without breaking migrations.
 */
export const SCHEMA_TABLES = [
  'users',
  'programs',
  'program_policies',
  'scope_rules',
  'assets',
  'domains',
  'hosts',
  'technologies',
  'endpoints',
  'api_endpoints',
  'scan_sessions',
  'agent_tasks',
  'findings',
  'evidence',
  'approval_requests',
  'reports',
  'audit_logs',
  'research_notes',
  'surface_snapshots',
  'endpoint_checklist_items',
  'bounty_submissions',
] as const;

export const INITIAL_SCHEMA_SQL = `
-- 1. Users (RBAC & audit attribution)
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('ADMIN', 'LEAD_RESEARCHER', 'RESEARCHER', 'REVIEWER')),
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 2. Programs (Bug bounty authorization root records)
CREATE TABLE IF NOT EXISTS programs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  platform TEXT NOT NULL DEFAULT 'Direct / Private',
  description TEXT NOT NULL DEFAULT '',
  authorization_status TEXT NOT NULL DEFAULT 'DRAFT'
    CHECK (authorization_status IN ('DRAFT', 'AUTHORIZED', 'PAUSED', 'REVOKED')),
  rate_limit_per_minute INTEGER NOT NULL DEFAULT 60,
  request_budget INTEGER NOT NULL DEFAULT 5000,
  requests_consumed INTEGER NOT NULL DEFAULT 0,
  allow_local_lab INTEGER NOT NULL DEFAULT 0,
  safe_harbor_url TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 3. ProgramPolicies (Versioned raw policy text, restrictions, ambiguity flags)
CREATE TABLE IF NOT EXISTS program_policies (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  version INTEGER NOT NULL DEFAULT 1,
  raw_policy_text TEXT NOT NULL DEFAULT '',
  testing_restrictions_json TEXT NOT NULL DEFAULT '[]',
  ambiguity_flags_json TEXT NOT NULL DEFAULT '[]',
  review_status TEXT NOT NULL DEFAULT 'UNREVIEWED'
    CHECK (review_status IN ('UNREVIEWED', 'NEEDS_HUMAN_REVIEW', 'APPROVED')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 4. ScopeRules (Explicit allowlists & exclusions with normalized matching patterns)
CREATE TABLE IF NOT EXISTS scope_rules (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  action TEXT NOT NULL CHECK (action IN ('ALLOW', 'EXCLUDE')),
  rule_type TEXT NOT NULL CHECK (rule_type IN ('DOMAIN', 'WILDCARD_DOMAIN', 'URL_PREFIX', 'IP_CIDR', 'API_HOST')),
  pattern TEXT NOT NULL,
  normalized_pattern TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  UNIQUE(program_id, action, rule_type, normalized_pattern)
);

-- 5. Assets (Phase 2: Normalized authorized asset inventory)
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  asset_type TEXT NOT NULL,
  identifier TEXT NOT NULL,
  normalized_identifier TEXT NOT NULL,
  source_tool TEXT NOT NULL DEFAULT 'manual',
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  UNIQUE(program_id, asset_type, normalized_identifier)
);

-- 6. Domains (Phase 2: Subdomain & DNS intelligence)
CREATE TABLE IF NOT EXISTS domains (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
  fqdn TEXT NOT NULL,
  apex_domain TEXT NOT NULL,
  dns_records_json TEXT NOT NULL DEFAULT '{}',
  ct_log_source TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(program_id, fqdn)
);

-- 7. Hosts (Phase 2: Resolved IPs & HTTP service metadata)
CREATE TABLE IF NOT EXISTS hosts (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
  ip_address TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  ports_json TEXT NOT NULL DEFAULT '[]',
  http_metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

-- 8. Technologies (Phase 2: Detected tech stack fingerprints)
CREATE TABLE IF NOT EXISTS technologies (
  id TEXT PRIMARY KEY,
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'Other',
  version TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 0.8,
  detected_by TEXT NOT NULL DEFAULT 'httpx',
  created_at TEXT NOT NULL
);

-- 9. Endpoints (Phase 3: Discovered web URLs, methods & parameters)
CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
  url TEXT NOT NULL,
  http_method TEXT NOT NULL DEFAULT 'GET',
  path_pattern TEXT NOT NULL,
  query_params_json TEXT NOT NULL DEFAULT '[]',
  form_fields_json TEXT NOT NULL DEFAULT '[]',
  is_auth_route INTEGER NOT NULL DEFAULT 0,
  source_tool TEXT NOT NULL DEFAULT 'manual',
  created_at TEXT NOT NULL
);

-- 10. APIEndpoints (Phase 3/5: OpenAPI & observed API structure)
CREATE TABLE IF NOT EXISTS api_endpoints (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  endpoint_id TEXT REFERENCES endpoints(id) ON DELETE SET NULL,
  spec_version TEXT NOT NULL DEFAULT '',
  operation_id TEXT NOT NULL DEFAULT '',
  request_schema_json TEXT NOT NULL DEFAULT '{}',
  response_schema_json TEXT NOT NULL DEFAULT '{}',
  sensitive_fields_json TEXT NOT NULL DEFAULT '[]',
  object_ref_risk INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

-- 11. ScanSessions (Phase 2-6: Imported discovery & analysis sessions)
CREATE TABLE IF NOT EXISTS scan_sessions (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  session_name TEXT NOT NULL,
  session_type TEXT NOT NULL DEFAULT 'IMPORT',
  status TEXT NOT NULL DEFAULT 'CREATED'
    CHECK (status IN ('CREATED', 'RUNNING', 'COMPLETED', 'CANCELLED', 'FAILED')),
  requests_used INTEGER NOT NULL DEFAULT 0,
  started_at TEXT NOT NULL,
  ended_at TEXT
);

-- 12. AgentTasks (Phase 6: Central orchestrator task ledger)
CREATE TABLE IF NOT EXISTS agent_tasks (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  session_id TEXT REFERENCES scan_sessions(id) ON DELETE SET NULL,
  agent_name TEXT NOT NULL,
  task_type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'QUEUED'
    CHECK (status IN ('QUEUED', 'AUTH_CHECK', 'AWAITING_APPROVAL', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED')),
  depends_on_task_id TEXT REFERENCES agent_tasks(id) ON DELETE SET NULL,
  payload_json TEXT NOT NULL DEFAULT '{}',
  result_json TEXT NOT NULL DEFAULT '{}',
  retry_count INTEGER NOT NULL DEFAULT 0,
  max_retries INTEGER NOT NULL DEFAULT 3,
  error_message TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 13. Findings (Phase 4-7: Structured vulnerability intelligence)
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  endpoint_id TEXT REFERENCES endpoints(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  affected_endpoint TEXT NOT NULL,
  vulnerability_category TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  confidence_score REAL NOT NULL DEFAULT 0.0,
  epistemic_status TEXT NOT NULL DEFAULT 'HYPOTHESIS'
    CHECK (epistemic_status IN ('OBSERVED_EVIDENCE', 'AI_INTERPRETATION', 'HYPOTHESIS', 'UNVERIFIED_FINDING', 'HUMAN_VALIDATED_FINDING')),
  validation_status TEXT NOT NULL DEFAULT 'UNVERIFIED'
    CHECK (validation_status IN ('UNVERIFIED', 'IN_REVIEW', 'CONFIRMED', 'FALSE_POSITIVE', 'DUPLICATE')),
  duplicate_fingerprint TEXT NOT NULL DEFAULT '',
  cwe_id TEXT NOT NULL DEFAULT '',
  cvss_vector TEXT NOT NULL DEFAULT '',
  technical_explanation TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  evidence_refs_json TEXT NOT NULL DEFAULT '[]',
  discovered_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 14. Evidence (Phase 7: Redacted HTTP exchanges, screenshots & integrity hashes)
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
  evidence_type TEXT NOT NULL CHECK (evidence_type IN ('HTTP_EXCHANGE', 'SCREENSHOT', 'SCANNER_OUTPUT', 'LOG_SNIPPET')),
  title TEXT NOT NULL,
  redacted_request TEXT NOT NULL DEFAULT '',
  redacted_response TEXT NOT NULL DEFAULT '',
  artifact_path TEXT NOT NULL DEFAULT '',
  sha256_hash TEXT NOT NULL,
  redaction_applied INTEGER NOT NULL DEFAULT 1,
  captured_at TEXT NOT NULL
);

-- 15. ApprovalRequests (Human-in-the-loop authorization & policy review gates)
CREATE TABLE IF NOT EXISTS approval_requests (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  request_type TEXT NOT NULL CHECK (request_type IN ('AMBIGUOUS_POLICY', 'SCOPE_EXCEPTION', 'LOCAL_LAB_ENABLE', 'BUDGET_OVERRIDE')),
  title TEXT NOT NULL,
  details TEXT NOT NULL,
  target_ref TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
  requested_by TEXT NOT NULL,
  decided_by TEXT,
  decision_notes TEXT,
  created_at TEXT NOT NULL,
  decided_at TEXT
);

-- 16. Reports (Phase 7: Generated Markdown/HTML/JSON reports)
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  export_format TEXT NOT NULL CHECK (export_format IN ('MARKDOWN', 'HTML', 'JSON')),
  content TEXT NOT NULL,
  validation_status TEXT NOT NULL DEFAULT 'DRAFT',
  created_at TEXT NOT NULL
);

-- 17. AuditLogs (Immutable security event & authorization decision ledger)
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  program_id TEXT REFERENCES programs(id) ON DELETE SET NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  outcome TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'ALLOWED', 'DENIED', 'REQUIRES_HUMAN_APPROVAL', 'ERROR')),
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

-- 18. ResearchNotes (Researcher hypotheses & knowledge base)
CREATE TABLE IF NOT EXISTS research_notes (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
  author_id TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- 19. SurfaceSnapshots ("What's New" scope, asset & endpoint diff snapshots)
CREATE TABLE IF NOT EXISTS surface_snapshots (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  scope_json TEXT NOT NULL DEFAULT '[]',
  assets_json TEXT NOT NULL DEFAULT '[]',
  endpoints_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);

-- 20. EndpointChecklistItems (Persisted OWASP WSTG & API Top 10 testing progress)
CREATE TABLE IF NOT EXISTS endpoint_checklist_items (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  check_key TEXT NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  guidance TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'TODO' CHECK (status IN ('TODO', 'PASSED', 'FLAGGED', 'NA')),
  notes TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  UNIQUE(endpoint_id, check_key)
);

-- 21. BountySubmissions (HackerOne / Bugcrowd / Direct submission & payout tracker)
CREATE TABLE IF NOT EXISTS bounty_submissions (
  id TEXT PRIMARY KEY,
  program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
  report_id TEXT REFERENCES reports(id) ON DELETE SET NULL,
  platform TEXT NOT NULL DEFAULT 'HackerOne',
  external_ref TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  vrt_category TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  status TEXT NOT NULL DEFAULT 'SUBMITTED'
    CHECK (status IN ('DRAFT', 'SUBMITTED', 'TRIAGED', 'NEEDS_MORE_INFO', 'RESOLVED', 'DUPLICATE', 'INFORMATIVE', 'NA')),
  bounty_usd REAL NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT '',
  submitted_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Performance & query indexes
CREATE INDEX IF NOT EXISTS idx_scope_rules_program ON scope_rules(program_id, action, is_active);
CREATE INDEX IF NOT EXISTS idx_program_policies_program ON program_policies(program_id, version);
CREATE INDEX IF NOT EXISTS idx_audit_logs_program_time ON audit_logs(program_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approval_requests_status ON approval_requests(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_assets_program ON assets(program_id);
CREATE INDEX IF NOT EXISTS idx_endpoints_program ON endpoints(program_id);
CREATE INDEX IF NOT EXISTS idx_findings_program ON findings(program_id, severity);
CREATE INDEX IF NOT EXISTS idx_snapshots_program ON surface_snapshots(program_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_checklist_endpoint ON endpoint_checklist_items(endpoint_id);
CREATE INDEX IF NOT EXISTS idx_submissions_program ON bounty_submissions(program_id, submitted_at DESC);
`;
