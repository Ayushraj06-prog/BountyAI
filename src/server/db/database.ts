import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { INITIAL_SCHEMA_SQL, SCHEMA_TABLES } from './schema.ts';

export class BountyDatabase {
  public readonly db: DatabaseSync;
  public readonly dbPath: string;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      fs.mkdirSync(dir, { recursive: true });
    }

    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA foreign_keys = ON;');
    if (dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
    }
    this.initializeSchema();
  }

  private initializeSchema(): void {
    this.db.exec(INITIAL_SCHEMA_SQL);
  }

  public getExistingTables(): string[] {
    const rows = this.db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
      )
      .all() as Array<{ name: string }>;
    return rows.map((r) => r.name);
  }

  public getSchemaTableCount(): number {
    return SCHEMA_TABLES.length;
  }

  public seedDefaultsIfEmpty(): void {
    const userCount = this.db.prepare('SELECT COUNT(*) AS count FROM users').get() as {
      count: number;
    };
    const now = new Date().toISOString();

    if (userCount.count === 0) {
      this.db
        .prepare(
          `INSERT INTO users (id, email, display_name, role, is_active, created_at, updated_at)
           VALUES (?, ?, ?, ?, 1, ?, ?)`,
        )
        .run(
          'usr_lead_01',
          'researcher@bountyai.local',
          'Lead Security Researcher',
          'LEAD_RESEARCHER',
          now,
          now,
        );
    }

    const programCount = this.db.prepare('SELECT COUNT(*) AS count FROM programs').get() as {
      count: number;
    };
    if (programCount.count > 0) {
      return;
    }

    // Seed Program 1: Realistic Authorized Enterprise Bug Bounty Program
    const prog1Id = 'prog_acme_cloud';
    this.db
      .prepare(
        `INSERT INTO programs (
          id, name, slug, platform, description, authorization_status,
          rate_limit_per_minute, request_budget, requests_consumed,
          allow_local_lab, safe_harbor_url, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        prog1Id,
        'Acme Cloud Financial',
        'acme-cloud-financial',
        'HackerOne Private',
        'Authorized production web & API security research program covering customer-facing banking portals and public API gateways.',
        'AUTHORIZED',
        60,
        5000,
        142,
        0,
        'https://security.acmecloud.example/safe-harbor',
        now,
        now,
      );

    const prog1Rules: Array<[string, string, string, string, string]> = [
      ['ALLOW', 'WILDCARD_DOMAIN', '*.acmecloud.example', '*.acmecloud.example', 'All customer-facing subdomains'],
      ['ALLOW', 'DOMAIN', 'acmecloud.example', 'acmecloud.example', 'Primary apex web application'],
      ['ALLOW', 'URL_PREFIX', 'https://api.acmepay.example/v2/', 'https://api.acmepay.example/v2/', 'Public REST API v2 gateway'],
      ['ALLOW', 'IP_CIDR', '198.51.100.0/24', '198.51.100.0/24', 'Authorized edge ingress documentation block'],
      ['EXCLUDE', 'DOMAIN', 'payments-internal.acmecloud.example', 'payments-internal.acmecloud.example', 'Explicitly excluded PCI settlement host'],
      ['EXCLUDE', 'WILDCARD_DOMAIN', '*.corp.acmecloud.example', '*.corp.acmecloud.example', 'Corporate employee SSO & intranet excluded'],
      ['EXCLUDE', 'URL_PREFIX', 'https://app.acmecloud.example/admin/billing-export', 'https://app.acmecloud.example/admin/billing-export', 'Production billing export endpoint excluded'],
    ];

    const insertRule = this.db.prepare(
      `INSERT INTO scope_rules (id, program_id, action, rule_type, pattern, normalized_pattern, notes, is_active, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`,
    );

    for (const [action, ruleType, pattern, normalized, notes] of prog1Rules) {
      insertRule.run(
        `rule_${crypto.randomBytes(6).toString('hex')}`,
        prog1Id,
        action,
        ruleType,
        pattern,
        normalized,
        notes,
        now,
      );
    }

    const prog1PolicyText = [
      'In-Scope Assets:',
      '- *.acmecloud.example',
      '- acmecloud.example',
      '- https://api.acmepay.example/v2/',
      '- 198.51.100.0/24',
      '',
      'Out-of-Scope Exclusions:',
      '- payments-internal.acmecloud.example',
      '- *.corp.acmecloud.example',
      '- https://app.acmecloud.example/admin/billing-export',
      '',
      'Testing Restrictions:',
      '- Do not perform denial of service, brute force, or social engineering.',
      '- Maximum 60 requests per minute across all endpoints.',
      '- Third-party integrations may be tested on a case-by-case basis with prior notice.',
    ].join('\n');

    const prog1Restrictions = JSON.stringify([
      'Do not perform denial of service, brute force, or social engineering.',
      'Maximum 60 requests per minute across all endpoints.',
      'Third-party integrations require prior written review.',
    ]);
    const prog1Ambiguities = JSON.stringify([
      {
        id: 'amb_seed_01',
        excerpt: 'Third-party integrations may be tested on a case-by-case basis with prior notice.',
        reason: 'Conditional wording ("may be tested", "case-by-case") requires explicit human authorization before testing third-party hosts.',
        severity: 'HIGH',
        resolved: false,
      },
    ]);

    this.db
      .prepare(
        `INSERT INTO program_policies (id, program_id, version, raw_policy_text, testing_restrictions_json, ambiguity_flags_json, review_status, created_at, updated_at)
         VALUES (?, ?, 1, ?, ?, ?, 'NEEDS_HUMAN_REVIEW', ?, ?)`,
      )
      .run('pol_acme_v1', prog1Id, prog1PolicyText, prog1Restrictions, prog1Ambiguities, now, now);

    // Seed Program 2: Intentionally Vulnerable Local Training Lab
    const prog2Id = 'prog_local_juiceshop';
    this.db
      .prepare(
        `INSERT INTO programs (
          id, name, slug, platform, description, authorization_status,
          rate_limit_per_minute, request_budget, requests_consumed,
          allow_local_lab, safe_harbor_url, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        prog2Id,
        'Local OWASP Juice Shop Lab',
        'local-owasp-juice-shop',
        'Local Training Lab',
        'Intentionally vulnerable local container instance for integration testing and safe verification methodology development.',
        'AUTHORIZED',
        120,
        10000,
        24,
        1,
        'http://127.0.0.1:3001',
        now,
        now,
      );

    insertRule.run(
      `rule_${crypto.randomBytes(6).toString('hex')}`,
      prog2Id,
      'ALLOW',
      'URL_PREFIX',
      'http://127.0.0.1:3001/',
      'http://127.0.0.1:3001/',
      'Authorized local OWASP Juice Shop container',
      now,
    );
    insertRule.run(
      `rule_${crypto.randomBytes(6).toString('hex')}`,
      prog2Id,
      'ALLOW',
      'DOMAIN',
      'localhost',
      'localhost',
      'Authorized local loopback training hostname',
      now,
    );

    this.db
      .prepare(
        `INSERT INTO program_policies (id, program_id, version, raw_policy_text, testing_restrictions_json, ambiguity_flags_json, review_status, created_at, updated_at)
         VALUES (?, ?, 1, ?, ?, '[]', 'APPROVED', ?, ?)`,
      )
      .run(
        'pol_lab_v1',
        prog2Id,
        'Local lab scope:\n- http://127.0.0.1:3001/\n- localhost\nAll testing restricted strictly to local Docker lab containers.',
        JSON.stringify(['Restricted strictly to local loopback lab containers.']),
        now,
        now,
      );

    // Seed Program 3: Draft Program Awaiting Authorization
    const prog3Id = 'prog_nova_health';
    this.db
      .prepare(
        `INSERT INTO programs (
          id, name, slug, platform, description, authorization_status,
          rate_limit_per_minute, request_budget, requests_consumed,
          allow_local_lab, safe_harbor_url, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        prog3Id,
        'Nova Health Patient Portal',
        'nova-health-portal',
        'Bugcrowd Private',
        'Pending final legal authorization sign-off. All target evaluations remain denied while in DRAFT status.',
        'DRAFT',
        30,
        2000,
        0,
        0,
        '',
        now,
        now,
      );

    insertRule.run(
      `rule_${crypto.randomBytes(6).toString('hex')}`,
      prog3Id,
      'ALLOW',
      'WILDCARD_DOMAIN',
      '*.novahealth.example',
      '*.novahealth.example',
      'Proposed portal wildcard (inactive until AUTHORIZED)',
      now,
    );

    // Seed Pending Human Approval Request for Ambiguous Policy
    this.db
      .prepare(
        `INSERT INTO approval_requests (
          id, program_id, request_type, title, details, target_ref, status, requested_by, created_at
        ) VALUES (?, ?, 'AMBIGUOUS_POLICY', ?, ?, ?, 'PENDING', ?, ?)`,
      )
      .run(
        'apr_seed_01',
        prog1Id,
        'Clarify third-party integration testing scope',
        'Policy line states: "Third-party integrations may be tested on a case-by-case basis with prior notice." Confirm whether OAuth callback subdomains on third-party providers are excluded.',
        'pol_acme_v1',
        'usr_lead_01',
        now,
      );

    // Seed Realistic Initial Audit Events (spanning recent days for real chart data)
    const insertAudit = this.db.prepare(
      `INSERT INTO audit_logs (id, program_id, actor_id, action, resource_type, resource_id, outcome, details_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    const dayMs = 24 * 60 * 60 * 1000;
    const baseTime = Date.now();
    const seedAudits: Array<[string, string, string, string, string, Record<string, unknown>, number]> = [
      [prog1Id, 'PROGRAM_CREATED', 'PROGRAM', prog1Id, 'SUCCESS', { name: 'Acme Cloud Financial', status: 'AUTHORIZED' }, 3],
      [prog1Id, 'AUTH_CHECK', 'TARGET', 'https://api.acmecloud.example/v1/accounts', 'ALLOWED', { reasonCode: 'MATCHED_ALLOW_RULE', rule: '*.acmecloud.example' }, 2],
      [prog1Id, 'AUTH_CHECK', 'TARGET', 'https://payments-internal.acmecloud.example/settle', 'DENIED', { reasonCode: 'MATCHED_EXCLUSION_RULE', rule: 'payments-internal.acmecloud.example' }, 2],
      [prog1Id, 'AUTH_CHECK', 'TARGET', 'http://169.254.169.254/latest/meta-data/', 'DENIED', { reasonCode: 'SSRF_PRIVATE_OR_METADATA_BLOCKED' }, 1],
      [prog1Id, 'AUTH_CHECK', 'TARGET', 'https://portal.acmecloud.example/login', 'ALLOWED', { reasonCode: 'MATCHED_ALLOW_RULE', rule: '*.acmecloud.example' }, 1],
      [prog2Id, 'AUTH_CHECK', 'TARGET', 'http://127.0.0.1:3001/rest/products/search', 'ALLOWED', { reasonCode: 'MATCHED_ALLOW_RULE', localLab: true }, 0],
      [prog3Id, 'AUTH_CHECK', 'TARGET', 'https://patient.novahealth.example/', 'DENIED', { reasonCode: 'PROGRAM_NOT_AUTHORIZED', status: 'DRAFT' }, 0],
    ];

    for (const [programId, action, resType, resId, outcome, details, daysAgo] of seedAudits) {
      const ts = new Date(baseTime - daysAgo * dayMs).toISOString();
      insertAudit.run(
        `aud_${crypto.randomBytes(6).toString('hex')}`,
        programId,
        'usr_lead_01',
        action,
        resType,
        resId,
        outcome,
        JSON.stringify(details),
        ts,
      );
    }

    // Seed Phase 2-7 Records so every intelligence module starts with realistic authorized data
    const asset1Id = 'ast_seed_portal';
    const asset2Id = 'ast_seed_api';
    const asset3Id = 'ast_seed_lab';
    const insertAsset = this.db.prepare(
      `INSERT INTO assets (id, program_id, asset_type, identifier, normalized_identifier, source_tool, status, metadata_json, first_seen_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)`,
    );
    insertAsset.run(asset1Id, prog1Id, 'WEB_SERVICE', 'https://portal.acmecloud.example', 'portal.acmecloud.example', 'httpx', JSON.stringify({ httpMetadata: { statusCode: 200, title: 'Acme Cloud Portal' } }), now, now);
    insertAsset.run(asset2Id, prog1Id, 'WEB_SERVICE', 'https://api.acmecloud.example', 'api.acmecloud.example', 'subfinder', JSON.stringify({ httpMetadata: { statusCode: 200, title: 'Acme API Gateway' } }), now, now);
    insertAsset.run(asset3Id, prog2Id, 'WEB_SERVICE', 'http://127.0.0.1:3001', '127.0.0.1', 'httpx', JSON.stringify({ httpMetadata: { statusCode: 200, title: 'OWASP Juice Shop' } }), now, now);

    const insertDom = this.db.prepare(
      `INSERT INTO domains (id, program_id, asset_id, fqdn, apex_domain, dns_records_json, ct_log_source, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    insertDom.run('dom_seed_01', prog1Id, asset1Id, 'portal.acmecloud.example', 'acmecloud.example', JSON.stringify({ A: ['198.51.100.42'] }), 'crt.sh', now);
    insertDom.run('dom_seed_02', prog1Id, asset2Id, 'api.acmecloud.example', 'acmecloud.example', JSON.stringify({ A: ['198.51.100.44'] }), 'crt.sh', now);

    const insertHost = this.db.prepare(
      `INSERT INTO hosts (id, program_id, asset_id, ip_address, hostname, ports_json, http_metadata_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    insertHost.run('hst_seed_01', prog1Id, asset1Id, '198.51.100.42', 'portal.acmecloud.example', JSON.stringify([443]), JSON.stringify({ statusCode: 200 }), now);
    insertHost.run('hst_seed_02', prog1Id, asset2Id, '198.51.100.44', 'api.acmecloud.example', JSON.stringify([443]), JSON.stringify({ statusCode: 200 }), now);

    const insertTech = this.db.prepare(
      `INSERT INTO technologies (id, asset_id, name, category, version, confidence, detected_by, created_at)
       VALUES (?, ?, ?, ?, ?, 0.9, 'httpx', ?)`,
    );
    insertTech.run('tec_seed_01', asset1Id, 'React', 'Frontend Framework', '19', now);
    insertTech.run('tec_seed_02', asset1Id, 'Cloudflare', 'Web Server / Edge', '', now);
    insertTech.run('tec_seed_03', asset2Id, 'Kong', 'API Gateway / Layer', '3.6', now);
    insertTech.run('tec_seed_04', asset2Id, 'Node.js', 'Backend Framework', '22', now);
    insertTech.run('tec_seed_05', asset3Id, 'Express', 'Backend Framework', '4.x', now);

    const ep1Id = 'ep_seed_01';
    const ep2Id = 'ep_seed_02';
    const ep3Id = 'ep_seed_03';
    const insertEp = this.db.prepare(
      `INSERT INTO endpoints (id, program_id, asset_id, url, http_method, path_pattern, query_params_json, form_fields_json, is_auth_route, source_tool, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    insertEp.run(ep1Id, prog1Id, asset2Id, 'https://api.acmecloud.example/v2/invoices/10492', 'GET', '/v2/invoices/{id}', JSON.stringify(['expand']), JSON.stringify([]), 0, 'openapi', now);
    insertEp.run(ep2Id, prog1Id, asset1Id, 'https://portal.acmecloud.example/oauth/callback', 'GET', '/oauth/callback', JSON.stringify(['code', 'state']), JSON.stringify([]), 1, 'katana', now);
    insertEp.run(ep3Id, prog2Id, asset3Id, 'http://127.0.0.1:3001/rest/products/search', 'GET', '/rest/products/search', JSON.stringify(['q']), JSON.stringify([]), 0, 'burp', now);

    this.db
      .prepare(
        `INSERT INTO api_endpoints (id, program_id, endpoint_id, spec_version, operation_id, request_schema_json, response_schema_json, sensitive_fields_json, object_ref_risk, created_at)
         VALUES (?, ?, ?, '3.0.3', 'getInvoiceById', '{}', ?, ?, 1, ?)`,
      )
      .run(
        'api_seed_01',
        prog1Id,
        ep1Id,
        JSON.stringify({ properties: { invoiceId: 'string', customerEmail: 'string', iban: 'string' } }),
        JSON.stringify(['customerEmail', 'iban']),
        now,
      );

    const finding1Id = 'fnd_seed_idor';
    const finding2Id = 'fnd_seed_cors';
    const insertFinding = this.db.prepare(
      `INSERT INTO findings (
        id, program_id, endpoint_id, title, affected_endpoint, vulnerability_category,
        severity, confidence_score, epistemic_status, validation_status,
        duplicate_fingerprint, cwe_id, cvss_vector, technical_explanation,
        remediation, evidence_refs_json, discovered_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    const ev1Id = 'evd_seed_01';
    insertFinding.run(
      finding1Id,
      prog1Id,
      ep1Id,
      'Potential Object-Level Authorization Gap on Invoice Retrieval Endpoint',
      'https://api.acmecloud.example/v2/invoices/{id}',
      'IDOR',
      'HIGH',
      0.82,
      'HUMAN_VALIDATED_FINDING',
      'CONFIRMED',
      'fp_seed_idor_001',
      'CWE-639',
      'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
      'Observed during controlled two-account testing: Account A could retrieve a non-sensitive test invoice owned by Account B when supplying the numeric invoice ID.',
      'Bind invoice lookup queries to the authenticated organization and user principal server-side and replace sequential numeric identifiers with random UUIDs.',
      JSON.stringify([ev1Id]),
      now,
      now,
    );

    insertFinding.run(
      finding2Id,
      prog1Id,
      ep2Id,
      'Reflective CORS Origin Header Observed on Portal API Preflight',
      'https://portal.acmecloud.example/oauth/callback',
      'CORS Misconfiguration',
      'MEDIUM',
      0.58,
      'UNVERIFIED_FINDING',
      'UNVERIFIED',
      'fp_seed_cors_002',
      'CWE-942',
      '',
      'Scanner Source: NUCLEI (Unverified automated observation — human verification required). Verify whether Access-Control-Allow-Credentials is true alongside sensitive user responses.',
      'Validate the Origin header strictly against an explicit allowlist of trusted origins and avoid combining dynamic origin reflection with credentials.',
      JSON.stringify([]),
      now,
      now,
    );

    const evHash = crypto.createHash('sha256').update('seed-evidence-idor').digest('hex');
    this.db
      .prepare(
        `INSERT INTO evidence (id, program_id, finding_id, evidence_type, title, redacted_request, redacted_response, artifact_path, sha256_hash, redaction_applied, captured_at)
         VALUES (?, ?, ?, 'HTTP_EXCHANGE', ?, ?, ?, '', ?, 1, ?)`,
      )
      .run(
        ev1Id,
        prog1Id,
        finding1Id,
        'Redacted Cross-Account Invoice Read (Test Accounts A & B)',
        'GET /v2/invoices/10492 HTTP/1.1\nHost: api.acmecloud.example\nAuthorization: [REDACTED]\nAccept: application/json',
        'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"invoiceId": 10492, "ownerAccount": "test-account-b", "status": "draft"}',
        evHash,
        now,
      );

    this.db
      .prepare(
        `INSERT INTO research_notes (id, program_id, finding_id, author_id, title, body, tags_json, created_at, updated_at)
         VALUES (?, ?, ?, 'usr_lead_01', ?, ?, ?, ?, ?)`,
      )
      .run(
        'nte_seed_01',
        prog1Id,
        finding1Id,
        'Invoice Endpoint Ownership Hypothesis & Verification Notes',
        'Confirmed using two researcher-owned test accounts that /v2/invoices/{id} enforces authentication but omits tenant ownership validation. Next step: verify whether /v2/invoices/{id}/pdf shares the same handler.',
        JSON.stringify(['idor', 'api-auth', 'verified']),
        now,
        now,
      );

    this.db
      .prepare(
        `INSERT INTO agent_tasks (id, program_id, session_id, agent_name, task_type, status, depends_on_task_id, payload_json, result_json, retry_count, max_retries, error_message, created_at, updated_at)
         VALUES (?, ?, NULL, 'ApiSecurityIntelligenceAgent', 'AUDIT_API_SCHEMAS', 'COMPLETED', NULL, '{}', ?, 0, 3, NULL, ?, ?)`,
      )
      .run(
        'tsk_seed_01',
        prog1Id,
        JSON.stringify({ apiOperationsAudited: 1, objectReferenceLeads: 1, sensitiveSchemaOperations: 1 }),
        now,
        now,
      );
  }

  public close(): void {
    this.db.close();
  }
}
