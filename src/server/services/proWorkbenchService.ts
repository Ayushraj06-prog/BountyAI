import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  BountySubmissionRecord,
  BountySubmissionStats,
  BountySubmissionStatus,
  ChecklistStatus,
  EndpointChecklistItem,
  EndpointChecklistResponse,
  FindingSeverity,
  GlobalSearchResponse,
  GlobalSearchResultItem,
  SurfaceDiffResult,
  SurfaceSnapshotSummary,
  WorkspaceBackupPayload,
  WorkspaceRestoreResult,
} from '../../shared/types.ts';
import type { AssetRepository } from '../db/repositories/assetRepository.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { EndpointRepository } from '../db/repositories/endpointRepository.ts';
import type { ProgramRepository } from '../db/repositories/programRepository.ts';
import { redactSensitiveText } from '../security/redaction.ts';

interface ChecklistTemplateItem {
  checkKey: string;
  category: string;
  owaspRef: string;
  title: string;
  guidance: string;
}

const BASE_CHECKLIST: ChecklistTemplateItem[] = [
  {
    checkKey: 'owasp_access_anon',
    category: 'Access Control',
    owaspRef: 'API1:2023 / WSTG-ATHZ-02',
    title: 'Verify unauthenticated access is rejected cleanly',
    guidance:
      'Replay the request without cookies or Authorization headers on a researcher-owned test resource and confirm HTTP 401/403 with no leaked body data.',
  },
  {
    checkKey: 'owasp_cors_headers',
    category: 'Security Headers & CORS',
    owaspRef: 'WSTG-CLNT-07 / WSTG-CONF-07',
    title: 'Inspect CORS Origin reflection, CSP, and cookie flags',
    guidance:
      'Confirm Access-Control-Allow-Origin does not echo arbitrary origins with credentials=true, and session cookies enforce HttpOnly, Secure, and SameSite.',
  },
  {
    checkKey: 'owasp_excessive_data',
    category: 'Data Exposure',
    owaspRef: 'API3:2023',
    title: 'Check response JSON for excessive/sensitive fields',
    guidance:
      'Inspect the full raw response in DevTools (not just what renders in the UI) for internal IDs, emails, password hashes, or admin metadata.',
  },
];

const OBJECT_REF_CHECKS: ChecklistTemplateItem[] = [
  {
    checkKey: 'owasp_bola_idor',
    category: 'IDOR / BOLA',
    owaspRef: 'API1:2023 / WSTG-ATHZ-04',
    title: 'Test horizontal object ownership (Account B -> Account A ID)',
    guidance:
      'Using two researcher-owned accounts, request Account A’s resource ID using Account B’s session token and compare responses in Access Control Diff.',
  },
  {
    checkKey: 'owasp_param_pollution',
    category: 'Input Handling',
    owaspRef: 'WSTG-INPV-04',
    title: 'Check alternate ID formats & parameter precedence',
    guidance:
      'Check if numeric IDs, UUIDs, or duplicate query/body object IDs are validated consistently on the server side.',
  },
];

const AUTH_ROUTE_CHECKS: ChecklistTemplateItem[] = [
  {
    checkKey: 'owasp_session_fixation',
    category: 'Authentication & Session',
    owaspRef: 'WSTG-SESS-03',
    title: 'Verify session token rotates on login and invalidates on logout',
    guidance:
      'Confirm a fresh session identifier is issued after authentication and that the previous token stops working immediately after logout.',
  },
  {
    checkKey: 'owasp_oauth_redirect',
    category: 'Authentication & Redirects',
    owaspRef: 'WSTG-CLNT-04 / API2:2023',
    title: 'Verify redirect_uri / returnUrl strict allowlist validation',
    guidance:
      'Inspect any next, returnUrl, or redirect_uri parameter to ensure only exact in-scope origins are accepted.',
  },
  {
    checkKey: 'owasp_mfa_rate_limit',
    category: 'Authentication Controls',
    owaspRef: 'WSTG-ATHN-03',
    title: 'Check account enumeration & lockout messaging',
    guidance:
      'Observe whether error messages or response timing distinguish valid vs invalid accounts during login or password reset.',
  },
];

const STATE_CHANGE_CHECKS: ChecklistTemplateItem[] = [
  {
    checkKey: 'owasp_bfla_role',
    category: 'Privilege Escalation (BFLA)',
    owaspRef: 'API5:2023',
    title: 'Verify lower-privilege role cannot invoke state-changing action',
    guidance:
      'Attempt the write operation with a standard/viewer test account you own to verify role enforcement happens on the server.',
  },
  {
    checkKey: 'owasp_mass_assignment',
    category: 'Mass Assignment',
    owaspRef: 'API3:2023',
    title: 'Check if read-only fields (role, plan, isAdmin) are ignored on write',
    guidance:
      'Compare GET response keys against allowed write fields; ensure the backend uses an explicit allowlist rather than binding raw request JSON.',
  },
  {
    checkKey: 'owasp_csrf_protection',
    category: 'CSRF / Origin Checks',
    owaspRef: 'WSTG-SESS-05',
    title: 'Verify CSRF token or strict SameSite + custom header enforcement',
    guidance:
      'Check whether cookie-authenticated write endpoints require an unpredictable anti-CSRF token or enforce JSON Content-Type + strict CORS.',
  },
];

const URL_FILE_PARAM_CHECKS: ChecklistTemplateItem[] = [
  {
    checkKey: 'owasp_ssrf_redirect',
    category: 'SSRF / Open Redirect',
    owaspRef: 'API7:2023 / WSTG-INPV-19',
    title: 'Inspect URL/callback/file parameters for strict allowlisting',
    guidance:
      'Review how URL, webhook, avatar, or export parameters are validated; verify only permitted schemes and hosts are accepted (never test cloud metadata without explicit authorization).',
  },
];

function computeDiffLists(baseline: string[], current: string[]) {
  const baseSet = new Set(baseline);
  const currSet = new Set(current);
  const added = current.filter((item) => !baseSet.has(item)).sort();
  const removed = baseline.filter((item) => !currSet.has(item)).sort();
  return { added, removed };
}

export class ProWorkbenchService {
  private readonly db: DatabaseSync;
  private readonly programRepo: ProgramRepository;
  private readonly assetRepo: AssetRepository;
  private readonly endpointRepo: EndpointRepository;
  private readonly auditRepo: AuditRepository;

  constructor(deps: {
    db: DatabaseSync;
    programRepo: ProgramRepository;
    assetRepo: AssetRepository;
    endpointRepo: EndpointRepository;
    auditRepo: AuditRepository;
  }) {
    this.db = deps.db;
    this.programRepo = deps.programRepo;
    this.assetRepo = deps.assetRepo;
    this.endpointRepo = deps.endpointRepo;
    this.auditRepo = deps.auditRepo;
  }

  // ==========================================
  // 1. "WHAT'S NEW" SURFACE SNAPSHOTS & DIFFING
  // ==========================================
  private getCurrentSurfaceSets(programId: string): {
    scope: string[];
    assets: string[];
    endpoints: string[];
  } {
    const program = this.programRepo.getById(programId);
    if (!program) {
      throw new Error(`Program "${programId}" not found.`);
    }
    const scope = (program.scopeRules ?? [])
      .filter((r) => r.isActive)
      .map((r) => `${r.action} ${r.ruleType}: ${r.normalizedPattern}`)
      .sort();
    const assets = this.assetRepo
      .listAssets(programId)
      .map((a) => `${a.assetType}: ${a.normalizedIdentifier}`)
      .sort();
    const endpoints = this.endpointRepo
      .listEndpoints(programId)
      .map((e) => `${e.httpMethod} ${e.url}`)
      .sort();

    return {
      scope: [...new Set(scope)],
      assets: [...new Set(assets)],
      endpoints: [...new Set(endpoints)],
    };
  }

  public listSnapshots(programId: string): SurfaceSnapshotSummary[] {
    const rows = this.db
      .prepare(
        `SELECT id, program_id, label, scope_json, assets_json, endpoints_json, created_at
         FROM surface_snapshots
         WHERE program_id = ?
         ORDER BY created_at DESC LIMIT 30`,
      )
      .all(programId) as Array<{
      id: string;
      program_id: string;
      label: string;
      scope_json: string;
      assets_json: string;
      endpoints_json: string;
      created_at: string;
    }>;

    return rows.map((row) => ({
      id: row.id,
      programId: row.program_id,
      label: row.label,
      scopeCount: (JSON.parse(row.scope_json || '[]') as unknown[]).length,
      assetCount: (JSON.parse(row.assets_json || '[]') as unknown[]).length,
      endpointCount: (JSON.parse(row.endpoints_json || '[]') as unknown[]).length,
      createdAt: row.created_at,
    }));
  }

  public captureSnapshot(
    programId: string,
    label?: string,
    actorId = 'usr_lead_01',
  ): SurfaceSnapshotSummary {
    const current = this.getCurrentSurfaceSets(programId);
    const id = `snp_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const finalLabel = label?.trim() || `Snapshot ${now.slice(0, 16).replace('T', ' ')} UTC`;

    this.db
      .prepare(
        `INSERT INTO surface_snapshots (id, program_id, label, scope_json, assets_json, endpoints_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        programId,
        finalLabel,
        JSON.stringify(current.scope),
        JSON.stringify(current.assets),
        JSON.stringify(current.endpoints),
        now,
      );

    this.auditRepo.log({
      programId,
      actorId,
      action: 'SURFACE_SNAPSHOT_CAPTURED',
      resourceType: 'SURFACE_SNAPSHOT',
      resourceId: id,
      outcome: 'SUCCESS',
      details: {
        label: finalLabel,
        scopeCount: current.scope.length,
        assetCount: current.assets.length,
        endpointCount: current.endpoints.length,
      },
    });

    return {
      id,
      programId,
      label: finalLabel,
      scopeCount: current.scope.length,
      assetCount: current.assets.length,
      endpointCount: current.endpoints.length,
      createdAt: now,
    };
  }

  public diffAgainstSnapshot(programId: string, baselineSnapshotId?: string): SurfaceDiffResult {
    const current = this.getCurrentSurfaceSets(programId);

    const row = baselineSnapshotId
      ? (this.db
          .prepare(
            `SELECT id, program_id, label, scope_json, assets_json, endpoints_json, created_at
             FROM surface_snapshots WHERE program_id = ? AND id = ?`,
          )
          .get(programId, baselineSnapshotId) as
          | {
              id: string;
              program_id: string;
              label: string;
              scope_json: string;
              assets_json: string;
              endpoints_json: string;
              created_at: string;
            }
          | undefined)
      : (this.db
          .prepare(
            `SELECT id, program_id, label, scope_json, assets_json, endpoints_json, created_at
             FROM surface_snapshots WHERE program_id = ? ORDER BY created_at DESC LIMIT 1`,
          )
          .get(programId) as
          | {
              id: string;
              program_id: string;
              label: string;
              scope_json: string;
              assets_json: string;
              endpoints_json: string;
              created_at: string;
            }
          | undefined);

    if (!row) {
      return {
        programId,
        baselineSnapshot: null,
        currentCounts: {
          scopeCount: current.scope.length,
          assetCount: current.assets.length,
          endpointCount: current.endpoints.length,
        },
        addedScopeRules: [],
        removedScopeRules: [],
        addedAssets: [],
        removedAssets: [],
        addedEndpoints: [],
        removedEndpoints: [],
        totalAdded: 0,
        totalRemoved: 0,
        summary:
          'No baseline snapshot captured yet. Click "Capture Baseline Snapshot" before your next scope sync or recon import to track newly added targets.',
      };
    }

    const baseScope = JSON.parse(row.scope_json || '[]') as string[];
    const baseAssets = JSON.parse(row.assets_json || '[]') as string[];
    const baseEndpoints = JSON.parse(row.endpoints_json || '[]') as string[];

    const scopeDiff = computeDiffLists(baseScope, current.scope);
    const assetDiff = computeDiffLists(baseAssets, current.assets);
    const endpointDiff = computeDiffLists(baseEndpoints, current.endpoints);

    const totalAdded =
      scopeDiff.added.length + assetDiff.added.length + endpointDiff.added.length;
    const totalRemoved =
      scopeDiff.removed.length + assetDiff.removed.length + endpointDiff.removed.length;

    const summary =
      totalAdded === 0 && totalRemoved === 0
        ? `No attack-surface changes since "${row.label}". Re-sync HackerOne/Bugcrowd or drop a new recon file to see newly introduced targets.`
        : `Detected +${totalAdded} new item(s) and -${totalRemoved} removed item(s) since "${row.label}" (+${scopeDiff.added.length} scope, +${assetDiff.added.length} assets, +${endpointDiff.added.length} endpoints).`;

    return {
      programId,
      baselineSnapshot: {
        id: row.id,
        programId: row.program_id,
        label: row.label,
        scopeCount: baseScope.length,
        assetCount: baseAssets.length,
        endpointCount: baseEndpoints.length,
        createdAt: row.created_at,
      },
      currentCounts: {
        scopeCount: current.scope.length,
        assetCount: current.assets.length,
        endpointCount: current.endpoints.length,
      },
      addedScopeRules: scopeDiff.added,
      removedScopeRules: scopeDiff.removed,
      addedAssets: assetDiff.added,
      removedAssets: assetDiff.removed,
      addedEndpoints: endpointDiff.added,
      removedEndpoints: endpointDiff.removed,
      totalAdded,
      totalRemoved,
      summary,
    };
  }

  // ==========================================
  // 2. INTERACTIVE OWASP WSTG / API TOP 10 CHECKLISTS
  // ==========================================
  public getEndpointChecklist(programId: string, endpointId: string): EndpointChecklistResponse {
    const endpoints = this.endpointRepo.listEndpoints(programId);
    const endpoint = endpoints.find((e) => e.id === endpointId);
    if (!endpoint) {
      throw new Error(`Endpoint "${endpointId}" not found for program "${programId}".`);
    }

    const template: ChecklistTemplateItem[] = [...BASE_CHECKLIST];
    const hasObjectRef =
      /\{[^}]+\}|\/\d+(?:\/|$)|[?&](?:id|user_?id|account_?id|invoice_?id|org_?id|tenant_?id)=/i.test(
        `${endpoint.pathPattern} ${endpoint.url}`,
      ) || endpoint.queryParams.some((p) => /id$|uid|account|org|tenant|invoice/i.test(p));

    if (hasObjectRef) template.push(...OBJECT_REF_CHECKS);
    if (endpoint.isAuthRoute) template.push(...AUTH_ROUTE_CHECKS);
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(endpoint.httpMethod.toUpperCase())) {
      template.push(...STATE_CHANGE_CHECKS);
    }
    if (
      endpoint.queryParams.some((p) => /url|uri|next|redirect|return|callback|file|path|dest/i.test(p))
    ) {
      template.push(...URL_FILE_PARAM_CHECKS);
    }

    const savedRows = this.db
      .prepare(
        `SELECT check_key, status, notes, updated_at
         FROM endpoint_checklist_items
         WHERE endpoint_id = ?`,
      )
      .all(endpointId) as Array<{
      check_key: string;
      status: ChecklistStatus;
      notes: string;
      updated_at: string;
    }>;

    const savedMap = new Map(savedRows.map((r) => [r.check_key, r]));

    const items: EndpointChecklistItem[] = template.map((t) => {
      const saved = savedMap.get(t.checkKey);
      return {
        checkKey: t.checkKey,
        category: t.category,
        owaspRef: t.owaspRef,
        title: t.title,
        guidance: t.guidance,
        status: saved?.status ?? 'TODO',
        notes: saved?.notes ?? '',
        updatedAt: saved?.updated_at ?? null,
      };
    });

    const completedCount = items.filter((i) => i.status !== 'TODO').length;
    const flaggedCount = items.filter((i) => i.status === 'FLAGGED').length;

    return {
      endpointId: endpoint.id,
      endpointUrl: endpoint.url,
      httpMethod: endpoint.httpMethod,
      completedCount,
      flaggedCount,
      totalCount: items.length,
      items,
    };
  }

  public updateChecklistItem(input: {
    programId: string;
    endpointId: string;
    checkKey: string;
    category: string;
    title: string;
    guidance: string;
    status: ChecklistStatus;
    notes?: string;
  }): EndpointChecklistResponse {
    const now = new Date().toISOString();
    const safeNotes = redactSensitiveText(input.notes ?? '').slice(0, 2000);
    const id = `chk_${crypto.randomBytes(6).toString('hex')}`;

    this.db
      .prepare(
        `INSERT INTO endpoint_checklist_items (
          id, program_id, endpoint_id, check_key, category, title, guidance, status, notes, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(endpoint_id, check_key) DO UPDATE SET
          status = excluded.status,
          notes = excluded.notes,
          updated_at = excluded.updated_at`,
      )
      .run(
        id,
        input.programId,
        input.endpointId,
        input.checkKey,
        input.category,
        input.title,
        input.guidance,
        input.status,
        safeNotes,
        now,
      );

    return this.getEndpointChecklist(input.programId, input.endpointId);
  }

  // ==========================================
  // 3. BOUNTY & SUBMISSION TRACKER
  // ==========================================
  public listSubmissions(programId?: string): {
    submissions: BountySubmissionRecord[];
    stats: BountySubmissionStats;
  } {
    const rows = programId
      ? (this.db
          .prepare(
            `SELECT s.*, p.name AS program_name
             FROM bounty_submissions s
             JOIN programs p ON p.id = s.program_id
             WHERE s.program_id = ?
             ORDER BY s.submitted_at DESC`,
          )
          .all(programId) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(
            `SELECT s.*, p.name AS program_name
             FROM bounty_submissions s
             JOIN programs p ON p.id = s.program_id
             ORDER BY s.submitted_at DESC`,
          )
          .all() as Array<Record<string, unknown>>);

    const submissions: BountySubmissionRecord[] = rows.map((r) => ({
      id: String(r.id),
      programId: String(r.program_id),
      programName: typeof r.program_name === 'string' ? r.program_name : undefined,
      findingId: typeof r.finding_id === 'string' ? r.finding_id : null,
      reportId: typeof r.report_id === 'string' ? r.report_id : null,
      platform: String(r.platform),
      externalRef: String(r.external_ref ?? ''),
      title: String(r.title),
      vrtCategory: String(r.vrt_category ?? ''),
      severity: String(r.severity) as FindingSeverity,
      status: String(r.status) as BountySubmissionStatus,
      bountyUsd: Number(r.bounty_usd ?? 0),
      notes: String(r.notes ?? ''),
      submittedAt: String(r.submitted_at),
      updatedAt: String(r.updated_at),
    }));

    const totalSubmissions = submissions.length;
    const resolvedCount = submissions.filter((s) => s.status === 'RESOLVED').length;
    const triagedOrResolved = submissions.filter(
      (s) => s.status === 'TRIAGED' || s.status === 'RESOLVED',
    ).length;
    const duplicateOrInformative = submissions.filter(
      (s) => s.status === 'DUPLICATE' || s.status === 'INFORMATIVE' || s.status === 'NA',
    ).length;
    const decided = triagedOrResolved + duplicateOrInformative;
    const acceptanceRatePct = decided > 0 ? Math.round((triagedOrResolved / decided) * 100) : 0;
    const totalBountyUsd = submissions.reduce((sum, s) => sum + (Number.isFinite(s.bountyUsd) ? s.bountyUsd : 0), 0);

    return {
      submissions,
      stats: {
        totalSubmissions,
        triagedOrResolved,
        resolvedCount,
        duplicateOrInformative,
        acceptanceRatePct,
        totalBountyUsd,
      },
    };
  }

  public createSubmission(
    input: {
      programId: string;
      findingId?: string | null;
      reportId?: string | null;
      platform: string;
      externalRef?: string;
      title: string;
      vrtCategory?: string;
      severity: FindingSeverity;
      status?: BountySubmissionStatus;
      bountyUsd?: number;
      notes?: string;
    },
    actorId = 'usr_lead_01',
  ): BountySubmissionRecord {
    const program = this.programRepo.getById(input.programId);
    if (!program) {
      throw new Error(`Program "${input.programId}" not found.`);
    }

    const id = `sub_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const status: BountySubmissionStatus = input.status ?? 'SUBMITTED';
    const bountyUsd = Math.max(0, Number(input.bountyUsd ?? 0) || 0);

    this.db
      .prepare(
        `INSERT INTO bounty_submissions (
          id, program_id, finding_id, report_id, platform, external_ref, title,
          vrt_category, severity, status, bounty_usd, notes, submitted_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.findingId ?? null,
        input.reportId ?? null,
        input.platform.trim() || 'HackerOne',
        (input.externalRef ?? '').trim(),
        input.title.trim(),
        (input.vrtCategory ?? '').trim(),
        input.severity,
        status,
        bountyUsd,
        redactSensitiveText(input.notes ?? '').trim(),
        now,
        now,
      );

    this.auditRepo.log({
      programId: input.programId,
      actorId,
      action: 'BOUNTY_SUBMISSION_LOGGED',
      resourceType: 'BOUNTY_SUBMISSION',
      resourceId: id,
      outcome: 'SUCCESS',
      details: { platform: input.platform, status, bountyUsd },
    });

    return this.listSubmissions(input.programId).submissions.find((s) => s.id === id)!;
  }

  public updateSubmission(
    id: string,
    patch: Partial<{
      status: BountySubmissionStatus;
      bountyUsd: number;
      externalRef: string;
      vrtCategory: string;
      notes: string;
    }>,
  ): BountySubmissionRecord | null {
    const existing = this.db
      .prepare('SELECT * FROM bounty_submissions WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    if (!existing) return null;

    const now = new Date().toISOString();
    const nextStatus = patch.status ?? String(existing.status);
    const nextBounty =
      patch.bountyUsd !== undefined ? Math.max(0, Number(patch.bountyUsd) || 0) : Number(existing.bounty_usd ?? 0);
    const nextRef = patch.externalRef !== undefined ? patch.externalRef.trim() : String(existing.external_ref ?? '');
    const nextVrt = patch.vrtCategory !== undefined ? patch.vrtCategory.trim() : String(existing.vrt_category ?? '');
    const nextNotes =
      patch.notes !== undefined
        ? redactSensitiveText(patch.notes).trim()
        : String(existing.notes ?? '');

    this.db
      .prepare(
        `UPDATE bounty_submissions
         SET status = ?, bounty_usd = ?, external_ref = ?, vrt_category = ?, notes = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(nextStatus, nextBounty, nextRef, nextVrt, nextNotes, now, id);

    return this.listSubmissions().submissions.find((s) => s.id === id) ?? null;
  }

  public deleteSubmission(id: string): boolean {
    const res = this.db.prepare('DELETE FROM bounty_submissions WHERE id = ?').run(id);
    return Number(res.changes ?? 0) > 0;
  }

  // ==========================================
  // 4. GLOBAL MULTI-PROGRAM SEARCH (Ctrl+K)
  // ==========================================
  public globalSearch(rawQuery: string, limit = 30): GlobalSearchResponse {
    const q = rawQuery.trim();
    if (!q) {
      return { query: '', totalMatches: 0, results: [] };
    }
    const pattern = `%${q.toLowerCase()}%`;
    const results: GlobalSearchResultItem[] = [];

    const programRows = this.db
      .prepare(
        `SELECT id, name, platform, authorization_status
         FROM programs
         WHERE lower(name) LIKE ? OR lower(platform) LIKE ? OR lower(description) LIKE ?
         LIMIT 6`,
      )
      .all(pattern, pattern, pattern) as Array<{
      id: string;
      name: string;
      platform: string;
      authorization_status: string;
    }>;

    for (const p of programRows) {
      results.push({
        kind: 'PROGRAM',
        id: p.id,
        programId: p.id,
        programName: p.name,
        title: p.name,
        subtitle: `${p.platform} · ${p.authorization_status}`,
        targetSection: 'programs',
      });
    }

    const scopeRows = this.db
      .prepare(
        `SELECT s.id, s.program_id, p.name AS program_name, s.action, s.rule_type, s.normalized_pattern
         FROM scope_rules s
         JOIN programs p ON p.id = s.program_id
         WHERE lower(s.normalized_pattern) LIKE ? OR lower(s.notes) LIKE ?
         LIMIT 6`,
      )
      .all(pattern, pattern) as Array<{
      id: string;
      program_id: string;
      program_name: string;
      action: string;
      rule_type: string;
      normalized_pattern: string;
    }>;

    for (const r of scopeRows) {
      results.push({
        kind: 'SCOPE_RULE',
        id: r.id,
        programId: r.program_id,
        programName: r.program_name,
        title: r.normalized_pattern,
        subtitle: `${r.action} · ${r.rule_type}`,
        targetSection: 'scope',
      });
    }

    const assetRows = this.db
      .prepare(
        `SELECT a.id, a.program_id, p.name AS program_name, a.asset_type, a.normalized_identifier, a.source_tool
         FROM assets a
         JOIN programs p ON p.id = a.program_id
         WHERE lower(a.normalized_identifier) LIKE ? OR lower(a.source_tool) LIKE ?
         LIMIT 6`,
      )
      .all(pattern, pattern) as Array<{
      id: string;
      program_id: string;
      program_name: string;
      asset_type: string;
      normalized_identifier: string;
      source_tool: string;
    }>;

    for (const a of assetRows) {
      results.push({
        kind: 'ASSET',
        id: a.id,
        programId: a.program_id,
        programName: a.program_name,
        title: a.normalized_identifier,
        subtitle: `${a.asset_type} · ${a.source_tool}`,
        targetSection: 'assets',
      });
    }

    const endpointRows = this.db
      .prepare(
        `SELECT e.id, e.program_id, p.name AS program_name, e.http_method, e.url, e.source_tool
         FROM endpoints e
         JOIN programs p ON p.id = e.program_id
         WHERE lower(e.url) LIKE ? OR lower(e.path_pattern) LIKE ?
         LIMIT 6`,
      )
      .all(pattern, pattern) as Array<{
      id: string;
      program_id: string;
      program_name: string;
      http_method: string;
      url: string;
      source_tool: string;
    }>;

    for (const e of endpointRows) {
      results.push({
        kind: 'ENDPOINT',
        id: e.id,
        programId: e.program_id,
        programName: e.program_name,
        title: `${e.http_method} ${e.url}`,
        subtitle: `Endpoint · ${e.source_tool}`,
        targetSection: 'endpoints',
      });
    }

    const findingRows = this.db
      .prepare(
        `SELECT f.id, f.program_id, p.name AS program_name, f.title, f.severity, f.validation_status, f.cwe_id
         FROM findings f
         JOIN programs p ON p.id = f.program_id
         WHERE lower(f.title) LIKE ? OR lower(f.affected_endpoint) LIKE ? OR lower(f.vulnerability_category) LIKE ? OR lower(f.cwe_id) LIKE ?
         LIMIT 6`,
      )
      .all(pattern, pattern, pattern, pattern) as Array<{
      id: string;
      program_id: string;
      program_name: string;
      title: string;
      severity: string;
      validation_status: string;
      cwe_id: string;
    }>;

    for (const f of findingRows) {
      results.push({
        kind: 'FINDING',
        id: f.id,
        programId: f.program_id,
        programName: f.program_name,
        title: f.title,
        subtitle: `${f.severity} · ${f.validation_status}${f.cwe_id ? ` · ${f.cwe_id}` : ''}`,
        targetSection: 'vulnerabilities',
      });
    }

    const noteRows = this.db
      .prepare(
        `SELECT n.id, n.program_id, p.name AS program_name, n.title, n.body
         FROM research_notes n
         JOIN programs p ON p.id = n.program_id
         WHERE lower(n.title) LIKE ? OR lower(n.body) LIKE ?
         LIMIT 5`,
      )
      .all(pattern, pattern) as Array<{
      id: string;
      program_id: string;
      program_name: string;
      title: string;
      body: string;
    }>;

    for (const n of noteRows) {
      results.push({
        kind: 'NOTE',
        id: n.id,
        programId: n.program_id,
        programName: n.program_name,
        title: n.title,
        subtitle: n.body.slice(0, 80),
        targetSection: 'evidence',
      });
    }

    const submissionRows = this.db
      .prepare(
        `SELECT s.id, s.program_id, p.name AS program_name, s.title, s.platform, s.status, s.bounty_usd
         FROM bounty_submissions s
         JOIN programs p ON p.id = s.program_id
         WHERE lower(s.title) LIKE ? OR lower(s.external_ref) LIKE ? OR lower(s.platform) LIKE ?
         LIMIT 5`,
      )
      .all(pattern, pattern, pattern) as Array<{
      id: string;
      program_id: string;
      program_name: string;
      title: string;
      platform: string;
      status: string;
      bounty_usd: number;
    }>;

    for (const s of submissionRows) {
      results.push({
        kind: 'SUBMISSION',
        id: s.id,
        programId: s.program_id,
        programName: s.program_name,
        title: s.title,
        subtitle: `${s.platform} · ${s.status}${s.bounty_usd > 0 ? ` · $${s.bounty_usd}` : ''}`,
        targetSection: 'reports',
      });
    }

    const sliced = results.slice(0, limit);
    return {
      query: q,
      totalMatches: sliced.length,
      results: sliced,
    };
  }

  // ==========================================
  // 5. WORKSPACE BACKUP & SAFE RESTORE
  // ==========================================
  public exportWorkspaceBackup(actorId = 'usr_lead_01'): WorkspaceBackupPayload {
    const programs = this.db.prepare('SELECT * FROM programs ORDER BY created_at ASC').all() as Record<string, unknown>[];
    const scopeRules = this.db.prepare('SELECT * FROM scope_rules ORDER BY created_at ASC').all() as Record<string, unknown>[];
    const programPolicies = this.db.prepare('SELECT * FROM program_policies ORDER BY created_at ASC').all() as Record<string, unknown>[];
    const assets = this.db.prepare('SELECT * FROM assets ORDER BY first_seen_at ASC').all() as Record<string, unknown>[];
    const endpoints = this.db.prepare('SELECT * FROM endpoints ORDER BY created_at ASC').all() as Record<string, unknown>[];
    const findings = this.db.prepare('SELECT * FROM findings ORDER BY discovered_at ASC').all() as Record<string, unknown>[];
    const researchNotes = this.db.prepare('SELECT * FROM research_notes ORDER BY created_at ASC').all() as Record<string, unknown>[];
    const bountySubmissions = this.db.prepare('SELECT * FROM bounty_submissions ORDER BY submitted_at ASC').all() as Record<string, unknown>[];

    const data = {
      programs,
      scopeRules,
      programPolicies,
      assets,
      endpoints,
      findings,
      researchNotes,
      bountySubmissions,
    };

    const sha256 = crypto.createHash('sha256').update(JSON.stringify(data)).digest('hex');

    this.auditRepo.log({
      programId: null,
      actorId,
      action: 'WORKSPACE_BACKUP_EXPORTED',
      resourceType: 'WORKSPACE',
      resourceId: sha256.slice(0, 12),
      outcome: 'SUCCESS',
      details: {
        programs: programs.length,
        findings: findings.length,
        submissions: bountySubmissions.length,
      },
    });

    return {
      version: 'bountyai-backup-v1',
      exportedAt: new Date().toISOString(),
      sha256,
      counts: {
        programs: programs.length,
        scopeRules: scopeRules.length,
        assets: assets.length,
        endpoints: endpoints.length,
        findings: findings.length,
        notes: researchNotes.length,
        submissions: bountySubmissions.length,
      },
      data,
    };
  }

  public restoreWorkspaceBackup(
    backup: WorkspaceBackupPayload,
    actorId = 'usr_lead_01',
  ): WorkspaceRestoreResult {
    if (backup.version !== 'bountyai-backup-v1' || !backup.data) {
      throw new Error('Unsupported backup version. Expected "bountyai-backup-v1".');
    }

    const expectedHash = crypto.createHash('sha256').update(JSON.stringify(backup.data)).digest('hex');
    if (backup.sha256 && backup.sha256 !== expectedHash) {
      throw new Error('Backup integrity check failed (SHA-256 mismatch). Refusing to restore corrupted or tampered file.');
    }

    let programsRestored = 0;
    let scopeRulesRestored = 0;
    let assetsRestored = 0;
    let endpointsRestored = 0;
    let findingsRestored = 0;
    let notesRestored = 0;
    let submissionsRestored = 0;
    let skippedExisting = 0;

    const now = new Date().toISOString();

    const insertProgram = this.db.prepare(
      `INSERT OR IGNORE INTO programs (
        id, name, slug, platform, description, authorization_status,
        rate_limit_per_minute, request_budget, requests_consumed,
        allow_local_lab, safe_harbor_url, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const p of backup.data.programs ?? []) {
      const res = insertProgram.run(
        String(p.id),
        String(p.name),
        String(p.slug),
        String(p.platform ?? 'Direct / Private'),
        String(p.description ?? ''),
        String(p.authorization_status ?? 'DRAFT'),
        Number(p.rate_limit_per_minute ?? 60),
        Number(p.request_budget ?? 5000),
        Number(p.requests_consumed ?? 0),
        Number(p.allow_local_lab ?? 0),
        String(p.safe_harbor_url ?? ''),
        String(p.created_at ?? now),
        String(p.updated_at ?? now),
      );
      if (Number(res.changes ?? 0) > 0) programsRestored += 1;
      else skippedExisting += 1;
    }

    const insertRule = this.db.prepare(
      `INSERT OR IGNORE INTO scope_rules (
        id, program_id, action, rule_type, pattern, normalized_pattern, notes, is_active, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const r of backup.data.scopeRules ?? []) {
      try {
        const res = insertRule.run(
          String(r.id),
          String(r.program_id),
          String(r.action),
          String(r.rule_type),
          String(r.pattern),
          String(r.normalized_pattern),
          String(r.notes ?? ''),
          Number(r.is_active ?? 1),
          String(r.created_at ?? now),
        );
        if (Number(res.changes ?? 0) > 0) scopeRulesRestored += 1;
        else skippedExisting += 1;
      } catch {
        skippedExisting += 1;
      }
    }

    const insertAsset = this.db.prepare(
      `INSERT OR IGNORE INTO assets (
        id, program_id, asset_type, identifier, normalized_identifier, source_tool,
        status, metadata_json, first_seen_at, last_seen_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const a of backup.data.assets ?? []) {
      try {
        const res = insertAsset.run(
          String(a.id),
          String(a.program_id),
          String(a.asset_type ?? 'SUBDOMAIN'),
          String(a.identifier),
          String(a.normalized_identifier),
          String(a.source_tool ?? 'backup'),
          String(a.status ?? 'ACTIVE'),
          String(a.metadata_json ?? '{}'),
          String(a.first_seen_at ?? now),
          String(a.last_seen_at ?? now),
        );
        if (Number(res.changes ?? 0) > 0) assetsRestored += 1;
        else skippedExisting += 1;
      } catch {
        skippedExisting += 1;
      }
    }

    const insertEndpoint = this.db.prepare(
      `INSERT OR IGNORE INTO endpoints (
        id, program_id, asset_id, url, http_method, path_pattern,
        query_params_json, form_fields_json, is_auth_route, source_tool, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const e of backup.data.endpoints ?? []) {
      try {
        const res = insertEndpoint.run(
          String(e.id),
          String(e.program_id),
          typeof e.asset_id === 'string' ? e.asset_id : null,
          String(e.url),
          String(e.http_method ?? 'GET'),
          String(e.path_pattern ?? '/'),
          String(e.query_params_json ?? '[]'),
          String(e.form_fields_json ?? '[]'),
          Number(e.is_auth_route ?? 0),
          String(e.source_tool ?? 'backup'),
          String(e.created_at ?? now),
        );
        if (Number(res.changes ?? 0) > 0) endpointsRestored += 1;
        else skippedExisting += 1;
      } catch {
        skippedExisting += 1;
      }
    }

    const insertFinding = this.db.prepare(
      `INSERT OR IGNORE INTO findings (
        id, program_id, endpoint_id, title, affected_endpoint, vulnerability_category,
        severity, confidence_score, epistemic_status, validation_status,
        duplicate_fingerprint, cwe_id, cvss_vector, technical_explanation,
        remediation, evidence_refs_json, discovered_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const f of backup.data.findings ?? []) {
      try {
        const res = insertFinding.run(
          String(f.id),
          String(f.program_id),
          typeof f.endpoint_id === 'string' ? f.endpoint_id : null,
          String(f.title),
          String(f.affected_endpoint),
          String(f.vulnerability_category),
          String(f.severity ?? 'MEDIUM'),
          Number(f.confidence_score ?? 0.5),
          String(f.epistemic_status ?? 'UNVERIFIED_FINDING'),
          String(f.validation_status ?? 'UNVERIFIED'),
          String(f.duplicate_fingerprint ?? ''),
          String(f.cwe_id ?? ''),
          String(f.cvss_vector ?? ''),
          String(f.technical_explanation ?? ''),
          String(f.remediation ?? ''),
          String(f.evidence_refs_json ?? '[]'),
          String(f.discovered_at ?? now),
          String(f.updated_at ?? now),
        );
        if (Number(res.changes ?? 0) > 0) findingsRestored += 1;
        else skippedExisting += 1;
      } catch {
        skippedExisting += 1;
      }
    }

    const insertNote = this.db.prepare(
      `INSERT OR IGNORE INTO research_notes (
        id, program_id, finding_id, author_id, title, body, tags_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const n of backup.data.researchNotes ?? []) {
      try {
        const res = insertNote.run(
          String(n.id),
          String(n.program_id),
          typeof n.finding_id === 'string' ? n.finding_id : null,
          String(n.author_id ?? actorId),
          String(n.title),
          redactSensitiveText(String(n.body ?? '')),
          String(n.tags_json ?? '[]'),
          String(n.created_at ?? now),
          String(n.updated_at ?? now),
        );
        if (Number(res.changes ?? 0) > 0) notesRestored += 1;
        else skippedExisting += 1;
      } catch {
        skippedExisting += 1;
      }
    }

    const insertSubmission = this.db.prepare(
      `INSERT OR IGNORE INTO bounty_submissions (
        id, program_id, finding_id, report_id, platform, external_ref, title,
        vrt_category, severity, status, bounty_usd, notes, submitted_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const s of backup.data.bountySubmissions ?? []) {
      try {
        const res = insertSubmission.run(
          String(s.id),
          String(s.program_id),
          typeof s.finding_id === 'string' ? s.finding_id : null,
          typeof s.report_id === 'string' ? s.report_id : null,
          String(s.platform ?? 'HackerOne'),
          String(s.external_ref ?? ''),
          String(s.title),
          String(s.vrt_category ?? ''),
          String(s.severity ?? 'MEDIUM'),
          String(s.status ?? 'SUBMITTED'),
          Number(s.bounty_usd ?? 0),
          redactSensitiveText(String(s.notes ?? '')),
          String(s.submitted_at ?? now),
          String(s.updated_at ?? now),
        );
        if (Number(res.changes ?? 0) > 0) submissionsRestored += 1;
        else skippedExisting += 1;
      } catch {
        skippedExisting += 1;
      }
    }

    this.auditRepo.log({
      programId: null,
      actorId,
      action: 'WORKSPACE_BACKUP_RESTORED',
      resourceType: 'WORKSPACE',
      resourceId: expectedHash.slice(0, 12),
      outcome: 'SUCCESS',
      details: {
        programsRestored,
        scopeRulesRestored,
        assetsRestored,
        endpointsRestored,
        findingsRestored,
        notesRestored,
        submissionsRestored,
        skippedExisting,
      },
    });

    return {
      programsRestored,
      scopeRulesRestored,
      assetsRestored,
      endpointsRestored,
      findingsRestored,
      notesRestored,
      submissionsRestored,
      skippedExisting,
      summary: `Restored ${programsRestored} program(s), ${scopeRulesRestored} scope rule(s), ${assetsRestored} asset(s), ${endpointsRestored} endpoint(s), ${findingsRestored} finding(s), ${notesRestored} note(s), and ${submissionsRestored} submission(s) (${skippedExisting} already present).`,
    };
  }
}
