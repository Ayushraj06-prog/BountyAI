import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AuthorizationStatus,
  PolicyAmbiguityFlag,
  PolicyReviewStatus,
  Program,
  ProgramPolicy,
  ProgramSummary,
  ScopeRule,
  ScopeRuleAction,
  ScopeRuleType,
} from '../../../shared/types.ts';

interface ProgramRow {
  id: string;
  name: string;
  slug: string;
  platform: string;
  description: string;
  authorization_status: AuthorizationStatus;
  rate_limit_per_minute: number;
  request_budget: number;
  requests_consumed: number;
  allow_local_lab: number;
  safe_harbor_url: string;
  created_at: string;
  updated_at: string;
}

interface ScopeRuleRow {
  id: string;
  program_id: string;
  action: ScopeRuleAction;
  rule_type: ScopeRuleType;
  pattern: string;
  normalized_pattern: string;
  notes: string;
  is_active: number;
  created_at: string;
}

interface PolicyRow {
  id: string;
  program_id: string;
  version: number;
  raw_policy_text: string;
  testing_restrictions_json: string;
  ambiguity_flags_json: string;
  review_status: PolicyReviewStatus;
  created_at: string;
  updated_at: string;
}

function mapProgram(row: ProgramRow): Program {
  return {
    id: row.id,
    name: row.name,
    slug: row.slug,
    platform: row.platform,
    description: row.description,
    authorizationStatus: row.authorization_status,
    rateLimitPerMinute: row.rate_limit_per_minute,
    requestBudget: row.request_budget,
    requestsConsumed: row.requests_consumed,
    allowLocalLab: row.allow_local_lab === 1,
    safeHarborUrl: row.safe_harbor_url,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapScopeRule(row: ScopeRuleRow): ScopeRule {
  return {
    id: row.id,
    programId: row.program_id,
    action: row.action,
    ruleType: row.rule_type,
    pattern: row.pattern,
    normalizedPattern: row.normalized_pattern,
    notes: row.notes,
    isActive: row.is_active === 1,
    createdAt: row.created_at,
  };
}

function mapPolicy(row: PolicyRow): ProgramPolicy {
  return {
    id: row.id,
    programId: row.program_id,
    version: row.version,
    rawPolicyText: row.raw_policy_text,
    testingRestrictions: JSON.parse(row.testing_restrictions_json || '[]') as string[],
    ambiguityFlags: JSON.parse(row.ambiguity_flags_json || '[]') as PolicyAmbiguityFlag[],
    reviewStatus: row.review_status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function toSlug(name: string): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return base || `program-${crypto.randomBytes(3).toString('hex')}`;
}

export class ProgramRepository {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  public listSummaries(): ProgramSummary[] {
    const rows = this.db
      .prepare('SELECT * FROM programs ORDER BY updated_at DESC, name ASC')
      .all() as unknown as ProgramRow[];

    return rows.map((row) => {
      const program = mapProgram(row);
      const rules = this.listScopeRules(program.id);
      const latestPolicy = this.getLatestPolicy(program.id);
      const pendingApprovals = this.db
        .prepare(
          "SELECT COUNT(*) AS count FROM approval_requests WHERE program_id = ? AND status = 'PENDING'",
        )
        .get(program.id) as { count: number };

      const unresolvedAmbiguityCount = latestPolicy
        ? latestPolicy.ambiguityFlags.filter((f) => !f.resolved).length
        : 0;

      return {
        ...program,
        scopeRules: rules,
        latestPolicy,
        allowRuleCount: rules.filter((r) => r.isActive && r.action === 'ALLOW').length,
        excludeRuleCount: rules.filter((r) => r.isActive && r.action === 'EXCLUDE').length,
        unresolvedAmbiguityCount,
        pendingApprovalCount: pendingApprovals.count ?? 0,
      };
    });
  }

  public getById(id: string): Program | null {
    const row = this.db
      .prepare('SELECT * FROM programs WHERE id = ?')
      .get(id) as unknown as ProgramRow | undefined;
    if (!row) return null;

    const program = mapProgram(row);
    program.scopeRules = this.listScopeRules(id);
    program.latestPolicy = this.getLatestPolicy(id);
    return program;
  }

  public create(input: {
    name: string;
    platform?: string;
    description?: string;
    authorizationStatus?: AuthorizationStatus;
    rateLimitPerMinute?: number;
    requestBudget?: number;
    allowLocalLab?: boolean;
    safeHarborUrl?: string;
  }): Program {
    const id = `prog_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    let slug = toSlug(input.name);

    const existingSlug = this.db.prepare('SELECT id FROM programs WHERE slug = ?').get(slug);
    if (existingSlug) {
      slug = `${slug}-${crypto.randomBytes(2).toString('hex')}`;
    }

    this.db
      .prepare(
        `INSERT INTO programs (
          id, name, slug, platform, description, authorization_status,
          rate_limit_per_minute, request_budget, requests_consumed,
          allow_local_lab, safe_harbor_url, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.name.trim(),
        slug,
        (input.platform ?? 'Direct / Private').trim(),
        (input.description ?? '').trim(),
        input.authorizationStatus ?? 'DRAFT',
        input.rateLimitPerMinute ?? 60,
        input.requestBudget ?? 5000,
        input.allowLocalLab ? 1 : 0,
        (input.safeHarborUrl ?? '').trim(),
        now,
        now,
      );

    return this.getById(id)!;
  }

  public update(
    id: string,
    patch: Partial<{
      name: string;
      platform: string;
      description: string;
      authorizationStatus: AuthorizationStatus;
      rateLimitPerMinute: number;
      requestBudget: number;
      requestsConsumed: number;
      allowLocalLab: boolean;
      safeHarborUrl: string;
    }>,
  ): Program | null {
    const existing = this.getById(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE programs SET
          name = ?,
          platform = ?,
          description = ?,
          authorization_status = ?,
          rate_limit_per_minute = ?,
          request_budget = ?,
          requests_consumed = ?,
          allow_local_lab = ?,
          safe_harbor_url = ?,
          updated_at = ?
         WHERE id = ?`,
      )
      .run(
        patch.name !== undefined ? patch.name.trim() : existing.name,
        patch.platform !== undefined ? patch.platform.trim() : existing.platform,
        patch.description !== undefined ? patch.description.trim() : existing.description,
        patch.authorizationStatus ?? existing.authorizationStatus,
        patch.rateLimitPerMinute ?? existing.rateLimitPerMinute,
        patch.requestBudget ?? existing.requestBudget,
        patch.requestsConsumed ?? existing.requestsConsumed,
        patch.allowLocalLab !== undefined
          ? patch.allowLocalLab
            ? 1
            : 0
          : existing.allowLocalLab
            ? 1
            : 0,
        patch.safeHarborUrl !== undefined ? patch.safeHarborUrl.trim() : existing.safeHarborUrl,
        now,
        id,
      );

    return this.getById(id);
  }

  public incrementRequestsConsumed(id: string, delta = 1): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        'UPDATE programs SET requests_consumed = requests_consumed + ?, updated_at = ? WHERE id = ?',
      )
      .run(delta, now, id);
  }

  public delete(id: string): boolean {
    const result = this.db.prepare('DELETE FROM programs WHERE id = ?').run(id);
    return Number(result.changes) > 0;
  }

  public listScopeRules(programId: string): ScopeRule[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM scope_rules
         WHERE program_id = ?
         ORDER BY CASE WHEN action = 'EXCLUDE' THEN 0 ELSE 1 END, created_at DESC`,
      )
      .all(programId) as unknown as ScopeRuleRow[];
    return rows.map(mapScopeRule);
  }

  public addScopeRule(input: {
    programId: string;
    action: ScopeRuleAction;
    ruleType: ScopeRuleType;
    pattern: string;
    normalizedPattern: string;
    notes?: string;
  }): ScopeRule {
    const id = `rule_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO scope_rules (
          id, program_id, action, rule_type, pattern, normalized_pattern, notes, is_active, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`,
      )
      .run(
        id,
        input.programId,
        input.action,
        input.ruleType,
        input.pattern,
        input.normalizedPattern,
        (input.notes ?? '').trim(),
        now,
      );

    this.db.prepare('UPDATE programs SET updated_at = ? WHERE id = ?').run(now, input.programId);

    const row = this.db
      .prepare('SELECT * FROM scope_rules WHERE id = ?')
      .get(id) as unknown as ScopeRuleRow;
    return mapScopeRule(row);
  }

  public toggleScopeRule(programId: string, ruleId: string, isActive: boolean): ScopeRule | null {
    const result = this.db
      .prepare('UPDATE scope_rules SET is_active = ? WHERE id = ? AND program_id = ?')
      .run(isActive ? 1 : 0, ruleId, programId);
    if (Number(result.changes) === 0) return null;
    const row = this.db
      .prepare('SELECT * FROM scope_rules WHERE id = ?')
      .get(ruleId) as unknown as ScopeRuleRow;
    return mapScopeRule(row);
  }

  public deleteScopeRule(programId: string, ruleId: string): boolean {
    const result = this.db
      .prepare('DELETE FROM scope_rules WHERE id = ? AND program_id = ?')
      .run(ruleId, programId);
    return Number(result.changes) > 0;
  }

  public getLatestPolicy(programId: string): ProgramPolicy | null {
    const row = this.db
      .prepare('SELECT * FROM program_policies WHERE program_id = ? ORDER BY version DESC LIMIT 1')
      .get(programId) as unknown as PolicyRow | undefined;
    return row ? mapPolicy(row) : null;
  }

  public savePolicyVersion(input: {
    programId: string;
    rawPolicyText: string;
    testingRestrictions: string[];
    ambiguityFlags: PolicyAmbiguityFlag[];
  }): ProgramPolicy {
    const latest = this.getLatestPolicy(input.programId);
    const nextVersion = latest ? latest.version + 1 : 1;
    const id = `pol_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const reviewStatus: PolicyReviewStatus =
      input.ambiguityFlags.some((f) => !f.resolved) ? 'NEEDS_HUMAN_REVIEW' : 'APPROVED';

    this.db
      .prepare(
        `INSERT INTO program_policies (
          id, program_id, version, raw_policy_text, testing_restrictions_json,
          ambiguity_flags_json, review_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        nextVersion,
        input.rawPolicyText,
        JSON.stringify(input.testingRestrictions),
        JSON.stringify(input.ambiguityFlags),
        reviewStatus,
        now,
        now,
      );

    this.db.prepare('UPDATE programs SET updated_at = ? WHERE id = ?').run(now, input.programId);
    return this.getLatestPolicy(input.programId)!;
  }

  public resolveAmbiguityFlag(programId: string, flagId: string): ProgramPolicy | null {
    const latest = this.getLatestPolicy(programId);
    if (!latest) return null;

    const updatedFlags = latest.ambiguityFlags.map((flag) =>
      flag.id === flagId ? { ...flag, resolved: true } : flag,
    );
    const reviewStatus: PolicyReviewStatus = updatedFlags.some((f) => !f.resolved)
      ? 'NEEDS_HUMAN_REVIEW'
      : 'APPROVED';
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE program_policies
         SET ambiguity_flags_json = ?, review_status = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(JSON.stringify(updatedFlags), reviewStatus, now, latest.id);

    return this.getLatestPolicy(programId);
  }
}
