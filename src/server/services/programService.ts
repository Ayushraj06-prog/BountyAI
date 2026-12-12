import type {
  AuthorizationStatus,
  OverviewMetrics,
  PolicyParseResult,
  Program,
  ProgramPolicy,
  ProgramSummary,
  ScopeRule,
  ScopeRuleAction,
  ScopeRuleType,
} from '../../shared/types.ts';
import type { BountyDatabase } from '../db/database.ts';
import type { ApprovalRepository } from '../db/repositories/approvalRepository.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { ProgramRepository } from '../db/repositories/programRepository.ts';
import { normalizeScopePattern, parsePolicyText } from '../security/scopeParser.ts';

export class ProgramService {
  private readonly database: BountyDatabase;
  private readonly programRepo: ProgramRepository;
  private readonly approvalRepo: ApprovalRepository;
  private readonly auditRepo: AuditRepository;

  constructor(
    database: BountyDatabase,
    programRepo: ProgramRepository,
    approvalRepo: ApprovalRepository,
    auditRepo: AuditRepository,
  ) {
    this.database = database;
    this.programRepo = programRepo;
    this.approvalRepo = approvalRepo;
    this.auditRepo = auditRepo;
  }

  public listPrograms(): ProgramSummary[] {
    return this.programRepo.listSummaries();
  }

  public getProgram(id: string): Program | null {
    return this.programRepo.getById(id);
  }

  public createProgram(
    input: {
      name: string;
      platform?: string;
      description?: string;
      authorizationStatus?: AuthorizationStatus;
      rateLimitPerMinute?: number;
      requestBudget?: number;
      allowLocalLab?: boolean;
      safeHarborUrl?: string;
    },
    actorId = 'usr_lead_01',
  ): Program {
    const created = this.programRepo.create(input);
    this.auditRepo.log({
      programId: created.id,
      actorId,
      action: 'PROGRAM_CREATED',
      resourceType: 'PROGRAM',
      resourceId: created.id,
      outcome: 'SUCCESS',
      details: {
        name: created.name,
        authorizationStatus: created.authorizationStatus,
        allowLocalLab: created.allowLocalLab,
      },
    });
    return created;
  }

  public updateProgram(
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
    actorId = 'usr_lead_01',
  ): Program | null {
    const updated = this.programRepo.update(id, patch);
    if (!updated) return null;

    this.auditRepo.log({
      programId: updated.id,
      actorId,
      action: 'PROGRAM_UPDATED',
      resourceType: 'PROGRAM',
      resourceId: updated.id,
      outcome: 'SUCCESS',
      details: {
        updatedFields: Object.keys(patch),
        authorizationStatus: updated.authorizationStatus,
        allowLocalLab: updated.allowLocalLab,
      },
    });
    return updated;
  }

  public deleteProgram(id: string, actorId = 'usr_lead_01'): boolean {
    const existing = this.programRepo.getById(id);
    if (!existing) return false;
    const deleted = this.programRepo.delete(id);
    if (deleted) {
      this.auditRepo.log({
        programId: null,
        actorId,
        action: 'PROGRAM_DELETED',
        resourceType: 'PROGRAM',
        resourceId: id,
        outcome: 'SUCCESS',
        details: { name: existing.name },
      });
    }
    return deleted;
  }

  public addScopeRule(
    programId: string,
    input: {
      action: ScopeRuleAction;
      ruleType: ScopeRuleType;
      pattern: string;
      notes?: string;
    },
    actorId = 'usr_lead_01',
  ): ScopeRule {
    const program = this.programRepo.getById(programId);
    if (!program) {
      throw new Error(`Program "${programId}" not found.`);
    }

    const normalizedPattern = normalizeScopePattern(input.ruleType, input.pattern);
    const rule = this.programRepo.addScopeRule({
      programId,
      action: input.action,
      ruleType: input.ruleType,
      pattern: input.pattern.trim(),
      normalizedPattern,
      notes: input.notes,
    });

    this.auditRepo.log({
      programId,
      actorId,
      action: 'SCOPE_RULE_ADDED',
      resourceType: 'SCOPE_RULE',
      resourceId: rule.id,
      outcome: 'SUCCESS',
      details: {
        action: rule.action,
        ruleType: rule.ruleType,
        normalizedPattern: rule.normalizedPattern,
      },
    });

    return rule;
  }

  public toggleScopeRule(
    programId: string,
    ruleId: string,
    isActive: boolean,
    actorId = 'usr_lead_01',
  ): ScopeRule | null {
    const updated = this.programRepo.toggleScopeRule(programId, ruleId, isActive);
    if (!updated) return null;

    this.auditRepo.log({
      programId,
      actorId,
      action: 'SCOPE_RULE_TOGGLED',
      resourceType: 'SCOPE_RULE',
      resourceId: ruleId,
      outcome: 'SUCCESS',
      details: { isActive, pattern: updated.pattern },
    });
    return updated;
  }

  public deleteScopeRule(programId: string, ruleId: string, actorId = 'usr_lead_01'): boolean {
    const deleted = this.programRepo.deleteScopeRule(programId, ruleId);
    if (deleted) {
      this.auditRepo.log({
        programId,
        actorId,
        action: 'SCOPE_RULE_DELETED',
        resourceType: 'SCOPE_RULE',
        resourceId: ruleId,
        outcome: 'SUCCESS',
        details: { ruleId },
      });
    }
    return deleted;
  }

  public previewPolicyParse(rawPolicyText: string): PolicyParseResult {
    return parsePolicyText(rawPolicyText);
  }

  public importPolicy(
    programId: string,
    rawPolicyText: string,
    applyExtractedRules = true,
    actorId = 'usr_lead_01',
  ): {
    policy: ProgramPolicy;
    parsed: PolicyParseResult;
    addedRules: ScopeRule[];
    skippedDuplicates: number;
    createdApprovals: number;
  } {
    const program = this.programRepo.getById(programId);
    if (!program) {
      throw new Error(`Program "${programId}" not found.`);
    }

    const parsed = parsePolicyText(rawPolicyText);
    const policy = this.programRepo.savePolicyVersion({
      programId,
      rawPolicyText,
      testingRestrictions: parsed.testingRestrictions,
      ambiguityFlags: parsed.ambiguityFlags,
    });

    const addedRules: ScopeRule[] = [];
    let skippedDuplicates = 0;

    if (applyExtractedRules) {
      for (const candidate of parsed.candidates) {
        try {
          const added = this.programRepo.addScopeRule({
            programId,
            action: candidate.action,
            ruleType: candidate.ruleType,
            pattern: candidate.pattern,
            normalizedPattern: candidate.normalizedPattern,
            notes: candidate.notes,
          });
          addedRules.push(added);
        } catch {
          skippedDuplicates += 1;
        }
      }
    }

    // Automatically open human approval items for HIGH-severity ambiguous policy statements
    let createdApprovals = 0;
    for (const flag of parsed.ambiguityFlags.filter((f) => f.severity === 'HIGH')) {
      this.approvalRepo.create({
        programId,
        requestType: 'AMBIGUOUS_POLICY',
        title: `Review ambiguous policy clause (v${policy.version})`,
        details: `${flag.excerpt} — ${flag.reason}`,
        targetRef: policy.id,
        requestedBy: actorId,
      });
      createdApprovals += 1;
    }

    this.auditRepo.log({
      programId,
      actorId,
      action: 'POLICY_IMPORTED',
      resourceType: 'PROGRAM_POLICY',
      resourceId: policy.id,
      outcome: 'SUCCESS',
      details: {
        version: policy.version,
        addedRuleCount: addedRules.length,
        skippedDuplicates,
        ambiguityCount: parsed.ambiguityFlags.length,
        createdApprovals,
      },
    });

    return {
      policy,
      parsed,
      addedRules,
      skippedDuplicates,
      createdApprovals,
    };
  }

  public resolveAmbiguityFlag(
    programId: string,
    flagId: string,
    actorId = 'usr_lead_01',
  ): ProgramPolicy | null {
    const updated = this.programRepo.resolveAmbiguityFlag(programId, flagId);
    if (!updated) return null;

    this.auditRepo.log({
      programId,
      actorId,
      action: 'POLICY_AMBIGUITY_RESOLVED',
      resourceType: 'PROGRAM_POLICY',
      resourceId: updated.id,
      outcome: 'SUCCESS',
      details: { flagId, reviewStatus: updated.reviewStatus },
    });
    return updated;
  }

  public getOverviewMetrics(): OverviewMetrics {
    const programs = this.programRepo.listSummaries();
    const authStats = this.auditRepo.getAuthCheckStats();
    const pendingApprovals = this.approvalRepo.list('PENDING').length;
    const recentAudits = this.auditRepo.list({ limit: 100 }).length;

    const db = this.database.db;
    const totalAssets = (db.prepare('SELECT COUNT(*) AS count FROM assets').get() as { count: number }).count ?? 0;
    const totalEndpoints = (db.prepare('SELECT COUNT(*) AS count FROM endpoints').get() as { count: number }).count ?? 0;
    const totalApiEndpoints = (db.prepare('SELECT COUNT(*) AS count FROM api_endpoints').get() as { count: number }).count ?? 0;
    const findingTotals = db
      .prepare(
        `SELECT COUNT(*) AS total,
                SUM(CASE WHEN validation_status = 'CONFIRMED' THEN 1 ELSE 0 END) AS validated
         FROM findings
         WHERE validation_status NOT IN ('FALSE_POSITIVE', 'DUPLICATE')`,
      )
      .get() as { total: number; validated: number | null };
    const sevRows = db
      .prepare('SELECT severity, COUNT(*) AS count FROM findings GROUP BY severity')
      .all() as Array<{ severity: OverviewMetrics['findingsBySeverity'][number]['severity']; count: number }>;
    const sevMap = new Map(sevRows.map((r) => [r.severity, r.count]));
    const totalEvidence = (db.prepare('SELECT COUNT(*) AS count FROM evidence').get() as { count: number }).count ?? 0;
    const totalReports = (db.prepare('SELECT COUNT(*) AS count FROM reports').get() as { count: number }).count ?? 0;
    const completedAgentTasks = (
      db.prepare("SELECT COUNT(*) AS count FROM agent_tasks WHERE status = 'COMPLETED'").get() as { count: number }
    ).count ?? 0;

    return {
      totalPrograms: programs.length,
      authorizedPrograms: programs.filter((p) => p.authorizationStatus === 'AUTHORIZED').length,
      totalAllowRules: programs.reduce((acc, p) => acc + p.allowRuleCount, 0),
      totalExcludeRules: programs.reduce((acc, p) => acc + p.excludeRuleCount, 0),
      unresolvedAmbiguities: programs.reduce((acc, p) => acc + p.unresolvedAmbiguityCount, 0),
      pendingApprovals,
      totalAuthChecks: authStats.total,
      allowedAuthChecks: authStats.allowed,
      deniedAuthChecks: authStats.denied,
      recentAuditCount: recentAudits,
      schemaTableCount: this.database.getSchemaTableCount(),
      totalAssets,
      totalEndpoints,
      totalApiEndpoints,
      potentialFindings: findingTotals.total ?? 0,
      validatedFindings: findingTotals.validated ?? 0,
      totalEvidence,
      totalReports,
      completedAgentTasks,
      findingsBySeverity: (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const).map((severity) => ({
        severity,
        count: sevMap.get(severity) ?? 0,
      })),
      checkHistoryByDay: authStats.byDay,
    };
  }
}
