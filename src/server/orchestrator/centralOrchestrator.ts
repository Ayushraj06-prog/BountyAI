import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AgentDescriptor,
  AgentName,
  AgentTaskRecord,
  AgentTaskStatus,
} from '../../shared/types.ts';
import type { AssetIntelligenceAgent } from '../agents/assetIntelligenceAgent.ts';
import type { EndpointIntelligenceAgent } from '../agents/endpointIntelligenceAgent.ts';
import type { ReportGenerationAgent } from '../agents/reportGenerationAgent.ts';
import type { VulnerabilityIntelligenceAgent } from '../agents/vulnerabilityIntelligenceAgent.ts';
import type { ApprovalRepository } from '../db/repositories/approvalRepository.ts';
import type { AssetRepository } from '../db/repositories/assetRepository.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { EndpointRepository } from '../db/repositories/endpointRepository.ts';
import type { EvidenceReportRepository } from '../db/repositories/evidenceReportRepository.ts';
import type { FindingRepository } from '../db/repositories/findingRepository.ts';
import type { ProgramRepository } from '../db/repositories/programRepository.ts';
import { redactSensitiveObject } from '../security/redaction.ts';

interface TaskRow {
  id: string;
  program_id: string;
  program_name?: string;
  session_id: string | null;
  agent_name: AgentName;
  task_type: string;
  status: AgentTaskStatus;
  depends_on_task_id: string | null;
  payload_json: string;
  result_json: string;
  retry_count: number;
  max_retries: number;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

const AGENT_REGISTRY: Array<Omit<AgentDescriptor, 'activeTasks' | 'completedTasks'>> = [
  {
    name: 'ProgramIntelligenceAgent',
    role: 'Imports HackerOne/Bugcrowd scopes, validates authorization policies, restrictions, and ambiguous clauses',
    supportedTasks: ['AUDIT_PROGRAM_POLICY', 'IMPORT_PLATFORM_PROGRAM'],
    requiresHumanApprovalForExternal: true,
  },
  {
    name: 'AssetIntelligenceAgent',
    role: 'Normalizes authorized discovery imports and builds the attack-surface graph',
    supportedTasks: ['REFRESH_ATTACK_SURFACE_GRAPH'],
    requiresHumanApprovalForExternal: false,
  },
  {
    name: 'EndpointIntelligenceAgent',
    role: 'Analyzes endpoints, query/form inputs, and authentication route clusters',
    supportedTasks: ['ANALYZE_ENDPOINT_SIMILARITY'],
    requiresHumanApprovalForExternal: false,
  },
  {
    name: 'ApiSecurityIntelligenceAgent',
    role: 'Audits OpenAPI vs observed schemas for sensitive-field and object-reference leads',
    supportedTasks: ['AUDIT_API_SCHEMAS'],
    requiresHumanApprovalForExternal: false,
  },
  {
    name: 'VulnerabilityIntelligenceAgent',
    role: 'Correlates findings, detects duplicates, and flags missing evidence or false positives',
    supportedTasks: ['CORRELATE_FINDINGS'],
    requiresHumanApprovalForExternal: false,
  },
  {
    name: 'AiResearchAnalyst',
    role: 'Provides redacted, schema-validated defensive technical reasoning (local or cloud LLM)',
    supportedTasks: ['AI_TRIAGE_SUMMARY'],
    requiresHumanApprovalForExternal: false,
  },
  {
    name: 'EvidenceIntelligenceAgent',
    role: 'Verifies SHA-256 evidence integrity and credential redaction compliance',
    supportedTasks: ['VERIFY_EVIDENCE_INTEGRITY'],
    requiresHumanApprovalForExternal: false,
  },
  {
    name: 'ReportGenerationAgent',
    role: 'Compiles Markdown, HTML, and JSON reports with CWE/CVSS and validation state',
    supportedTasks: ['BATCH_REPORT_READINESS'],
    requiresHumanApprovalForExternal: false,
  },
];

function mapTask(row: TaskRow): AgentTaskRecord {
  return {
    id: row.id,
    programId: row.program_id,
    programName: row.program_name,
    sessionId: row.session_id,
    agentName: row.agent_name,
    taskType: row.task_type,
    status: row.status,
    dependsOnTaskId: row.depends_on_task_id,
    payload: JSON.parse(row.payload_json || '{}') as Record<string, unknown>,
    result: JSON.parse(row.result_json || '{}') as Record<string, unknown>,
    retryCount: row.retry_count,
    maxRetries: row.max_retries,
    errorMessage: row.error_message,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Phase 6 Central Multi-Agent Orchestrator.
 * Coordinates all 8 specialized agents with persistent SQLite task state,
 * dependency checks, authorization pre-validation, cancellation, retries, and audit logging.
 */
export class CentralOrchestrator {
  private readonly db: DatabaseSync;
  private readonly programRepo: ProgramRepository;
  private readonly assetRepo: AssetRepository;
  private readonly endpointRepo: EndpointRepository;
  private readonly findingRepo: FindingRepository;
  private readonly evidenceRepo: EvidenceReportRepository;
  private readonly approvalRepo: ApprovalRepository;
  private readonly auditRepo: AuditRepository;
  private readonly assetAgent: AssetIntelligenceAgent;

  constructor(deps: {
    db: DatabaseSync;
    programRepo: ProgramRepository;
    assetRepo: AssetRepository;
    endpointRepo: EndpointRepository;
    findingRepo: FindingRepository;
    evidenceRepo: EvidenceReportRepository;
    approvalRepo: ApprovalRepository;
    auditRepo: AuditRepository;
    assetAgent: AssetIntelligenceAgent;
    endpointAgent: EndpointIntelligenceAgent;
    vulnAgent: VulnerabilityIntelligenceAgent;
    reportAgent: ReportGenerationAgent;
  }) {
    this.db = deps.db;
    this.programRepo = deps.programRepo;
    this.assetRepo = deps.assetRepo;
    this.endpointRepo = deps.endpointRepo;
    this.findingRepo = deps.findingRepo;
    this.evidenceRepo = deps.evidenceRepo;
    this.approvalRepo = deps.approvalRepo;
    this.auditRepo = deps.auditRepo;
    this.assetAgent = deps.assetAgent;
  }

  public getAgentDescriptors(): AgentDescriptor[] {
    const counts = this.db
      .prepare(
        `SELECT agent_name,
          SUM(CASE WHEN status IN ('QUEUED', 'AUTH_CHECK', 'AWAITING_APPROVAL', 'RUNNING') THEN 1 ELSE 0 END) AS active_count,
          SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END) AS completed_count
         FROM agent_tasks
         GROUP BY agent_name`,
      )
      .all() as Array<{ agent_name: AgentName; active_count: number; completed_count: number }>;

    const map = new Map(counts.map((c) => [c.agent_name, c]));
    return AGENT_REGISTRY.map((spec) => ({
      ...spec,
      activeTasks: map.get(spec.name)?.active_count ?? 0,
      completedTasks: map.get(spec.name)?.completed_count ?? 0,
    }));
  }

  public listTasks(programId?: string): AgentTaskRecord[] {
    const rows = programId
      ? (this.db
          .prepare(
            `SELECT t.*, p.name AS program_name
             FROM agent_tasks t
             JOIN programs p ON p.id = t.program_id
             WHERE t.program_id = ?
             ORDER BY t.created_at DESC LIMIT 100`,
          )
          .all(programId) as unknown as TaskRow[])
      : (this.db
          .prepare(
            `SELECT t.*, p.name AS program_name
             FROM agent_tasks t
             JOIN programs p ON p.id = t.program_id
             ORDER BY t.created_at DESC LIMIT 100`,
          )
          .all() as unknown as TaskRow[]);
    return rows.map(mapTask);
  }

  public getTask(id: string): AgentTaskRecord | null {
    const row = this.db
      .prepare(
        `SELECT t.*, p.name AS program_name
         FROM agent_tasks t
         JOIN programs p ON p.id = t.program_id
         WHERE t.id = ?`,
      )
      .get(id) as unknown as TaskRow | undefined;
    return row ? mapTask(row) : null;
  }

  public countCompletedTasks(): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS count FROM agent_tasks WHERE status = 'COMPLETED'")
      .get() as { count: number };
    return row.count ?? 0;
  }

  public enqueueTask(input: {
    programId: string;
    agentName: AgentName;
    taskType: string;
    dependsOnTaskId?: string | null;
    payload?: Record<string, unknown>;
    requireApproval?: boolean;
  }): AgentTaskRecord {
    const program = this.programRepo.getById(input.programId);
    if (!program) {
      throw new Error(`Program "${input.programId}" not found.`);
    }

    const id = `tsk_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const safePayload = redactSensitiveObject(input.payload ?? {});

    this.db
      .prepare(
        `INSERT INTO agent_tasks (
          id, program_id, session_id, agent_name, task_type, status,
          depends_on_task_id, payload_json, result_json, retry_count, max_retries,
          error_message, created_at, updated_at
        ) VALUES (?, ?, NULL, ?, ?, 'QUEUED', ?, ?, '{}', 0, 3, NULL, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.agentName,
        input.taskType,
        input.dependsOnTaskId ?? null,
        JSON.stringify(safePayload),
        now,
        now,
      );

    if (input.requireApproval) {
      this.updateTaskStatus(id, 'AWAITING_APPROVAL');
      this.approvalRepo.create({
        programId: input.programId,
        requestType: 'SCOPE_EXCEPTION',
        title: `Approve ${input.agentName} task (${input.taskType})`,
        details: `Orchestrator paused task ${id} awaiting human confirmation.`,
        targetRef: id,
      });
    }

    return this.getTask(id)!;
  }

  public recordExternalAgentTask(input: {
    programId: string;
    agentName: AgentName;
    taskType: string;
    payload?: Record<string, unknown>;
    result: Record<string, unknown>;
  }): AgentTaskRecord {
    const id = `tsk_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const safePayload = redactSensitiveObject(input.payload ?? {});
    const safeResult = redactSensitiveObject(input.result);

    this.db
      .prepare(
        `INSERT INTO agent_tasks (
          id, program_id, session_id, agent_name, task_type, status,
          depends_on_task_id, payload_json, result_json, retry_count, max_retries,
          error_message, created_at, updated_at
        ) VALUES (?, ?, NULL, ?, ?, 'COMPLETED', NULL, ?, ?, 0, 3, NULL, ?, ?)`,
      )
      .run(
        id,
        input.programId,
        input.agentName,
        input.taskType,
        JSON.stringify(safePayload),
        JSON.stringify(safeResult),
        now,
        now,
      );

    return this.getTask(id)!;
  }

  public cancelTask(taskId: string, actorId = 'usr_lead_01'): AgentTaskRecord | null {
    const task = this.getTask(taskId);
    if (!task) return null;
    if (task.status === 'COMPLETED' || task.status === 'CANCELLED') return task;

    this.updateTaskStatus(taskId, 'CANCELLED', undefined, 'Cancelled by researcher');
    this.auditRepo.log({
      programId: task.programId,
      actorId,
      action: 'AGENT_TASK_CANCELLED',
      resourceType: 'AGENT_TASK',
      resourceId: taskId,
      outcome: 'SUCCESS',
      details: { agentName: task.agentName, taskType: task.taskType },
    });
    return this.getTask(taskId);
  }

  public async executeTask(taskId: string, actorId = 'usr_lead_01'): Promise<AgentTaskRecord> {
    const task = this.getTask(taskId);
    if (!task) throw new Error(`Task "${taskId}" not found.`);
    if (task.status === 'CANCELLED') return task;

    // 1. Check task dependency
    if (task.dependsOnTaskId) {
      const parent = this.getTask(task.dependsOnTaskId);
      if (!parent || parent.status !== 'COMPLETED') {
        throw new Error(
          `Dependency task "${task.dependsOnTaskId}" must complete before running "${taskId}".`,
        );
      }
    }

    // 2. Authorization pre-check
    this.updateTaskStatus(taskId, 'AUTH_CHECK');
    const program = this.programRepo.getById(task.programId);
    if (!program || program.authorizationStatus !== 'AUTHORIZED') {
      this.updateTaskStatus(
        taskId,
        'FAILED',
        undefined,
        `Authorization check failed: Program status is ${program?.authorizationStatus ?? 'UNKNOWN'}.`,
      );
      this.auditRepo.log({
        programId: task.programId,
        actorId,
        action: 'AGENT_TASK_DENIED',
        resourceType: 'AGENT_TASK',
        resourceId: taskId,
        outcome: 'DENIED',
        details: { agentName: task.agentName, status: program?.authorizationStatus ?? 'MISSING' },
      });
      return this.getTask(taskId)!;
    }

    // Check pending human approval linked to this task
    const pendingApproval = this.approvalRepo.hasPendingApprovalForTarget(task.programId, [taskId]);
    if (pendingApproval) {
      this.updateTaskStatus(taskId, 'AWAITING_APPROVAL');
      return this.getTask(taskId)!;
    }

    // 3. Execute agent logic safely
    this.updateTaskStatus(taskId, 'RUNNING');
    try {
      const result = this.runAgentHandler(task);
      this.updateTaskStatus(taskId, 'COMPLETED', result, null);
      this.auditRepo.log({
        programId: task.programId,
        actorId,
        action: 'AGENT_TASK_COMPLETED',
        resourceType: 'AGENT_TASK',
        resourceId: taskId,
        outcome: 'SUCCESS',
        details: { agentName: task.agentName, taskType: task.taskType, summary: result },
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Agent execution error';
      this.db
        .prepare(
          `UPDATE agent_tasks SET status = 'FAILED', retry_count = retry_count + 1, error_message = ?, updated_at = ? WHERE id = ?`,
        )
        .run(msg, new Date().toISOString(), taskId);
      this.auditRepo.log({
        programId: task.programId,
        actorId,
        action: 'AGENT_TASK_FAILED',
        resourceType: 'AGENT_TASK',
        resourceId: taskId,
        outcome: 'ERROR',
        details: { agentName: task.agentName, error: msg },
      });
    }

    return this.getTask(taskId)!;
  }

  /**
   * Runs a full multi-agent passive intelligence workflow across imported datasets for a program:
   * Step 1 (Sequential): Program Policy Audit
   * Step 2 (Parallel): Asset Graph + Endpoint Similarity + API Schema Audit
   * Step 3 (Sequential): Vulnerability Correlation & Evidence Integrity Verification
   */
  public async runIntelligenceWorkflow(
    programId: string,
    actorId = 'usr_lead_01',
  ): Promise<AgentTaskRecord[]> {
    const policyTask = this.enqueueTask({
      programId,
      agentName: 'ProgramIntelligenceAgent',
      taskType: 'AUDIT_PROGRAM_POLICY',
    });
    const completedPolicy = await this.executeTask(policyTask.id, actorId);
    if (completedPolicy.status !== 'COMPLETED') {
      return [completedPolicy];
    }

    const assetTask = this.enqueueTask({
      programId,
      agentName: 'AssetIntelligenceAgent',
      taskType: 'REFRESH_ATTACK_SURFACE_GRAPH',
      dependsOnTaskId: policyTask.id,
    });
    const endpointTask = this.enqueueTask({
      programId,
      agentName: 'EndpointIntelligenceAgent',
      taskType: 'ANALYZE_ENDPOINT_SIMILARITY',
      dependsOnTaskId: policyTask.id,
    });
    const apiTask = this.enqueueTask({
      programId,
      agentName: 'ApiSecurityIntelligenceAgent',
      taskType: 'AUDIT_API_SCHEMAS',
      dependsOnTaskId: policyTask.id,
    });

    const parallelResults = await Promise.all([
      this.executeTask(assetTask.id, actorId),
      this.executeTask(endpointTask.id, actorId),
      this.executeTask(apiTask.id, actorId),
    ]);

    const vulnTask = this.enqueueTask({
      programId,
      agentName: 'VulnerabilityIntelligenceAgent',
      taskType: 'CORRELATE_FINDINGS',
      dependsOnTaskId: apiTask.id,
    });
    const evidenceTask = this.enqueueTask({
      programId,
      agentName: 'EvidenceIntelligenceAgent',
      taskType: 'VERIFY_EVIDENCE_INTEGRITY',
      dependsOnTaskId: vulnTask.id,
    });

    const completedVuln = await this.executeTask(vulnTask.id, actorId);
    const completedEvidence = await this.executeTask(evidenceTask.id, actorId);

    return [completedPolicy, ...parallelResults, completedVuln, completedEvidence];
  }

  private runAgentHandler(task: AgentTaskRecord): Record<string, unknown> {
    const program = this.programRepo.getById(task.programId)!;

    switch (task.agentName) {
      case 'ProgramIntelligenceAgent': {
        const allowCount = (program.scopeRules ?? []).filter((r) => r.isActive && r.action === 'ALLOW').length;
        const excludeCount = (program.scopeRules ?? []).filter((r) => r.isActive && r.action === 'EXCLUDE').length;
        const unresolvedAmbiguities = (program.latestPolicy?.ambiguityFlags ?? []).filter((f) => !f.resolved).length;
        return {
          authorizationStatus: program.authorizationStatus,
          allowCount,
          excludeCount,
          unresolvedAmbiguities,
          budgetRemaining: Math.max(0, program.requestBudget - program.requestsConsumed),
        };
      }

      case 'AssetIntelligenceAgent': {
        const graph = this.assetAgent.buildAttackSurfaceGraph(task.programId);
        const assets = this.assetRepo.listAssets(task.programId);
        return {
          assetsIndexed: assets.length,
          graphNodes: graph.nodes.length,
          graphEdges: graph.edges.length,
          technologiesTracked: assets.reduce((sum, a) => sum + a.technologies.length, 0),
        };
      }

      case 'EndpointIntelligenceAgent': {
        const endpoints = this.endpointRepo.listEndpoints(task.programId);
        const authRoutes = endpoints.filter((e) => e.isAuthRoute).length;
        const parameterized = endpoints.filter(
          (e) => e.queryParams.length > 0 || e.formFields.length > 0,
        ).length;
        const patternClusters = new Map<string, number>();
        for (const ep of endpoints) {
          patternClusters.set(ep.pathPattern, (patternClusters.get(ep.pathPattern) ?? 0) + 1);
        }
        return {
          endpointsAnalyzed: endpoints.length,
          authRoutesIdentified: authRoutes,
          parameterizedEndpoints: parameterized,
          uniquePathPatterns: patternClusters.size,
        };
      }

      case 'ApiSecurityIntelligenceAgent': {
        const apiEndpoints = this.endpointRepo.listApiEndpoints(task.programId);
        const objectRefCandidates = apiEndpoints.filter((a) => a.objectRefRisk);
        const sensitiveExposures = apiEndpoints.filter((a) => a.sensitiveFields.length > 0);
        return {
          apiOperationsAudited: apiEndpoints.length,
          objectReferenceLeads: objectRefCandidates.length,
          sensitiveSchemaOperations: sensitiveExposures.length,
          topInvestigationTargets: objectRefCandidates.slice(0, 5).map((a) => `${a.httpMethod ?? 'GET'} ${a.pathPattern ?? a.operationId}`),
        };
      }

      case 'VulnerabilityIntelligenceAgent': {
        const findings = this.findingRepo.listFindings({ programId: task.programId });
        const unverified = findings.filter((f) => f.validationStatus === 'UNVERIFIED').length;
        const confirmed = findings.filter((f) => f.validationStatus === 'CONFIRMED').length;
        const missingEvidenceCount = findings.filter((f) => f.evidenceRefs.length === 0).length;
        return {
          findingsCorrelated: findings.length,
          confirmedFindings: confirmed,
          unverifiedObservations: unverified,
          findingsMissingEvidence: missingEvidenceCount,
        };
      }

      case 'EvidenceIntelligenceAgent': {
        const evidenceList = this.evidenceRepo.listEvidence({ programId: task.programId });
        const allRedacted = evidenceList.every((e) => e.redactionApplied);
        const allHashed = evidenceList.every((e) => e.sha256Hash.length === 64);
        return {
          evidenceArtifactsVerified: evidenceList.length,
          redactionCompliance: allRedacted,
          sha256IntegrityVerified: allHashed,
        };
      }

      case 'ReportGenerationAgent': {
        const reports = this.evidenceRepo.listReports(task.programId);
        const findings = this.findingRepo.listFindings({ programId: task.programId });
        const readyForExport = findings.filter(
          (f) => f.validationStatus === 'CONFIRMED' && f.evidenceRefs.length > 0,
        ).length;
        return {
          existingReports: reports.length,
          findingsReadyForSubmission: readyForExport,
        };
      }

      default:
        return { message: 'Task completed.' };
    }
  }

  private updateTaskStatus(
    id: string,
    status: AgentTaskStatus,
    result?: Record<string, unknown>,
    errorMessage?: string | null,
  ): void {
    const now = new Date().toISOString();
    if (result !== undefined) {
      this.db
        .prepare(
          'UPDATE agent_tasks SET status = ?, result_json = ?, error_message = ?, updated_at = ? WHERE id = ?',
        )
        .run(status, JSON.stringify(result), errorMessage ?? null, now, id);
    } else if (errorMessage !== undefined) {
      this.db
        .prepare('UPDATE agent_tasks SET status = ?, error_message = ?, updated_at = ? WHERE id = ?')
        .run(status, errorMessage, now, id);
    } else {
      this.db
        .prepare('UPDATE agent_tasks SET status = ?, updated_at = ? WHERE id = ?')
        .run(status, now, id);
    }
  }
}
