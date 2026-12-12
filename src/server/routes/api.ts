import { Router } from 'express';
import { z } from 'zod';
import type { ApprovalRepository } from '../db/repositories/approvalRepository.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { AuthorizationEngine } from '../security/authorizationEngine.ts';
import type { ProgramService } from '../services/programService.ts';

const createProgramSchema = z.object({
  name: z.string().trim().min(2).max(120),
  platform: z.string().trim().max(80).optional(),
  description: z.string().trim().max(2000).optional(),
  authorizationStatus: z.enum(['DRAFT', 'AUTHORIZED', 'PAUSED', 'REVOKED']).optional(),
  rateLimitPerMinute: z.coerce.number().int().min(1).max(10000).optional(),
  requestBudget: z.coerce.number().int().min(1).max(1000000).optional(),
  allowLocalLab: z.boolean().optional(),
  safeHarborUrl: z
    .string()
    .trim()
    .max(500)
    .refine(
      (val) => val === '' || /^https?:\/\//i.test(val),
      'Safe harbor URL must start with http:// or https://',
    )
    .optional(),
});

const updateProgramSchema = createProgramSchema.partial().extend({
  requestsConsumed: z.coerce.number().int().min(0).optional(),
});

const addScopeRuleSchema = z.object({
  action: z.enum(['ALLOW', 'EXCLUDE']),
  ruleType: z.enum(['DOMAIN', 'WILDCARD_DOMAIN', 'URL_PREFIX', 'IP_CIDR', 'API_HOST']),
  pattern: z.string().trim().min(1).max(500),
  notes: z.string().trim().max(500).optional(),
});

const toggleScopeRuleSchema = z.object({
  isActive: z.boolean(),
});

const policyTextSchema = z.object({
  rawPolicyText: z.string().min(1).max(50000),
  applyExtractedRules: z.boolean().optional(),
});

const authCheckSchema = z.object({
  programId: z.string().trim().min(1),
  target: z.string().trim().min(1).max(2048),
  method: z.enum(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']).optional(),
  resolvedIps: z.array(z.string().trim().min(1).max(64)).max(16).optional(),
  redirectChain: z.array(z.string().trim().min(1).max(2048)).max(10).optional(),
  consumeBudget: z.boolean().optional(),
});

const createApprovalSchema = z.object({
  programId: z.string().trim().min(1),
  requestType: z.enum(['AMBIGUOUS_POLICY', 'SCOPE_EXCEPTION', 'LOCAL_LAB_ENABLE', 'BUDGET_OVERRIDE']),
  title: z.string().trim().min(3).max(200),
  details: z.string().trim().min(3).max(4000),
  targetRef: z.string().trim().max(300).optional(),
});

const decideApprovalSchema = z.object({
  decision: z.enum(['APPROVED', 'REJECTED']),
  decisionNotes: z.string().trim().max(1000).optional(),
});

export function createApiRouter(deps: {
  programService: ProgramService;
  authEngine: AuthorizationEngine;
  approvalRepo: ApprovalRepository;
  auditRepo: AuditRepository;
  existingTables: () => string[];
}): Router {
  const router = Router();
  const { programService, authEngine, approvalRepo, auditRepo, existingTables } = deps;

  router.get('/health', (_req, res) => {
    const tables = existingTables();
    res.json({
      status: 'ok',
      phase: 1,
      databaseTables: tables.length,
      timestamp: new Date().toISOString(),
    });
  });

  router.get('/overview', (_req, res) => {
    res.json(programService.getOverviewMetrics());
  });

  // Programs CRUD
  router.get('/programs', (_req, res) => {
    res.json({ programs: programService.listPrograms() });
  });

  router.post('/programs', (req, res) => {
    const parsed = createProgramSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const created = programService.createProgram(parsed.data);
    res.status(201).json({ program: created });
  });

  router.get('/programs/:id', (req, res) => {
    const program = programService.getProgram(req.params.id);
    if (!program) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }
    res.json({ program });
  });

  router.patch('/programs/:id', (req, res) => {
    const parsed = updateProgramSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const updated = programService.updateProgram(req.params.id, parsed.data);
    if (!updated) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }
    res.json({ program: updated });
  });

  router.delete('/programs/:id', (req, res) => {
    const deleted = programService.deleteProgram(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }
    res.json({ deleted: true });
  });

  // Scope Rules
  router.post('/programs/:id/scope', (req, res) => {
    const parsed = addScopeRuleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const rule = programService.addScopeRule(req.params.id, parsed.data);
      res.status(201).json({ rule });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to add scope rule';
      const status = message.includes('UNIQUE constraint') ? 409 : 400;
      res.status(status).json({
        error:
          status === 409 ? 'An identical scope rule already exists on this program.' : message,
      });
    }
  });

  router.patch('/programs/:id/scope/:ruleId', (req, res) => {
    const parsed = toggleScopeRuleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const updated = programService.toggleScopeRule(
      req.params.id,
      req.params.ruleId,
      parsed.data.isActive,
    );
    if (!updated) {
      res.status(404).json({ error: 'Scope rule not found' });
      return;
    }
    res.json({ rule: updated });
  });

  router.delete('/programs/:id/scope/:ruleId', (req, res) => {
    const deleted = programService.deleteScopeRule(req.params.id, req.params.ruleId);
    if (!deleted) {
      res.status(404).json({ error: 'Scope rule not found' });
      return;
    }
    res.json({ deleted: true });
  });

  // Policy Parsing & Import
  router.post('/programs/:id/policy/parse', (req, res) => {
    const parsed = policyTextSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const result = programService.previewPolicyParse(parsed.data.rawPolicyText);
    res.json(result);
  });

  router.post('/programs/:id/policy/import', (req, res) => {
    const parsed = policyTextSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const result = programService.importPolicy(
        req.params.id,
        parsed.data.rawPolicyText,
        parsed.data.applyExtractedRules ?? true,
      );
      res.status(201).json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to import policy';
      res.status(404).json({ error: message });
    }
  });

  router.post('/programs/:id/policy/flags/:flagId/resolve', (req, res) => {
    const updated = programService.resolveAmbiguityFlag(req.params.id, req.params.flagId);
    if (!updated) {
      res.status(404).json({ error: 'Program policy or flag not found' });
      return;
    }
    res.json({ policy: updated });
  });

  // Authorization Engine Evaluation
  router.post('/authorization/check', (req, res) => {
    const parsed = authCheckSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const decision = authEngine.evaluate(parsed.data);
    res.json({ decision });
  });

  // Human Approval Workflow
  router.get('/approvals', (req, res) => {
    const status = req.query.status as 'PENDING' | 'APPROVED' | 'REJECTED' | undefined;
    const validStatuses = new Set(['PENDING', 'APPROVED', 'REJECTED']);
    const filterStatus = status && validStatuses.has(status) ? status : undefined;
    res.json({ approvals: approvalRepo.list(filterStatus) });
  });

  router.post('/approvals', (req, res) => {
    const parsed = createApprovalSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const program = programService.getProgram(parsed.data.programId);
    if (!program) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }
    const created = approvalRepo.create(parsed.data);
    auditRepo.log({
      programId: created.programId,
      action: 'APPROVAL_REQUESTED',
      resourceType: 'APPROVAL_REQUEST',
      resourceId: created.id,
      outcome: 'REQUIRES_HUMAN_APPROVAL',
      details: { requestType: created.requestType, title: created.title, targetRef: created.targetRef },
    });
    res.status(201).json({ approval: created });
  });

  router.post('/approvals/:id/decision', (req, res) => {
    const parsed = decideApprovalSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const updated = approvalRepo.decide(
      req.params.id,
      parsed.data.decision,
      'usr_lead_01',
      parsed.data.decisionNotes,
    );
    if (!updated) {
      res.status(404).json({ error: 'Approval request not found' });
      return;
    }
    auditRepo.log({
      programId: updated.programId,
      action: 'APPROVAL_DECIDED',
      resourceType: 'APPROVAL_REQUEST',
      resourceId: updated.id,
      outcome: parsed.data.decision === 'APPROVED' ? 'ALLOWED' : 'DENIED',
      details: { decision: parsed.data.decision, decisionNotes: parsed.data.decisionNotes ?? '' },
    });
    res.json({ approval: updated });
  });

  // Audit Logs
  router.get('/audit-logs', (req, res) => {
    const programId = typeof req.query.programId === 'string' ? req.query.programId : undefined;
    const action = typeof req.query.action === 'string' ? req.query.action : undefined;
    const outcome = typeof req.query.outcome === 'string' ? req.query.outcome : undefined;
    const limit = req.query.limit ? Number(req.query.limit) : 100;
    const logs = auditRepo.list({
      programId: programId || undefined,
      action: action || undefined,
      outcome: outcome || undefined,
      limit: Number.isFinite(limit) ? limit : 100,
    });
    res.json({ logs });
  });

  return router;
}
