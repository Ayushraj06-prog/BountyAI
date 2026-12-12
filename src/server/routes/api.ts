import { Router } from 'express';
import { z } from 'zod';
import type { AiResearchAnalyst } from '../agents/aiResearchAnalyst.ts';
import type { AssetIntelligenceAgent } from '../agents/assetIntelligenceAgent.ts';
import type { EndpointIntelligenceAgent } from '../agents/endpointIntelligenceAgent.ts';
import type { HelpGuideAgent } from '../agents/helpGuideAgent.ts';
import type { PlatformSyncAgent } from '../agents/platformSyncAgent.ts';
import type { ReportGenerationAgent } from '../agents/reportGenerationAgent.ts';
import type { VulnerabilityIntelligenceAgent } from '../agents/vulnerabilityIntelligenceAgent.ts';
import type { UnifiedLlmClient } from '../ai/llmProvider.ts';
import type { AppConfig } from '../config.ts';
import type { ApprovalRepository } from '../db/repositories/approvalRepository.ts';
import type { AssetRepository } from '../db/repositories/assetRepository.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { EndpointRepository } from '../db/repositories/endpointRepository.ts';
import type { EvidenceReportRepository } from '../db/repositories/evidenceReportRepository.ts';
import type { FindingRepository } from '../db/repositories/findingRepository.ts';
import type { CentralOrchestrator } from '../orchestrator/centralOrchestrator.ts';
import type { AuthorizationEngine } from '../security/authorizationEngine.ts';
import { calculateCvss31 } from '../security/cvss.ts';
import {
  analyzeAccessControlDiff,
  analyzeHttpAndJwtSecurity,
  analyzeJavaScriptBundle,
  computeAttackSurfacePriorities,
} from '../analyzers/deepResearchAnalyzers.ts';
import { analyzeGraphqlSchema } from '../analyzers/graphqlAnalyzer.ts';
import type { AutomationService } from '../services/automationService.ts';
import type { ProWorkbenchService } from '../services/proWorkbenchService.ts';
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

const toggleScopeRuleSchema = z.object({ isActive: z.boolean() });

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

// Phase 2-7 Schemas
const assetImportSchema = z.object({
  programId: z.string().trim().min(1),
  format: z.enum(['subfinder', 'amass', 'httpx', 'dns', 'ct_logs']),
  rawContent: z.string().min(1).max(20_000_000),
});

const endpointImportSchema = z.object({
  programId: z.string().trim().min(1),
  format: z.enum(['katana', 'burp', 'zap', 'openapi', 'har', 'javascript']),
  rawContent: z.string().min(1).max(20_000_000),
  baseOrigin: z
    .string()
    .trim()
    .refine((v) => v === '' || /^https?:\/\//i.test(v), 'Base origin must start with http:// or https://')
    .optional(),
});

const scannerImportSchema = z.object({
  programId: z.string().trim().min(1),
  format: z.enum(['nuclei', 'zap', 'burp']),
  rawContent: z.string().min(1).max(20_000_000),
});

const createFindingSchema = z.object({
  programId: z.string().trim().min(1),
  title: z.string().trim().min(3).max(200),
  affectedEndpoint: z.string().trim().min(1).max(1000),
  vulnerabilityCategory: z.string().trim().min(2).max(100),
  severity: z.enum(['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
  confidenceScore: z.coerce.number().min(0).max(1).default(0.6),
  cweId: z.string().trim().max(30).optional(),
  cvssVector: z.string().trim().max(120).optional(),
  technicalExplanation: z.string().trim().max(8000).optional(),
  remediation: z.string().trim().max(4000).optional(),
});

const updateFindingSchema = z.object({
  severity: z.enum(['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  validationStatus: z.enum(['UNVERIFIED', 'IN_REVIEW', 'CONFIRMED', 'FALSE_POSITIVE', 'DUPLICATE']).optional(),
  epistemicStatus: z
    .enum([
      'OBSERVED_EVIDENCE',
      'AI_INTERPRETATION',
      'HYPOTHESIS',
      'UNVERIFIED_FINDING',
      'HUMAN_VALIDATED_FINDING',
    ])
    .optional(),
  cweId: z.string().trim().max(30).optional(),
  cvssVector: z.string().trim().max(120).optional(),
  technicalExplanation: z.string().trim().max(8000).optional(),
  remediation: z.string().trim().max(4000).optional(),
});

const cvssSchema = z.object({
  AV: z.enum(['N', 'A', 'L', 'P']),
  AC: z.enum(['L', 'H']),
  PR: z.enum(['N', 'L', 'H']),
  UI: z.enum(['N', 'R']),
  S: z.enum(['U', 'C']),
  C: z.enum(['N', 'L', 'H']),
  I: z.enum(['N', 'L', 'H']),
  A: z.enum(['N', 'L', 'H']),
});

const aiAnalyzeSchema = z.object({
  programId: z.string().trim().min(1),
  provider: z.enum(['gemini', 'ollama']).default('gemini'),
  model: z.string().trim().max(80).optional(),
  prompt: z.string().trim().min(3).max(4000),
  httpExchange: z.string().max(30000).optional(),
  findingId: z.string().trim().optional(),
});

const accessDiffSchema = z.object({
  programId: z.string().trim().min(1),
  endpointUrl: z.string().trim().min(1).max(2048),
  httpMethod: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']).default('GET'),
  baselineLabel: z.string().trim().min(1).max(80).default('Account A (Owner/Admin)'),
  comparisonLabel: z.string().trim().min(1).max(80).default('Account B (Other User)'),
  baselineResponseRaw: z.string().min(1).max(200_000),
  comparisonResponseRaw: z.string().min(1).max(200_000),
  promoteToFinding: z.boolean().optional(),
});

const httpInspectSchema = z.object({
  programId: z.string().trim().min(1),
  endpointUrl: z.string().trim().max(2048).optional(),
  suppliedOrigin: z.string().trim().max(500).optional(),
  rawInput: z.string().min(1).max(200_000),
});

const jsBundleAnalyzeSchema = z.object({
  programId: z.string().trim().min(1),
  jsSource: z.string().min(1).max(20_000_000),
  baseOrigin: z
    .string()
    .trim()
    .refine((v) => v === '' || /^https?:\/\//i.test(v), 'Base origin must start with http:// or https://')
    .optional(),
  importRoutesToInventory: z.boolean().optional(),
});

const enqueueTaskSchema = z.object({
  programId: z.string().trim().min(1),
  agentName: z.enum([
    'ProgramIntelligenceAgent',
    'AssetIntelligenceAgent',
    'EndpointIntelligenceAgent',
    'VulnerabilityIntelligenceAgent',
    'ApiSecurityIntelligenceAgent',
    'AiResearchAnalyst',
    'EvidenceIntelligenceAgent',
    'ReportGenerationAgent',
  ]),
  taskType: z.string().trim().min(2).max(80),
  dependsOnTaskId: z.string().trim().optional(),
  requireApproval: z.boolean().optional(),
  autoExecute: z.boolean().optional(),
});

const createEvidenceSchema = z.object({
  programId: z.string().trim().min(1),
  findingId: z.string().trim().optional(),
  evidenceType: z.enum(['HTTP_EXCHANGE', 'SCREENSHOT', 'SCANNER_OUTPUT', 'LOG_SNIPPET']),
  title: z.string().trim().min(2).max(200),
  requestRaw: z.string().max(60000).optional(),
  responseRaw: z.string().max(60000).optional(),
  artifactPath: z.string().trim().max(500).optional(),
});

const generateReportSchema = z.object({
  findingId: z.string().trim().min(1),
  exportFormat: z.enum(['MARKDOWN', 'HTML', 'JSON']),
  template: z.enum(['STANDARD', 'HACKERONE', 'BUGCROWD']).optional(),
  preconditions: z.string().trim().max(2000).optional(),
  reproductionSteps: z.array(z.string().trim().min(1).max(1000)).max(20).optional(),
  securityImpact: z.string().trim().max(2000).optional(),
});

const createNoteSchema = z.object({
  programId: z.string().trim().min(1),
  findingId: z.string().trim().optional(),
  title: z.string().trim().min(2).max(200),
  body: z.string().trim().min(2).max(15000),
  tags: z.array(z.string().trim().min(1).max(40)).max(12).optional(),
});

const helpAskSchema = z.object({
  question: z.string().trim().min(2).max(2000),
  currentSection: z.string().trim().min(1).max(40).default('overview'),
  programId: z.string().trim().max(80).optional(),
  provider: z.enum(['gemini', 'ollama']).optional(),
  model: z.string().trim().max(80).optional(),
  history: z
    .array(
      z.object({
        role: z.enum(['user', 'assistant']),
        content: z.string().max(3000),
      }),
    )
    .max(12)
    .optional(),
});

const passiveAuditSchema = z.object({
  programId: z.string().trim().min(1),
  targetUrl: z
    .string()
    .trim()
    .min(8)
    .max(2048)
    .refine((v) => /^https?:\/\//i.test(v), 'Target URL must start with http:// or https://'),
  checkRobotsAndSecurityTxt: z.boolean().optional(),
  promoteIssuesToFindings: z.boolean().optional(),
});

const autoTriageSchema = z.object({
  programId: z.string().trim().min(1),
  fileName: z.string().trim().max(260).optional(),
  rawContent: z.string().min(1).max(20_000_000),
  baseOrigin: z
    .string()
    .trim()
    .refine((v) => v === '' || /^https?:\/\//i.test(v), 'Base origin must start with http:// or https://')
    .optional(),
  runAgentsWorkflow: z.boolean().optional(),
});

const platformImportSchema = z
  .object({
    mode: z.enum(['live', 'export']),
    platform: z.enum(['hackerone', 'bugcrowd']),
    handleOrUrl: z.string().trim().max(500).optional(),
    programNameOverride: z.string().trim().max(120).optional(),
    rawExportContent: z.string().max(5_000_000).optional(),
    exportFileName: z.string().trim().max(260).optional(),
    existingProgramId: z.string().trim().max(80).optional(),
    authorizeImmediately: z.boolean().optional(),
  })
  .superRefine((val, ctx) => {
    if (val.mode === 'live' && (!val.handleOrUrl || val.handleOrUrl.length < 1)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['handleOrUrl'],
        message: 'Enter a HackerOne or Bugcrowd handle or program URL.',
      });
    }
    if (val.mode === 'export' && (!val.rawExportContent || val.rawExportContent.trim().length < 5)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['rawExportContent'],
        message: 'Upload or paste a HackerOne/Bugcrowd CSV or JSON scope export.',
      });
    }
  });

const captureSnapshotSchema = z.object({
  label: z.string().trim().max(120).optional(),
});

const updateChecklistSchema = z.object({
  checkKey: z.string().trim().min(2).max(80),
  category: z.string().trim().min(1).max(80),
  title: z.string().trim().min(2).max(240),
  guidance: z.string().trim().max(1000).default(''),
  status: z.enum(['TODO', 'PASSED', 'FLAGGED', 'NA']),
  notes: z.string().max(2000).optional(),
});

const createSubmissionSchema = z.object({
  programId: z.string().trim().min(1),
  findingId: z.string().trim().nullable().optional(),
  reportId: z.string().trim().nullable().optional(),
  platform: z.string().trim().min(2).max(60).default('HackerOne'),
  externalRef: z.string().trim().max(160).optional(),
  title: z.string().trim().min(3).max(220),
  vrtCategory: z.string().trim().max(160).optional(),
  severity: z.enum(['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
  status: z.enum(['DRAFT', 'SUBMITTED', 'TRIAGED', 'RESOLVED', 'DUPLICATE', 'INFORMATIVE', 'NA']).optional(),
  bountyUsd: z.coerce.number().min(0).max(5_000_000).optional(),
  notes: z.string().max(2000).optional(),
});

const updateSubmissionSchema = z.object({
  status: z.enum(['DRAFT', 'SUBMITTED', 'TRIAGED', 'RESOLVED', 'DUPLICATE', 'INFORMATIVE', 'NA']).optional(),
  bountyUsd: z.coerce.number().min(0).max(5_000_000).optional(),
  externalRef: z.string().trim().max(160).optional(),
  vrtCategory: z.string().trim().max(160).optional(),
  notes: z.string().max(2000).optional(),
});

const graphqlAnalyzeSchema = z.object({
  programId: z.string().trim().min(1),
  endpointUrl: z.string().trim().max(2048).optional(),
  rawSchema: z.string().min(5).max(5_000_000),
  promoteLeadsToFindings: z.boolean().optional(),
});

const restoreBackupSchema = z.object({
  version: z.literal('bountyai-backup-v1'),
  exportedAt: z.string().optional(),
  sha256: z.string().trim().min(16).max(128),
  counts: z.record(z.string(), z.number()).optional(),
  data: z.object({
    programs: z.array(z.record(z.string(), z.unknown())).default([]),
    scopeRules: z.array(z.record(z.string(), z.unknown())).default([]),
    programPolicies: z.array(z.record(z.string(), z.unknown())).default([]),
    assets: z.array(z.record(z.string(), z.unknown())).default([]),
    endpoints: z.array(z.record(z.string(), z.unknown())).default([]),
    findings: z.array(z.record(z.string(), z.unknown())).default([]),
    researchNotes: z.array(z.record(z.string(), z.unknown())).default([]),
    bountySubmissions: z.array(z.record(z.string(), z.unknown())).default([]),
  }),
});

export function createApiRouter(deps: {
  config: AppConfig;
  programService: ProgramService;
  authEngine: AuthorizationEngine;
  approvalRepo: ApprovalRepository;
  auditRepo: AuditRepository;
  assetRepo: AssetRepository;
  endpointRepo: EndpointRepository;
  findingRepo: FindingRepository;
  evidenceRepo: EvidenceReportRepository;
  assetAgent: AssetIntelligenceAgent;
  endpointAgent: EndpointIntelligenceAgent;
  vulnAgent: VulnerabilityIntelligenceAgent;
  aiAnalyst: AiResearchAnalyst;
  helpAgent: HelpGuideAgent;
  platformSyncAgent: PlatformSyncAgent;
  reportAgent: ReportGenerationAgent;
  orchestrator: CentralOrchestrator;
  automationService: AutomationService;
  proWorkbench: ProWorkbenchService;
  llmClient: UnifiedLlmClient;
  existingTables: () => string[];
}): Router {
  const router = Router();
  const {
    config,
    programService,
    authEngine,
    approvalRepo,
    auditRepo,
    assetRepo,
    endpointRepo,
    findingRepo,
    evidenceRepo,
    assetAgent,
    endpointAgent,
    vulnAgent,
    aiAnalyst,
    helpAgent,
    platformSyncAgent,
    reportAgent,
    orchestrator,
    automationService,
    proWorkbench,
    llmClient,
    existingTables,
  } = deps;

  // Health & Overview
  router.get('/health', (_req, res) => {
    const tables = existingTables();
    res.json({
      status: 'ok',
      phase: 9,
      databaseTables: tables.length,
      timestamp: new Date().toISOString(),
    });
  });

  router.get('/overview', (_req, res) => {
    res.json(programService.getOverviewMetrics());
  });

  router.get('/settings', (_req, res) => {
    res.json({
      settings: {
        cloudProvider: 'Google Gemini (@google/genai server-side)',
        cloudModel: 'gemini-4-hydrogen',
        cloudConfigured: llmClient.isCloudConfigured(),
        ollamaBaseUrl: config.ollamaBaseUrl,
        ollamaDefaultModel: 'llama3.1:8b',
        defaultRateLimitPerMin: config.defaultRateLimitPerMin,
        defaultRequestBudget: config.defaultRequestBudget,
        dbPath: config.dbPath,
        redactionEnforced: true,
        promptInjectionGuard: true,
      },
    });
  });

  // Phase 1: Programs & Scope
  router.get('/programs', (_req, res) => {
    res.json({ programs: programService.listPrograms() });
  });

  router.post('/programs', (req, res) => {
    const parsed = createProgramSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    res.status(201).json({ program: programService.createProgram(parsed.data) });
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

  router.post('/programs/:id/scope', (req, res) => {
    const parsed = addScopeRuleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      res.status(201).json({ rule: programService.addScopeRule(req.params.id, parsed.data) });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to add scope rule';
      const status = message.includes('UNIQUE constraint') ? 409 : 400;
      res.status(status).json({
        error: status === 409 ? 'An identical scope rule already exists on this program.' : message,
      });
    }
  });

  router.patch('/programs/:id/scope/:ruleId', (req, res) => {
    const parsed = toggleScopeRuleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed' });
      return;
    }
    const updated = programService.toggleScopeRule(req.params.id, req.params.ruleId, parsed.data.isActive);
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

  router.post('/programs/:id/policy/parse', (req, res) => {
    const parsed = policyTextSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed' });
      return;
    }
    res.json(programService.previewPolicyParse(parsed.data.rawPolicyText));
  });

  router.post('/programs/:id/policy/import', (req, res) => {
    const parsed = policyTextSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed' });
      return;
    }
    try {
      res.status(201).json(
        programService.importPolicy(
          req.params.id,
          parsed.data.rawPolicyText,
          parsed.data.applyExtractedRules ?? true,
        ),
      );
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Unable to import policy' });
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

  // Authorization Check
  router.post('/authorization/check', (req, res) => {
    const parsed = authCheckSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    res.json({ decision: authEngine.evaluate(parsed.data) });
  });

  // Phase 2: Asset Intelligence & Attack-Surface Graph
  router.get('/assets', (req, res) => {
    const programId = typeof req.query.programId === 'string' && req.query.programId ? req.query.programId : undefined;
    res.json({ assets: assetRepo.listAssets(programId) });
  });

  router.post('/assets/import', (req, res) => {
    const parsed = assetImportSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const result = assetAgent.importDiscoveryOutput(
        parsed.data.programId,
        parsed.data.format,
        parsed.data.rawContent,
      );
      res.status(201).json({ result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Asset import failed' });
    }
  });

  router.get('/programs/:id/graph', (req, res) => {
    try {
      res.json({ graph: assetAgent.buildAttackSurfaceGraph(req.params.id) });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Program not found' });
    }
  });

  // Phase 3: Endpoint & API Intelligence
  router.get('/endpoints', (req, res) => {
    const programId = typeof req.query.programId === 'string' && req.query.programId ? req.query.programId : undefined;
    res.json({
      endpoints: endpointRepo.listEndpoints(programId),
      apiEndpoints: endpointRepo.listApiEndpoints(programId),
    });
  });

  router.post('/endpoints/import', (req, res) => {
    const parsed = endpointImportSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const result = endpointAgent.importEndpoints(
        parsed.data.programId,
        parsed.data.format,
        parsed.data.rawContent,
        parsed.data.baseOrigin || undefined,
      );
      res.status(201).json({ result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Endpoint import failed' });
    }
  });

  // Phase 4: Vulnerability Intelligence & CVSS
  router.get('/findings', (req, res) => {
    const programId = typeof req.query.programId === 'string' && req.query.programId ? req.query.programId : undefined;
    res.json({ findings: findingRepo.listFindings({ programId }) });
  });

  router.post('/findings', (req, res) => {
    const parsed = createFindingSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const auth = authEngine.evaluate({
      programId: parsed.data.programId,
      target: parsed.data.affectedEndpoint,
      consumeBudget: false,
    });
    if (!auth.allowed) {
      res.status(403).json({ error: `Target endpoint blocked by AuthorizationEngine: ${auth.reason}` });
      return;
    }
    const created = findingRepo.create(parsed.data);
    auditRepo.log({
      programId: parsed.data.programId,
      action: 'FINDING_CREATED',
      resourceType: 'FINDING',
      resourceId: created.finding.id,
      outcome: 'SUCCESS',
      details: { severity: created.finding.severity, isDuplicate: created.isDuplicate },
    });
    res.status(201).json(created);
  });

  router.patch('/findings/:id', (req, res) => {
    const parsed = updateFindingSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const updated = findingRepo.update(req.params.id, parsed.data);
    if (!updated) {
      res.status(404).json({ error: 'Finding not found' });
      return;
    }
    auditRepo.log({
      programId: updated.programId,
      action: 'FINDING_UPDATED',
      resourceType: 'FINDING',
      resourceId: updated.id,
      outcome: 'SUCCESS',
      details: { validationStatus: updated.validationStatus, severity: updated.severity },
    });
    res.json({ finding: updated });
  });

  router.post('/findings/import', (req, res) => {
    const parsed = scannerImportSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const result = vulnAgent.importScannerResults(
        parsed.data.programId,
        parsed.data.format,
        parsed.data.rawContent,
      );
      res.status(201).json({ result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Scanner import failed' });
    }
  });

  router.post('/cvss/calculate', (req, res) => {
    const parsed = cvssSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid CVSS v3.1 metrics' });
      return;
    }
    res.json({ cvss: calculateCvss31(parsed.data) });
  });

  // Phase 5: AI Research Analyst
  router.post('/ai/analyze', async (req, res) => {
    const parsed = aiAnalyzeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const analysis = await aiAnalyst.analyze(parsed.data);
      res.json({ analysis });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'AI analysis failed';
      res.status(502).json({ error: message });
    }
  });

  // Phase 6: Multi-Agent Orchestrator
  router.get('/agents', (_req, res) => {
    res.json({
      agents: orchestrator.getAgentDescriptors(),
      tasks: orchestrator.listTasks(),
    });
  });

  router.post('/tasks', async (req, res) => {
    const parsed = enqueueTaskSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const task = orchestrator.enqueueTask({
        programId: parsed.data.programId,
        agentName: parsed.data.agentName,
        taskType: parsed.data.taskType,
        dependsOnTaskId: parsed.data.dependsOnTaskId,
        requireApproval: parsed.data.requireApproval,
      });
      const finalTask =
        parsed.data.autoExecute && !parsed.data.requireApproval
          ? await orchestrator.executeTask(task.id)
          : task;
      res.status(201).json({ task: finalTask });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to enqueue task' });
    }
  });

  router.post('/tasks/:id/execute', async (req, res) => {
    try {
      const task = await orchestrator.executeTask(req.params.id);
      res.json({ task });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Task execution failed' });
    }
  });

  router.post('/tasks/:id/cancel', (req, res) => {
    const task = orchestrator.cancelTask(req.params.id);
    if (!task) {
      res.status(404).json({ error: 'Task not found' });
      return;
    }
    res.json({ task });
  });

  router.post('/orchestrator/run-workflow', async (req, res) => {
    const programId = typeof req.body?.programId === 'string' ? req.body.programId : '';
    if (!programId) {
      res.status(400).json({ error: 'programId is required' });
      return;
    }
    try {
      const tasks = await orchestrator.runIntelligenceWorkflow(programId);
      res.status(201).json({ tasks });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Workflow failed' });
    }
  });

  // Phase 7: Evidence Vault, Reports & Research Notes
  router.get('/evidence', (req, res) => {
    const programId = typeof req.query.programId === 'string' && req.query.programId ? req.query.programId : undefined;
    const findingId = typeof req.query.findingId === 'string' && req.query.findingId ? req.query.findingId : undefined;
    res.json({ evidence: evidenceRepo.listEvidence({ programId, findingId }) });
  });

  router.post('/evidence', (req, res) => {
    const parsed = createEvidenceSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const created = evidenceRepo.createEvidence(parsed.data);
    if (parsed.data.findingId) {
      findingRepo.attachEvidenceRef(parsed.data.findingId, created.evidence.id);
    }
    auditRepo.log({
      programId: parsed.data.programId,
      action: 'EVIDENCE_STORED',
      resourceType: 'EVIDENCE',
      resourceId: created.evidence.id,
      outcome: 'SUCCESS',
      details: {
        evidenceType: created.evidence.evidenceType,
        sha256Hash: created.evidence.sha256Hash,
        isDuplicate: created.isDuplicate,
      },
    });
    res.status(201).json(created);
  });

  router.get('/reports', (req, res) => {
    const programId = typeof req.query.programId === 'string' && req.query.programId ? req.query.programId : undefined;
    res.json({ reports: evidenceRepo.listReports(programId) });
  });

  router.post('/reports/generate', (req, res) => {
    const parsed = generateReportSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const report = reportAgent.generateReport(parsed.data);
      res.status(201).json({ report });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Report generation failed' });
    }
  });

  router.get('/notes', (req, res) => {
    const programId = typeof req.query.programId === 'string' && req.query.programId ? req.query.programId : undefined;
    res.json({ notes: evidenceRepo.listNotes(programId) });
  });

  router.post('/notes', (req, res) => {
    const parsed = createNoteSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const note = evidenceRepo.createNote(parsed.data);
    res.status(201).json({ note });
  });

  // Approvals & Audit Logs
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
    if (!programService.getProgram(parsed.data.programId)) {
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

  // Advanced Bug-Hunting Analytical Workbench
  router.get('/research/priorities/:programId', (req, res) => {
    const programId = req.params.programId;
    if (!programService.getProgram(programId)) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }
    const priorities = computeAttackSurfacePriorities({
      programId,
      assets: assetRepo.listAssets(programId),
      endpoints: endpointRepo.listEndpoints(programId),
      apiEndpoints: endpointRepo.listApiEndpoints(programId),
      findings: findingRepo.listFindings({ programId }),
    });
    res.json({ priorities });
  });

  router.post('/research/diff-access', (req, res) => {
    const parsed = accessDiffSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    if (!programService.getProgram(parsed.data.programId)) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }

    const diff = analyzeAccessControlDiff(parsed.data);
    let promotedFinding = null;

    if (parsed.data.promoteToFinding && diff.verdict !== 'AUTH_ENFORCED_PROPERLY') {
      const auth = authEngine.evaluate({
        programId: parsed.data.programId,
        target: parsed.data.endpointUrl,
        consumeBudget: false,
      });
      if (!auth.allowed) {
        res.status(403).json({
          error: `Cannot promote finding: endpoint blocked by AuthorizationEngine (${auth.reason})`,
          diff,
        });
        return;
      }

      const category =
        diff.verdict === 'LIKELY_BFLA_PRIVILEGE_GAP'
          ? 'Broken Access Control'
          : diff.verdict === 'EXCESSIVE_DATA_EXPOSURE'
            ? 'Information Disclosure'
            : 'IDOR / Broken Object Level Authorization';

      const created = findingRepo.create({
        programId: parsed.data.programId,
        title: `${category}: ${parsed.data.httpMethod} ${parsed.data.endpointUrl}`,
        affectedEndpoint: parsed.data.endpointUrl,
        vulnerabilityCategory: category,
        severity: diff.recommendedSeverity,
        confidenceScore: diff.confidenceScore,
        cweId: diff.cweId,
        technicalExplanation: `${diff.summary}\n\nObserved Facts:\n- ${diff.observedFacts.join('\n- ')}`,
        remediation:
          'Enforce server-side object ownership and role authorization checks on every request using the authenticated principal.',
      });
      promotedFinding = created.finding;
    }

    auditRepo.log({
      programId: parsed.data.programId,
      action: 'ACCESS_CONTROL_DIFF_ANALYZED',
      resourceType: 'RESEARCH_ANALYZER',
      resourceId: promotedFinding?.id ?? parsed.data.programId,
      outcome: 'SUCCESS',
      details: {
        endpointUrl: parsed.data.endpointUrl,
        verdict: diff.verdict,
        keyOverlapRatio: diff.keyOverlapRatio,
        promotedFindingId: promotedFinding?.id ?? null,
      },
    });

    res.json({ diff, promotedFinding });
  });

  router.post('/research/inspect-http', (req, res) => {
    const parsed = httpInspectSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    if (!programService.getProgram(parsed.data.programId)) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }

    const inspection = analyzeHttpAndJwtSecurity(parsed.data.rawInput, parsed.data.suppliedOrigin);
    auditRepo.log({
      programId: parsed.data.programId,
      action: 'HTTP_JWT_SECURITY_INSPECTED',
      resourceType: 'RESEARCH_ANALYZER',
      resourceId: parsed.data.programId,
      outcome: 'SUCCESS',
      details: {
        issueCount: inspection.issues.length,
        jwtCount: inspection.jwtsDecoded.length,
        securityHeaderScore: inspection.securityHeaderScore,
      },
    });
    res.json({ inspection });
  });

  router.post('/research/analyze-js', (req, res) => {
    const parsed = jsBundleAnalyzeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    if (!programService.getProgram(parsed.data.programId)) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }

    const documentedApi = endpointRepo.listApiEndpoints(parsed.data.programId);
    const analysis = analyzeJavaScriptBundle(parsed.data.jsSource, documentedApi);
    let importResult = null;

    if (parsed.data.importRoutesToInventory && parsed.data.baseOrigin) {
      importResult = endpointAgent.importEndpoints(
        parsed.data.programId,
        'javascript',
        parsed.data.jsSource,
        parsed.data.baseOrigin,
      );
    }

    auditRepo.log({
      programId: parsed.data.programId,
      action: 'JS_BUNDLE_ANALYZED',
      resourceType: 'RESEARCH_ANALYZER',
      resourceId: parsed.data.programId,
      outcome: 'SUCCESS',
      details: {
        routesExtracted: analysis.routes.length,
        shadowRouteCount: analysis.shadowRouteCount,
        sinksFound: analysis.sinks.length,
        importedEndpoints: importResult?.importedEndpoints ?? 0,
      },
    });

    res.json({ analysis, importResult });
  });

  // Context-Aware Help Guide Agent
  router.post('/help/ask', async (req, res) => {
    const parsed = helpAskSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Please enter a clear question (2–2000 characters).' });
      return;
    }
    try {
      const reply = await helpAgent.ask(parsed.data);
      res.json({ reply });
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Help Agent could not reach the AI model.',
      });
    }
  });

  // Safe Passive Automation & Drop-a-File Auto-Triage
  router.post('/automation/passive-audit', async (req, res) => {
    const parsed = passiveAuditSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const result = await automationService.runPassiveLiveAudit(parsed.data);
      res.json({ result });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Passive audit failed';
      const status = message.startsWith('Blocked by AuthorizationEngine') ? 403 : 400;
      res.status(status).json({ error: message });
    }
  });

  router.post('/automation/auto-triage', async (req, res) => {
    const parsed = autoTriageSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const result = await automationService.runAutoTriagePipeline(parsed.data);
      res.json({ result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Auto-triage failed' });
    }
  });

  // ProgramIntelligenceAgent: Direct HackerOne & Bugcrowd Platform Catalog Search & Scope Import
  router.get('/platforms/search', async (req, res) => {
    const rawPlatform = typeof req.query.platform === 'string' ? req.query.platform.toLowerCase() : 'all';
    const platform =
      rawPlatform === 'hackerone' || rawPlatform === 'bugcrowd' ? rawPlatform : 'all';
    const query = typeof req.query.q === 'string' ? req.query.q.slice(0, 120) : '';
    const bountyOnly = req.query.bountyOnly === 'true';
    const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) || 24 : 24;

    try {
      const data = await platformSyncAgent.searchCatalog({
        platform,
        query,
        bountyOnly,
        limit,
      });
      res.json(data);
    } catch (err) {
      res.status(502).json({
        error:
          err instanceof Error
            ? err.message
            : 'Unable to fetch HackerOne/Bugcrowd program catalog right now.',
      });
    }
  });

  router.post('/platforms/import', async (req, res) => {
    const parsed = platformImportSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Validation failed',
        details: parsed.error.flatten(),
      });
      return;
    }
    try {
      const result = await platformSyncAgent.importProgram(parsed.data);
      res.status(result.createdNewProgram ? 201 : 200).json({ result });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Platform scope import failed',
      });
    }
  });

  // Pro Workbench 1: "What's New" Surface Snapshots & Diffing
  router.get('/snapshots/:programId', (req, res) => {
    if (!programService.getProgram(req.params.programId)) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }
    res.json({ snapshots: proWorkbench.listSnapshots(req.params.programId) });
  });

  router.post('/snapshots/:programId', (req, res) => {
    const parsed = captureSnapshotSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const snapshot = proWorkbench.captureSnapshot(req.params.programId, parsed.data.label);
      res.status(201).json({ snapshot });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Unable to capture snapshot' });
    }
  });

  router.get('/snapshots/:programId/diff', (req, res) => {
    const baselineId =
      typeof req.query.baselineId === 'string' && req.query.baselineId.trim()
        ? req.query.baselineId.trim()
        : undefined;
    try {
      const diff = proWorkbench.diffAgainstSnapshot(req.params.programId, baselineId);
      res.json({ diff });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Unable to compute surface diff' });
    }
  });

  // Pro Workbench 2: Interactive OWASP WSTG / API Top 10 Checklists
  router.get('/checklists/:programId/:endpointId', (req, res) => {
    try {
      const checklist = proWorkbench.getEndpointChecklist(req.params.programId, req.params.endpointId);
      res.json({ checklist });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Endpoint checklist not found' });
    }
  });

  router.put('/checklists/:programId/:endpointId', (req, res) => {
    const parsed = updateChecklistSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const checklist = proWorkbench.updateChecklistItem({
        programId: req.params.programId,
        endpointId: req.params.endpointId,
        ...parsed.data,
      });
      res.json({ checklist });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Unable to update checklist item' });
    }
  });

  // Pro Workbench 3: Bounty & Submission Tracker
  router.get('/submissions', (req, res) => {
    const programId =
      typeof req.query.programId === 'string' && req.query.programId.trim()
        ? req.query.programId.trim()
        : undefined;
    res.json(proWorkbench.listSubmissions(programId));
  });

  router.post('/submissions', (req, res) => {
    const parsed = createSubmissionSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    try {
      const submission = proWorkbench.createSubmission(parsed.data);
      res.status(201).json({ submission });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Unable to create submission' });
    }
  });

  router.patch('/submissions/:id', (req, res) => {
    const parsed = updateSubmissionSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    const updated = proWorkbench.updateSubmission(req.params.id, parsed.data);
    if (!updated) {
      res.status(404).json({ error: 'Submission not found' });
      return;
    }
    res.json({ submission: updated });
  });

  router.delete('/submissions/:id', (req, res) => {
    const deleted = proWorkbench.deleteSubmission(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: 'Submission not found' });
      return;
    }
    res.json({ deleted: true });
  });

  // Pro Workbench 4: GraphQL Schema & Introspection Analyzer
  router.post('/research/analyze-graphql', (req, res) => {
    const parsed = graphqlAnalyzeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten() });
      return;
    }
    if (!programService.getProgram(parsed.data.programId)) {
      res.status(404).json({ error: 'Program not found' });
      return;
    }

    try {
      const analysis = analyzeGraphqlSchema(parsed.data.rawSchema);
      const promotedFindings = [];

      if (parsed.data.promoteLeadsToFindings && analysis.highRiskLeads.length > 0) {
        const endpointRef = parsed.data.endpointUrl?.trim() || 'https://graphql-schema.local/graphql';
        for (const lead of analysis.highRiskLeads.slice(0, 8)) {
          const created = findingRepo.create({
            programId: parsed.data.programId,
            title: lead.title,
            affectedEndpoint: `${endpointRef}#${lead.operationName}`,
            vulnerabilityCategory: lead.category,
            severity: lead.severity,
            confidenceScore: 0.55,
            cweId: lead.cweId,
            technicalExplanation: `${lead.reason}\n\nRecommended Safe Verification:\n${lead.safeVerification}`,
            remediation:
              'Enforce per-resolver authorization (object ownership and role checks), disable introspection in production if not required, and enforce query depth/complexity limits.',
          });
          promotedFindings.push(created.finding);
        }
      }

      auditRepo.log({
        programId: parsed.data.programId,
        action: 'GRAPHQL_SCHEMA_ANALYZED',
        resourceType: 'RESEARCH_ANALYZER',
        resourceId: parsed.data.programId,
        outcome: 'SUCCESS',
        details: {
          format: analysis.formatDetected,
          operations: analysis.operations.length,
          highRiskLeads: analysis.highRiskLeads.length,
          promotedCount: promotedFindings.length,
        },
      });

      res.json({ analysis, promotedFindings });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to parse GraphQL schema',
      });
    }
  });

  // Pro Workbench 5: Global Command Search (Ctrl/Cmd + K) & Workspace Backup/Restore
  router.get('/search', (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 120) : '';
    const limit = typeof req.query.limit === 'string' ? Math.min(50, Math.max(1, Number(req.query.limit) || 30)) : 30;
    res.json(proWorkbench.globalSearch(q, limit));
  });

  router.get('/workspace/backup', (_req, res) => {
    const backup = proWorkbench.exportWorkspaceBackup();
    res.json({ backup });
  });

  router.post('/workspace/restore', (req, res) => {
    const candidate = req.body?.backup ?? req.body;
    const parsed = restoreBackupSchema.safeParse(candidate);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Invalid backup file format. Expected a valid BountyAI backup JSON.',
        details: parsed.error.flatten(),
      });
      return;
    }
    try {
      const result = proWorkbench.restoreWorkspaceBackup({
        version: parsed.data.version,
        exportedAt: parsed.data.exportedAt ?? new Date().toISOString(),
        sha256: parsed.data.sha256,
        counts: {
          programs: parsed.data.data.programs.length,
          scopeRules: parsed.data.data.scopeRules.length,
          assets: parsed.data.data.assets.length,
          endpoints: parsed.data.data.endpoints.length,
          findings: parsed.data.data.findings.length,
          notes: parsed.data.data.researchNotes.length,
          submissions: parsed.data.data.bountySubmissions.length,
        },
        data: parsed.data.data,
      });
      res.json({ result });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Workspace restore failed',
      });
    }
  });

  return router;
}
