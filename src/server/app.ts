import express, { type Express } from 'express';
import { AiResearchAnalyst } from './agents/aiResearchAnalyst.ts';
import { AssetIntelligenceAgent } from './agents/assetIntelligenceAgent.ts';
import { EndpointIntelligenceAgent } from './agents/endpointIntelligenceAgent.ts';
import { HelpGuideAgent } from './agents/helpGuideAgent.ts';
import { PlatformSyncAgent } from './agents/platformSyncAgent.ts';
import { ReportGenerationAgent } from './agents/reportGenerationAgent.ts';
import { VulnerabilityIntelligenceAgent } from './agents/vulnerabilityIntelligenceAgent.ts';
import { UnifiedLlmClient } from './ai/llmProvider.ts';
import { loadConfig, type AppConfig } from './config.ts';
import type { BountyDatabase } from './db/database.ts';
import { ApprovalRepository } from './db/repositories/approvalRepository.ts';
import { AssetRepository } from './db/repositories/assetRepository.ts';
import { AuditRepository } from './db/repositories/auditRepository.ts';
import { EndpointRepository } from './db/repositories/endpointRepository.ts';
import { EvidenceReportRepository } from './db/repositories/evidenceReportRepository.ts';
import { FindingRepository } from './db/repositories/findingRepository.ts';
import { ProgramRepository } from './db/repositories/programRepository.ts';
import { CentralOrchestrator } from './orchestrator/centralOrchestrator.ts';
import { createApiRouter } from './routes/api.ts';
import { AuthorizationEngine } from './security/authorizationEngine.ts';
import { AutomationService } from './services/automationService.ts';
import { ProWorkbenchService } from './services/proWorkbenchService.ts';
import { ProgramService } from './services/programService.ts';

export interface ServerContainer {
  app: Express;
  config: AppConfig;
  programRepo: ProgramRepository;
  approvalRepo: ApprovalRepository;
  auditRepo: AuditRepository;
  assetRepo: AssetRepository;
  endpointRepo: EndpointRepository;
  findingRepo: FindingRepository;
  evidenceRepo: EvidenceReportRepository;
  programService: ProgramService;
  authEngine: AuthorizationEngine;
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
}

export function createServerContainer(
  database: BountyDatabase,
  configOverride?: AppConfig,
): ServerContainer {
  const config = configOverride ?? loadConfig();
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '25mb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  const programRepo = new ProgramRepository(database.db);
  const approvalRepo = new ApprovalRepository(database.db);
  const auditRepo = new AuditRepository(database.db);
  const assetRepo = new AssetRepository(database.db);
  const endpointRepo = new EndpointRepository(database.db);
  const findingRepo = new FindingRepository(database.db);
  const evidenceRepo = new EvidenceReportRepository(database.db);

  const programService = new ProgramService(database, programRepo, approvalRepo, auditRepo);
  const authEngine = new AuthorizationEngine(programRepo, approvalRepo, auditRepo);
  const llmClient = new UnifiedLlmClient(config);

  const assetAgent = new AssetIntelligenceAgent({
    programRepo,
    assetRepo,
    endpointRepo,
    findingRepo,
    authEngine,
    auditRepo,
  });

  const endpointAgent = new EndpointIntelligenceAgent({
    programRepo,
    assetRepo,
    endpointRepo,
    authEngine,
    auditRepo,
  });

  const vulnAgent = new VulnerabilityIntelligenceAgent({
    programRepo,
    findingRepo,
    authEngine,
    auditRepo,
  });

  const aiAnalyst = new AiResearchAnalyst({
    llm: llmClient,
    programRepo,
    findingRepo,
    auditRepo,
  });

  const helpAgent = new HelpGuideAgent({
    llm: llmClient,
    programRepo,
    assetRepo,
    endpointRepo,
    findingRepo,
    auditRepo,
  });

  const reportAgent = new ReportGenerationAgent({
    programRepo,
    findingRepo,
    evidenceRepo,
    auditRepo,
  });

  const orchestrator = new CentralOrchestrator({
    db: database.db,
    programRepo,
    assetRepo,
    endpointRepo,
    findingRepo,
    evidenceRepo,
    approvalRepo,
    auditRepo,
    assetAgent,
    endpointAgent,
    vulnAgent,
    reportAgent,
  });

  const automationService = new AutomationService({
    programRepo,
    assetRepo,
    endpointRepo,
    findingRepo,
    auditRepo,
    authEngine,
    assetAgent,
    endpointAgent,
    vulnAgent,
    orchestrator,
  });

  const platformSyncAgent = new PlatformSyncAgent({
    programRepo,
    programService,
    auditRepo,
    orchestrator,
  });

  const proWorkbench = new ProWorkbenchService({
    db: database.db,
    programRepo,
    assetRepo,
    endpointRepo,
    auditRepo,
  });

  const apiRouter = createApiRouter({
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
    existingTables: () => database.getExistingTables(),
  });

  app.use('/api', apiRouter);

  return {
    app,
    config,
    programRepo,
    approvalRepo,
    auditRepo,
    assetRepo,
    endpointRepo,
    findingRepo,
    evidenceRepo,
    programService,
    authEngine,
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
  };
}
