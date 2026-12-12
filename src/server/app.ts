import express, { type Express } from 'express';
import type { BountyDatabase } from './db/database.ts';
import { ApprovalRepository } from './db/repositories/approvalRepository.ts';
import { AuditRepository } from './db/repositories/auditRepository.ts';
import { ProgramRepository } from './db/repositories/programRepository.ts';
import { createApiRouter } from './routes/api.ts';
import { AuthorizationEngine } from './security/authorizationEngine.ts';
import { ProgramService } from './services/programService.ts';

export interface ServerContainer {
  app: Express;
  programRepo: ProgramRepository;
  approvalRepo: ApprovalRepository;
  auditRepo: AuditRepository;
  programService: ProgramService;
  authEngine: AuthorizationEngine;
}

export function createServerContainer(database: BountyDatabase): ServerContainer {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  // Defensive security response headers (no X-Frame-Options to remain compatible with preview iframe)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  const programRepo = new ProgramRepository(database.db);
  const approvalRepo = new ApprovalRepository(database.db);
  const auditRepo = new AuditRepository(database.db);
  const programService = new ProgramService(database, programRepo, approvalRepo, auditRepo);
  const authEngine = new AuthorizationEngine(programRepo, approvalRepo, auditRepo);

  const apiRouter = createApiRouter({
    programService,
    authEngine,
    approvalRepo,
    auditRepo,
    existingTables: () => database.getExistingTables(),
  });

  app.use('/api', apiRouter);

  return {
    app,
    programRepo,
    approvalRepo,
    auditRepo,
    programService,
    authEngine,
  };
}
