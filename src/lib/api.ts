import type {
  AgentDescriptor,
  AgentName,
  AgentTaskRecord,
  AiAnalysisRequest,
  AiAnalysisStructuredOutput,
  ApiEndpointRecord,
  ApprovalRequest,
  AssetImportFormat,
  AssetImportResult,
  AssetRecord,
  AttackSurfaceGraph,
  AuditLogEntry,
  AuthorizationCheckRequest,
  AuthorizationDecision,
  AuthorizationStatus,
  CvssInput,
  CvssResult,
  EndpointImportFormat,
  EndpointImportResult,
  EndpointRecord,
  EvidenceRecord,
  EvidenceType,
  FindingRecord,
  FindingSeverity,
  OverviewMetrics,
  PlatformSettings,
  PolicyParseResult,
  Program,
  ProgramPolicy,
  ProgramSummary,
  ReportExportFormat,
  ReportRecord,
  ResearchNoteRecord,
  ScannerImportFormat,
  ScannerImportResult,
  ScopeRule,
  ScopeRuleAction,
  ScopeRuleType,
  AccessControlDiffRequest,
  AccessControlDiffResult,
  AttackSurfacePriorities,
  AutoTriageRequest,
  AutoTriageResult,
  HelpAskRequest,
  HelpAskResponse,
  HttpSecurityInspectResult,
  JsBundleAnalysisResult,
  PassiveAuditRequest,
  PassiveLiveAuditResult,
  BountyPlatformId,
  PlatformImportRequest,
  PlatformImportResult,
  PlatformSearchResponse,
  ValidationStatus,
  ReportTemplateType,
  SurfaceSnapshotSummary,
  SurfaceDiffResult,
  ChecklistStatus,
  EndpointChecklistResponse,
  BountySubmissionStatus,
  BountySubmissionRecord,
  BountySubmissionStats,
  GraphqlAnalysisResult,
  GlobalSearchResponse,
  WorkspaceBackupPayload,
  WorkspaceRestoreResult,
} from '../shared/types.ts';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  const payload = (await response.json().catch(() => ({}))) as { error?: string } & T;
  if (!response.ok) {
    throw new Error(payload.error || `Request failed with status ${response.status}`);
  }
  return payload;
}

export const api = {
  getOverview: () => requestJson<OverviewMetrics>('/api/overview'),

  getSettings: async (): Promise<PlatformSettings> => {
    const res = await requestJson<{ settings: PlatformSettings }>('/api/settings');
    return res.settings;
  },

  // Phase 1: Programs & Scope
  listPrograms: async (): Promise<ProgramSummary[]> => {
    const res = await requestJson<{ programs: ProgramSummary[] }>('/api/programs');
    return res.programs;
  },

  createProgram: async (body: {
    name: string;
    platform: string;
    description: string;
    authorizationStatus: AuthorizationStatus;
    rateLimitPerMinute: number;
    requestBudget: number;
    allowLocalLab: boolean;
    safeHarborUrl: string;
  }): Promise<Program> => {
    const res = await requestJson<{ program: Program }>('/api/programs', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.program;
  },

  updateProgram: async (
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
  ): Promise<Program> => {
    const res = await requestJson<{ program: Program }>(`/api/programs/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    });
    return res.program;
  },

  deleteProgram: (id: string) =>
    requestJson<{ deleted: boolean }>(`/api/programs/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  addScopeRule: async (
    programId: string,
    body: { action: ScopeRuleAction; ruleType: ScopeRuleType; pattern: string; notes?: string },
  ): Promise<ScopeRule> => {
    const res = await requestJson<{ rule: ScopeRule }>(
      `/api/programs/${encodeURIComponent(programId)}/scope`,
      { method: 'POST', body: JSON.stringify(body) },
    );
    return res.rule;
  },

  toggleScopeRule: async (programId: string, ruleId: string, isActive: boolean): Promise<ScopeRule> => {
    const res = await requestJson<{ rule: ScopeRule }>(
      `/api/programs/${encodeURIComponent(programId)}/scope/${encodeURIComponent(ruleId)}`,
      { method: 'PATCH', body: JSON.stringify({ isActive }) },
    );
    return res.rule;
  },

  deleteScopeRule: (programId: string, ruleId: string) =>
    requestJson<{ deleted: boolean }>(
      `/api/programs/${encodeURIComponent(programId)}/scope/${encodeURIComponent(ruleId)}`,
      { method: 'DELETE' },
    ),

  parsePolicyPreview: (programId: string, rawPolicyText: string) =>
    requestJson<PolicyParseResult>(`/api/programs/${encodeURIComponent(programId)}/policy/parse`, {
      method: 'POST',
      body: JSON.stringify({ rawPolicyText }),
    }),

  importPolicy: (programId: string, rawPolicyText: string, applyExtractedRules = true) =>
    requestJson<{
      policy: ProgramPolicy;
      parsed: PolicyParseResult;
      addedRules: ScopeRule[];
      skippedDuplicates: number;
      createdApprovals: number;
    }>(`/api/programs/${encodeURIComponent(programId)}/policy/import`, {
      method: 'POST',
      body: JSON.stringify({ rawPolicyText, applyExtractedRules }),
    }),

  resolveAmbiguityFlag: async (programId: string, flagId: string): Promise<ProgramPolicy> => {
    const res = await requestJson<{ policy: ProgramPolicy }>(
      `/api/programs/${encodeURIComponent(programId)}/policy/flags/${encodeURIComponent(flagId)}/resolve`,
      { method: 'POST' },
    );
    return res.policy;
  },

  checkAuthorization: async (body: AuthorizationCheckRequest): Promise<AuthorizationDecision> => {
    const res = await requestJson<{ decision: AuthorizationDecision }>('/api/authorization/check', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.decision;
  },

  // Phase 2: Asset Intelligence
  listAssets: async (programId?: string): Promise<AssetRecord[]> => {
    const qs = programId ? `?programId=${encodeURIComponent(programId)}` : '';
    const res = await requestJson<{ assets: AssetRecord[] }>(`/api/assets${qs}`);
    return res.assets;
  },

  importAssets: async (
    programId: string,
    format: AssetImportFormat,
    rawContent: string,
  ): Promise<AssetImportResult> => {
    const res = await requestJson<{ result: AssetImportResult }>('/api/assets/import', {
      method: 'POST',
      body: JSON.stringify({ programId, format, rawContent }),
    });
    return res.result;
  },

  getAttackSurfaceGraph: async (programId: string): Promise<AttackSurfaceGraph> => {
    const res = await requestJson<{ graph: AttackSurfaceGraph }>(
      `/api/programs/${encodeURIComponent(programId)}/graph`,
    );
    return res.graph;
  },

  // Phase 3: Endpoints & APIs
  listEndpoints: async (
    programId?: string,
  ): Promise<{ endpoints: EndpointRecord[]; apiEndpoints: ApiEndpointRecord[] }> => {
    const qs = programId ? `?programId=${encodeURIComponent(programId)}` : '';
    return requestJson<{ endpoints: EndpointRecord[]; apiEndpoints: ApiEndpointRecord[] }>(
      `/api/endpoints${qs}`,
    );
  },

  importEndpoints: async (
    programId: string,
    format: EndpointImportFormat,
    rawContent: string,
    baseOrigin?: string,
  ): Promise<EndpointImportResult> => {
    const res = await requestJson<{ result: EndpointImportResult }>('/api/endpoints/import', {
      method: 'POST',
      body: JSON.stringify({ programId, format, rawContent, baseOrigin }),
    });
    return res.result;
  },

  // Phase 4: Vulnerabilities & CVSS
  listFindings: async (programId?: string): Promise<FindingRecord[]> => {
    const qs = programId ? `?programId=${encodeURIComponent(programId)}` : '';
    const res = await requestJson<{ findings: FindingRecord[] }>(`/api/findings${qs}`);
    return res.findings;
  },

  createFinding: async (body: {
    programId: string;
    title: string;
    affectedEndpoint: string;
    vulnerabilityCategory: string;
    severity: FindingSeverity;
    confidenceScore: number;
    cweId?: string;
    cvssVector?: string;
    technicalExplanation?: string;
    remediation?: string;
  }): Promise<{ finding: FindingRecord; isDuplicate: boolean }> => {
    return requestJson<{ finding: FindingRecord; isDuplicate: boolean }>('/api/findings', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  updateFinding: async (
    id: string,
    patch: Partial<{
      severity: FindingSeverity;
      validationStatus: ValidationStatus;
      cweId: string;
      cvssVector: string;
      technicalExplanation: string;
      remediation: string;
    }>,
  ): Promise<FindingRecord> => {
    const res = await requestJson<{ finding: FindingRecord }>(
      `/api/findings/${encodeURIComponent(id)}`,
      { method: 'PATCH', body: JSON.stringify(patch) },
    );
    return res.finding;
  },

  importScannerFindings: async (
    programId: string,
    format: Exclude<ScannerImportFormat, 'manual'>,
    rawContent: string,
  ): Promise<ScannerImportResult> => {
    const res = await requestJson<{ result: ScannerImportResult }>('/api/findings/import', {
      method: 'POST',
      body: JSON.stringify({ programId, format, rawContent }),
    });
    return res.result;
  },

  calculateCvss: async (input: CvssInput): Promise<CvssResult> => {
    const res = await requestJson<{ cvss: CvssResult }>('/api/cvss/calculate', {
      method: 'POST',
      body: JSON.stringify(input),
    });
    return res.cvss;
  },

  // Phase 5: AI Research Analyst
  analyzeWithAi: async (body: AiAnalysisRequest): Promise<AiAnalysisStructuredOutput> => {
    const res = await requestJson<{ analysis: AiAnalysisStructuredOutput }>('/api/ai/analyze', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.analysis;
  },

  // Phase 6: Multi-Agent Orchestrator
  getAgentsAndTasks: () =>
    requestJson<{ agents: AgentDescriptor[]; tasks: AgentTaskRecord[] }>('/api/agents'),

  enqueueTask: async (body: {
    programId: string;
    agentName: AgentName;
    taskType: string;
    requireApproval?: boolean;
    autoExecute?: boolean;
  }): Promise<AgentTaskRecord> => {
    const res = await requestJson<{ task: AgentTaskRecord }>('/api/tasks', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.task;
  },

  executeTask: async (id: string): Promise<AgentTaskRecord> => {
    const res = await requestJson<{ task: AgentTaskRecord }>(
      `/api/tasks/${encodeURIComponent(id)}/execute`,
      { method: 'POST' },
    );
    return res.task;
  },

  cancelTask: async (id: string): Promise<AgentTaskRecord> => {
    const res = await requestJson<{ task: AgentTaskRecord }>(
      `/api/tasks/${encodeURIComponent(id)}/cancel`,
      { method: 'POST' },
    );
    return res.task;
  },

  runWorkflow: async (programId: string): Promise<AgentTaskRecord[]> => {
    const res = await requestJson<{ tasks: AgentTaskRecord[] }>('/api/orchestrator/run-workflow', {
      method: 'POST',
      body: JSON.stringify({ programId }),
    });
    return res.tasks;
  },

  // Phase 7: Evidence, Reports & Research Notes
  listEvidence: async (programId?: string): Promise<EvidenceRecord[]> => {
    const qs = programId ? `?programId=${encodeURIComponent(programId)}` : '';
    const res = await requestJson<{ evidence: EvidenceRecord[] }>(`/api/evidence${qs}`);
    return res.evidence;
  },

  createEvidence: async (body: {
    programId: string;
    findingId?: string;
    evidenceType: EvidenceType;
    title: string;
    requestRaw?: string;
    responseRaw?: string;
    artifactPath?: string;
  }): Promise<{ evidence: EvidenceRecord; isDuplicate: boolean }> => {
    return requestJson<{ evidence: EvidenceRecord; isDuplicate: boolean }>('/api/evidence', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  listReports: async (programId?: string): Promise<ReportRecord[]> => {
    const qs = programId ? `?programId=${encodeURIComponent(programId)}` : '';
    const res = await requestJson<{ reports: ReportRecord[] }>(`/api/reports${qs}`);
    return res.reports;
  },

  generateReport: async (body: {
    findingId: string;
    exportFormat: ReportExportFormat;
    template?: ReportTemplateType;
    preconditions?: string;
    reproductionSteps?: string[];
    securityImpact?: string;
  }): Promise<ReportRecord> => {
    const res = await requestJson<{ report: ReportRecord }>('/api/reports/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.report;
  },

  listNotes: async (programId?: string): Promise<ResearchNoteRecord[]> => {
    const qs = programId ? `?programId=${encodeURIComponent(programId)}` : '';
    const res = await requestJson<{ notes: ResearchNoteRecord[] }>(`/api/notes${qs}`);
    return res.notes;
  },

  createNote: async (body: {
    programId: string;
    findingId?: string;
    title: string;
    body: string;
    tags?: string[];
  }): Promise<ResearchNoteRecord> => {
    const res = await requestJson<{ note: ResearchNoteRecord }>('/api/notes', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.note;
  },

  // Approvals & Audit
  listApprovals: async (status?: 'PENDING' | 'APPROVED' | 'REJECTED'): Promise<ApprovalRequest[]> => {
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    const res = await requestJson<{ approvals: ApprovalRequest[] }>(`/api/approvals${qs}`);
    return res.approvals;
  },

  createApproval: async (body: {
    programId: string;
    requestType: ApprovalRequest['requestType'];
    title: string;
    details: string;
    targetRef?: string;
  }): Promise<ApprovalRequest> => {
    const res = await requestJson<{ approval: ApprovalRequest }>('/api/approvals', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.approval;
  },

  decideApproval: async (
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    decisionNotes?: string,
  ): Promise<ApprovalRequest> => {
    const res = await requestJson<{ approval: ApprovalRequest }>(
      `/api/approvals/${encodeURIComponent(id)}/decision`,
      { method: 'POST', body: JSON.stringify({ decision, decisionNotes }) },
    );
    return res.approval;
  },

  listAuditLogs: async (filters?: {
    programId?: string;
    outcome?: string;
    limit?: number;
  }): Promise<AuditLogEntry[]> => {
    const params = new URLSearchParams();
    if (filters?.programId) params.set('programId', filters.programId);
    if (filters?.outcome) params.set('outcome', filters.outcome);
    if (filters?.limit) params.set('limit', String(filters.limit));
    const qs = params.toString() ? `?${params.toString()}` : '';
    const res = await requestJson<{ logs: AuditLogEntry[] }>(`/api/audit-logs${qs}`);
    return res.logs;
  },

  // Advanced Bug-Hunting Analyzers
  getAttackSurfacePriorities: async (programId: string): Promise<AttackSurfacePriorities> => {
    const res = await requestJson<{ priorities: AttackSurfacePriorities }>(
      `/api/research/priorities/${encodeURIComponent(programId)}`,
    );
    return res.priorities;
  },

  diffAccessControl: async (
    body: AccessControlDiffRequest & { promoteToFinding?: boolean },
  ): Promise<{ diff: AccessControlDiffResult; promotedFinding: FindingRecord | null }> => {
    return requestJson<{ diff: AccessControlDiffResult; promotedFinding: FindingRecord | null }>(
      '/api/research/diff-access',
      { method: 'POST', body: JSON.stringify(body) },
    );
  },

  inspectHttpSecurity: async (body: {
    programId: string;
    endpointUrl?: string;
    suppliedOrigin?: string;
    rawInput: string;
  }): Promise<HttpSecurityInspectResult> => {
    const res = await requestJson<{ inspection: HttpSecurityInspectResult }>(
      '/api/research/inspect-http',
      { method: 'POST', body: JSON.stringify(body) },
    );
    return res.inspection;
  },

  analyzeJsBundle: async (body: {
    programId: string;
    jsSource: string;
    baseOrigin?: string;
    importRoutesToInventory?: boolean;
  }): Promise<{ analysis: JsBundleAnalysisResult; importResult: EndpointImportResult | null }> => {
    return requestJson<{
      analysis: JsBundleAnalysisResult;
      importResult: EndpointImportResult | null;
    }>('/api/research/analyze-js', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  // Help Guide Agent
  askHelpAgent: async (body: HelpAskRequest): Promise<HelpAskResponse> => {
    const res = await requestJson<{ reply: HelpAskResponse }>('/api/help/ask', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.reply;
  },

  // Safe Passive Automation & Drop-a-File Auto-Triage
  runPassiveAudit: async (body: PassiveAuditRequest): Promise<PassiveLiveAuditResult> => {
    const res = await requestJson<{ result: PassiveLiveAuditResult }>(
      '/api/automation/passive-audit',
      { method: 'POST', body: JSON.stringify(body) },
    );
    return res.result;
  },

  runAutoTriage: async (body: AutoTriageRequest): Promise<AutoTriageResult> => {
    const res = await requestJson<{ result: AutoTriageResult }>('/api/automation/auto-triage', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.result;
  },

  // ProgramIntelligenceAgent: Direct HackerOne & Bugcrowd Sync
  searchPlatformPrograms: async (params: {
    platform?: 'all' | BountyPlatformId;
    q?: string;
    bountyOnly?: boolean;
    limit?: number;
  }): Promise<PlatformSearchResponse> => {
    const sp = new URLSearchParams();
    if (params.platform) sp.set('platform', params.platform);
    if (params.q) sp.set('q', params.q);
    if (params.bountyOnly) sp.set('bountyOnly', 'true');
    if (params.limit) sp.set('limit', String(params.limit));
    return requestJson<PlatformSearchResponse>(`/api/platforms/search?${sp.toString()}`);
  },

  importPlatformProgram: async (body: PlatformImportRequest): Promise<PlatformImportResult> => {
    const res = await requestJson<{ result: PlatformImportResult }>('/api/platforms/import', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.result;
  },

  // Pro Workbench 1: Surface Snapshots & Diffing
  listSnapshots: async (programId: string): Promise<SurfaceSnapshotSummary[]> => {
    const res = await requestJson<{ snapshots: SurfaceSnapshotSummary[] }>(
      `/api/snapshots/${encodeURIComponent(programId)}`,
    );
    return res.snapshots;
  },

  captureSnapshot: async (programId: string, label?: string): Promise<SurfaceSnapshotSummary> => {
    const res = await requestJson<{ snapshot: SurfaceSnapshotSummary }>(
      `/api/snapshots/${encodeURIComponent(programId)}`,
      { method: 'POST', body: JSON.stringify({ label }) },
    );
    return res.snapshot;
  },

  diffSurface: async (programId: string, baselineId?: string): Promise<SurfaceDiffResult> => {
    const qs = baselineId ? `?baselineId=${encodeURIComponent(baselineId)}` : '';
    const res = await requestJson<{ diff: SurfaceDiffResult }>(
      `/api/snapshots/${encodeURIComponent(programId)}/diff${qs}`,
    );
    return res.diff;
  },

  // Pro Workbench 2: OWASP WSTG / API Top 10 Checklists
  getEndpointChecklist: async (
    programId: string,
    endpointId: string,
  ): Promise<EndpointChecklistResponse> => {
    const res = await requestJson<{ checklist: EndpointChecklistResponse }>(
      `/api/checklists/${encodeURIComponent(programId)}/${encodeURIComponent(endpointId)}`,
    );
    return res.checklist;
  },

  updateEndpointChecklist: async (
    programId: string,
    endpointId: string,
    body: {
      checkKey: string;
      category: string;
      title: string;
      guidance: string;
      status: ChecklistStatus;
      notes?: string;
    },
  ): Promise<EndpointChecklistResponse> => {
    const res = await requestJson<{ checklist: EndpointChecklistResponse }>(
      `/api/checklists/${encodeURIComponent(programId)}/${encodeURIComponent(endpointId)}`,
      { method: 'PUT', body: JSON.stringify(body) },
    );
    return res.checklist;
  },

  // Pro Workbench 3: Bounty & Submission Tracker
  listSubmissions: async (
    programId?: string,
  ): Promise<{ submissions: BountySubmissionRecord[]; stats: BountySubmissionStats }> => {
    const qs = programId ? `?programId=${encodeURIComponent(programId)}` : '';
    return requestJson<{ submissions: BountySubmissionRecord[]; stats: BountySubmissionStats }>(
      `/api/submissions${qs}`,
    );
  },

  createSubmission: async (body: {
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
  }): Promise<BountySubmissionRecord> => {
    const res = await requestJson<{ submission: BountySubmissionRecord }>('/api/submissions', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    return res.submission;
  },

  updateSubmission: async (
    id: string,
    patch: Partial<{
      status: BountySubmissionStatus;
      bountyUsd: number;
      externalRef: string;
      vrtCategory: string;
      notes: string;
    }>,
  ): Promise<BountySubmissionRecord> => {
    const res = await requestJson<{ submission: BountySubmissionRecord }>(
      `/api/submissions/${encodeURIComponent(id)}`,
      { method: 'PATCH', body: JSON.stringify(patch) },
    );
    return res.submission;
  },

  deleteSubmission: (id: string) =>
    requestJson<{ deleted: boolean }>(`/api/submissions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Pro Workbench 4: GraphQL Schema Analyzer
  analyzeGraphqlSchema: async (body: {
    programId: string;
    endpointUrl?: string;
    rawSchema: string;
    promoteLeadsToFindings?: boolean;
  }): Promise<{ analysis: GraphqlAnalysisResult; promotedFindings: FindingRecord[] }> => {
    return requestJson<{ analysis: GraphqlAnalysisResult; promotedFindings: FindingRecord[] }>(
      '/api/research/analyze-graphql',
      { method: 'POST', body: JSON.stringify(body) },
    );
  },

  // Pro Workbench 5: Global Search & Workspace Backup/Restore
  globalSearch: (query: string, limit = 30) =>
    requestJson<GlobalSearchResponse>(
      `/api/search?q=${encodeURIComponent(query)}&limit=${encodeURIComponent(String(limit))}`,
    ),

  exportWorkspaceBackup: async (): Promise<WorkspaceBackupPayload> => {
    const res = await requestJson<{ backup: WorkspaceBackupPayload }>('/api/workspace/backup');
    return res.backup;
  },

  restoreWorkspaceBackup: async (backup: WorkspaceBackupPayload): Promise<WorkspaceRestoreResult> => {
    const res = await requestJson<{ result: WorkspaceRestoreResult }>('/api/workspace/restore', {
      method: 'POST',
      body: JSON.stringify({ backup }),
    });
    return res.result;
  },
};
