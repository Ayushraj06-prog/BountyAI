export type AuthorizationStatus = 'DRAFT' | 'AUTHORIZED' | 'PAUSED' | 'REVOKED';

export type ScopeRuleAction = 'ALLOW' | 'EXCLUDE';

export type ScopeRuleType =
  | 'DOMAIN'
  | 'WILDCARD_DOMAIN'
  | 'URL_PREFIX'
  | 'IP_CIDR'
  | 'API_HOST';

export type AuthVerdict = 'ALLOWED' | 'DENIED' | 'REQUIRES_HUMAN_APPROVAL';

export type ApprovalStatus = 'PENDING' | 'APPROVED' | 'REJECTED';

export type PolicyReviewStatus = 'UNREVIEWED' | 'NEEDS_HUMAN_REVIEW' | 'APPROVED';

export type EpistemicStatus =
  | 'OBSERVED_EVIDENCE'
  | 'AI_INTERPRETATION'
  | 'HYPOTHESIS'
  | 'UNVERIFIED_FINDING'
  | 'HUMAN_VALIDATED_FINDING';

export type FindingSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ValidationStatus =
  | 'UNVERIFIED'
  | 'IN_REVIEW'
  | 'CONFIRMED'
  | 'FALSE_POSITIVE'
  | 'DUPLICATE';

export interface PolicyAmbiguityFlag {
  id: string;
  excerpt: string;
  reason: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH';
  resolved: boolean;
}

export interface ProgramPolicy {
  id: string;
  programId: string;
  version: number;
  rawPolicyText: string;
  testingRestrictions: string[];
  ambiguityFlags: PolicyAmbiguityFlag[];
  reviewStatus: PolicyReviewStatus;
  createdAt: string;
  updatedAt: string;
}

export interface ScopeRule {
  id: string;
  programId: string;
  action: ScopeRuleAction;
  ruleType: ScopeRuleType;
  pattern: string;
  normalizedPattern: string;
  notes: string;
  isActive: boolean;
  createdAt: string;
}

export interface Program {
  id: string;
  name: string;
  slug: string;
  platform: string;
  description: string;
  authorizationStatus: AuthorizationStatus;
  rateLimitPerMinute: number;
  requestBudget: number;
  requestsConsumed: number;
  allowLocalLab: boolean;
  safeHarborUrl: string;
  createdAt: string;
  updatedAt: string;
  scopeRules?: ScopeRule[];
  latestPolicy?: ProgramPolicy | null;
}

export interface ProgramSummary extends Program {
  allowRuleCount: number;
  excludeRuleCount: number;
  unresolvedAmbiguityCount: number;
  pendingApprovalCount: number;
  assetCount?: number;
  endpointCount?: number;
  findingCount?: number;
}

export interface ParsedScopeCandidate {
  action: ScopeRuleAction;
  ruleType: ScopeRuleType;
  pattern: string;
  normalizedPattern: string;
  sourceLine: string;
  notes: string;
}

export interface PolicyParseResult {
  candidates: ParsedScopeCandidate[];
  testingRestrictions: string[];
  ambiguityFlags: PolicyAmbiguityFlag[];
  unparsedLines: string[];
}

export interface AuthorizationCheckRequest {
  programId: string;
  target: string;
  method?: string;
  resolvedIps?: string[];
  redirectChain?: string[];
  consumeBudget?: boolean;
  actorId?: string;
}

export interface AuthorizationHopEvaluation {
  target: string;
  normalizedHost: string | null;
  scheme: string | null;
  port: number | null;
  verdict: AuthVerdict;
  reasonCode: string;
  reason: string;
  matchedRuleId: string | null;
  matchedRulePattern: string | null;
  ssrfBlocked: boolean;
}

export interface AuthorizationDecision {
  verdict: AuthVerdict;
  allowed: boolean;
  reasonCode: string;
  reason: string;
  programId: string;
  programName: string;
  normalizedTarget: string;
  matchedRule: ScopeRule | null;
  hopEvaluations: AuthorizationHopEvaluation[];
  rateLimitRemaining: number;
  requestBudgetRemaining: number;
  ambiguityWarnings: string[];
  checkedAt: string;
  auditLogId: string;
}

export interface ApprovalRequest {
  id: string;
  programId: string;
  programName?: string;
  requestType: 'AMBIGUOUS_POLICY' | 'SCOPE_EXCEPTION' | 'LOCAL_LAB_ENABLE' | 'BUDGET_OVERRIDE';
  title: string;
  details: string;
  targetRef: string;
  status: ApprovalStatus;
  requestedBy: string;
  decidedBy: string | null;
  decisionNotes: string | null;
  createdAt: string;
  decidedAt: string | null;
}

export interface AuditLogEntry {
  id: string;
  programId: string | null;
  programName?: string | null;
  actorId: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  outcome: 'SUCCESS' | 'ALLOWED' | 'DENIED' | 'REQUIRES_HUMAN_APPROVAL' | 'ERROR';
  details: Record<string, unknown>;
  createdAt: string;
}

// ==========================================
// PHASE 2: ASSET INTELLIGENCE
// ==========================================
export type AssetImportFormat = 'subfinder' | 'amass' | 'httpx' | 'dns' | 'ct_logs';

export interface TechnologyRecord {
  id: string;
  assetId: string;
  name: string;
  category: string;
  version: string;
  confidence: number;
  detectedBy: string;
  createdAt: string;
}

export interface DomainRecord {
  id: string;
  programId: string;
  assetId: string | null;
  fqdn: string;
  apexDomain: string;
  dnsRecords: Record<string, string[]>;
  ctLogSource: string;
  createdAt: string;
}

export interface HostRecord {
  id: string;
  programId: string;
  assetId: string | null;
  ipAddress: string;
  hostname: string;
  ports: number[];
  httpMetadata: Record<string, unknown>;
  createdAt: string;
}

export interface AssetRecord {
  id: string;
  programId: string;
  assetType: string;
  identifier: string;
  normalizedIdentifier: string;
  sourceTool: string;
  status: string;
  metadata: Record<string, unknown>;
  firstSeenAt: string;
  lastSeenAt: string;
  technologies: TechnologyRecord[];
  hosts: HostRecord[];
}

export interface AssetImportResult {
  sessionId: string;
  format: AssetImportFormat;
  importedCount: number;
  duplicateCount: number;
  rejectedOutOfScopeCount: number;
  rejectedTargets: Array<{ target: string; reason: string }>;
  technologiesDetected: number;
}

export interface GraphNode {
  id: string;
  label: string;
  kind: 'PROGRAM' | 'APEX_DOMAIN' | 'SUBDOMAIN' | 'HOST_IP' | 'TECHNOLOGY' | 'ENDPOINT' | 'FINDING';
  metadata?: Record<string, unknown>;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
}

export interface AttackSurfaceGraph {
  programId: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

// ==========================================
// PHASE 3: ENDPOINT & API INTELLIGENCE
// ==========================================
export type EndpointImportFormat = 'katana' | 'burp' | 'zap' | 'openapi' | 'har' | 'javascript';

export interface EndpointRecord {
  id: string;
  programId: string;
  assetId: string | null;
  url: string;
  httpMethod: string;
  pathPattern: string;
  queryParams: string[];
  formFields: string[];
  isAuthRoute: boolean;
  sourceTool: string;
  createdAt: string;
}

export interface ApiEndpointRecord {
  id: string;
  programId: string;
  endpointId: string | null;
  specVersion: string;
  operationId: string;
  pathPattern?: string;
  httpMethod?: string;
  url?: string;
  requestSchema: Record<string, unknown>;
  responseSchema: Record<string, unknown>;
  sensitiveFields: string[];
  objectRefRisk: boolean;
  createdAt: string;
}

export interface EndpointImportResult {
  sessionId: string;
  format: EndpointImportFormat;
  importedEndpoints: number;
  apiEndpointsCreated: number;
  authRoutesIdentified: number;
  objectRefLeads: number;
  rejectedOutOfScope: number;
  rejectedTargets: Array<{ target: string; reason: string }>;
}

// ==========================================
// PHASE 4: VULNERABILITY INTELLIGENCE
// ==========================================
export type ScannerImportFormat = 'nuclei' | 'zap' | 'burp' | 'manual';

export interface FindingRecord {
  id: string;
  programId: string;
  programName?: string;
  endpointId: string | null;
  title: string;
  affectedEndpoint: string;
  vulnerabilityCategory: string;
  severity: FindingSeverity;
  confidenceScore: number;
  epistemicStatus: EpistemicStatus;
  validationStatus: ValidationStatus;
  duplicateFingerprint: string;
  cweId: string;
  cvssVector: string;
  technicalExplanation: string;
  remediation: string;
  evidenceRefs: string[];
  falsePositiveIndicators?: string[];
  missingEvidence?: string[];
  safeVerificationSteps?: string[];
  discoveredAt: string;
  updatedAt: string;
}

export interface ScannerImportResult {
  format: ScannerImportFormat;
  importedFindings: number;
  duplicatesDetected: number;
  rejectedOutOfScope: number;
  flaggedFalsePositives: number;
}

export interface CvssInput {
  AV: 'N' | 'A' | 'L' | 'P';
  AC: 'L' | 'H';
  PR: 'N' | 'L' | 'H';
  UI: 'N' | 'R';
  S: 'U' | 'C';
  C: 'N' | 'L' | 'H';
  I: 'N' | 'L' | 'H';
  A: 'N' | 'L' | 'H';
}

export interface CvssResult {
  vector: string;
  baseScore: number;
  severity: FindingSeverity;
}

// ==========================================
// PHASE 5: AI INTELLIGENCE
// ==========================================
export type AiProviderType = 'gemini' | 'ollama';

export interface AiAnalysisRequest {
  programId: string;
  provider: AiProviderType;
  model?: string;
  prompt: string;
  httpExchange?: string;
  findingId?: string;
}

export interface AiAnalysisStructuredOutput {
  providerUsed: AiProviderType;
  modelUsed: string;
  redactionApplied: boolean;
  epistemicClassification: EpistemicStatus;
  confidenceScore: number;
  summary: string;
  observedEvidence: string[];
  aiInterpretation: string[];
  hypotheses: Array<{
    title: string;
    category: string;
    cweId: string;
    likelihood: 'LOW' | 'MEDIUM' | 'HIGH';
    reasoning: string;
  }>;
  falsePositiveIndicators: string[];
  missingEvidence: string[];
  safeManualVerificationSteps: string[];
  potentialImpact: string;
  remediationGuidance: string[];
  safetyDisclaimer: string;
}

export interface PlatformSettings {
  cloudProvider: string;
  cloudModel: string;
  cloudConfigured: boolean;
  ollamaBaseUrl: string;
  ollamaDefaultModel: string;
  defaultRateLimitPerMin: number;
  defaultRequestBudget: number;
  dbPath: string;
  redactionEnforced: boolean;
  promptInjectionGuard: boolean;
}

// ==========================================
// PHASE 6: MULTI-AGENT ORCHESTRATION
// ==========================================
export type AgentName =
  | 'ProgramIntelligenceAgent'
  | 'AssetIntelligenceAgent'
  | 'EndpointIntelligenceAgent'
  | 'VulnerabilityIntelligenceAgent'
  | 'ApiSecurityIntelligenceAgent'
  | 'AiResearchAnalyst'
  | 'EvidenceIntelligenceAgent'
  | 'ReportGenerationAgent';

export type AgentTaskStatus =
  | 'QUEUED'
  | 'AUTH_CHECK'
  | 'AWAITING_APPROVAL'
  | 'RUNNING'
  | 'COMPLETED'
  | 'FAILED'
  | 'CANCELLED';

export interface AgentTaskRecord {
  id: string;
  programId: string;
  programName?: string;
  sessionId: string | null;
  agentName: AgentName;
  taskType: string;
  status: AgentTaskStatus;
  dependsOnTaskId: string | null;
  payload: Record<string, unknown>;
  result: Record<string, unknown>;
  retryCount: number;
  maxRetries: number;
  errorMessage: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AgentDescriptor {
  name: AgentName;
  role: string;
  supportedTasks: string[];
  requiresHumanApprovalForExternal: boolean;
  activeTasks: number;
  completedTasks: number;
}

// ==========================================
// PHASE 7: EVIDENCE, NOTES & REPORTING
// ==========================================
export type EvidenceType = 'HTTP_EXCHANGE' | 'SCREENSHOT' | 'SCANNER_OUTPUT' | 'LOG_SNIPPET';

export interface EvidenceRecord {
  id: string;
  programId: string;
  programName?: string;
  findingId: string | null;
  evidenceType: EvidenceType;
  title: string;
  redactedRequest: string;
  redactedResponse: string;
  artifactPath: string;
  sha256Hash: string;
  redactionApplied: boolean;
  capturedAt: string;
}

export type ReportExportFormat = 'MARKDOWN' | 'HTML' | 'JSON';

export interface ReportRecord {
  id: string;
  programId: string;
  programName?: string;
  findingId: string | null;
  title: string;
  exportFormat: ReportExportFormat;
  content: string;
  validationStatus: string;
  createdAt: string;
}

export interface ResearchNoteRecord {
  id: string;
  programId: string;
  findingId: string | null;
  authorId: string;
  title: string;
  body: string;
  tags: string[];
  createdAt: string;
  updatedAt: string;
}

// ==========================================
// OVERVIEW METRICS
// ==========================================
export interface OverviewMetrics {
  totalPrograms: number;
  authorizedPrograms: number;
  totalAllowRules: number;
  totalExcludeRules: number;
  unresolvedAmbiguities: number;
  pendingApprovals: number;
  totalAuthChecks: number;
  allowedAuthChecks: number;
  deniedAuthChecks: number;
  recentAuditCount: number;
  schemaTableCount: number;
  totalAssets: number;
  totalEndpoints: number;
  totalApiEndpoints: number;
  potentialFindings: number;
  validatedFindings: number;
  totalEvidence: number;
  totalReports: number;
  completedAgentTasks: number;
  findingsBySeverity: Array<{ severity: FindingSeverity; count: number }>;
  checkHistoryByDay: Array<{
    day: string;
    allowed: number;
    denied: number;
    approvalRequired: number;
  }>;
}

// ==========================================
// ADVANCED BUG HUNTING ANALYZERS
// ==========================================
export type AccessControlDiffVerdict =
  | 'LIKELY_BOLA_IDOR'
  | 'LIKELY_BFLA_PRIVILEGE_GAP'
  | 'EXCESSIVE_DATA_EXPOSURE'
  | 'AUTH_ENFORCED_PROPERLY'
  | 'INCONCLUSIVE_MANUAL_CHECK';

export interface AccessControlDiffRequest {
  programId: string;
  endpointUrl: string;
  httpMethod: string;
  baselineLabel: string;
  comparisonLabel: string;
  baselineResponseRaw: string;
  comparisonResponseRaw: string;
}

export interface AccessControlDiffResult {
  verdict: AccessControlDiffVerdict;
  recommendedSeverity: FindingSeverity;
  cweId: string;
  confidenceScore: number;
  baselineStatus: number | null;
  comparisonStatus: number | null;
  baselineLength: number;
  comparisonLength: number;
  keyOverlapRatio: number;
  identicalValueRatio: number;
  sharedKeys: string[];
  baselineOnlyKeys: string[];
  comparisonOnlyKeys: string[];
  sensitiveFieldsExposed: Array<{ path: string; category: string; sampleRedacted: string }>;
  observedFacts: string[];
  falsePositiveChecks: string[];
  safeVerificationSteps: string[];
  summary: string;
}

export interface SecurityCheckIssue {
  id: string;
  area: 'JWT' | 'CORS' | 'CSP' | 'COOKIE' | 'HEADERS' | 'LEAKAGE';
  title: string;
  severity: FindingSeverity;
  cweId: string;
  observedValue: string;
  technicalReason: string;
  safeVerification: string;
  remediation: string;
}

export interface DecodedJwtSummary {
  source: string;
  header: Record<string, unknown>;
  payloadRedacted: Record<string, unknown>;
  algorithm: string;
  expiresAt: string | null;
  isExpired: boolean | null;
  ttlHours: number | null;
}

export interface HttpSecurityInspectResult {
  statusCode: number | null;
  headerCount: number;
  jwtsDecoded: DecodedJwtSummary[];
  issues: SecurityCheckIssue[];
  securityHeaderScore: number;
  summary: string;
}

export interface JsRouteMatch {
  path: string;
  methodHint: string;
  line: number;
  context: string;
  isAuthOrAdmin: boolean;
  isShadowUndocumented: boolean;
}

export interface JsSinkMatch {
  sink: string;
  category: 'DOM_XSS' | 'POSTMESSAGE' | 'OPEN_REDIRECT' | 'DYNAMIC_EXEC' | 'CLIENT_AUTH_GATE';
  severity: FindingSeverity;
  cweId: string;
  line: number;
  snippet: string;
  guidance: string;
}

export interface JsBundleAnalysisResult {
  linesScanned: number;
  routes: JsRouteMatch[];
  shadowRouteCount: number;
  graphqlOperations: Array<{ type: string; name: string; line: number }>;
  sinks: JsSinkMatch[];
  cloudReferences: Array<{ provider: string; reference: string; line: number }>;
  featureFlags: Array<{ name: string; line: number }>;
  summary: string;
}

export type ParameterLeadBucket =
  | 'IDOR_OBJECT_REF'
  | 'SSRF_REDIRECT'
  | 'AUTH_PRIVILEGE'
  | 'FILE_PATH_TEMPLATE'
  | 'QUERY_FILTER';

export interface PrioritizedTarget {
  endpointId: string;
  url: string;
  httpMethod: string;
  pathPattern: string;
  priorityScore: number;
  isShadowApi: boolean;
  isAuthRoute: boolean;
  objectRefRisk: boolean;
  sensitiveFields: string[];
  parameterLeads: Array<{ name: string; bucket: ParameterLeadBucket }>;
  reasons: string[];
  recommendedChecks: string[];
}

export interface CorrelatedAttackChain {
  id: string;
  title: string;
  severity: FindingSeverity;
  cweId: string;
  confidence: number;
  signals: string[];
  affectedEndpoints: string[];
  hypothesis: string;
  safeManualPlan: string[];
}

export interface AttackSurfacePriorities {
  programId: string;
  totalEndpointsAnalyzed: number;
  shadowApiCount: number;
  highPriorityCount: number;
  parameterSummary: Array<{ bucket: ParameterLeadBucket; count: number; topParams: string[] }>;
  prioritizedTargets: PrioritizedTarget[];
  attackChains: CorrelatedAttackChain[];
}

// ==========================================
// HELP GUIDE AGENT
// ==========================================
export interface HelpChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface HelpAskRequest {
  question: string;
  currentSection: string;
  programId?: string;
  provider?: AiProviderType;
  model?: string;
  history?: HelpChatMessage[];
}

export interface HelpAskResponse {
  providerUsed: AiProviderType;
  modelUsed: string;
  answer: string;
  stepByStep: string[];
  suggestedNavigation: {
    section: string;
    label: string;
    reason: string;
  } | null;
  followUpQuestions: string[];
}

// ==========================================
// SAFE PASSIVE AUTOMATION & AUTO-TRIAGE
// ==========================================
export interface PassiveAuditRequest {
  programId: string;
  targetUrl: string;
  checkRobotsAndSecurityTxt?: boolean;
  promoteIssuesToFindings?: boolean;
}

export interface PassiveLiveAuditResult {
  programId: string;
  requestedUrl: string;
  finalUrl: string;
  resolvedIps: string[];
  redirectHops: string[];
  statusCode: number;
  contentType: string;
  responseBytes: number;
  securityTxtFound: boolean;
  robotsPathsDiscovered: string[];
  scriptUrlsDiscovered: string[];
  httpInspection: HttpSecurityInspectResult;
  jsAnalysis: JsBundleAnalysisResult | null;
  promotedFindingsCount: number;
  auditedAt: string;
}

export type AutoDetectedFileKind =
  | 'har'
  | 'openapi'
  | 'nuclei'
  | 'zap'
  | 'burp_issues'
  | 'httpx'
  | 'subfinder'
  | 'katana'
  | 'javascript';

export interface AutoTriageRequest {
  programId: string;
  fileName?: string;
  rawContent: string;
  baseOrigin?: string;
  runAgentsWorkflow?: boolean;
}

export interface AutoTriageResult {
  detectedKind: AutoDetectedFileKind;
  detectionReason: string;
  assetsImported: number;
  endpointsImported: number;
  findingsImported: number;
  rejectedOutOfScope: number;
  jsAnalysis: JsBundleAnalysisResult | null;
  workflowTasksCompleted: number;
  priorities: AttackSurfacePriorities;
  summary: string;
}

// ==========================================
// PLATFORM SYNC AGENT (HACKERONE / BUGCROWD)
// ==========================================
export type BountyPlatformId = 'hackerone' | 'bugcrowd';

export interface PlatformCatalogItem {
  platform: BountyPlatformId;
  handle: string;
  name: string;
  url: string;
  website: string;
  offersBounties: boolean;
  maxPayout: number | null;
  safeHarbor: string;
  submissionState: string;
  inScopeCount: number;
  outOfScopeCount: number;
  sampleTargets: string[];
}

export interface PlatformSearchResponse {
  items: PlatformCatalogItem[];
  totalCatalogPrograms: number;
  hackeroneCount: number;
  bugcrowdCount: number;
  cachedAt: string;
}

export interface PlatformImportRequest {
  mode: 'live' | 'export';
  platform: BountyPlatformId;
  handleOrUrl?: string;
  programNameOverride?: string;
  rawExportContent?: string;
  exportFileName?: string;
  existingProgramId?: string;
  authorizeImmediately?: boolean;
}

export interface PlatformImportResult {
  platform: BountyPlatformId;
  sourceUsed: string;
  program: Program;
  createdNewProgram: boolean;
  allowRulesAdded: number;
  excludeRulesAdded: number;
  skippedDuplicates: number;
  nonNetworkAssetsDocumented: string[];
  ambiguityFlagsCount: number;
  agentTaskId: string;
  summary: string;
}

// ==========================================
// PRO WORKBENCH: SURFACE DIFF, OWASP CHECKLISTS,
// GRAPHQL ANALYZER, BOUNTY TRACKER, SEARCH & BACKUP
// ==========================================
export type ReportTemplateType = 'STANDARD' | 'HACKERONE' | 'BUGCROWD';

export interface SurfaceSnapshotSummary {
  id: string;
  programId: string;
  label: string;
  scopeCount: number;
  assetCount: number;
  endpointCount: number;
  createdAt: string;
}

export interface SurfaceDiffResult {
  programId: string;
  baselineSnapshot: SurfaceSnapshotSummary | null;
  currentCounts: { scopeCount: number; assetCount: number; endpointCount: number };
  addedScopeRules: string[];
  removedScopeRules: string[];
  addedAssets: string[];
  removedAssets: string[];
  addedEndpoints: string[];
  removedEndpoints: string[];
  totalAdded: number;
  totalRemoved: number;
  summary: string;
}

export type ChecklistStatus = 'TODO' | 'PASSED' | 'FLAGGED' | 'NA';

export interface EndpointChecklistItem {
  checkKey: string;
  category: string;
  owaspRef: string;
  title: string;
  guidance: string;
  status: ChecklistStatus;
  notes: string;
  updatedAt: string | null;
}

export interface EndpointChecklistResponse {
  endpointId: string;
  endpointUrl: string;
  httpMethod: string;
  completedCount: number;
  flaggedCount: number;
  totalCount: number;
  items: EndpointChecklistItem[];
}

export type BountySubmissionStatus =
  | 'DRAFT'
  | 'SUBMITTED'
  | 'TRIAGED'
  | 'NEEDS_MORE_INFO'
  | 'RESOLVED'
  | 'DUPLICATE'
  | 'INFORMATIVE'
  | 'NA';

export interface BountySubmissionRecord {
  id: string;
  programId: string;
  programName?: string;
  findingId: string | null;
  reportId: string | null;
  platform: string;
  externalRef: string;
  title: string;
  vrtCategory: string;
  severity: FindingSeverity;
  status: BountySubmissionStatus;
  bountyUsd: number;
  notes: string;
  submittedAt: string;
  updatedAt: string;
}

export interface BountySubmissionStats {
  totalSubmissions: number;
  triagedOrResolved: number;
  resolvedCount: number;
  duplicateOrInformative: number;
  acceptanceRatePct: number;
  totalBountyUsd: number;
}

export interface GraphqlOperationSummary {
  kind: 'QUERY' | 'MUTATION' | 'SUBSCRIPTION';
  name: string;
  args: Array<{ name: string; type: string; isObjectRef: boolean }>;
  returnType: string;
  riskFlags: string[];
  riskSeverity: FindingSeverity;
  safeCheckHint: string;
}

export interface GraphqlAnalysisResult {
  formatDetected: 'INTROSPECTION_JSON' | 'SDL';
  typeCount: number;
  queryCount: number;
  mutationCount: number;
  subscriptionCount: number;
  operations: GraphqlOperationSummary[];
  sensitiveTypeFields: Array<{ typeName: string; fieldName: string; category: string }>;
  circularNestingPaths: string[];
  highRiskLeads: Array<{
    title: string;
    category: string;
    severity: FindingSeverity;
    cweId: string;
    operationName: string;
    reason: string;
    safeVerification: string;
  }>;
  summary: string;
}

export interface GlobalSearchResultItem {
  kind: 'PROGRAM' | 'SCOPE_RULE' | 'ASSET' | 'ENDPOINT' | 'FINDING' | 'NOTE' | 'SUBMISSION';
  id: string;
  programId: string;
  programName: string;
  title: string;
  subtitle: string;
  targetSection:
    | 'programs'
    | 'scope'
    | 'assets'
    | 'endpoints'
    | 'vulnerabilities'
    | 'evidence'
    | 'reports';
}

export interface GlobalSearchResponse {
  query: string;
  totalMatches: number;
  results: GlobalSearchResultItem[];
}

export interface WorkspaceBackupPayload {
  version: 'bountyai-backup-v1';
  exportedAt: string;
  sha256: string;
  counts: {
    programs: number;
    scopeRules: number;
    assets: number;
    endpoints: number;
    findings: number;
    notes: number;
    submissions: number;
  };
  data: {
    programs: Record<string, unknown>[];
    scopeRules: Record<string, unknown>[];
    programPolicies: Record<string, unknown>[];
    assets: Record<string, unknown>[];
    endpoints: Record<string, unknown>[];
    findings: Record<string, unknown>[];
    researchNotes: Record<string, unknown>[];
    bountySubmissions: Record<string, unknown>[];
  };
}

export interface WorkspaceRestoreResult {
  programsRestored: number;
  scopeRulesRestored: number;
  assetsRestored: number;
  endpointsRestored: number;
  findingsRestored: number;
  notesRestored: number;
  submissionsRestored: number;
  skippedExisting: number;
  summary: string;
}



