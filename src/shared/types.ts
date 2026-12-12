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
  checkHistoryByDay: Array<{
    day: string;
    allowed: number;
    denied: number;
    approvalRequired: number;
  }>;
}
