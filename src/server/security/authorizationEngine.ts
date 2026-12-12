import net from 'node:net';
import type {
  AuthorizationCheckRequest,
  AuthorizationDecision,
  AuthorizationHopEvaluation,
  Program,
  ScopeRule,
} from '../../shared/types.ts';
import type { ApprovalRepository } from '../db/repositories/approvalRepository.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { ProgramRepository } from '../db/repositories/programRepository.ts';
import { classifyRestrictedIp, ipMatchesCidr, isRestrictedHostname } from './ipUtils.ts';
import { matchesUrlPrefix, matchesWildcardDomain } from './scopeParser.ts';
import { redactSensitiveText } from './redaction.ts';

interface ParsedTarget {
  raw: string;
  url: URL | null;
  host: string;
  scheme: string | null;
  port: number | null;
  isIpLiteral: boolean;
}

const ALLOWED_SCHEMES = new Set(['http:', 'https:']);

function parseTarget(rawTarget: string): { parsed?: ParsedTarget; error?: { code: string; message: string } } {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    return { error: { code: 'EMPTY_TARGET', message: 'Target cannot be empty.' } };
  }

  // Reject explicit non-HTTP schemes (javascript:, file:, data:, gopher:, ftp:, etc.)
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (schemeMatch) {
    const scheme = `${schemeMatch[1].toLowerCase()}:`;
    if (!ALLOWED_SCHEMES.has(scheme)) {
      return {
        error: {
          code: 'UNSUPPORTED_SCHEME',
          message: `Scheme "${scheme}" is blocked. Only http: and https: targets are permitted.`,
        },
      };
    }

    try {
      const url = new URL(trimmed);
      if (url.username || url.password) {
        return {
          error: {
            code: 'EMBEDDED_CREDENTIALS_BLOCKED',
            message: 'URLs containing embedded user:password@ credentials are rejected.',
          },
        };
      }
      const host = url.hostname.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
      if (!host) {
        return { error: { code: 'INVALID_TARGET_HOST', message: 'Target URL is missing a valid hostname.' } };
      }
      const port = url.port ? Number(url.port) : scheme === 'https:' ? 443 : 80;
      return {
        parsed: {
          raw: trimmed,
          url,
          host,
          scheme,
          port,
          isIpLiteral: net.isIP(host) !== 0,
        },
      };
    } catch {
      return { error: { code: 'MALFORMED_URL', message: `Malformed target URL: "${trimmed}".` } };
    }
  }

  // Bare hostname or IP literal (no scheme)
  if (/\s/.test(trimmed) || trimmed.includes('@')) {
    return {
      error: {
        code: 'INVALID_TARGET_SYNTAX',
        message: 'Bare target must be a valid hostname or IP address without whitespace or credentials.',
      },
    };
  }

  try {
    const synthetic = new URL(`https://${trimmed}`);
    if (synthetic.username || synthetic.password) {
      return {
        error: {
          code: 'EMBEDDED_CREDENTIALS_BLOCKED',
          message: 'Targets containing embedded credentials are rejected.',
        },
      };
    }
    const host = synthetic.hostname.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
    if (!host) {
      return { error: { code: 'INVALID_TARGET_HOST', message: 'Target hostname is empty.' } };
    }
    return {
      parsed: {
        raw: trimmed,
        url: null,
        host,
        scheme: null,
        port: synthetic.port ? Number(synthetic.port) : null,
        isIpLiteral: net.isIP(host) !== 0,
      },
    };
  } catch {
    return { error: { code: 'MALFORMED_TARGET', message: `Could not parse target "${trimmed}".` } };
  }
}

function matchesRule(target: ParsedTarget, resolvedIps: string[], rule: ScopeRule): boolean {
  if (!rule.isActive) return false;

  switch (rule.ruleType) {
    case 'DOMAIN':
    case 'API_HOST':
      return target.host === rule.normalizedPattern;

    case 'WILDCARD_DOMAIN':
      return matchesWildcardDomain(target.host, rule.normalizedPattern);

    case 'URL_PREFIX': {
      if (target.url) {
        return matchesUrlPrefix(target.url, rule.normalizedPattern);
      }
      // If a bare hostname was checked against a root-path URL prefix, do not silently promote scheme
      return false;
    }

    case 'IP_CIDR': {
      if (target.isIpLiteral && ipMatchesCidr(target.host, rule.normalizedPattern)) {
        return true;
      }
      return resolvedIps.some((ip) => ipMatchesCidr(ip, rule.normalizedPattern));
    }
  }
}

/**
 * Deterministic, non-AI Authorization Engine.
 * Enforces explicit authorization records, strict wildcard DNS boundaries,
 * exclusion precedence, SSRF/private/metadata IP guards, redirect chain checks,
 * per-program rate limits, request budgets, and human approval gates.
 */
export class AuthorizationEngine {
  private readonly programRepo: ProgramRepository;
  private readonly approvalRepo: ApprovalRepository;
  private readonly auditRepo: AuditRepository;
  // Sliding 60-second request timestamp windows per programId
  private readonly rateWindowByProgram = new Map<string, number[]>();

  constructor(
    programRepo: ProgramRepository,
    approvalRepo: ApprovalRepository,
    auditRepo: AuditRepository,
  ) {
    this.programRepo = programRepo;
    this.approvalRepo = approvalRepo;
    this.auditRepo = auditRepo;
  }

  public resetRateLimiter(programId?: string): void {
    if (programId) {
      this.rateWindowByProgram.delete(programId);
    } else {
      this.rateWindowByProgram.clear();
    }
  }

  private checkAndRecordRateLimit(program: Program, consume: boolean): { allowed: boolean; remaining: number } {
    const now = Date.now();
    const cutoff = now - 60_000;
    const existing = (this.rateWindowByProgram.get(program.id) ?? []).filter((ts) => ts > cutoff);

    if (existing.length >= program.rateLimitPerMinute) {
      this.rateWindowByProgram.set(program.id, existing);
      return { allowed: false, remaining: 0 };
    }

    if (consume) {
      existing.push(now);
      this.rateWindowByProgram.set(program.id, existing);
    }
    return {
      allowed: true,
      remaining: Math.max(0, program.rateLimitPerMinute - existing.length),
    };
  }

  private evaluateSingleHop(
    rawTarget: string,
    program: Program,
    rules: ScopeRule[],
    resolvedIps: string[],
  ): { hop: AuthorizationHopEvaluation; matchedRule: ScopeRule | null } {
    const parsedResult = parseTarget(rawTarget);
    if (parsedResult.error || !parsedResult.parsed) {
      return {
        matchedRule: null,
        hop: {
          target: redactSensitiveText(rawTarget),
          normalizedHost: null,
          scheme: null,
          port: null,
          verdict: 'DENIED',
          reasonCode: parsedResult.error?.code ?? 'INVALID_TARGET',
          reason: parsedResult.error?.message ?? 'Invalid target.',
          matchedRuleId: null,
          matchedRulePattern: null,
          ssrfBlocked: false,
        },
      };
    }

    const target = parsedResult.parsed;

    // 1. SSRF / Private / Loopback / Cloud Metadata Guard on Hostname
    const hostGuard = isRestrictedHostname(target.host);
    if (hostGuard.restricted) {
      const allowedViaLocalLab = program.allowLocalLab && hostGuard.isLoopback;
      if (!allowedViaLocalLab) {
        return {
          matchedRule: null,
          hop: {
            target: redactSensitiveText(rawTarget),
            normalizedHost: target.host,
            scheme: target.scheme,
            port: target.port,
            verdict: 'DENIED',
            reasonCode: 'SSRF_PRIVATE_OR_METADATA_BLOCKED',
            reason: `Blocked by SSRF/network safety layer: ${hostGuard.reason}.`,
            matchedRuleId: null,
            matchedRulePattern: null,
            ssrfBlocked: true,
          },
        };
      }
    }

    // 2. DNS Rebinding / Resolved IP Guard
    for (const ip of resolvedIps) {
      const ipGuard = classifyRestrictedIp(ip);
      if (ipGuard.restricted) {
        const allowedViaLocalLab = program.allowLocalLab && ipGuard.isLoopback;
        if (!allowedViaLocalLab) {
          return {
            matchedRule: null,
            hop: {
              target: redactSensitiveText(rawTarget),
              normalizedHost: target.host,
              scheme: target.scheme,
              port: target.port,
              verdict: 'DENIED',
              reasonCode: 'DNS_REBINDING_RESTRICTED_IP_BLOCKED',
              reason: `Resolved IP blocked by DNS/SSRF guard: ${ipGuard.reason}.`,
              matchedRuleId: null,
              matchedRulePattern: null,
              ssrfBlocked: true,
            },
          };
        }
      }
    }

    const activeRules = rules.filter((r) => r.isActive);
    const excludeRules = activeRules.filter((r) => r.action === 'EXCLUDE');
    const allowRules = activeRules.filter((r) => r.action === 'ALLOW');

    // 3. Explicit Exclusion Precedence (EXCLUDE always overrides ALLOW)
    for (const rule of excludeRules) {
      if (matchesRule(target, resolvedIps, rule)) {
        return {
          matchedRule: rule,
          hop: {
            target: redactSensitiveText(rawTarget),
            normalizedHost: target.host,
            scheme: target.scheme,
            port: target.port,
            verdict: 'DENIED',
            reasonCode: 'MATCHED_EXCLUSION_RULE',
            reason: `Explicitly excluded by ${rule.ruleType} rule "${rule.pattern}".`,
            matchedRuleId: rule.id,
            matchedRulePattern: rule.pattern,
            ssrfBlocked: false,
          },
        };
      }
    }

    // 4. Explicit Allowlist Matching (most specific first: URL_PREFIX -> DOMAIN/API_HOST -> WILDCARD -> IP_CIDR)
    const specificityRank: Record<ScopeRule['ruleType'], number> = {
      URL_PREFIX: 1,
      DOMAIN: 2,
      API_HOST: 2,
      WILDCARD_DOMAIN: 3,
      IP_CIDR: 4,
    };
    const sortedAllowRules = [...allowRules].sort(
      (a, b) => specificityRank[a.ruleType] - specificityRank[b.ruleType],
    );

    for (const rule of sortedAllowRules) {
      if (matchesRule(target, resolvedIps, rule)) {
        // Check if a pending human approval gate exists for this rule or host
        const pendingApproval = this.approvalRepo.hasPendingApprovalForTarget(program.id, [
          rule.id,
          rule.normalizedPattern,
          target.host,
        ]);
        if (pendingApproval) {
          return {
            matchedRule: rule,
            hop: {
              target: redactSensitiveText(rawTarget),
              normalizedHost: target.host,
              scheme: target.scheme,
              port: target.port,
              verdict: 'REQUIRES_HUMAN_APPROVAL',
              reasonCode: 'PENDING_HUMAN_APPROVAL',
              reason: `Matched rule "${rule.pattern}" is gated by pending approval "${pendingApproval.title}" (${pendingApproval.id}).`,
              matchedRuleId: rule.id,
              matchedRulePattern: rule.pattern,
              ssrfBlocked: false,
            },
          };
        }

        return {
          matchedRule: rule,
          hop: {
            target: redactSensitiveText(rawTarget),
            normalizedHost: target.host,
            scheme: target.scheme,
            port: target.port,
            verdict: 'ALLOWED',
            reasonCode: 'MATCHED_ALLOW_RULE',
            reason: `Authorized by ${rule.ruleType} allow rule "${rule.pattern}".`,
            matchedRuleId: rule.id,
            matchedRulePattern: rule.pattern,
            ssrfBlocked: false,
          },
        };
      }
    }

    // 5. Deny by Default
    return {
      matchedRule: null,
      hop: {
        target: redactSensitiveText(rawTarget),
        normalizedHost: target.host,
        scheme: target.scheme,
        port: target.port,
        verdict: 'DENIED',
        reasonCode: 'OUT_OF_SCOPE_DENY_DEFAULT',
        reason: `Target "${target.host}" did not match any active allow rule (deny-by-default).`,
        matchedRuleId: null,
        matchedRulePattern: null,
        ssrfBlocked: false,
      },
    };
  }

  public evaluate(request: AuthorizationCheckRequest): AuthorizationDecision {
    const checkedAt = new Date().toISOString();
    const actorId = request.actorId ?? 'usr_lead_01';
    const safeTarget = redactSensitiveText(request.target);
    const program = this.programRepo.getById(request.programId);

    if (!program) {
      const audit = this.auditRepo.log({
        programId: null,
        actorId,
        action: 'AUTH_CHECK',
        resourceType: 'TARGET',
        resourceId: safeTarget,
        outcome: 'DENIED',
        details: { reasonCode: 'PROGRAM_NOT_FOUND', requestedProgramId: request.programId },
      });

      return {
        verdict: 'DENIED',
        allowed: false,
        reasonCode: 'PROGRAM_NOT_FOUND',
        reason: `Program "${request.programId}" does not exist.`,
        programId: request.programId,
        programName: 'Unknown Program',
        normalizedTarget: safeTarget,
        matchedRule: null,
        hopEvaluations: [],
        rateLimitRemaining: 0,
        requestBudgetRemaining: 0,
        ambiguityWarnings: [],
        checkedAt,
        auditLogId: audit.id,
      };
    }

    const ambiguityWarnings = (program.latestPolicy?.ambiguityFlags ?? [])
      .filter((f) => !f.resolved)
      .map((f) => `[${f.severity}] ${f.excerpt}`);

    // Gate 1: Program Authorization Status
    if (program.authorizationStatus !== 'AUTHORIZED') {
      const audit = this.auditRepo.log({
        programId: program.id,
        actorId,
        action: 'AUTH_CHECK',
        resourceType: 'TARGET',
        resourceId: safeTarget,
        outcome: 'DENIED',
        details: {
          reasonCode: 'PROGRAM_NOT_AUTHORIZED',
          authorizationStatus: program.authorizationStatus,
        },
      });

      return {
        verdict: 'DENIED',
        allowed: false,
        reasonCode: 'PROGRAM_NOT_AUTHORIZED',
        reason: `Program "${program.name}" has status ${program.authorizationStatus}. Only AUTHORIZED programs permit target operations.`,
        programId: program.id,
        programName: program.name,
        normalizedTarget: safeTarget,
        matchedRule: null,
        hopEvaluations: [],
        rateLimitRemaining: program.rateLimitPerMinute,
        requestBudgetRemaining: Math.max(0, program.requestBudget - program.requestsConsumed),
        ambiguityWarnings,
        checkedAt,
        auditLogId: audit.id,
      };
    }

    // Gate 2: Per-Program Request Budget
    const remainingBudget = Math.max(0, program.requestBudget - program.requestsConsumed);
    if (remainingBudget <= 0) {
      const audit = this.auditRepo.log({
        programId: program.id,
        actorId,
        action: 'AUTH_CHECK',
        resourceType: 'TARGET',
        resourceId: safeTarget,
        outcome: 'DENIED',
        details: {
          reasonCode: 'REQUEST_BUDGET_EXHAUSTED',
          budget: program.requestBudget,
          consumed: program.requestsConsumed,
        },
      });

      return {
        verdict: 'DENIED',
        allowed: false,
        reasonCode: 'REQUEST_BUDGET_EXHAUSTED',
        reason: `Program "${program.name}" has exhausted its request budget (${program.requestsConsumed}/${program.requestBudget}).`,
        programId: program.id,
        programName: program.name,
        normalizedTarget: safeTarget,
        matchedRule: null,
        hopEvaluations: [],
        rateLimitRemaining: 0,
        requestBudgetRemaining: 0,
        ambiguityWarnings,
        checkedAt,
        auditLogId: audit.id,
      };
    }

    // Gate 3: Per-Program Sliding Rate Limit
    const rateCheck = this.checkAndRecordRateLimit(program, Boolean(request.consumeBudget));
    if (!rateCheck.allowed) {
      const audit = this.auditRepo.log({
        programId: program.id,
        actorId,
        action: 'AUTH_CHECK',
        resourceType: 'TARGET',
        resourceId: safeTarget,
        outcome: 'DENIED',
        details: {
          reasonCode: 'RATE_LIMIT_EXCEEDED',
          rateLimitPerMinute: program.rateLimitPerMinute,
        },
      });

      return {
        verdict: 'DENIED',
        allowed: false,
        reasonCode: 'RATE_LIMIT_EXCEEDED',
        reason: `Rate limit exceeded for "${program.name}" (${program.rateLimitPerMinute} req/min).`,
        programId: program.id,
        programName: program.name,
        normalizedTarget: safeTarget,
        matchedRule: null,
        hopEvaluations: [],
        rateLimitRemaining: 0,
        requestBudgetRemaining: remainingBudget,
        ambiguityWarnings,
        checkedAt,
        auditLogId: audit.id,
      };
    }

    // Gate 4: Evaluate Primary Target + Full Redirect Chain
    const rules = program.scopeRules ?? [];
    const hopsToEvaluate = [request.target, ...(request.redirectChain ?? [])];
    const hopEvaluations: AuthorizationHopEvaluation[] = [];
    let primaryMatchedRule: ScopeRule | null = null;
    let finalVerdict: AuthorizationDecision['verdict'] = 'ALLOWED';
    let finalReasonCode = 'MATCHED_ALLOW_RULE';
    let finalReason = 'All targets and redirect hops passed authorization checks.';

    for (let i = 0; i < hopsToEvaluate.length; i++) {
      const hopTarget = hopsToEvaluate[i];
      // Only attach supplied resolvedIps to primary hop (index 0)
      const hopIps = i === 0 ? request.resolvedIps ?? [] : [];
      const { hop, matchedRule } = this.evaluateSingleHop(hopTarget, program, rules, hopIps);
      hopEvaluations.push(hop);

      if (i === 0) {
        primaryMatchedRule = matchedRule;
      }

      if (hop.verdict === 'DENIED') {
        finalVerdict = 'DENIED';
        finalReasonCode = i === 0 ? hop.reasonCode : 'REDIRECT_TARGET_DENIED';
        finalReason =
          i === 0
            ? hop.reason
            : `Redirect hop #${i} (${hop.target}) failed authorization: ${hop.reason}`;
        break;
      }

      if (hop.verdict === 'REQUIRES_HUMAN_APPROVAL') {
        finalVerdict = 'REQUIRES_HUMAN_APPROVAL';
        finalReasonCode = hop.reasonCode;
        finalReason =
          i === 0
            ? hop.reason
            : `Redirect hop #${i} (${hop.target}) requires human approval: ${hop.reason}`;
      }
    }

    let updatedBudgetRemaining = remainingBudget;
    if (finalVerdict === 'ALLOWED' && request.consumeBudget) {
      this.programRepo.incrementRequestsConsumed(program.id, 1);
      updatedBudgetRemaining = Math.max(0, remainingBudget - 1);
    }

    const audit = this.auditRepo.log({
      programId: program.id,
      actorId,
      action: 'AUTH_CHECK',
      resourceType: 'TARGET',
      resourceId: safeTarget,
      outcome: finalVerdict,
      details: {
        method: request.method ?? 'GET',
        reasonCode: finalReasonCode,
        matchedRulePattern: primaryMatchedRule?.pattern ?? null,
        hopsChecked: hopEvaluations.length,
        consumeBudget: Boolean(request.consumeBudget),
      },
    });

    return {
      verdict: finalVerdict,
      allowed: finalVerdict === 'ALLOWED',
      reasonCode: finalReasonCode,
      reason: finalReason,
      programId: program.id,
      programName: program.name,
      normalizedTarget: hopEvaluations[0]?.normalizedHost ?? safeTarget,
      matchedRule: primaryMatchedRule,
      hopEvaluations,
      rateLimitRemaining: rateCheck.remaining,
      requestBudgetRemaining: updatedBudgetRemaining,
      ambiguityWarnings,
      checkedAt,
      auditLogId: audit.id,
    };
  }
}
