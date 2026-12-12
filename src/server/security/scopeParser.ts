import crypto from 'node:crypto';
import net from 'node:net';
import type {
  ParsedScopeCandidate,
  PolicyAmbiguityFlag,
  PolicyParseResult,
  ScopeRuleAction,
  ScopeRuleType,
} from '../../shared/types.ts';
import { parseCidr } from './ipUtils.ts';

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function normalizeDomain(raw: string): string | null {
  const cleaned = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!cleaned || cleaned.length > 253) return null;
  if (cleaned.includes('*') || cleaned.includes('/') || cleaned.includes(':') || /\s/.test(cleaned)) {
    return null;
  }
  if (cleaned === 'localhost') return 'localhost';

  const labels = cleaned.split('.');
  if (labels.length < 2) return null;
  if (labels.some((label) => !DNS_LABEL_RE.test(label))) return null;
  // Reject all-numeric TLD (prevents confusing IPv4 with domain)
  if (/^\d+$/.test(labels[labels.length - 1])) return null;
  return cleaned;
}

export function normalizeWildcardDomain(raw: string): string | null {
  const cleaned = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!cleaned.startsWith('*.')) return null;
  const base = cleaned.slice(2);
  // Prevent overly broad wildcards like *.com or *.*.example.com
  if (base.includes('*')) return null;
  const normalizedBase = normalizeDomain(base);
  if (!normalizedBase || normalizedBase === 'localhost') return null;
  const baseLabels = normalizedBase.split('.');
  if (baseLabels.length < 2) return null;
  return `*.${normalizedBase}`;
}

export function normalizeUrlPrefix(raw: string): string | null {
  const trimmed = raw.trim();
  if (!/^https?:\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    if (!parsed.hostname) return null;
    const protocol = parsed.protocol.toLowerCase();
    const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
    const defaultPort = protocol === 'https:' ? '443' : '80';
    const portPart = parsed.port && parsed.port !== defaultPort ? `:${parsed.port}` : '';
    const pathname = parsed.pathname || '/';
    return `${protocol}//${host}${portPart}${pathname}`;
  } catch {
    return null;
  }
}

export function normalizeScopePattern(ruleType: ScopeRuleType, rawPattern: string): string {
  const trimmed = rawPattern.trim();
  if (!trimmed) {
    throw new Error('Scope pattern cannot be empty.');
  }

  switch (ruleType) {
    case 'DOMAIN':
    case 'API_HOST': {
      const domain = normalizeDomain(trimmed);
      if (!domain) {
        throw new Error(`Invalid ${ruleType} pattern: "${rawPattern}". Expected a valid hostname such as api.example.com.`);
      }
      return domain;
    }
    case 'WILDCARD_DOMAIN': {
      const wildcard = normalizeWildcardDomain(trimmed);
      if (!wildcard) {
        throw new Error(
          `Invalid WILDCARD_DOMAIN pattern: "${rawPattern}". Expected format "*.domain.tld" with at least two base labels.`,
        );
      }
      return wildcard;
    }
    case 'URL_PREFIX': {
      const url = normalizeUrlPrefix(trimmed);
      if (!url) {
        throw new Error(
          `Invalid URL_PREFIX pattern: "${rawPattern}". Expected an http:// or https:// URL without embedded credentials.`,
        );
      }
      return url;
    }
    case 'IP_CIDR': {
      const cidr = parseCidr(trimmed);
      if (!cidr) {
        throw new Error(`Invalid IP_CIDR pattern: "${rawPattern}". Expected a valid IPv4/IPv6 address or CIDR block.`);
      }
      return cidr.normalized;
    }
  }
}

/**
 * Strict DNS label-boundary wildcard matcher.
 * "*.example.com" matches "api.example.com" and "a.b.example.com",
 * and NEVER matches "example.com", "notexample.com", or "example.com.evil.test".
 */
export function matchesWildcardDomain(host: string, normalizedWildcard: string): boolean {
  const cleanHost = host.trim().toLowerCase().replace(/\.$/, '');
  if (!normalizedWildcard.startsWith('*.')) return false;
  const baseDomain = normalizedWildcard.slice(2);
  const suffix = `.${baseDomain}`;
  if (!cleanHost.endsWith(suffix)) return false;

  const subdomainPrefix = cleanHost.slice(0, cleanHost.length - suffix.length);
  if (!subdomainPrefix || subdomainPrefix.startsWith('.') || subdomainPrefix.endsWith('.')) {
    return false;
  }

  const labels = subdomainPrefix.split('.');
  return labels.every((label) => DNS_LABEL_RE.test(label));
}

/**
 * Strict path-boundary URL prefix matcher.
 * "https://api.example.com/v2" matches "https://api.example.com/v2" and "https://api.example.com/v2/users",
 * and does NOT match "https://api.example.com/v20/users".
 */
export function matchesUrlPrefix(targetUrl: URL, normalizedPrefix: string): boolean {
  let prefixUrl: URL;
  try {
    prefixUrl = new URL(normalizedPrefix);
  } catch {
    return false;
  }

  if (targetUrl.protocol.toLowerCase() !== prefixUrl.protocol.toLowerCase()) return false;
  if (
    targetUrl.hostname.toLowerCase().replace(/\.$/, '') !==
    prefixUrl.hostname.toLowerCase().replace(/\.$/, '')
  ) {
    return false;
  }

  const targetPort =
    targetUrl.port || (targetUrl.protocol.toLowerCase() === 'https:' ? '443' : '80');
  const prefixPort =
    prefixUrl.port || (prefixUrl.protocol.toLowerCase() === 'https:' ? '443' : '80');
  if (targetPort !== prefixPort) return false;

  const targetPath = targetUrl.pathname || '/';
  const prefixPath = prefixUrl.pathname || '/';

  if (prefixPath === '/') return true;

  if (prefixPath.endsWith('/')) {
    return targetPath.startsWith(prefixPath) || `${targetPath}/` === prefixPath;
  }

  return targetPath === prefixPath || targetPath.startsWith(`${prefixPath}/`);
}

interface AmbiguityPattern {
  regex: RegExp;
  reason: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH';
}

const AMBIGUITY_PATTERNS: AmbiguityPattern[] = [
  {
    regex: /\b(?:case[- ]by[- ]case|prior (?:written )?(?:notice|approval|permission)|contact us before)\b/i,
    reason: 'Conditional authorization wording requires explicit human confirmation before testing.',
    severity: 'HIGH',
  },
  {
    regex: /\b(?:may be tested|might be in scope|at our discretion|subject to review)\b/i,
    reason: 'Discretionary scope language is ambiguous and cannot be auto-authorized.',
    severity: 'HIGH',
  },
  {
    regex: /\b(?:third[- ]party|partner(?:-hosted)?|external integrations?|acquired companies)\b/i,
    reason: 'Mentions third-party or partner assets that typically require separate written authorization.',
    severity: 'HIGH',
  },
  {
    regex: /\b(?:and related (?:domains|assets|services)|including but not limited to|etc\.?)\b/i,
    reason: 'Open-ended asset phrasing ("related domains" / "etc.") lacks explicit allowlist boundaries.',
    severity: 'MEDIUM',
  },
  {
    regex: /\b(?:generally|usually|reasonable rate|avoid excessive traffic)\b/i,
    reason: 'Imprecise operational limit should be translated into concrete rate limits and request budgets.',
    severity: 'LOW',
  },
];

const RESTRICTION_PATTERNS = [
  /\b(?:do not|must not|prohibited|forbidden|never perform|no automated|no brute[- ]?force|denial of service|dos\b|ddos|social engineering|phishing|physical|rate limit|requests? per (?:second|minute|hour)|max(?:imum)?\s+\d+\s+req)/i,
];

function classifyTokenAsRule(token: string): { ruleType: ScopeRuleType; normalized: string } | null {
  const cleaned = token
    .replace(/^[([{"'`]+/, '')
    .replace(/[;,.)\]}"'`]+$/, '')
    .trim();
  if (!cleaned) return null;

  if (/^https?:\/\//i.test(cleaned)) {
    const url = normalizeUrlPrefix(cleaned);
    if (url) return { ruleType: 'URL_PREFIX', normalized: url };
    return null;
  }

  if (cleaned.startsWith('*.')) {
    const wc = normalizeWildcardDomain(cleaned);
    if (wc) return { ruleType: 'WILDCARD_DOMAIN', normalized: wc };
    return null;
  }

  if (cleaned.includes('/') || net.isIP(cleaned) !== 0) {
    const cidr = parseCidr(cleaned);
    if (cidr) return { ruleType: 'IP_CIDR', normalized: cidr.normalized };
  }

  const domain = normalizeDomain(cleaned);
  if (domain && domain.includes('.')) {
    const ruleType: ScopeRuleType =
      domain.startsWith('api.') || domain.includes('.api.') ? 'API_HOST' : 'DOMAIN';
    return { ruleType, normalized: domain };
  }

  return null;
}

/**
 * Deterministically parses a raw bug bounty policy document into candidate allow/exclude rules,
 * extracted testing restrictions, and flagged ambiguous policy statements for human review.
 */
export function parsePolicyText(rawText: string): PolicyParseResult {
  const lines = rawText.split(/\r?\n/);
  const candidates: ParsedScopeCandidate[] = [];
  const testingRestrictions: string[] = [];
  const ambiguityFlags: PolicyAmbiguityFlag[] = [];
  const unparsedLines: string[] = [];
  const seenCandidates = new Set<string>();
  const seenRestrictions = new Set<string>();
  const seenAmbiguities = new Set<string>();

  let currentSection: 'ALLOW' | 'EXCLUDE' | 'RESTRICTIONS' = 'ALLOW';

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    // Detect section headings
    if (/^(?:#+\s*)?(?:out[- ]of[- ]scope|exclusions?|excluded assets?|not in scope)/i.test(line)) {
      currentSection = 'EXCLUDE';
      continue;
    }
    if (/^(?:#+\s*)?(?:in[- ]scope|authorized scope|permitted domains?|eligible assets?|target scope)/i.test(line)) {
      currentSection = 'ALLOW';
      continue;
    }
    if (/^(?:#+\s*)?(?:testing restrictions?|rules of engagement|prohibited actions?|safe harbor|rate limits?)/i.test(line)) {
      currentSection = 'RESTRICTIONS';
      continue;
    }

    const bodyLine = line.replace(/^(?:[-*•]|\d+[.)])\s+/, '').trim();

    // Check for ambiguous policy language on every line
    for (const pattern of AMBIGUITY_PATTERNS) {
      if (pattern.regex.test(bodyLine)) {
        const key = `${bodyLine}|${pattern.reason}`;
        if (!seenAmbiguities.has(key)) {
          seenAmbiguities.add(key);
          ambiguityFlags.push({
            id: `amb_${crypto.randomBytes(4).toString('hex')}`,
            excerpt: bodyLine,
            reason: pattern.reason,
            severity: pattern.severity,
            resolved: false,
          });
        }
      }
    }

    // Check for restriction statements
    const isRestrictionLine =
      currentSection === 'RESTRICTIONS' || RESTRICTION_PATTERNS.some((re) => re.test(bodyLine));
    if (isRestrictionLine) {
      if (bodyLine && !seenRestrictions.has(bodyLine)) {
        seenRestrictions.add(bodyLine);
        testingRestrictions.push(bodyLine);
      }
    }

    // Determine inline action override if the line explicitly says exclude / out-of-scope
    let lineAction: ScopeRuleAction = currentSection === 'EXCLUDE' ? 'EXCLUDE' : 'ALLOW';
    if (/\b(?:exclude|excluded|out[- ]of[- ]scope|do not test)\b/i.test(bodyLine)) {
      lineAction = 'EXCLUDE';
    }

    // Extract asset tokens from the bullet-stripped line
    const tokens = bodyLine.split(/\s+/);
    let extractedFromLine = false;
    for (const token of tokens) {
      const classified = classifyTokenAsRule(token);
      if (!classified) continue;

      const dedupeKey = `${lineAction}|${classified.ruleType}|${classified.normalized}`;
      if (!seenCandidates.has(dedupeKey)) {
        seenCandidates.add(dedupeKey);
        candidates.push({
          action: lineAction,
          ruleType: classified.ruleType,
          pattern: classified.normalized,
          normalizedPattern: classified.normalized,
          sourceLine: line,
          notes: `Extracted from policy (${lineAction === 'EXCLUDE' ? 'out-of-scope' : 'in-scope'})`,
        });
      }
      extractedFromLine = true;
    }

    if (!extractedFromLine && !isRestrictionLine && !line.endsWith(':')) {
      unparsedLines.push(line);
    }
  }

  return {
    candidates,
    testingRestrictions,
    ambiguityFlags,
    unparsedLines,
  };
}
