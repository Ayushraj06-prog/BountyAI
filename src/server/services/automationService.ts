import dns from 'node:dns/promises';
import net from 'node:net';
import type {
  AutoDetectedFileKind,
  AutoTriageRequest,
  AutoTriageResult,
  PassiveAuditRequest,
  PassiveLiveAuditResult,
} from '../../shared/types.ts';
import type { AssetIntelligenceAgent } from '../agents/assetIntelligenceAgent.ts';
import type { EndpointIntelligenceAgent } from '../agents/endpointIntelligenceAgent.ts';
import type { VulnerabilityIntelligenceAgent } from '../agents/vulnerabilityIntelligenceAgent.ts';
import {
  analyzeHttpAndJwtSecurity,
  analyzeJavaScriptBundle,
  computeAttackSurfacePriorities,
} from '../analyzers/deepResearchAnalyzers.ts';
import type { AssetRepository } from '../db/repositories/assetRepository.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { EndpointRepository } from '../db/repositories/endpointRepository.ts';
import type { FindingRepository } from '../db/repositories/findingRepository.ts';
import type { ProgramRepository } from '../db/repositories/programRepository.ts';
import type { CentralOrchestrator } from '../orchestrator/centralOrchestrator.ts';
import type { AuthorizationEngine } from '../security/authorizationEngine.ts';
import { redactSensitiveText } from '../security/redaction.ts';

const MAX_RESPONSE_BYTES = 512 * 1024; // 512 KB cap
const FETCH_TIMEOUT_MS = 8000;
const MAX_REDIRECT_HOPS = 3;

export interface SafeHttpResponse {
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
}

export type DnsResolverFn = (hostname: string) => Promise<string[]>;
export type SafeFetcherFn = (url: string) => Promise<SafeHttpResponse>;

async function defaultDnsResolver(hostname: string): Promise<string[]> {
  if (net.isIP(hostname) !== 0) {
    return [hostname];
  }
  const records = await dns.lookup(hostname, { all: true });
  return [...new Set(records.map((r) => r.address))];
}

async function defaultSafeFetcher(url: string): Promise<SafeHttpResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'User-Agent': 'BountyAI-PassiveAudit/1.0 (Authorized Read-Only Check)',
        Accept: 'text/html,application/json,text/plain,*/*;q=0.5',
      },
    });

    const headers: Record<string, string> = {};
    res.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });

    const setCookies =
      typeof (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie === 'function'
        ? (res.headers as unknown as { getSetCookie: () => string[] }).getSetCookie()
        : headers['set-cookie']
          ? [headers['set-cookie']]
          : [];

    let body = '';
    if (res.body) {
      const reader = res.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          const remaining = MAX_RESPONSE_BYTES - total;
          if (remaining <= 0) {
            await reader.cancel();
            break;
          }
          chunks.push(value.byteLength > remaining ? value.subarray(0, remaining) : value);
          total += Math.min(value.byteLength, remaining);
        }
      }
      body = Buffer.concat(chunks).toString('utf8');
    }

    return { status: res.status, headers, setCookies, body };
  } finally {
    clearTimeout(timer);
  }
}

function formatRawHttpFromSafeResponse(resp: SafeHttpResponse): string {
  const lines = [`HTTP/1.1 ${resp.status} OK`];
  for (const [k, v] of Object.entries(resp.headers)) {
    if (k === 'set-cookie') continue;
    lines.push(`${k}: ${v}`);
  }
  for (const cookie of resp.setCookies) {
    lines.push(`set-cookie: ${cookie}`);
  }
  return `${lines.join('\n')}\n\n${resp.body}`;
}

function extractInlineScriptsAndSrcs(html: string, baseUrl: string): {
  scriptUrls: string[];
  inlineJs: string;
} {
  const scriptUrls: string[] = [];
  const seen = new Set<string>();
  const srcRegex = /<script[^>]+src=['"]([^'"]+)['"][^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = srcRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(m[1], baseUrl).toString();
      if (!seen.has(resolved)) {
        seen.add(resolved);
        scriptUrls.push(resolved);
      }
    } catch {
      // ignore malformed script src
    }
  }

  const inlineChunks: string[] = [];
  const inlineRegex = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi;
  while ((m = inlineRegex.exec(html)) !== null) {
    const code = m[1].trim();
    if (code) inlineChunks.push(code);
  }

  return {
    scriptUrls: scriptUrls.slice(0, 40),
    inlineJs: inlineChunks.join('\n\n').slice(0, 120_000),
  };
}

export function detectUploadFileKind(
  rawContent: string,
  fileName = '',
): { kind: AutoDetectedFileKind; reason: string } {
  const trimmed = rawContent.trim();
  const lowerName = fileName.toLowerCase();

  if (lowerName.endsWith('.har')) {
    return { kind: 'har', reason: 'Detected HTTP Archive (.har) file extension.' };
  }
  if (lowerName.endsWith('.js') || lowerName.endsWith('.mjs') || lowerName.endsWith('.ts')) {
    return { kind: 'javascript', reason: 'Detected JavaScript source file extension.' };
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown> | Array<Record<string, unknown>>;
      if (!Array.isArray(parsed)) {
        if (parsed.log && typeof parsed.log === 'object' && Array.isArray((parsed.log as Record<string, unknown>).entries)) {
          return { kind: 'har', reason: 'Detected standard HAR JSON structure (log.entries).' };
        }
        if (parsed.openapi || parsed.swagger || (parsed.paths && typeof parsed.paths === 'object')) {
          return { kind: 'openapi', reason: 'Detected OpenAPI / Swagger specification JSON.' };
        }
        if (Array.isArray(parsed.site) || Array.isArray(parsed.alerts)) {
          return { kind: 'zap', reason: 'Detected OWASP ZAP alerts JSON format.' };
        }
        if (Array.isArray(parsed.issues)) {
          return { kind: 'burp_issues', reason: 'Detected Burp Suite issues JSON format.' };
        }
      } else if (parsed.length > 0) {
        const first = parsed[0] ?? {};
        if ('template-id' in first || 'matched-at' in first) {
          return { kind: 'nuclei', reason: 'Detected Nuclei findings JSON array.' };
        }
        if ('url' in first && ('status_code' in first || 'tech' in first || 'webserver' in first)) {
          return { kind: 'httpx', reason: 'Detected httpx probe JSON output.' };
        }
      }
    } catch {
      // May be NDJSON (httpx or nuclei)
    }
  }

  const firstLine = trimmed.split(/\r?\n/).find((l) => l.trim().length > 0)?.trim() ?? '';
  if (firstLine.startsWith('{')) {
    try {
      const obj = JSON.parse(firstLine) as Record<string, unknown>;
      if ('template-id' in obj || 'matched-at' in obj) {
        return { kind: 'nuclei', reason: 'Detected Nuclei NDJSON output.' };
      }
      if ('url' in obj || 'webserver' in obj || 'status_code' in obj) {
        return { kind: 'httpx', reason: 'Detected httpx NDJSON probe output.' };
      }
    } catch {
      // fall through
    }
  }

  if (/(?:function\s+\w+|const\s+\w+\s*=|window\.addEventListener|axios\.|fetch\s*\(|import\s+.*from)/i.test(trimmed)) {
    return { kind: 'javascript', reason: 'Detected JavaScript syntax and client-side code patterns.' };
  }

  if (/^(?:GET|POST|PUT|PATCH|DELETE)?\s*https?:\/\//im.test(trimmed)) {
    return { kind: 'katana', reason: 'Detected URL / Katana endpoint crawl listing.' };
  }

  return { kind: 'subfinder', reason: 'Detected newline-delimited host/subdomain inventory.' };
}

/**
 * Defensive Automation Service:
 * 1. Read-only Passive Live Audit strictly behind AuthorizationEngine + DNS SSRF guard + rate limits.
 * 2. One-Click Auto-Triage Pipeline for user-supplied recon/spec/scanner/JS files.
 * Strictly NO exploit payloads, NO fuzzing, NO active attack traffic.
 */
export class AutomationService {
  private readonly programRepo: ProgramRepository;
  private readonly assetRepo: AssetRepository;
  private readonly endpointRepo: EndpointRepository;
  private readonly findingRepo: FindingRepository;
  private readonly auditRepo: AuditRepository;
  private readonly authEngine: AuthorizationEngine;
  private readonly assetAgent: AssetIntelligenceAgent;
  private readonly endpointAgent: EndpointIntelligenceAgent;
  private readonly vulnAgent: VulnerabilityIntelligenceAgent;
  private readonly orchestrator: CentralOrchestrator;
  private readonly resolveDns: DnsResolverFn;
  private readonly safeFetch: SafeFetcherFn;

  constructor(deps: {
    programRepo: ProgramRepository;
    assetRepo: AssetRepository;
    endpointRepo: EndpointRepository;
    findingRepo: FindingRepository;
    auditRepo: AuditRepository;
    authEngine: AuthorizationEngine;
    assetAgent: AssetIntelligenceAgent;
    endpointAgent: EndpointIntelligenceAgent;
    vulnAgent: VulnerabilityIntelligenceAgent;
    orchestrator: CentralOrchestrator;
    resolveDns?: DnsResolverFn;
    safeFetch?: SafeFetcherFn;
  }) {
    this.programRepo = deps.programRepo;
    this.assetRepo = deps.assetRepo;
    this.endpointRepo = deps.endpointRepo;
    this.findingRepo = deps.findingRepo;
    this.auditRepo = deps.auditRepo;
    this.authEngine = deps.authEngine;
    this.assetAgent = deps.assetAgent;
    this.endpointAgent = deps.endpointAgent;
    this.vulnAgent = deps.vulnAgent;
    this.orchestrator = deps.orchestrator;
    this.resolveDns = deps.resolveDns ?? defaultDnsResolver;
    this.safeFetch = deps.safeFetch ?? defaultSafeFetcher;
  }

  private async verifyAuthorizedAndResolve(
    programId: string,
    targetUrl: string,
    actorId: string,
    consumeBudget: boolean,
  ): Promise<{ normalizedUrl: string; resolvedIps: string[] }> {
    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      throw new Error('Target URL must be a valid http:// or https:// URL.');
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('Only http:// and https:// URLs are permitted for passive auditing.');
    }
    if (parsed.username || parsed.password) {
      throw new Error('URLs containing embedded credentials are not permitted.');
    }

    let resolvedIps: string[];
    try {
      resolvedIps = await this.resolveDns(parsed.hostname);
    } catch {
      throw new Error(`Unable to resolve DNS for "${parsed.hostname}".`);
    }

    if (resolvedIps.length === 0) {
      throw new Error(`DNS returned no IP addresses for "${parsed.hostname}".`);
    }

    const decision = this.authEngine.evaluate({
      programId,
      target: parsed.toString(),
      method: 'GET',
      resolvedIps,
      consumeBudget,
      actorId,
    });

    if (!decision.allowed) {
      throw new Error(`Blocked by AuthorizationEngine (${decision.reasonCode}): ${decision.reason}`);
    }

    return { normalizedUrl: parsed.toString(), resolvedIps };
  }

  public async runPassiveLiveAudit(
    req: PassiveAuditRequest,
    actorId = 'usr_lead_01',
  ): Promise<PassiveLiveAuditResult> {
    const program = this.programRepo.getById(req.programId);
    if (!program) {
      throw new Error(`Program "${req.programId}" not found.`);
    }

    let currentUrl = req.targetUrl.trim();
    const redirectHops: string[] = [];
    let lastResolvedIps: string[] = [];
    let finalResponse: SafeHttpResponse | null = null;

    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
      const { normalizedUrl, resolvedIps } = await this.verifyAuthorizedAndResolve(
        req.programId,
        currentUrl,
        actorId,
        true,
      );
      lastResolvedIps = resolvedIps;

      const resp = await this.safeFetch(normalizedUrl);
      const location = resp.headers.location;
      if (resp.status >= 300 && resp.status < 400 && location) {
        if (hop === MAX_REDIRECT_HOPS) {
          throw new Error(`Exceeded maximum redirect hops (${MAX_REDIRECT_HOPS}).`);
        }
        const nextUrl = new URL(location, normalizedUrl).toString();
        redirectHops.push(nextUrl);
        currentUrl = nextUrl;
        continue;
      }

      finalResponse = resp;
      currentUrl = normalizedUrl;
      break;
    }

    if (!finalResponse) {
      throw new Error('No HTTP response received during passive audit.');
    }

    const rawHttp = formatRawHttpFromSafeResponse(finalResponse);
    const httpInspection = analyzeHttpAndJwtSecurity(rawHttp);
    const contentType = finalResponse.headers['content-type'] ?? '';

    const { scriptUrls, inlineJs } = extractInlineScriptsAndSrcs(finalResponse.body, currentUrl);
    const documentedApi = this.endpointRepo.listApiEndpoints(req.programId);
    const jsAnalysis =
      inlineJs.length > 0 || contentType.includes('javascript')
        ? analyzeJavaScriptBundle(
            contentType.includes('javascript') ? finalResponse.body : inlineJs,
            documentedApi,
          )
        : null;

    // Optional read-only checks for /.well-known/security.txt and /robots.txt
    let securityTxtFound = false;
    const robotsPathsDiscovered: string[] = [];
    if (req.checkRobotsAndSecurityTxt !== false) {
      const origin = new URL(currentUrl).origin;
      try {
        await this.verifyAuthorizedAndResolve(
          req.programId,
          `${origin}/.well-known/security.txt`,
          actorId,
          false,
        );
        const secTxt = await this.safeFetch(`${origin}/.well-known/security.txt`);
        securityTxtFound = secTxt.status === 200 && /contact:/i.test(secTxt.body);
      } catch {
        // optional check; ignore if blocked or unavailable
      }

      try {
        await this.verifyAuthorizedAndResolve(req.programId, `${origin}/robots.txt`, actorId, false);
        const robots = await this.safeFetch(`${origin}/robots.txt`);
        if (robots.status === 200) {
          const matches = robots.body.matchAll(/^(?:Disallow|Allow):\s*(\/[^\s#]+)/gim);
          for (const m of matches) {
            if (!robotsPathsDiscovered.includes(m[1])) {
              robotsPathsDiscovered.push(m[1]);
            }
            if (robotsPathsDiscovered.length >= 30) break;
          }
        }
      } catch {
        // optional check
      }
    }

    // Record discovered authorized asset + endpoint cleanly
    const finalParsed = new URL(currentUrl);
    this.assetRepo.upsertAsset({
      programId: req.programId,
      assetType: 'WEB_SERVICE',
      identifier: currentUrl,
      normalizedIdentifier: finalParsed.hostname.toLowerCase(),
      sourceTool: 'passive_audit',
      metadata: {
        statusCode: finalResponse.status,
        server: finalResponse.headers.server ?? '',
        securityHeaderScore: httpInspection.securityHeaderScore,
      },
    });
    this.endpointRepo.upsertEndpoint({
      programId: req.programId,
      url: currentUrl,
      httpMethod: 'GET',
      pathPattern: finalParsed.pathname || '/',
      queryParams: [...finalParsed.searchParams.keys()],
      formFields: [],
      isAuthRoute: /\/(login|signin|auth|oauth|session)/i.test(finalParsed.pathname),
      sourceTool: 'passive_audit',
    });

    // Optionally promote medium+ passive issues as UNVERIFIED findings
    let promotedFindingsCount = 0;
    if (req.promoteIssuesToFindings) {
      for (const issue of httpInspection.issues) {
        if (issue.severity === 'INFO') continue;
        const created = this.findingRepo.create({
          programId: req.programId,
          title: issue.title,
          affectedEndpoint: currentUrl,
          vulnerabilityCategory:
            issue.area === 'CORS'
              ? 'CORS Misconfiguration'
              : issue.area === 'JWT'
                ? 'Authentication Weakness'
                : issue.area === 'COOKIE'
                  ? 'Session Management'
                  : issue.area === 'LEAKAGE'
                    ? 'Information Disclosure'
                    : 'Security Header Weakness',
          severity: issue.severity,
          confidenceScore: 0.65,
          cweId: issue.cweId,
          technicalExplanation: `${issue.technicalReason}\n\nObserved: ${redactSensitiveText(issue.observedValue)}`,
          remediation: issue.remediation,
        });
        if (!created.isDuplicate) promotedFindingsCount += 1;
      }
    }

    this.auditRepo.log({
      programId: req.programId,
      actorId,
      action: 'PASSIVE_LIVE_AUDIT',
      resourceType: 'AUTOMATION',
      resourceId: currentUrl,
      outcome: 'SUCCESS',
      details: {
        finalUrl: currentUrl,
        statusCode: finalResponse.status,
        issuesFound: httpInspection.issues.length,
        promotedFindingsCount,
        securityHeaderScore: httpInspection.securityHeaderScore,
      },
    });

    return {
      programId: req.programId,
      requestedUrl: req.targetUrl,
      finalUrl: currentUrl,
      resolvedIps: lastResolvedIps,
      redirectHops,
      statusCode: finalResponse.status,
      contentType,
      responseBytes: finalResponse.body.length,
      securityTxtFound,
      robotsPathsDiscovered,
      scriptUrlsDiscovered: scriptUrls,
      httpInspection,
      jsAnalysis,
      promotedFindingsCount,
      auditedAt: new Date().toISOString(),
    };
  }

  public async runAutoTriagePipeline(
    req: AutoTriageRequest,
    actorId = 'usr_lead_01',
  ): Promise<AutoTriageResult> {
    const program = this.programRepo.getById(req.programId);
    if (!program) {
      throw new Error(`Program "${req.programId}" not found.`);
    }

    const { kind, reason } = detectUploadFileKind(req.rawContent, req.fileName);

    let assetsImported = 0;
    let endpointsImported = 0;
    let findingsImported = 0;
    let rejectedOutOfScope = 0;
    let jsAnalysis = null;

    if (kind === 'subfinder' || kind === 'httpx') {
      const res = this.assetAgent.importDiscoveryOutput(req.programId, kind, req.rawContent, actorId);
      assetsImported = res.importedCount;
      rejectedOutOfScope = res.rejectedOutOfScopeCount;
    } else if (kind === 'har' || kind === 'openapi' || kind === 'katana') {
      const res = this.endpointAgent.importEndpoints(
        req.programId,
        kind,
        req.rawContent,
        req.baseOrigin,
        actorId,
      );
      endpointsImported = res.importedEndpoints;
      rejectedOutOfScope = res.rejectedOutOfScope;
    } else if (kind === 'javascript') {
      const documentedApi = this.endpointRepo.listApiEndpoints(req.programId);
      jsAnalysis = analyzeJavaScriptBundle(req.rawContent, documentedApi);
      if (req.baseOrigin) {
        const res = this.endpointAgent.importEndpoints(
          req.programId,
          'javascript',
          req.rawContent,
          req.baseOrigin,
          actorId,
        );
        endpointsImported = res.importedEndpoints;
        rejectedOutOfScope = res.rejectedOutOfScope;
      }
    } else if (kind === 'nuclei' || kind === 'zap' || kind === 'burp_issues') {
      const format = kind === 'burp_issues' ? 'burp' : kind;
      const res = this.vulnAgent.importScannerResults(req.programId, format, req.rawContent, actorId);
      findingsImported = res.importedFindings;
      rejectedOutOfScope = res.rejectedOutOfScope;
    }

    let workflowTasksCompleted = 0;
    if (req.runAgentsWorkflow !== false) {
      const tasks = await this.orchestrator.runIntelligenceWorkflow(req.programId, actorId);
      workflowTasksCompleted = tasks.filter((t) => t.status === 'COMPLETED').length;
    }

    const priorities = computeAttackSurfacePriorities({
      programId: req.programId,
      assets: this.assetRepo.listAssets(req.programId),
      endpoints: this.endpointRepo.listEndpoints(req.programId),
      apiEndpoints: this.endpointRepo.listApiEndpoints(req.programId),
      findings: this.findingRepo.listFindings({ programId: req.programId }),
    });

    const summary = `Auto-detected ${kind.toUpperCase()} input: imported ${assetsImported} asset(s), ${endpointsImported} endpoint(s), ${findingsImported} finding(s) (${rejectedOutOfScope} out-of-scope blocked), completed ${workflowTasksCompleted} agent task(s), and ranked ${priorities.totalEndpointsAnalyzed} endpoint(s).`;

    this.auditRepo.log({
      programId: req.programId,
      actorId,
      action: 'AUTO_TRIAGE_PIPELINE',
      resourceType: 'AUTOMATION',
      resourceId: req.programId,
      outcome: 'SUCCESS',
      details: {
        detectedKind: kind,
        assetsImported,
        endpointsImported,
        findingsImported,
        rejectedOutOfScope,
        workflowTasksCompleted,
      },
    });

    return {
      detectedKind: kind,
      detectionReason: reason,
      assetsImported,
      endpointsImported,
      findingsImported,
      rejectedOutOfScope,
      jsAnalysis,
      workflowTasksCompleted,
      priorities,
      summary,
    };
  }
}
