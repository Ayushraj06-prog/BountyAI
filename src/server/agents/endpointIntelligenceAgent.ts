import type {
  EndpointImportFormat,
  EndpointImportResult,
} from '../../shared/types.ts';
import type { AssetRepository } from '../db/repositories/assetRepository.ts';
import type { AuditRepository } from '../db/repositories/auditRepository.ts';
import type { EndpointRepository } from '../db/repositories/endpointRepository.ts';
import type { ProgramRepository } from '../db/repositories/programRepository.ts';
import type { AuthorizationEngine } from '../security/authorizationEngine.ts';
import { redactSensitiveText } from '../security/redaction.ts';

interface ExtractedEndpoint {
  url: string;
  httpMethod: string;
  pathPattern: string;
  queryParams: string[];
  formFields: string[];
  isAuthRoute: boolean;
  isApi: boolean;
  specVersion?: string;
  operationId?: string;
  requestSchema?: Record<string, unknown>;
  responseSchema?: Record<string, unknown>;
  sensitiveFields: string[];
  objectRefRisk: boolean;
}

const AUTH_ROUTE_RE = /\/(login|signin|sign-in|logout|auth|oauth|sso|token|session|register|signup|password|reset|mfa|2fa|saml|oidc)\b/i;
const API_ROUTE_RE = /\/(api|v\d+|graphql|rest|rpc|internal|accounts|users|orders|invoices)\b/i;
const OBJECT_REF_PARAM_RE = /(?:^|_|-)(?:id|uid|user_?id|account_?id|order_?id|invoice_?id|doc_?id|file_?id|org_?id|tenant_?id|uuid|ref)$/i;
const SENSITIVE_FIELD_RE = /(?:password|secret|token|ssn|credit_?card|card_?number|cvv|iban|routing|tax_?id|email|phone|dob|address|role|is_?admin|permissions|balance|salary|api_?key)/i;

function normalizePathPattern(pathname: string): string {
  return pathname
    .split('/')
    .map((segment) => {
      if (!segment) return '';
      if (/^\d+$/.test(segment)) return '{id}';
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment)) {
        return '{uuid}';
      }
      if (/^[0-9a-f]{24}$/i.test(segment)) return '{objectId}';
      return segment;
    })
    .join('/') || '/';
}

function hasObjectRefPattern(pathPattern: string, params: string[]): boolean {
  if (/\{(id|uuid|objectId|[a-zA-Z0-9_]*[Ii]d)\}/.test(pathPattern)) return true;
  return params.some((p) => OBJECT_REF_PARAM_RE.test(p));
}

function collectSensitiveSchemaKeys(obj: unknown, found = new Set<string>(), depth = 0): string[] {
  if (!obj || typeof obj !== 'object' || depth > 6) return Array.from(found);
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (SENSITIVE_FIELD_RE.test(k)) found.add(k);
    if (v && typeof v === 'object') collectSensitiveSchemaKeys(v, found, depth + 1);
  }
  return Array.from(found);
}

function buildFromUrl(
  rawUrl: string,
  method = 'GET',
  extraFormFields: string[] = [],
  extraSensitive: string[] = [],
): ExtractedEndpoint | null {
  try {
    const redactedUrl = redactSensitiveText(rawUrl.trim());
    const parsed = new URL(redactedUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    const queryParams = Array.from(parsed.searchParams.keys());
    const pathPattern = normalizePathPattern(parsed.pathname);
    const cleanUrl = `${parsed.origin}${parsed.pathname}`;
    const isAuthRoute = AUTH_ROUTE_RE.test(parsed.pathname);
    const isApi = API_ROUTE_RE.test(parsed.pathname) || parsed.hostname.startsWith('api.');
    const sensitiveFields = Array.from(
      new Set([
        ...extraSensitive,
        ...queryParams.filter((p) => SENSITIVE_FIELD_RE.test(p)),
        ...extraFormFields.filter((f) => SENSITIVE_FIELD_RE.test(f)),
      ]),
    );
    return {
      url: cleanUrl,
      httpMethod: method.toUpperCase(),
      pathPattern,
      queryParams,
      formFields: extraFormFields,
      isAuthRoute,
      isApi,
      sensitiveFields,
      objectRefRisk: hasObjectRefPattern(pathPattern, [...queryParams, ...extraFormFields]),
    };
  } catch {
    return null;
  }
}

function parseOpenApiSpec(rawContent: string, baseOriginFallback?: string): ExtractedEndpoint[] {
  const results: ExtractedEndpoint[] = [];
  const doc = JSON.parse(rawContent) as Record<string, unknown>;
  const specVersion = String(doc.openapi ?? doc.swagger ?? '3.0.0');

  let baseOrigin = baseOriginFallback ?? '';
  if (Array.isArray(doc.servers) && doc.servers.length > 0) {
    const first = doc.servers[0] as { url?: string };
    if (first?.url && /^https?:\/\//i.test(first.url)) {
      baseOrigin = first.url.replace(/\/$/, '');
    }
  } else if (typeof doc.host === 'string' && doc.host) {
    const schemes = Array.isArray(doc.schemes) ? (doc.schemes as string[]) : ['https'];
    const basePath = typeof doc.basePath === 'string' ? doc.basePath.replace(/\/$/, '') : '';
    baseOrigin = `${schemes[0] || 'https'}://${doc.host}${basePath}`;
  }

  if (!baseOrigin) {
    throw new Error('OpenAPI spec must include a valid "servers[0].url" or "host" so endpoints can be authorization-checked.');
  }

  const paths = (doc.paths ?? {}) as Record<string, Record<string, Record<string, unknown>>>;
  const httpMethods = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head']);

  for (const [pathKey, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    for (const [methodKey, op] of Object.entries(pathItem)) {
      if (!httpMethods.has(methodKey.toLowerCase()) || !op || typeof op !== 'object') continue;

      const params = Array.isArray(op.parameters)
        ? (op.parameters as Array<{ name?: string; in?: string }>)
        : [];
      const queryParams = params
        .filter((p) => p.in === 'query' && typeof p.name === 'string')
        .map((p) => p.name!);

      const requestSchema = (op.requestBody ?? {}) as Record<string, unknown>;
      const responseSchema = (op.responses ?? {}) as Record<string, unknown>;
      const sensitiveFields = Array.from(
        new Set([
          ...collectSensitiveSchemaKeys(requestSchema),
          ...collectSensitiveSchemaKeys(responseSchema),
        ]),
      );

      const cleanPath = pathKey.startsWith('/') ? pathKey : `/${pathKey}`;
      // Replace {param} with sample segment solely for URL parsing/scope check while keeping pathPattern verbatim
      const samplePath = cleanPath.replace(/\{[^}]+\}/g, 'sample');
      const fullUrl = `${baseOrigin}${samplePath}`;

      results.push({
        url: fullUrl,
        httpMethod: methodKey.toUpperCase(),
        pathPattern: cleanPath,
        queryParams,
        formFields: [],
        isAuthRoute: AUTH_ROUTE_RE.test(cleanPath),
        isApi: true,
        specVersion,
        operationId: typeof op.operationId === 'string' ? op.operationId : `${methodKey}_${cleanPath}`,
        requestSchema,
        responseSchema,
        sensitiveFields,
        objectRefRisk: hasObjectRefPattern(cleanPath, queryParams),
      });
    }
  }
  return results;
}

function parseHarArchive(rawContent: string): ExtractedEndpoint[] {
  const results: ExtractedEndpoint[] = [];
  const doc = JSON.parse(rawContent) as {
    log?: {
      entries?: Array<{
        request?: {
          method?: string;
          url?: string;
          postData?: { params?: Array<{ name?: string }>; text?: string };
        };
        response?: { content?: { text?: string } };
      }>;
    };
  };

  for (const entry of doc.log?.entries ?? []) {
    const req = entry.request;
    if (!req?.url) continue;
    const formFields: string[] = [];
    if (Array.isArray(req.postData?.params)) {
      for (const p of req.postData.params) if (p.name) formFields.push(p.name);
    }
    const extraSensitive: string[] = [];
    if (req.postData?.text) {
      try {
        const parsedBody = JSON.parse(req.postData.text) as Record<string, unknown>;
        formFields.push(...Object.keys(parsedBody));
        extraSensitive.push(...collectSensitiveSchemaKeys(parsedBody));
      } catch {
        // non-JSON post body
      }
    }
    if (entry.response?.content?.text) {
      try {
        const parsedResp = JSON.parse(entry.response.content.text) as Record<string, unknown>;
        extraSensitive.push(...collectSensitiveSchemaKeys(parsedResp));
      } catch {
        // non-JSON response
      }
    }
    const built = buildFromUrl(req.url, req.method ?? 'GET', formFields, extraSensitive);
    if (built) results.push(built);
  }
  return results;
}

function parseJavascriptEndpoints(rawContent: string, baseOrigin?: string): ExtractedEndpoint[] {
  const results: ExtractedEndpoint[] = [];
  const seen = new Set<string>();

  // Extract full http(s) URLs and quoted relative API/auth routes from JS bundles
  const urlMatches = rawContent.matchAll(/https?:\/\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=%-]+/g);
  for (const m of urlMatches) {
    const built = buildFromUrl(m[0], 'GET');
    if (built && !seen.has(built.url)) {
      seen.add(built.url);
      results.push(built);
    }
  }

  if (baseOrigin) {
    const relMatches = rawContent.matchAll(/["'`](\/(?:api|v\d+|auth|oauth|graphql|rest|admin|users|accounts|orders)[a-zA-Z0-9._~/{}-]*?(?:\?[a-zA-Z0-9_=&-]+)?)["'`]/g);
    for (const m of relMatches) {
      const candidate = `${baseOrigin.replace(/\/$/, '')}${m[1]}`;
      const built = buildFromUrl(candidate, 'GET');
      if (built && !seen.has(built.url)) {
        seen.add(built.url);
        results.push(built);
      }
    }
  }

  return results;
}

function parseGenericToolExport(format: EndpointImportFormat, rawContent: string, baseOrigin?: string): ExtractedEndpoint[] {
  if (format === 'openapi') return parseOpenApiSpec(rawContent, baseOrigin);
  if (format === 'har') return parseHarArchive(rawContent);
  if (format === 'javascript') return parseJavascriptEndpoints(rawContent, baseOrigin);

  const results: ExtractedEndpoint[] = [];
  const trimmed = rawContent.trim();

  // Support JSON arrays for Burp / ZAP / Katana JSON exports
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const items: Array<Record<string, unknown>> = Array.isArray(parsed)
        ? (parsed as Array<Record<string, unknown>>)
        : Array.isArray((parsed as { items?: unknown }).items)
          ? ((parsed as { items: Array<Record<string, unknown>> }).items)
          : Array.isArray((parsed as { site?: unknown }).site)
            ? ((parsed as { site: Array<Record<string, unknown>> }).site)
            : [parsed as Record<string, unknown>];

      for (const item of items) {
        const url = String(item.url ?? item.endpoint ?? item.uri ?? (item.request as { endpoint?: string })?.endpoint ?? '');
        const method = String(item.method ?? (item.request as { method?: string })?.method ?? 'GET');
        const built = buildFromUrl(url, method);
        if (built) results.push(built);
      }
      if (results.length > 0) return results;
    } catch {
      // fall through to NDJSON / line-based parsing
    }
  }

  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    if (line.startsWith('{') && line.endsWith('}')) {
      try {
        const obj = JSON.parse(line) as { request?: { endpoint?: string; method?: string }; url?: string; method?: string };
        const url = obj.request?.endpoint ?? obj.url ?? '';
        const method = obj.request?.method ?? obj.method ?? 'GET';
        const built = buildFromUrl(url, method);
        if (built) results.push(built);
        continue;
      } catch {
        // continue
      }
    }

    // Format: "POST https://api.example.com/v1/orders" or plain "https://..."
    const methodUrl = line.match(/^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+(https?:\/\/\S+)/i);
    if (methodUrl) {
      const built = buildFromUrl(methodUrl[2], methodUrl[1]);
      if (built) results.push(built);
      continue;
    }

    const built = buildFromUrl(line, 'GET');
    if (built) results.push(built);
  }

  return results;
}

export class EndpointIntelligenceAgent {
  private readonly programRepo: ProgramRepository;
  private readonly assetRepo: AssetRepository;
  private readonly endpointRepo: EndpointRepository;
  private readonly authEngine: AuthorizationEngine;
  private readonly auditRepo: AuditRepository;

  constructor(deps: {
    programRepo: ProgramRepository;
    assetRepo: AssetRepository;
    endpointRepo: EndpointRepository;
    authEngine: AuthorizationEngine;
    auditRepo: AuditRepository;
  }) {
    this.programRepo = deps.programRepo;
    this.assetRepo = deps.assetRepo;
    this.endpointRepo = deps.endpointRepo;
    this.authEngine = deps.authEngine;
    this.auditRepo = deps.auditRepo;
  }

  public importEndpoints(
    programId: string,
    format: EndpointImportFormat,
    rawContent: string,
    baseOrigin?: string,
    actorId = 'usr_lead_01',
  ): EndpointImportResult {
    const program = this.programRepo.getById(programId);
    if (!program) {
      throw new Error(`Program "${programId}" not found.`);
    }

    const sessionId = this.assetRepo.createScanSession(programId, `${format.toUpperCase()} Endpoint Import`);
    const extracted = parseGenericToolExport(format, rawContent, baseOrigin);

    let importedEndpoints = 0;
    let apiEndpointsCreated = 0;
    let authRoutesIdentified = 0;
    let objectRefLeads = 0;
    let rejectedOutOfScope = 0;
    const rejectedTargets: Array<{ target: string; reason: string }> = [];

    for (const ep of extracted) {
      const auth = this.authEngine.evaluate({
        programId,
        target: ep.url,
        method: ep.httpMethod,
        consumeBudget: false,
        actorId,
      });

      if (!auth.allowed) {
        rejectedOutOfScope += 1;
        rejectedTargets.push({ target: ep.url, reason: auth.reason });
        continue;
      }

      let assetId: string | null = null;
      try {
        const host = new URL(ep.url).hostname.toLowerCase();
        assetId = this.assetRepo.findAssetIdByHost(programId, host);
      } catch {
        assetId = null;
      }

      const { endpointId, created } = this.endpointRepo.upsertEndpoint({
        programId,
        assetId,
        url: ep.url,
        httpMethod: ep.httpMethod,
        pathPattern: ep.pathPattern,
        queryParams: ep.queryParams,
        formFields: ep.formFields,
        isAuthRoute: ep.isAuthRoute,
        sourceTool: format,
      });

      if (created) importedEndpoints += 1;
      if (ep.isAuthRoute) authRoutesIdentified += 1;
      if (ep.objectRefRisk) objectRefLeads += 1;

      if (ep.isApi || format === 'openapi') {
        this.endpointRepo.upsertApiEndpoint({
          programId,
          endpointId,
          specVersion: ep.specVersion ?? (format === 'openapi' ? '3.0' : 'observed'),
          operationId: ep.operationId ?? `${ep.httpMethod.toLowerCase()}_${ep.pathPattern}`,
          requestSchema: ep.requestSchema ?? {},
          responseSchema: ep.responseSchema ?? {},
          sensitiveFields: ep.sensitiveFields,
          objectRefRisk: ep.objectRefRisk,
        });
        apiEndpointsCreated += 1;
      }
    }

    this.auditRepo.log({
      programId,
      actorId,
      action: 'ENDPOINT_IMPORT_COMPLETED',
      resourceType: 'SCAN_SESSION',
      resourceId: sessionId,
      outcome: 'SUCCESS',
      details: {
        format,
        importedEndpoints,
        apiEndpointsCreated,
        authRoutesIdentified,
        objectRefLeads,
        rejectedOutOfScope,
      },
    });

    return {
      sessionId,
      format,
      importedEndpoints,
      apiEndpointsCreated,
      authRoutesIdentified,
      objectRefLeads,
      rejectedOutOfScope,
      rejectedTargets: rejectedTargets.slice(0, 25),
    };
  }
}
