import crypto from 'node:crypto';
import type {
  AccessControlDiffRequest,
  AccessControlDiffResult,
  AccessControlDiffVerdict,
  ApiEndpointRecord,
  AssetRecord,
  AttackSurfacePriorities,
  CorrelatedAttackChain,
  DecodedJwtSummary,
  EndpointRecord,
  FindingRecord,
  FindingSeverity,
  HttpSecurityInspectResult,
  JsBundleAnalysisResult,
  JsRouteMatch,
  JsSinkMatch,
  ParameterLeadBucket,
  PrioritizedTarget,
  SecurityCheckIssue,
} from '../../shared/types.ts';
import { redactSensitiveText } from '../security/redaction.ts';

// =====================================================================
// 1. DIFFERENTIAL ACCESS CONTROL ANALYZER (IDOR / BOLA / BFLA / EXPOSURE)
// =====================================================================

interface ParsedHttpCapture {
  statusCode: number | null;
  headers: Record<string, string[]>;
  body: string;
  jsonBody: unknown;
  isJson: boolean;
}

const SENSITIVE_FIELD_PATTERNS: Array<{ regex: RegExp; category: string }> = [
  { regex: /(?:^|\.)(ssn|social_?security|tax_?id|tin|national_?id)$/i, category: 'Government ID / PII' },
  { regex: /(?:^|\.)(iban|routing_?number|account_?number|card_?number|pan|cvv|billing)$/i, category: 'Financial Data' },
  { regex: /(?:^|\.)(email|phone|mobile|address|dob|date_?of_?birth|full_?name|customer_?email)$/i, category: 'Personal Information (PII)' },
  { regex: /(?:^|\.)(password|password_?hash|pass_?hash|salt|secret|api_?key|private_?key|access_?token|refresh_?token|session_?token|mfa_?secret)$/i, category: 'Credentials / Secrets' },
  { regex: /(?:^|\.)(tenant_?id|org_?id|organization_?id|owner_?id|owner_?account|user_?id|account_?id|customer_?id)$/i, category: 'Tenant / Ownership Boundary' },
  { regex: /(?:^|\.)(role|roles|permissions|is_?admin|scopes|privilege|entitlements)$/i, category: 'Authorization Metadata' },
];

export function parseHttpCapture(raw: string): ParsedHttpCapture {
  const normalized = raw.replace(/\r\n/g, '\n').trim();
  if (!normalized) {
    return { statusCode: null, headers: {}, body: '', jsonBody: null, isJson: false };
  }

  let statusCode: number | null = null;
  const headers: Record<string, string[]> = {};
  let body = normalized;

  if (/^HTTP\/\d(?:\.\d)?\s+\d{3}/i.test(normalized)) {
    const splitIdx = normalized.indexOf('\n\n');
    const headerBlock = splitIdx === -1 ? normalized : normalized.slice(0, splitIdx);
    body = splitIdx === -1 ? '' : normalized.slice(splitIdx + 2).trim();

    const lines = headerBlock.split('\n');
    const statusMatch = lines[0]?.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/i);
    if (statusMatch) statusCode = Number(statusMatch[1]);

    for (const line of lines.slice(1)) {
      const colonIdx = line.indexOf(':');
      if (colonIdx <= 0) continue;
      const key = line.slice(0, colonIdx).trim().toLowerCase();
      const val = line.slice(colonIdx + 1).trim();
      if (!headers[key]) headers[key] = [];
      headers[key].push(val);
    }
  }

  let jsonBody: unknown = null;
  let isJson = false;
  const trimmedBody = body.trim();
  if (
    (trimmedBody.startsWith('{') && trimmedBody.endsWith('}')) ||
    (trimmedBody.startsWith('[') && trimmedBody.endsWith(']'))
  ) {
    try {
      jsonBody = JSON.parse(trimmedBody);
      isJson = true;
    } catch {
      isJson = false;
    }
  }

  return { statusCode, headers, body, jsonBody, isJson };
}

function flattenJsonLeafMap(
  value: unknown,
  prefix = '',
  depth = 0,
  out: Map<string, string> = new Map(),
): Map<string, string> {
  if (depth > 8 || out.size >= 400) return out;
  if (value === null || value === undefined) {
    if (prefix) out.set(prefix, String(value));
    return out;
  }
  if (Array.isArray(value)) {
    const limit = Math.min(value.length, 10);
    for (let i = 0; i < limit; i++) {
      flattenJsonLeafMap(value[i], `${prefix}[${i}]`, depth + 1, out);
    }
    return out;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const next = prefix ? `${prefix}.${k}` : k;
      flattenJsonLeafMap(v, next, depth + 1, out);
    }
    return out;
  }
  if (prefix) {
    out.set(prefix, String(value));
  }
  return out;
}

function detectSensitiveFields(
  leafMap: Map<string, string>,
): Array<{ path: string; category: string; sampleRedacted: string }> {
  const findings: Array<{ path: string; category: string; sampleRedacted: string }> = [];
  for (const [path, rawVal] of leafMap.entries()) {
    const cleanPath = path.replace(/\[\d+\]/g, '');
    for (const pattern of SENSITIVE_FIELD_PATTERNS) {
      if (pattern.regex.test(cleanPath)) {
        const redactedVal =
          pattern.category === 'Credentials / Secrets'
            ? '[REDACTED_CREDENTIAL]'
            : redactSensitiveText(rawVal).slice(0, 48);
        findings.push({
          path,
          category: pattern.category,
          sampleRedacted: redactedVal,
        });
        break;
      }
    }
  }
  return findings.slice(0, 40);
}

export function analyzeAccessControlDiff(req: AccessControlDiffRequest): AccessControlDiffResult {
  const base = parseHttpCapture(req.baselineResponseRaw);
  const comp = parseHttpCapture(req.comparisonResponseRaw);

  const baseMap = base.isJson ? flattenJsonLeafMap(base.jsonBody) : new Map<string, string>();
  const compMap = comp.isJson ? flattenJsonLeafMap(comp.jsonBody) : new Map<string, string>();

  const baseKeys = [...baseMap.keys()];
  const compKeys = [...compMap.keys()];
  const baseKeySet = new Set(baseKeys);
  const compKeySet = new Set(compKeys);

  const sharedKeys = baseKeys.filter((k) => compKeySet.has(k));
  const baselineOnlyKeys = baseKeys.filter((k) => !compKeySet.has(k));
  const comparisonOnlyKeys = compKeys.filter((k) => !baseKeySet.has(k));

  const unionSize = new Set([...baseKeys, ...compKeys]).size;
  const keyOverlapRatio =
    unionSize > 0
      ? Number((sharedKeys.length / unionSize).toFixed(3))
      : base.body && base.body === comp.body
        ? 1
        : 0;

  let identicalValues = 0;
  for (const key of sharedKeys) {
    if (baseMap.get(key) === compMap.get(key)) identicalValues += 1;
  }
  const identicalValueRatio =
    sharedKeys.length > 0
      ? Number((identicalValues / sharedKeys.length).toFixed(3))
      : base.body && base.body === comp.body
        ? 1
        : 0;

  const sensitiveFieldsExposed = detectSensitiveFields(compMap);
  const compBlocked =
    comp.statusCode !== null && [401, 403, 404, 405].includes(comp.statusCode);
  const compSuccess = comp.statusCode === null || (comp.statusCode >= 200 && comp.statusCode < 300);
  const isPrivilegedEndpoint = /\/(admin|internal|manage|billing|roles|permissions|audit|users|export|settings)/i.test(
    req.endpointUrl,
  );
  const isUnauthOrLowPriv = /(unauth|anon|guest|low|viewer|member|user\s*b|account\s*b)/i.test(
    req.comparisonLabel,
  );
  const hasPiiOrSecret = sensitiveFieldsExposed.some(
    (f) =>
      f.category === 'Government ID / PII' ||
      f.category === 'Financial Data' ||
      f.category === 'Credentials / Secrets' ||
      f.category === 'Personal Information (PII)',
  );

  let verdict: AccessControlDiffVerdict = 'INCONCLUSIVE_MANUAL_CHECK';
  let recommendedSeverity: FindingSeverity = 'MEDIUM';
  let cweId = 'CWE-639';
  let confidenceScore = 0.55;
  const observedFacts: string[] = [];
  const falsePositiveChecks: string[] = [];
  const safeVerificationSteps: string[] = [];

  observedFacts.push(
    `${req.baselineLabel}: HTTP ${base.statusCode ?? 'N/A'} (${base.body.length} bytes, ${baseKeys.length} JSON leaf fields).`,
  );
  observedFacts.push(
    `${req.comparisonLabel}: HTTP ${comp.statusCode ?? 'N/A'} (${comp.body.length} bytes, ${compKeys.length} JSON leaf fields).`,
  );
  observedFacts.push(
    `Structural key overlap: ${Math.round(keyOverlapRatio * 100)}% · Identical leaf values: ${Math.round(identicalValueRatio * 100)}%.`,
  );

  if (sensitiveFieldsExposed.length > 0) {
    observedFacts.push(
      `Detected ${sensitiveFieldsExposed.length} sensitive/boundary field(s) in comparison response (${sensitiveFieldsExposed
        .slice(0, 5)
        .map((f) => f.path)
        .join(', ')}).`,
    );
  }

  if (compBlocked && sensitiveFieldsExposed.length === 0) {
    verdict = 'AUTH_ENFORCED_PROPERLY';
    recommendedSeverity = 'INFO';
    cweId = 'CWE-863';
    confidenceScore = 0.85;
    falsePositiveChecks.push('Verify whether alternate HTTP methods (HEAD/POST/PATCH) or GraphQL/v1 equivalents enforce the same authorization check.');
    safeVerificationSteps.push('Confirm that response headers and error bodies do not leak object existence via timing or distinct 403 vs 404 messages.');
  } else if (compSuccess && isPrivilegedEndpoint && isUnauthOrLowPriv && keyOverlapRatio >= 0.6) {
    verdict = 'LIKELY_BFLA_PRIVILEGE_GAP';
    recommendedSeverity = hasPiiOrSecret ? 'CRITICAL' : 'HIGH';
    cweId = 'CWE-862';
    confidenceScore = 0.82;
    falsePositiveChecks.push('Confirm the endpoint is not intentionally readable by the comparison role per product documentation.');
    falsePositiveChecks.push('Verify no shared proxy/CDN cache returned the privileged response to the second request.');
    safeVerificationSteps.push(`Replay ${req.httpMethod} ${req.endpointUrl} with a fresh ${req.comparisonLabel} session and Cache-Control: no-cache.`);
    safeVerificationSteps.push('Verify whether state-changing or privileged data fields belong exclusively to higher-privilege roles.');
  } else if (compSuccess && keyOverlapRatio >= 0.7 && identicalValueRatio >= 0.6) {
    verdict = 'LIKELY_BOLA_IDOR';
    recommendedSeverity = hasPiiOrSecret ? 'HIGH' : 'MEDIUM';
    cweId = 'CWE-639';
    confidenceScore = hasPiiOrSecret ? 0.84 : 0.74;
    falsePositiveChecks.push('Confirm the requested object is private and NOT a public catalog/shared-workspace resource.');
    falsePositiveChecks.push('Check whether the response was served from an edge cache (X-Cache: HIT / Age header).');
    safeVerificationSteps.push(`Create a fresh private test record under ${req.baselineLabel} and request its ID using ${req.comparisonLabel}.`);
    safeVerificationSteps.push('Verify that tenant/owner ID fields in the JSON response belong to the baseline account, not the comparison account.');
  } else if (compSuccess && hasPiiOrSecret) {
    verdict = 'EXCESSIVE_DATA_EXPOSURE';
    recommendedSeverity = 'MEDIUM';
    cweId = 'CWE-200';
    confidenceScore = 0.7;
    falsePositiveChecks.push('Confirm whether the UI intentionally displays these sensitive fields to the comparison user.');
    safeVerificationSteps.push('Compare API response schema against rendered frontend fields to confirm whether backend relies on client-side filtering.');
  } else {
    verdict = 'INCONCLUSIVE_MANUAL_CHECK';
    recommendedSeverity = 'LOW';
    cweId = 'CWE-639';
    confidenceScore = 0.45;
    falsePositiveChecks.push('Responses differ structurally; verify whether partial fields still disclose cross-tenant metadata.');
    safeVerificationSteps.push('Inspect baseline-only vs comparison-only keys to verify if partial authorization filtering is occurring.');
  }

  const summaryMap: Record<AccessControlDiffVerdict, string> = {
    LIKELY_BOLA_IDOR: `High structural & value similarity (${Math.round(identicalValueRatio * 100)}%) between ${req.baselineLabel} and ${req.comparisonLabel} indicates a strong BOLA/IDOR hypothesis requiring manual verification.`,
    LIKELY_BFLA_PRIVILEGE_GAP: `${req.comparisonLabel} received a 2xx response matching ${req.baselineLabel} on a privileged route pattern, indicating a potential Broken Function-Level Authorization gap.`,
    EXCESSIVE_DATA_EXPOSURE: `Comparison response returned ${sensitiveFieldsExposed.length} sensitive/PII field(s) that merit review for excessive data exposure.`,
    AUTH_ENFORCED_PROPERLY: `${req.comparisonLabel} was denied (HTTP ${comp.statusCode}) with no sensitive fields exposed in the response body.`,
    INCONCLUSIVE_MANUAL_CHECK: `Partial differences detected (${Math.round(keyOverlapRatio * 100)}% key overlap). Review field-level diffs manually to verify tenant boundaries.`,
  };

  return {
    verdict,
    recommendedSeverity,
    cweId,
    confidenceScore,
    baselineStatus: base.statusCode,
    comparisonStatus: comp.statusCode,
    baselineLength: base.body.length,
    comparisonLength: comp.body.length,
    keyOverlapRatio,
    identicalValueRatio,
    sharedKeys: sharedKeys.slice(0, 60),
    baselineOnlyKeys: baselineOnlyKeys.slice(0, 40),
    comparisonOnlyKeys: comparisonOnlyKeys.slice(0, 40),
    sensitiveFieldsExposed,
    observedFacts,
    falsePositiveChecks,
    safeVerificationSteps,
    summary: summaryMap[verdict],
  };
}

// =====================================================================
// 2. DEEP HTTP RESPONSE, JWT, CORS, CSP & HEADER INSPECTOR
// =====================================================================

function safeBase64UrlDecodeJson(segment: string): Record<string, unknown> | null {
  try {
    const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (padded.length % 4)) % 4;
    const decoded = Buffer.from(padded + '='.repeat(padLen), 'base64').toString('utf8');
    const parsed = JSON.parse(decoded);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function redactJwtPayload(payload: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) {
    if (/(secret|password|token|key|ssn|credit|card)/i.test(k)) {
      out[k] = '[REDACTED_CLAIM]';
    } else if (typeof v === 'string') {
      out[k] = redactSensitiveText(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function analyzeHttpAndJwtSecurity(
  rawInput: string,
  suppliedOrigin?: string,
): HttpSecurityInspectResult {
  const capture = parseHttpCapture(rawInput);
  const issues: SecurityCheckIssue[] = [];
  const jwtsDecoded: DecodedJwtSummary[] = [];

  const pushIssue = (issue: Omit<SecurityCheckIssue, 'id'>) => {
    issues.push({
      id: `chk_${crypto.createHash('sha1').update(`${issue.area}|${issue.title}`).digest('hex').slice(0, 10)}`,
      ...issue,
    });
  };

  // --- A. JWT Structural & Cryptographic Hygiene ---
  const jwtRegex = /\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g;
  const seenJwts = new Set<string>();
  let jwtMatch: RegExpExecArray | null;
  while ((jwtMatch = jwtRegex.exec(rawInput)) !== null) {
    const rawToken = jwtMatch[0];
    const parts = rawToken.split('.');
    if (parts.length !== 3) continue;
    const fingerprint = `${parts[0]}.${parts[1]}`;
    if (seenJwts.has(fingerprint)) continue;
    seenJwts.add(fingerprint);

    const header = safeBase64UrlDecodeJson(parts[0]);
    const payload = safeBase64UrlDecodeJson(parts[1]);
    if (!header || !payload) continue;

    const alg = String(header.alg ?? 'MISSING');
    const expNum = typeof payload.exp === 'number' ? payload.exp : null;
    const iatNum = typeof payload.iat === 'number' ? payload.iat : null;
    const expiresAt = expNum ? new Date(expNum * 1000).toISOString() : null;
    const isExpired = expNum ? expNum * 1000 < Date.now() : null;
    const ttlHours =
      expNum && iatNum && expNum > iatNum
        ? Number(((expNum - iatNum) / 3600).toFixed(1))
        : null;

    jwtsDecoded.push({
      source: 'Captured HTTP / Token Input',
      header,
      payloadRedacted: redactJwtPayload(payload),
      algorithm: alg,
      expiresAt,
      isExpired,
      ttlHours,
    });

    if (alg.toLowerCase() === 'none' || alg === 'MISSING' || parts[2].length === 0) {
      pushIssue({
        area: 'JWT',
        title: 'JWT uses unsigned or alg=none configuration',
        severity: 'CRITICAL',
        cweId: 'CWE-347',
        observedValue: `alg=${alg}, signatureLength=${parts[2].length}`,
        technicalReason: 'Tokens without cryptographic signatures allow arbitrary claim forgery if accepted by the server.',
        safeVerification: 'Inspect server authentication middleware and verify whether unsigned tokens are rejected with 401.',
        remediation: 'Enforce an explicit server-side allowlist of strong signing algorithms (e.g., RS256/ES256/EdDSA) and reject alg=none.',
      });
    }

    if (typeof header.jku === 'string' || typeof header.x5u === 'string' || typeof header.jwk === 'object') {
      pushIssue({
        area: 'JWT',
        title: 'JWT header contains remote/embedded key reference (jku/x5u/jwk)',
        severity: 'HIGH',
        cweId: 'CWE-347',
        observedValue: `header keys: ${Object.keys(header).join(', ')}`,
        technicalReason: 'Trusting unvalidated jku/x5u URLs or embedded jwk parameters can allow key injection or SSRF during verification.',
        safeVerification: 'Verify with documentation or controlled test requests that the verifier pins trusted JWKS URIs server-side.',
        remediation: 'Ignore untrusted jku/x5u/jwk headers and resolve verification keys solely from a static server-side allowlist.',
      });
    }

    if (typeof header.kid === 'string') {
      pushIssue({
        area: 'JWT',
        title: 'JWT header uses Key ID (kid) lookup parameter',
        severity: 'INFO',
        cweId: 'CWE-347',
        observedValue: `kid=${header.kid}`,
        technicalReason: 'Key ID parameters merit manual review to confirm strict allowlist lookup rather than filesystem or SQL interpolation.',
        safeVerification: 'Test with a benign nonexistent kid value on your test account and verify clean 401 handling without error disclosure.',
        remediation: 'Map kid values strictly against an in-memory map of authorized key identifiers.',
      });
    }

    if (expNum === null) {
      pushIssue({
        area: 'JWT',
        title: 'JWT is missing an expiration (exp) claim',
        severity: 'MEDIUM',
        cweId: 'CWE-613',
        observedValue: `claims: ${Object.keys(payload).join(', ')}`,
        technicalReason: 'Tokens without expiration remain valid indefinitely if leaked or after session logout.',
        safeVerification: 'Verify whether the server enforces server-side revocation or session idle timeouts.',
        remediation: 'Require short-lived exp claims (e.g., 15–60 minutes) and rotate refresh tokens securely.',
      });
    } else if (ttlHours !== null && ttlHours > 720) {
      pushIssue({
        area: 'JWT',
        title: `Excessively long JWT lifetime (${ttlHours} hours)`,
        severity: 'LOW',
        cweId: 'CWE-613',
        observedValue: `TTL=${ttlHours}h (exp=${expiresAt})`,
        technicalReason: 'Long-lived bearer tokens widen the exposure window after device compromise or XSS.',
        safeVerification: 'Check if token revocation works immediately upon password change or logout.',
        remediation: 'Reduce access token lifetimes and implement refresh token rotation.',
      });
    }

    if (!payload.aud || !payload.iss) {
      pushIssue({
        area: 'JWT',
        title: 'JWT missing audience (aud) or issuer (iss) binding',
        severity: 'LOW',
        cweId: 'CWE-287',
        observedValue: `iss=${String(payload.iss ?? 'missing')}, aud=${String(payload.aud ?? 'missing')}`,
        technicalReason: 'Missing iss/aud claims increase risk of cross-service token confusion in multi-service architectures.',
        safeVerification: 'Verify whether tokens issued for one subdomain/environment are rejected by other API services.',
        remediation: 'Populate and strictly validate both iss and aud claims on every verifying service.',
      });
    }

    const sensitiveClaims = Object.keys(payload).filter((k) =>
      /(password|secret|ssn|credit|card|api_?key|private)/i.test(k),
    );
    if (sensitiveClaims.length > 0) {
      pushIssue({
        area: 'JWT',
        title: 'Sensitive fields stored inside base64-encoded JWT payload',
        severity: 'MEDIUM',
        cweId: 'CWE-312',
        observedValue: `claims: ${sensitiveClaims.join(', ')}`,
        technicalReason: 'Signed JWT payloads are readable by any party with token access (client JS, logs, proxies) unless encrypted (JWE).',
        safeVerification: 'Confirm whether sensitive data is necessary in client-readable bearer tokens.',
        remediation: 'Remove sensitive fields from JWT claims and fetch them server-side by opaque subject ID.',
      });
    }
  }

  // --- B. CORS Policy Audit ---
  const acao = capture.headers['access-control-allow-origin']?.[0];
  const acac = capture.headers['access-control-allow-credentials']?.[0]?.toLowerCase() === 'true';

  if (acao) {
    if (acao === 'null' && acac) {
      pushIssue({
        area: 'CORS',
        title: 'CORS trusts "null" origin with credentials enabled',
        severity: 'HIGH',
        cweId: 'CWE-942',
        observedValue: `ACAO: null · ACAC: true`,
        technicalReason: 'Sandboxed iframes send Origin: null, enabling cross-origin authenticated reads when Access-Control-Allow-Credentials is true.',
        safeVerification: 'Verify with a test account whether authenticated JSON data is returned when sending Origin: null.',
        remediation: 'Never allow Origin: null on authenticated endpoints; use a strict exact-match origin allowlist.',
      });
    } else if (
      suppliedOrigin &&
      acao.toLowerCase() === suppliedOrigin.trim().toLowerCase() &&
      acac
    ) {
      pushIssue({
        area: 'CORS',
        title: 'Arbitrary Origin reflected with Access-Control-Allow-Credentials: true',
        severity: 'HIGH',
        cweId: 'CWE-942',
        observedValue: `Reflected ACAO: ${acao} · ACAC: true`,
        technicalReason: 'Reflecting an arbitrary Origin while permitting credentials allows untrusted origins to read authenticated responses.',
        safeVerification: 'Confirm the endpoint returns sensitive user-specific data and requires ambient cookies/credentials.',
        remediation: 'Validate the Origin header against an explicit server-side allowlist of exact scheme+host+port origins.',
      });
    } else if (acao === '*' && acac) {
      pushIssue({
        area: 'CORS',
        title: 'Misconfigured wildcard CORS combined with credentials flag',
        severity: 'MEDIUM',
        cweId: 'CWE-942',
        observedValue: `ACAO: * · ACAC: true`,
        technicalReason: 'Indicates broken CORS configuration logic that may reflect origins on other routes.',
        safeVerification: 'Test whether sending a custom Origin header causes dynamic reflection instead of *.',
        remediation: 'Use explicit origin allowlisting and omit credentials on public wildcard endpoints.',
      });
    }
  }

  // --- C. Content-Security-Policy (CSP) Audit ---
  const csp = capture.headers['content-security-policy']?.[0];
  const hasHeaders = Object.keys(capture.headers).length > 0;
  let securityScore = 100;

  if (hasHeaders) {
    if (!csp) {
      securityScore -= 20;
      pushIssue({
        area: 'CSP',
        title: 'Missing Content-Security-Policy header',
        severity: 'LOW',
        cweId: 'CWE-693',
        observedValue: 'Content-Security-Policy absent',
        technicalReason: 'Without CSP, any XSS vulnerability has unrestricted script execution and data exfiltration scope.',
        safeVerification: 'Confirm whether this response serves HTML documents or JSON-only API responses.',
        remediation: 'Deploy a strict nonce- or hash-based CSP with object-src none and base-uri self.',
      });
    } else {
      const directives = new Map<string, string>();
      for (const part of csp.split(';')) {
        const trimmed = part.trim();
        if (!trimmed) continue;
        const [name, ...rest] = trimmed.split(/\s+/);
        directives.set(name.toLowerCase(), rest.join(' '));
      }
      const scriptSrc = directives.get('script-src') ?? directives.get('default-src') ?? '';
      if (scriptSrc.includes("'unsafe-inline'") || scriptSrc.includes("'unsafe-eval'") || /\s\*(?:\s|$)/.test(` ${scriptSrc} `)) {
        securityScore -= 15;
        pushIssue({
          area: 'CSP',
          title: 'Permissive CSP script-src allows unsafe-inline, unsafe-eval, or wildcard',
          severity: 'MEDIUM',
          cweId: 'CWE-693',
          observedValue: `script-src: ${scriptSrc.slice(0, 140)}`,
          technicalReason: 'Weak script-src directives neutralize CSP protection against DOM or reflected XSS.',
          safeVerification: 'Verify whether unsafe-inline is neutralized by a nonce/strict-dynamic or remains active.',
          remediation: 'Replace unsafe-inline/unsafe-eval with cryptographic nonces and strict-dynamic.',
        });
      }
      if (!directives.has('frame-ancestors') && !capture.headers['x-frame-options']) {
        securityScore -= 10;
        pushIssue({
          area: 'CSP',
          title: 'Missing frame-ancestors and X-Frame-Options (Clickjacking surface)',
          severity: 'LOW',
          cweId: 'CWE-1021',
          observedValue: 'No frame-ancestors or X-Frame-Options',
          technicalReason: 'Sensitive UI state-changing pages can be embedded inside third-party frames.',
          safeVerification: 'Check whether the page performs sensitive authenticated user actions.',
          remediation: "Add frame-ancestors 'none' (or 'self') to Content-Security-Policy.",
        });
      }
    }

    // --- D. Set-Cookie Flag Audit ---
    const cookies = capture.headers['set-cookie'] ?? [];
    for (const cookie of cookies) {
      const name = cookie.split('=')[0]?.trim() || 'cookie';
      const lower = cookie.toLowerCase();
      const isAuthCookie = /(session|sid|auth|token|jwt|csrf|id)/i.test(name);
      const missingFlags: string[] = [];
      if (!lower.includes('httponly') && isAuthCookie) missingFlags.push('HttpOnly');
      if (!lower.includes('secure')) missingFlags.push('Secure');
      if (!lower.includes('samesite=')) missingFlags.push('SameSite');

      if (missingFlags.length > 0) {
        securityScore -= 10;
        pushIssue({
          area: 'COOKIE',
          title: `Cookie "${name}" missing security attributes: ${missingFlags.join(', ')}`,
          severity: isAuthCookie && missingFlags.includes('HttpOnly') ? 'MEDIUM' : 'LOW',
          cweId: 'CWE-614',
          observedValue: `${name}=[REDACTED]; missing ${missingFlags.join(', ')}`,
          technicalReason: 'Missing HttpOnly exposes session cookies to JavaScript; missing Secure/SameSite weakens transport and CSRF defenses.',
          safeVerification: 'Confirm whether this cookie authenticates user sessions or carries sensitive state.',
          remediation: 'Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all session cookies.',
        });
      }
    }

    // --- E. Transport & Verbose Banner Headers ---
    if (!capture.headers['strict-transport-security']) {
      securityScore -= 10;
      pushIssue({
        area: 'HEADERS',
        title: 'Missing Strict-Transport-Security (HSTS) header',
        severity: 'LOW',
        cweId: 'CWE-319',
        observedValue: 'Strict-Transport-Security absent',
        technicalReason: 'Browsers are not instructed to enforce HTTPS-only connections.',
        safeVerification: 'Verify whether HSTS is configured at the root apex domain with includeSubDomains.',
        remediation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains.',
      });
    }

    if (!capture.headers['x-content-type-options']) {
      securityScore -= 5;
      pushIssue({
        area: 'HEADERS',
        title: 'Missing X-Content-Type-Options: nosniff',
        severity: 'INFO',
        cweId: 'CWE-693',
        observedValue: 'X-Content-Type-Options absent',
        technicalReason: 'Allows legacy MIME-sniffing on user-uploaded or ambiguous content responses.',
        safeVerification: 'Check endpoints returning user-controlled downloads or JSON payloads.',
        remediation: 'Add X-Content-Type-Options: nosniff globally.',
      });
    }

    const verboseServer =
      capture.headers['x-powered-by']?.[0] ||
      capture.headers['x-aspnet-version']?.[0] ||
      (capture.headers['server']?.[0] && /\d+\.\d+/.test(capture.headers['server'][0])
        ? capture.headers['server'][0]
        : null);
    if (verboseServer) {
      pushIssue({
        area: 'HEADERS',
        title: 'Verbose technology version banner exposed',
        severity: 'INFO',
        cweId: 'CWE-200',
        observedValue: verboseServer,
        technicalReason: 'Discloses exact runtime/webserver patch versions useful for CVE fingerprinting.',
        safeVerification: 'Cross-reference disclosed version against vendor security advisories.',
        remediation: 'Strip X-Powered-By and version numbers from Server headers at the reverse proxy.',
      });
    }
  }

  // --- F. Body Stack Traces, SQL Errors & Debug Leaks ---
  const leakSignatures: Array<{ regex: RegExp; title: string; severity: FindingSeverity; cweId: string }> = [
    {
      regex: /(SQLSTATE\[|PG::Error|SequelizeDatabaseError|ORA-\d{5}|You have an error in your SQL syntax|Unclosed quotation mark after)/i,
      title: 'Database / SQL error message disclosed in HTTP response',
      severity: 'MEDIUM',
      cweId: 'CWE-209',
    },
    {
      regex: /(at\s+[A-Za-z0-9_$.]+\s+\([^)]+:\d+:\d+\)|Traceback \(most recent call last\):|Fatal error:.*on line \d+|System\.NullReferenceException)/i,
      title: 'Application stack trace disclosed in HTTP response',
      severity: 'LOW',
      cweId: 'CWE-209',
    },
    {
      regex: /\/\/# sourceMappingURL=([^\s'"]+\.map)/i,
      title: 'JavaScript source map reference exposed',
      severity: 'INFO',
      cweId: 'CWE-540',
    },
    {
      regex: /(?:"debug"\s*:\s*true|DJANGO_SETTINGS_MODULE|WERKZEUG_DEBUG|X-Debug-Token)/i,
      title: 'Debug mode indicator detected in response',
      severity: 'MEDIUM',
      cweId: 'CWE-489',
    },
  ];

  for (const sig of leakSignatures) {
    const match = rawInput.match(sig.regex);
    if (match) {
      securityScore -= 15;
      pushIssue({
        area: 'LEAKAGE',
        title: sig.title,
        severity: sig.severity,
        cweId: sig.cweId,
        observedValue: redactSensitiveText(match[0]).slice(0, 120),
        technicalReason: 'Verbose internal error/debug disclosures reveal backend framework internals, query structure, or file paths.',
        safeVerification: 'Verify whether this occurs in production environments and check if input validation handles malformed types cleanly.',
        remediation: 'Disable debug mode in production and return generic correlation-ID error responses.',
      });
    }
  }

  const clampedScore = Math.max(0, Math.min(100, securityScore));
  const summary =
    issues.length === 0
      ? `No obvious JWT, CORS, header, or error-leakage anomalies detected (${jwtsDecoded.length} JWT decoded).`
      : `Identified ${issues.length} security finding lead(s) across ${jwtsDecoded.length} decoded JWT(s) and ${Object.keys(capture.headers).length} HTTP header(s).`;

  return {
    statusCode: capture.statusCode,
    headerCount: Object.keys(capture.headers).length,
    jwtsDecoded,
    issues,
    securityHeaderScore: hasHeaders ? clampedScore : 100,
    summary,
  };
}

// =====================================================================
// 3. JAVASCRIPT & CLIENT-BUNDLE STATIC INTELLIGENCE ANALYZER
// =====================================================================

function normalizePathSignature(pathStr: string): string {
  return pathStr
    .split('?')[0]
    .replace(/\/+/g, '/')
    .replace(/\/\d+(?=\/|$)/g, '/{id}')
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}')
    .replace(/\/:[A-Za-z0-9_]+/g, '/{param}')
    .replace(/\/\$\{[^}]+\}/g, '/{param}')
    .replace(/\/\{[^}]+\}/g, '/{param}')
    .replace(/\/$/, '')
    .toLowerCase();
}

export function analyzeJavaScriptBundle(
  jsSource: string,
  documentedApiEndpoints: ApiEndpointRecord[] = [],
): JsBundleAnalysisResult {
  const lines = jsSource.split(/\r?\n/);
  const documentedPaths = new Set(
    documentedApiEndpoints
      .map((a) => normalizePathSignature(a.pathPattern || ''))
      .filter(Boolean),
  );

  const routes: JsRouteMatch[] = [];
  const seenRoutes = new Set<string>();
  const graphqlOperations: Array<{ type: string; name: string; line: number }> = [];
  const sinks: JsSinkMatch[] = [];
  const cloudReferences: Array<{ provider: string; reference: string; line: number }> = [];
  const seenCloud = new Set<string>();
  const featureFlags: Array<{ name: string; line: number }> = [];
  const seenFlags = new Set<string>();

  const routeRegex = /['"`](\/(?:api|v\d+|graphql|auth|oauth|admin|internal|rest|users?|accounts?|invoices?|billing|orders?|settings|export|upload|webhook|debug|private)[A-Za-z0-9_./:${}-]{1,120})['"`]/gi;
  const gqlRegex = /\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[({]/g;
  const cloudRegex = /(https?:\/\/[a-z0-9.-]+\.(?:s3[a-z0-9.-]*\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|firebaseio\.com)[A-Za-z0-9_./-]*)/gi;
  const flagRegex = /(?:featureFlags?|flags|permissions|roles)\s*(?:\.|\[['"`])([A-Za-z0-9_-]{3,40})/g;

  const sinkRules: Array<{
    regex: RegExp;
    sink: string;
    category: JsSinkMatch['category'];
    severity: FindingSeverity;
    cweId: string;
    guidance: string;
  }> = [
    {
      regex: /\.innerHTML\s*=|\.outerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(/,
      sink: 'HTML Injection Sink (innerHTML / dangerouslySetInnerHTML / document.write)',
      category: 'DOM_XSS',
      severity: 'MEDIUM',
      cweId: 'CWE-79',
      guidance: 'Trace whether any URL parameter, hash, postMessage, or API string flows into this sink without DOMPurify sanitization.',
    },
    {
      regex: /addEventListener\s*\(\s*['"`]message['"`]/,
      sink: 'window.postMessage Event Handler',
      category: 'POSTMESSAGE',
      severity: 'MEDIUM',
      cweId: 'CWE-345',
      guidance: 'Verify that the handler strictly validates event.origin against an exact allowlist before trusting event.data.',
    },
    {
      regex: /(?:window\.)?location(?:\.href|\.replace|\.assign)\s*[=(]/,
      sink: 'Client-Side Navigation Sink (location.href / replace / assign)',
      category: 'OPEN_REDIRECT',
      severity: 'LOW',
      cweId: 'CWE-601',
      guidance: 'Check if redirect destinations come from query params (e.g. ?next= or ?redirect=) and allow javascript: or external hosts.',
    },
    {
      regex: /\beval\s*\(|new\s+Function\s*\(/,
      sink: 'Dynamic Code Execution Sink (eval / new Function)',
      category: 'DYNAMIC_EXEC',
      severity: 'HIGH',
      cweId: 'CWE-95',
      guidance: 'Confirm whether any untrusted input reaches dynamic code evaluation.',
    },
    {
      regex: /\b(?:isAdmin|isSuperAdmin|hasAdminRole|canAccessAdmin)\b/,
      sink: 'Client-Side Role / Admin Gate Reference',
      category: 'CLIENT_AUTH_GATE',
      severity: 'INFO',
      cweId: 'CWE-602',
      guidance: 'Locate the API endpoints hidden behind this client flag and verify server-side authorization enforcement with a low-privilege test account.',
    },
  ];

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i];

    // Routes
    let m: RegExpExecArray | null;
    routeRegex.lastIndex = 0;
    while ((m = routeRegex.exec(line)) !== null) {
      const path = m[1];
      if (/\.(?:css|png|jpg|jpeg|svg|woff2?|ico|ttf)$/i.test(path)) continue;
      const sig = normalizePathSignature(path);
      if (seenRoutes.has(sig)) continue;
      seenRoutes.add(sig);

      const methodMatch = line.match(/\b(GET|POST|PUT|PATCH|DELETE)\b/i) ??
        line.match(/\.(get|post|put|patch|delete)\s*\(/i);
      const methodHint = methodMatch ? methodMatch[1].toUpperCase() : 'GET';
      const isAuthOrAdmin = /\/(admin|internal|auth|oauth|token|login|roles|billing|export|debug|private)/i.test(path);
      const isShadowUndocumented = documentedPaths.size > 0 ? !documentedPaths.has(sig) : true;

      routes.push({
        path,
        methodHint,
        line: lineNum,
        context: redactSensitiveText(line.trim()).slice(0, 140),
        isAuthOrAdmin,
        isShadowUndocumented,
      });
    }

    // GraphQL operations
    gqlRegex.lastIndex = 0;
    while ((m = gqlRegex.exec(line)) !== null) {
      graphqlOperations.push({ type: m[1].toUpperCase(), name: m[2], line: lineNum });
    }

    // Cloud storage URLs
    cloudRegex.lastIndex = 0;
    while ((m = cloudRegex.exec(line)) !== null) {
      const ref = m[1];
      if (seenCloud.has(ref)) continue;
      seenCloud.add(ref);
      const provider = ref.includes('amazonaws.com')
        ? 'AWS S3'
        : ref.includes('googleapis.com')
          ? 'Google Cloud Storage'
          : ref.includes('windows.net')
            ? 'Azure Blob'
            : 'Firebase';
      cloudReferences.push({ provider, reference: ref, line: lineNum });
    }

    // Feature flags
    flagRegex.lastIndex = 0;
    while ((m = flagRegex.exec(line)) !== null) {
      const flag = m[1];
      if (!seenFlags.has(flag)) {
        seenFlags.add(flag);
        featureFlags.push({ name: flag, line: lineNum });
      }
    }

    // Sinks
    for (const rule of sinkRules) {
      if (rule.regex.test(line)) {
        let guidance = rule.guidance;
        let severity = rule.severity;
        if (rule.category === 'POSTMESSAGE') {
          const nearby = lines.slice(i, Math.min(lines.length, i + 8)).join('\n');
          if (!/\.origin\b/.test(nearby)) {
            severity = 'HIGH';
            guidance = 'No event.origin validation detected within 8 lines of this postMessage listener. Prioritize manual origin-trust review.';
          }
        }
        sinks.push({
          sink: rule.sink,
          category: rule.category,
          severity,
          cweId: rule.cweId,
          line: lineNum,
          snippet: redactSensitiveText(line.trim()).slice(0, 140),
          guidance,
        });
      }
    }
  }

  const shadowRouteCount = routes.filter((r) => r.isShadowUndocumented).length;
  const summary = `Scanned ${lines.length} lines: extracted ${routes.length} API/app route(s) (${shadowRouteCount} undocumented vs OpenAPI), ${graphqlOperations.length} GraphQL op(s), ${sinks.length} client sink(s), and ${cloudReferences.length} cloud reference(s).`;

  return {
    linesScanned: lines.length,
    routes: routes.slice(0, 100),
    shadowRouteCount,
    graphqlOperations: graphqlOperations.slice(0, 50),
    sinks: sinks.slice(0, 60),
    cloudReferences: cloudReferences.slice(0, 40),
    featureFlags: featureFlags.slice(0, 40),
    summary,
  };
}

// =====================================================================
// 4. ATTACK-SURFACE PRIORITIZATION & MULTI-SIGNAL CHAIN CORRELATOR
// =====================================================================

function classifyParameterBucket(param: string): ParameterLeadBucket | null {
  const p = param.toLowerCase();
  if (/^(id|uid|uuid|guid|account_?id|user_?id|invoice_?id|order_?id|org_?id|tenant_?id|doc_?id|project_?id|customer_?id|record_?id|member_?id)$|id$/i.test(p)) {
    return 'IDOR_OBJECT_REF';
  }
  if (/^(url|uri|redirect|redirect_?uri|next|return|return_?url|callback|webhook|dest|destination|target|proxy|endpoint|fetch|avatar_?url|image_?url|continue|goto)$/.test(p)) {
    return 'SSRF_REDIRECT';
  }
  if (/^(role|roles|admin|is_?admin|scope|permission|permissions|group|tier|plan|verified|token|otp|reset|invite|owner|state)$/.test(p)) {
    return 'AUTH_PRIVILEGE';
  }
  if (/^(file|filename|path|filepath|template|view|include|doc|document|export|download|report|lang|locale|page)$/.test(p)) {
    return 'FILE_PATH_TEMPLATE';
  }
  if (/^(q|query|search|filter|sort|order|order_?by|where|fields|expand|select|limit|offset)$/.test(p)) {
    return 'QUERY_FILTER';
  }
  return null;
}

export function computeAttackSurfacePriorities(input: {
  programId: string;
  assets: AssetRecord[];
  endpoints: EndpointRecord[];
  apiEndpoints: ApiEndpointRecord[];
  findings: FindingRecord[];
}): AttackSurfacePriorities {
  const apiByEndpointId = new Map<string, ApiEndpointRecord>();
  const documentedSignatures = new Set<string>();
  for (const apiEp of input.apiEndpoints) {
    if (apiEp.endpointId) apiByEndpointId.set(apiEp.endpointId, apiEp);
    if (apiEp.pathPattern) documentedSignatures.add(normalizePathSignature(apiEp.pathPattern));
  }

  const bucketCounts = new Map<ParameterLeadBucket, Set<string>>([
    ['IDOR_OBJECT_REF', new Set()],
    ['SSRF_REDIRECT', new Set()],
    ['AUTH_PRIVILEGE', new Set()],
    ['FILE_PATH_TEMPLATE', new Set()],
    ['QUERY_FILTER', new Set()],
  ]);

  const prioritizedTargets: PrioritizedTarget[] = [];

  for (const ep of input.endpoints) {
    const linkedApi = apiByEndpointId.get(ep.id);
    const sig = normalizePathSignature(ep.pathPattern);
    const isShadowApi =
      documentedSignatures.size > 0 &&
      !linkedApi &&
      !documentedSignatures.has(sig) &&
      ep.sourceTool !== 'openapi';

    const pathParams = [...ep.pathPattern.matchAll(/\{([^}]+)\}/g)].map((m) => m[1]);
    const allParams = [...new Set([...ep.queryParams, ...ep.formFields, ...pathParams])];

    const parameterLeads: Array<{ name: string; bucket: ParameterLeadBucket }> = [];
    for (const p of allParams) {
      const bucket = classifyParameterBucket(p);
      if (bucket) {
        parameterLeads.push({ name: p, bucket });
        bucketCounts.get(bucket)?.add(p);
      }
    }

    const objectRefRisk =
      Boolean(linkedApi?.objectRefRisk) ||
      parameterLeads.some((p) => p.bucket === 'IDOR_OBJECT_REF') ||
      /\/\d+(?:\/|$)/.test(ep.url);

    const sensitiveFields = linkedApi?.sensitiveFields ?? [];
    const reasons: string[] = [];
    const recommendedChecks: string[] = [];
    let score = 15;

    if (isShadowApi) {
      score += 25;
      reasons.push('Shadow / Undocumented route not found in OpenAPI spec');
      recommendedChecks.push('Verify authentication & rate limiting parity against documented API routes.');
    }
    if (objectRefRisk) {
      score += 22;
      reasons.push('Object-reference identifier in path or parameters');
      recommendedChecks.push('Run dual-account Access Control Diff (Account A vs Account B) to check for BOLA/IDOR.');
    }
    if (sensitiveFields.length > 0) {
      score += 18;
      reasons.push(`Schema exposes sensitive fields: ${sensitiveFields.slice(0, 4).join(', ')}`);
      recommendedChecks.push('Inspect response payload for Excessive Data Exposure or cross-tenant leakage.');
    }
    if (ep.isAuthRoute) {
      score += 16;
      reasons.push('Authentication / session management route');
      recommendedChecks.push('Audit JWT/cookie flags, CSRF protections, and account-recovery flows.');
    }
    if (parameterLeads.some((p) => p.bucket === 'SSRF_REDIRECT')) {
      score += 18;
      reasons.push('URL/redirect/webhook parameter detected');
      recommendedChecks.push('Verify strict scheme/host allowlisting to rule out Open Redirect or server-side URL fetch issues.');
    }
    if (parameterLeads.some((p) => p.bucket === 'AUTH_PRIVILEGE')) {
      score += 16;
      reasons.push('Privilege/role parameter detected');
      recommendedChecks.push('Check for mass-assignment or role elevation by inspecting accepted request body fields.');
    }
    if (parameterLeads.some((p) => p.bucket === 'FILE_PATH_TEMPLATE')) {
      score += 14;
      reasons.push('File/path/export parameter detected');
      recommendedChecks.push('Verify canonical path normalization and tenant ownership on file/export resources.');
    }
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(ep.httpMethod.toUpperCase())) {
      score += 8;
      reasons.push(`State-changing ${ep.httpMethod.toUpperCase()} operation`);
    }

    if (recommendedChecks.length === 0) {
      recommendedChecks.push('Review security headers, CORS policy, and input validation boundaries.');
    }

    prioritizedTargets.push({
      endpointId: ep.id,
      url: ep.url,
      httpMethod: ep.httpMethod,
      pathPattern: ep.pathPattern,
      priorityScore: Math.min(100, score),
      isShadowApi,
      isAuthRoute: ep.isAuthRoute,
      objectRefRisk,
      sensitiveFields,
      parameterLeads,
      reasons,
      recommendedChecks,
    });
  }

  prioritizedTargets.sort((a, b) => b.priorityScore - a.priorityScore);

  // Synthesize multi-signal correlated attack chains
  const attackChains: CorrelatedAttackChain[] = [];

  const objectRefTargets = prioritizedTargets.filter((t) => t.objectRefRisk);
  const corsFindings = input.findings.filter((f) => /cors/i.test(`${f.vulnerabilityCategory} ${f.title}`));
  if (objectRefTargets.length > 0 && corsFindings.length > 0) {
    attackChains.push({
      id: 'chain_cors_bola',
      title: 'Permissive CORS + Sensitive Object-Reference API Chain',
      severity: 'HIGH',
      cweId: 'CWE-942',
      confidence: 0.78,
      signals: [
        `${corsFindings.length} CORS observation(s) present on program`,
        `${objectRefTargets.length} object-reference endpoint(s) mapped`,
      ],
      affectedEndpoints: objectRefTargets.slice(0, 3).map((t) => t.url),
      hypothesis:
        'If permissive origin reflection with credentials applies to object-reference endpoints returning PII/financial fields, cross-origin authenticated reads become high impact.',
      safeManualPlan: [
        'Inspect Access-Control-Allow-Origin and Access-Control-Allow-Credentials on the object-reference endpoints.',
        'Use the Access Control Diff tool to verify whether object ownership is enforced server-side.',
      ],
    });
  }

  const shadowTargets = prioritizedTargets.filter((t) => t.isShadowApi);
  if (shadowTargets.length > 0) {
    attackChains.push({
      id: 'chain_shadow_api',
      title: 'Undocumented Shadow API Drift vs OpenAPI Specification',
      severity: 'MEDIUM',
      cweId: 'CWE-1059',
      confidence: 0.74,
      signals: [
        `${shadowTargets.length} observed route(s) absent from documented OpenAPI inventory`,
        'Undocumented endpoints frequently miss gateway auth middleware or newer schema filters',
      ],
      affectedEndpoints: shadowTargets.slice(0, 4).map((t) => t.url),
      hypothesis:
        'Shadow endpoints discovered in crawls or client bundles may lack the authorization checks or rate limits enforced on documented v2 API routes.',
      safeManualPlan: [
        'Compare authentication requirements between each shadow route and documented API routes using a test account.',
        'Check HTTP method parity (GET/POST/PUT/DELETE) and response schema exposure.',
      ],
    });
  }

  const ssrfTargets = prioritizedTargets.filter((t) =>
    t.parameterLeads.some((p) => p.bucket === 'SSRF_REDIRECT'),
  );
  if (ssrfTargets.length > 0) {
    attackChains.push({
      id: 'chain_ssrf_redirect',
      title: 'URL / Callback / Redirect Parameter Attack Surface',
      severity: 'MEDIUM',
      cweId: 'CWE-601',
      confidence: 0.68,
      signals: [
        `${ssrfTargets.length} endpoint(s) accept URL, redirect, or callback parameters`,
      ],
      affectedEndpoints: ssrfTargets.slice(0, 4).map((t) => t.url),
      hypothesis:
        'Endpoints accepting redirect or callback URLs near authentication flows can enable OAuth token/code leakage or server-side request handling bugs.',
      safeManualPlan: [
        'Test whether redirect parameters strictly enforce relative paths or exact allowlisted origins.',
        'Document server-side URL validation behavior without probing internal/metadata addresses.',
      ],
    });
  }

  const sensitiveObjectTargets = prioritizedTargets.filter(
    (t) => t.objectRefRisk && t.sensitiveFields.length > 0,
  );
  if (sensitiveObjectTargets.length > 0) {
    attackChains.push({
      id: 'chain_idor_sensitive_schema',
      title: 'High-Value BOLA/IDOR Surface on Sensitive Schema Endpoints',
      severity: 'HIGH',
      cweId: 'CWE-639',
      confidence: 0.8,
      signals: [
        `${sensitiveObjectTargets.length} endpoint(s) combine object IDs with PII/financial response schemas`,
      ],
      affectedEndpoints: sensitiveObjectTargets.slice(0, 4).map((t) => t.url),
      hypothesis:
        'Endpoints that accept direct object identifiers and return sensitive fields are the highest-yield targets for horizontal or vertical access control testing.',
      safeManualPlan: [
        'Capture responses from two authorized test accounts and run the Access Control Diff analyzer.',
        'Verify both read (GET) and write (PUT/PATCH/DELETE) ownership enforcement.',
      ],
    });
  }

  const parameterSummary = ([
    'IDOR_OBJECT_REF',
    'SSRF_REDIRECT',
    'AUTH_PRIVILEGE',
    'FILE_PATH_TEMPLATE',
    'QUERY_FILTER',
  ] as ParameterLeadBucket[]).map((bucket) => {
    const params = [...(bucketCounts.get(bucket) ?? new Set<string>())];
    return {
      bucket,
      count: params.length,
      topParams: params.slice(0, 8),
    };
  });

  return {
    programId: input.programId,
    totalEndpointsAnalyzed: input.endpoints.length,
    shadowApiCount: shadowTargets.length,
    highPriorityCount: prioritizedTargets.filter((t) => t.priorityScore >= 60).length,
    parameterSummary,
    prioritizedTargets: prioritizedTargets.slice(0, 50),
    attackChains,
  };
}
