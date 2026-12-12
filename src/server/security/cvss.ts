import type { CvssInput, CvssResult, FindingSeverity } from '../../shared/types.ts';

export interface VulnerabilityKnowledgeEntry {
  category: string;
  cweId: string;
  cweName: string;
  falsePositiveChecks: string[];
  safeVerificationChecklist: string[];
  remediationSummary: string;
}

export const VULNERABILITY_CATALOG: Record<string, VulnerabilityKnowledgeEntry> = {
  'Broken Access Control': {
    category: 'Broken Access Control',
    cweId: 'CWE-284',
    cweName: 'Improper Access Control',
    falsePositiveChecks: [
      'Confirm whether the resource is intentionally public or cacheable by design.',
      'Check if the HTTP 200 response actually returns an empty wrapper or login redirect payload.',
    ],
    safeVerificationChecklist: [
      'Compare response body between two researcher-owned test accounts of different roles.',
      'Verify server-side authorization checks are enforced independent of client-side UI hiding.',
    ],
    remediationSummary:
      'Enforce server-side role and object ownership authorization checks on every state-changing and sensitive read endpoint using a centralized deny-by-default middleware.',
  },
  IDOR: {
    category: 'IDOR',
    cweId: 'CWE-639',
    cweName: 'Authorization Bypass Through User-Controlled Key',
    falsePositiveChecks: [
      'Verify whether the object identifier belongs to a public catalog rather than private user data.',
      'Confirm the response differs from cached or generic placeholder records.',
    ],
    safeVerificationChecklist: [
      'Using two researcher-owned test accounts (Account A and Account B), inspect whether Account A can read a non-sensitive test record created by Account B.',
      'Never access third-party user records; stop immediately upon confirming ownership check absence between test accounts.',
    ],
    remediationSummary:
      'Bind every data query to the authenticated principal identity (e.g., WHERE id = ? AND owner_id = session.userId) and prefer non-enumerable UUIDs alongside strict server-side authorization.',
  },
  'Authentication Weaknesses': {
    category: 'Authentication Weaknesses',
    cweId: 'CWE-287',
    cweName: 'Improper Authentication',
    falsePositiveChecks: [
      'Verify whether multi-factor enforcement or rate-limiting triggers on subsequent requests.',
      'Check whether observed token artifacts are short-lived non-privileged anonymous tokens.',
    ],
    safeVerificationChecklist: [
      'Inspect token expiration, signature verification requirements, and session invalidation behavior on a researcher-owned test account.',
      'Review password reset and OAuth callback state parameter validation without performing automated credential attacks.',
    ],
    remediationSummary:
      'Enforce strong cryptographic token verification, short session lifetimes, strict OAuth state/PKCE validation, and server-side lockout/rate-limiting on authentication flows.',
  },
  XSS: {
    category: 'XSS',
    cweId: 'CWE-79',
    cweName: 'Improper Neutralization of Input During Web Page Generation',
    falsePositiveChecks: [
      'Check whether the reflected value is rendered inside a JSON response with Content-Type: application/json and X-Content-Type-Options: nosniff.',
      'Verify whether Content-Security-Policy (CSP) and contextual output encoding neutralize script execution.',
    ],
    safeVerificationChecklist: [
      'Check reflection encoding using benign marker characters (such as quotes or angle brackets) in an isolated browser inspection view.',
      'Inspect Content-Type, X-Content-Type-Options, and Content-Security-Policy response headers.',
    ],
    remediationSummary:
      'Apply context-aware output encoding (HTML, attribute, JS, URL), avoid raw DOM HTML sinks, enforce strict Content-Security-Policy headers, and set X-Content-Type-Options: nosniff.',
  },
  'SQL Injection': {
    category: 'SQL Injection',
    cweId: 'CWE-89',
    cweName: 'Improper Neutralization of Special Elements used in an SQL Command',
    falsePositiveChecks: [
      'Verify whether HTTP 500 errors come from input validation or ORM serialization rather than raw SQL syntax parsing.',
      'Check if WAF/gateway generic error pages are misclassified by automated scanners.',
    ],
    safeVerificationChecklist: [
      'Document observed database error signatures or unexpected query behavior safely without extracting data or modifying database state.',
      'Correlate suspicious parameter handling with application response timing and error telemetry on authorized test inputs only.',
    ],
    remediationSummary:
      'Use parameterized queries / prepared statements for all SQL execution, strictly validate input types and allowlists for dynamic sort/column names, and suppress verbose database errors.',
  },
  SSRF: {
    category: 'SSRF',
    cweId: 'CWE-918',
    cweName: 'Server-Side Request Forgery',
    falsePositiveChecks: [
      'Confirm whether the application fetches the URL server-side or merely renders a client-side link/redirect.',
      'Check if egress allowlists restrict outbound connections to approved domains only.',
    ],
    safeVerificationChecklist: [
      'Review URL parameter handling and server-side fetch architecture documentation without probing cloud metadata endpoints or internal corporate networks.',
      'Verify whether redirects, DNS rebinding, and non-HTTP schemes are rejected server-side.',
    ],
    remediationSummary:
      'Enforce strict destination host allowlists, restrict schemes to http/https, resolve DNS before connecting to block loopback/RFC1918/link-local ranges, and disable or re-validate HTTP redirects.',
  },
  'CORS Misconfiguration': {
    category: 'CORS Misconfiguration',
    cweId: 'CWE-942',
    cweName: 'Permissive Cross-domain Policy with Untrusted Domains',
    falsePositiveChecks: [
      'Access-Control-Allow-Origin: * without Access-Control-Allow-Credentials: true on public non-authenticated endpoints is usually low/informational.',
      'Verify whether the endpoint actually relies on ambient cookies or Authorization headers.',
    ],
    safeVerificationChecklist: [
      'Send a single safe HTTP OPTIONS/GET request with a benign non-trusted Origin header and inspect Access-Control-Allow-Origin and Access-Control-Allow-Credentials.',
      'Confirm whether sensitive user-specific data is returned when authenticated.',
    ],
    remediationSummary:
      'Validate the Origin header against an exact allowlist of trusted origins, never reflect arbitrary origins alongside Access-Control-Allow-Credentials: true, and avoid trusting null origins.',
  },
  'Session Management': {
    category: 'Session Management',
    cweId: 'CWE-384',
    cweName: 'Session Fixation / Session Handling Weakness',
    falsePositiveChecks: [
      'Confirm whether non-HttpOnly cookies actually carry session credentials or only benign UI preferences.',
      'Check if server-side session revocation invalidates tokens upon logout.',
    ],
    safeVerificationChecklist: [
      'Inspect Set-Cookie attributes (Secure, HttpOnly, SameSite) on a researcher-owned test login.',
      'Verify whether session identifiers rotate upon authentication and are revoked server-side after logout.',
    ],
    remediationSummary:
      'Set HttpOnly, Secure, and appropriate SameSite attributes on session cookies, regenerate session IDs on privilege changes, and revoke sessions server-side on logout.',
  },
  'Information Disclosure': {
    category: 'Information Disclosure',
    cweId: 'CWE-200',
    cweName: 'Exposure of Sensitive Information to an Unauthorized Actor',
    falsePositiveChecks: [
      'Check whether exposed configuration or version strings are already public or non-sensitive.',
      'Verify whether sample data in error traces contains real PII/secrets or synthetic fixtures.',
    ],
    safeVerificationChecklist: [
      'Capture a redacted snapshot of the exposed response headers or body, redacting any sensitive tokens immediately.',
      'Assess whether the disclosed metadata enables privilege escalation or exposes customer data.',
    ],
    remediationSummary:
      'Disable debug stack traces and verbose error responses in production, remove sensitive fields from API serializers, and restrict access to internal status or source-map artifacts.',
  },
  'Security Header Weaknesses': {
    category: 'Security Header Weaknesses',
    cweId: 'CWE-693',
    cweName: 'Protection Mechanism Failure',
    falsePositiveChecks: [
      'Missing headers alone rarely qualify as standalone high-severity bugs unless paired with a concrete framing or injection weakness.',
      'Verify whether headers are applied at the CDN/edge layer versus origin responses.',
    ],
    safeVerificationChecklist: [
      'Inspect HTTP response headers (Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options, Referrer-Policy) across HTML entry routes.',
      'Assess real impact in context before escalating severity.',
    ],
    remediationSummary:
      'Configure Strict-Transport-Security, a restrictive Content-Security-Policy, X-Content-Type-Options: nosniff, and Referrer-Policy at the application edge or gateway.',
  },
  'API Authorization': {
    category: 'API Authorization',
    cweId: 'CWE-863',
    cweName: 'Incorrect Authorization',
    falsePositiveChecks: [
      'Confirm whether API endpoint documentation intentionally marks the route as read-only public.',
      'Verify whether gateway scopes reject state changes even if preflight returns 200.',
    ],
    safeVerificationChecklist: [
      'Compare OpenAPI security definitions against observed behavior using researcher-owned standard vs. privileged test tokens.',
      'Check for mass-assignment or excessive fields in API responses on test objects only.',
    ],
    remediationSummary:
      'Enforce explicit scope/role checks per API operation, filter serialized response fields through strict DTO schemas, and reject unexpected writable properties.',
  },
  'Business Logic': {
    category: 'Business Logic',
    cweId: 'CWE-840',
    cweName: 'Business Logic Errors',
    falsePositiveChecks: [
      'Confirm whether server-side reconciliation or asynchronous validation rejects invalid workflow transitions.',
      'Ensure observed behavior violates documented business invariants rather than intended flexibility.',
    ],
    safeVerificationChecklist: [
      'Document the exact expected workflow invariant vs. observed state transition using non-destructive test transactions in a sandbox or authorized test account.',
      'Collect timestamped, redacted request/response evidence for each step in the sequence.',
    ],
    remediationSummary:
      'Enforce transactional state machines, idempotency keys, and server-side invariant validation (pricing, quotas, step ordering) atomically within the backend database layer.',
  },
};

export function classifyVulnerabilityCategory(rawText: string): VulnerabilityKnowledgeEntry {
  const lower = rawText.toLowerCase();
  if (/\bidor\b|insecure direct object|object[- ]level auth|bola\b/.test(lower)) {
    return VULNERABILITY_CATALOG['IDOR'];
  }
  if (/broken access|access control|privilege escalation|unauthorized admin|bfla\b/.test(lower)) {
    return VULNERABILITY_CATALOG['Broken Access Control'];
  }
  if (/sql injection|\bsqli\b|sql syntax/.test(lower)) {
    return VULNERABILITY_CATALOG['SQL Injection'];
  }
  if (/cross[- ]site scripting|\bxss\b|reflected html/.test(lower)) {
    return VULNERABILITY_CATALOG['XSS'];
  }
  if (/\bssrf\b|server[- ]side request forgery/.test(lower)) {
    return VULNERABILITY_CATALOG['SSRF'];
  }
  if (/\bcors\b|access-control-allow-origin/.test(lower)) {
    return VULNERABILITY_CATALOG['CORS Misconfiguration'];
  }
  if (/session|cookie|httponly|samesite|fixation/.test(lower)) {
    return VULNERABILITY_CATALOG['Session Management'];
  }
  if (/auth|jwt|oauth|login|password|token|mfa/.test(lower)) {
    return VULNERABILITY_CATALOG['Authentication Weaknesses'];
  }
  if (/header|csp|hsts|clickjacking|x-frame|nosniff/.test(lower)) {
    return VULNERABILITY_CATALOG['Security Header Weaknesses'];
  }
  if (/api|graphql|openapi|swagger|mass assignment/.test(lower)) {
    return VULNERABILITY_CATALOG['API Authorization'];
  }
  if (/logic|workflow|race|coupon|price|quota/.test(lower)) {
    return VULNERABILITY_CATALOG['Business Logic'];
  }
  return VULNERABILITY_CATALOG['Information Disclosure'];
}

function roundUp1Decimal(val: number): number {
  const intInput = Math.round(val * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

/**
 * FIRST CVSS v3.1 Base Score specification calculator.
 */
export function calculateCvss31(input: CvssInput): CvssResult {
  const avWeights = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acWeights = { L: 0.77, H: 0.44 };
  const prWeightsUnchanged = { N: 0.85, L: 0.62, H: 0.27 };
  const prWeightsChanged = { N: 0.85, L: 0.68, H: 0.5 };
  const uiWeights = { N: 0.85, R: 0.62 };
  const ciaWeights = { N: 0, L: 0.22, H: 0.56 };

  const av = avWeights[input.AV];
  const ac = acWeights[input.AC];
  const pr = input.S === 'C' ? prWeightsChanged[input.PR] : prWeightsUnchanged[input.PR];
  const ui = uiWeights[input.UI];

  const c = ciaWeights[input.C];
  const i = ciaWeights[input.I];
  const a = ciaWeights[input.A];

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    input.S === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  const exploitability = 8.22 * av * ac * pr * ui;

  let baseScore = 0;
  if (impact > 0) {
    baseScore =
      input.S === 'U'
        ? roundUp1Decimal(Math.min(impact + exploitability, 10))
        : roundUp1Decimal(Math.min(1.08 * (impact + exploitability), 10));
  }

  let severity: FindingSeverity = 'INFO';
  if (baseScore >= 9.0) severity = 'CRITICAL';
  else if (baseScore >= 7.0) severity = 'HIGH';
  else if (baseScore >= 4.0) severity = 'MEDIUM';
  else if (baseScore > 0) severity = 'LOW';

  const vector = `CVSS:3.1/AV:${input.AV}/AC:${input.AC}/PR:${input.PR}/UI:${input.UI}/S:${input.S}/C:${input.C}/I:${input.I}/A:${input.A}`;

  return { vector, baseScore, severity };
}
