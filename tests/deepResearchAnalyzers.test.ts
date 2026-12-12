import assert from 'node:assert/strict';
import test from 'node:test';
import {
  analyzeAccessControlDiff,
  analyzeHttpAndJwtSecurity,
  analyzeJavaScriptBundle,
  computeAttackSurfacePriorities,
} from '../src/server/analyzers/deepResearchAnalyzers.ts';
import type { ApiEndpointRecord, EndpointRecord, FindingRecord } from '../src/shared/types.ts';

test('Access Control Diff detects LIKELY_BOLA_IDOR, BFLA privilege gaps, and properly enforced 403s', () => {
  const baseline = `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"invoiceId":10492,"ownerAccount":"acct-a","customerEmail":"a@acme.example","iban":"DE89370400440532013000","apiKey":"sk_live_secret_123"}`;
  const comparisonSame = `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"invoiceId":10492,"ownerAccount":"acct-a","customerEmail":"a@acme.example","iban":"DE89370400440532013000","apiKey":"sk_live_secret_123"}`;

  const idor = analyzeAccessControlDiff({
    programId: 'prg_1',
    endpointUrl: 'https://api.acme.example/v2/invoices/10492',
    httpMethod: 'GET',
    baselineLabel: 'Account A',
    comparisonLabel: 'Account B',
    baselineResponseRaw: baseline,
    comparisonResponseRaw: comparisonSame,
  });

  assert.equal(idor.verdict, 'LIKELY_BOLA_IDOR');
  assert.equal(idor.recommendedSeverity, 'HIGH');
  assert.equal(idor.cweId, 'CWE-639');
  assert.equal(idor.keyOverlapRatio, 1);
  assert.ok(idor.sensitiveFieldsExposed.some((f) => f.path === 'iban'));
  const apiKeyExposure = idor.sensitiveFieldsExposed.find((f) => f.path === 'apiKey');
  assert.ok(apiKeyExposure);
  assert.equal(apiKeyExposure.sampleRedacted, '[REDACTED_CREDENTIAL]');

  const bfla = analyzeAccessControlDiff({
    programId: 'prg_1',
    endpointUrl: 'https://api.acme.example/v2/admin/audit-export',
    httpMethod: 'GET',
    baselineLabel: 'Admin',
    comparisonLabel: 'Unauthenticated Guest',
    baselineResponseRaw: baseline,
    comparisonResponseRaw: comparisonSame,
  });
  assert.equal(bfla.verdict, 'LIKELY_BFLA_PRIVILEGE_GAP');
  assert.equal(bfla.cweId, 'CWE-862');

  const denied = analyzeAccessControlDiff({
    programId: 'prg_1',
    endpointUrl: 'https://api.acme.example/v2/invoices/10492',
    httpMethod: 'GET',
    baselineLabel: 'Account A',
    comparisonLabel: 'Account B',
    baselineResponseRaw: baseline,
    comparisonResponseRaw: 'HTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{"error":"Forbidden"}',
  });
  assert.equal(denied.verdict, 'AUTH_ENFORCED_PROPERLY');
  assert.equal(denied.comparisonStatus, 403);
});

test('HTTP & JWT Security Inspector flags alg=none, reflected CORS+credentials, weak CSP, cookies, and SQL leaks', () => {
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'none', jku: 'https://evil.example/jwks.json' })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify({ sub: 'user-1', secret: 'must-be-redacted' })).toString('base64url');
  const unsignedJwt = `${headerB64}.${payloadB64}.`;

  const rawHttp = [
    'HTTP/1.1 200 OK',
    'Access-Control-Allow-Origin: https://audit-origin.example',
    'Access-Control-Allow-Credentials: true',
    "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'",
    'Set-Cookie: session_id=abc123; Path=/',
    `Authorization: Bearer ${unsignedJwt}`,
    '',
    '{"error":"PG::Error: syntax error","debug":true}',
  ].join('\n');

  const res = analyzeHttpAndJwtSecurity(rawHttp, 'https://audit-origin.example');
  assert.equal(res.jwtsDecoded.length, 1);
  assert.equal(res.jwtsDecoded[0].payloadRedacted.secret, '[REDACTED_CLAIM]');
  assert.ok(res.issues.some((i) => i.area === 'JWT' && i.severity === 'CRITICAL'));
  assert.ok(res.issues.some((i) => i.area === 'JWT' && i.title.includes('jku')));
  assert.ok(res.issues.some((i) => i.area === 'CORS' && i.severity === 'HIGH'));
  assert.ok(res.issues.some((i) => i.area === 'CSP'));
  assert.ok(res.issues.some((i) => i.area === 'COOKIE'));
  assert.ok(res.issues.some((i) => i.area === 'LEAKAGE' && i.cweId === 'CWE-209'));
  assert.ok(res.securityHeaderScore < 100);
});

test('JS Bundle Analyzer identifies shadow APIs vs OpenAPI, GraphQL ops, unvalidated postMessage, and S3 buckets', () => {
  const documented: ApiEndpointRecord[] = [
    {
      id: 'api_1',
      programId: 'prg_1',
      endpointId: null,
      specVersion: '3.0.3',
      operationId: 'getInvoice',
      pathPattern: '/v2/invoices/{invoiceId}',
      httpMethod: 'GET',
      requestSchema: {},
      responseSchema: {},
      sensitiveFields: [],
      objectRefRisk: true,
      createdAt: new Date().toISOString(),
    },
  ];

  const jsSample = `
    axios.get('/v2/invoices/42');
    fetch('/api/v2/admin/impersonate', { method: 'POST' });
    const q = \`mutation DeleteWorkspace($id: ID!) { deleteWorkspace(id: $id) }\`;
    const bucket = 'https://corp-backups.s3.amazonaws.com/db/';
    window.addEventListener('message', (e) => {
      document.getElementById('out').innerHTML = e.data;
    });
  `;

  const result = analyzeJavaScriptBundle(jsSample, documented);
  const documentedRoute = result.routes.find((r) => r.path === '/v2/invoices/42');
  const shadowRoute = result.routes.find((r) => r.path === '/api/v2/admin/impersonate');

  assert.ok(documentedRoute);
  assert.equal(documentedRoute.isShadowUndocumented, false);
  assert.ok(shadowRoute);
  assert.equal(shadowRoute.isShadowUndocumented, true);
  assert.equal(shadowRoute.isAuthOrAdmin, true);
  assert.equal(result.graphqlOperations.length, 1);
  assert.equal(result.cloudReferences[0]?.provider, 'AWS S3');
  assert.ok(result.sinks.some((s) => s.category === 'POSTMESSAGE' && s.severity === 'HIGH'));
  assert.ok(result.sinks.some((s) => s.category === 'DOM_XSS'));
});

test('Attack-Surface Prioritizer ranks shadow + object-ref + SSRF targets and synthesizes multi-signal chains', () => {
  const now = new Date().toISOString();
  const endpoints: EndpointRecord[] = [
    {
      id: 'ep_1',
      programId: 'prg_1',
      assetId: null,
      url: 'https://api.acme.example/v2/internal/invoices/10492?redirect=https://x&invoiceId=10492',
      httpMethod: 'POST',
      pathPattern: '/v2/internal/invoices/{id}',
      queryParams: ['redirect', 'invoiceId'],
      formFields: ['role'],
      isAuthRoute: true,
      sourceTool: 'katana',
      createdAt: now,
    },
    {
      id: 'ep_2',
      programId: 'prg_1',
      assetId: null,
      url: 'https://api.acme.example/v2/health',
      httpMethod: 'GET',
      pathPattern: '/v2/health',
      queryParams: [],
      formFields: [],
      isAuthRoute: false,
      sourceTool: 'openapi',
      createdAt: now,
    },
  ];

  const apiEndpoints: ApiEndpointRecord[] = [
    {
      id: 'api_health',
      programId: 'prg_1',
      endpointId: 'ep_2',
      specVersion: '3.0.3',
      operationId: 'healthCheck',
      pathPattern: '/v2/health',
      httpMethod: 'GET',
      requestSchema: {},
      responseSchema: {},
      sensitiveFields: [],
      objectRefRisk: false,
      createdAt: now,
    },
  ];

  const findings: FindingRecord[] = [
    {
      id: 'fnd_1',
      programId: 'prg_1',
      endpointId: 'ep_1',
      title: 'CORS Origin Reflection',
      affectedEndpoint: endpoints[0].url,
      vulnerabilityCategory: 'CORS Misconfiguration',
      severity: 'MEDIUM',
      confidenceScore: 0.7,
      epistemicStatus: 'UNVERIFIED_FINDING',
      validationStatus: 'UNVERIFIED',
      duplicateFingerprint: 'fp_1',
      cweId: 'CWE-942',
      cvssVector: '',
      technicalExplanation: '',
      remediation: '',
      evidenceRefs: [],
      discoveredAt: now,
      updatedAt: now,
    },
  ];

  const priorities = computeAttackSurfacePriorities({
    programId: 'prg_1',
    assets: [],
    endpoints,
    apiEndpoints,
    findings,
  });

  assert.equal(priorities.shadowApiCount, 1);
  assert.equal(priorities.prioritizedTargets[0].endpointId, 'ep_1');
  assert.ok(priorities.prioritizedTargets[0].priorityScore >= 80);
  assert.ok(priorities.attackChains.some((c) => c.id === 'chain_cors_bola'));
  assert.ok(priorities.attackChains.some((c) => c.id === 'chain_shadow_api'));
  assert.ok(priorities.attackChains.some((c) => c.id === 'chain_ssrf_redirect'));
});

test('HelpGuideAgent redacts secrets before dispatch, passes current section context, and validates navigation targets', async () => {
  const { HelpGuideAgent } = await import('../src/server/agents/helpGuideAgent.ts');
  const { BountyDatabase } = await import('../src/server/db/database.ts');
  const { createServerContainer } = await import('../src/server/app.ts');

  const database = new BountyDatabase(':memory:');
  try {
    const container = createServerContainer(database);
    let dispatchedPrompt = '';
    let dispatchedSchemaKind: string | undefined;

    const stubLlm = {
      isCloudConfigured: () => true,
      generateStructuredJson: async (req: {
        provider: 'gemini' | 'ollama';
        model?: string;
        userPrompt: string;
        schemaKind?: string;
      }) => {
        dispatchedPrompt = req.userPrompt;
        dispatchedSchemaKind = req.schemaKind;
        return {
          providerUsed: req.provider,
          modelUsed: req.model ?? 'gemini-4-hydrogen',
          rawJsonText: JSON.stringify({
            answer: 'To test for an IDOR safely, compare responses from two of your own test accounts in the Bug Hunting Lab.',
            stepByStep: [
              'Open Bug Hunting Lab in the left sidebar.',
              'Click Access Control Diff (IDOR / BOLA).',
              'Paste Account A and Account B responses and click Run Differential Analysis.',
            ],
            suggestedNavigation: {
              section: 'hunting',
              label: 'Bug Hunting Lab',
              reason: 'Compare dual-account responses side by side.',
            },
            followUpQuestions: ['What is a Shadow API?'],
          }),
        };
      },
    };

    const helpAgent = new HelpGuideAgent({
      llm: stubLlm as unknown as typeof container.llmClient,
      programRepo: container.programRepo,
      assetRepo: container.assetRepo,
      endpointRepo: container.endpointRepo,
      findingRepo: container.findingRepo,
      auditRepo: container.auditRepo,
    });

    const reply = await helpAgent.ask({
      question: 'Why did Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.supersecret123 fail on this page?',
      currentSection: 'endpoints',
      provider: 'gemini',
    });

    assert.equal(dispatchedSchemaKind, 'help');
    assert.ok(!dispatchedPrompt.includes('supersecret123'), 'Secret JWT must be redacted before LLM dispatch');
    assert.ok(dispatchedPrompt.includes('Current Screen: endpoints'));
    assert.equal(reply.suggestedNavigation?.section, 'hunting');
    assert.equal(reply.stepByStep.length, 3);
  } finally {
    database.close();
  }
});
