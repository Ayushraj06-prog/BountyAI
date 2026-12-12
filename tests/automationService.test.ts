import assert from 'node:assert/strict';
import test from 'node:test';
import { createServerContainer } from '../src/server/app.ts';
import { BountyDatabase } from '../src/server/db/database.ts';
import {
  AutomationService,
  detectUploadFileKind,
  type SafeHttpResponse,
} from '../src/server/services/automationService.ts';

function buildFixture(opts?: {
  resolveDns?: (host: string) => Promise<string[]>;
  safeFetch?: (url: string) => Promise<SafeHttpResponse>;
}) {
  const database = new BountyDatabase(':memory:');
  const container = createServerContainer(database);
  const program = container.programRepo.create({
    name: 'My Authorized Site',
    platform: 'Self-Owned',
    description: 'Owned production site for passive security audit',
    authorizationStatus: 'AUTHORIZED',
    rateLimitPerMinute: 60,
    requestBudget: 200,
    allowLocalLab: false,
    safeHarborUrl: 'https://mysite.example/.well-known/security.txt',
  });
  container.programRepo.addScopeRule({
    programId: program.id,
    action: 'ALLOW',
    ruleType: 'WILDCARD_DOMAIN',
    pattern: '*.mysite.example',
    normalizedPattern: '*.mysite.example',
    notes: 'Owned domain',
  });
  container.programRepo.addScopeRule({
    programId: program.id,
    action: 'EXCLUDE',
    ruleType: 'DOMAIN',
    pattern: 'billing-internal.mysite.example',
    normalizedPattern: 'billing-internal.mysite.example',
    notes: 'Excluded billing host',
  });

  const automation = new AutomationService({
    programRepo: container.programRepo,
    assetRepo: container.assetRepo,
    endpointRepo: container.endpointRepo,
    findingRepo: container.findingRepo,
    auditRepo: container.auditRepo,
    authEngine: container.authEngine,
    assetAgent: container.assetAgent,
    endpointAgent: container.endpointAgent,
    vulnAgent: container.vulnAgent,
    orchestrator: container.orchestrator,
    resolveDns: opts?.resolveDns,
    safeFetch: opts?.safeFetch,
  });

  return { database, container, program, automation };
}

test('Passive Live Audit blocks out-of-scope domains, SSRF private/metadata IPs, and out-of-scope redirects BEFORE fetching', async () => {
  let fetchCalled = 0;
  const { database, program, automation } = buildFixture({
    resolveDns: async (host) => {
      if (host === 'ssrf-rebind.mysite.example') return ['169.254.169.254'];
      return ['198.51.100.10'];
    },
    safeFetch: async (url): Promise<SafeHttpResponse> => {
      fetchCalled += 1;
      if (url === 'https://redirect.mysite.example/') {
        return {
          status: 302,
          headers: { location: 'https://evil-outside.example/steal' },
          setCookies: [],
          body: '',
        };
      }
      return { status: 200, headers: {}, setCookies: [], body: 'ok' };
    },
  });

  try {
    // 1. Out-of-scope domain blocked before fetch
    await assert.rejects(
      () =>
        automation.runPassiveLiveAudit({
          programId: program.id,
          targetUrl: 'https://unrelated.example/',
        }),
      /Blocked by AuthorizationEngine/,
    );
    assert.equal(fetchCalled, 0);

    // 2. DNS rebinding to AWS metadata 169.254.169.254 blocked before fetch
    await assert.rejects(
      () =>
        automation.runPassiveLiveAudit({
          programId: program.id,
          targetUrl: 'https://ssrf-rebind.mysite.example/',
        }),
      /Blocked by AuthorizationEngine/,
    );
    assert.equal(fetchCalled, 0);

    // 3. Redirect hop to out-of-scope domain blocked on hop 2
    await assert.rejects(
      () =>
        automation.runPassiveLiveAudit({
          programId: program.id,
          targetUrl: 'https://redirect.mysite.example/',
        }),
      /Blocked by AuthorizationEngine/,
    );
    assert.equal(fetchCalled, 1);
  } finally {
    database.close();
  }
});

test('Passive Live Audit runs read-only header, cookie, security.txt, robots.txt, and inline JS inspection on authorized host', async () => {
  const { database, container, program, automation } = buildFixture({
    resolveDns: async () => ['198.51.100.42'],
    safeFetch: async (url): Promise<SafeHttpResponse> => {
      if (url.endsWith('/.well-known/security.txt')) {
        return { status: 200, headers: {}, setCookies: [], body: 'Contact: mailto:sec@mysite.example' };
      }
      if (url.endsWith('/robots.txt')) {
        return { status: 200, headers: {}, setCookies: [], body: 'User-agent: *\nDisallow: /internal-admin\n' };
      }
      return {
        status: 200,
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'x-powered-by': 'Express',
        },
        setCookies: ['session_id=synth123; Path=/'],
        body: `<html><body><script src="/static/app.js"></script><script>fetch('/api/v2/admin/users');</script></body></html>`,
      };
    },
  });

  try {
    const res = await automation.runPassiveLiveAudit({
      programId: program.id,
      targetUrl: 'https://app.mysite.example/',
      checkRobotsAndSecurityTxt: true,
      promoteIssuesToFindings: true,
    });

    assert.equal(res.statusCode, 200);
    assert.equal(res.securityTxtFound, true);
    assert.ok(res.robotsPathsDiscovered.includes('/internal-admin'));
    assert.ok(res.scriptUrlsDiscovered.includes('https://app.mysite.example/static/app.js'));
    assert.ok(res.httpInspection.issues.some((i) => i.area === 'COOKIE'));
    assert.ok(res.jsAnalysis && res.jsAnalysis.routes.some((r) => r.path === '/api/v2/admin/users'));
    assert.ok(res.promotedFindingsCount >= 1);

    const findings = container.findingRepo.listFindings({ programId: program.id });
    assert.ok(findings.every((f) => f.validationStatus === 'UNVERIFIED'));
  } finally {
    database.close();
  }
});

test('Drop-a-File Auto-Triage auto-detects HAR, imports in-scope routes, blocks excluded routes, and runs 8-agent workflow', async () => {
  const { database, program, automation } = buildFixture();
  try {
    const har = JSON.stringify({
      log: {
        entries: [
          { request: { method: 'GET', url: 'https://api.mysite.example/v2/orders/9001?redirect=/home' } },
          { request: { method: 'GET', url: 'https://billing-internal.mysite.example/secret' } },
        ],
      },
    });

    const detected = detectUploadFileKind(har, 'capture.har');
    assert.equal(detected.kind, 'har');

    const res = await automation.runAutoTriagePipeline({
      programId: program.id,
      fileName: 'capture.har',
      rawContent: har,
      runAgentsWorkflow: true,
    });

    assert.equal(res.detectedKind, 'har');
    assert.equal(res.endpointsImported, 1);
    assert.equal(res.rejectedOutOfScope, 1);
    assert.ok(res.workflowTasksCompleted >= 6);
    assert.equal(res.priorities.totalEndpointsAnalyzed, 1);
  } finally {
    database.close();
  }
});
