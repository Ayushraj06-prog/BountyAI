import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { BountyDatabase } from '../src/server/db/database.ts';
import { createServerContainer } from '../src/server/app.ts';

function setupTestHarness() {
  const database = new BountyDatabase(':memory:');
  const container = createServerContainer(database);
  return { database, ...container };
}

describe('AuthorizationEngine — deterministic safety & scope enforcement', () => {
  it('denies all targets when program is DRAFT, PAUSED, or REVOKED', () => {
    const { database, programService, authEngine } = setupTestHarness();
    const prog = programService.createProgram({
      name: 'Draft Program',
      authorizationStatus: 'DRAFT',
    });
    programService.addScopeRule(prog.id, {
      action: 'ALLOW',
      ruleType: 'WILDCARD_DOMAIN',
      pattern: '*.draft.example',
    });

    const decision = authEngine.evaluate({
      programId: prog.id,
      target: 'https://app.draft.example/',
    });
    assert.equal(decision.verdict, 'DENIED');
    assert.equal(decision.reasonCode, 'PROGRAM_NOT_AUTHORIZED');
    database.close();
  });

  it('enforces explicit exclusion precedence over wildcard allow rules', () => {
    const { database, programService, authEngine } = setupTestHarness();
    const prog = programService.createProgram({
      name: 'Acme Prod',
      authorizationStatus: 'AUTHORIZED',
    });
    programService.addScopeRule(prog.id, {
      action: 'ALLOW',
      ruleType: 'WILDCARD_DOMAIN',
      pattern: '*.acme.example',
    });
    programService.addScopeRule(prog.id, {
      action: 'EXCLUDE',
      ruleType: 'DOMAIN',
      pattern: 'pci-admin.acme.example',
    });

    const allowed = authEngine.evaluate({
      programId: prog.id,
      target: 'https://portal.acme.example/dashboard',
    });
    assert.equal(allowed.verdict, 'ALLOWED');
    assert.equal(allowed.allowed, true);

    const excluded = authEngine.evaluate({
      programId: prog.id,
      target: 'https://pci-admin.acme.example/dashboard',
    });
    assert.equal(excluded.verdict, 'DENIED');
    assert.equal(excluded.reasonCode, 'MATCHED_EXCLUSION_RULE');

    const spoof = authEngine.evaluate({
      programId: prog.id,
      target: 'https://notacme.example/',
    });
    assert.equal(spoof.verdict, 'DENIED');
    assert.equal(spoof.reasonCode, 'OUT_OF_SCOPE_DENY_DEFAULT');
    database.close();
  });

  it('blocks SSRF targets, private subnets, cloud metadata, IPv4-mapped IPv6, and DNS rebinding', () => {
    const { database, programService, authEngine } = setupTestHarness();
    const prog = programService.createProgram({
      name: 'SSRF Guard Program',
      authorizationStatus: 'AUTHORIZED',
      allowLocalLab: false,
    });
    programService.addScopeRule(prog.id, {
      action: 'ALLOW',
      ruleType: 'WILDCARD_DOMAIN',
      pattern: '*.target.example',
    });

    const ssrfTargets = [
      'http://127.0.0.1/admin',
      'http://localhost:8080/',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/internal',
      'http://192.168.1.20/router',
      'http://[::1]/',
      'http://[::ffff:127.0.0.1]/',
      'http://metadata.google.internal/computeMetadata/v1/',
    ];

    for (const target of ssrfTargets) {
      const decision = authEngine.evaluate({ programId: prog.id, target });
      assert.equal(decision.verdict, 'DENIED', `Expected SSRF target ${target} to be denied`);
      assert.equal(decision.reasonCode, 'SSRF_PRIVATE_OR_METADATA_BLOCKED');
    }

    // DNS rebinding: in-scope domain resolving to loopback or cloud metadata
    const rebindDecision = authEngine.evaluate({
      programId: prog.id,
      target: 'https://rebind.target.example/',
      resolvedIps: ['169.254.169.254'],
    });
    assert.equal(rebindDecision.verdict, 'DENIED');
    assert.equal(rebindDecision.reasonCode, 'DNS_REBINDING_RESTRICTED_IP_BLOCKED');

    // Non-HTTP schemes & embedded credentials
    const fileDecision = authEngine.evaluate({
      programId: prog.id,
      target: 'file:///etc/passwd',
    });
    assert.equal(fileDecision.verdict, 'DENIED');
    assert.equal(fileDecision.reasonCode, 'UNSUPPORTED_SCHEME');

    const credDecision = authEngine.evaluate({
      programId: prog.id,
      target: 'https://admin:secret@app.target.example/',
    });
    assert.equal(credDecision.verdict, 'DENIED');
    assert.equal(credDecision.reasonCode, 'EMBEDDED_CREDENTIALS_BLOCKED');
    database.close();
  });

  it('permits explicit loopback local lab targets ONLY when allowLocalLab is true while still blocking metadata/LAN', () => {
    const { database, programService, authEngine } = setupTestHarness();
    const lab = programService.createProgram({
      name: 'Local Juice Shop',
      authorizationStatus: 'AUTHORIZED',
      allowLocalLab: true,
    });
    programService.addScopeRule(lab.id, {
      action: 'ALLOW',
      ruleType: 'URL_PREFIX',
      pattern: 'http://127.0.0.1:3001/',
    });

    const allowedLab = authEngine.evaluate({
      programId: lab.id,
      target: 'http://127.0.0.1:3001/rest/products/search',
      resolvedIps: ['127.0.0.1'],
    });
    assert.equal(allowedLab.verdict, 'ALLOWED');

    // Cloud metadata and RFC1918 LAN remain strictly blocked even in local lab mode
    const blockedMetadata = authEngine.evaluate({
      programId: lab.id,
      target: 'http://169.254.169.254/latest/meta-data/',
    });
    assert.equal(blockedMetadata.verdict, 'DENIED');
    assert.equal(blockedMetadata.reasonCode, 'SSRF_PRIVATE_OR_METADATA_BLOCKED');
    database.close();
  });

  it('validates every hop in a redirect chain and denies out-of-scope redirects', () => {
    const { database, programService, authEngine } = setupTestHarness();
    const prog = programService.createProgram({
      name: 'Redirect Program',
      authorizationStatus: 'AUTHORIZED',
    });
    programService.addScopeRule(prog.id, {
      action: 'ALLOW',
      ruleType: 'WILDCARD_DOMAIN',
      pattern: '*.safe.example',
    });

    const okChain = authEngine.evaluate({
      programId: prog.id,
      target: 'https://www.safe.example/login',
      redirectChain: ['https://auth.safe.example/oauth/authorize'],
    });
    assert.equal(okChain.verdict, 'ALLOWED');
    assert.equal(okChain.hopEvaluations.length, 2);

    const badChain = authEngine.evaluate({
      programId: prog.id,
      target: 'https://www.safe.example/redirect',
      redirectChain: ['https://auth.safe.example/step', 'https://outside.untrusted.example/steal'],
    });
    assert.equal(badChain.verdict, 'DENIED');
    assert.equal(badChain.reasonCode, 'REDIRECT_TARGET_DENIED');
    database.close();
  });

  it('enforces per-program rate limits, request budgets, and human approval gates', () => {
    const { database, programService, approvalRepo, authEngine } = setupTestHarness();
    const prog = programService.createProgram({
      name: 'Budgeted Program',
      authorizationStatus: 'AUTHORIZED',
      rateLimitPerMinute: 2,
      requestBudget: 3,
    });
    programService.addScopeRule(prog.id, {
      action: 'ALLOW',
      ruleType: 'WILDCARD_DOMAIN',
      pattern: '*.budget.example',
    });

    // Human approval gate pauses a specific target until approved
    const approval = approvalRepo.create({
      programId: prog.id,
      requestType: 'SCOPE_EXCEPTION',
      title: 'Hold checkout pending review',
      details: 'Verify checkout safety',
      targetRef: 'checkout.budget.example',
    });

    const paused = authEngine.evaluate({
      programId: prog.id,
      target: 'https://checkout.budget.example/pay',
    });
    assert.equal(paused.verdict, 'REQUIRES_HUMAN_APPROVAL');
    assert.equal(paused.reasonCode, 'PENDING_HUMAN_APPROVAL');

    approvalRepo.decide(approval.id, 'APPROVED', 'usr_lead_01', 'Approved for read-only review');
    const afterApprove = authEngine.evaluate({
      programId: prog.id,
      target: 'https://checkout.budget.example/pay',
      consumeBudget: true,
    });
    assert.equal(afterApprove.verdict, 'ALLOWED');
    assert.equal(afterApprove.requestBudgetRemaining, 2);

    // 2nd request within rate-limit window succeeds
    const second = authEngine.evaluate({
      programId: prog.id,
      target: 'https://api.budget.example/items',
      consumeBudget: true,
    });
    assert.equal(second.verdict, 'ALLOWED');
    assert.equal(second.requestBudgetRemaining, 1);

    // 3rd request hits rateLimitPerMinute = 2
    const rateBlocked = authEngine.evaluate({
      programId: prog.id,
      target: 'https://api.budget.example/items',
      consumeBudget: true,
    });
    assert.equal(rateBlocked.verdict, 'DENIED');
    assert.equal(rateBlocked.reasonCode, 'RATE_LIMIT_EXCEEDED');

    // Reset rate limiter window and exhaust final budget unit
    authEngine.resetRateLimiter(prog.id);
    const third = authEngine.evaluate({
      programId: prog.id,
      target: 'https://api.budget.example/items',
      consumeBudget: true,
    });
    assert.equal(third.verdict, 'ALLOWED');
    assert.equal(third.requestBudgetRemaining, 0);

    const budgetExhausted = authEngine.evaluate({
      programId: prog.id,
      target: 'https://api.budget.example/items',
    });
    assert.equal(budgetExhausted.verdict, 'DENIED');
    assert.equal(budgetExhausted.reasonCode, 'REQUEST_BUDGET_EXHAUSTED');

    database.close();
  });
});
