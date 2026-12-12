import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { BountyDatabase } from '../src/server/db/database.ts';
import { createServerContainer } from '../src/server/app.ts';
import { analyzeGraphqlSchema } from '../src/server/analyzers/graphqlAnalyzer.ts';
import { mapToBugcrowdVrt } from '../src/server/agents/reportGenerationAgent.ts';

describe('Pro Bug-Bounty Workbench — GraphQL, Surface Diff, OWASP Checklists, Bounty Tracker, Search & Backup', () => {
  it('analyzes GraphQL SDL and Introspection JSON for BFLA, IDOR, sensitive fields, and cycles', () => {
    const sdl = `
      type Query {
        invoice(invoiceId: ID!): Invoice
      }
      type Mutation {
        promoteUserToAdmin(userId: ID!, role: String!): User
      }
      type User {
        id: ID!
        email: String!
        passwordHash: String
        organization: Organization
      }
      type Organization {
        id: ID!
        members: [User!]!
      }
      type Invoice {
        id: ID!
        iban: String
        owner: User
      }
    `;

    const sdlRes = analyzeGraphqlSchema(sdl);
    assert.equal(sdlRes.formatDetected, 'SDL');
    assert.equal(sdlRes.queryCount, 1);
    assert.equal(sdlRes.mutationCount, 1);
    assert.ok(sdlRes.highRiskLeads.some((l) => l.operationName === 'promoteUserToAdmin'));
    assert.ok(sdlRes.highRiskLeads.some((l) => l.operationName === 'invoice'));
    assert.ok(sdlRes.sensitiveTypeFields.some((f) => f.fieldName === 'passwordHash'));
    assert.ok(sdlRes.sensitiveTypeFields.some((f) => f.fieldName === 'iban'));
    assert.ok(sdlRes.circularNestingPaths.length >= 1);

    const introspection = JSON.stringify({
      data: {
        __schema: {
          queryType: { name: 'Query' },
          mutationType: { name: 'Mutation' },
          types: [
            {
              kind: 'OBJECT',
              name: 'Query',
              fields: [
                {
                  name: 'getAccount',
                  args: [{ name: 'accountId', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'ID' } } }],
                  type: { kind: 'OBJECT', name: 'Account' },
                },
              ],
            },
            {
              kind: 'OBJECT',
              name: 'Mutation',
              fields: [
                {
                  name: 'deleteOrganization',
                  args: [{ name: 'orgId', type: { kind: 'SCALAR', name: 'ID' } }],
                  type: { kind: 'SCALAR', name: 'Boolean' },
                },
              ],
            },
            {
              kind: 'OBJECT',
              name: 'Account',
              fields: [
                { name: 'id', args: [], type: { kind: 'SCALAR', name: 'ID' } },
                { name: 'apiKey', args: [], type: { kind: 'SCALAR', name: 'String' } },
                { name: 'parent', args: [], type: { kind: 'OBJECT', name: 'Account' } },
              ],
            },
          ],
        },
      },
    });

    const jsonRes = analyzeGraphqlSchema(introspection);
    assert.equal(jsonRes.formatDetected, 'INTROSPECTION_JSON');
    assert.equal(jsonRes.queryCount, 1);
    assert.equal(jsonRes.mutationCount, 1);
    assert.ok(jsonRes.sensitiveTypeFields.some((f) => f.fieldName === 'apiKey'));
    assert.ok(jsonRes.circularNestingPaths.some((p) => p.includes('Account.parent -> Account')));
  });

  it('captures surface baselines and accurately diffs added/removed scope, assets, and endpoints', () => {
    const database = new BountyDatabase(':memory:');
    const { programService, assetAgent, endpointAgent, proWorkbench } = createServerContainer(database);

    const prog = programService.createProgram({
      name: 'DiffTarget Security',
      platform: 'HackerOne',
      authorizationStatus: 'AUTHORIZED',
    });
    programService.addScopeRule(prog.id, {
      action: 'ALLOW',
      ruleType: 'WILDCARD_DOMAIN',
      pattern: '*.difftarget.example',
    });

    const baseline = proWorkbench.captureSnapshot(prog.id, 'Initial Sync');
    assert.equal(baseline.scopeCount, 1);
    assert.equal(baseline.assetCount, 0);

    // Add new scope rule, asset, and endpoint after baseline
    programService.addScopeRule(prog.id, {
      action: 'ALLOW',
      ruleType: 'DOMAIN',
      pattern: 'beta.difftarget.example',
    });
    assetAgent.importDiscoveryOutput(prog.id, 'subfinder', 'beta.difftarget.example\napi.difftarget.example');
    endpointAgent.importEndpoints(
      prog.id,
      'katana',
      'https://api.difftarget.example/v2/invoices/42?user_id=9',
    );

    const diff = proWorkbench.diffAgainstSnapshot(prog.id, baseline.id);
    assert.equal(diff.addedScopeRules.length, 1);
    assert.equal(diff.addedAssets.length, 2);
    assert.equal(diff.addedEndpoints.length, 1);
    assert.equal(diff.totalAdded, 4);
    assert.equal(diff.totalRemoved, 0);

    database.close();
  });

  it('generates endpoint-tailored OWASP checklists and persists redacted notes', () => {
    const database = new BountyDatabase(':memory:');
    const { programService, endpointAgent, endpointRepo, proWorkbench } = createServerContainer(database);

    const prog = programService.createProgram({
      name: 'Checklist Corp',
      platform: 'Bugcrowd',
      authorizationStatus: 'AUTHORIZED',
    });
    programService.addScopeRule(prog.id, {
      action: 'ALLOW',
      ruleType: 'WILDCARD_DOMAIN',
      pattern: '*.checklist.example',
    });
    endpointAgent.importEndpoints(
      prog.id,
      'katana',
      'https://api.checklist.example/v1/login?redirect_uri=https://checklist.example&account_id=10',
    );

    const endpoints = endpointRepo.listEndpoints(prog.id);
    assert.equal(endpoints.length, 1);
    const ep = endpoints[0];

    const initial = proWorkbench.getEndpointChecklist(prog.id, ep.id);
    assert.ok(initial.items.some((i) => i.checkKey === 'owasp_bola_idor'));
    assert.ok(initial.items.some((i) => i.checkKey === 'owasp_oauth_redirect'));
    assert.ok(initial.items.some((i) => i.checkKey === 'owasp_ssrf_redirect'));

    const updated = proWorkbench.updateChecklistItem({
      programId: prog.id,
      endpointId: ep.id,
      checkKey: 'owasp_bola_idor',
      category: 'IDOR / BOLA',
      title: 'Test horizontal object ownership',
      guidance: 'Compare Account A and B',
      status: 'FLAGGED',
      notes: 'Tested with Authorization: Bearer supersecret_token_value_123456',
    });

    assert.equal(updated.flaggedCount, 1);
    const flaggedItem = updated.items.find((i) => i.checkKey === 'owasp_bola_idor')!;
    assert.equal(flaggedItem.status, 'FLAGGED');
    assert.ok(!flaggedItem.notes.includes('supersecret_token_value_123456'));
    assert.ok(flaggedItem.notes.includes('[REDACTED'));

    database.close();
  });

  it('renders HackerOne & Bugcrowd VRT report templates and tracks bounty submissions & stats', () => {
    const database = new BountyDatabase(':memory:');
    const { programService, findingRepo, reportAgent, proWorkbench } = createServerContainer(database);

    const prog = programService.createProgram({
      name: 'Payout Corp',
      platform: 'Bugcrowd',
      authorizationStatus: 'AUTHORIZED',
    });
    const { finding } = findingRepo.create({
      programId: prog.id,
      title: 'Cross-Tenant Invoice IDOR',
      affectedEndpoint: 'https://api.payout.example/v2/invoices/104',
      vulnerabilityCategory: 'IDOR / BOLA',
      severity: 'HIGH',
      confidenceScore: 0.9,
      cweId: 'CWE-639',
    });

    const vrt = mapToBugcrowdVrt('IDOR / BOLA', 'CWE-639');
    assert.ok(vrt.includes('IDOR'));

    const h1Report = reportAgent.generateReport({
      findingId: finding.id,
      exportFormat: 'MARKDOWN',
      template: 'HACKERONE',
    });
    assert.ok(h1Report.content.includes('| HackerOne Field | Value |'));
    assert.ok(h1Report.content.includes('HackerOne Submission Format'));

    const bcReport = reportAgent.generateReport({
      findingId: finding.id,
      exportFormat: 'MARKDOWN',
      template: 'BUGCROWD',
    });
    assert.ok(bcReport.content.includes('Bugcrowd Submission Metadata'));
    assert.ok(bcReport.content.includes('**VRT Category:**'));

    const sub1 = proWorkbench.createSubmission({
      programId: prog.id,
      findingId: finding.id,
      reportId: bcReport.id,
      platform: 'Bugcrowd',
      externalRef: 'BC-9921',
      title: finding.title,
      vrtCategory: vrt,
      severity: 'HIGH',
      status: 'RESOLVED',
      bountyUsd: 2500,
    });
    proWorkbench.createSubmission({
      programId: prog.id,
      platform: 'HackerOne',
      externalRef: '#881201',
      title: 'Duplicate SSRF lead',
      severity: 'MEDIUM',
      status: 'DUPLICATE',
      bountyUsd: 0,
    });

    const listed = proWorkbench.listSubmissions(prog.id);
    assert.equal(listed.stats.totalSubmissions, 2);
    assert.equal(listed.stats.resolvedCount, 1);
    assert.equal(listed.stats.totalBountyUsd, 2500);
    assert.equal(listed.stats.acceptanceRatePct, 50);

    proWorkbench.updateSubmission(sub1.id, { bountyUsd: 3000 });
    assert.equal(proWorkbench.listSubmissions(prog.id).stats.totalBountyUsd, 3000);

    database.close();
  });

  it('supports global multi-program search and SHA-256 verified backup/restore with tamper protection', () => {
    const db1 = new BountyDatabase(':memory:');
    const c1 = createServerContainer(db1);

    const prog = c1.programService.createProgram({
      name: 'NovaPay Security',
      platform: 'HackerOne',
      authorizationStatus: 'AUTHORIZED',
    });
    c1.programService.addScopeRule(prog.id, {
      action: 'ALLOW',
      ruleType: 'WILDCARD_DOMAIN',
      pattern: '*.novapay.example',
    });
    c1.findingRepo.create({
      programId: prog.id,
      title: 'NovaPay GraphQL Role Escalation',
      affectedEndpoint: 'https://api.novapay.example/graphql',
      vulnerabilityCategory: 'Broken Access Control',
      severity: 'CRITICAL',
      confidenceScore: 0.85,
      cweId: 'CWE-285',
    });

    const searchRes = c1.proWorkbench.globalSearch('novapay');
    assert.ok(searchRes.totalMatches >= 3);
    assert.ok(searchRes.results.some((r) => r.kind === 'PROGRAM'));
    assert.ok(searchRes.results.some((r) => r.kind === 'SCOPE_RULE'));
    assert.ok(searchRes.results.some((r) => r.kind === 'FINDING'));

    const backup = c1.proWorkbench.exportWorkspaceBackup();
    assert.equal(backup.version, 'bountyai-backup-v1');
    assert.equal(backup.counts.programs, 1);
    assert.equal(backup.counts.findings, 1);

    // Restore into a fresh database
    const db2 = new BountyDatabase(':memory:');
    const c2 = createServerContainer(db2);
    const restored = c2.proWorkbench.restoreWorkspaceBackup(backup);
    assert.equal(restored.programsRestored, 1);
    assert.equal(restored.scopeRulesRestored, 1);
    assert.equal(restored.findingsRestored, 1);

    // Restoring again skips already existing records cleanly
    const secondRestore = c2.proWorkbench.restoreWorkspaceBackup(backup);
    assert.equal(secondRestore.programsRestored, 0);
    assert.ok(secondRestore.skippedExisting >= 3);

    // Tampered backup must be rejected by SHA-256 verification
    const tampered = structuredClone(backup);
    tampered.data.programs[0].name = 'Tampered Name';
    assert.throws(
      () => c2.proWorkbench.restoreWorkspaceBackup(tampered),
      /SHA-256 mismatch/,
    );

    db1.close();
    db2.close();
  });
});
