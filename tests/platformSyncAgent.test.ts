import assert from 'node:assert/strict';
import test from 'node:test';
import {
  classifyTargetToScopeRule,
  extractHandleAndPlatform,
  parsePlatformScopeExport,
  PlatformSyncAgent,
} from '../src/server/agents/platformSyncAgent.ts';
import { createServerContainer } from '../src/server/app.ts';
import { BountyDatabase } from '../src/server/db/database.ts';

const MOCK_H1_FEED = JSON.stringify([
  {
    handle: 'acme_cloud',
    name: 'Acme Cloud Bug Bounty',
    url: 'https://hackerone.com/acme_cloud',
    website: 'https://acme.example',
    offers_bounties: true,
    managed_program: true,
    submission_state: 'open',
    targets: {
      in_scope: [
        {
          asset_identifier: '*.acme.example',
          asset_type: 'WILDCARD',
          eligible_for_bounty: true,
          eligible_for_submission: true,
          instruction: 'Core SaaS web platform',
        },
        {
          asset_identifier: 'https://api.acme.example/',
          asset_type: 'URL',
          eligible_for_bounty: true,
          eligible_for_submission: true,
          instruction: 'Public API',
        },
        {
          asset_identifier: 'com.acme.ios.wallet',
          asset_type: 'APPLE_STORE_APP_ID',
          eligible_for_bounty: true,
          eligible_for_submission: true,
          instruction: 'iOS app',
        },
      ],
      out_of_scope: [
        {
          asset_identifier: 'legacy.acme.example',
          asset_type: 'URL',
          eligible_for_bounty: false,
          eligible_for_submission: false,
          instruction: 'Deprecated host',
        },
      ],
    },
  },
]);

const MOCK_BC_FEED = JSON.stringify([
  {
    name: 'Meridian Payments',
    url: 'https://bugcrowd.com/engagements/meridian-pay',
    allows_disclosure: false,
    managed_by_bugcrowd: true,
    safe_harbor: 'full',
    max_payout: 15000,
    targets: {
      in_scope: [
        {
          type: 'api',
          target: 'https://api.meridian.example/v2/*',
          uri: 'https://api.meridian.example/v2/*',
          name: 'Payments API v2',
          ipAddress: '',
        },
        {
          type: 'website',
          target: 'https://portal.meridian.example',
          uri: 'https://portal.meridian.example',
          name: 'Merchant Portal',
          ipAddress: '',
        },
      ],
      out_of_scope: [
        {
          type: 'website',
          target: 'https://marketing.meridian.example',
          uri: 'https://marketing.meridian.example',
          name: 'Marketing site',
          ipAddress: '',
        },
      ],
    },
  },
]);

test('extractHandleAndPlatform parses HackerOne & Bugcrowd URLs and blocks arbitrary hosts', () => {
  assert.deepEqual(extractHandleAndPlatform('https://hackerone.com/shopify', 'bugcrowd'), {
    platform: 'hackerone',
    handle: 'shopify',
  });

  assert.deepEqual(
    extractHandleAndPlatform('https://bugcrowd.com/engagements/tesla-motors', 'hackerone'),
    {
      platform: 'bugcrowd',
      handle: 'tesla-motors',
    },
  );

  assert.throws(
    () => extractHandleAndPlatform('http://169.254.169.254/latest/meta-data', 'hackerone'),
    /hackerone\.com or bugcrowd\.com/i,
  );

  assert.throws(
    () => extractHandleAndPlatform('https://evil.example/hackerone', 'hackerone'),
    /hackerone\.com or bugcrowd\.com/i,
  );
});

test('classifyTargetToScopeRule maps wildcards, API hosts, URL prefixes, CIDRs, and skips mobile app IDs', () => {
  assert.deepEqual(classifyTargetToScopeRule('https://*.acme.example/*', 'WILDCARD'), {
    ruleType: 'WILDCARD_DOMAIN',
    normalizedPattern: '*.acme.example',
  });

  assert.deepEqual(classifyTargetToScopeRule('https://api.acme.example/', 'API'), {
    ruleType: 'API_HOST',
    normalizedPattern: 'api.acme.example',
  });

  assert.deepEqual(classifyTargetToScopeRule('https://portal.acme.example/v2/*', 'URL'), {
    ruleType: 'URL_PREFIX',
    normalizedPattern: 'https://portal.acme.example/v2/',
  });

  assert.deepEqual(classifyTargetToScopeRule('198.51.100.0/24', 'CIDR'), {
    ruleType: 'IP_CIDR',
    normalizedPattern: '198.51.100.0/24',
  });

  assert.equal(classifyTargetToScopeRule('com.acme.ios.wallet', 'APPLE_STORE_APP_ID'), null);
});

test('PlatformSyncAgent searches live catalogs and imports HackerOne & Bugcrowd programs with ALLOW/EXCLUDE rules and agent task tracking', async () => {
  const database = new BountyDatabase(':memory:');
  const container = createServerContainer(database);

  const syncAgent = new PlatformSyncAgent({
    programRepo: container.programRepo,
    programService: container.programService,
    auditRepo: container.auditRepo,
    orchestrator: container.orchestrator,
    fetcher: async (url) => {
      if (url.includes('hackerone_data.json')) {
        return { ok: true, status: 200, text: MOCK_H1_FEED };
      }
      if (url.includes('bugcrowd_data.json')) {
        return { ok: true, status: 200, text: MOCK_BC_FEED };
      }
      return { ok: false, status: 404, text: '' };
    },
  });

  try {
    const search = await syncAgent.searchCatalog({ platform: 'all', query: 'meridian' });
    assert.equal(search.hackeroneCount, 1);
    assert.equal(search.bugcrowdCount, 1);
    assert.equal(search.items.length, 1);
    assert.equal(search.items[0].platform, 'bugcrowd');
    assert.equal(search.items[0].maxPayout, 15000);

    // Import HackerOne program (defaults safely to DRAFT)
    const h1Imported = await syncAgent.importProgram({
      mode: 'live',
      platform: 'hackerone',
      handleOrUrl: 'https://hackerone.com/acme_cloud',
    });

    assert.equal(h1Imported.createdNewProgram, true);
    assert.equal(h1Imported.program.authorizationStatus, 'DRAFT');
    assert.equal(h1Imported.allowRulesAdded, 2);
    assert.equal(h1Imported.excludeRulesAdded, 1);
    assert.equal(h1Imported.nonNetworkAssetsDocumented.length, 1);
    assert.ok(h1Imported.agentTaskId.startsWith('tsk_'));

    const tasks = container.orchestrator.listTasks(h1Imported.program.id);
    assert.ok(
      tasks.some(
        (t) =>
          t.agentName === 'ProgramIntelligenceAgent' &&
          t.taskType === 'IMPORT_PLATFORM_PROGRAM' &&
          t.status === 'COMPLETED',
      ),
    );

    // Import Bugcrowd program with explicit user authorization opt-in
    const bcImported = await syncAgent.importProgram({
      mode: 'live',
      platform: 'bugcrowd',
      handleOrUrl: 'https://bugcrowd.com/engagements/meridian-pay',
      authorizeImmediately: true,
    });

    assert.equal(bcImported.program.authorizationStatus, 'AUTHORIZED');
    assert.equal(bcImported.allowRulesAdded, 2);
    assert.equal(bcImported.excludeRulesAdded, 1);
  } finally {
    database.close();
  }
});

test('parsePlatformScopeExport supports HackerOne CSV and Burp Suite JSON scope downloads for private programs', () => {
  const csv = [
    'identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission',
    '*.private-corp.example,WILDCARD,"Primary web apps",true,true',
    'staging.private-corp.example,URL,"Do not test staging",false,false',
  ].join('\n');

  const parsedCsv = parsePlatformScopeExport('hackerone', csv, 'Private Corp');
  assert.equal(parsedCsv.name, 'Private Corp');
  assert.equal(parsedCsv.targets.length, 2);
  assert.equal(parsedCsv.targets[0].inScope, true);
  assert.equal(parsedCsv.targets[1].inScope, false);

  const burpJson = JSON.stringify({
    target: {
      scope: {
        include: [{ enabled: true, host: '^.*\\.private-corp\\.example$' }],
        exclude: [{ enabled: true, host: '^legacy\\.private-corp\\.example$' }],
      },
    },
  });

  const parsedBurp = parsePlatformScopeExport('hackerone', burpJson, 'Private Burp Import');
  assert.equal(parsedBurp.targets.length, 2);
  assert.equal(parsedBurp.targets[0].identifier, '*.private-corp.example');
  assert.equal(parsedBurp.targets[0].inScope, true);
  assert.equal(parsedBurp.targets[1].identifier, 'legacy.private-corp.example');
  assert.equal(parsedBurp.targets[1].inScope, false);
});
