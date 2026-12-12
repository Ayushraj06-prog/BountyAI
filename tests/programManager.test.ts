import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { BountyDatabase } from '../src/server/db/database.ts';
import { SCHEMA_TABLES } from '../src/server/db/schema.ts';
import { createServerContainer } from '../src/server/app.ts';

describe('Database & ProgramManager — Phase 1 persistence and policy lifecycle', () => {
  it('provisions all 21 domain tables in SQLite', () => {
    const database = new BountyDatabase(':memory:');
    const existing = database.getExistingTables();
    for (const tableName of SCHEMA_TABLES) {
      assert.ok(existing.includes(tableName), `Missing expected table: ${tableName}`);
    }
    assert.equal(SCHEMA_TABLES.length, 21);
    database.close();
  });

  it('manages program CRUD, policy import, ambiguity approvals, and audit logging', () => {
    const database = new BountyDatabase(':memory:');
    const { programService, approvalRepo, auditRepo } = createServerContainer(database);

    const created = programService.createProgram({
      name: 'CloudVault Security',
      platform: 'Direct',
      authorizationStatus: 'AUTHORIZED',
      rateLimitPerMinute: 45,
      requestBudget: 1500,
    });

    assert.equal(created.name, 'CloudVault Security');
    assert.equal(created.authorizationStatus, 'AUTHORIZED');

    const policyImport = programService.importPolicy(
      created.id,
      `In-Scope:
- *.cloudvault.example
- 198.51.100.0/24
Out-of-Scope:
- billing.cloudvault.example
Restrictions:
- Third-party OAuth integrations may be tested on a case-by-case basis.`,
      true,
    );

    assert.equal(policyImport.policy.version, 1);
    assert.equal(policyImport.addedRules.length, 3);
    assert.ok(policyImport.createdApprovals >= 1);

    const pendingApprovals = approvalRepo.list('PENDING');
    assert.ok(pendingApprovals.length >= 1);

    // Resolve all ambiguity flags on policy
    let updatedPolicy = policyImport.policy;
    for (const flag of policyImport.policy.ambiguityFlags) {
      const next = programService.resolveAmbiguityFlag(created.id, flag.id);
      assert.ok(next);
      updatedPolicy = next;
    }
    assert.equal(updatedPolicy.reviewStatus, 'APPROVED');

    // Verify audit logs captured program creation, policy import, and ambiguity resolution
    const logs = auditRepo.list({ programId: created.id });
    const actions = new Set(logs.map((l) => l.action));
    assert.ok(actions.has('PROGRAM_CREATED'));
    assert.ok(actions.has('POLICY_IMPORTED'));
    assert.ok(actions.has('POLICY_AMBIGUITY_RESOLVED'));

    database.close();
  });
});
