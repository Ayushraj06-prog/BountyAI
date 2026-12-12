import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  matchesUrlPrefix,
  matchesWildcardDomain,
  normalizeScopePattern,
  parsePolicyText,
} from '../src/server/security/scopeParser.ts';

describe('ScopeParser — normalization & boundary matching', () => {
  it('enforces strict DNS label-boundary wildcard matching', () => {
    const wc = normalizeScopePattern('WILDCARD_DOMAIN', '*.Example.COM.');
    assert.equal(wc, '*.example.com');

    assert.equal(matchesWildcardDomain('api.example.com', wc), true);
    assert.equal(matchesWildcardDomain('v2.staging.example.com', wc), true);

    // Must NOT match apex, suffix spoof, or trailing domain spoof
    assert.equal(matchesWildcardDomain('example.com', wc), false);
    assert.equal(matchesWildcardDomain('notexample.com', wc), false);
    assert.equal(matchesWildcardDomain('evil-example.com', wc), false);
    assert.equal(matchesWildcardDomain('example.com.attacker.test', wc), false);
  });

  it('rejects overly broad or malformed wildcard patterns', () => {
    assert.throws(() => normalizeScopePattern('WILDCARD_DOMAIN', '*.com'));
    assert.throws(() => normalizeScopePattern('WILDCARD_DOMAIN', '*.*.example.com'));
    assert.throws(() => normalizeScopePattern('WILDCARD_DOMAIN', 'example.com'));
  });

  it('enforces strict scheme, host, port, and path-segment boundaries on URL prefixes', () => {
    const prefix = normalizeScopePattern('URL_PREFIX', 'https://API.Example.com/v2');
    assert.equal(prefix, 'https://api.example.com/v2');

    assert.equal(matchesUrlPrefix(new URL('https://api.example.com/v2'), prefix), true);
    assert.equal(matchesUrlPrefix(new URL('https://api.example.com/v2/users/42'), prefix), true);

    // Path boundary spoof (/v20 must not match /v2)
    assert.equal(matchesUrlPrefix(new URL('https://api.example.com/v20/users'), prefix), false);
    // Scheme mismatch
    assert.equal(matchesUrlPrefix(new URL('http://api.example.com/v2/users'), prefix), false);
    // Port mismatch
    assert.equal(matchesUrlPrefix(new URL('https://api.example.com:8443/v2/users'), prefix), false);
  });

  it('normalizes IPv4 and IPv6 CIDRs and rejects invalid ranges', () => {
    assert.equal(normalizeScopePattern('IP_CIDR', '198.51.100.12'), '198.51.100.12/32');
    assert.equal(normalizeScopePattern('IP_CIDR', '198.51.100.0/24'), '198.51.100.0/24');
    assert.throws(() => normalizeScopePattern('IP_CIDR', '198.51.100.0/33'));
    assert.throws(() => normalizeScopePattern('IP_CIDR', 'not-an-ip'));
  });

  it('parses policy prose into allow rules, exclusions, restrictions, and ambiguity flags', () => {
    const raw = `
In-Scope Assets:
- *.finbank.example
- api.finbank.example
- https://portal.finbank.example/v2/
- 203.0.113.0/24

Out-of-Scope Exclusions:
- internal.finbank.example
- *.corp.finbank.example

Testing Restrictions:
- Do not perform denial of service or brute force attacks.
- Third-party payment widgets may be tested on a case-by-case basis with prior notice.
`;

    const parsed = parsePolicyText(raw);

    const allowPatterns = parsed.candidates
      .filter((c) => c.action === 'ALLOW')
      .map((c) => c.normalizedPattern);
    const excludePatterns = parsed.candidates
      .filter((c) => c.action === 'EXCLUDE')
      .map((c) => c.normalizedPattern);

    assert.ok(allowPatterns.includes('*.finbank.example'));
    assert.ok(allowPatterns.includes('api.finbank.example'));
    assert.ok(allowPatterns.includes('https://portal.finbank.example/v2/'));
    assert.ok(allowPatterns.includes('203.0.113.0/24'));

    assert.ok(excludePatterns.includes('internal.finbank.example'));
    assert.ok(excludePatterns.includes('*.corp.finbank.example'));

    assert.ok(parsed.testingRestrictions.length >= 1);
    assert.ok(parsed.ambiguityFlags.some((f) => f.severity === 'HIGH'));
  });
});
