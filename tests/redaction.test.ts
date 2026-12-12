import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { redactSensitiveObject, redactSensitiveText } from '../src/server/security/redaction.ts';

describe('Sensitive Data Redaction Engine', () => {
  it('redacts HTTP headers, Bearer tokens, JWTs, URL credentials, and query secrets', () => {
    const rawHttp = [
      'GET /api/v1/account?api_key=secret123&token=abc999 HTTP/1.1',
      'Host: api.acmecloud.example',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      'Cookie: session_id=supersecretcookie; theme=light',
      'X-API-Key: sk-test-999999999999999999',
      'Origin: https://admin:topsecret@portal.acmecloud.example',
    ].join('\n');

    const redacted = redactSensitiveText(rawHttp);

    assert.equal(redacted.includes('secret123'), false);
    assert.equal(redacted.includes('abc999'), false);
    assert.equal(redacted.includes('supersecretcookie'), false);
    assert.equal(redacted.includes('SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'), false);
    assert.equal(redacted.includes('topsecret'), false);
    assert.ok(redacted.includes('Authorization: [REDACTED]'));
    assert.ok(redacted.includes('Cookie: [REDACTED]'));
    assert.ok(redacted.includes('X-API-Key: [REDACTED]'));
  });

  it('redacts sensitive keys recursively inside structured objects', () => {
    const input = {
      target: 'https://api.example.com/v1?access_token=mysecret',
      headers: {
        Authorization: 'Bearer my-bearer-token-value',
        Accept: 'application/json',
      },
      nested: {
        password: 'plaintext-password',
        safeField: 'visible',
      },
    };

    const output = redactSensitiveObject(input);
    assert.equal(output.headers.Authorization, '[REDACTED]');
    assert.equal(output.headers.Accept, 'application/json');
    assert.equal(output.nested.password, '[REDACTED]');
    assert.equal(output.nested.safeField, 'visible');
    assert.equal(output.target.includes('mysecret'), false);
  });
});
