const SENSITIVE_KEY_PATTERN =
  /(authorization|cookie|set-cookie|x-api-key|api[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|secret|password|passwd|session[-_]?id|private[-_]?key|csrf[-_]?token)/i;

const REDACTED = '[REDACTED]';

/**
 * Redacts credentials, bearer tokens, JWTs, cookies, and sensitive query parameters
 * from free-form text (HTTP requests, logs, URLs, or evidence snippets).
 */
export function redactSensitiveText(input: string): string {
  if (!input) return input;

  let output = input;

  // 1. Redact HTTP Authorization, Cookie, Set-Cookie, and API key headers
  output = output.replace(
    /^([ \t]*(?:Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token|X-Access-Token)[ \t]*:[ \t]*)(.+)$/gim,
    `$1${REDACTED}`,
  );

  // 2. Redact Bearer tokens anywhere in text
  output = output.replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, `$1${REDACTED}`);

  // 3. Redact JWTs (three base64url segments starting with eyJ)
  output = output.replace(
    /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g,
    REDACTED,
  );

  // 4. Redact URL basic-auth credentials (scheme://user:pass@host)
  output = output.replace(/(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, `$1${REDACTED}:${REDACTED}@`);

  // 5. Redact sensitive query string parameters (?api_key=..., &token=..., &password=...)
  output = output.replace(
    /([?&](?:api_?key|access_?token|refresh_?token|token|secret|password|passwd|session_?id|auth)=)([^&#\s]+)/gi,
    `$1${REDACTED}`,
  );

  // 6. Redact common prefixed provider tokens (sk-, ghp_, AIza, xoxb-, AKIA)
  output = output.replace(
    /\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[0-9A-Za-z-]{10,}|AKIA[0-9A-Z]{16})\b/g,
    REDACTED,
  );

  return output;
}

/**
 * Recursively redacts sensitive fields and embedded secret strings inside objects/arrays.
 */
export function redactSensitiveObject<T>(value: T): T {
  if (value === null || value === undefined) return value;

  if (typeof value === 'string') {
    return redactSensitiveText(value) as unknown as T;
  }

  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveObject(item)) as unknown as T;
  }

  if (typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        result[key] = REDACTED;
      } else {
        result[key] = redactSensitiveObject(val);
      }
    }
    return result as T;
  }

  return value;
}
