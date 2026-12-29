/**
 * Removes credentials from anything that is about to be logged or stored for operators.
 */

import type { Request } from 'express';

const REDACTED = '[REDACTED]';

/** Credential formats this application issues, plus the ones that commonly pass through it. */
const TOKEN_PATTERNS: Array<[RegExp, string]> = [
  [/\bext_[A-Za-z0-9_-]{8,}/g, `ext_${REDACTED}`],
  [/\bbv_[A-Za-z0-9_-]{8,}/g, `bv_${REDACTED}`],
  [/\bivs_[A-Za-z0-9_-]{8,}/g, `ivs_${REDACTED}`],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g, `jwt_${REDACTED}`],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, `$1 ${REDACTED}`],
  // user:password@host in connection strings and URLs
  [/(\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]*:)[^\s@/]+(@)/gi, `$1${REDACTED}$2`],
  // The share token is whatever follows /share/, including malformed or partial ones
  [/(\/share\/)[^/?#\s"']+/gi, `$1${REDACTED}`],
];

export function scrubText(text: string): string {
  let result = text;
  for (const [pattern, replacement] of TOKEN_PATTERNS) result = result.replace(pattern, replacement);
  return result;
}

const SENSITIVE_KEY =
  /^(value|newValue|secret|payload|password|passphrase|pin|token|otp|totpCode|recoveryCodes?|iv|kek|dek|dekIv|authTag|dekAuthTag|cookie|authorization)$|(password|passphrase|secret|token|cookie|privateKey|masterKey|apiKey|encryptedData|encryptedDek)$/i;

export function sanitizeForLog(value: unknown, depth = 0): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return scrubText(value);
  if (typeof value === 'bigint') return value.toString();
  if (typeof value !== 'object') return value;
  if (depth > 6) return '[TRUNCATED]';
  if (value instanceof Date) return value.toISOString();
  if (value instanceof Error) return { name: value.name, message: scrubText(value.message) };
  if (Array.isArray(value)) return value.map(item => sanitizeForLog(item, depth + 1));

  const result: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    // Booleans and numbers such as { secret: true } or { token: 3 } carry no credential.
    const isCredential = SENSITIVE_KEY.test(key) && (typeof item === 'string' || (typeof item === 'object' && item !== null));
    result[key] = isCredential ? REDACTED : sanitizeForLog(item, depth + 1);
  }
  return result;
}

/** Request path for logs and audit records: no query string and no credentials. */
export function safeRequestPath(req: Pick<Request, 'originalUrl' | 'path'>): string {
  const path = (req.originalUrl || req.path || '/').split(/[?#]/)[0];
  let readable = path;
  try {
    readable = decodeURIComponent(path);
  } catch {
    // keep the encoded form
  }
  // Decoding first means an encoded token cannot slip past the patterns.
  return scrubText(readable)
    .replace(/\p{Cc}/gu, '')
    .slice(0, 300);
}
