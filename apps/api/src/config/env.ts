import dotenv from 'dotenv';
import fs from 'fs';
import path from 'path';
import { randomBytes } from 'crypto';

dotenv.config({ quiet: true } as dotenv.DotenvConfigOptions);

// Fallback to monorepo root .env when running directly from apps/api
const rootEnvPath = path.resolve(__dirname, '../../../.env');
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath, override: false, quiet: true } as dotenv.DotenvConfigOptions);
}

function readNumber(value: string | undefined, fallback: number): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function readFlag(value: string | undefined, fallback: boolean): boolean {
  const normalized = (value || '').trim().toLowerCase();
  if (!normalized) return fallback;
  return ['true', '1', 'yes', 'on'].includes(normalized);
}

const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PRODUCTION = NODE_ENV === 'production';

/**
 * Outside production a missing signing key is replaced by a random one for this process, so there
 * is never a publicly known default key. Sessions then simply end when the process restarts.
 */
function signingKey(name: 'JWT_SECRET' | 'JWT_REFRESH_SECRET'): string {
  const configured = (process.env[name] || '').trim();
  if (configured || IS_PRODUCTION) return configured;
  return randomBytes(48).toString('base64url');
}

export const config = {
  // App Settings
  NODE_ENV,
  HOST: process.env.HOST || '0.0.0.0',
  PORT: readNumber(process.env.PORT, 8081),
  API_URL: process.env.API_URL || '',
  APP_NAME: 'Infra Vault',
  IS_PRODUCTION,
  TRUST_PROXY: process.env.TRUST_PROXY || 'loopback',

  // In production, credentials are only accepted over TLS (directly or from a trusted proxy that
  // sends X-Forwarded-Proto: https), and cookies are always marked Secure.
  REQUIRE_HTTPS: readFlag(process.env.REQUIRE_HTTPS, IS_PRODUCTION),
  COOKIE_SECURE: readFlag(process.env.REQUIRE_HTTPS, IS_PRODUCTION),

  // Database (PostgreSQL)
  DATABASE_URL:
    process.env.DATABASE_URL ||
    'postgresql://postgres:password@localhost:5432/infravault',

  // Redis Cache (Rate Limiting)
  REDIS_URL: process.env.REDIS_URL || 'redis://localhost:6379',

  // Security & Auth. The *_PREVIOUS keys only verify tokens; set them during a key rotation.
  JWT_SECRET: signingKey('JWT_SECRET'),
  JWT_REFRESH_SECRET: signingKey('JWT_REFRESH_SECRET'),
  JWT_SECRET_PREVIOUS: (process.env.JWT_SECRET_PREVIOUS || '').trim(),
  JWT_REFRESH_SECRET_PREVIOUS: (process.env.JWT_REFRESH_SECRET_PREVIOUS || '').trim(),

  // Envelope encryption master key (KEK). KEK_KEY is an older alias and wins when both are set.
  ENCRYPTION_MASTER_KEY: (process.env.KEK_KEY || process.env.ENCRYPTION_MASTER_KEY || '').trim(),
  // Set to true once `npm run crypto:upgrade` reports no legacy records, to refuse unbound ones.
  REQUIRE_BOUND_CIPHERTEXT: readFlag(process.env.REQUIRE_BOUND_CIPHERTEXT, false),

  // Optional dedicated HMAC signing secret for the audit log chain (derived from the KEK if unset)
  AUDIT_HMAC_SECRET: (process.env.AUDIT_HMAC_SECRET || '').trim(),

  // Development helper: print login OTPs to the API log. Ignored in production.
  PRINT_OTP_IN_LOG: !IS_PRODUCTION && readFlag(process.env.PRINT_OTP_IN_LOG, false),
};

// Backward compat
export const env = config;

const MIN_KEY_LENGTH = 32; // HS256 needs a key of at least 256 bits
const MIN_DISTINCT_CHARACTERS = 10;
const PLACEHOLDER_PATTERN =
  /change[-_ ]?me|placeholder|example|replace[-_ ]?(me|this)|your[-_ ]|^(secret|password|default|admin|test|dev)[-_ ]?/i;

function isRepeatedUnit(value: string): boolean {
  // "abcabcabc" -> true. A value that is a shorter string repeated occurs inside itself doubled.
  return value.length > 1 && (value + value).indexOf(value, 1) < value.length;
}

function describeWeakness(value: string): string | null {
  if (PLACEHOLDER_PATTERN.test(value)) return 'is still a placeholder value';
  if (value.length < MIN_KEY_LENGTH) return `is too short (needs at least ${MIN_KEY_LENGTH} characters)`;
  if (isRepeatedUnit(value) || new Set(value).size < MIN_DISTINCT_CHARACTERS) {
    return 'is too predictable (use a randomly generated value)';
  }
  return null;
}

/**
 * Lists everything wrong with the configured keys. Messages name the variable and the reason,
 * never the value, so they are safe to log.
 */
export function findKeyProblems(source: NodeJS.ProcessEnv = process.env): string[] {
  const read = (name: string) => (source[name] || '').trim();
  const masterKey = read('KEK_KEY') || read('ENCRYPTION_MASTER_KEY');
  const problems: string[] = [];

  for (const name of ['JWT_SECRET', 'JWT_REFRESH_SECRET']) {
    const value = read(name);
    const weakness = value ? describeWeakness(value) : 'is missing';
    if (weakness) problems.push(`${name} ${weakness}`);
  }
  for (const name of ['JWT_SECRET_PREVIOUS', 'JWT_REFRESH_SECRET_PREVIOUS', 'AUDIT_HMAC_SECRET']) {
    const value = read(name);
    const weakness = value ? describeWeakness(value) : null;
    if (weakness) problems.push(`${name} ${weakness}`);
  }

  if (!masterKey) problems.push('ENCRYPTION_MASTER_KEY is missing');
  else if (!/^[a-fA-F0-9]{64}$/.test(masterKey)) problems.push('ENCRYPTION_MASTER_KEY must be 64 hex characters');
  else {
    const weakness = describeWeakness(masterKey);
    if (weakness) problems.push(`ENCRYPTION_MASTER_KEY ${weakness}`);
  }
  if (read('KEK_KEY') && read('ENCRYPTION_MASTER_KEY') && read('KEK_KEY') !== read('ENCRYPTION_MASTER_KEY')) {
    problems.push('KEK_KEY and ENCRYPTION_MASTER_KEY are both set but differ (KEK_KEY is the one in use; remove the other)');
  }

  const named: Array<[string, string]> = [
    ['JWT_SECRET', read('JWT_SECRET')],
    ['JWT_REFRESH_SECRET', read('JWT_REFRESH_SECRET')],
    ['JWT_SECRET_PREVIOUS', read('JWT_SECRET_PREVIOUS')],
    ['JWT_REFRESH_SECRET_PREVIOUS', read('JWT_REFRESH_SECRET_PREVIOUS')],
    ['ENCRYPTION_MASTER_KEY', masterKey],
    ['AUDIT_HMAC_SECRET', read('AUDIT_HMAC_SECRET')],
  ];
  for (let i = 0; i < named.length; i++) {
    for (let j = i + 1; j < named.length; j++) {
      if (named[i][1] && named[i][1].toLowerCase() === named[j][1].toLowerCase()) {
        problems.push(`${named[i][0]} and ${named[j][0]} must not share the same value`);
      }
    }
  }
  return problems;
}

/**
 * Refuses to start a production instance with unsafe keys. Elsewhere problems are returned so the
 * caller can log them, except for a missing or malformed master key: running without one would
 * make stored credentials unreadable or protected by nothing.
 */
export function assertRuntimeConfig(): string[] {
  const problems = findKeyProblems();
  const fatal = config.IS_PRODUCTION
    ? problems
    : problems.filter(p => /^ENCRYPTION_MASTER_KEY (is missing|must be 64 hex)/.test(p));

  if (fatal.length > 0) {
    throw new Error(
      `Unsafe key configuration, refusing to start:\n - ${fatal.join('\n - ')}\n` +
        'Generate new values with scripts/generate-secrets.sh and set them in .env. ' +
        'Do not replace ENCRYPTION_MASTER_KEY of an existing installation this way: ' +
        'its data can only be read with the current key (use the re-wrap function in System Settings).',
    );
  }
  return problems;
}
