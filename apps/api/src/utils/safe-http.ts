/**
 * Requests to identity providers, and the check of the tokens they sign.
 *
 * - The host name is resolved once, the address is checked and then used for the connection itself,
 *   so a name that changes its answer in between gains nothing. Private networks need the consent
 *   of an administrator; cloud metadata and reserved ranges are never reachable.
 * - https only. Plain http is accepted inside a private network that an administrator has allowed.
 * - No redirects, at most 512 KB, and one deadline for the complete request.
 * - Tokens are accepted with asymmetric signatures only, never HS* or "none".
 */

import crypto from 'crypto';
import dns from 'dns/promises';
import http from 'http';
import https from 'https';
import net from 'net';
import jwt from 'jsonwebtoken';
import { config } from '../config/env';
import { classifyAddress, ResolvedAddress } from './address-rules';

const MAX_BODY_BYTES = 512 * 1024;
const REQUEST_TIMEOUT_MS = 8_000;

export const ALLOWED_EXTERNAL_JWT_ALGS: jwt.Algorithm[] = [
  'RS256',
  'RS384',
  'RS512',
  'ES256',
  'ES384',
  'ES512',
  'PS256',
  'PS384',
  'PS512',
];

export interface JwkKey {
  kty: string;
  kid?: string;
  use?: string;
  alg?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
}

/**
 * A sign-in through an outside system that did not work. The message may be shown to anybody. What
 * went wrong in detail is for the log and for the administrator who tests the connection.
 */
export class ExternalAuthError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number = 400,
    public readonly auditAction?: string,
    public readonly detail?: string,
  ) {
    super(message);
  }

  get status(): number {
    return this.statusCode;
  }

  get code(): string | undefined {
    return this.auditAction;
  }
}

const unreachable = (detail: string, status = 502): ExternalAuthError =>
  new ExternalAuthError(
    'The identity provider could not be reached or gave an unexpected answer.',
    status,
    undefined,
    detail,
  );

const blocked = (detail: string): ExternalAuthError =>
  new ExternalAuthError(
    'This identity provider address is not allowed.',
    400,
    'EXTERNAL_URL_SSRF_BLOCKED',
    detail,
  );

async function resolveTarget(rawUrl: string, allowInternal: boolean): Promise<{ url: URL; address: ResolvedAddress }> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw blocked('Not a valid URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw blocked('The URL must start with https://');
  if (url.username || url.password) throw blocked('The URL must not contain a user name or password');

  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const addresses: ResolvedAddress[] = net.isIP(hostname)
    ? [{ address: hostname, family: net.isIPv6(hostname) ? 6 : 4 }]
    : ((await dns.lookup(hostname, { all: true }).catch(() => [])) as ResolvedAddress[]);
  if (addresses.length === 0) throw unreachable(`The host name ${hostname} could not be resolved`);

  const kinds = addresses.map(classifyAddress);
  // Inside a container the loopback address is this server itself, never an identity provider
  const usable = { public: true, private: allowInternal, loopback: allowInternal && !config.IS_PRODUCTION, forbidden: false };
  const refused = kinds.find(kind => !usable[kind]);
  if (refused) {
    throw blocked(
      refused === 'private'
        ? 'The address is in a private network. Allow internal addresses for it in the settings.'
        : 'The address is reserved, a metadata service or this server itself',
    );
  }
  if (url.protocol === 'http:' && kinds.includes('public')) throw blocked('Public addresses need https://');
  return { url, address: addresses[0] };
}

export async function safeHttpRequest(
  rawUrl: string,
  options: {
    method?: 'GET' | 'POST';
    headers?: Record<string, string>;
    body?: string;
    allowInternal: boolean;
  },
): Promise<{ status: number; bodyText: string }> {
  const signal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const timedOut = new Promise<never>((_resolve, reject) => {
    signal.addEventListener('abort', () => reject(unreachable('The provider did not answer in time', 504)), { once: true });
  });
  timedOut.catch(() => undefined);

  const { url, address } = await Promise.race([resolveTarget(rawUrl, options.allowInternal), timedOut]);
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'InfraVault-Identity/2.0',
    ...options.headers,
    ...(options.body !== undefined ? { 'Content-Length': Buffer.byteLength(options.body).toString() } : {}),
  };

  const answer = new Promise<{ status: number; bodyText: string }>((resolve, reject) => {
    const client = url.protocol === 'https:' ? https : http;
    const request = client.request(
      url,
      {
        method: options.method || 'GET',
        headers,
        agent: false,
        signal,
        // Connect to the address that was checked instead of asking DNS again
        lookup: (_host, lookupOptions, callback) => {
          if (lookupOptions.all) {
            (callback as unknown as (err: null, addresses: ResolvedAddress[]) => void)(null, [address]);
          } else {
            callback(null, address.address, address.family);
          }
        },
      },
      response => {
        const status = response.statusCode || 0;
        const chunks: Buffer[] = [];
        let size = 0;
        if (status >= 300 && status < 400) {
          reject(unreachable('The provider answered with a redirect, which is not followed'));
          response.destroy();
          return;
        }
        response.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_BODY_BYTES) {
            reject(unreachable('The answer is larger than 512 KB'));
            response.destroy();
            return;
          }
          chunks.push(chunk);
        });
        response.on('end', () => resolve({ status, bodyText: Buffer.concat(chunks).toString('utf8') }));
        response.on('error', err => reject(unreachable(err.message)));
      },
    );
    request.on('error', err => reject(unreachable(err.message)));
    request.end(options.body);
  });
  answer.catch(() => undefined);
  return Promise.race([answer, timedOut]);
}

function parseJson<T>(bodyText: string): T {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw unreachable('The answer is not JSON');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw unreachable('The answer is not a JSON object');
  }
  return parsed as T;
}

export async function safeFetchJson<T = Record<string, unknown>>(
  rawUrl: string,
  options: { allowInternal: boolean; headers?: Record<string, string> },
): Promise<T> {
  const { status, bodyText } = await safeHttpRequest(rawUrl, options);
  if (status < 200 || status >= 300) throw unreachable(`The provider answered with HTTP ${status}`);
  return parseJson<T>(bodyText);
}

export async function safePostFormJson<T = Record<string, unknown>>(
  rawUrl: string,
  params: Record<string, string>,
  options: { allowInternal: boolean; headers?: Record<string, string> },
): Promise<T> {
  const { status, bodyText } = await safeHttpRequest(rawUrl, {
    method: 'POST',
    body: new URLSearchParams(params).toString(),
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...options.headers },
    allowInternal: options.allowInternal,
  });
  if (status < 200 || status >= 300) {
    let reason = `HTTP ${status}`;
    try {
      const { error, error_description } = JSON.parse(bodyText) as { error?: unknown; error_description?: unknown };
      reason = String(error_description || error || reason).slice(0, 200);
    } catch {
      // the status has to do
    }
    throw new ExternalAuthError('The identity provider did not accept the sign-in.', 401, undefined, reason);
  }
  return parseJson<T>(bodyText);
}

// ─── Signing keys ────────────────────────────────────────────────────────────

const JWKS_CACHE_MS = 5 * 60 * 1000;
/** Tokens with unknown key ids must not make this server ask the provider over and over. */
const JWKS_REFRESH_PAUSE_MS = 30 * 1000;
const MAX_CACHED_PROVIDERS = 500;
const MAX_CANDIDATE_KEYS = 20;

const jwksCache = new Map<string, { keys: JwkKey[]; fetchedAt: number; refreshedAt: number }>();

export async function fetchJwksKeys(jwksUri: string, allowInternal: boolean, forceRefresh = false): Promise<JwkKey[]> {
  const cached = jwksCache.get(jwksUri);
  const now = Date.now();
  if (cached && now - cached.fetchedAt < JWKS_CACHE_MS) {
    if (!forceRefresh || now - cached.refreshedAt < JWKS_REFRESH_PAUSE_MS) return cached.keys;
    // Set before the request, so that tokens arriving at the same time share this one refresh
    cached.refreshedAt = now;
  }
  const { keys } = await safeFetchJson<{ keys?: JwkKey[] }>(jwksUri, { allowInternal });
  if (!Array.isArray(keys) || keys.length === 0) throw unreachable('The provider published no signing keys');

  jwksCache.delete(jwksUri);
  if (jwksCache.size >= MAX_CACHED_PROVIDERS) jwksCache.delete(jwksCache.keys().next().value as string);
  jwksCache.set(jwksUri, { keys, fetchedAt: now, refreshedAt: forceRefresh ? now : 0 });
  return keys;
}

const withoutTrailingSlash = (issuer: string): string => issuer.replace(/\/+$/, '');

export async function verifyExternalOidcJwt(options: {
  token: string;
  jwksUri: string;
  issuer: string;
  audience: string;
  allowInternal: boolean;
  /** For sign-ins: the client the token was issued to, if the provider names it. */
  authorizedParty?: string;
}): Promise<jwt.JwtPayload> {
  const decoded = jwt.decode(options.token, { complete: true });
  if (!decoded || typeof decoded === 'string' || !decoded.header) {
    throw new ExternalAuthError('Malformed external OIDC JWT', 401);
  }

  const alg = String(decoded.header.alg || '');
  if (!ALLOWED_EXTERNAL_JWT_ALGS.includes(alg as jwt.Algorithm)) {
    throw new ExternalAuthError('Unsupported or insecure JWT signing algorithm', 401, 'JWT_INSECURE_ALG');
  }

  const kid = typeof decoded.header.kid === 'string' ? decoded.header.kid : undefined;
  const pickKeys = (keys: JwkKey[]): JwkKey[] =>
    keys
      .filter(
        key =>
          (!key.use || key.use === 'sig') && (!key.alg || key.alg === alg) && (kid === undefined || key.kid === kid),
      )
      .slice(0, MAX_CANDIDATE_KEYS);

  let candidates = pickKeys(await fetchJwksKeys(options.jwksUri, options.allowInternal));
  if (candidates.length === 0) {
    // The provider may have changed its keys since they were cached
    candidates = pickKeys(await fetchJwksKeys(options.jwksUri, options.allowInternal, true));
  }
  if (candidates.length === 0) throw new ExternalAuthError('No matching signing key found in IdP JWKS', 401);

  let claims: jwt.JwtPayload | null = null;
  let problem = 'invalid token';
  for (const jwk of candidates) {
    try {
      const key = crypto.createPublicKey({ key: jwk as unknown as crypto.JsonWebKey, format: 'jwk' });
      claims = jwt.verify(options.token, key, {
        algorithms: [alg as jwt.Algorithm],
        audience: options.audience,
        clockTolerance: 30,
      }) as jwt.JwtPayload;
      break;
    } catch (err) {
      problem = err instanceof Error ? err.message : problem;
    }
  }
  const refuse = (detail: string) =>
    new ExternalAuthError('The token of the identity provider is not valid here.', 401, 'EXTERNAL_TOKEN_INVALID', detail);
  if (!claims) throw refuse(problem);

  // Some providers write their address with a slash at the end in one place and without in another
  const issuer = typeof claims.iss === 'string' ? withoutTrailingSlash(claims.iss) : '';
  if (!issuer || issuer !== withoutTrailingSlash(options.issuer)) throw refuse('issued by another provider');
  if (typeof claims.exp !== 'number') throw refuse('it never expires');
  if (options.authorizedParty !== undefined) {
    const party: unknown = claims.azp;
    const severalAudiences = Array.isArray(claims.aud) && claims.aud.length > 1;
    if ((party !== undefined || severalAudiences) && party !== options.authorizedParty) {
      throw refuse('issued to another application');
    }
  }
  return claims;
}
