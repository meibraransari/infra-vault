/**
 * SSRF-Safe External HTTP/JSON & OIDC JWKS Verification Utilities
 *
 * - Resolves hostname once via `resolveWebhookTarget` (blocking link-local, loopback, cloud metadata
 *   169.254.169.254, and private RFC1918 subnets unless explicitly opted in by Policy).
 * - Pins the verified IP address on TCP/TLS connect (zero DNS rebinding).
 * - Refuses redirects, caps response body at 512 KB, enforces 5s timeout.
 * - Verifies external OIDC/Workload JWTs exclusively with asymmetric algorithms (never HS* or none).
 */

import crypto from 'crypto';
import dns from 'dns/promises';
import http from 'http';
import https from 'https';
import net from 'net';
import jwt from 'jsonwebtoken';

const MAX_BODY_BYTES = 512 * 1024;
const REQUEST_TIMEOUT_MS = 5_000;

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

export class ExternalAuthError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number = 400,
    public readonly auditAction?: string,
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

const ALWAYS_BLOCKED_RANGES = (() => {
  const list = new net.BlockList();
  for (const r of [
    '0.0.0.0/8',
    '169.254.0.0/16',
    '192.0.0.0/24',
    '192.0.2.0/24',
    '192.88.99.0/24',
    '198.51.100.0/24',
    '203.0.113.0/24',
    '224.0.0.0/4',
    '240.0.0.0/4',
    '::/128',
    'fe80::/10',
    'fec0::/10',
    'ff00::/8',
    'fd00:ec2::/32',
  ]) {
    const [addr, prefix] = r.split('/');
    list.addSubnet(addr, Number(prefix), net.isIPv6(addr) ? 'ipv6' : 'ipv4');
  }
  return list;
})();

const INTERNAL_RANGES = (() => {
  const list = new net.BlockList();
  for (const r of [
    '127.0.0.0/8',
    '10.0.0.0/8',
    '100.64.0.0/10',
    '172.16.0.0/12',
    '192.168.0.0/16',
    '198.18.0.0/15',
    '::1/128',
    'fc00::/7',
  ]) {
    const [addr, prefix] = r.split('/');
    list.addSubnet(addr, Number(prefix), net.isIPv6(addr) ? 'ipv6' : 'ipv4');
  }
  return list;
})();

async function resolveSafeExternalTarget(rawUrl: string, allowInternal: boolean) {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new ExternalAuthError('Invalid external URL', 400, 'EXTERNAL_URL_SSRF_BLOCKED');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new ExternalAuthError('External URL must use http or https', 400, 'EXTERNAL_URL_SSRF_BLOCKED');
  }
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const addresses = net.isIP(hostname)
    ? [{ address: hostname, family: (net.isIPv6(hostname) ? 6 : 4) as 4 | 6 }]
    : ((await dns.lookup(hostname, { all: true })) as Array<{ address: string; family: 4 | 6 }>);
  if (!addresses || addresses.length === 0) {
    throw new ExternalAuthError('Could not resolve external endpoint hostname', 400, 'EXTERNAL_URL_SSRF_BLOCKED');
  }
  for (const a of addresses) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(a.address)?.[1];
    const [ip, fam] = mapped ? [mapped, 'ipv4' as const] : [a.address, a.family === 6 ? ('ipv6' as const) : ('ipv4' as const)];
    if (!net.isIP(ip) || ALWAYS_BLOCKED_RANGES.check(ip, fam)) {
      throw new ExternalAuthError('Blocked external endpoint: Cloud metadata or reserved address', 400, 'EXTERNAL_URL_SSRF_BLOCKED');
    }
    if (!allowInternal && INTERNAL_RANGES.check(ip, fam)) {
      throw new ExternalAuthError('Blocked external endpoint: Private/loopback address disabled by policy', 400, 'EXTERNAL_URL_SSRF_BLOCKED');
    }
  }
  return { url, addresses };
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
  const { url, addresses } = await resolveSafeExternalTarget(rawUrl, options.allowInternal);
  const pinned = addresses[0];
  const method = options.method || 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'InfraVault-Identity/2.0',
    ...(options.headers || {}),
  };
  if (options.body !== undefined) {
    headers['Content-Length'] = Buffer.byteLength(options.body).toString();
  }

  return new Promise((resolve, reject) => {
    const client = url.protocol === 'https:' ? https : http;
    const req = client.request(
      url,
      {
        method,
        headers,
        agent: false,
        lookup: (_host, opts, cb) => {
          if (opts.all) {
            (cb as unknown as (e: null, addrs: typeof addresses) => void)(null, [pinned]);
          } else {
            cb(null, pinned.address, pinned.family);
          }
        },
      },
      res => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400) {
          res.destroy();
          reject(new ExternalAuthError('External identity endpoint attempted an unsafe redirect', 502));
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_BODY_BYTES) {
            res.destroy();
            reject(new ExternalAuthError('External identity endpoint response exceeded 512KB limit', 502));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          resolve({ status, bodyText: Buffer.concat(chunks).toString('utf8') });
        });
      },
    );

    req.setTimeout(REQUEST_TIMEOUT_MS, () => {
      req.destroy(new ExternalAuthError('External identity endpoint timed out', 504));
    });
    req.on('error', err => {
      if (err instanceof ExternalAuthError) reject(err);
      else reject(new ExternalAuthError(`Failed to reach external identity endpoint: ${err.message}`, 502));
    });

    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

export async function safeFetchJson<T = Record<string, unknown>>(
  rawUrl: string,
  options: { allowInternal: boolean; headers?: Record<string, string> },
): Promise<T> {
  const { status, bodyText } = await safeHttpRequest(rawUrl, {
    method: 'GET',
    headers: options.headers,
    allowInternal: options.allowInternal,
  });
  if (status < 200 || status >= 300) {
    throw new ExternalAuthError(`External endpoint returned HTTP ${status}`, 502);
  }
  try {
    return JSON.parse(bodyText) as T;
  } catch {
    throw new ExternalAuthError('External endpoint returned invalid JSON', 502);
  }
}

export async function safePostFormJson<T = Record<string, unknown>>(
  rawUrl: string,
  params: Record<string, string>,
  options: { allowInternal: boolean; headers?: Record<string, string> },
): Promise<T> {
  const body = new URLSearchParams(params).toString();
  const { status, bodyText } = await safeHttpRequest(rawUrl, {
    method: 'POST',
    body,
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      ...(options.headers || {}),
    },
    allowInternal: options.allowInternal,
  });
  if (status < 200 || status >= 300) {
    let detail = `HTTP ${status}`;
    try {
      const parsed = JSON.parse(bodyText) as { error?: string; error_description?: string };
      if (parsed.error_description || parsed.error) {
        detail = String(parsed.error_description || parsed.error);
      }
    } catch {
      // keep status text
    }
    throw new ExternalAuthError(`Token endpoint rejected exchange (${detail})`, 401);
  }
  try {
    return JSON.parse(bodyText) as T;
  } catch {
    throw new ExternalAuthError('Token endpoint returned invalid JSON', 502);
  }
}

const jwksCache = new Map<string, { keys: JwkKey[]; fetchedAt: number }>();
const JWKS_CACHE_TTL_MS = 5 * 60 * 1000;

export async function fetchJwksKeys(jwksUri: string, allowInternal: boolean, forceRefresh = false): Promise<JwkKey[]> {
  const cached = jwksCache.get(jwksUri);
  if (!forceRefresh && cached && Date.now() - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
    return cached.keys;
  }
  const data = await safeFetchJson<{ keys?: JwkKey[] }>(jwksUri, { allowInternal });
  if (!Array.isArray(data?.keys) || data.keys.length === 0) {
    throw new ExternalAuthError('JWKS endpoint returned no signing keys', 502);
  }
  jwksCache.set(jwksUri, { keys: data.keys, fetchedAt: Date.now() });
  return data.keys;
}

export async function verifyExternalOidcJwt(options: {
  token: string;
  jwksUri: string;
  issuer: string;
  audience: string;
  allowInternal: boolean;
}): Promise<jwt.JwtPayload> {
  const decoded = jwt.decode(options.token, { complete: true });
  if (!decoded || typeof decoded === 'string' || !decoded.header) {
    throw new ExternalAuthError('Malformed external OIDC JWT', 401);
  }

  const alg = String(decoded.header.alg || '');
  if (!ALLOWED_EXTERNAL_JWT_ALGS.includes(alg as jwt.Algorithm)) {
    throw new ExternalAuthError(`Unsupported or insecure JWT signing algorithm "${alg || 'none'}"`, 401, 'JWT_INSECURE_ALG');
  }

  const kid = typeof decoded.header.kid === 'string' ? decoded.header.kid : undefined;
  let keys = await fetchJwksKeys(options.jwksUri, options.allowInternal);

  const pickKeys = (list: JwkKey[]) => {
    const signing = list.filter(k => !k.use || k.use === 'sig');
    if (kid) {
      return signing.filter(k => k.kid === kid);
    }
    return signing;
  };

  let candidates = pickKeys(keys);
  if (kid && candidates.length === 0) {
    // Key rotation: retry once bypassing cache
    keys = await fetchJwksKeys(options.jwksUri, options.allowInternal, true);
    candidates = pickKeys(keys);
  }

  if (candidates.length === 0) {
    throw new ExternalAuthError('No matching signing key found in IdP JWKS', 401);
  }

  // Normalize issuer matching (some IdPs include/omit trailing slash in discovery vs token)
  const expectedIssuer = options.issuer.replace(/\/+$/, '');
  let lastErr: Error | null = null;

  for (const jwk of candidates) {
    try {
      const keyObj = crypto.createPublicKey({ key: jwk as unknown as crypto.JsonWebKey, format: 'jwk' });
      const verified = jwt.verify(options.token, keyObj, {
        algorithms: ALLOWED_EXTERNAL_JWT_ALGS,
        audience: options.audience,
        clockTolerance: 30,
      }) as jwt.JwtPayload;

      const tokenIss = String(verified.iss || '').replace(/\/+$/, '');
      if (!tokenIss || tokenIss !== expectedIssuer) {
        throw new ExternalAuthError(`JWT issuer mismatch (expected "${expectedIssuer}")`, 401);
      }
      return verified;
    } catch (err) {
      lastErr = err as Error;
    }
  }

  if (lastErr instanceof ExternalAuthError) throw lastErr;
  throw new ExternalAuthError(`JWT signature or claim verification failed: ${lastErr?.message || 'invalid token'}`, 401);
}
