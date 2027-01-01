/**
 * Typed JWTs.
 *
 * Every kind of token has its own signing key (derived from the configured secret), audience and
 * `typ` claim, so a token issued for one purpose can never be accepted for another. In particular
 * an MFA enrollment token is not an access token.
 */

import jwt from 'jsonwebtoken';
import { hkdfSync, randomUUID } from 'crypto';
import { config } from '../config/env';

const ALGORITHM = 'HS256' as const;
const ISSUER = 'infra-vault';

export type TokenKind = 'access' | 'refresh' | 'machine' | 'totp_enroll' | 'docs';

const AUDIENCE: Record<TokenKind, string> = {
  access: 'infra-vault:api',
  refresh: 'infra-vault:session-refresh',
  machine: 'infra-vault:machine',
  totp_enroll: 'infra-vault:totp-enrollment',
  docs: 'infra-vault:api-docs',
};

interface BaseClaims {
  sub: string;
  jti: string;
  iat: number;
  exp: number;
}
export interface AccessTokenClaims extends BaseClaims {
  sid: string;
  tenantId: string;
  epoch: number;
}
export interface RefreshTokenClaims extends BaseClaims {
  sid: string;
}
export interface MachineTokenClaims extends BaseClaims {
  tenantId: string;
  federatedPolicyId?: string;
}
export interface DocsTokenClaims extends BaseClaims {
  sid: string;
  tenantId: string;
  epoch: number;
}
export interface TotpEnrollTokenClaims extends BaseClaims {
  /** How the first factor was proven (PASSWORD, OTP, OIDC or LDAP). */
  method?: string;
}

interface ClaimsByKind {
  access: AccessTokenClaims;
  refresh: RefreshTokenClaims;
  machine: MachineTokenClaims;
  totp_enroll: TotpEnrollTokenClaims;
  docs: DocsTokenClaims;
}

const REQUIRED_CLAIMS: Record<TokenKind, string[]> = {
  access: ['sub', 'jti', 'sid', 'tenantId', 'epoch'],
  refresh: ['sub', 'jti', 'sid'],
  machine: ['sub', 'jti', 'tenantId'],
  totp_enroll: ['sub', 'jti'],
  docs: ['sub', 'jti', 'sid', 'tenantId', 'epoch'],
};

function deriveKey(root: string, kind: TokenKind): Buffer {
  return Buffer.from(hkdfSync('sha256', root, 'infra-vault-jwt', `${kind}/v1`, 32));
}

/** The current key first, then the previous one while a rotation is in progress. */
function verificationKeys(kind: TokenKind): Buffer[] {
  const roots =
    kind === 'refresh'
      ? [config.JWT_REFRESH_SECRET, config.JWT_REFRESH_SECRET_PREVIOUS]
      : [config.JWT_SECRET, config.JWT_SECRET_PREVIOUS];
  return roots.filter(Boolean).map(root => deriveKey(root, kind));
}

export function signToken<K extends TokenKind>(
  kind: K,
  claims: Omit<ClaimsByKind[K], 'iat' | 'exp' | 'jti'> & { jti?: string },
  expiresInSeconds: number,
): { token: string; jti: string } {
  const [key] = verificationKeys(kind);
  if (!key) throw new Error('JWT signing key is not configured');
  const { jti = randomUUID(), sub, ...rest } = claims as { jti?: string; sub: string };
  const token = jwt.sign({ ...rest, typ: kind }, key, {
    algorithm: ALGORITHM,
    issuer: ISSUER,
    audience: AUDIENCE[kind],
    subject: sub,
    jwtid: jti,
    expiresIn: Math.max(1, Math.floor(expiresInSeconds)),
  });
  return { token, jti };
}

/** Returns the claims, or null when the token is invalid, expired or of another kind. */
export function verifyToken<K extends TokenKind>(kind: K, token: string | null | undefined): ClaimsByKind[K] | null {
  if (!token) return null;
  for (const key of verificationKeys(kind)) {
    try {
      const claims = jwt.verify(token, key, {
        algorithms: [ALGORITHM],
        issuer: ISSUER,
        audience: AUDIENCE[kind],
      }) as unknown as Record<string, unknown>;
      if (claims.typ !== kind) return null;
      if (REQUIRED_CLAIMS[kind].some(name => claims[name] === undefined || claims[name] === '')) return null;
      return claims as unknown as ClaimsByKind[K];
    } catch {
      // Not signed with this key; try the previous one.
    }
  }
  return null;
}
