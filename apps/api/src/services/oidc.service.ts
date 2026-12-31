/**
 * Enterprise OpenID Connect (OIDC) SSO Service
 *
 * Implements Authorization Code Flow + PKCE (SHA-256), cryptographic `state` & `nonce`
 * replay protection in Redis (with single-use consume), Login-CSRF cookie binding,
 * SSRF-guarded Discovery & JWKS verification, strict `email_verified` & anti-pre-hijack
 * guards, Arcane-compatible group/claim extraction, and Role Mapping application.
 */

import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import prisma from '../lib/prisma';
import { getRedisClient, isRedisConnected } from '../config/redis';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';
import { roleMappingService } from './role-mapping.service';
import { authService } from './user-auth';
import {
  ExternalAuthError,
  safeFetchJson,
  safePostFormJson,
  verifyExternalOidcJwt,
} from '../utils/safe-http';

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
  scopes_supported?: string[];
}

interface PendingOidcState {
  nonce: string;
  codeVerifier: string;
  stateCookieHash: string;
  redirectPath: string;
  createdAt: number;
}

interface PendingSsoTicket {
  userId: string;
  authMethod: string;
  skipTotpPolicyCheck: boolean;
}

const STATE_TTL_SECONDS = 300;
const TICKET_TTL_SECONDS = 60;
const memoryStateStore = new Map<string, { data: PendingOidcState; expiresAt: number }>();
const memoryTicketStore = new Map<string, { data: PendingSsoTicket; expiresAt: number }>();

const discoveryCache = new Map<string, { doc: OidcDiscoveryDocument; fetchedAt: number }>();
const DISCOVERY_CACHE_MS = 10 * 60 * 1000;

function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw).digest('hex');
}

function base64UrlEncode(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function extractNestedClaim(obj: Record<string, unknown>, pathExpr: string): unknown {
  const clean = pathExpr.trim();
  if (!clean) return undefined;
  let cur: unknown = obj;
  for (const part of clean.split('.')) {
    if (!part || part === '__proto__' || part === 'constructor' || part === 'prototype') return undefined;
    if (!cur || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

function extractGroupsArray(claims: Record<string, unknown>, groupsClaimName: string): string[] {
  const raw = extractNestedClaim(claims, groupsClaimName);
  if (Array.isArray(raw)) return raw.map(v => String(v).trim()).filter(Boolean);
  if (typeof raw === 'string') return raw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
  return [];
}

/** Only permit relative application paths (`/...`) for post-SSO redirects — blocks Open Redirect. */
export function sanitizePostLoginRedirect(raw?: string | null): string {
  const val = String(raw || '').trim();
  if (!val || !val.startsWith('/') || val.startsWith('//') || val.includes('\\')) {
    return '/dashboard';
  }
  return val;
}

async function storeOidcState(stateToken: string, payload: PendingOidcState): Promise<void> {
  const key = `oidc:state:${sha256Hex(stateToken)}`;
  if (isRedisConnected()) {
    try {
      const client = await getRedisClient();
      if (client) {
        await client.set(key, JSON.stringify(payload), { EX: STATE_TTL_SECONDS });
        return;
      }
    } catch {
      // fall through to memory fallback
    }
  }
  memoryStateStore.set(key, { data: payload, expiresAt: Date.now() + STATE_TTL_SECONDS * 1000 });
}

async function consumeOidcState(stateToken: string): Promise<PendingOidcState | null> {
  const key = `oidc:state:${sha256Hex(stateToken)}`;
  if (isRedisConnected()) {
    try {
      const client = await getRedisClient();
      if (client) {
        const raw = await client.get(key);
        if (raw) {
          const deleted = await client.del(key);
          if (deleted > 0) return JSON.parse(raw) as PendingOidcState;
        }
        return null;
      }
    } catch {
      // check memory fallback below
    }
  }
  const entry = memoryStateStore.get(key);
  memoryStateStore.delete(key);
  if (!entry || entry.expiresAt < Date.now()) return null;
  return entry.data;
}

async function storeSsoTicket(ticket: string, payload: PendingSsoTicket): Promise<void> {
  const key = `oidc:ticket:${sha256Hex(ticket)}`;
  if (isRedisConnected()) {
    try {
      const client = await getRedisClient();
      if (client) {
        await client.set(key, JSON.stringify(payload), { EX: TICKET_TTL_SECONDS });
        return;
      }
    } catch {
      // fall back cleanly
    }
  }
  memoryTicketStore.set(key, { data: payload, expiresAt: Date.now() + TICKET_TTL_SECONDS * 1000 });
}

async function consumeSsoTicket(ticket: string): Promise<PendingSsoTicket | null> {
  const key = `oidc:ticket:${sha256Hex(ticket)}`;
  if (isRedisConnected()) {
    try {
      const client = await getRedisClient();
      if (client) {
        const raw = await client.get(key);
        if (raw) {
          const deleted = await client.del(key);
          if (deleted > 0) return JSON.parse(raw) as PendingSsoTicket;
        }
        return null;
      }
    } catch {
      // fallback
    }
  }
  const entry = memoryTicketStore.get(key);
  memoryTicketStore.delete(key);
  if (!entry || entry.expiresAt < Date.now()) return null;
  return entry.data;
}

export class OidcService {
  private getConfig() {
    const enabled = systemSettingsService.getBoolean('OIDC_ENABLED');
    const providerName = systemSettingsService.get('OIDC_PROVIDER_NAME') || 'Single Sign-On (OIDC)';
    const issuerUrl = systemSettingsService
      .get('OIDC_ISSUER_URL')
      .trim()
      .replace(/\/\.well-known\/openid-configuration\/?$/i, '')
      .replace(/\/+$/, '');
    const clientId = systemSettingsService.get('OIDC_CLIENT_ID').trim();
    const clientSecret = systemSettingsService.get('OIDC_CLIENT_SECRET');
    const scopes = systemSettingsService.get('OIDC_SCOPES').trim() || 'openid email profile groups';
    const pkceEnabled = systemSettingsService.getBoolean('OIDC_PKCE_ENABLED');
    const groupsClaim = systemSettingsService.get('OIDC_GROUPS_CLAIM').trim() || 'groups';
    const emailClaim = systemSettingsService.get('OIDC_EMAIL_CLAIM').trim() || 'email';
    const nameClaim = systemSettingsService.get('OIDC_NAME_CLAIM').trim() || 'name';
    const requireVerifiedEmail = systemSettingsService.getBoolean('OIDC_REQUIRE_VERIFIED_EMAIL');
    const autoProvision = systemSettingsService.getBoolean('OIDC_AUTO_PROVISION');
    const autoMergeExisting = systemSettingsService.getBoolean('OIDC_AUTO_MERGE_EXISTING');
    const skipLocalTotp = systemSettingsService.getBoolean('OIDC_SKIP_LOCAL_TOTP');
    const allowInternalIssuer = systemSettingsService.getBoolean('OIDC_ALLOW_INTERNAL_ISSUER');
    const allowedDomains = systemSettingsService
      .get('OIDC_ALLOWED_DOMAINS')
      .split(/[\s,;]+/)
      .map(d => d.trim().toLowerCase())
      .filter(Boolean);

    return {
      enabled,
      providerName,
      issuerUrl,
      clientId,
      clientSecret,
      scopes,
      pkceEnabled,
      groupsClaim,
      emailClaim,
      nameClaim,
      requireVerifiedEmail,
      autoProvision,
      autoMergeExisting,
      skipLocalTotp,
      allowInternalIssuer,
      allowedDomains,
      authOverride: systemSettingsService.get('OIDC_AUTH_ENDPOINT_OVERRIDE').trim(),
      tokenOverride: systemSettingsService.get('OIDC_TOKEN_ENDPOINT_OVERRIDE').trim(),
      jwksOverride: systemSettingsService.get('OIDC_JWKS_URI_OVERRIDE').trim(),
      userinfoOverride: systemSettingsService.get('OIDC_USERINFO_ENDPOINT_OVERRIDE').trim(),
    };
  }

  async discover(issuerUrl: string, allowInternal: boolean, force = false): Promise<OidcDiscoveryDocument> {
    const cleanIssuer = issuerUrl
      .trim()
      .replace(/\/\.well-known\/openid-configuration\/?$/i, '')
      .replace(/\/+$/, '');
    if (!cleanIssuer) throw new ExternalAuthError('OIDC_ISSUER_URL is not configured', 400);

    const cached = discoveryCache.get(cleanIssuer);
    if (!force && cached && Date.now() - cached.fetchedAt < DISCOVERY_CACHE_MS) {
      return cached.doc;
    }

    const doc = await safeFetchJson<OidcDiscoveryDocument>(`${cleanIssuer}/.well-known/openid-configuration`, {
      allowInternal,
    });
    if (!doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
      throw new ExternalAuthError('OIDC discovery document missing required endpoints', 502);
    }
    discoveryCache.set(cleanIssuer, { doc, fetchedAt: Date.now() });
    return doc;
  }

  async testConnection(issuerOverride?: string, allowInternalOverride?: boolean) {
    const cfg = this.getConfig();
    const targetIssuer = (issuerOverride ?? cfg.issuerUrl)
      .trim()
      .replace(/\/\.well-known\/openid-configuration\/?$/i, '')
      .replace(/\/+$/, '');
    const allowInternal = allowInternalOverride ?? cfg.allowInternalIssuer;
    if (!targetIssuer) throw new ExternalAuthError('Enter OIDC Issuer Base URL first', 400);

    const doc = await this.discover(targetIssuer, allowInternal, true);
    const jwks = await safeFetchJson<{ keys?: unknown[] }>(cfg.jwksOverride || doc.jwks_uri, { allowInternal });

    return {
      ok: true,
      issuer: doc.issuer,
      authorizationEndpoint: cfg.authOverride || doc.authorization_endpoint,
      tokenEndpoint: cfg.tokenOverride || doc.token_endpoint,
      jwksUri: cfg.jwksOverride || doc.jwks_uri,
      userinfoEndpoint: cfg.userinfoOverride || doc.userinfo_endpoint || null,
      jwksKeyCount: Array.isArray(jwks?.keys) ? jwks.keys.length : 0,
      scopesSupported: doc.scopes_supported || [],
    };
  }

  async beginLogin(options: { callbackUrl: string; redirectPath?: string }): Promise<{
    authorizationUrl: string;
    stateBindingCookieValue: string;
  }> {
    const cfg = this.getConfig();
    if (!cfg.enabled) throw new ExternalAuthError('OIDC Single Sign-On is disabled in System Settings', 403);
    if (!cfg.issuerUrl || !cfg.clientId) {
      throw new ExternalAuthError('OIDC Issuer URL and Client ID must be configured by administrator', 400);
    }

    const doc = await this.discover(cfg.issuerUrl, cfg.allowInternalIssuer);
    const authEndpoint = cfg.authOverride || doc.authorization_endpoint;

    const state = base64UrlEncode(crypto.randomBytes(32));
    const nonce = base64UrlEncode(crypto.randomBytes(32));
    const codeVerifier = base64UrlEncode(crypto.randomBytes(48));
    const codeChallenge = base64UrlEncode(crypto.createHash('sha256').update(codeVerifier).digest());
    const cookieSecret = base64UrlEncode(crypto.randomBytes(24));

    await storeOidcState(state, {
      nonce,
      codeVerifier,
      stateCookieHash: sha256Hex(`${state}:${cookieSecret}`),
      redirectPath: sanitizePostLoginRedirect(options.redirectPath),
      createdAt: Date.now(),
    });

    const authUrl = new URL(authEndpoint);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', cfg.clientId);
    authUrl.searchParams.set('redirect_uri', options.callbackUrl);
    authUrl.searchParams.set('scope', cfg.scopes);
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('nonce', nonce);
    if (cfg.pkceEnabled) {
      authUrl.searchParams.set('code_challenge', codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
    }

    return {
      authorizationUrl: authUrl.toString(),
      stateBindingCookieValue: `${state}:${cookieSecret}`,
    };
  }

  async handleCallback(input: {
    code: string;
    state: string;
    stateCookieValue?: string;
    callbackUrl: string;
    ipAddress?: string;
  }): Promise<{ ssoCode: string; redirectPath: string }> {
    const cfg = this.getConfig();
    if (!cfg.enabled) throw new ExternalAuthError('OIDC Single Sign-On is disabled', 403);

    const pending = await consumeOidcState(input.state);
    if (!pending) {
      await safeLogAuditEvent({
        tenantId: null,
        actorId: 'unknown',
        actorType: 'USER',
        action: 'OIDC_LOGIN_FAILED',
        resourceType: 'AUTH',
        resourceId: 'oidc-callback',
        ipAddress: input.ipAddress,
        metadata: { reason: 'Invalid or expired OIDC state parameter' },
      });
      throw new ExternalAuthError('OIDC login state is invalid or expired. Please try signing in again.', 401);
    }

    // Bind browser state cookie to defeat Login CSRF
    if (!input.stateCookieValue) {
      throw new ExternalAuthError('Missing OIDC login CSRF cookie binding', 401, 'OIDC_CSRF_BLOCKED');
    }
    const providedHash = sha256Hex(input.stateCookieValue);
    const a = Buffer.from(providedHash, 'utf8');
    const b = Buffer.from(pending.stateCookieHash, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new ExternalAuthError('OIDC browser CSRF verification failed', 401, 'OIDC_CSRF_BLOCKED');
    }

    const doc = await this.discover(cfg.issuerUrl, cfg.allowInternalIssuer);
    const tokenEndpoint = cfg.tokenOverride || doc.token_endpoint;
    const jwksUri = cfg.jwksOverride || doc.jwks_uri;
    const userinfoEndpoint = cfg.userinfoOverride || doc.userinfo_endpoint;

    const formParams: Record<string, string> = {
      grant_type: 'authorization_code',
      code: input.code,
      redirect_uri: input.callbackUrl,
      client_id: cfg.clientId,
    };
    if (cfg.clientSecret) formParams.client_secret = cfg.clientSecret;
    if (cfg.pkceEnabled) formParams.code_verifier = pending.codeVerifier;

    const tokenRes = await safePostFormJson<{ id_token?: string; access_token?: string }>(tokenEndpoint, formParams, {
      allowInternal: cfg.allowInternalIssuer,
    });
    if (!tokenRes.id_token) {
      throw new ExternalAuthError('OIDC token response did not include an id_token', 401);
    }

    const verifiedIdClaims = await verifyExternalOidcJwt({
      token: tokenRes.id_token,
      jwksUri,
      issuer: doc.issuer || cfg.issuerUrl,
      audience: cfg.clientId,
      allowInternal: cfg.allowInternalIssuer,
    });

    // Strict constant-time nonce validation against replay/injection
    const tokenNonce = typeof verifiedIdClaims.nonce === 'string' ? verifiedIdClaims.nonce : '';
    if (
      !tokenNonce ||
      tokenNonce.length !== pending.nonce.length ||
      !crypto.timingSafeEqual(Buffer.from(tokenNonce), Buffer.from(pending.nonce))
    ) {
      throw new ExternalAuthError('OIDC ID token nonce mismatch', 401, 'OIDC_NONCE_MISMATCH');
    }

    const sub = String(verifiedIdClaims.sub || '').trim();
    if (!sub) throw new ExternalAuthError('OIDC ID token missing sub claim', 401);

    let mergedClaims: Record<string, unknown> = { ...verifiedIdClaims };
    if (userinfoEndpoint && tokenRes.access_token) {
      try {
        const ui = await safeFetchJson<Record<string, unknown>>(userinfoEndpoint, {
          allowInternal: cfg.allowInternalIssuer,
          headers: { Authorization: `Bearer ${tokenRes.access_token}` },
        });
        // Preserve authoritative verified `sub`, `iss`, `aud`, `nonce`, and `email_verified` from ID token
        if (!ui.sub || String(ui.sub) === sub) {
          mergedClaims = {
            ...ui,
            ...verifiedIdClaims,
            ...(verifiedIdClaims.email_verified === undefined && ui.email_verified !== undefined
              ? { email_verified: ui.email_verified }
              : {}),
            ...(extractNestedClaim(ui, cfg.groupsClaim) !== undefined && extractNestedClaim(verifiedIdClaims, cfg.groupsClaim) === undefined
              ? { [cfg.groupsClaim]: extractNestedClaim(ui, cfg.groupsClaim) }
              : {}),
          };
        }
      } catch {
        // userinfo is supplementary when groups are already in ID token
      }
    }

    const rawEmail =
      extractNestedClaim(mergedClaims, cfg.emailClaim) ??
      mergedClaims.email ??
      mergedClaims.preferred_username ??
      mergedClaims.upn;
    const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';
    if (!email || !email.includes('@')) {
      throw new ExternalAuthError('OIDC identity does not provide a valid email address', 403);
    }

    if (cfg.requireVerifiedEmail && mergedClaims.email_verified !== true) {
      await safeLogAuditEvent({
        tenantId: null,
        actorId: sub,
        actorType: 'USER',
        action: 'OIDC_UNVERIFIED_EMAIL_BLOCKED',
        resourceType: 'AUTH',
        resourceId: email,
        ipAddress: input.ipAddress,
      });
      throw new ExternalAuthError('IdP email_verified claim must be true before signing in', 403);
    }

    if (cfg.allowedDomains.length > 0) {
      const domain = email.split('@')[1]?.toLowerCase() || '';
      if (!cfg.allowedDomains.includes(domain)) {
        throw new ExternalAuthError(`Email domain "${domain}" is not allowed by OIDC_ALLOWED_DOMAINS policy`, 403);
      }
    }

    const displayNameRaw = extractNestedClaim(mergedClaims, cfg.nameClaim);
    const displayName = typeof displayNameRaw === 'string' ? displayNameRaw.trim().slice(0, 120) : undefined;
    const groups = extractGroupsArray(mergedClaims, cfg.groupsClaim);

    // Account lookup & anti-pre-hijacking protection
    let user = await prisma.user.findFirst({
      where: { externalProvider: 'OIDC', externalSubject: sub },
    });

    if (!user) {
      const byEmail = await prisma.user.findUnique({ where: { email } });
      if (byEmail) {
        if (!cfg.autoMergeExisting) {
          await safeLogAuditEvent({
            tenantId: null,
            actorId: byEmail.id,
            actorType: 'USER',
            action: 'OIDC_PREHIJACK_BLOCKED',
            resourceType: 'AUTH',
            resourceId: email,
            ipAddress: input.ipAddress,
            metadata: { sub, reason: 'OIDC_AUTO_MERGE_EXISTING is disabled' },
          });
          throw new ExternalAuthError(
            'An account with this email already exists and automatic email linking is disabled (OIDC_AUTO_MERGE_EXISTING=false).',
            403,
          );
        }
        user = await prisma.user.update({
          where: { id: byEmail.id },
          data: {
            externalProvider: 'OIDC',
            externalSubject: sub,
            authProviderId: cfg.issuerUrl,
            externalGroups: groups,
            lastSyncedAt: new Date(),
            ...(displayName && !byEmail.displayName ? { displayName } : {}),
          },
        });
        await safeLogAuditEvent({
          tenantId: null,
          actorId: user.id,
          actorType: 'USER',
          action: 'OIDC_ACCOUNT_LINKED',
          resourceType: 'USER',
          resourceId: user.id,
          ipAddress: input.ipAddress,
          metadata: { email, sub, issuer: cfg.issuerUrl },
        });
      } else {
        if (!cfg.autoProvision) {
          throw new ExternalAuthError('Account does not exist and OIDC auto-provisioning is disabled', 403);
        }
        const dummyPassword = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 12);
        user = await prisma.user.create({
          data: {
            email,
            password: dummyPassword,
            displayName: displayName || email.split('@')[0],
            externalProvider: 'OIDC',
            externalSubject: sub,
            authProviderId: cfg.issuerUrl,
            scimActive: true,
            externalGroups: groups,
            lastSyncedAt: new Date(),
            recoveryCodes: [],
          },
        });
        await safeLogAuditEvent({
          tenantId: null,
          actorId: user.id,
          actorType: 'USER',
          action: 'OIDC_USER_PROVISIONED',
          resourceType: 'USER',
          resourceId: user.id,
          ipAddress: input.ipAddress,
          metadata: { email, sub, groups },
        });
      }
    } else {
      if (!user.scimActive) {
        throw new ExternalAuthError('This directory account has been deactivated by SCIM policy', 403);
      }
      user = await prisma.user.update({
        where: { id: user.id },
        data: {
          externalGroups: groups,
          lastSyncedAt: new Date(),
          ...(displayName ? { displayName } : {}),
        },
      });
    }

    await roleMappingService.applyMappingsForUser(user.id, 'OIDC', mergedClaims, groups);

    const ssoCode = base64UrlEncode(crypto.randomBytes(32));
    await storeSsoTicket(ssoCode, {
      userId: user.id,
      authMethod: 'OIDC',
      skipTotpPolicyCheck: cfg.skipLocalTotp,
    });

    return { ssoCode, redirectPath: pending.redirectPath };
  }

  async exchangeSsoTicket(
    ssoCode: string,
    client: { ipAddress?: string; userAgent?: string },
  ) {
    const ticket = await consumeSsoTicket(ssoCode);
    if (!ticket) {
      throw new ExternalAuthError('SSO sign-in code is invalid or expired', 401);
    }
    return authService.startExternalSession(ticket.userId, ticket.authMethod, client, {
      skipTotpPolicyCheck: ticket.skipTotpPolicyCheck,
    });
  }
}

export const oidcService = new OidcService();
