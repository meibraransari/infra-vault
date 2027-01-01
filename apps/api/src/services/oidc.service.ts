/**
 * Single sign-on with OpenID Connect: authorization code flow with PKCE.
 *
 * 1. beginLogin() sends the browser to the provider. A state, a nonce and a cookie tie the answer to
 *    this browser and this attempt.
 * 2. handleCallback() exchanges the code, checks the signed answer and stores who it was for a short
 *    moment. The browser gets a one-time code for it, and another cookie that has to come along.
 * 3. exchangeSsoTicket() turns that into a session, after the authenticator if there is one.
 */

import crypto from 'crypto';
import type { JwtPayload } from 'jsonwebtoken';
import { logger } from '../utils/logger';
import { OneTimeStore, sha256Hex } from '../utils/one-time-store';
import { ExternalAuthError, safeFetchJson, safePostFormJson, verifyExternalOidcJwt } from '../utils/safe-http';
import { safeLogAuditEvent } from './audit.service';
import { externalAccountService, normalizeEmail, OutsideIdentity, SignInRefusal } from './external-account.service';
import { extractClaimValues, roleMappingService } from './role-mapping.service';
import type { ClientInfo } from './session-manager.service';
import { systemSettingsService } from './system-settings.service';
import { authService } from './user-auth';

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
  scopes_supported?: string[];
}

type Claims = Record<string, unknown>;

interface PendingLogin {
  nonce: string;
  codeVerifier: string;
  cookieHash: string;
  redirectPath: string;
  /** Started to confirm an identity: the provider was told to ask for the credentials again. */
  isConfirmation: boolean;
}

interface PendingTicket {
  identity: OutsideIdentity;
  claims: Claims;
  /** When the provider last saw the credentials, in milliseconds. */
  provenAt: number | null;
  cookieHash: string;
  attempts: number;
}

const MAX_TICKET_ATTEMPTS = 5;
const MAX_GROUPS = 1_000;
const DISCOVERY_CACHE_MS = 10 * 60 * 1000;

const pendingLogins = new OneTimeStore<PendingLogin>('oidc:state:', 10 * 60);
// Long enough to look up a code in an authenticator app
const tickets = new OneTimeStore<PendingTicket>('oidc:ticket:', 5 * 60);
const discoveryCache = new Map<string, { doc: OidcDiscoveryDocument; fetchedAt: number }>();

const randomToken = (bytes = 32): string => crypto.randomBytes(bytes).toString('base64url');

const sameText = (a: string, b: string): boolean =>
  crypto.timingSafeEqual(Buffer.from(sha256Hex(a)), Buffer.from(sha256Hex(b)));

const cleanIssuer = (raw: string): string =>
  raw
    .trim()
    .replace(/\/\.well-known\/openid-configuration\/?$/i, '')
    .replace(/\/+$/, '');

/** Only addresses inside this web app. Everything a browser could read as another site is refused. */
export function sanitizePostLoginRedirect(raw: string | undefined | null): string {
  const fallback = '/dashboard';
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.length > 2048) return fallback;
  // Browsers drop control characters, and read a backslash as a slash
  if (Array.from(raw).some(char => char <= ' ' || char === '\u007f' || char === '\\')) return fallback;
  const base = 'http://this-app.invalid';
  try {
    const { origin, pathname, search, hash } = new URL(raw, base);
    // "/.//other.site" stays on this site, but what is left of it names another one
    return origin === base && !pathname.startsWith('//') ? `${pathname}${search}${hash}` : fallback;
  } catch {
    return fallback;
  }
}

const isTrue = (value: unknown): boolean => value === true || value === 1 || value === 'true' || value === '1';

const signInError = (refusal: SignInRefusal, message: string, status: number, detail?: string) =>
  new ExternalAuthError(message, status, refusal, detail);

function readSettings() {
  const text = (key: string): string => systemSettingsService.get(key).trim();
  const isOn = (key: string): boolean => systemSettingsService.getBoolean(key);
  return {
    enabled: isOn('OIDC_ENABLED'),
    issuerUrl: cleanIssuer(text('OIDC_ISSUER_URL')),
    clientId: text('OIDC_CLIENT_ID'),
    clientSecret: systemSettingsService.get('OIDC_CLIENT_SECRET'),
    scopes: text('OIDC_SCOPES') || 'openid email profile groups',
    usesPkce: isOn('OIDC_PKCE_ENABLED'),
    groupsClaim: text('OIDC_GROUPS_CLAIM') || 'groups',
    emailClaim: text('OIDC_EMAIL_CLAIM') || 'email',
    nameClaim: text('OIDC_NAME_CLAIM') || 'name',
    requiresVerifiedEmail: isOn('OIDC_REQUIRE_VERIFIED_EMAIL'),
    autoProvision: isOn('OIDC_AUTO_PROVISION'),
    mergeExisting: isOn('OIDC_AUTO_MERGE_EXISTING'),
    skipLocalTotp: isOn('OIDC_SKIP_LOCAL_TOTP'),
    allowInternal: isOn('OIDC_ALLOW_INTERNAL_ISSUER'),
    allowedDomains: text('OIDC_ALLOWED_DOMAINS')
      .toLowerCase()
      .split(/[\s,;]+/)
      .filter(Boolean),
    authOverride: text('OIDC_AUTH_ENDPOINT_OVERRIDE'),
    tokenOverride: text('OIDC_TOKEN_ENDPOINT_OVERRIDE'),
    jwksOverride: text('OIDC_JWKS_URI_OVERRIDE'),
    userinfoOverride: text('OIDC_USERINFO_ENDPOINT_OVERRIDE'),
  };
}

type OidcSettings = ReturnType<typeof readSettings>;

/**
 * The email address, and whether the provider vouches for it. "email_verified" speaks about the claim
 * "email" of the same document. It says nothing about names such as preferred_username, which people
 * can often choose themselves.
 */
function readEmail(sources: Claims[], emailClaim: string): { email: string; isVerified: boolean } | null {
  for (const claim of new Set([emailClaim, 'email', 'preferred_username', 'upn'])) {
    for (const source of sources) {
      const email = normalizeEmail(extractClaimValues(source, claim, [])[0]);
      if (!email) continue;
      const isVouchedFor = isTrue(source.email_verified) || isTrue(source.xms_edov);
      return { email, isVerified: isVouchedFor && normalizeEmail(source.email) === email };
    }
  }
  return null;
}

export class OidcService {
  /** The addresses of the provider. They are only used when the document really belongs to it. */
  async discover(issuerUrl: string, allowInternal: boolean, force = false): Promise<OidcDiscoveryDocument> {
    const issuer = cleanIssuer(issuerUrl);
    if (!issuer) throw signInError('provider_error', 'Single sign-on is not set up completely.', 503, 'OIDC_ISSUER_URL is empty');

    const cached = discoveryCache.get(issuer);
    if (!force && cached && Date.now() - cached.fetchedAt < DISCOVERY_CACHE_MS) return cached.doc;

    const doc = await safeFetchJson<OidcDiscoveryDocument>(`${issuer}/.well-known/openid-configuration`, { allowInternal });
    const refuse = (detail: string) =>
      signInError('provider_error', 'The identity provider could not be reached or gave an unexpected answer.', 502, detail);
    if (!doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
      throw refuse('The discovery document does not name all endpoints');
    }
    if (typeof doc.issuer !== 'string' || cleanIssuer(doc.issuer) !== issuer) {
      throw refuse(`The discovery document belongs to another issuer (${String(doc.issuer).slice(0, 200)}). Use exactly that address as OIDC_ISSUER_URL.`);
    }
    discoveryCache.clear();
    discoveryCache.set(issuer, { doc, fetchedAt: Date.now() });
    return doc;
  }

  /** For the administrator who sets up the connection. */
  async testConnection(issuerOverride?: string, allowInternalOverride?: boolean) {
    const settings = readSettings();
    const allowInternal = allowInternalOverride ?? settings.allowInternal;
    const issuer = cleanIssuer(issuerOverride ?? settings.issuerUrl);
    if (!issuer) throw new ExternalAuthError('Enter OIDC Issuer Base URL first', 400);

    const doc = await this.discover(issuer, allowInternal, true);
    const jwksUri = settings.jwksOverride || doc.jwks_uri;
    const { keys } = await safeFetchJson<{ keys?: unknown[] }>(jwksUri, { allowInternal });
    return {
      ok: true,
      issuer: doc.issuer,
      authorizationEndpoint: settings.authOverride || doc.authorization_endpoint,
      tokenEndpoint: settings.tokenOverride || doc.token_endpoint,
      jwksUri,
      userinfoEndpoint: settings.userinfoOverride || doc.userinfo_endpoint || null,
      jwksKeyCount: Array.isArray(keys) ? keys.length : 0,
      scopesSupported: doc.scopes_supported || [],
    };
  }

  private requireSettings(): OidcSettings {
    const settings = readSettings();
    if (!settings.enabled) throw signInError('not_allowed', 'OIDC Single Sign-On is disabled in System Settings', 403);
    if (!settings.issuerUrl || !settings.clientId) {
      throw signInError('provider_error', 'Single sign-on is not set up completely.', 503, 'Issuer URL and client ID are needed');
    }
    return settings;
  }

  async beginLogin(options: {
    callbackUrl: string;
    redirectPath?: string;
    isConfirmation?: boolean;
  }): Promise<{ authorizationUrl: string; stateCookie: string }> {
    const settings = this.requireSettings();
    const doc = await this.discover(settings.issuerUrl, settings.allowInternal);

    const state = randomToken();
    const nonce = randomToken();
    const codeVerifier = randomToken(48);
    const cookieSecret = randomToken();
    await pendingLogins.put(state, {
      nonce,
      codeVerifier,
      cookieHash: sha256Hex(cookieSecret),
      redirectPath: sanitizePostLoginRedirect(options.redirectPath),
      isConfirmation: options.isConfirmation === true,
    });

    const url = new URL(settings.authOverride || doc.authorization_endpoint);
    const parameters: Record<string, string> = {
      response_type: 'code',
      client_id: settings.clientId,
      redirect_uri: options.callbackUrl,
      scope: settings.scopes,
      state,
      nonce,
      ...(settings.usesPkce
        ? {
            code_challenge: crypto.createHash('sha256').update(codeVerifier).digest('base64url'),
            code_challenge_method: 'S256',
          }
        : {}),
      ...(options.isConfirmation ? { prompt: 'login', max_age: '0' } : {}),
    };
    for (const [name, value] of Object.entries(parameters)) url.searchParams.set(name, value);
    return { authorizationUrl: url.toString(), stateCookie: cookieSecret };
  }

  /** Checks the answer of the provider. Every refusal is recorded. */
  async handleCallback(input: {
    code: string;
    state: string;
    /** What the provider answers instead of a code, such as "access_denied". */
    providerError?: string;
    stateCookie?: string;
    callbackUrl: string;
    ipAddress?: string;
  }): Promise<{ ssoCode: string; ticketCookie: string; redirectPath: string }> {
    try {
      const { pending, identity, claims } = await this.identify(input);
      const authTime = typeof claims.auth_time === 'number' ? Math.min(claims.auth_time * 1000, Date.now()) : null;
      const ssoCode = randomToken();
      const ticketCookie = randomToken();
      await tickets.put(ssoCode, {
        identity,
        claims,
        // A provider that was told to ask again and does not say when it did is believed
        provenAt: authTime ?? (pending.isConfirmation ? Date.now() : null),
        cookieHash: sha256Hex(ticketCookie),
        attempts: 0,
      });
      return { ssoCode, ticketCookie, redirectPath: pending.redirectPath };
    } catch (err) {
      await this.recordFailure(err, input.ipAddress);
      throw err;
    }
  }

  private async recordFailure(err: unknown, ipAddress?: string | null): Promise<void> {
    const known = err instanceof ExternalAuthError ? err : null;
    await safeLogAuditEvent({
      tenantId: null,
      actorId: 'unknown',
      actorType: 'USER',
      action: known?.code === 'unverified_email' ? 'OIDC_UNVERIFIED_EMAIL_BLOCKED' : 'OIDC_LOGIN_FAILED',
      resourceType: 'AUTH',
      resourceId: 'oidc-callback',
      ipAddress,
      metadata: {
        reason: known?.code ?? 'provider_error',
        detail: known ? (known.detail ?? known.message) : 'internal error',
      },
    });
  }

  private async identify(input: {
    code: string;
    state: string;
    providerError?: string;
    stateCookie?: string;
    callbackUrl: string;
  }): Promise<{ pending: PendingLogin; identity: OutsideIdentity; claims: Claims }> {
    const settings = this.requireSettings();
    const pending = await pendingLogins.take(input.state);
    // Without the cookie somebody else has started this sign-in, and wants it to end in this browser
    if (!pending || !input.stateCookie || !sameText(sha256Hex(input.stateCookie), pending.cookieHash)) {
      throw signInError(
        'state_invalid',
        'This sign-in has expired or was started in another browser. Please try again.',
        401,
        pending ? 'The cookie of this sign-in is missing or wrong' : 'The state is unknown, used or expired',
      );
    }

    if (!input.code) {
      const detail = `The provider refused with "${(input.providerError || 'no code').slice(0, 100)}"`;
      throw signInError('provider_error', 'The identity provider did not sign you in.', 401, detail);
    }

    const { allowInternal } = settings;
    const doc = await this.discover(settings.issuerUrl, allowInternal);
    const tokens = await safePostFormJson<{ id_token?: string; access_token?: string }>(
      settings.tokenOverride || doc.token_endpoint,
      {
        grant_type: 'authorization_code',
        code: input.code,
        redirect_uri: input.callbackUrl,
        client_id: settings.clientId,
        ...(settings.clientSecret ? { client_secret: settings.clientSecret } : {}),
        ...(settings.usesPkce ? { code_verifier: pending.codeVerifier } : {}),
      },
      { allowInternal },
    );
    const refuseToken = (detail: string) =>
      signInError('provider_error', 'The identity provider gave an answer that is not valid here.', 401, detail);
    if (!tokens.id_token) throw refuseToken('The answer contains no ID token');

    const idToken: JwtPayload = await verifyExternalOidcJwt({
      token: tokens.id_token,
      jwksUri: settings.jwksOverride || doc.jwks_uri,
      issuer: settings.issuerUrl,
      audience: settings.clientId,
      authorizedParty: settings.clientId,
      allowInternal,
    });
    if (typeof idToken.nonce !== 'string' || !sameText(idToken.nonce, pending.nonce)) {
      throw refuseToken('The nonce belongs to another sign-in');
    }
    const subject = typeof idToken.sub === 'string' ? idToken.sub.trim() : '';
    if (!subject || subject.length > 255) throw refuseToken('The ID token names nobody');

    const userinfo = await this.readUserinfo(settings, doc, tokens.access_token, subject);
    const sources: Claims[] = userinfo ? [idToken, userinfo] : [idToken];
    const address = readEmail(sources, settings.emailClaim);
    if (!address) {
      throw signInError('unverified_email', 'Your identity provider did not send an email address.', 403);
    }
    if (settings.requiresVerifiedEmail && !address.isVerified) {
      throw signInError(
        'unverified_email',
        'Your identity provider has not verified your email address.',
        403,
        `The address ${address.email} comes without email_verified`,
      );
    }
    const domain = address.email.split('@')[1];
    if (settings.allowedDomains.length > 0 && !settings.allowedDomains.includes(domain)) {
      throw signInError('not_allowed', 'Your email domain is not allowed to sign in here.', 403, `Domain ${domain}`);
    }

    // What the signed ID token says comes first
    const claims: Claims = { ...userinfo, ...idToken };
    const inIdToken = extractClaimValues(idToken, settings.groupsClaim, []);
    const groups = inIdToken.length > 0 || !userinfo ? inIdToken : extractClaimValues(userinfo, settings.groupsClaim, []);
    const [name] = extractClaimValues(claims, settings.nameClaim, []);
    return {
      pending,
      claims,
      identity: {
        provider: 'OIDC',
        source: settings.issuerUrl,
        subject,
        email: address.email,
        emailVerified: address.isVerified,
        displayName: name?.trim().slice(0, 120) || null,
        groups: Array.from(new Set(groups)).slice(0, MAX_GROUPS),
      },
    };
  }

  /** More about the person, for providers with small ID tokens. It counts only if it is about the same one. */
  private async readUserinfo(
    settings: OidcSettings,
    doc: OidcDiscoveryDocument,
    accessToken: string | undefined,
    subject: string,
  ): Promise<Claims | null> {
    const url = settings.userinfoOverride || doc.userinfo_endpoint;
    if (!url || !accessToken) return null;
    try {
      const userinfo = await safeFetchJson<Claims>(url, {
        allowInternal: settings.allowInternal,
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      return userinfo.sub === subject ? userinfo : null;
    } catch (err) {
      logger.warn('[OIDC] The userinfo endpoint could not be read', {
        error: err instanceof ExternalAuthError ? err.detail : 'unknown',
      });
      return null;
    }
  }

  /** Turns the one-time code into a session. Asks for the authenticator first if the account has one. */
  async exchangeSsoTicket(input: { ssoCode: string; ticketCookie?: string; totpCode?: string }, client: ClientInfo) {
    const settings = this.requireSettings();
    const ticket = await tickets.take(input.ssoCode);
    if (!ticket || !input.ticketCookie || !sameText(sha256Hex(input.ticketCookie), ticket.cookieHash)) {
      const err = signInError('state_invalid', 'This sign-in has expired or was already used. Please sign in again.', 401);
      await this.recordFailure(err, client.ipAddress);
      throw err;
    }

    const { identity, claims, provenAt } = ticket;
    const account = await externalAccountService.connect(identity, settings, client);
    const result = await authService.startExternalSession(account.userId, 'OIDC', client, {
      totpCode: input.totpCode,
      skipTotp: settings.skipLocalTotp,
      isLinking: account.link !== undefined,
      provenAt: provenAt === null ? null : new Date(provenAt),
      onProven: async () => {
        await account.link?.();
        await roleMappingService.applyAtSignIn(account.userId, 'OIDC', claims, identity.groups);
      },
    });
    if (!result.requiresTotp) return result;
    if (ticket.attempts >= MAX_TICKET_ATTEMPTS) {
      return { success: false, message: 'Too many wrong codes. Please sign in again.' };
    }
    // The code was used up, so the next attempt gets another one
    const ssoCode = randomToken();
    await tickets.put(ssoCode, { ...ticket, attempts: ticket.attempts + 1 });
    return { ...result, ssoCode };
  }
}

export const oidcService = new OidcService();
