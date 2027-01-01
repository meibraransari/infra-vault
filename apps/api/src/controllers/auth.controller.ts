/**
 * Auth Controller — HTTP request/response handlers for authentication
 *
 * The refresh token only ever travels in an HttpOnly cookie. Responses carry the short-lived access
 * token, which the web app keeps in memory.
 */

import { Request, Response } from 'express';
import { authService, IssuedTokens, listIdentityProofs, SessionMeta } from '../services/user-auth';
import { machineIdentityService } from '../services/machine-identity.service';
import { sessionLimits, sessionManagerService } from '../services/session-manager.service';
import { systemSettingsService } from '../services/system-settings.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { extractRequestClientIp, isIpAllowed } from '../utils/ip-allowlist';
import {
  clearCookie,
  clearSessionCookies,
  DOCS_COOKIE,
  readCookie,
  REFRESH_COOKIE,
  setCookie,
  SSO_STATE_COOKIE,
  SSO_TICKET_COOKIE,
} from '../utils/cookies';
import { getAuthContext } from '../utils/request';
import { isFreshlyAuthenticated } from '../middlewares/rbac';
import { logger } from '../utils/logger';
import { signToken, verifyToken } from '../utils/tokens';
import { oidcService } from '../services/oidc.service';
import { ldapService } from '../services/ldap.service';
import { federationService } from '../services/federation.service';
import { ExternalAuthError } from '../utils/safe-http';
import {
  changePasswordSchema,
  directoryLoginSchema,
  inviteUserRequestSchema,
  loginRequestSchema,
  otpSendRequestSchema,
  reauthenticateSchema,
  refreshRequestSchema,
  registerRequestSchema,
  ssoExchangeSchema,
  switchTenantRequestSchema,
  totpDisableSchema,
  totpForcedEnrollSchema,
  totpVerifySchema,
  updateProfileSchema,
} from '../schemas/common-schema';
import prisma from '../lib/prisma';

const DOCS_ACCESS_MS = 15 * 60 * 1000;

function sessionMeta(req: Request): SessionMeta {
  return {
    sessionId: getAuthContext(req).sessionId,
    ipAddress: extractRequestClientIp(req),
    userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
  };
}

/** Send the result of a sign-in or renewal: the refresh token goes into the cookie, the rest into the body. */
export function sendSession(req: Request, res: Response, result: Partial<IssuedTokens>): void {
  const { refreshToken, sessionExpiresAt, ...body } = result;
  if (refreshToken && sessionExpiresAt) {
    setCookie(req, res, REFRESH_COOKIE, refreshToken, sessionExpiresAt);
  }
  res.json(body);
}

/** The end of any way to sign in: a session, or what is still missing for one. */
function sendSignIn(
  req: Request,
  res: Response,
  result: Partial<IssuedTokens> & {
    success: boolean;
    message?: string;
    forbidden?: boolean;
    requiresTotp?: boolean;
    requiresTotpSetup?: boolean;
    totpSetup?: unknown;
    ssoCode?: string;
  },
): void {
  if (result.success) {
    sendSession(req, res, result);
    return;
  }
  res.status(result.forbidden ? 403 : 400).json({
    error: result.message,
    ...(result.requiresTotp ? { requiresTotp: true } : {}),
    ...(result.requiresTotpSetup ? { requiresTotpSetup: true, totpSetup: result.totpSetup } : {}),
    ...(result.ssoCode ? { ssoCode: result.ssoCode } : {}),
  });
}

/** Refusals of an identity provider or directory carry their own message. Everything else is an error of this server. */
function sendExternalRefusal(res: Response, err: unknown): void {
  if (!(err instanceof ExternalAuthError)) throw err;
  res.status(err.status).json({ error: err.message, ...(err.code ? { code: err.code } : {}) });
}

/** GET /setup-status */
export async function getSetupStatus(_req: Request, res: Response): Promise<void> {
  try {
    const initialized = await authService.isInitialized();
    res.json({ initialized });
  } catch {
    res.status(500).json({ error: 'Failed to check setup status' });
  }
}

/** POST /register — first administrator only, with the one-time setup token from the server */
export async function register(req: Request, res: Response): Promise<void> {
  const parsed = registerRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const { email, password, setupToken, tenantName, organizationName } = parsed.data;
  const result = await authService.register({
    email,
    password,
    setupToken,
    organizationName: organizationName || tenantName,
  });

  if (!result.success) {
    res.status(result.alreadyInitialized ? 403 : 400).json({ error: result.message });
    return;
  }
  res.status(201).json(result);
}

/** POST /otp/send */
export async function sendOtp(req: Request, res: Response): Promise<void> {
  const parsed = otpSendRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const result = await authService.sendOTP(parsed.data.email, {
    ipAddress: extractRequestClientIp(req),
  });

  if (result.success) {
    res.json({ message: result.message });
  } else {
    res.status(result.forbidden ? 403 : 400).json({ error: result.message });
  }
}

/** POST /login */
export async function login(req: Request, res: Response): Promise<void> {
  const parsed = loginRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const { email, otp, password, totpCode } = parsed.data;
  const { ipAddress, userAgent } = sessionMeta(req);
  const result = await authService.login(email, {
    otp,
    password,
    totpCode,
    ipAddress: ipAddress || undefined,
    userAgent: userAgent || undefined,
  });

  sendSignIn(req, res, result);
}

/** POST /totp/enroll-complete — Verify forced 2FA QR enrollment during login */
export async function completeForcedTotpEnrollment(req: Request, res: Response): Promise<void> {
  const parsed = totpForcedEnrollSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Valid enrollment token and 6-digit TOTP code are required' });
    return;
  }

  const result = await authService.completeForcedTotpEnrollment(
    parsed.data.enrollToken,
    parsed.data.code,
    sessionMeta(req),
  );
  if (!result.success || !('accessToken' in result)) {
    res.status(400).json({ error: result.message });
    return;
  }
  sendSession(req, res, result);
}

const PASSPORT_TTL_SECONDS = new Map([
  ['15m', 900],
  ['1h', 3600],
  ['4h', 14400],
  ['12h', 43200],
  ['24h', 86400],
]);
const secondsOf = (ttl: string): number => PASSPORT_TTL_SECONDS.get(ttl) ?? 0;

/** POST /passport-login — Exchange a Machine Identity Passport (bv_...) for a short-lived Bearer JWT */
export async function passportLogin(req: Request, res: Response): Promise<void> {
  const headerToken = typeof req.headers['x-passport-token'] === 'string' ? req.headers['x-passport-token'].trim() : '';
  const bodyToken = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
  const rawToken = bodyToken || headerToken;
  if (!rawToken) {
    res.status(400).json({ error: 'Passport token is required (pass body.token or X-Passport-Token header)' });
    return;
  }

  const clientIp = extractRequestClientIp(req);
  const identity = await machineIdentityService.validatePassport(rawToken);
  if (!identity) {
    await machineIdentityService.reportRefusal(rawToken, {
      path: '/api/v1/auth/passport-login',
      ipAddress: clientIp,
      isLogin: true,
    });
    res.status(401).json({ error: 'Invalid, revoked, or expired Machine Identity Passport' });
    return;
  }

  const audit = (action: string, metadata: Record<string, unknown>) =>
    safeLogAuditEvent({
      tenantId: identity.tenantId,
      projectId: identity.projectId,
      actorId: identity.id,
      actorType: 'MACHINE_IDENTITY',
      action,
      resourceType: 'MACHINE_IDENTITY',
      resourceId: identity.id,
      ipAddress: clientIp || null,
      metadata,
    });

  if (identity.allowedIps.length > 0 && !isIpAllowed(clientIp, identity.allowedIps)) {
    await audit('PASSPORT_IP_DENIED', {
      clientIp,
      allowedIps: identity.allowedIps,
      path: '/api/v1/auth/passport-login',
    });
    res.status(403).json({
      error: `Forbidden: Machine Passport "${identity.name}" cannot log in from IP (${clientIp || 'unknown'}).`,
      code: 'PASSPORT_IP_RESTRICTED',
      clientIp: clientIp || 'unknown',
    });
    return;
  }

  const configuredMaxTtl = systemSettingsService.get('MAX_PASSPORT_TOKEN_TTL').trim();
  const maxTtl = PASSPORT_TTL_SECONDS.has(configuredMaxTtl) ? configuredMaxTtl : '24h';
  const requested = typeof req.body?.expiresIn === 'string' ? req.body.expiresIn.trim() : '';
  if (secondsOf(requested) > secondsOf(maxTtl)) {
    await audit('PASSPORT_TTL_DENIED', { requestedExpiresIn: requested, maxPassportTokenTtl: maxTtl });
    res.status(403).json({
      error: `Requested passport token TTL (${requested}) exceeds system policy MAX_PASSPORT_TOKEN_TTL (${maxTtl}).`,
      maxPassportTokenTtl: maxTtl,
    });
    return;
  }
  const defaultTtl = secondsOf('1h') <= secondsOf(maxTtl) ? '1h' : maxTtl;
  const ttl = PASSPORT_TTL_SECONDS.has(requested) ? requested : defaultTtl;

  // The token never outlives the passport. Revoking the passport also ends it at once.
  const remainingSeconds = identity.expiresAt
    ? Math.floor((identity.expiresAt.getTime() - Date.now()) / 1000)
    : Infinity;
  const { token } = signToken(
    'machine',
    { sub: identity.id, tenantId: identity.tenantId },
    Math.min(secondsOf(ttl), remainingSeconds),
  );
  await audit('PASSPORT_LOGIN', { identityName: identity.name, scopes: identity.scopes, expiresIn: ttl });

  res.json({
    success: true,
    tokenType: 'Bearer',
    accessToken: token,
    expiresIn: ttl,
    identity: {
      id: identity.id,
      name: identity.name,
      tenantId: identity.tenantId,
      projectId: identity.projectId,
      scopes: identity.scopes,
      allowedIps: identity.allowedIps,
    },
  });
}

/** POST /refresh — Exchange the refresh cookie for a new access token */
export async function refreshToken(req: Request, res: Response): Promise<void> {
  const cookie = readCookie(req, REFRESH_COOKIE);
  if (!cookie) {
    res.status(401).json({ error: 'No active session', code: 'NO_SESSION' });
    return;
  }

  const parsed = refreshRequestSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }
  const result = await authService.refreshAccessToken(cookie, sessionMeta(req), parsed.data.tenantId);
  if (!result.success) {
    // Another tab renewed the session a moment ago and has already stored the next cookie.
    if (result.retry) {
      res.status(409).json({ error: result.message, code: 'REFRESH_SUPERSEDED' });
      return;
    }
    clearSessionCookies(req, res);
    res.status(401).json({ error: result.message, code: 'SESSION_ENDED' });
    return;
  }
  sendSession(req, res, result);
}

/** POST /logout — End the session, also when the access token has already expired */
export async function logout(req: Request, res: Response): Promise<void> {
  const [scheme, bearer] = (req.headers.authorization || '').split(' ');
  const claims = scheme === 'Bearer' ? verifyToken('access', bearer) : null;
  await authService.logout(
    readCookie(req, REFRESH_COOKIE),
    claims ? { userId: claims.sub, sessionId: claims.sid, tenantId: claims.tenantId } : undefined,
  );
  clearSessionCookies(req, res);
  res.json({ success: true, message: 'Session revoked and logged out' });
}

/** Time left in the session. Seconds rather than dates, so a wrong clock in the browser does not matter. */
async function sessionTimeLeft(sessionId: string | undefined) {
  const session = await prisma.userSession.findUnique({
    where: { id: sessionId || '' },
    select: { expiresAt: true, lastActiveAt: true },
  });
  if (!session) return null;
  const { idleMs } = sessionLimits();
  const secondsUntil = (time: number) => Math.max(0, Math.floor((time - Date.now()) / 1000));
  return {
    endsInSeconds: secondsUntil(session.expiresAt.getTime()),
    idleEndsInSeconds: idleMs > 0 ? secondsUntil(session.lastActiveAt.getTime() + idleMs) : null,
    idleLimitSeconds: idleMs > 0 ? idleMs / 1000 : null,
  };
}

/** POST /activity — The web app reports real input here. authenticate() has already recorded it. */
export async function recordActivity(req: Request, res: Response): Promise<void> {
  res.json({ session: await sessionTimeLeft(getAuthContext(req).sessionId) });
}

/** POST /reauthenticate — Confirm the identity of the signed-in user before a sensitive action */
export async function reauthenticate(req: Request, res: Response): Promise<void> {
  const parsed = reauthenticateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Enter your password or code (and the 6-digit authenticator code, if enabled)' });
    return;
  }
  const authCtx = getAuthContext(req);
  const result = await authService.reauthenticate(
    { userId: authCtx.actorId, sessionId: authCtx.sessionId || '', tenantId: authCtx.tenantId },
    parsed.data,
  );
  if (!result.success) {
    res.status(400).json({ error: result.message });
    return;
  }
  res.json(result);
}

/** POST /swagger-session — Open the API documentation pages in this browser for a few minutes */
export async function createSwaggerSession(req: Request, res: Response): Promise<void> {
  const [, bearer] = (req.headers.authorization || '').split(' ');
  const claims = verifyToken('access', bearer);
  if (!claims) {
    res.status(401).json({ error: 'Unauthorized: Bearer user session required for Swagger docs access' });
    return;
  }

  const { token } = signToken(
    'docs',
    { sub: claims.sub, sid: claims.sid, tenantId: claims.tenantId, epoch: claims.epoch },
    DOCS_ACCESS_MS / 1000,
  );
  setCookie(req, res, DOCS_COOKIE, token, new Date(Date.now() + DOCS_ACCESS_MS));

  await safeLogAuditEvent({
    tenantId: claims.tenantId,
    actorId: claims.sub,
    actorType: 'USER',
    action: 'SWAGGER_DOCS_ACCESS',
    resourceType: 'SYSTEM',
    resourceId: 'swagger-ui',
  });
  res.json({ success: true });
}

/** GET /me */
export async function getMe(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const authCtx = getAuthContext(req);
  const [organizations, dbUser, session] = await Promise.all([
    authService.getUserOrganizations(authCtx.actorId),
    prisma.user.findUnique({
      where: { id: authCtx.actorId },
      select: {
        mustChangePassword: true,
        displayName: true,
        jobTitle: true,
        department: true,
        phone: true,
        timezone: true,
        bio: true,
        avatarIcon: true,
        avatarUrl: true,
        password: true,
        externalProvider: true,
        totpEnabled: true,
        recoveryCodes: true,
        createdAt: true,
        updatedAt: true,
      },
    }),
    sessionTimeLeft(authCtx.sessionId),
  ]);
  const identityProofs = dbUser ? listIdentityProofs(dbUser) : [];

  res.json({
    id: authCtx.actorId,
    user,
    email: user.email,
    displayName: dbUser?.displayName || null,
    jobTitle: dbUser?.jobTitle || null,
    department: dbUser?.department || null,
    phone: dbUser?.phone || null,
    timezone: dbUser?.timezone || 'UTC',
    bio: dbUser?.bio || null,
    avatarIcon: dbUser?.avatarIcon || null,
    avatarUrl: dbUser?.avatarUrl || null,
    totpEnabled: dbUser?.totpEnabled || false,
    mustSetupTotp: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA') && !dbUser?.totpEnabled,
    recoveryCodesRemaining: dbUser?.recoveryCodes?.length ?? 0,
    // How this person can confirm who they are, for the dialog before sensitive actions
    identityProofs,
    createdAt: dbUser?.createdAt || null,
    updatedAt: dbUser?.updatedAt || null,
    role: user.role,
    orgRole: user.orgRole,
    customRoleId: user.customRoleId || null,
    customRoleName: user.customRoleName || null,
    tenantId: user.tenantId,
    permissions: user.permissions,
    isPlatformAdmin: Boolean(authCtx.isPlatformAdmin),
    mustChangePassword: dbUser?.mustChangePassword || false,
    // Lets the web app warn before the server ends the session
    session,
    organizations,
  });
}

/** GET /profile */
export async function getProfile(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  if (!user?.sub) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }
  try {
    const dbUser = await prisma.user.findUnique({
      where: { id: user.sub },
      select: {
        id: true,
        email: true,
        displayName: true,
        jobTitle: true,
        department: true,
        phone: true,
        timezone: true,
        bio: true,
        avatarIcon: true,
        avatarUrl: true,
        totpEnabled: true,
        mustChangePassword: true,
        recoveryCodes: true,
        createdAt: true,
        updatedAt: true,
      },
    });
    if (!dbUser) {
      res.status(404).json({ error: 'User not found' });
      return;
    }
    const { recoveryCodes, ...rest } = dbUser;
    res.json({
      profile: {
        ...rest,
        recoveryCodesRemaining: recoveryCodes.length,
      },
    });
  } catch {
    res.status(500).json({ error: 'Failed to load profile' });
  }
}

/** PATCH /profile */
export async function updateProfile(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  if (!user?.sub) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }

  const parsed = updateProfileSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid profile payload', details: parsed.error.flatten() });
    return;
  }

  const d = parsed.data;
  const cleanOpt = (v: string | null | undefined) => (v === undefined ? undefined : v === null || v === '' ? null : v);

  try {
    const updated = await prisma.user.update({
      where: { id: user.sub },
      data: {
        ...(d.displayName !== undefined ? { displayName: cleanOpt(d.displayName) } : {}),
        ...(d.jobTitle !== undefined ? { jobTitle: cleanOpt(d.jobTitle) } : {}),
        ...(d.department !== undefined ? { department: cleanOpt(d.department) } : {}),
        ...(d.phone !== undefined ? { phone: cleanOpt(d.phone) } : {}),
        ...(d.timezone !== undefined ? { timezone: cleanOpt(d.timezone) || 'UTC' } : {}),
        ...(d.bio !== undefined ? { bio: cleanOpt(d.bio) } : {}),
        ...(d.avatarIcon !== undefined ? { avatarIcon: cleanOpt(d.avatarIcon) } : {}),
        ...(d.avatarUrl !== undefined ? { avatarUrl: cleanOpt(d.avatarUrl) } : {}),
      },
      select: {
        id: true,
        email: true,
        displayName: true,
        jobTitle: true,
        department: true,
        phone: true,
        timezone: true,
        bio: true,
        avatarIcon: true,
        avatarUrl: true,
        totpEnabled: true,
        mustChangePassword: true,
        recoveryCodes: true,
        createdAt: true,
        updatedAt: true,
      },
    });

    await safeLogAuditEvent({
      tenantId: user.tenantId || null,
      actorId: user.sub,
      actorType: 'USER',
      action: 'USER_PROFILE_UPDATE',
      resourceType: 'USER',
      resourceId: user.sub,
      metadata: {
        displayName: updated.displayName,
        jobTitle: updated.jobTitle,
        department: updated.department,
        avatarUpdated: d.avatarIcon !== undefined || d.avatarUrl !== undefined,
      },
    });

    const { recoveryCodes, ...rest } = updated;
    res.json({
      profile: {
        ...rest,
        recoveryCodesRemaining: recoveryCodes.length,
      },
    });
  } catch {
    res.status(500).json({ error: 'Failed to update profile' });
  }
}

/** POST /change-password */
export async function changePassword(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const parsed = changePasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid password payload', details: parsed.error.flatten() });
    return;
  }

  const result = await authService.changePassword(
    authCtx.actorId,
    parsed.data.currentPassword,
    parsed.data.newPassword,
    authCtx.tenantId || '',
    sessionMeta(req),
  );
  if (!result.success) {
    res.status(400).json({ error: result.message });
    return;
  }
  sendSession(req, res, result);
}

/** POST /recovery-codes/regenerate */
export async function regenerateRecoveryCodes(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const recoveryCodes = await authService.regenerateRecoveryCodes(authCtx.actorId, authCtx.tenantId);
  res.json({ recoveryCodes });
}

/** POST /totp/setup — Prepare a new authenticator. An active one keeps working until the new one is verified. */
export async function setupTotp(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  res.json(await authService.initiateTotpSetup(authCtx.actorId, authCtx.tenantId));
}

/** DELETE /totp/setup — Drop a prepared authenticator. The active one is not affected. */
export async function cancelTotpSetup(req: Request, res: Response): Promise<void> {
  await authService.cancelTotpSetup(getAuthContext(req).actorId);
  res.json({ success: true });
}

/** POST /totp/enable */
export async function enableTotp(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const parsed = totpVerifySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid 6-digit TOTP code' });
    return;
  }
  const result = await authService.enableTotp(
    authCtx.actorId,
    parsed.data.code,
    authCtx.tenantId || '',
    sessionMeta(req),
  );
  if (!result.success) {
    res.status(400).json({ error: result.message });
    return;
  }
  sendSession(req, res, result);
}

/** POST /totp/disable */
export async function disableTotp(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const parsed = totpDisableSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Provide your password and the current 6-digit TOTP code' });
    return;
  }
  const result = await authService.disableTotp(
    authCtx.actorId,
    { ...parsed.data, confirmed: isFreshlyAuthenticated(authCtx) },
    authCtx.tenantId || '',
    sessionMeta(req),
  );
  if (!result.success) {
    if (result.needsConfirmation) res.status(403).json({ error: result.message, code: 'REAUTH_REQUIRED' });
    else res.status(400).json({ error: result.message });
    return;
  }
  sendSession(req, res, result);
}

/** GET /my-sessions — Latest 5 signed-in sessions exclusively for the authenticated user */
export async function getMySessions(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const rawLimit = Number(req.query.limit);
  const limit = Number.isFinite(rawLimit) ? Math.min(5, Math.max(1, Math.floor(rawLimit))) : 5;
  const sessions = await sessionManagerService.getMyRecentSessions(authCtx.actorId, authCtx.sessionId, limit);
  res.json({ success: true, sessions });
}

/** POST /sessions/revoke-all */
export async function revokeAllSessions(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const result = await authService.revokeAllSessions(authCtx.actorId, authCtx.tenantId || '', sessionMeta(req));
  sendSession(req, res, result);
}

/** POST /switch-tenant */
export async function switchTenant(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const parsed = switchTenantRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const result = await authService.switchTenant(authCtx.actorId, authCtx.sessionId || '', parsed.data.tenantId);
  if (!result.success) {
    res.status(403).json({ error: result.message });
    return;
  }
  res.json(result);
}

/** POST /invite */
export async function inviteUser(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const parsed = inviteUserRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'No tenant context in your session' });
    return;
  }

  const result = await authService.inviteUserToTenant(authCtx.actorId, authCtx.tenantId, parsed.data);
  if (!result.success) {
    const status = result.forbidden ? 403 : result.code ? 409 : 400;
    res.status(status).json({ error: result.message, ...(result.code ? { code: result.code } : {}) });
    return;
  }
  res.json(result);
}

const SSO_COOKIE_MS = 10 * 60 * 1000;

/** What the login page can explain. Whatever else happens there is a problem with the provider. */
const SSO_ERRORS = new Set([
  'state_invalid',
  'not_allowed',
  'unverified_email',
  'account_exists',
  'account_deactivated',
  'link_needs_authenticator',
  'no_account',
]);

function resolvePublicOrigin(req: Request): string {
  try {
    const configured = new URL(systemSettingsService.get('APP_BASE_URL').trim());
    if (configured.protocol === 'https:' || configured.protocol === 'http:') return configured.origin;
  } catch {
    // Not configured: the address this request came in on
  }
  return `${req.protocol}://${req.get('host') || 'localhost:8443'}`;
}

/** Back to the login page. It gets a code instead of a text, or anybody could make it show theirs. */
function redirectToLogin(req: Request, res: Response, err: unknown): void {
  const code = err instanceof ExternalAuthError && err.code && SSO_ERRORS.has(err.code) ? err.code : 'provider_error';
  res.redirect(302, `${resolvePublicOrigin(req)}/login?sso_error=${code}`);
}

/** GET /oidc/login — Send the browser to the identity provider. `reauth=1` asks it to check the credentials again. */
export async function oidcLogin(req: Request, res: Response): Promise<void> {
  try {
    const { authorizationUrl, stateCookie } = await oidcService.beginLogin({
      callbackUrl: `${resolvePublicOrigin(req)}/api/v1/auth/oidc/callback`,
      redirectPath: typeof req.query.redirect === 'string' ? req.query.redirect : undefined,
      isConfirmation: req.query.reauth === '1',
    });
    setCookie(req, res, SSO_STATE_COOKIE, stateCookie, new Date(Date.now() + SSO_COOKIE_MS));
    res.redirect(302, authorizationUrl);
  } catch (err) {
    logger.warn('[OIDC] A sign-in could not be started', {
      error: err instanceof ExternalAuthError ? (err.detail ?? err.message) : 'internal error',
    });
    redirectToLogin(req, res, err);
  }
}

/** GET /oidc/callback — The identity provider sends the browser back here. */
export async function oidcCallback(req: Request, res: Response): Promise<void> {
  const text = (name: string): string => (typeof req.query[name] === 'string' ? (req.query[name] as string) : '');
  const stateCookie = readCookie(req, SSO_STATE_COOKIE);
  clearCookie(req, res, SSO_STATE_COOKIE);
  try {
    const result = await oidcService.handleCallback({
      code: text('code'),
      state: text('state'),
      providerError: text('error'),
      stateCookie,
      callbackUrl: `${resolvePublicOrigin(req)}/api/v1/auth/oidc/callback`,
      ipAddress: extractRequestClientIp(req),
    });
    setCookie(req, res, SSO_TICKET_COOKIE, result.ticketCookie, new Date(Date.now() + SSO_COOKIE_MS));
    const query = new URLSearchParams({ sso_code: result.ssoCode, redirect: result.redirectPath });
    res.redirect(302, `${resolvePublicOrigin(req)}/auth/oidc/callback?${query}`);
  } catch (err) {
    redirectToLogin(req, res, err);
  }
}

/** POST /oidc/exchange — Turn the one-time code of the callback into a session */
export async function oidcExchange(req: Request, res: Response): Promise<void> {
  const parsed = ssoExchangeSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'A valid ssoCode is required' });
    return;
  }
  try {
    const result = await oidcService.exchangeSsoTicket(
      { ...parsed.data, ticketCookie: readCookie(req, SSO_TICKET_COOKIE) },
      sessionMeta(req),
    );
    if (result.success) {
      clearCookie(req, res, SSO_TICKET_COOKIE);
      // This browser moves on to the new session, so nobody would ever end the one it had
      await authService.logout(readCookie(req, REFRESH_COOKIE));
    }
    sendSignIn(req, res, result);
  } catch (err) {
    sendExternalRefusal(res, err);
  }
}

/** POST /ldap/login — Sign in with the name and password of the company directory */
export async function ldapLogin(req: Request, res: Response): Promise<void> {
  const parsed = directoryLoginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Directory username and password are required' });
    return;
  }
  const { username, password, totpCode } = parsed.data;
  try {
    sendSignIn(req, res, await ldapService.authenticateAndSignIn(username, password, sessionMeta(req), totpCode));
  } catch (err) {
    sendExternalRefusal(res, err);
  }
}

/** POST /federated-login — Exchange external CI/K8s OIDC JWT for short-lived scoped Vault Bearer JWT */
export async function federatedLogin(req: Request, res: Response): Promise<void> {
  const token = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
  const policyId = typeof req.body?.policyId === 'string' ? req.body.policyId.trim() : undefined;
  const projectId = typeof req.body?.projectId === 'string' ? req.body.projectId.trim() : undefined;
  const requestedTtlSeconds =
    typeof req.body?.ttlSeconds === 'number' ? req.body.ttlSeconds : undefined;

  if (!token || (!policyId && !projectId)) {
    res.status(400).json({ error: 'Workload OIDC token and policyId (or projectId) are required' });
    return;
  }

  try {
    const out = await federationService.exchangeWorkloadJwt({
      token,
      policyId,
      projectId,
      requestedTtlSeconds,
      ipAddress: extractRequestClientIp(req),
    });
    res.json(out);
  } catch (err) {
    sendExternalRefusal(res, err);
  }
}
