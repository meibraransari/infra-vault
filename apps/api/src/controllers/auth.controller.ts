/**
 * Auth Controller — HTTP request/response handlers for authentication
 *
 * Endpoints:
 *   POST /register       — Create user + auto-create tenant
 *   POST /otp/send       — Send OTP to registered email
 *   POST /login          — Login with email + OTP (or recovery code)
 *   POST /refresh        — Refresh access token
 *   GET  /me             — Get current user info
 *   POST /switch-tenant  — Switch active tenant context
 *   POST /invite         — Invite a user to your tenant
 */

import { Request, Response } from 'express';
import { randomUUID } from 'crypto';
import jwt from 'jsonwebtoken';
import { config } from '../config/env';
import { authService } from '../services/user-auth';
import { machineIdentityService } from '../services/machine-identity.service';
import { sessionManagerService } from '../services/session-manager.service';
import { systemSettingsService } from '../services/system-settings.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { extractRequestClientIp, isIpAllowed } from '../utils/ip-allowlist';
import {
  changePasswordSchema,
  inviteUserRequestSchema,
  loginRequestSchema,
  otpSendRequestSchema,
  refreshRequestSchema,
  registerRequestSchema,
  switchTenantRequestSchema,
  totpDisableSchema,
  totpForcedEnrollSchema,
  totpVerifySchema,
  updateProfileSchema,
} from '../schemas/common-schema';
import prisma from '../lib/prisma';

const REFRESH_COOKIE_NAME = 'iv_refresh_token';
const DOCS_COOKIE_NAME = 'infra_vault_docs_token';

function isRequestHttps(req: Request): boolean {
  const proto = typeof req.headers['x-forwarded-proto'] === 'string' ? req.headers['x-forwarded-proto'] : '';
  return req.secure || proto.split(',')[0].trim().toLowerCase() === 'https' || (config.API_URL || '').startsWith('https://');
}

function setRefreshCookie(req: Request, res: Response, token?: string | null): void {
  if (!token) return;
  res.cookie(REFRESH_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'strict',
    secure: isRequestHttps(req),
    path: '/api/v1/auth',
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

function clearRefreshCookie(req: Request, res: Response): void {
  res.clearCookie(REFRESH_COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'strict',
    secure: isRequestHttps(req),
    path: '/api/v1/auth',
  });
  res.clearCookie(DOCS_COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isRequestHttps(req),
    path: '/',
  });
}

function extractRefreshCookie(req: Request): string | undefined {
  const raw = req.headers.cookie;
  if (!raw) return undefined;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    if (part.slice(0, idx).trim() === REFRESH_COOKIE_NAME) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return undefined;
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

/** POST /register */
export async function register(req: Request, res: Response): Promise<void> {
  const parsed = registerRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const { email, password, otp, tenantName, organizationName } = parsed.data;
  const result = await authService.register({ email, password, otp, tenantName, organizationName });

  if (!result.success) {
    res.status(result.alreadyInitialized ? 403 : 400).json({ error: result.message });
    return;
  }

  setRefreshCookie(req, res, (result as { refreshToken?: string }).refreshToken);
  res.status(201).json(result);
}

/** POST /signup/otp */
export async function sendSignupOtp(req: Request, res: Response): Promise<void> {
  const parsed = otpSendRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const result = await authService.sendSignupOTP(parsed.data.email);
  if (!result.success) {
    res.status(result.alreadyInitialized ? 403 : 400).json({ error: result.message });
    return;
  }

  res.json({ message: result.message });
}

/** POST /otp/send */
export async function sendOtp(req: Request, res: Response): Promise<void> {
  const parsed = otpSendRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const { email } = parsed.data;
  const result = await authService.sendOTP(email, {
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
  const ipAddress = extractRequestClientIp(req);
  const userAgent = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined;
  const result = await authService.login(email, { otp, password, totpCode, ipAddress, userAgent });

  if (!result.success) {
    res.status(result.forbidden ? 403 : 400).json({
      error: result.message,
      ...(result.requiresTotp ? { requiresTotp: true } : {}),
      ...(result.requiresTotpSetup ? { requiresTotpSetup: true, totpSetup: result.totpSetup } : {}),
    });
    return;
  }

  setRefreshCookie(req, res, (result as { refreshToken?: string }).refreshToken);
  res.json(result);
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
    {
      ipAddress: extractRequestClientIp(req),
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
    },
  );

  if (!result.success) {
    res.status(400).json({ error: result.message });
    return;
  }

  setRefreshCookie(req, res, (result as { refreshToken?: string }).refreshToken);
  res.json(result);
}

/** POST /passport-login — Exchange a Machine Identity Passport (bv_...) for a short-lived Bearer JWT */
export async function passportLogin(req: Request, res: Response): Promise<void> {
  const headerToken = typeof req.headers['x-passport-token'] === 'string' ? req.headers['x-passport-token'].trim() : '';
  const bodyToken = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
  const rawToken = bodyToken || headerToken;

  if (!rawToken) {
    res.status(400).json({ error: 'Passport token is required (pass body.token or X-Passport-Token header)' });
    return;
  }

  const ttlRank: Record<string, number> = {
    '15m': 900,
    '1h': 3600,
    '4h': 14400,
    '12h': 43200,
    '24h': 86400,
  };
  const configuredMaxTtl = systemSettingsService.get('MAX_PASSPORT_TOKEN_TTL', '24h').trim();
  const effectiveMaxTtl = ttlRank[configuredMaxTtl] ? configuredMaxTtl : '24h';
  const explicitTtlRaw = typeof req.body?.expiresIn === 'string' ? req.body.expiresIn.trim() : '';

  if (explicitTtlRaw && ttlRank[explicitTtlRaw] && ttlRank[explicitTtlRaw] > ttlRank[effectiveMaxTtl]) {
    try {
      const previewId = await machineIdentityService.validatePassport(rawToken);
      await safeLogAuditEvent({
        tenantId: previewId?.tenantId || null,
        actorId: previewId?.identityId || 'unknown-passport',
        actorType: 'MACHINE_IDENTITY',
        action: 'PASSPORT_TTL_DENIED',
        resourceType: 'MACHINE_IDENTITY',
        resourceId: previewId?.identityId || 'unknown',
        ipAddress: extractRequestClientIp(req) || null,
        metadata: {
          requestedExpiresIn: explicitTtlRaw,
          maxPassportTokenTtl: effectiveMaxTtl,
        },
      });
    } catch {
      // ignore audit failure
    }
    res.status(403).json({
      error: `Requested passport token TTL (${explicitTtlRaw}) exceeds system policy MAX_PASSPORT_TOKEN_TTL (${effectiveMaxTtl}).`,
      maxPassportTokenTtl: effectiveMaxTtl,
    });
    return;
  }

  const requestedTtl =
    explicitTtlRaw && ttlRank[explicitTtlRaw]
      ? explicitTtlRaw
      : ttlRank['1h'] <= ttlRank[effectiveMaxTtl]
        ? '1h'
        : effectiveMaxTtl;

  try {
    const identity = await machineIdentityService.validatePassport(rawToken);
    if (!identity) {
      await safeLogAuditEvent({
        tenantId: null,
        actorId: 'unknown-passport',
        actorType: 'MACHINE_IDENTITY',
        action: 'PASSPORT_LOGIN_FAILED',
        resourceType: 'MACHINE_IDENTITY',
        resourceId: 'unknown',
        ipAddress: extractRequestClientIp(req) || null,
        metadata: {
          path: '/api/v1/auth/passport-login',
          reason: 'Invalid, revoked, or expired Machine Identity Passport',
        },
      });
      res.status(401).json({ error: 'Invalid, revoked, or expired Machine Identity Passport' });
      return;
    }

    const clientIp = extractRequestClientIp(req);
    if (identity.allowedIps && identity.allowedIps.length > 0 && !isIpAllowed(clientIp, identity.allowedIps)) {
      await safeLogAuditEvent({
        tenantId: identity.tenantId,
        actorId: identity.identityId,
        actorType: 'MACHINE_IDENTITY',
        action: 'PASSPORT_IP_DENIED',
        resourceType: 'MACHINE_IDENTITY',
        resourceId: identity.identityId,
        metadata: { clientIp, allowedIps: identity.allowedIps, path: '/api/v1/auth/passport-login' },
      });
      res.status(403).json({
        error: `Forbidden: Machine Passport "${identity.name}" cannot log in from IP (${clientIp || 'unknown'}).`,
        code: 'PASSPORT_IP_RESTRICTED',
        clientIp: clientIp || 'unknown',
      });
      return;
    }

    const accessToken = jwt.sign(
      {
        sub: identity.identityId,
        actorType: 'MACHINE_IDENTITY',
        identityName: identity.name,
        tenantId: identity.tenantId,
        scopes: identity.scopes,
        role: 'service',
      },
      config.JWT_SECRET,
      { expiresIn: requestedTtl as any, jwtid: randomUUID() },
    );

    await safeLogAuditEvent({
      tenantId: identity.tenantId,
      actorId: identity.identityId,
      actorType: 'MACHINE_IDENTITY',
      action: 'PASSPORT_LOGIN',
      resourceType: 'MACHINE_IDENTITY',
      resourceId: identity.identityId,
      metadata: {
        identityName: identity.name,
        scopes: identity.scopes,
        expiresIn: requestedTtl,
      },
    });

    res.json({
      success: true,
      tokenType: 'Bearer',
      accessToken,
      expiresIn: requestedTtl,
      identity: {
        id: identity.identityId,
        name: identity.name,
        tenantId: identity.tenantId,
        scopes: identity.scopes,
        allowedIps: identity.allowedIps,
      },
    });
  } catch {
    res.status(500).json({ error: 'Failed to authenticate machine passport' });
  }
}

/** POST /refresh */
export async function refreshToken(req: Request, res: Response): Promise<void> {
  const parsed = refreshRequestSchema.safeParse(req.body || {});
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const candidateRefresh = parsed.data.refreshToken || extractRefreshCookie(req);
  if (!candidateRefresh || candidateRefresh.length < 20) {
    res.status(400).json({ error: 'Refresh token is required' });
    return;
  }

  const result = await authService.refreshAccessToken(candidateRefresh, {
    ipAddress: extractRequestClientIp(req),
    userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
  });

  if (!result.success) {
    clearRefreshCookie(req, res);
    res.status(401).json({ error: result.message });
    return;
  }

  setRefreshCookie(req, res, (result as { refreshToken?: string }).refreshToken);
  res.json(result);
}

/** POST /logout — Revoke active access & refresh JWTs in Redis blocklist */
export async function logout(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const authHeader = req.headers.authorization;
  const accessToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
  const refreshTokenStr =
    (typeof req.body?.refreshToken === 'string' ? req.body.refreshToken.trim() : undefined) ||
    extractRefreshCookie(req);

  if (!user?.sub) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }

  try {
    await authService.logoutSession({
      accessToken,
      refreshToken: refreshTokenStr,
      actorId: String(user.sub),
      tenantId: user.tenantId ? String(user.tenantId) : null,
    });
    clearRefreshCookie(req, res);
    res.json({ success: true, message: 'Session revoked and logged out' });
  } catch {
    res.status(500).json({ error: 'Failed to revoke session' });
  }
}

/** POST /swagger-session — Exchange verified Bearer JWT for an HttpOnly browser Swagger UI cookie */
export async function createSwaggerSession(req: Request, res: Response): Promise<void> {
  const authHeader = req.headers.authorization;
  const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const authCtx = (req as any).authContext;

  if (!token || !authCtx || authCtx.actorType !== 'USER') {
    res.status(401).json({ error: 'Unauthorized: Bearer user session required for Swagger docs access' });
    return;
  }

  res.cookie(DOCS_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isRequestHttps(req),
    path: '/',
    maxAge: 15 * 60 * 1000,
  });

  if (authCtx.tenantId) {
    void safeLogAuditEvent({
      tenantId: authCtx.tenantId,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'SWAGGER_DOCS_ACCESS',
      resourceType: 'SYSTEM',
      resourceId: 'swagger-ui',
    });
  }

  res.json({ success: true });
}

/** GET /me */
export async function getMe(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const organizations = user?.sub ? await authService.getUserOrganizations(user.sub) : [];
  const dbUser = user?.sub
    ? await prisma.user.findUnique({
        where: { id: user.sub },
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
          totpEnabled: true,
          recoveryCodes: true,
          createdAt: true,
          updatedAt: true,
        },
      })
    : null;
  res.json({
    id: user.sub,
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
    mustSetupTotp: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA', false) && !(dbUser?.totpEnabled),
    recoveryCodesRemaining: dbUser?.recoveryCodes?.length ?? 0,
    createdAt: dbUser?.createdAt || null,
    updatedAt: dbUser?.updatedAt || null,
    role: user.role,
    orgRole: user.orgRole,
    customRoleId: user.customRoleId || null,
    customRoleName: user.customRoleName || null,
    tenantId: user.tenantId,
    permissions: user.permissions,
    mustChangePassword: dbUser?.mustChangePassword || false,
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
  const user = (req as any).user;
  const parsed = changePasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid password payload', details: parsed.error.flatten() });
    return;
  }

  const result = await authService.changePassword(
    user.sub,
    parsed.data.currentPassword,
    parsed.data.newPassword,
    user.tenantId,
    {
      currentJti: user.jti ? String(user.jti) : undefined,
      ipAddress: extractRequestClientIp(req),
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
    },
  );
  if (!result.success) {
    res.status(400).json({ error: result.message });
    return;
  }
  res.json(result);
}

/** POST /recovery-codes/regenerate */
export async function regenerateRecoveryCodes(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  try {
    const recoveryCodes = await authService.regenerateRecoveryCodes(user.sub, user.tenantId);
    res.json({ recoveryCodes });
  } catch {
    res.status(500).json({ error: 'Failed to regenerate recovery codes' });
  }
}

/** POST /totp/setup */
export async function setupTotp(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  try {
    const data = await authService.initiateTotpSetup(user.sub, user.tenantId);
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.json(data);
  } catch {
    res.status(500).json({ error: 'Failed to initiate TOTP setup' });
  }
}

/** POST /totp/enable */
export async function enableTotp(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const parsed = totpVerifySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid 6-digit TOTP code' });
    return;
  }
  const result = await authService.enableTotp(user.sub, parsed.data.code, user.tenantId);
  res.status(result.success ? 200 : 400).json(result);
}

/** POST /totp/disable */
export async function disableTotp(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const parsed = totpDisableSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Provide password or current 6-digit TOTP code' });
    return;
  }
  const result = await authService.disableTotp(user.sub, parsed.data, user.tenantId, {
    currentJti: user.jti ? String(user.jti) : undefined,
    ipAddress: extractRequestClientIp(req),
    userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
  });
  res.status(result.success ? 200 : 400).json(result);
}

/** GET /my-sessions — Latest 5 signed-in sessions exclusively for the authenticated user */
export async function getMySessions(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  if (!user?.sub) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }
  const rawLimit = Number(req.query.limit);
  const limit = Number.isFinite(rawLimit) ? Math.min(5, Math.max(1, Math.floor(rawLimit))) : 5;
  try {
    const sessions = await sessionManagerService.getMyRecentSessions(
      String(user.sub),
      user.jti ? String(user.jti) : undefined,
      limit,
    );
    res.json({ success: true, sessions });
  } catch {
    res.status(500).json({ error: 'Failed to load recent sessions' });
  }
}

/** POST /sessions/revoke-all */
export async function revokeAllSessions(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  try {
    const result = await authService.revokeAllSessions(user.sub, user.tenantId, {
      currentJti: user.jti ? String(user.jti) : undefined,
      ipAddress: extractRequestClientIp(req),
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
    });
    setRefreshCookie(req, res, (result as { refreshToken?: string }).refreshToken);
    res.json(result);
  } catch {
    res.status(500).json({ error: 'Failed to revoke sessions' });
  }
}

/** POST /switch-tenant */
export async function switchTenant(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const parsed = switchTenantRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const { tenantId } = parsed.data;
  const result = await authService.switchTenant(user.sub, tenantId, {
    currentJti: user.jti ? String(user.jti) : undefined,
    ipAddress: extractRequestClientIp(req),
    userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
  });

  if (!result.success) {
    res.status(403).json({ error: result.message });
    return;
  }

  setRefreshCookie(req, res, (result as { refreshToken?: string }).refreshToken);
  res.json(result);
}

/** POST /invite */
export async function inviteUser(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const parsed = inviteUserRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const { email, role, password } = parsed.data;
  const tenantId = user.tenantId;
  if (!tenantId) {
    res.status(403).json({ error: 'No tenant context in your session' });
    return;
  }

  const result = await authService.inviteUserToTenant(user.sub, tenantId, email, role, password);

  if (!result.success) {
    res.status(400).json({ error: result.message });
    return;
  }

  res.json(result);
}
