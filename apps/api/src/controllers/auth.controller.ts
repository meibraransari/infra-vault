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
import { authService } from '../services/user-auth';
import {
  changePasswordSchema,
  inviteUserRequestSchema,
  loginRequestSchema,
  otpSendRequestSchema,
  refreshRequestSchema,
  registerRequestSchema,
  switchTenantRequestSchema,
} from '../schemas/common-schema';
import prisma from '../lib/prisma';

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

  const { email, password, tenantName, organizationName } = parsed.data;
  const result = await authService.register({ email, password, tenantName, organizationName });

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

  const { email } = parsed.data;
  const result = await authService.sendOTP(email);

  if (result.success) {
    res.json({ message: result.message });
  } else {
    res.status(400).json({ error: result.message });
  }
}

/** POST /login */
export async function login(req: Request, res: Response): Promise<void> {
  const parsed = loginRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const { email, otp, password } = parsed.data;
  const result = await authService.login(email, { otp, password });

  if (!result.success) {
    res.status(400).json({ error: result.message });
    return;
  }

  res.json(result);
}

/** POST /refresh */
export async function refreshToken(req: Request, res: Response): Promise<void> {
  const parsed = refreshRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const result = await authService.refreshAccessToken(parsed.data.refreshToken);

  if (!result.success) {
    res.status(401).json({ error: result.message });
    return;
  }

  res.json(result);
}

/** GET /me */
export async function getMe(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const organizations = user?.sub ? await authService.getUserOrganizations(user.sub) : [];
  const dbUser = user?.sub
    ? await prisma.user.findUnique({ where: { id: user.sub }, select: { mustChangePassword: true } })
    : null;
  res.json({
    id: user.sub,
    user,
    email: user.email,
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

/** POST /switch-tenant */
export async function switchTenant(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const parsed = switchTenantRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request', details: parsed.error.flatten() });
    return;
  }

  const { tenantId } = parsed.data;
  const result = await authService.switchTenant(user.sub, tenantId);

  if (!result.success) {
    res.status(403).json({ error: result.message });
    return;
  }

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
