/**
 * Authentication Middleware
 *
 * 1. Bearer access token: a typed JWT that names an active session. The session, the account and the
 *    organization membership are read from PostgreSQL on every request, so sign-outs and role
 *    changes take effect immediately, also when Redis is down.
 * 2. Machine Identity: the passport itself (X-Passport-Token) or a short-lived machine token
 *    obtained with it.
 *
 * Both attach a normalized `req.authContext` for downstream use.
 */

import { Request, Response, NextFunction } from 'express';
import { MachineIdentity } from '@prisma/client';
import prisma from '../lib/prisma';
import { MachineIdentityService, machineIdentityService } from '../services/machine-identity.service';
import {
  SESSION_PROBLEM_MESSAGES,
  findSessionProblem,
  sessionManagerService,
} from '../services/session-manager.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { systemSettingsService } from '../services/system-settings.service';
import { resolveRoleGrant } from '../services/access-policy';
import { extractRequestClientIp, isIpAllowed } from '../utils/ip-allowlist';
import { safeRequestPath } from '../utils/redact';
import { AccessTokenClaims, verifyToken } from '../utils/tokens';
import { recordRefusals } from './refusals';

export interface AuthContext {
  actorId: string;
  actorType: 'USER' | 'MACHINE_IDENTITY';
  tenantId?: string;
  email?: string;
  role?: string;
  orgRole?: string;
  customRoleId?: string | null;
  customRoleName?: string | null;
  permissions?: string[];
  // Human sessions
  sessionId?: string;
  isPlatformAdmin?: boolean;
  /** When this session last proved its password (and authenticator, if enrolled). */
  reauthenticatedAt?: Date | null;
  // Machine identities
  identityName?: string;
  scopes?: string[];
  /** The only project a passport works in. Null for passports that were never bound to one. */
  projectId?: string | null;
}

export function mapOrgRoleToJwtRole(orgRole: string): string {
  const upper = orgRole.toUpperCase();
  if (upper === 'OWNER') return 'owner';
  if (upper === 'ADMIN') return 'admin';
  if (upper === 'AUDITOR') return 'auditor';
  return 'viewer';
}

// Requests the web app makes on its own. They never count as user activity, whatever the client says.
const PASSIVE_PATHS = new Set(['/api/v1/auth/me', '/api/v1/system-settings/public']);

function isBackgroundRequest(req: Request, path: string): boolean {
  return req.headers['x-infravault-background'] === '1' || PASSIVE_PATHS.has(path);
}

// With a temporary password only the own account can be used until a new password is set.
function isOwnAccountPath(path: string): boolean {
  return path.startsWith('/api/v1/auth/') && path !== '/api/v1/auth/invite';
}

export interface SessionIdentity {
  context: AuthContext;
  session: { id: string; lastActiveAt: Date };
  mustChangePassword: boolean;
}

export type SessionCheck =
  | { ok: true; identity: SessionIdentity }
  | { ok: false; error: string; code: string };

/** Resolve verified token claims to a live session. Shared by the API guard and the API docs. */
export async function resolveSession(
  claims: Pick<AccessTokenClaims, 'sub' | 'sid' | 'tenantId' | 'epoch'>,
): Promise<SessionCheck> {
  const session = await prisma.userSession.findFirst({
    where: { id: claims.sid, userId: claims.sub },
    include: {
      user: {
        select: {
          id: true,
          email: true,
          tokenEpoch: true,
          isPlatformAdmin: true,
          mustChangePassword: true,
          scimActive: true,
        },
      },
    },
  });
  const problem = findSessionProblem(session);
  if (problem || !session) {
    const reason = problem || 'missing';
    return { ok: false, error: SESSION_PROBLEM_MESSAGES[reason], code: `SESSION_${reason.toUpperCase()}` };
  }
  if (!session.user.scimActive) {
    return { ok: false, error: 'This account has been deactivated by its directory.', code: 'SESSION_REVOKED' };
  }
  if (claims.epoch !== session.user.tokenEpoch) {
    return {
      ok: false,
      error: 'Session invalidated after password or security update. Please sign in again.',
      code: 'SESSION_REVOKED',
    };
  }

  const membership = await prisma.userTenant.findUnique({
    where: { userId_tenantId: { userId: session.user.id, tenantId: claims.tenantId } },
    select: {
      role: true,
      customRoleId: true,
      grantedPermissions: true,
      revokedPermissions: true,
      suspendedAt: true,
    },
  });
  const authority =
    membership && !membership.suspendedAt ? await resolveRoleGrant(claims.tenantId, membership) : null;
  if (!authority) {
    return {
      ok: false,
      error: 'Session invalidated: organization membership removed or deleted',
      code: 'MEMBERSHIP_REMOVED',
    };
  }

  return {
    ok: true,
    identity: {
      session,
      mustChangePassword: session.user.mustChangePassword,
      context: {
        actorId: session.user.id,
        actorType: 'USER',
        tenantId: claims.tenantId,
        email: session.user.email,
        role: mapOrgRoleToJwtRole(authority.role),
        orgRole: authority.role,
        customRoleId: authority.customRoleId,
        customRoleName: authority.customRoleName,
        permissions: authority.permissions,
        sessionId: session.id,
        isPlatformAdmin: session.user.isPlatformAdmin,
        reauthenticatedAt: session.reauthenticatedAt,
      },
    },
  };
}

async function authenticateMachine(
  req: Request,
  res: Response,
  next: NextFunction,
  identity: MachineIdentity | null,
): Promise<void> {
  if (!identity) {
    res.status(401).json({ error: 'Unauthorized: Invalid, revoked or expired machine identity' });
    return;
  }

  if (identity.allowedIps.length > 0) {
    const clientIp = extractRequestClientIp(req);
    if (!isIpAllowed(clientIp, identity.allowedIps)) {
      await safeLogAuditEvent({
        tenantId: identity.tenantId,
        projectId: identity.projectId,
        actorId: identity.id,
        actorType: 'MACHINE_IDENTITY',
        action: 'PASSPORT_IP_DENIED',
        resourceType: 'MACHINE_IDENTITY',
        resourceId: identity.id,
        metadata: { clientIp, allowedIps: identity.allowedIps, path: safeRequestPath(req) },
      });
      res.status(403).json({
        error: `Forbidden: Machine Passport "${identity.name}" cannot be used from IP (${clientIp || 'unknown'}).`,
        code: 'PASSPORT_IP_RESTRICTED',
        clientIp: clientIp || 'unknown',
      });
      return;
    }
  }

  const authContext: AuthContext = {
    actorId: identity.id,
    actorType: 'MACHINE_IDENTITY',
    tenantId: identity.tenantId,
    projectId: identity.projectId,
    identityName: identity.name,
    scopes: identity.scopes,
    permissions: [],
  };
  (req as any).authContext = authContext;
  (req as any).tenantId = identity.tenantId;
  (req as any).user = {
    sub: identity.id,
    role: 'service',
    scopes: identity.scopes,
    tenantId: identity.tenantId,
    actorType: 'MACHINE_IDENTITY',
    identityName: identity.name,
  };
  recordRefusals(req, res);
  next();
}

export const authenticate = async (
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  try {
    const passport = req.headers['x-passport-token'];
    if (typeof passport === 'string' && passport) {
      const identity = await machineIdentityService.validatePassport(passport);
      if (!identity) {
        await machineIdentityService.reportRefusal(passport, { path: safeRequestPath(req), ipAddress: extractRequestClientIp(req) });
      }
      await authenticateMachine(req, res, next, identity);
      return;
    }

    const [scheme, bearer] = (req.headers.authorization || '').split(' ');
    if (scheme !== 'Bearer' || !bearer) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }

    const machineClaims = verifyToken('machine', bearer);
    if (machineClaims) {
      if (machineClaims.federatedPolicyId) {
        // Switching federation off also ends the access of tokens that were given out before
        const isOn = systemSettingsService.getBoolean('FEDERATION_ENABLED');
        const policy = isOn && (await prisma.federatedCredentialPolicy.findFirst({
          where: {
            id: machineClaims.federatedPolicyId,
            tenantId: machineClaims.tenantId,
            isActive: true,
            project: { isDeleted: false },
          },
          select: {
            id: true,
            tenantId: true,
            projectId: true,
            name: true,
            scopes: true,
            allowedIps: true,
            createdAt: true,
            lastExchangedAt: true,
          },
        }));
        if (!policy) {
          await authenticateMachine(req, res, next, null);
          return;
        }
        await authenticateMachine(req, res, next, {
          id: policy.id,
          tenantId: policy.tenantId,
          projectId: policy.projectId,
          name: `federated:${policy.name}`,
          scopes: policy.scopes,
          allowedIps: policy.allowedIps,
          isActive: true,
          createdAt: policy.createdAt,
          revokedAt: null,
          revokedBy: null,
          expiresAt: null,
          tokenHash: '',
          lastUsedAt: policy.lastExchangedAt,
        });
        return;
      }

      const identity = await prisma.machineIdentity.findUnique({ where: { id: machineClaims.sub } });
      const usable = identity?.tenantId === machineClaims.tenantId && MachineIdentityService.isUsable(identity);
      await authenticateMachine(req, res, next, usable ? identity : null);
      return;
    }

    const claims = verifyToken('access', bearer);
    if (!claims) {
      res.status(401).json({ error: 'Invalid token', code: 'TOKEN_INVALID' });
      return;
    }

    const check = await resolveSession(claims);
    if (!check.ok) {
      res.status(401).json({ error: check.error, code: check.code });
      return;
    }

    const { context, session, mustChangePassword } = check.identity;
    const path = (req.baseUrl || '') + req.path;
    if (mustChangePassword && !isOwnAccountPath(path)) {
      res.status(403).json({
        error: 'Set a new password before you continue. Your current one is temporary.',
        code: 'PASSWORD_CHANGE_REQUIRED',
      });
      return;
    }
    if (!isBackgroundRequest(req, path)) {
      await sessionManagerService.recordActivity(session, { ipAddress: extractRequestClientIp(req) });
    }

    (req as any).authContext = context;
    (req as any).tenantId = context.tenantId;
    (req as any).user = {
      sub: context.actorId,
      actorType: 'USER',
      email: context.email,
      role: context.role,
      orgRole: context.orgRole,
      customRoleId: context.customRoleId,
      customRoleName: context.customRoleName,
      permissions: context.permissions,
      tenantId: context.tenantId,
      isPlatformAdmin: context.isPlatformAdmin,
    };
    recordRefusals(req, res);
    next();
  } catch (err) {
    // A database problem is not a bad credential: answering 401 would sign everybody out.
    next(err);
  }
};
