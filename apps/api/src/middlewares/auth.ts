/**
 * Authentication Middleware — Dual-Path + Live PostgreSQL Session Validation
 *
 * Supports two authentication methods:
 * 1. Bearer JWT (Authorization header) — verified against DB so wiped/revoked sessions & role updates take effect immediately
 * 2. X-Passport-Token — for Machine Identities (CLI, services)
 *
 * Both paths attach a normalized `req.authContext` object for downstream use.
 */

import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import prisma from '../lib/prisma';
import { machineIdentityService } from '../services/machine-identity.service';
import { authService } from '../services/user-auth';
import { builtinRolesService } from '../services/builtin-roles.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { extractRequestClientIp, isIpAllowed } from '../utils/ip-allowlist';
import { config } from '../config/env';

export interface AuthContext {
  actorId: string;
  actorType: 'USER' | 'MACHINE_IDENTITY';
  tenantId?: string;
  email?: string;
  role?: string;
  orgRole?: string;
  customRoleId?: string | null;
  customRoleName?: string | null;
  jti?: string;
  scopes?: string[];
  permissions?: string[];
}

function mapOrgRoleToJwtRole(orgRole: string): string {
  const upper = orgRole.toUpperCase();
  if (upper === 'OWNER') return 'owner';
  if (upper === 'ADMIN') return 'admin';
  if (upper === 'AUDITOR') return 'auditor';
  return 'viewer';
}

export const authenticate = async (
  req: Request,
  res: Response,
  next: NextFunction,
) => {
  const authHeader = req.headers.authorization;
  const passportToken = req.headers['x-passport-token'] as string | undefined;

  // ─── Path 1: Machine Identity (X-Passport-Token) ──────────────────────
  if (passportToken) {
    try {
      const identity = await machineIdentityService.validatePassport(passportToken);

      if (!identity) {
        return res.status(401).json({ error: 'Unauthorized: Invalid or expired passport' });
      }

      if (identity.allowedIps && identity.allowedIps.length > 0) {
        const clientIp = extractRequestClientIp(req);
        if (!isIpAllowed(clientIp, identity.allowedIps)) {
          await safeLogAuditEvent({
            tenantId: identity.tenantId,
            actorId: identity.identityId,
            actorType: 'MACHINE_IDENTITY',
            action: 'PASSPORT_IP_DENIED',
            resourceType: 'MACHINE_IDENTITY',
            resourceId: identity.identityId,
            metadata: { clientIp, allowedIps: identity.allowedIps, path: req.originalUrl },
          });
          return res.status(403).json({
            error: `Forbidden: Machine Passport "${identity.name}" cannot be used from IP (${clientIp || 'unknown'}).`,
            code: 'PASSPORT_IP_RESTRICTED',
            clientIp: clientIp || 'unknown',
          });
        }
      }

      const authContext: AuthContext = {
        actorId: identity.identityId,
        actorType: 'MACHINE_IDENTITY',
        tenantId: identity.tenantId,
        scopes: identity.scopes,
      };

      (req as any).authContext = authContext;
      (req as any).tenantId = identity.tenantId;
      (req as any).user = {
        sub: identity.identityId,
        role: 'service',
        scopes: identity.scopes,
        tenantId: identity.tenantId,
        actorType: 'MACHINE_IDENTITY',
      };

      return next();
    } catch {
      return res.status(401).json({ error: 'Unauthorized: Passport validation failed' });
    }
  }

  // ─── Path 2: Bearer JWT (Authorization header) ────────────────────────
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(
      token,
      config.JWT_SECRET,
    ) as jwt.JwtPayload;

    if (!decoded || !decoded.sub) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    if (decoded.jti && (await authService.isJtiRevoked(String(decoded.jti)))) {
      return res.status(401).json({ error: 'Session revoked. Please sign in again.' });
    }

    // Support Bearer JWTs issued via POST /api/v1/auth/passport-login
    if (decoded.actorType === 'MACHINE_IDENTITY') {
      const identity = await prisma.machineIdentity.findUnique({
        where: { id: String(decoded.sub) },
        select: {
          id: true,
          tenantId: true,
          name: true,
          scopes: true,
          allowedIps: true,
          isActive: true,
          revokedAt: true,
          expiresAt: true,
        },
      });

      if (
        !identity ||
        !identity.isActive ||
        identity.revokedAt ||
        (identity.expiresAt && identity.expiresAt < new Date()) ||
        (decoded.tenantId && identity.tenantId !== String(decoded.tenantId))
      ) {
        return res.status(401).json({ error: 'Unauthorized: Machine Identity revoked or expired' });
      }

      if (identity.allowedIps && identity.allowedIps.length > 0) {
        const clientIp = extractRequestClientIp(req);
        if (!isIpAllowed(clientIp, identity.allowedIps)) {
          await safeLogAuditEvent({
            tenantId: identity.tenantId,
            actorId: identity.id,
            actorType: 'MACHINE_IDENTITY',
            action: 'PASSPORT_IP_DENIED',
            resourceType: 'MACHINE_IDENTITY',
            resourceId: identity.id,
            metadata: { clientIp, allowedIps: identity.allowedIps, path: req.originalUrl },
          });
          return res.status(403).json({
            error: `Forbidden: Machine Passport "${identity.name}" cannot be used from IP (${clientIp || 'unknown'}).`,
            code: 'PASSPORT_IP_RESTRICTED',
            clientIp: clientIp || 'unknown',
          });
        }
      }

      const authContext: AuthContext = {
        actorId: identity.id,
        actorType: 'MACHINE_IDENTITY',
        tenantId: identity.tenantId,
        scopes: identity.scopes,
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

      return next();
    }

    const dbUser = await prisma.user.findUnique({
      where: { id: decoded.sub },
      select: { id: true, email: true, tokenEpoch: true, tokensValidAfter: true },
    });

    if (!dbUser) {
      return res.status(401).json({ error: 'Session invalidated: user account not found' });
    }

    if (decoded.epoch !== undefined) {
      if (Number(decoded.epoch) !== dbUser.tokenEpoch) {
        return res.status(401).json({ error: 'Session invalidated after password or security update. Please sign in again.' });
      }
    } else if (dbUser.tokensValidAfter && decoded.iat && decoded.iat * 1000 < dbUser.tokensValidAfter.getTime()) {
      return res.status(401).json({ error: 'Session invalidated after password or security update. Please sign in again.' });
    }

    const tokenJti = decoded.jti ? String(decoded.jti) : undefined;
    if (tokenJti) {
      const trackedSession = await prisma.userSession.findUnique({
        where: { jti: tokenJti },
        select: { id: true, revokedAt: true, expiresAt: true, lastActiveAt: true },
      });
      if (!trackedSession) {
        return res.status(401).json({ error: 'Session not found or invalidated after restart. Please sign in again.' });
      }
      if (trackedSession.revokedAt || trackedSession.expiresAt < new Date()) {
        return res.status(401).json({ error: 'Session was terminated or expired. Please sign in again.' });
      }
      if (Date.now() - trackedSession.lastActiveAt.getTime() > 60_000) {
        const liveIp = extractRequestClientIp(req);
        void prisma.userSession
          .update({
            where: { id: trackedSession.id },
            data: {
              lastActiveAt: new Date(),
              ...(liveIp ? { ipAddress: liveIp.slice(0, 128) } : {}),
            },
          })
          .catch(() => {});
      }
    }

    let liveRole = (decoded.role as string) || 'viewer';
    let liveOrgRole = 'USER';
    let liveCustomRoleId: string | null = null;
    let liveCustomRoleName: string | null = null;
    let livePermissions: string[] = Array.isArray(decoded.permissions) ? decoded.permissions : [];

    if (decoded.tenantId) {
      const membership = await prisma.userTenant.findUnique({
        where: { userId_tenantId: { userId: dbUser.id, tenantId: String(decoded.tenantId) } },
        select: {
          role: true,
          customRoleId: true,
          customRole: {
            select: {
              id: true,
              name: true,
              baseRole: true,
              permissions: true,
            },
          },
        },
      });

      if (!membership) {
        return res.status(401).json({ error: 'Session invalidated: organization membership removed or deleted' });
      }

      if (membership.customRole) {
        liveCustomRoleId = membership.customRole.id;
        liveCustomRoleName = membership.customRole.name;
        liveOrgRole = membership.role || membership.customRole.baseRole;
        liveRole = mapOrgRoleToJwtRole(membership.customRole.baseRole);
        livePermissions = membership.customRole.permissions;
      } else {
        liveOrgRole = membership.role;
        liveRole = mapOrgRoleToJwtRole(membership.role);
        livePermissions = await builtinRolesService.getEffectiveRolePermissions(String(decoded.tenantId), membership.role);
      }
    }

    const authContext: AuthContext = {
      actorId: dbUser.id,
      actorType: 'USER',
      tenantId: decoded.tenantId,
      email: dbUser.email,
      role: liveRole,
      orgRole: liveOrgRole,
      customRoleId: liveCustomRoleId,
      customRoleName: liveCustomRoleName,
      jti: tokenJti,
      permissions: livePermissions,
    };

    (req as any).authContext = authContext;
    (req as any).user = {
      ...decoded,
      email: dbUser.email,
      role: liveRole,
      orgRole: liveOrgRole,
      customRoleId: liveCustomRoleId,
      customRoleName: liveCustomRoleName,
      jti: tokenJti,
      permissions: livePermissions,
    };
    (req as any).tenantId = decoded.tenantId;

    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
};
