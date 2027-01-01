/**
 * RBAC Middleware — Role-Based Access Control for human users
 *
 * Machine identities are refused by default. The few operations they may perform go through
 * assertProjectAccess(), which checks project, environment and action.
 */

import { Request, Response, NextFunction } from 'express';
import { PermissionKey } from '../config/permissions';
import { safeLogAuditEvent } from '../services/audit.service';
import { safeRequestPath } from '../utils/redact';
import { listAccessibleProjectIds } from '../utils/project-access';
import { getAuthContext } from '../utils/request';
import { AuthContext } from './auth';

export type Role = 'owner' | 'admin' | 'auditor' | 'viewer';

const ROLE_MATRIX: Record<Role, Role[]> = {
  owner: ['owner'],
  admin: ['owner', 'admin'],
  auditor: ['owner', 'admin', 'auditor'],
  viewer: ['owner', 'admin', 'auditor', 'viewer'],
};

/** Actions for the whole installation need a proof of identity that is at most this old. */
export const FRESH_AUTH_WINDOW_MS = 10 * 60 * 1000;

/** `projectId` has to be one of the active organization. */
export async function auditDenial(
  req: Request,
  authCtx: AuthContext,
  metadata: Record<string, unknown>,
  projectId?: string,
): Promise<void> {
  await safeLogAuditEvent({
    tenantId: authCtx.tenantId || null,
    projectId,
    actorId: authCtx.actorId,
    actorType: authCtx.actorType,
    action: 'RBAC_DENIED',
    resourceType: 'RBAC',
    resourceId: safeRequestPath(req).slice(0, 120),
    metadata: { ...metadata, method: req.method },
  });
}

async function refuseMachine(req: Request, res: Response, authCtx: AuthContext): Promise<void> {
  await auditDenial(req, authCtx, { reason: 'machine identity on a human-only function' });
  res.status(403).json({
    error: 'Forbidden: Machine identities cannot use this function',
    code: 'MACHINE_NOT_ALLOWED',
  });
}

function hasIdentity(req: Request): boolean {
  return Boolean((req as any).authContext);
}

const isUnrestrictedOwner = (authCtx: AuthContext): boolean => authCtx.role === 'owner' && !authCtx.customRoleId;

/** The rule of rbacMiddleware() for a permission, for functions that need it only in some cases. */
export const holdsPermission = (authCtx: AuthContext, permission: PermissionKey): boolean =>
  isUnrestrictedOwner(authCtx) || (authCtx.permissions || []).includes(permission);

/**
 * Allows access when the caller is an unrestricted OWNER or holds AT LEAST ONE of `requiredPermissions`.
 * With `{ orAsProjectAdmin: true }`, a Project ADMIN on `:projectId` is also allowed.
 */
export const requireAnyPermission = (
  requiredPermissions: PermissionKey[],
  { orAsProjectAdmin = false } = {},
) => {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    if (!hasIdentity(req)) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const authCtx = getAuthContext(req);
    if (authCtx.actorType !== 'USER') {
      await refuseMachine(req, res, authCtx);
      return;
    }
    if (!authCtx.tenantId) {
      res.status(403).json({ error: 'Forbidden: No tenant context' });
      return;
    }
    if (req.params.tenantId && req.params.tenantId !== authCtx.tenantId) {
      res.status(403).json({ error: 'Forbidden: Cross-tenant access denied' });
      return;
    }

    let isAllowed =
      isUnrestrictedOwner(authCtx) || requiredPermissions.some(perm => (authCtx.permissions || []).includes(perm));

    if (!isAllowed && orAsProjectAdmin) {
      const targetProjectId = req.params.projectId;
      const adminProjects = await listAccessibleProjectIds(authCtx, 'ADMIN', requiredPermissions);
      isAllowed = targetProjectId ? adminProjects.includes(targetProjectId) : adminProjects.length > 0;
    }

    if (!isAllowed) {
      await auditDenial(req, authCtx, {
        requiredAnyPermission: requiredPermissions,
        actualRole: (authCtx.role as Role) || 'viewer',
        customRoleName: authCtx.customRoleName || null,
      });
      res.status(403).json({
        error: `Forbidden: Requires one of [${requiredPermissions.join(', ')}]`,
      });
      return;
    }
    next();
  };
};

/** Only human users, without any further role requirement. */
export const requireUser = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  if (!hasIdentity(req)) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER') {
    await refuseMachine(req, res, authCtx);
    return;
  }
  next();
};

/**
 * Requires a role in the active organization or, when `requiredPermission` is given, exactly that
 * permission. The organization in the URL must be the active one.
 *
 * `orAsProjectAdmin` also lets in people who hold the permission in one of their projects only. The
 * function behind it then has to keep to these projects itself.
 */
export const rbacMiddleware = (
  requiredRole: Role,
  requiredPermission?: PermissionKey,
  { orAsProjectAdmin = false } = {},
) => {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    if (!hasIdentity(req)) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const authCtx = getAuthContext(req);
    if (authCtx.actorType !== 'USER') {
      await refuseMachine(req, res, authCtx);
      return;
    }

    if (!authCtx.tenantId) {
      res.status(403).json({ error: 'Forbidden: No tenant context' });
      return;
    }
    if (req.params.tenantId && req.params.tenantId !== authCtx.tenantId) {
      res.status(403).json({ error: 'Forbidden: Cross-tenant access denied' });
      return;
    }

    const role = (authCtx.role as Role) || 'viewer';
    const hasCoarseRole = ROLE_MATRIX[requiredRole].includes(role);

    let isAllowed: boolean;
    if (isUnrestrictedOwner(authCtx)) isAllowed = true;
    else if (requiredRole === 'owner') isAllowed = false;
    else if (requiredPermission) isAllowed = holdsPermission(authCtx, requiredPermission);
    // A custom role is defined by its permissions, so its base role alone opens nothing beyond reading.
    else isAllowed = hasCoarseRole && (requiredRole === 'viewer' || !authCtx.customRoleId);

    if (!isAllowed && orAsProjectAdmin && requiredPermission) {
      isAllowed = (await listAccessibleProjectIds(authCtx, 'ADMIN', [requiredPermission])).length > 0;
    }
    if (!isAllowed) {
      await auditDenial(req, authCtx, {
        requiredRole,
        requiredPermission: requiredPermission || null,
        actualRole: role,
        customRoleName: authCtx.customRoleName || null,
      });
      res.status(403).json({
        error: `Forbidden: Requires '${requiredPermission || requiredRole}', you have '${authCtx.customRoleName || role}'`,
      });
      return;
    }
    next();
  };
};

/**
 * Functions that concern the whole installation. Being the owner of an organization is not enough:
 * anybody can create one.
 */
export const requirePlatformAdmin = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  if (!hasIdentity(req)) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER') {
    await refuseMachine(req, res, authCtx);
    return;
  }
  if (!authCtx.isPlatformAdmin) {
    await auditDenial(req, authCtx, { requiredRole: 'platform_admin', actualRole: authCtx.role || null });
    res.status(403).json({
      error: 'Forbidden: Only a platform administrator can do this',
      code: 'PLATFORM_ADMIN_REQUIRED',
    });
    return;
  }
  next();
};

export function isFreshlyAuthenticated(authCtx: AuthContext, now = Date.now()): boolean {
  const provenAt = authCtx.reauthenticatedAt?.getTime();
  return provenAt !== undefined && now - provenAt < FRESH_AUTH_WINDOW_MS;
}

/** The client reacts to REAUTH_REQUIRED by asking for the password and repeating the request. */
export const requireFreshAuth = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  if (!hasIdentity(req)) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER') {
    await refuseMachine(req, res, authCtx);
    return;
  }
  if (!isFreshlyAuthenticated(authCtx)) {
    res.status(403).json({
      error: 'Confirm your identity to continue',
      code: 'REAUTH_REQUIRED',
    });
    return;
  }
  next();
};

export default rbacMiddleware;
