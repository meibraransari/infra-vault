/**
 * Request Utilities — Shared helpers for extracting auth context
 *
 * DRY: All controllers use these instead of ad-hoc req.user access.
 */

import { Request } from 'express';
import { AuthContext } from '../middlewares/auth';

const ANONYMOUS: AuthContext = Object.freeze({
  actorId: 'anonymous',
  actorType: 'USER',
  tenantId: '',
  permissions: [],
}) as AuthContext;

/**
 * The verified identity behind the request, as set by authenticate(). Requests that did not pass
 * through it get an identity without organization or permissions, which every check refuses.
 */
export function getAuthContext(req: Request): AuthContext {
  return (req as any).authContext || ANONYMOUS;
}

export function getUserId(req: Request): string {
  return getAuthContext(req).actorId;
}

/** True when the request acts inside the given organization. An empty context never matches. */
export function isActiveTenant(authCtx: AuthContext, tenantId: string): boolean {
  return Boolean(authCtx.tenantId) && authCtx.tenantId === tenantId;
}
