import type { NextFunction, Request, Response } from 'express';
import { systemSettingsService } from '../services/system-settings.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { safeRequestPath } from '../utils/redact';
import { getAuthContext } from '../utils/request';

/**
 * Blocks vault/share/identity write mutations and credential exports when VAULT_READ_ONLY_MODE is
 * active. Keeps single reads, audit logs, session termination, share revocation, and System Settings accessible
 * so administrators can contain incidents and lift freeze mode safely.
 */
export async function requireWritableControlPlane(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  if (!systemSettingsService.getBoolean('VAULT_READ_ONLY_MODE')) {
    next();
    return;
  }

  const authCtx = getAuthContext(req);
  await safeLogAuditEvent({
    tenantId: authCtx.tenantId || (typeof req.params?.tenantId === 'string' ? req.params.tenantId : null),
    projectId: typeof req.params?.projectId === 'string' ? req.params.projectId : null,
    actorId: authCtx.actorId || 'unknown',
    actorType: authCtx.actorType || 'USER',
    action: 'VAULT_READ_ONLY_BLOCKED',
    resourceType: 'SYSTEM_SETTING',
    resourceId: 'VAULT_READ_ONLY_MODE',
    metadata: { method: req.method, path: safeRequestPath(req) },
  });

  res.status(423).json({
    error: 'Vault is currently in Incident Read-Only Freeze Mode (VAULT_READ_ONLY_MODE). Writes, imports, exports, shares, and passport creation are temporarily paused.',
    code: 'VAULT_READ_ONLY_MODE',
  });
}
