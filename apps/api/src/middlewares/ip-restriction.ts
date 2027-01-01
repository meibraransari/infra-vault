import type { Request, Response, NextFunction } from 'express';
import { systemSettingsService } from '../services/system-settings.service';
import { extractRequestClientIp, isIpAllowed, parseAllowlistEntries } from '../utils/ip-allowlist';
import { logger } from '../utils/logger';
import { safeRequestPath } from '../utils/redact';
import { verifyToken } from '../utils/tokens';
import { safeLogAuditEvent } from '../services/audit.service';

const EXEMPT_HEALTH_PATHS = new Set(['/health', '/api/v1/health']);

/** Whose valid token came from the wrong place. Their organization has to hear about it: it may be stolen. */
function identifyTokenOwner(req: Request): { tenantId: string; actorId: string; actorType: string } | null {
  const token = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1];
  const person = verifyToken('access', token);
  if (person) return { tenantId: person.tenantId, actorId: person.sub, actorType: 'USER' };
  const machine = verifyToken('machine', token);
  return machine && { tenantId: machine.tenantId, actorId: machine.sub, actorType: 'MACHINE_IDENTITY' };
}

/**
 * Global IP Address & CIDR Subnet Restriction Middleware
 *
 * Enforces `ENABLE_GLOBAL_IP_RESTRICTION` + `GLOBAL_ALLOWED_IPS` from `system_setting`.
 * Health endpoints stay reachable so container orchestration probes remain green.
 */
export function globalIpRestrictionMiddleware(req: Request, res: Response, next: NextFunction): void {
  if (EXEMPT_HEALTH_PATHS.has(req.path)) {
    next();
    return;
  }

  const enabled = systemSettingsService.getBoolean('ENABLE_GLOBAL_IP_RESTRICTION');
  if (!enabled) {
    next();
    return;
  }

  const allowlist = parseAllowlistEntries(systemSettingsService.get('GLOBAL_ALLOWED_IPS'));
  if (allowlist.length === 0) {
    next();
    return;
  }

  const clientIp = extractRequestClientIp(req);
  if (isIpAllowed(clientIp, allowlist)) {
    next();
    return;
  }

  logger.warn('[Security:GlobalIP] Blocked request from unauthorized IP', {
    clientIp: clientIp || 'unknown',
    path: safeRequestPath(req),
    method: req.method,
  });

  void safeLogAuditEvent({
    ...(identifyTokenOwner(req) ?? { tenantId: null, actorId: clientIp || 'unknown', actorType: 'SYSTEM' }),
    action: 'GLOBAL_IP_DENIED',
    resourceType: 'IP_RESTRICTION',
    resourceId: clientIp || 'unknown',
    ipAddress: clientIp || null,
    metadata: {
      path: safeRequestPath(req),
      method: req.method,
      clientIp: clientIp || 'unknown',
    },
  });

  res.status(403).json({
    error: `Access denied: client IP (${clientIp || 'unknown'}) is not within the global allowed IP/subnet policy.`,
    code: 'IP_RESTRICTED',
    clientIp: clientIp || 'unknown',
  });
}
