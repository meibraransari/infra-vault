import type { Request, Response, NextFunction } from 'express';
import { systemSettingsService } from '../services/system-settings.service';
import { extractRequestClientIp, isIpAllowed, parseAllowlistEntries } from '../utils/ip-allowlist';
import { logger } from '../utils/logger';
import { safeRequestPath } from '../utils/redact';
import { safeLogAuditEvent } from '../services/audit.service';

const EXEMPT_HEALTH_PATHS = new Set(['/health', '/api/v1/health']);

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
    tenantId: null,
    actorId: clientIp || 'unknown',
    actorType: 'SYSTEM',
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
