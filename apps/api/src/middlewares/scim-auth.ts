import type { NextFunction, Request, Response } from 'express';
import prisma from '../lib/prisma';
import { safeLogAuditEvent } from '../services/audit.service';
import { hashScimToken, ScimCaller } from '../services/scim.service';
import { systemSettingsService } from '../services/system-settings.service';
import { extractRequestClientIp, isIpAllowed } from '../utils/ip-allowlist';
import { sendScimError } from '../utils/scim-protocol';

declare global {
  namespace Express {
    interface Request {
      scimContext?: ScimCaller;
    }
  }
}

/** How often the time of the last use is stored. A directory can send thousands of requests in a row. */
const LAST_USE_PRECISION_MS = 60_000;

const TOKEN_FORMAT = /^Bearer\s+(scim_[0-9a-f]{64})$/i;

export async function authenticateScim(req: Request, res: Response, next: NextFunction): Promise<void> {
  const [, token] = TOKEN_FORMAT.exec(req.headers.authorization?.trim() ?? '') ?? [];
  if (!token) {
    sendScimError(res, 401, 'A SCIM bearer token is needed.');
    return;
  }
  if (!systemSettingsService.getBoolean('SCIM_ENABLED')) {
    sendScimError(res, 503, 'SCIM 2.0 directory provisioning is disabled by System Settings.');
    return;
  }

  const record = await prisma.scimToken.findUnique({ where: { tokenHash: hashScimToken(token) } });
  if (!record) {
    sendScimError(res, 401, 'Invalid or revoked SCIM token.');
    return;
  }

  const ipAddress = extractRequestClientIp(req);
  const now = new Date();
  const problem =
    !record.isActive || record.revokedAt
      ? 'revoked'
      : record.expiresAt && record.expiresAt <= now
        ? 'expired'
        : record.allowedIps.length > 0 && !isIpAllowed(ipAddress, record.allowedIps)
          ? 'address'
          : null;
  if (problem) {
    await safeLogAuditEvent({
      tenantId: record.tenantId,
      actorId: `scim:${record.id}`,
      actorType: 'SCIM',
      action: problem === 'address' ? 'SCIM_IP_REJECTED' : 'SCIM_TOKEN_REJECTED',
      resourceType: 'SCIM_TOKEN',
      resourceId: record.id,
      ipAddress,
      metadata: { tokenName: record.name, reason: problem, method: req.method, path: `${req.baseUrl}${req.path}`.slice(0, 120) },
    });
    if (problem === 'address') {
      sendScimError(res, 403, `Source IP (${ipAddress || 'unknown'}) is not in this SCIM token's IP allowlist.`);
    } else {
      sendScimError(res, 401, problem === 'expired' ? 'SCIM token has expired.' : 'Invalid or revoked SCIM token.');
    }
    return;
  }

  if (!record.lastUsedAt || now.getTime() - record.lastUsedAt.getTime() > LAST_USE_PRECISION_MS) {
    await prisma.scimToken.updateMany({ where: { id: record.id }, data: { lastUsedAt: now } });
  }
  req.scimContext = { tenantId: record.tenantId, tokenId: record.id, ipAddress };
  next();
}
