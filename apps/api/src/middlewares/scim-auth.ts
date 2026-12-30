import crypto from 'crypto';
import type { NextFunction, Request, Response } from 'express';
import prisma from '../lib/prisma';
import { systemSettingsService } from '../services/system-settings.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { extractRequestClientIp, isIpAllowed } from '../utils/ip-allowlist';

export interface ScimAuthContext {
  tenantId: string;
  tokenId: string;
  tokenName: string;
  ipAddress: string;
}

declare global {
  namespace Express {
    interface Request {
      scimContext?: ScimAuthContext;
    }
  }
}

export function sendScimError(res: Response, status: number, detail: string, scimType?: string): void {
  res.status(status).type('application/scim+json').json({
    schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
    status: String(status),
    ...(scimType ? { scimType } : {}),
    detail,
  });
}

function hashScimToken(raw: string): string {
  return crypto.createHash('sha256').update(raw).digest('hex');
}

export async function authenticateScim(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      sendScimError(res, 401, 'Missing Bearer SCIM token.');
      return;
    }

    const rawToken = authHeader.slice(7).trim();
    if (!rawToken.startsWith('scim_') || rawToken.length < 32) {
      sendScimError(res, 401, 'Invalid SCIM bearer token format.');
      return;
    }

    if (!systemSettingsService.getBoolean('SCIM_ENABLED')) {
      sendScimError(res, 503, 'SCIM 2.0 directory provisioning is disabled by System Settings.');
      return;
    }

    const tokenRecord = await prisma.scimToken.findUnique({
      where: { tokenHash: hashScimToken(rawToken) },
      include: { tenant: { select: { id: true } } },
    });

    const ipAddress = extractRequestClientIp(req);

    if (
      !tokenRecord ||
      !tokenRecord.isActive ||
      tokenRecord.revokedAt ||
      !tokenRecord.tenant
    ) {
      sendScimError(res, 401, 'Invalid or revoked SCIM token.');
      return;
    }

    if (tokenRecord.expiresAt && tokenRecord.expiresAt <= new Date()) {
      sendScimError(res, 401, 'SCIM token has expired.');
      return;
    }

    if (tokenRecord.allowedIps.length > 0 && !isIpAllowed(ipAddress, tokenRecord.allowedIps)) {
      await safeLogAuditEvent({
        tenantId: tokenRecord.tenantId,
        actorId: `scim:${tokenRecord.id}`,
        actorType: 'SCIM',
        action: 'SCIM_IP_REJECTED',
        resourceType: 'SCIM_TOKEN',
        resourceId: tokenRecord.id,
        ipAddress,
        metadata: { tokenName: tokenRecord.name, path: req.originalUrl },
      });
      sendScimError(res, 403, `Source IP (${ipAddress || 'unknown'}) is not in this SCIM token's IP allowlist.`);
      return;
    }

    req.scimContext = {
      tenantId: tokenRecord.tenantId,
      tokenId: tokenRecord.id,
      tokenName: tokenRecord.name,
      ipAddress,
    };

    void prisma.scimToken
      .update({
        where: { id: tokenRecord.id },
        data: { lastUsedAt: new Date() },
      })
      .catch(() => {});

    next();
  } catch (err) {
    next(err);
  }
}
