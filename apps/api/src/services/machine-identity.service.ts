/**
 * Machine Identity Service — JSON Passport Management
 *
 * - An administrator creates a Machine Identity; the raw token is shown ONCE.
 * - Only the SHA-256 hash of the token is stored.
 * - CLI and services authenticate with the X-Passport-Token header.
 * - A passport is bound to one project. Its scopes ("dev:read", "prod:write") say which
 *   environments of that project it may read or change. Nothing else is open to it.
 * - Revocation takes effect on the next request.
 */

import crypto from 'crypto';
import { MachineIdentity } from '@prisma/client';
import prisma from '../lib/prisma';
import { safeLogAuditEvent } from './audit.service';

export type MachineAction = 'read' | 'write';

export interface PassportPayload {
  /** Raw token — shown to the administrator exactly once at creation time */
  token: string;
  tenantId: string;
  projectId: string;
  identityId: string;
  name: string;
  scopes: string[];
  allowedIps: string[];
  apiUrl: string;
  expiresAt: string | null;
}

const PASSPORT_METADATA = {
  id: true,
  name: true,
  scopes: true,
  allowedIps: true,
  isActive: true,
  expiresAt: true,
  createdAt: true,
  lastUsedAt: true,
  revokedAt: true,
  revokedBy: true,
  projectId: true,
  project: { select: { id: true, name: true } },
} as const;

const DEFAULT_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export class MachineIdentityService {
  async createPassport(input: {
    tenantId: string;
    projectId: string;
    name: string;
    scopes: string[];
    allowedIps?: string[];
    expiresAt?: Date;
    apiUrl?: string;
  }): Promise<PassportPayload> {
    const rawToken = `bv_${crypto.randomBytes(32).toString('hex')}`;
    const identity = await prisma.machineIdentity.create({
      data: {
        tenantId: input.tenantId,
        projectId: input.projectId,
        name: input.name,
        scopes: input.scopes,
        allowedIps: input.allowedIps || [],
        tokenHash: hashToken(rawToken),
        isActive: true,
        expiresAt: input.expiresAt || new Date(Date.now() + DEFAULT_LIFETIME_MS),
      },
    });

    return {
      token: rawToken,
      tenantId: input.tenantId,
      projectId: input.projectId,
      identityId: identity.id,
      name: identity.name,
      scopes: identity.scopes,
      allowedIps: identity.allowedIps,
      apiUrl: input.apiUrl || process.env.API_URL || 'http://localhost:8081',
      expiresAt: identity.expiresAt?.toISOString() || null,
    };
  }

  async updatePassport(
    tenantId: string,
    identityId: string,
    updates: { name?: string; scopes?: string[]; allowedIps?: string[]; projectId?: string },
  ) {
    const existing = await prisma.machineIdentity.findFirst({
      where: { id: identityId, tenantId },
    });
    if (!existing) throw new Error('Machine Identity not found');

    return prisma.machineIdentity.update({
      where: { id: existing.id },
      data: updates,
      select: PASSPORT_METADATA,
    });
  }

  static isUsable(identity: MachineIdentity | null | undefined): identity is MachineIdentity {
    return Boolean(
      identity &&
        identity.isActive &&
        !identity.revokedAt &&
        (!identity.expiresAt || identity.expiresAt > new Date()),
    );
  }

  /** Look up a raw passport token. Returns null when it is unknown, revoked or expired. */
  async validatePassport(rawToken: string): Promise<MachineIdentity | null> {
    const identity = await prisma.machineIdentity.findUnique({
      where: { tokenHash: hashToken(rawToken) },
    });
    if (!MachineIdentityService.isUsable(identity)) return null;

    // Update lastUsedAt (fire-and-forget — don't block the request)
    prisma.machineIdentity.updateMany({
      where: { id: identity.id },
      data: { lastUsedAt: new Date() },
    }).catch(() => { /* non-critical */ });

    return identity;
  }

  /**
   * Records that a passport was refused. When it was revoked or has expired, its organization hears about
   * it, because somebody still uses it. An unknown token belongs to nobody and only counts at the login.
   */
  async reportRefusal(rawToken: string, request: { path: string; ipAddress?: string | null; isLogin?: boolean }): Promise<void> {
    const passport = await prisma.machineIdentity.findUnique({ where: { tokenHash: hashToken(rawToken) } });
    if (!passport && !request.isLogin) return;
    const isRevoked = passport && (!passport.isActive || passport.revokedAt);
    await safeLogAuditEvent({
      tenantId: passport?.tenantId ?? null,
      projectId: passport?.projectId ?? null,
      actorId: passport?.id ?? 'unknown-passport',
      actorType: 'MACHINE_IDENTITY',
      action: 'PASSPORT_LOGIN_FAILED',
      resourceType: 'MACHINE_IDENTITY',
      resourceId: passport?.id ?? 'unknown',
      ipAddress: request.ipAddress || null,
      metadata: {
        path: request.path,
        reason: !passport ? 'unknown token' : isRevoked ? 'revoked' : 'expired',
        ...(passport ? { identityName: passport.name } : {}),
      },
    });
  }

  /** Instant kill switch: the next request with this token is rejected. */
  async revokePassport(tenantId: string, identityId: string, revokedBy: string): Promise<void> {
    const result = await prisma.machineIdentity.updateMany({
      where: { id: identityId, tenantId },
      data: {
        isActive: false,
        revokedAt: new Date(),
        revokedBy,
      },
    });

    if (result.count === 0) {
      throw new Error('Machine Identity not found');
    }
  }

  /** Metadata only; never the token hash. */
  async listPassports(tenantId: string) {
    return prisma.machineIdentity.findMany({
      where: { tenantId },
      select: PASSPORT_METADATA,
      orderBy: { createdAt: 'desc' },
    });
  }

  async getPassport(tenantId: string, identityId: string) {
    const identity = await prisma.machineIdentity.findFirst({
      where: { id: identityId, tenantId },
      select: PASSPORT_METADATA,
    });

    if (!identity) throw new Error('Machine Identity not found');
    return identity;
  }

  /**
   * Check if a set of scopes includes the required scope.
   * Scope format: "environment:action" (e.g., "dev:read", "prod:write")
   */
  static canAccess(scopes: string[], requiredScope: string): boolean {
    const [reqEnv, reqAction] = requiredScope.split(':');
    if (!reqEnv || !reqAction || reqEnv === '*' || reqAction === '*') return false;
    return scopes.some(scope => {
      const [env, action] = scope.split(':');
      return (env === '*' || env === reqEnv) && (action === '*' || action === reqAction);
    });
  }
}

export const machineIdentityService = new MachineIdentityService();
