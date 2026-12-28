import prisma from '../lib/prisma';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';

const ROLE_RANK: Record<string, number> = {
  OWNER: 4,
  ADMIN: 3,
  AUDITOR: 2,
  USER: 1,
};

export interface SessionActor {
  actorId: string;
  orgRole?: string;
  permissions?: string[];
  currentJti?: string;
}

export function getEffectiveRoleRank(role?: string | null): number {
  if (!role) return 1;
  return ROLE_RANK[role.toUpperCase()] ?? 1;
}

export function evaluateSessionKickPermission(
  actor: SessionActor,
  targetOrgRole?: string | null,
  targetCustomBaseRole?: string | null,
): { allowed: boolean; reason?: string } {
  const actorPerms = actor.permissions || [];
  const actorUpper = (actor.orgRole || 'USER').toUpperCase();
  const hasKickCapability =
    actorUpper === 'OWNER' ||
    actorUpper === 'ADMIN' ||
    actorPerms.includes('invite_users');

  if (!hasKickCapability) {
    return {
      allowed: false,
      reason: 'Requires ADMIN or OWNER role (or invite_users permission) to terminate user sessions.',
    };
  }

  const targetRank = Math.max(
    getEffectiveRoleRank(targetOrgRole),
    getEffectiveRoleRank(targetCustomBaseRole),
  );
  const actorRank = getEffectiveRoleRank(actorUpper);

  if (targetRank >= ROLE_RANK.OWNER && actorUpper !== 'OWNER') {
    return {
      allowed: false,
      reason: 'Only an organization OWNER can kick out an OWNER session.',
    };
  }

  if (actorRank < targetRank) {
    return {
      allowed: false,
      reason: `Cannot kick out a user with higher role tier (${targetOrgRole || 'ADMIN'}).`,
    };
  }

  return { allowed: true };
}

class SessionManagerService {
  async recordSession(params: {
    userId: string;
    tenantId?: string | null;
    jti: string;
    refreshJti?: string | null;
    ipAddress?: string | null;
    userAgent?: string | null;
    authMethod?: string;
    epoch?: number;
    ttlDays?: number;
  }): Promise<void> {
    const expiresAt = new Date(Date.now() + (params.ttlDays ?? 7) * 24 * 60 * 60 * 1000);
    const trimmedUa = params.userAgent ? params.userAgent.slice(0, 400) : null;
    const trimmedIp = params.ipAddress ? params.ipAddress.slice(0, 128) : null;

    await prisma.userSession.create({
      data: {
        userId: params.userId,
        tenantId: params.tenantId || null,
        jti: params.jti,
        refreshJti: params.refreshJti || null,
        ipAddress: trimmedIp,
        userAgent: trimmedUa,
        authMethod: params.authMethod || 'PASSWORD',
        epoch: params.epoch ?? 1,
        expiresAt,
      },
    });

    const maxConcurrent = systemSettingsService.getNumber('MAX_ACTIVE_SESSIONS_PER_USER', 0);
    if (maxConcurrent > 0) {
      const now = new Date();
      const activeSessions = await prisma.userSession.findMany({
        where: {
          userId: params.userId,
          revokedAt: null,
          expiresAt: { gt: now },
        },
        orderBy: [{ lastActiveAt: 'desc' }, { createdAt: 'desc' }],
        select: { id: true },
      });

      if (activeSessions.length > maxConcurrent) {
        const toEvictIds = activeSessions.slice(maxConcurrent).map(s => s.id);
        await prisma.userSession.updateMany({
          where: { id: { in: toEvictIds }, revokedAt: null },
          data: {
            revokedAt: now,
            revokedBy: 'system-concurrency-policy',
            revokeReason: `Exceeded MAX_ACTIVE_SESSIONS_PER_USER (${maxConcurrent})`,
          },
        });

        await safeLogAuditEvent({
          tenantId: params.tenantId || null,
          actorId: params.userId,
          actorType: 'USER',
          action: 'SESSION_CONCURRENCY_EVICT',
          resourceType: 'USER_SESSION',
          resourceId: params.userId,
          ipAddress: trimmedIp || undefined,
          metadata: {
            maxConcurrent,
            evictedCount: toEvictIds.length,
            evictedSessionIds: toEvictIds,
          },
        });
      }
    }
  }

  async revokeAllActiveOnServerRestart(): Promise<number> {
    const now = new Date();
    const result = await prisma.userSession.updateMany({
      where: { revokedAt: null },
      data: {
        revokedAt: now,
        revokedBy: 'system-restart',
        revokeReason: 'Container / API server restarted (INVALIDATE_SESSIONS_ON_RESTART)',
      },
    });
    if (result.count > 0) {
      await safeLogAuditEvent({
        tenantId: null,
        actorId: 'system',
        actorType: 'SYSTEM',
        action: 'SESSIONS_INVALIDATED_ON_RESTART',
        resourceType: 'USER_SESSION',
        resourceId: 'global',
        metadata: { revokedCount: result.count },
      });
    }
    return result.count;
  }

  async rotateOrCreateOnRefresh(params: {
    oldRefreshJti?: string;
    userId: string;
    tenantId?: string | null;
    newAccessJti: string;
    newRefreshJti: string;
    ipAddress?: string | null;
    userAgent?: string | null;
    epoch?: number;
  }): Promise<{ revoked: boolean }> {
    const now = new Date();
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

    if (params.oldRefreshJti) {
      const existing = await prisma.userSession.findUnique({
        where: { refreshJti: params.oldRefreshJti },
        select: { id: true, revokedAt: true },
      });

      if (existing) {
        if (existing.revokedAt) {
          return { revoked: true };
        }
        await prisma.userSession.update({
          where: { id: existing.id },
          data: {
            jti: params.newAccessJti,
            refreshJti: params.newRefreshJti,
            lastActiveAt: now,
            expiresAt,
            ...(params.ipAddress ? { ipAddress: params.ipAddress.slice(0, 128) } : {}),
            ...(params.userAgent ? { userAgent: params.userAgent.slice(0, 400) } : {}),
          },
        });
        return { revoked: false };
      }
    }

    await this.recordSession({
      userId: params.userId,
      tenantId: params.tenantId,
      jti: params.newAccessJti,
      refreshJti: params.newRefreshJti,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      authMethod: 'REFRESH',
      epoch: params.epoch,
    });
    return { revoked: false };
  }

  async updateOnTenantSwitch(params: {
    currentJti?: string;
    userId: string;
    newTenantId: string;
    newAccessJti: string;
    newRefreshJti: string;
    ipAddress?: string | null;
    userAgent?: string | null;
    epoch?: number;
  }): Promise<void> {
    const now = new Date();
    if (params.currentJti) {
      const existing = await prisma.userSession.findUnique({
        where: { jti: params.currentJti },
        select: { id: true, revokedAt: true },
      });
      if (existing && !existing.revokedAt) {
        await prisma.userSession.update({
          where: { id: existing.id },
          data: {
            tenantId: params.newTenantId,
            jti: params.newAccessJti,
            refreshJti: params.newRefreshJti,
            lastActiveAt: now,
            ...(params.ipAddress ? { ipAddress: params.ipAddress.slice(0, 128) } : {}),
            ...(params.userAgent ? { userAgent: params.userAgent.slice(0, 400) } : {}),
          },
        });
        return;
      }
    }

    await this.recordSession({
      userId: params.userId,
      tenantId: params.newTenantId,
      jti: params.newAccessJti,
      refreshJti: params.newRefreshJti,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      authMethod: 'SWITCH_ORG',
      epoch: params.epoch,
    });
  }

  async markRevokedByTokenJtis(jtis: string[], revokedBy: string, reason: string): Promise<void> {
    const clean = jtis.filter(Boolean);
    if (clean.length === 0) return;
    await prisma.userSession.updateMany({
      where: {
        revokedAt: null,
        OR: [{ jti: { in: clean } }, { refreshJti: { in: clean } }],
      },
      data: {
        revokedAt: new Date(),
        revokedBy,
        revokeReason: reason,
      },
    });
  }

  async revokeAllActiveForUser(
    userId: string,
    revokedBy: string,
    reason: string,
    excludeJti?: string,
  ): Promise<string[]> {
    const active = await prisma.userSession.findMany({
      where: {
        userId,
        revokedAt: null,
        ...(excludeJti ? { jti: { not: excludeJti } } : {}),
      },
      select: { id: true, jti: true, refreshJti: true },
    });

    if (active.length === 0) return [];

    await prisma.userSession.updateMany({
      where: { id: { in: active.map(s => s.id) }, revokedAt: null },
      data: {
        revokedAt: new Date(),
        revokedBy,
        revokeReason: reason,
      },
    });

    const jtis: string[] = [];
    for (const s of active) {
      if (s.jti) jtis.push(s.jti);
      if (s.refreshJti) jtis.push(s.refreshJti);
    }
    return jtis;
  }

  async rotateCurrentSessionOnEpochBump(params: {
    userId: string;
    tenantId: string;
    currentJti?: string;
    newAccessJti: string;
    newRefreshJti: string;
    epoch: number;
    ipAddress?: string | null;
    userAgent?: string | null;
    authMethod?: string;
  }): Promise<void> {
    if (params.currentJti) {
      const current = await prisma.userSession.findUnique({
        where: { jti: params.currentJti },
        select: { id: true, userId: true, revokedAt: true },
      });
      if (current && current.userId === params.userId && !current.revokedAt) {
        await prisma.userSession.update({
          where: { id: current.id },
          data: {
            jti: params.newAccessJti,
            refreshJti: params.newRefreshJti,
            epoch: params.epoch,
            lastActiveAt: new Date(),
            ...(params.ipAddress ? { ipAddress: params.ipAddress.slice(0, 128) } : {}),
            ...(params.userAgent ? { userAgent: params.userAgent.slice(0, 400) } : {}),
          },
        });
        return;
      }
    }

    await this.recordSession({
      userId: params.userId,
      tenantId: params.tenantId,
      jti: params.newAccessJti,
      refreshJti: params.newRefreshJti,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      authMethod: params.authMethod || 'SESSION_ROTATION',
      epoch: params.epoch,
    });
  }

  async getMyRecentSessions(userId: string, currentJti?: string, limit = 5) {
    const safeLimit = Math.min(5, Math.max(1, limit));
    const rows = await prisma.userSession.findMany({
      where: { userId },
      include: {
        tenant: { select: { id: true, name: true } },
      },
      orderBy: [{ createdAt: 'desc' }, { lastActiveAt: 'desc' }],
      take: safeLimit,
    });

    const now = Date.now();
    return rows.map(row => {
      const isCurrent = Boolean(currentJti && row.jti === currentJti && !row.revokedAt);
      const status: 'ACTIVE' | 'EXPIRED' | 'REVOKED' = row.revokedAt
        ? 'REVOKED'
        : row.expiresAt.getTime() <= now
          ? 'EXPIRED'
          : 'ACTIVE';
      return {
        id: row.id,
        ipAddress: row.ipAddress || 'unknown',
        userAgent: row.userAgent || 'Unknown Client',
        authMethod: row.authMethod,
        activeTenantName: row.tenant?.name || null,
        createdAt: row.createdAt,
        lastActiveAt: row.lastActiveAt,
        expiresAt: row.expiresAt,
        revokedAt: row.revokedAt,
        revokeReason: row.revokeReason,
        status,
        isCurrent,
      };
    });
  }

  async listOrgActiveSessions(tenantId: string, actor: SessionActor) {
    const actorUpper = (actor.orgRole || 'USER').toUpperCase();
    const actorPerms = actor.permissions || [];
    const canViewAll =
      actorUpper === 'OWNER' ||
      actorUpper === 'ADMIN' ||
      actorUpper === 'AUDITOR' ||
      actorPerms.includes('invite_users') ||
      actorPerms.includes('read_audit');

    const now = new Date();
    const rows = await prisma.userSession.findMany({
      where: {
        revokedAt: null,
        expiresAt: { gt: now },
        user: {
          memberships: {
            some: { tenantId },
          },
        },
        ...(canViewAll ? {} : { userId: actor.actorId }),
      },
      include: {
        tenant: { select: { id: true, name: true } },
        user: {
          select: {
            id: true,
            email: true,
            displayName: true,
            jobTitle: true,
            avatarIcon: true,
            avatarUrl: true,
            totpEnabled: true,
            memberships: {
              where: { tenantId },
              select: {
                role: true,
                customRole: { select: { id: true, name: true, baseRole: true, color: true } },
              },
            },
          },
        },
      },
      orderBy: { lastActiveAt: 'desc' },
      take: 250,
    });

    const sessions = rows.map(row => {
      const m = row.user.memberships[0];
      const orgRole = m?.role || 'USER';
      const customBase = m?.customRole?.baseRole || null;
      const isCurrent = Boolean(actor.currentJti && row.jti === actor.currentJti);
      const kickCheck = isCurrent
        ? { allowed: false, reason: 'Current active session' }
        : evaluateSessionKickPermission(actor, orgRole, customBase);

      return {
        id: row.id,
        userId: row.user.id,
        email: row.user.email,
        displayName: row.user.displayName,
        jobTitle: row.user.jobTitle,
        avatarIcon: row.user.avatarIcon,
        avatarUrl: row.user.avatarUrl,
        totpEnabled: row.user.totpEnabled,
        orgRole,
        customRoleName: m?.customRole?.name || null,
        customRoleColor: m?.customRole?.color || null,
        activeTenantId: row.tenant?.id || row.tenantId || null,
        activeTenantName: row.tenant?.name || null,
        ipAddress: row.ipAddress || 'unknown',
        userAgent: row.userAgent || 'Unknown Client',
        authMethod: row.authMethod,
        createdAt: row.createdAt,
        lastActiveAt: row.lastActiveAt,
        expiresAt: row.expiresAt,
        isCurrent,
        canKick: kickCheck.allowed,
        kickBlockedReason: kickCheck.reason || null,
      };
    });

    const canKickAny =
      actorUpper === 'OWNER' ||
      actorUpper === 'ADMIN' ||
      actorPerms.includes('invite_users');

    return {
      scope: canViewAll ? ('organization' as const) : ('self' as const),
      canKickAny,
      sessions,
    };
  }

  async kickSingleSession(
    tenantId: string,
    sessionId: string,
    actor: SessionActor,
    revokeJtiFn: (jti: string) => Promise<void>,
  ): Promise<{
    status: number;
    error?: string;
    session?: { id: string; userId: string; email: string; ipAddress: string | null };
  }> {
    const target = await prisma.userSession.findUnique({
      where: { id: sessionId },
      include: {
        user: {
          select: {
            id: true,
            email: true,
            memberships: {
              where: { tenantId },
              select: {
                role: true,
                customRole: { select: { baseRole: true, name: true } },
              },
            },
          },
        },
      },
    });

    if (!target || target.user.memberships.length === 0) {
      return { status: 404, error: 'Active session not found in this organization.' };
    }

    if (target.revokedAt) {
      return { status: 400, error: 'Session is already terminated.' };
    }

    if (actor.currentJti && target.jti === actor.currentJti) {
      return { status: 400, error: 'Cannot kick your own current active session. Use Sign Out instead.' };
    }

    const targetMembership = target.user.memberships[0];
    const check = evaluateSessionKickPermission(
      actor,
      targetMembership.role,
      targetMembership.customRole?.baseRole,
    );
    if (!check.allowed) {
      return { status: 403, error: check.reason || 'Forbidden' };
    }

    await prisma.userSession.update({
      where: { id: target.id },
      data: {
        revokedAt: new Date(),
        revokedBy: actor.actorId,
        revokeReason: 'Kicked out by organization administrator',
      },
    });

    if (target.jti) await revokeJtiFn(target.jti);
    if (target.refreshJti) await revokeJtiFn(target.refreshJti);

    await safeLogAuditEvent({
      tenantId,
      actorId: actor.actorId,
      actorType: 'USER',
      action: 'SESSION_KICK',
      resourceType: 'USER_SESSION',
      resourceId: target.id,
      metadata: {
        targetUserId: target.userId,
        targetEmail: target.user.email,
        targetRole: targetMembership.role,
        ipAddress: target.ipAddress,
        userAgent: target.userAgent,
      },
    });

    return {
      status: 200,
      session: {
        id: target.id,
        userId: target.userId,
        email: target.user.email,
        ipAddress: target.ipAddress,
      },
    };
  }

  async kickAllSessionsForUser(
    tenantId: string,
    targetUserId: string,
    actor: SessionActor,
    revokeJtiFn: (jti: string) => Promise<void>,
  ): Promise<{
    status: number;
    error?: string;
    revokedCount?: number;
    targetEmail?: string;
  }> {
    const membership = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId: targetUserId, tenantId } },
      include: {
        user: { select: { id: true, email: true } },
        customRole: { select: { baseRole: true, name: true } },
      },
    });

    if (!membership) {
      return { status: 404, error: 'Target user is not a member of this organization.' };
    }

    const check = evaluateSessionKickPermission(
      actor,
      membership.role,
      membership.customRole?.baseRole,
    );
    if (!check.allowed) {
      return { status: 403, error: check.reason || 'Forbidden' };
    }

    const excludeSelfJti = targetUserId === actor.actorId ? actor.currentJti : undefined;
    const jtis = await this.revokeAllActiveForUser(
      targetUserId,
      actor.actorId,
      'All user sessions terminated by organization administrator',
      excludeSelfJti,
    );

    for (const jti of jtis) {
      await revokeJtiFn(jti);
    }

    // Also bump tokenEpoch when kicking another member so any legacy pre-migration tokens fail immediately
    if (targetUserId !== actor.actorId) {
      await prisma.user.update({
        where: { id: targetUserId },
        data: { tokenEpoch: { increment: 1 }, tokensValidAfter: new Date() },
      });
    }

    const revokedSessionCount = Math.ceil(jtis.length / 2);

    await safeLogAuditEvent({
      tenantId,
      actorId: actor.actorId,
      actorType: 'USER',
      action: 'SESSION_KICK_USER_ALL',
      resourceType: 'ORGANIZATION_MEMBER',
      resourceId: targetUserId,
      metadata: {
        targetEmail: membership.user.email,
        targetRole: membership.role,
        revokedTokens: jtis.length,
      },
    });

    return {
      status: 200,
      revokedCount: revokedSessionCount,
      targetEmail: membership.user.email,
    };
  }

  async revokeAllActiveGlobally(
    actorId: string,
    revokeJtiFn: (jti: string) => Promise<void>,
    options?: { keepCurrentJti?: string },
  ): Promise<{ revokedSessionsCount: number; affectedUsersCount: number }> {
    const excludeJti = options?.keepCurrentJti;
    const active = await prisma.userSession.findMany({
      where: {
        revokedAt: null,
        ...(excludeJti ? { jti: { not: excludeJti } } : {}),
      },
      select: { id: true, userId: true, jti: true, refreshJti: true },
    });

    if (active.length > 0) {
      await prisma.userSession.updateMany({
        where: { id: { in: active.map(s => s.id) }, revokedAt: null },
        data: {
          revokedAt: new Date(),
          revokedBy: actorId,
          revokeReason: 'Emergency global session kill-switch executed by Superadmin',
        },
      });
    }

    const userIds = new Set<string>();
    for (const s of active) {
      userIds.add(s.userId);
      if (s.jti) await revokeJtiFn(s.jti);
      if (s.refreshJti) await revokeJtiFn(s.refreshJti);
    }

    const bumpRes = await prisma.user.updateMany({
      where: excludeJti ? { id: { not: actorId } } : {},
      data: {
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
    });

    return {
      revokedSessionsCount: active.length,
      affectedUsersCount: Math.max(userIds.size, bumpRes.count),
    };
  }
}

export const sessionManagerService = new SessionManagerService();
