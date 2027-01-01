import { randomUUID } from 'crypto';
import { Prisma, UserSession } from '@prisma/client';
import prisma from '../lib/prisma';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';

const ROLE_RANK: Record<string, number> = {
  OWNER: 4,
  ADMIN: 3,
  AUDITOR: 2,
  USER: 1,
};

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;

/** Two tabs may renew at the same moment. The slower one is told to retry instead of being treated as theft. */
const CONCURRENT_REFRESH_GRACE_MS = 30_000;

export interface SessionActor {
  actorId: string;
  orgRole?: string;
  permissions?: string[];
  currentSessionId?: string;
}

export interface ClientInfo {
  ipAddress?: string | null;
  userAgent?: string | null;
}

export type SessionProblem = 'missing' | 'revoked' | 'expired' | 'idle';

export const SESSION_PROBLEM_MESSAGES: Record<SessionProblem, string> = {
  missing: 'Session not found or invalidated after restart. Please sign in again.',
  revoked: 'Session was terminated or expired. Please sign in again.',
  expired: 'Session was terminated or expired. Please sign in again.',
  idle: 'Session ended after a period of inactivity. Please sign in again.',
};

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
  const hasKickCapability = actorUpper === 'OWNER' || actorPerms.includes('invite_users');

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

function clientFields(client?: ClientInfo) {
  return {
    ...(client?.ipAddress ? { ipAddress: client.ipAddress.slice(0, 128) } : {}),
    ...(client?.userAgent ? { userAgent: client.userAgent.slice(0, 400) } : {}),
  };
}

/** Idle and absolute limits, read live from System Settings and enforced on the server. */
export function sessionLimits(): { idleMs: number; absoluteMs: number } {
  const idleMinutes = Math.max(0, systemSettingsService.getNumber('SESSION_IDLE_TIMEOUT_MINUTES'));
  const absoluteHours = Math.min(
    168,
    Math.max(1, systemSettingsService.getNumber('SESSION_ABSOLUTE_TIMEOUT_HOURS')),
  );
  return { idleMs: idleMinutes * MINUTE_MS, absoluteMs: absoluteHours * HOUR_MS };
}

export function findSessionProblem(
  session: Pick<UserSession, 'revokedAt' | 'expiresAt' | 'lastActiveAt'> | null | undefined,
  now = Date.now(),
): SessionProblem | null {
  if (!session) return 'missing';
  if (session.revokedAt) return 'revoked';
  if (session.expiresAt.getTime() <= now) return 'expired';
  const { idleMs } = sessionLimits();
  if (idleMs > 0 && now - session.lastActiveAt.getTime() >= idleMs) return 'idle';
  return null;
}

/** The same conditions as findSessionProblem(), as a database filter. */
export function liveSessionFilter(now = new Date()): Prisma.UserSessionWhereInput {
  const { idleMs } = sessionLimits();
  return {
    revokedAt: null,
    expiresAt: { gt: now },
    ...(idleMs > 0 ? { lastActiveAt: { gt: new Date(now.getTime() - idleMs) } } : {}),
  };
}

export type RefreshOutcome =
  | { ok: true; session: UserSession; refreshJti: string }
  | { ok: false; reason: SessionProblem | 'superseded' | 'reused' };

class SessionManagerService {
  /** Start a session after a completed sign-in. Its absolute end is fixed here and never moves. */
  async createSession(
    params: {
      userId: string;
      tenantId?: string | null;
      authMethod: string;
      epoch: number;
      /** When the credentials were last checked. Null when nobody can say. */
      reauthenticatedAt?: Date | null;
    } & ClientInfo,
  ): Promise<{ session: UserSession; refreshJti: string }> {
    const now = new Date();
    const refreshJti = randomUUID();
    const session = await prisma.userSession.create({
      data: {
        userId: params.userId,
        tenantId: params.tenantId || null,
        jti: randomUUID(),
        refreshJti,
        authMethod: params.authMethod,
        epoch: params.epoch,
        refreshedAt: now,
        reauthenticatedAt: params.reauthenticatedAt === undefined ? now : params.reauthenticatedAt,
        lastActiveAt: now,
        expiresAt: new Date(now.getTime() + sessionLimits().absoluteMs),
        ...clientFields(params),
      },
    });
    await this.enforceConcurrencyLimit(session);
    return { session, refreshJti };
  }

  private async enforceConcurrencyLimit(session: UserSession): Promise<void> {
    const maxConcurrent = systemSettingsService.getNumber('MAX_ACTIVE_SESSIONS_PER_USER');
    if (maxConcurrent <= 0) return;

    const active = await prisma.userSession.findMany({
      where: { userId: session.userId, ...liveSessionFilter() },
      orderBy: [{ lastActiveAt: 'desc' }, { createdAt: 'desc' }],
      select: { id: true },
    });
    const evicted = active.slice(maxConcurrent).map(s => s.id);
    if (evicted.length === 0) return;

    await prisma.userSession.updateMany({
      where: { id: { in: evicted }, revokedAt: null },
      data: {
        revokedAt: new Date(),
        revokedBy: 'system-concurrency-policy',
        revokeReason: `Exceeded MAX_ACTIVE_SESSIONS_PER_USER (${maxConcurrent})`,
      },
    });
    await safeLogAuditEvent({
      tenantId: session.tenantId,
      actorId: session.userId,
      actorType: 'USER',
      action: 'SESSION_CONCURRENCY_EVICT',
      resourceType: 'USER_SESSION',
      resourceId: session.userId,
      ipAddress: session.ipAddress || undefined,
      metadata: { maxConcurrent, evictedCount: evicted.length, evictedSessionIds: evicted },
    });
  }

  async revokeAllActiveOnServerRestart(): Promise<number> {
    const result = await prisma.userSession.updateMany({
      where: { revokedAt: null },
      data: {
        revokedAt: new Date(),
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

  /** Record real user activity. Background requests never get here, so they cannot keep a session alive. */
  async recordActivity(session: Pick<UserSession, 'id' | 'lastActiveAt'>, client?: ClientInfo): Promise<void> {
    const { idleMs } = sessionLimits();
    const interval = idleMs > 0 ? Math.min(MINUTE_MS, idleMs / 4) : MINUTE_MS;
    if (Date.now() - session.lastActiveAt.getTime() < interval) return;
    await prisma.userSession.updateMany({
      where: { id: session.id, ...liveSessionFilter() },
      data: { lastActiveAt: new Date(), ...(client?.ipAddress ? { ipAddress: client.ipAddress.slice(0, 128) } : {}) },
    });
  }

  /**
   * Exchange a refresh token for the next one in a single conditional update, so of any number of
   * simultaneous attempts exactly one succeeds. Does not count as activity and does not move the
   * absolute end of the session.
   */
  async rotateRefreshToken(
    params: { sessionId: string; userId: string; refreshJti: string } & ClientInfo,
  ): Promise<RefreshOutcome> {
    const now = new Date();
    const nextRefreshJti = randomUUID();
    const rotated = await prisma.userSession.updateMany({
      where: {
        id: params.sessionId,
        userId: params.userId,
        refreshJti: params.refreshJti,
        ...liveSessionFilter(now),
      },
      data: {
        refreshJti: nextRefreshJti,
        previousRefreshJti: params.refreshJti,
        refreshedAt: now,
        ...clientFields(params),
      },
    });

    const session = await prisma.userSession.findFirst({
      where: { id: params.sessionId, userId: params.userId },
    });
    if (rotated.count === 1 && session) return { ok: true, session, refreshJti: nextRefreshJti };

    const problem = findSessionProblem(session, now.getTime());
    if (problem || !session) return { ok: false, reason: problem || 'missing' };

    const justReplaced =
      session.previousRefreshJti === params.refreshJti &&
      session.refreshedAt !== null &&
      now.getTime() - session.refreshedAt.getTime() < CONCURRENT_REFRESH_GRACE_MS;
    if (justReplaced) return { ok: false, reason: 'superseded' };

    // An older token came back: somebody holds a copy. End the session for both holders.
    await prisma.userSession.updateMany({
      where: { id: session.id, revokedAt: null },
      data: { revokedAt: now, revokedBy: 'system-token-reuse', revokeReason: 'Refresh token was used twice' },
    });
    await safeLogAuditEvent({
      tenantId: session.tenantId,
      actorId: session.userId,
      actorType: 'USER',
      action: 'SESSION_REFRESH_REUSE',
      resourceType: 'USER_SESSION',
      resourceId: session.id,
      ipAddress: params.ipAddress || undefined,
      metadata: { revoked: true },
    });
    return { ok: false, reason: 'reused' };
  }

  /**
   * After a security change (password, authenticator, sign out everywhere): give the current session
   * new credentials and the new epoch. Returns null when it is no longer active.
   */
  async renewCurrentSession(
    params: { sessionId: string; userId: string; epoch: number; tenantId?: string } & ClientInfo,
  ): Promise<{ session: UserSession; refreshJti: string } | null> {
    const refreshJti = randomUUID();
    const updated = await prisma.userSession.updateMany({
      where: { id: params.sessionId, userId: params.userId, ...liveSessionFilter() },
      data: {
        refreshJti,
        previousRefreshJti: null,
        refreshedAt: new Date(),
        epoch: params.epoch,
        ...(params.tenantId ? { tenantId: params.tenantId } : {}),
        ...clientFields(params),
      },
    });
    if (updated.count !== 1) return null;
    const session = await prisma.userSession.findUniqueOrThrow({ where: { id: params.sessionId } });
    return { session, refreshJti };
  }

  /** The refresh token stays the same, so other tabs of this browser are not disturbed. */
  async setActiveTenant(sessionId: string, userId: string, tenantId: string): Promise<UserSession | null> {
    const updated = await prisma.userSession.updateMany({
      where: { id: sessionId, userId, ...liveSessionFilter() },
      data: { tenantId },
    });
    return updated.count === 1 ? prisma.userSession.findUnique({ where: { id: sessionId } }) : null;
  }

  async markReauthenticated(sessionId: string, userId: string): Promise<Date | null> {
    const now = new Date();
    const updated = await prisma.userSession.updateMany({
      where: { id: sessionId, userId, ...liveSessionFilter(now) },
      data: { reauthenticatedAt: now, lastActiveAt: now },
    });
    return updated.count === 1 ? now : null;
  }

  async revokeSession(sessionId: string, userId: string, revokedBy: string, reason: string): Promise<boolean> {
    const result = await prisma.userSession.updateMany({
      where: { id: sessionId, userId, revokedAt: null },
      data: { revokedAt: new Date(), revokedBy, revokeReason: reason },
    });
    return result.count === 1;
  }

  /** Revoke a user's sessions, optionally only those working in one organization. Returns how many ended. */
  async revokeAllActiveForUser(
    userId: string,
    revokedBy: string,
    reason: string,
    options?: { exceptSessionId?: string; tenantId?: string },
  ): Promise<number> {
    const result = await prisma.userSession.updateMany({
      where: {
        userId,
        revokedAt: null,
        ...(options?.exceptSessionId ? { id: { not: options.exceptSessionId } } : {}),
        ...(options?.tenantId ? { tenantId: options.tenantId } : {}),
      },
      data: { revokedAt: new Date(), revokedBy, revokeReason: reason },
    });
    return result.count;
  }

  async getMyRecentSessions(userId: string, currentSessionId?: string, limit = 5) {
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
      const problem = findSessionProblem(row, now);
      const status: 'ACTIVE' | 'EXPIRED' | 'REVOKED' =
        problem === null ? 'ACTIVE' : problem === 'revoked' ? 'REVOKED' : 'EXPIRED';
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
        isCurrent: row.id === currentSessionId && problem === null,
      };
    });
  }

  /** Sessions currently working in this organization. What members do in other ones is not shown here. */
  async listOrgActiveSessions(tenantId: string, actor: SessionActor) {
    const actorUpper = (actor.orgRole || 'USER').toUpperCase();
    const actorPerms = actor.permissions || [];
    const canKickAny = actorUpper === 'OWNER' || actorPerms.includes('invite_users');
    const canViewAll = canKickAny || actorPerms.includes('read_audit');

    const rows = await prisma.userSession.findMany({
      where: {
        ...liveSessionFilter(),
        tenantId,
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
      const isCurrent = row.id === actor.currentSessionId;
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

    if (!target || target.tenantId !== tenantId || target.user.memberships.length === 0) {
      return { status: 404, error: 'Active session not found in this organization.' };
    }

    if (target.revokedAt) {
      return { status: 400, error: 'Session is already terminated.' };
    }

    if (target.id === actor.currentSessionId) {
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

    await this.revokeSession(
      target.id,
      target.userId,
      actor.actorId,
      'Kicked out by organization administrator',
    );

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

  /** Ends the member's sessions in this organization. Sessions in other organizations are not affected. */
  async kickAllSessionsForUser(
    tenantId: string,
    targetUserId: string,
    actor: SessionActor,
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

    const revokedCount = await this.revokeAllActiveForUser(
      targetUserId,
      actor.actorId,
      'All user sessions terminated by organization administrator',
      { tenantId, exceptSessionId: targetUserId === actor.actorId ? actor.currentSessionId : undefined },
    );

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
        revokedSessions: revokedCount,
      },
    });

    return {
      status: 200,
      revokedCount,
      targetEmail: membership.user.email,
    };
  }

  async revokeAllActiveGlobally(
    actorId: string,
    options?: { keepSessionId?: string },
  ): Promise<{ revokedSessionsCount: number; affectedUsersCount: number }> {
    const where: Prisma.UserSessionWhereInput = {
      revokedAt: null,
      ...(options?.keepSessionId ? { id: { not: options.keepSessionId } } : {}),
    };
    const affected = await prisma.userSession.findMany({ where, select: { userId: true }, distinct: ['userId'] });
    const revoked = await prisma.userSession.updateMany({
      where,
      data: {
        revokedAt: new Date(),
        revokedBy: actorId,
        revokeReason: 'Emergency global session kill-switch executed by a platform administrator',
      },
    });

    await prisma.user.updateMany({
      where: options?.keepSessionId ? { id: { not: actorId } } : {},
      data: {
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
    });

    return { revokedSessionsCount: revoked.count, affectedUsersCount: affected.length };
  }
}

export const sessionManagerService = new SessionManagerService();
