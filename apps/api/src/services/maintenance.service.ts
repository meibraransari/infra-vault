/**
 * Maintenance Service — Automated Audit Retention & Rotation/Share Alert Digest
 */

import prisma from '../lib/prisma';
import { systemSettingsService } from './system-settings.service';
import { pruneAuditChain, safeLogAuditEvent } from './audit.service';
import { purgeFromRecycleBin } from './credential-moves';
import { secretService } from './secret-service';
import { webhookService } from './webhook.service';
import { endExpiredAccess } from '../utils/project-access';
import { logger } from '../utils/logger';

/** Ended sessions contain addresses and devices. The sign-ins themselves stay in the audit log. */
const ENDED_SESSION_DAYS = 90;

export interface SecurityDigestSummary {
  tenantId: string;
  overdueSecretsCount: number;
  dueSoonSecretsCount: number;
  expiringSharesCount: number;
  overdueNames: string[];
  activeWebhooksCount: number;
}

export class MaintenanceService {
  private timer: NodeJS.Timeout | null = null;
  private expiryTimer: NodeJS.Timeout | null = null;
  private lastDigestDate = '';

  async sendOrganizationSecurityDigest(
    tenantId: string,
    actorId?: string,
  ): Promise<SecurityDigestSummary> {
    const now = new Date();
    const in48h = new Date(now.getTime() + 48 * 3600 * 1000);
    const defaultRotDays = systemSettingsService.getNumber('DEFAULT_ROTATION_DAYS');

    const [secrets, rotationDays, credSharesExpiring, folderSharesExpiring, scopeSharesExpiring, activeWebhooksCount] =
      await Promise.all([
        prisma.secret.findMany({
          where: { tenantId, isDeleted: false },
          select: { id: true, name: true, environment: true, updatedAt: true },
        }),
        secretService.findRotationDays(tenantId),
        prisma.credentialShare.count({
          where: { tenantId, revokedAt: null, expiresAt: { gt: now, lte: in48h } },
        }),
        prisma.folderShare.count({
          where: { tenantId, revokedAt: null, expiresAt: { gt: now, lte: in48h } },
        }),
        prisma.scopeShare.count({
          where: { tenantId, revokedAt: null, expiresAt: { gt: now, lte: in48h } },
        }),
        prisma.webhookEndpoint.count({
          where: { tenantId, isActive: true },
        }),
      ]);

    const overdueNames: string[] = [];
    let overdueSecretsCount = 0;
    let dueSoonSecretsCount = 0;

    for (const s of secrets) {
      const rotDays = rotationDays.get(s.id) ?? defaultRotDays;
      if (Number.isFinite(rotDays) && rotDays > 0) {
        const ageDays = Math.floor((now.getTime() - s.updatedAt.getTime()) / (1000 * 60 * 60 * 24));
        const remaining = Math.ceil(rotDays - ageDays);
        if (remaining <= 0) {
          overdueSecretsCount += 1;
          if (overdueNames.length < 10) overdueNames.push(`${s.environment}/${s.name}`);
        } else if (remaining <= 14) {
          dueSoonSecretsCount += 1;
        }
      }
    }

    const expiringSharesCount = credSharesExpiring + folderSharesExpiring + scopeSharesExpiring;

    await webhookService.dispatchEvent(tenantId, 'SECURITY_DIGEST', {
      actorId: actorId || 'system',
      actorType: actorId ? 'USER' : 'SYSTEM',
      resourceType: 'ORGANIZATION_DIGEST',
      resourceId: tenantId,
      overdueSecretsCount,
      dueSoonSecretsCount,
      expiringSharesCount,
      overdueSample: overdueNames,
      defaultRotationDays: defaultRotDays,
    });

    await safeLogAuditEvent({
      tenantId,
      actorId: actorId || 'system',
      actorType: actorId ? 'USER' : 'SYSTEM',
      action: 'SECURITY_DIGEST_SENT',
      resourceType: 'ORGANIZATION',
      resourceId: tenantId,
      metadata: {
        overdueSecretsCount,
        dueSoonSecretsCount,
        expiringSharesCount,
        activeWebhooksCount,
      },
    });

    return {
      tenantId,
      overdueSecretsCount,
      dueSoonSecretsCount,
      expiringSharesCount,
      overdueNames,
      activeWebhooksCount,
    };
  }

  async runScheduledAuditRetentionPrune(): Promise<number> {
    if (!systemSettingsService.getBoolean('AUDIT_AUTO_PRUNE_ENABLED')) {
      return 0;
    }

    const retentionDays = Math.max(7, systemSettingsService.getNumber('AUDIT_RETENTION_DAYS'));
    const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000);

    try {
      // Every organization has its own chain, and platform-wide events have one more.
      const tenants = await prisma.tenant.findMany({ select: { id: true } });
      let totalDeleted = 0;

      for (const tenantId of [...tenants.map(t => t.id), null]) {
        const removed = await pruneAuditChain(tenantId, cutoff);
        if (removed === 0) continue;
        totalDeleted += removed;
        await safeLogAuditEvent({
          tenantId,
          actorId: 'system',
          actorType: 'SYSTEM',
          action: 'AUDIT_RETENTION_PRUNE',
          resourceType: 'AUDIT_LOG',
          resourceId: tenantId || 'platform',
          metadata: { prunedCount: removed, retentionDays, cutoff: cutoff.toISOString() },
        });
      }

      if (totalDeleted > 0) {
        logger.info('[Maintenance] Pruned expired audit logs', { totalDeleted, retentionDays });
      }
      return totalDeleted;
    } catch (err) {
      logger.warn('[Maintenance] Audit retention prune skipped', {
        error: err instanceof Error ? err.message : 'unknown',
      });
      return 0;
    }
  }

  async runScheduledTrashPurge(): Promise<number> {
    const retentionDays = systemSettingsService.getNumber('TRASH_RETENTION_DAYS');
    if (!Number.isFinite(retentionDays) || retentionDays <= 0) {
      return 0;
    }

    const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000);
    try {
      const tenants = await prisma.tenant.findMany({ select: { id: true } });
      let totalPurged = 0;

      for (const t of tenants) {
        const [delSecrets, expiredEntries, expiredProjects] = await Promise.all([
          prisma.secret.deleteMany({
            where: {
              tenantId: t.id,
              isDeleted: true,
              OR: [
                { deletedAt: { lt: cutoff } },
                { deletedAt: null, updatedAt: { lt: cutoff } },
              ],
            },
          }),
          prisma.recycleBinEntry.findMany({
            where: {
              tenantId: t.id,
              deletedAt: { lt: cutoff },
            },
          }),
          prisma.project.findMany({
            where: {
              tenantId: t.id,
              isDeleted: true,
              deletedAt: { lt: cutoff },
            },
            select: { id: true },
          }),
        ]);

        let delEntriesCount = 0;
        let orphanUsersPurged = 0;
        let relatedSecretsPurged = 0;

        if (expiredEntries.length > 0) {
          relatedSecretsPurged = await purgeFromRecycleBin(prisma, t.id, expiredEntries.flatMap(e => e.relatedSecretIds));

          const expiredMemberIds = Array.from(
            new Set(
              expiredEntries
                .filter(e => e.entityType === 'ORG_MEMBER')
                .map(e => e.entityId)
                .filter(Boolean),
            ),
          );

          const delEntries = await prisma.recycleBinEntry.deleteMany({
            where: { id: { in: expiredEntries.map(e => e.id) } },
          });
          delEntriesCount = delEntries.count;

          for (const uid of expiredMemberIds) {
            const [otherOrgs, otherBin] = await Promise.all([
              prisma.userTenant.count({ where: { userId: uid } }),
              prisma.recycleBinEntry.count({ where: { entityType: 'ORG_MEMBER', entityId: uid } }),
            ]);
            if (otherOrgs === 0 && otherBin === 0) {
              const delU = await prisma.user.deleteMany({ where: { id: uid, isPlatformAdmin: false } });
              orphanUsersPurged += delU.count;
            }
          }
        }

        for (const proj of expiredProjects) {
          await prisma.recycleBinEntry.deleteMany({ where: { tenantId: t.id, projectId: proj.id } });
          await prisma.project.delete({ where: { id: proj.id } });
        }

        const purgedInTenant =
          delSecrets.count + relatedSecretsPurged + delEntriesCount + expiredProjects.length;
        if (purgedInTenant > 0) {
          totalPurged += purgedInTenant;
          await safeLogAuditEvent({
            tenantId: t.id,
            actorId: 'system',
            actorType: 'SYSTEM',
            action: 'SECRET_TRASH_AUTO_PURGE',
            resourceType: 'RECYCLE_BIN',
            resourceId: t.id,
            metadata: {
              purgedSecrets: delSecrets.count + relatedSecretsPurged,
              purgedEntries: delEntriesCount,
              purgedProjects: expiredProjects.length,
              orphanUsersPurged,
              trashRetentionDays: retentionDays,
              cutoff: cutoff.toISOString(),
            },
          });
        }
      }

      if (totalPurged > 0) {
        logger.info('[Maintenance] Auto-purged expired Vault Trash secrets', { totalPurged, retentionDays });
      }
      return totalPurged;
    } catch (err) {
      logger.warn('[Maintenance] Trash auto-purge skipped', {
        error: err instanceof Error ? err.message : 'unknown',
      });
      return 0;
    }
  }

  async runScheduledSecurityDigest(): Promise<number> {
    if (!systemSettingsService.getBoolean('ENABLE_SCHEDULED_SECURITY_DIGEST')) {
      return 0;
    }

    const todayUtc = new Date().toISOString().slice(0, 10);
    if (this.lastDigestDate === todayUtc) {
      return 0;
    }

    try {
      const activeHooks = await prisma.webhookEndpoint.findMany({
        where: { isActive: true, events: { has: 'SECURITY_DIGEST' } },
        select: { tenantId: true },
        distinct: ['tenantId'],
      });

      this.lastDigestDate = todayUtc;
      for (const h of activeHooks) {
        await this.sendOrganizationSecurityDigest(h.tenantId);
      }
      return activeHooks.length;
    } catch (err) {
      logger.warn('[Maintenance] Scheduled security digest skipped', {
        error: err instanceof Error ? err.message : 'unknown',
      });
      return 0;
    }
  }

  async runScheduledSessionCleanup(): Promise<number> {
    const cutoff = new Date(Date.now() - ENDED_SESSION_DAYS * 24 * 60 * 60 * 1000);
    try {
      const { count } = await prisma.userSession.deleteMany({
        where: { OR: [{ expiresAt: { lt: cutoff } }, { revokedAt: { lt: cutoff } }] },
      });
      if (count > 0) logger.info('[Maintenance] Deleted ended sessions', { count, days: ENDED_SESSION_DAYS });
      return count;
    } catch (err) {
      logger.warn('[Maintenance] Clean-up of ended sessions skipped', {
        error: err instanceof Error ? err.message : 'unknown',
      });
      return 0;
    }
  }

  /** Expired access is refused in any case. This ends it on time in the member lists and the audit log. */
  async runScheduledAccessExpiry(): Promise<number> {
    try {
      return await endExpiredAccess();
    } catch (err) {
      logger.warn('[Maintenance] Clean-up of expired access skipped', {
        error: err instanceof Error ? err.message : 'unknown',
      });
      return 0;
    }
  }

  startSchedulers(): void {
    if (this.timer) return;
    this.expiryTimer = setInterval(() => void this.runScheduledAccessExpiry(), 5 * 60 * 1000);
    this.expiryTimer.unref();
    // Check audit retention, Vault trash purge, ended sessions, and daily security digests every 6 hours
    this.timer = setInterval(() => {
      void this.runScheduledAuditRetentionPrune();
      void this.runScheduledTrashPurge();
      void this.runScheduledSessionCleanup();
      void this.runScheduledSecurityDigest();
    }, 6 * 60 * 60 * 1000);
    this.timer.unref();
  }
}

export const maintenanceService = new MaintenanceService();
