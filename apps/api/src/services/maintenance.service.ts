/**
 * Maintenance Service — Automated Audit Retention & Rotation/Share Alert Digest
 */

import prisma from '../lib/prisma';
import { systemSettingsService } from './system-settings.service';
import { safeLogAuditEvent } from './audit.service';
import { webhookService } from './webhook.service';
import { logger } from '../utils/logger';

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
  private lastDigestDate = '';

  async sendOrganizationSecurityDigest(
    tenantId: string,
    actorId?: string,
  ): Promise<SecurityDigestSummary> {
    const now = new Date();
    const in48h = new Date(now.getTime() + 48 * 3600 * 1000);
    const defaultRotDays = systemSettingsService.getNumber('DEFAULT_ROTATION_DAYS', 90);

    const [secrets, credSharesExpiring, folderSharesExpiring, scopeSharesExpiring, activeWebhooksCount] =
      await Promise.all([
        prisma.secret.findMany({
          where: { tenantId, isDeleted: false },
          select: { name: true, environment: true, metadata: true, updatedAt: true },
        }),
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
      const metaRot = Number((s.metadata as Record<string, unknown> | null)?.rotationDays);
      const rotDays = Number.isFinite(metaRot) && metaRot > 0 ? metaRot : defaultRotDays;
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
    if (!systemSettingsService.getBoolean('AUDIT_AUTO_PRUNE_ENABLED', false)) {
      return 0;
    }

    const retentionDays = Math.max(7, systemSettingsService.getNumber('AUDIT_RETENTION_DAYS', 365));
    const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000);

    try {
      const tenants = await prisma.tenant.findMany({ select: { id: true } });
      let totalDeleted = 0;

      for (const t of tenants) {
        // Keep the latest chain anchor per organization strictly intact
        const latest = await prisma.auditLog.findFirst({
          where: { tenantId: t.id },
          orderBy: { createdAt: 'desc' },
          select: { id: true },
        });

        const delRes = await prisma.auditLog.deleteMany({
          where: {
            tenantId: t.id,
            createdAt: { lt: cutoff },
            ...(latest ? { id: { not: latest.id } } : {}),
          },
        });

        if (delRes.count > 0) {
          totalDeleted += delRes.count;
          await safeLogAuditEvent({
            tenantId: t.id,
            actorId: 'system',
            actorType: 'SYSTEM',
            action: 'AUDIT_RETENTION_PRUNE',
            resourceType: 'AUDIT_LOG',
            resourceId: t.id,
            metadata: { prunedCount: delRes.count, retentionDays, cutoff: cutoff.toISOString() },
          });
        }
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
    const retentionDays = systemSettingsService.getNumber('TRASH_RETENTION_DAYS', 30);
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
          const relatedIds = expiredEntries.flatMap(e => e.relatedSecretIds);
          if (relatedIds.length > 0) {
            const relDel = await prisma.secret.deleteMany({
              where: { id: { in: relatedIds }, tenantId: t.id, isDeleted: true },
            });
            relatedSecretsPurged = relDel.count;
          }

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
              const delU = await prisma.user.deleteMany({ where: { id: uid } });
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
    if (!systemSettingsService.getBoolean('ENABLE_SCHEDULED_SECURITY_DIGEST', true)) {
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

  startSchedulers(): void {
    if (this.timer) return;
    // Check audit retention, Vault trash purge, and daily security digests every 6 hours
    this.timer = setInterval(() => {
      void this.runScheduledAuditRetentionPrune();
      void this.runScheduledTrashPurge();
      void this.runScheduledSecurityDigest();
    }, 6 * 60 * 60 * 1000);
    this.timer.unref();
  }
}

export const maintenanceService = new MaintenanceService();
