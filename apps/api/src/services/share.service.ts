/**
 * Micro-Level Credential Sharing Service
 *
 * Allows an authorized owner/admin to share a SINGLE credential (e.g.
 * Organization A > Project C > prod > server-9/db > readonly-user) with
 * a target user (`user9`) with `READ` or `WRITE` permission and an exact
 * expiry date-time. The recipient sees ONLY the shared credential(s) without
 * inheriting Organization or Project membership.
 */

import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { encryptionContext, encryptionService } from './encryption';
import { decodeSecretPayload } from './secret-content';
import { secretService } from './secret-service';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';
import { inFolderTree, normalizeFolderPath } from '../utils/folder-path';
import { isEnvironmentAllowed, ShareReach } from '../utils/project-access';

export function buildFolderScopeWhere(folderPath: string) {
  const normalized = normalizeFolderPath(folderPath);
  return normalized ? inFolderTree(normalized) : null;
}

export function assertInternalShareExpiryWithinLimit(expiresAt: Date): void {
  if (!(expiresAt instanceof Date) || Number.isNaN(expiresAt.getTime())) {
    throw new Error('Invalid expiration date');
  }
  if (expiresAt.getTime() <= Date.now()) {
    throw new Error('Share expiry must be in the future');
  }
  const maxDays = systemSettingsService.getNumber('MAX_INTERNAL_SHARE_DAYS');
  if (maxDays > 0) {
    const maxMs = maxDays * 24 * 60 * 60 * 1000;
    if (expiresAt.getTime() - Date.now() > maxMs + 60_000) {
      throw new Error(`Share expiry exceeds MAX_INTERNAL_SHARE_DAYS (${maxDays} days configured in System Settings).`);
    }
  }
}

/** Narrows a query to the projects of the reach. The environments are up to isWithinReach(). */
export const withinReach = (reach: ShareReach) =>
  reach ? { projectId: { in: reach.map(project => project.projectId) } } : {};

/**
 * Whether the caller may see and change a share. Without an environment it opens a whole project or
 * organization, which is beyond somebody who is limited to some environments.
 */
export function isWithinReach(
  reach: ShareReach,
  share: { projectId?: string | null; environment?: string | null },
): boolean {
  if (!reach) return true;
  const project = reach.find(candidate => candidate.projectId === share.projectId);
  if (!project) return false;
  return !project.environments || (!!share.environment && isEnvironmentAllowed(project.environments, share.environment));
}

/** Wrong PINs after which an external link stops working for good. */
export const MAX_PIN_ATTEMPTS = 5;

export function hasValidScopeShareBounds(ss: {
  scopeLevel: string;
  projectId: string | null;
  environment: string | null;
}): boolean {
  if (ss.scopeLevel === 'TENANT') return true;
  if (ss.scopeLevel === 'PROJECT') return Boolean(ss.projectId);
  if (ss.scopeLevel === 'ENVIRONMENT') return Boolean(ss.projectId && ss.environment?.trim());
  return false;
}

async function logShareAuditWithMirror(params: {
  primaryTenantId: string;
  primaryTenantName?: string | null;
  actorTenantId?: string | null;
  projectId?: string | null;
  actorId: string;
  action: string;
  resourceType: string;
  resourceId: string;
  metadata?: Record<string, unknown>;
}) {
  await safeLogAuditEvent({
    tenantId: params.primaryTenantId,
    projectId: params.projectId || undefined,
    actorId: params.actorId,
    actorType: 'USER',
    action: params.action,
    resourceType: params.resourceType,
    resourceId: params.resourceId,
    metadata: params.metadata,
  });

  if (params.actorTenantId && params.actorTenantId !== params.primaryTenantId) {
    await safeLogAuditEvent({
      tenantId: params.actorTenantId,
      projectId: undefined,
      actorId: params.actorId,
      actorType: 'USER',
      action: params.action,
      resourceType: params.resourceType,
      resourceId: params.resourceId,
      metadata: {
        ...(params.metadata || {}),
        crossOrgMirrored: true,
        sourceTenantId: params.primaryTenantId,
        ...(params.primaryTenantName ? { sourceOrganization: params.primaryTenantName } : {}),
      },
    });
  }
}

/** Saved like every other change: as a new version, one at a time, and without losing what it does not mention. */
async function saveSharedCredential(
  secret: { id: string; tenantId: string; projectId: string | null },
  userId: string,
  { value, payload }: { value?: string; payload?: Record<string, unknown> },
  changeNote: string,
) {
  const saved = await secretService.updateSecretById(
    secret.tenantId,
    secret.id,
    { value, payload, changeNote },
    secret.projectId,
    userId,
  );
  // The description, for example, is not part of what was shared
  return { id: saved.id, name: saved.name, credentialType: saved.credentialType, version: saved.version, updatedAt: saved.updatedAt };
}

/** Who gets the share. Members the organization's directory has deactivated have left it, so nothing new goes to them. */
async function findRecipient(tenantId: string, email: string): Promise<{ id: string; email: string }> {
  const account = await prisma.user.findUnique({
    where: { email: email.toLowerCase().trim() },
    select: { id: true, email: true, scimActive: true, memberships: { where: { tenantId }, select: { suspendedAt: true } } },
  });
  if (!account) throw new Error('Target user not found');
  const [membership] = account.memberships;
  if (membership && (membership.suspendedAt || !account.scimActive)) {
    throw new Error('Cannot share with this person: the directory of your organization has deactivated the account');
  }
  return { id: account.id, email: account.email };
}

export class ShareService {
  async createOrUpdateShare(params: {
    tenantId: string;
    projectId?: string;
    secretId: string;
    sharedByUserId: string;
    targetEmail: string;
    permission: 'READ' | 'WRITE';
    expiresAt: Date;
    note?: string;
  }) {
    const targetUser = await findRecipient(params.tenantId, params.targetEmail);
    if (targetUser.id === params.sharedByUserId) {
      throw new Error('Cannot share a credential with yourself');
    }
    assertInternalShareExpiryWithinLimit(params.expiresAt);

    const secret = await prisma.secret.findFirst({
      where: {
        id: params.secretId,
        tenantId: params.tenantId,
        ...(params.projectId ? { projectId: params.projectId } : {}),
        isDeleted: false,
        OR: [{ projectId: null }, { project: { isDeleted: false } }],
      },
      select: {
        id: true,
        name: true,
        environment: true,
        folderPath: true,
        projectId: true,
        tenantId: true,
      },
    });

    if (!secret) {
      throw new Error('Credential not found');
    }

    const share = await prisma.credentialShare.upsert({
      where: {
        secretId_sharedWithUserId: {
          secretId: secret.id,
          sharedWithUserId: targetUser.id,
        },
      },
      create: {
        secretId: secret.id,
        tenantId: secret.tenantId,
        projectId: secret.projectId,
        sharedWithUserId: targetUser.id,
        sharedByUserId: params.sharedByUserId,
        permission: params.permission,
        expiresAt: params.expiresAt,
        note: params.note,
      },
      update: {
        sharedByUserId: params.sharedByUserId,
        permission: params.permission,
        expiresAt: params.expiresAt,
        note: params.note,
        revokedAt: null,
        revokedBy: null,
      },
      include: {
        sharedWithUser: { select: { id: true, email: true } },
      },
    });

    await safeLogAuditEvent({
      tenantId: secret.tenantId,
      projectId: secret.projectId,
      actorId: params.sharedByUserId,
      actorType: 'USER',
      action: 'SHARE_CREATE',
      resourceType: 'CREDENTIAL_SHARE',
      resourceId: share.id,
      metadata: {
        secretId: secret.id,
        secretName: secret.name,
        environment: secret.environment,
        folderPath: secret.folderPath,
        sharedWithEmail: targetUser.email,
        permission: params.permission,
        expiresAt: params.expiresAt.toISOString(),
      },
    });

    return share;
  }

  async listSharesForSecret(tenantId: string, secretId: string, projectId?: string) {
    const secret = await prisma.secret.findFirst({
      where: {
        id: secretId,
        tenantId,
        ...(projectId ? { projectId } : {}),
        isDeleted: false,
      },
      select: { id: true },
    });
    if (!secret) {
      throw new Error('Credential not found');
    }

    return prisma.credentialShare.findMany({
      where: { secretId: secret.id },
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        permission: true,
        expiresAt: true,
        revokedAt: true,
        note: true,
        lastAccessedAt: true,
        createdAt: true,
        sharedWithUser: { select: { id: true, email: true } },
        sharedByUser: { select: { id: true, email: true } },
      },
    });
  }

  async listGrantedShares(tenantId: string, projectId?: string, reach?: ShareReach) {
    const shares = await prisma.credentialShare.findMany({
      where: {
        tenantId,
        AND: [projectId ? { projectId } : {}, withinReach(reach)],
        secret: { isDeleted: false },
        OR: [{ projectId: null }, { project: { isDeleted: false } }],
      },
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        permission: true,
        expiresAt: true,
        revokedAt: true,
        note: true,
        lastAccessedAt: true,
        createdAt: true,
        project: { select: { id: true, name: true } },
        secret: {
          select: {
            id: true,
            name: true,
            credentialType: true,
            folderPath: true,
            environment: true,
          },
        },
        sharedWithUser: { select: { id: true, email: true } },
        sharedByUser: { select: { id: true, email: true } },
      },
    });
    return shares.filter(share =>
      isWithinReach(reach, { projectId: share.project?.id, environment: share.secret.environment }),
    );
  }

  async updateShare(
    tenantId: string,
    shareId: string,
    actorId: string,
    updates: { permission?: 'READ' | 'WRITE'; expiresAt?: Date; note?: string | null },
    reach?: ShareReach,
  ) {
    const existing = await prisma.credentialShare.findFirst({
      where: { id: shareId, tenantId, ...withinReach(reach) },
      include: {
        secret: { select: { id: true, name: true, environment: true, folderPath: true, isDeleted: true } },
        sharedWithUser: { select: { id: true, email: true } },
      },
    });
    if (
      !existing ||
      existing.secret.isDeleted ||
      !isWithinReach(reach, { projectId: existing.projectId, environment: existing.secret.environment })
    ) {
      throw new Error('Share not found');
    }
    if (existing.revokedAt) {
      throw new Error('Cannot update a revoked share');
    }
    if (updates.expiresAt) {
      assertInternalShareExpiryWithinLimit(updates.expiresAt);
    }

    const updated = await prisma.credentialShare.update({
      where: { id: existing.id },
      data: {
        ...(updates.permission ? { permission: updates.permission } : {}),
        ...(updates.expiresAt ? { expiresAt: updates.expiresAt } : {}),
        ...(updates.note !== undefined ? { note: updates.note } : {}),
      },
      select: {
        id: true,
        permission: true,
        expiresAt: true,
        revokedAt: true,
        note: true,
        lastAccessedAt: true,
        createdAt: true,
        project: { select: { id: true, name: true } },
        secret: {
          select: {
            id: true,
            name: true,
            credentialType: true,
            folderPath: true,
            environment: true,
          },
        },
        sharedWithUser: { select: { id: true, email: true } },
        sharedByUser: { select: { id: true, email: true } },
      },
    });

    await safeLogAuditEvent({
      tenantId: existing.tenantId,
      projectId: existing.projectId,
      actorId,
      actorType: 'USER',
      action: 'SHARE_UPDATE',
      resourceType: 'CREDENTIAL_SHARE',
      resourceId: existing.id,
      metadata: {
        secretName: existing.secret.name,
        sharedWithEmail: existing.sharedWithUser.email,
        permission: updated.permission,
        expiresAt: updated.expiresAt.toISOString(),
      },
    });

    return updated;
  }

  async revokeShare(tenantId: string, shareId: string, actorId: string, reach?: ShareReach) {
    const existing = await prisma.credentialShare.findFirst({
      where: { id: shareId, tenantId, ...withinReach(reach) },
      include: {
        secret: { select: { id: true, name: true, environment: true, folderPath: true } },
        sharedWithUser: { select: { email: true } },
      },
    });
    if (
      !existing ||
      !isWithinReach(reach, { projectId: existing.projectId, environment: existing.secret.environment })
    ) {
      throw new Error('Share not found');
    }

    const updated = await prisma.credentialShare.update({
      where: { id: existing.id },
      data: {
        revokedAt: new Date(),
        revokedBy: actorId,
      },
    });

    await safeLogAuditEvent({
      tenantId: existing.tenantId,
      projectId: existing.projectId,
      actorId,
      actorType: 'USER',
      action: 'SHARE_REVOKE',
      resourceType: 'CREDENTIAL_SHARE',
      resourceId: existing.id,
      metadata: {
        secretName: existing.secret.name,
        sharedWithEmail: existing.sharedWithUser.email,
      },
    });

    return updated;
  }

  async listReceivedShares(userId: string, actorTenantId?: string | null) {
    const now = new Date();
    const shares = await prisma.credentialShare.findMany({
      where: {
        sharedWithUserId: userId,
        revokedAt: null,
        expiresAt: { gt: now },
        secret: { isDeleted: false },
        OR: [{ projectId: null }, { project: { isDeleted: false } }],
      },
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        permission: true,
        expiresAt: true,
        note: true,
        lastAccessedAt: true,
        createdAt: true,
        tenant: { select: { id: true, name: true, slug: true } },
        project: { select: { id: true, name: true, slug: true } },
        sharedByUser: { select: { id: true, email: true } },
        secret: {
          select: {
            id: true,
            name: true,
            credentialType: true,
            folderPath: true,
            environment: true,
            description: true,
            version: true,
            updatedAt: true,
          },
        },
      },
    });

    if (shares.length > 0) {
      await safeLogAuditEvent({
        tenantId: actorTenantId || shares[0].tenant.id,
        actorId: userId,
        actorType: 'USER',
        action: 'SHARES_VIEW_RECEIVED',
        resourceType: 'CREDENTIAL_SHARE',
        resourceId: userId,
        metadata: { count: shares.length },
      });
    }

    return shares.map(s => ({
      shareId: s.id,
      permission: s.permission,
      expiresAt: s.expiresAt,
      note: s.note,
      lastAccessedAt: s.lastAccessedAt,
      sharedAt: s.createdAt,
      sharedBy: s.sharedByUser,
      organization: s.tenant,
      project: s.project,
      credential: s.secret,
    }));
  }

  async accessReceivedShareValue(userId: string, shareId: string, actorTenantId?: string | null) {
    const now = new Date();
    const share = await prisma.credentialShare.findFirst({
      where: {
        id: shareId,
        sharedWithUserId: userId,
      },
      include: {
        secret: true,
        tenant: { select: { id: true, name: true } },
        project: { select: { id: true, name: true, isDeleted: true } },
      },
    });

    if (!share || share.secret.isDeleted || share.project?.isDeleted) {
      throw new Error('Shared credential not found');
    }
    if (share.revokedAt) {
      throw new Error('This share has been revoked');
    }
    if (share.expiresAt <= now) {
      throw new Error('This share has expired');
    }

    const { decryptedData, keyValid } = encryptionService.decrypt(
      share.secret,
      encryptionContext.secret(share.secret.tenantId, share.secret.id),
    );

    if (!keyValid) {
      throw new Error('Decryption failed');
    }

    await prisma.credentialShare.update({
      where: { id: share.id },
      data: { lastAccessedAt: now },
    });

    await logShareAuditWithMirror({
      primaryTenantId: share.tenantId,
      primaryTenantName: share.tenant?.name,
      actorTenantId,
      projectId: share.projectId,
      actorId: userId,
      action: 'SHARE_ACCESS',
      resourceType: 'CREDENTIAL_SHARE',
      resourceId: share.id,
      metadata: {
        secretId: share.secret.id,
        secretName: share.secret.name,
        environment: share.secret.environment,
        folderPath: share.secret.folderPath,
        permission: share.permission,
      },
    });

    const decoded = decodeSecretPayload(decryptedData);
    return {
      shareId: share.id,
      permission: share.permission,
      expiresAt: share.expiresAt,
      credentialType: share.secret.credentialType,
      name: share.secret.name,
      folderPath: share.secret.folderPath,
      environment: share.secret.environment,
      value: decoded.value,
      payload: decoded.payload,
    };
  }

  async updateReceivedShareValue(
    userId: string,
    shareId: string,
    input: { value?: string; payload?: Record<string, unknown> },
    actorTenantId?: string | null,
  ) {
    const now = new Date();
    const share = await prisma.credentialShare.findFirst({
      where: {
        id: shareId,
        sharedWithUserId: userId,
      },
      include: {
        secret: true,
        tenant: { select: { name: true } },
        project: { select: { isDeleted: true } },
      },
    });

    if (!share || share.secret.isDeleted || share.project?.isDeleted) {
      throw new Error('Shared credential not found');
    }
    if (share.revokedAt) {
      throw new Error('This share has been revoked');
    }
    if (share.expiresAt <= now) {
      throw new Error('This share has expired');
    }
    if (share.permission !== 'WRITE') {
      throw new Error('Share is read-only');
    }

    const updated = await saveSharedCredential(share.secret, userId, input, 'Updated via micro-share');

    await logShareAuditWithMirror({
      primaryTenantId: share.tenantId,
      primaryTenantName: share.tenant?.name,
      actorTenantId,
      projectId: share.projectId,
      actorId: userId,
      action: 'SHARE_UPDATE',
      resourceType: 'CREDENTIAL_SHARE',
      resourceId: share.id,
      metadata: {
        secretId: share.secret.id,
        secretName: share.secret.name,
        newVersion: updated.version,
      },
    });

    return updated;
  }

  // ─── Folder-Level Micro-Sharing ──────────────────────────────────────────

  async createOrUpdateFolderShare(params: {
    tenantId: string;
    projectId: string;
    environment: string;
    folderPath: string;
    sharedByUserId: string;
    targetEmail: string;
    permission: 'READ' | 'WRITE';
    expiresAt: Date;
    note?: string;
  }) {
    const targetUser = await findRecipient(params.tenantId, params.targetEmail);
    if (targetUser.id === params.sharedByUserId) throw new Error('Cannot share a folder with yourself');
    assertInternalShareExpiryWithinLimit(params.expiresAt);

    const project = await prisma.project.findFirst({
      where: { id: params.projectId, tenantId: params.tenantId, isDeleted: false },
      select: { id: true, name: true },
    });
    if (!project) throw new Error('Project not found');

    const normalizedEnv = params.environment.trim().toLowerCase();
    if (!normalizedEnv) {
      throw new Error('Environment is required for folder share');
    }
    const normalizedFolder = params.folderPath.replace(/^\/+|\/+$/g, '').replace(/\/+/g, '/');
    if (!normalizedFolder) {
      throw new Error('Folder path cannot be empty (use ENVIRONMENT scope share instead)');
    }

    const share = await prisma.folderShare.upsert({
      where: {
        tenantId_projectId_environment_folderPath_sharedWithUserId: {
          tenantId: params.tenantId,
          projectId: project.id,
          environment: normalizedEnv,
          folderPath: normalizedFolder,
          sharedWithUserId: targetUser.id,
        },
      },
      create: {
        tenantId: params.tenantId,
        projectId: project.id,
        environment: normalizedEnv,
        folderPath: normalizedFolder,
        sharedWithUserId: targetUser.id,
        sharedByUserId: params.sharedByUserId,
        permission: params.permission,
        expiresAt: params.expiresAt,
        note: params.note,
      },
      update: {
        sharedByUserId: params.sharedByUserId,
        permission: params.permission,
        expiresAt: params.expiresAt,
        note: params.note,
        revokedAt: null,
        revokedBy: null,
      },
      include: {
        sharedWithUser: { select: { id: true, email: true } },
      },
    });

    await safeLogAuditEvent({
      tenantId: params.tenantId,
      projectId: project.id,
      actorId: params.sharedByUserId,
      actorType: 'USER',
      action: 'FOLDER_SHARE_CREATE',
      resourceType: 'FOLDER_SHARE',
      resourceId: share.id,
      metadata: {
        environment: normalizedEnv,
        folderPath: normalizedFolder,
        sharedWithEmail: targetUser.email,
        permission: params.permission,
        expiresAt: params.expiresAt.toISOString(),
      },
    });

    return share;
  }

  async listFolderSharesForOrg(tenantId: string, projectId?: string, reach?: ShareReach) {
    const shares = await prisma.folderShare.findMany({
      where: {
        tenantId,
        AND: [projectId ? { projectId } : {}, withinReach(reach)],
        project: { isDeleted: false },
      },
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        environment: true,
        folderPath: true,
        permission: true,
        expiresAt: true,
        revokedAt: true,
        note: true,
        createdAt: true,
        project: { select: { id: true, name: true } },
        sharedWithUser: { select: { id: true, email: true } },
        sharedByUser: { select: { id: true, email: true } },
      },
    });
    return shares.filter(share =>
      isWithinReach(reach, { projectId: share.project.id, environment: share.environment }),
    );
  }

  async revokeFolderShare(tenantId: string, folderShareId: string, actorId: string, reach?: ShareReach) {
    const existing = await prisma.folderShare.findFirst({
      where: { id: folderShareId, tenantId, ...withinReach(reach) },
      include: { sharedWithUser: { select: { email: true } } },
    });
    if (!existing || !isWithinReach(reach, existing)) throw new Error('Folder share not found');

    const updated = await prisma.folderShare.update({
      where: { id: existing.id },
      data: { revokedAt: new Date(), revokedBy: actorId },
    });

    await safeLogAuditEvent({
      tenantId: existing.tenantId,
      projectId: existing.projectId,
      actorId,
      actorType: 'USER',
      action: 'FOLDER_SHARE_REVOKE',
      resourceType: 'FOLDER_SHARE',
      resourceId: existing.id,
      metadata: {
        folderPath: existing.folderPath,
        environment: existing.environment,
        sharedWithEmail: existing.sharedWithUser.email,
      },
    });

    return updated;
  }

  async listReceivedFolderShares(userId: string, actorTenantId?: string | null) {
    const now = new Date();
    const shares = await prisma.folderShare.findMany({
      where: {
        sharedWithUserId: userId,
        revokedAt: null,
        expiresAt: { gt: now },
        project: { isDeleted: false },
      },
      orderBy: { createdAt: 'desc' },
      include: {
        tenant: { select: { id: true, name: true } },
        project: { select: { id: true, name: true } },
        sharedByUser: { select: { id: true, email: true } },
      },
    });

    const results = [];
    for (const fs of shares) {
      const folderScopeWhere = buildFolderScopeWhere(fs.folderPath);
      if (!folderScopeWhere) continue;

      const secrets = await prisma.secret.findMany({
        where: {
          tenantId: fs.tenantId,
          projectId: fs.projectId,
          environment: fs.environment,
          isDeleted: false,
          ...folderScopeWhere,
        },
        orderBy: [{ folderPath: 'asc' }, { name: 'asc' }],
        select: {
          id: true,
          name: true,
          credentialType: true,
          folderPath: true,
          environment: true,
          description: true,
          version: true,
          updatedAt: true,
        },
      });

      results.push({
        folderShareId: fs.id,
        permission: fs.permission,
        expiresAt: fs.expiresAt,
        note: fs.note,
        sharedAt: fs.createdAt,
        sharedBy: fs.sharedByUser,
        organization: fs.tenant,
        project: fs.project,
        environment: fs.environment,
        folderPath: fs.folderPath,
        isSubfolder: fs.folderPath.includes('/'),
        credentials: secrets,
      });
    }
    if (results.length > 0) {
      await safeLogAuditEvent({
        tenantId: actorTenantId || results[0].organization.id,
        actorId: userId,
        actorType: 'USER',
        action: 'FOLDER_SHARES_VIEW_RECEIVED',
        resourceType: 'FOLDER_SHARE',
        resourceId: userId,
        metadata: { count: results.length },
      });
    }
    return results;
  }

  async updateFolderShare(
    tenantId: string,
    folderShareId: string,
    actorId: string,
    updates: { permission?: 'READ' | 'WRITE'; expiresAt?: Date; note?: string | null },
    reach?: ShareReach,
  ) {
    const existing = await prisma.folderShare.findFirst({
      where: { id: folderShareId, tenantId, ...withinReach(reach) },
      include: { sharedWithUser: { select: { email: true } } },
    });
    if (!existing || !isWithinReach(reach, existing)) throw new Error('Folder share not found');
    if (existing.revokedAt) throw new Error('Cannot update a revoked folder share');
    if (updates.expiresAt) {
      assertInternalShareExpiryWithinLimit(updates.expiresAt);
    }

    const updated = await prisma.folderShare.update({
      where: { id: existing.id },
      data: {
        ...(updates.permission ? { permission: updates.permission } : {}),
        ...(updates.expiresAt ? { expiresAt: updates.expiresAt } : {}),
        ...(updates.note !== undefined ? { note: updates.note } : {}),
      },
      select: {
        id: true,
        environment: true,
        folderPath: true,
        permission: true,
        expiresAt: true,
        revokedAt: true,
        note: true,
        createdAt: true,
        project: { select: { id: true, name: true } },
        sharedWithUser: { select: { id: true, email: true } },
        sharedByUser: { select: { id: true, email: true } },
      },
    });

    await safeLogAuditEvent({
      tenantId: existing.tenantId,
      projectId: existing.projectId,
      actorId,
      actorType: 'USER',
      action: 'FOLDER_SHARE_UPDATE',
      resourceType: 'FOLDER_SHARE',
      resourceId: existing.id,
      metadata: {
        folderPath: existing.folderPath,
        environment: existing.environment,
        sharedWithEmail: existing.sharedWithUser.email,
        permission: updated.permission,
        expiresAt: updated.expiresAt.toISOString(),
      },
    });

    return updated;
  }

  async accessFolderShareSecretValue(
    userId: string,
    folderShareId: string,
    secretId: string,
    actorTenantId?: string | null,
  ) {
    const now = new Date();
    const fs = await prisma.folderShare.findFirst({
      where: { id: folderShareId, sharedWithUserId: userId },
      include: {
        tenant: { select: { name: true } },
        project: { select: { isDeleted: true } },
      },
    });
    if (!fs || fs.project?.isDeleted) throw new Error('Folder share not found');
    if (fs.revokedAt) throw new Error('This folder share has been revoked');
    if (fs.expiresAt <= now) throw new Error('This folder share has expired');

    const folderScopeWhere = buildFolderScopeWhere(fs.folderPath);
    if (!folderScopeWhere) throw new Error('Credential not found in shared folder');

    const secret = await prisma.secret.findFirst({
      where: {
        id: secretId,
        tenantId: fs.tenantId,
        projectId: fs.projectId,
        environment: fs.environment,
        isDeleted: false,
        ...folderScopeWhere,
      },
    });
    if (!secret) throw new Error('Credential not found in shared folder');

    const { decryptedData, keyValid } = encryptionService.decrypt(
      secret,
      encryptionContext.secret(secret.tenantId, secret.id),
    );
    if (!keyValid) throw new Error('Decryption failed');

    await logShareAuditWithMirror({
      primaryTenantId: fs.tenantId,
      primaryTenantName: fs.tenant?.name,
      actorTenantId,
      projectId: fs.projectId,
      actorId: userId,
      action: 'FOLDER_SHARE_ACCESS',
      resourceType: 'FOLDER_SHARE',
      resourceId: fs.id,
      metadata: {
        secretId: secret.id,
        secretName: secret.name,
        folderPath: secret.folderPath,
        environment: secret.environment,
        permission: fs.permission,
      },
    });

    const decoded = decodeSecretPayload(decryptedData);
    return {
      folderShareId: fs.id,
      permission: fs.permission,
      expiresAt: fs.expiresAt,
      credentialType: secret.credentialType,
      name: secret.name,
      folderPath: secret.folderPath,
      environment: secret.environment,
      value: decoded.value,
      payload: decoded.payload,
    };
  }

  async updateFolderShareSecretValue(
    userId: string,
    folderShareId: string,
    secretId: string,
    input: { value?: string; payload?: Record<string, unknown> },
    actorTenantId?: string | null,
  ) {
    const now = new Date();
    const fs = await prisma.folderShare.findFirst({
      where: { id: folderShareId, sharedWithUserId: userId },
      include: {
        tenant: { select: { name: true } },
        project: { select: { isDeleted: true } },
      },
    });
    if (!fs || fs.project?.isDeleted) throw new Error('Folder share not found');
    if (fs.revokedAt) throw new Error('This folder share has been revoked');
    if (fs.expiresAt <= now) throw new Error('This folder share has expired');
    if (fs.permission !== 'WRITE') throw new Error('Folder share is read-only');

    const folderScopeWhere = buildFolderScopeWhere(fs.folderPath);
    if (!folderScopeWhere) throw new Error('Credential not found in shared folder');

    const secret = await prisma.secret.findFirst({
      where: {
        id: secretId,
        tenantId: fs.tenantId,
        projectId: fs.projectId,
        environment: fs.environment,
        isDeleted: false,
        ...folderScopeWhere,
      },
    });
    if (!secret) throw new Error('Credential not found in shared folder');

    const updated = await saveSharedCredential(secret, userId, input, 'Updated via folder micro-share');

    await logShareAuditWithMirror({
      primaryTenantId: fs.tenantId,
      primaryTenantName: fs.tenant?.name,
      actorTenantId,
      projectId: fs.projectId,
      actorId: userId,
      action: 'FOLDER_SHARE_WRITE',
      resourceType: 'FOLDER_SHARE',
      resourceId: fs.id,
      metadata: {
        secretId: secret.id,
        secretName: secret.name,
        folderPath: secret.folderPath,
        newVersion: updated.version,
      },
    });

    return updated;
  }

  // ─── Tenant / Project / Environment Scope Sharing ─────────────────────────

  async createOrUpdateScopeShare(params: {
    tenantId: string;
    scopeLevel: 'TENANT' | 'PROJECT' | 'ENVIRONMENT';
    projectId?: string;
    environment?: string;
    sharedByUserId: string;
    targetEmail: string;
    permission: 'READ' | 'WRITE';
    expiresAt: Date;
    note?: string;
  }) {
    const targetUser = await findRecipient(params.tenantId, params.targetEmail);
    if (targetUser.id === params.sharedByUserId) throw new Error('Cannot share scope with yourself');
    assertInternalShareExpiryWithinLimit(params.expiresAt);

    let resolvedProjectId: string | null = null;
    let resolvedEnv: string | null = null;

    if (params.scopeLevel === 'PROJECT' || params.scopeLevel === 'ENVIRONMENT') {
      if (!params.projectId) throw new Error('projectId is required for PROJECT/ENVIRONMENT share');
      const project = await prisma.project.findFirst({
        where: { id: params.projectId, tenantId: params.tenantId, isDeleted: false },
        select: { id: true },
      });
      if (!project) throw new Error('Project not found');
      resolvedProjectId = project.id;
    }

    if (params.scopeLevel === 'ENVIRONMENT') {
      if (!params.environment?.trim()) throw new Error('environment is required for ENVIRONMENT share');
      resolvedEnv = params.environment.trim().toLowerCase();
    }

    const existing = await prisma.scopeShare.findFirst({
      where: {
        tenantId: params.tenantId,
        scopeLevel: params.scopeLevel,
        projectId: resolvedProjectId,
        environment: resolvedEnv,
        sharedWithUserId: targetUser.id,
      },
    });

    const share = existing
      ? await prisma.scopeShare.update({
          where: { id: existing.id },
          data: {
            sharedByUserId: params.sharedByUserId,
            permission: params.permission,
            expiresAt: params.expiresAt,
            note: params.note,
            revokedAt: null,
            revokedBy: null,
          },
          include: {
            sharedWithUser: { select: { id: true, email: true } },
            project: { select: { id: true, name: true } },
          },
        })
      : await prisma.scopeShare.create({
          data: {
            scopeLevel: params.scopeLevel,
            tenantId: params.tenantId,
            projectId: resolvedProjectId,
            environment: resolvedEnv,
            sharedWithUserId: targetUser.id,
            sharedByUserId: params.sharedByUserId,
            permission: params.permission,
            expiresAt: params.expiresAt,
            note: params.note,
          },
          include: {
            sharedWithUser: { select: { id: true, email: true } },
            project: { select: { id: true, name: true } },
          },
        });

    await safeLogAuditEvent({
      tenantId: params.tenantId,
      projectId: resolvedProjectId || undefined,
      actorId: params.sharedByUserId,
      actorType: 'USER',
      action: 'SCOPE_SHARE_CREATE',
      resourceType: 'SCOPE_SHARE',
      resourceId: share.id,
      metadata: {
        scopeLevel: params.scopeLevel,
        projectId: resolvedProjectId,
        environment: resolvedEnv,
        sharedWithEmail: targetUser.email,
        permission: params.permission,
        expiresAt: params.expiresAt.toISOString(),
      },
    });

    return share;
  }

  async listScopeSharesForOrg(tenantId: string, projectId?: string, reach?: ShareReach) {
    const shares = await prisma.scopeShare.findMany({
      where: {
        tenantId,
        AND: [projectId ? { projectId } : {}, withinReach(reach)],
        OR: [{ projectId: null }, { project: { isDeleted: false } }],
      },
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        scopeLevel: true,
        environment: true,
        permission: true,
        expiresAt: true,
        revokedAt: true,
        note: true,
        lastAccessedAt: true,
        createdAt: true,
        project: { select: { id: true, name: true } },
        sharedWithUser: { select: { id: true, email: true } },
        sharedByUser: { select: { id: true, email: true } },
      },
    });
    return shares.filter(share =>
      isWithinReach(reach, { projectId: share.project?.id, environment: share.environment }),
    );
  }

  async updateScopeShare(
    tenantId: string,
    scopeShareId: string,
    actorId: string,
    updates: { permission?: 'READ' | 'WRITE'; expiresAt?: Date; note?: string | null },
    reach?: ShareReach,
  ) {
    const existing = await prisma.scopeShare.findFirst({
      where: { id: scopeShareId, tenantId, ...withinReach(reach) },
      include: { sharedWithUser: { select: { email: true } } },
    });
    if (!existing || !isWithinReach(reach, existing)) throw new Error('Scope share not found');
    if (existing.revokedAt) throw new Error('Cannot update a revoked scope share');
    if (updates.expiresAt) {
      assertInternalShareExpiryWithinLimit(updates.expiresAt);
    }

    const updated = await prisma.scopeShare.update({
      where: { id: existing.id },
      data: {
        ...(updates.permission ? { permission: updates.permission } : {}),
        ...(updates.expiresAt ? { expiresAt: updates.expiresAt } : {}),
        ...(updates.note !== undefined ? { note: updates.note } : {}),
      },
      select: {
        id: true,
        scopeLevel: true,
        environment: true,
        permission: true,
        expiresAt: true,
        revokedAt: true,
        note: true,
        lastAccessedAt: true,
        createdAt: true,
        project: { select: { id: true, name: true } },
        sharedWithUser: { select: { id: true, email: true } },
        sharedByUser: { select: { id: true, email: true } },
      },
    });

    await safeLogAuditEvent({
      tenantId: existing.tenantId,
      projectId: existing.projectId || undefined,
      actorId,
      actorType: 'USER',
      action: 'SCOPE_SHARE_UPDATE',
      resourceType: 'SCOPE_SHARE',
      resourceId: existing.id,
      metadata: {
        scopeLevel: existing.scopeLevel,
        sharedWithEmail: existing.sharedWithUser.email,
        permission: updated.permission,
        expiresAt: updated.expiresAt.toISOString(),
      },
    });

    return updated;
  }

  async revokeScopeShare(tenantId: string, scopeShareId: string, actorId: string, reach?: ShareReach) {
    const existing = await prisma.scopeShare.findFirst({
      where: { id: scopeShareId, tenantId, ...withinReach(reach) },
      include: { sharedWithUser: { select: { email: true } } },
    });
    if (!existing || !isWithinReach(reach, existing)) throw new Error('Scope share not found');

    const updated = await prisma.scopeShare.update({
      where: { id: existing.id },
      data: { revokedAt: new Date(), revokedBy: actorId },
    });

    await safeLogAuditEvent({
      tenantId: existing.tenantId,
      projectId: existing.projectId || undefined,
      actorId,
      actorType: 'USER',
      action: 'SCOPE_SHARE_REVOKE',
      resourceType: 'SCOPE_SHARE',
      resourceId: existing.id,
      metadata: {
        scopeLevel: existing.scopeLevel,
        environment: existing.environment,
        sharedWithEmail: existing.sharedWithUser.email,
      },
    });

    return updated;
  }

  async listReceivedScopeShares(userId: string, actorTenantId?: string | null) {
    const now = new Date();
    const shares = await prisma.scopeShare.findMany({
      where: {
        sharedWithUserId: userId,
        revokedAt: null,
        expiresAt: { gt: now },
        OR: [{ projectId: null }, { project: { isDeleted: false } }],
      },
      orderBy: { createdAt: 'desc' },
      include: {
        tenant: { select: { id: true, name: true, slug: true } },
        project: { select: { id: true, name: true, slug: true } },
        sharedByUser: { select: { id: true, email: true } },
      },
    });

    const results = [];
    for (const ss of shares) {
      if (!hasValidScopeShareBounds(ss)) continue;
      const secrets = await prisma.secret.findMany({
        where: {
          tenantId: ss.tenantId,
          ...(ss.projectId ? { projectId: ss.projectId } : {}),
          ...(ss.environment ? { environment: ss.environment } : {}),
          isDeleted: false,
          OR: [{ projectId: null }, { project: { isDeleted: false } }],
        },
        orderBy: [{ environment: 'asc' }, { folderPath: 'asc' }, { name: 'asc' }],
        select: {
          id: true,
          name: true,
          credentialType: true,
          folderPath: true,
          environment: true,
          description: true,
          version: true,
          updatedAt: true,
          project: { select: { id: true, name: true } },
        },
      });

      results.push({
        scopeShareId: ss.id,
        scopeLevel: ss.scopeLevel,
        permission: ss.permission,
        expiresAt: ss.expiresAt,
        note: ss.note,
        sharedAt: ss.createdAt,
        sharedBy: ss.sharedByUser,
        organization: ss.tenant,
        project: ss.project,
        environment: ss.environment,
        credentials: secrets,
      });
    }
    if (results.length > 0) {
      await safeLogAuditEvent({
        tenantId: actorTenantId || results[0].organization.id,
        actorId: userId,
        actorType: 'USER',
        action: 'SCOPE_SHARES_VIEW_RECEIVED',
        resourceType: 'SCOPE_SHARE',
        resourceId: userId,
        metadata: { count: results.length },
      });
    }
    return results;
  }

  async accessScopeShareSecretValue(
    userId: string,
    scopeShareId: string,
    secretId: string,
    actorTenantId?: string | null,
  ) {
    const now = new Date();
    const ss = await prisma.scopeShare.findFirst({
      where: { id: scopeShareId, sharedWithUserId: userId },
      include: {
        tenant: { select: { name: true } },
        project: { select: { isDeleted: true } },
      },
    });
    if (!ss || ss.project?.isDeleted) throw new Error('Scope share not found');
    if (ss.revokedAt) throw new Error('This scope share has been revoked');
    if (ss.expiresAt <= now) throw new Error('This scope share has expired');
    if (!hasValidScopeShareBounds(ss)) throw new Error('Scope share configuration is invalid');

    const secret = await prisma.secret.findFirst({
      where: {
        id: secretId,
        tenantId: ss.tenantId,
        ...(ss.projectId ? { projectId: ss.projectId } : {}),
        ...(ss.environment ? { environment: ss.environment } : {}),
        isDeleted: false,
        OR: [{ projectId: null }, { project: { isDeleted: false } }],
      },
    });
    if (!secret) throw new Error('Credential not found within shared scope');

    const { decryptedData, keyValid } = encryptionService.decrypt(
      secret,
      encryptionContext.secret(secret.tenantId, secret.id),
    );
    if (!keyValid) throw new Error('Decryption failed');

    await prisma.scopeShare.update({
      where: { id: ss.id },
      data: { lastAccessedAt: now },
    });

    await logShareAuditWithMirror({
      primaryTenantId: ss.tenantId,
      primaryTenantName: ss.tenant?.name,
      actorTenantId,
      projectId: secret.projectId || ss.projectId || undefined,
      actorId: userId,
      action: 'SCOPE_SHARE_ACCESS',
      resourceType: 'SCOPE_SHARE',
      resourceId: ss.id,
      metadata: {
        scopeLevel: ss.scopeLevel,
        secretId: secret.id,
        secretName: secret.name,
        environment: secret.environment,
        folderPath: secret.folderPath,
        permission: ss.permission,
      },
    });

    const decoded = decodeSecretPayload(decryptedData);
    return {
      scopeShareId: ss.id,
      scopeLevel: ss.scopeLevel,
      permission: ss.permission,
      expiresAt: ss.expiresAt,
      credentialType: secret.credentialType,
      name: secret.name,
      folderPath: secret.folderPath,
      environment: secret.environment,
      value: decoded.value,
      payload: decoded.payload,
    };
  }

  async updateScopeShareSecretValue(
    userId: string,
    scopeShareId: string,
    secretId: string,
    input: { value?: string; payload?: Record<string, unknown> },
    actorTenantId?: string | null,
  ) {
    const now = new Date();
    const ss = await prisma.scopeShare.findFirst({
      where: { id: scopeShareId, sharedWithUserId: userId },
      include: { tenant: { select: { name: true } }, project: { select: { isDeleted: true } } },
    });
    if (!ss || ss.project?.isDeleted) throw new Error('Scope share not found');
    if (ss.revokedAt) throw new Error('This scope share has been revoked');
    if (ss.expiresAt <= now) throw new Error('This scope share has expired');
    if (ss.permission !== 'WRITE') throw new Error('Scope share is read-only');
    if (!hasValidScopeShareBounds(ss)) throw new Error('Scope share configuration is invalid');

    const secret = await prisma.secret.findFirst({
      where: {
        id: secretId,
        tenantId: ss.tenantId,
        ...(ss.projectId ? { projectId: ss.projectId } : {}),
        ...(ss.environment ? { environment: ss.environment } : {}),
        isDeleted: false,
        OR: [{ projectId: null }, { project: { isDeleted: false } }],
      },
    });
    if (!secret) throw new Error('Credential not found within shared scope');

    const updated = await saveSharedCredential(secret, userId, input, `Updated via ${ss.scopeLevel.toLowerCase()} micro-share`);

    await prisma.scopeShare.update({
      where: { id: ss.id },
      data: { lastAccessedAt: now },
    });

    await logShareAuditWithMirror({
      primaryTenantId: ss.tenantId,
      primaryTenantName: ss.tenant?.name,
      actorTenantId,
      projectId: secret.projectId || ss.projectId || undefined,
      actorId: userId,
      action: 'SCOPE_SHARE_WRITE',
      resourceType: 'SCOPE_SHARE',
      resourceId: ss.id,
      metadata: {
        scopeLevel: ss.scopeLevel,
        secretId: secret.id,
        secretName: secret.name,
        newVersion: updated.version,
      },
    });

    return updated;
  }

  // ─── External One-Time Burn-After-Reading Links ───────────────────────────

  async createExternalShareLink(params: {
    tenantId: string;
    projectId?: string;
    secretId: string;
    createdByUserId: string;
    expiresAt: Date;
    maxViews: number;
    pin?: string;
    note?: string;
  }) {
    if (!systemSettingsService.getBoolean('ALLOW_EXTERNAL_SHARE_LINKS')) {
      await safeLogAuditEvent({
        tenantId: params.tenantId,
        projectId: params.projectId || null,
        actorId: params.createdByUserId,
        actorType: 'USER',
        action: 'EXTERNAL_LINK_DISABLED_BLOCKED',
        resourceType: 'SECRET',
        resourceId: params.secretId,
        metadata: { stage: 'CREATE', reason: 'ALLOW_EXTERNAL_SHARE_LINKS=false' },
      });
      throw new Error('External burn-after-reading links are disabled by system policy (ALLOW_EXTERNAL_SHARE_LINKS=false).');
    }

    const secret = await prisma.secret.findFirst({
      where: {
        id: params.secretId,
        tenantId: params.tenantId,
        ...(params.projectId ? { projectId: params.projectId } : {}),
        isDeleted: false,
        OR: [{ projectId: null }, { project: { isDeleted: false } }],
      },
      select: { id: true, name: true, environment: true, folderPath: true, tenantId: true, projectId: true },
    });
    if (!secret) throw new Error('Credential not found');

    if (systemSettingsService.getBoolean('REQUIRE_EXTERNAL_SHARE_PIN') && (!params.pin || params.pin.trim().length < 4)) {
      throw new Error('System security policy requires a PIN code (minimum 4 characters) on all external share links.');
    }

    const maxViewsLimit = systemSettingsService.getNumber('MAX_EXTERNAL_SHARE_VIEWS');
    if (maxViewsLimit > 0 && params.maxViews > maxViewsLimit) {
      throw new Error(`Requested maxViews (${params.maxViews}) exceeds system limit of ${maxViewsLimit} view(s).`);
    }

    const maxHours = systemSettingsService.getNumber('MAX_EXTERNAL_SHARE_HOURS');
    if (!(params.expiresAt instanceof Date) || Number.isNaN(params.expiresAt.getTime())) {
      throw new Error('Invalid expiration date');
    }
    if (params.expiresAt.getTime() <= Date.now()) {
      throw new Error('External share expiry must be in the future');
    }
    if (maxHours > 0) {
      const maxExpiresAt = Date.now() + maxHours * 3600 * 1000 + 60_000;
      if (params.expiresAt.getTime() > maxExpiresAt) {
        throw new Error(`External share expiry exceeds the System Settings limit of ${maxHours} hour(s).`);
      }
    }

    const rawToken = `ext_${crypto.randomBytes(24).toString('hex')}`;
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const pinHash = params.pin ? await bcrypt.hash(params.pin, 10) : null;

    const link = await prisma.externalShareLink.create({
      data: {
        secretId: secret.id,
        tenantId: secret.tenantId,
        projectId: secret.projectId,
        createdByUserId: params.createdByUserId,
        tokenHash,
        pinHash,
        maxViews: params.maxViews,
        expiresAt: params.expiresAt,
        note: params.note,
      },
    });

    await safeLogAuditEvent({
      tenantId: secret.tenantId,
      projectId: secret.projectId,
      actorId: params.createdByUserId,
      actorType: 'USER',
      action: 'EXTERNAL_LINK_CREATE',
      resourceType: 'EXTERNAL_SHARE_LINK',
      resourceId: link.id,
      metadata: {
        secretName: secret.name,
        maxViews: params.maxViews,
        pinProtected: !!pinHash,
        expiresAt: params.expiresAt.toISOString(),
      },
    });

    return {
      id: link.id,
      token: rawToken,
      maxViews: link.maxViews,
      expiresAt: link.expiresAt,
      pinProtected: !!pinHash,
      note: link.note,
    };
  }

  async listExternalShareLinks(tenantId: string, secretId: string, projectId?: string) {
    return prisma.externalShareLink.findMany({
      where: { tenantId, secretId, ...(projectId ? { projectId } : {}) },
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        maxViews: true,
        viewCount: true,
        expiresAt: true,
        revokedAt: true,
        note: true,
        pinHash: true,
        createdAt: true,
      },
    }).then(rows =>
      rows.map(r => ({
        id: r.id,
        maxViews: r.maxViews,
        viewCount: r.viewCount,
        expiresAt: r.expiresAt,
        revokedAt: r.revokedAt,
        note: r.note,
        pinProtected: !!r.pinHash,
        createdAt: r.createdAt,
      })),
    );
  }

  async listGrantedExternalLinks(tenantId: string, projectId?: string, reach?: ShareReach) {
    const rows = await prisma.externalShareLink.findMany({
      where: {
        tenantId,
        AND: [projectId ? { projectId } : {}, withinReach(reach)],
        secret: { isDeleted: false },
        OR: [{ projectId: null }, { project: { isDeleted: false } }],
      },
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        maxViews: true,
        viewCount: true,
        expiresAt: true,
        revokedAt: true,
        note: true,
        pinHash: true,
        createdAt: true,
        project: { select: { id: true, name: true } },
        secret: {
          select: {
            id: true,
            name: true,
            credentialType: true,
            folderPath: true,
            environment: true,
          },
        },
        createdByUser: { select: { id: true, email: true } },
      },
    });

    const visible = rows.filter(r =>
      isWithinReach(reach, { projectId: r.project?.id, environment: r.secret.environment }),
    );
    return visible.map(r => ({
      id: r.id,
      maxViews: r.maxViews,
      viewCount: r.viewCount,
      expiresAt: r.expiresAt,
      revokedAt: r.revokedAt,
      note: r.note,
      pinProtected: !!r.pinHash,
      createdAt: r.createdAt,
      project: r.project,
      secret: r.secret,
      createdBy: r.createdByUser,
    }));
  }

  async revokeExternalShareLink(tenantId: string, linkId: string, actorId: string, reach?: ShareReach) {
    const existing = await prisma.externalShareLink.findFirst({
      where: { id: linkId, tenantId, ...withinReach(reach) },
      include: { secret: { select: { environment: true } } },
    });
    if (
      !existing ||
      !isWithinReach(reach, { projectId: existing.projectId, environment: existing.secret.environment })
    ) {
      throw new Error('External share link not found');
    }

    await prisma.externalShareLink.update({
      where: { id: existing.id },
      data: { revokedAt: new Date() },
    });

    await safeLogAuditEvent({
      tenantId: existing.tenantId,
      projectId: existing.projectId,
      actorId,
      actorType: 'USER',
      action: 'EXTERNAL_LINK_REVOKE',
      resourceType: 'EXTERNAL_SHARE_LINK',
      resourceId: existing.id,
      metadata: {},
    });
  }

  async getExternalShareMeta(rawToken: string) {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const link = await prisma.externalShareLink.findUnique({
      where: { tokenHash },
      include: {
        project: { select: { isDeleted: true } },
        secret: { select: { name: true, credentialType: true, environment: true, isDeleted: true } },
      },
    });
    if (!systemSettingsService.getBoolean('ALLOW_EXTERNAL_SHARE_LINKS')) {
      if (link) {
        await safeLogAuditEvent({
          tenantId: link.tenantId,
          projectId: link.projectId,
          actorId: 'external-link',
          actorType: 'EXTERNAL_LINK',
          action: 'EXTERNAL_LINK_DISABLED_BLOCKED',
          resourceType: 'EXTERNAL_SHARE_LINK',
          resourceId: link.id,
          metadata: { stage: 'META', secretName: link.secret.name },
        });
      }
      throw new Error('External share links are disabled by administrator policy');
    }
    if (!link || link.secret.isDeleted || link.project?.isDeleted) throw new Error('Share link not found');
    if (link.revokedAt) throw new Error('This share link has been revoked');
    if (link.expiresAt <= new Date()) throw new Error('This share link has expired');
    if (link.viewCount >= link.maxViews) throw new Error('This one-time share link has already been burned');

    // Behind a PIN, nothing about the credential is shown before the PIN was entered
    const isLocked = Boolean(link.pinHash);
    return {
      credentialName: isLocked ? null : link.secret.name,
      credentialType: isLocked ? null : link.secret.credentialType,
      environment: isLocked ? null : link.secret.environment,
      requiresPin: isLocked,
      usedViews: link.viewCount,
      remainingViews: Math.max(0, link.maxViews - link.viewCount),
      maxViews: link.maxViews,
      expiresAt: link.expiresAt,
      note: isLocked ? null : link.note,
    };
  }

  async revealExternalShareLink(rawToken: string, pin?: string) {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const now = new Date();
    const link = await prisma.externalShareLink.findUnique({
      where: { tokenHash },
      include: { secret: true, project: { select: { isDeleted: true } } },
    });
    if (!systemSettingsService.getBoolean('ALLOW_EXTERNAL_SHARE_LINKS')) {
      if (link) {
        await safeLogAuditEvent({
          tenantId: link.tenantId,
          projectId: link.projectId,
          actorId: 'external-link',
          actorType: 'EXTERNAL_LINK',
          action: 'EXTERNAL_LINK_DISABLED_BLOCKED',
          resourceType: 'EXTERNAL_SHARE_LINK',
          resourceId: link.id,
          metadata: { stage: 'REVEAL', secretName: link.secret.name },
        });
      }
      throw new Error('External share links are disabled by administrator policy');
    }
    if (!link || link.secret.isDeleted || link.project?.isDeleted) throw new Error('Share link not found');
    if (link.revokedAt) {
      await safeLogAuditEvent({
        tenantId: link.tenantId,
        projectId: link.projectId,
        actorId: 'external-link',
        actorType: 'EXTERNAL_LINK',
        action: 'EXTERNAL_LINK_BLOCKED',
        resourceType: 'EXTERNAL_SHARE_LINK',
        resourceId: link.id,
        metadata: { secretName: link.secret.name, reason: 'revoked', viewCount: link.viewCount, maxViews: link.maxViews },
      });
      throw new Error('This share link has been revoked');
    }
    if (link.expiresAt <= now) {
      await safeLogAuditEvent({
        tenantId: link.tenantId,
        projectId: link.projectId,
        actorId: 'external-link',
        actorType: 'EXTERNAL_LINK',
        action: 'EXTERNAL_LINK_BLOCKED',
        resourceType: 'EXTERNAL_SHARE_LINK',
        resourceId: link.id,
        metadata: { secretName: link.secret.name, reason: 'expired', viewCount: link.viewCount, maxViews: link.maxViews },
      });
      throw new Error('This share link has expired');
    }
    if (link.viewCount >= link.maxViews) {
      await safeLogAuditEvent({
        tenantId: link.tenantId,
        projectId: link.projectId,
        actorId: 'external-link',
        actorType: 'EXTERNAL_LINK',
        action: 'EXTERNAL_LINK_BLOCKED',
        resourceType: 'EXTERNAL_SHARE_LINK',
        resourceId: link.id,
        metadata: { secretName: link.secret.name, reason: 'exhausted', viewCount: link.viewCount, maxViews: link.maxViews },
      });
      throw new Error('This one-time share link has already been burned');
    }

    if (link.pinHash) {
      await this.checkExternalLinkPin(link, link.secret.name, pin);
    }

    // Atomic compare-and-increment to prevent concurrent double-reveals exceeding maxViews
    const claimed = await prisma.externalShareLink.updateMany({
      where: {
        id: link.id,
        revokedAt: null,
        expiresAt: { gt: now },
        viewCount: { lt: link.maxViews },
      },
      data: { viewCount: { increment: 1 } },
    });

    if (claimed.count === 0) {
      throw new Error('This one-time share link has already been burned');
    }

    const { decryptedData, keyValid } = encryptionService.decrypt(
      link.secret,
      encryptionContext.secret(link.secret.tenantId, link.secret.id),
    );
    if (!keyValid) throw new Error('Decryption failed');

    await safeLogAuditEvent({
      tenantId: link.tenantId,
      projectId: link.projectId,
      actorId: 'external-link',
      actorType: 'EXTERNAL_LINK',
      action: 'EXTERNAL_LINK_ACCESS',
      resourceType: 'EXTERNAL_SHARE_LINK',
      resourceId: link.id,
      metadata: {
        secretName: link.secret.name,
        viewNumber: link.viewCount + 1,
        maxViews: link.maxViews,
      },
    });

    const decoded = decodeSecretPayload(decryptedData);
    return {
      credentialName: link.secret.name,
      credentialType: link.secret.credentialType,
      environment: link.secret.environment,
      viewNumber: link.viewCount + 1,
      maxViews: link.maxViews,
      remainingViews: Math.max(0, link.maxViews - (link.viewCount + 1)),
      expiresAt: link.expiresAt,
      note: link.note,
      value: decoded.value,
      payload: decoded.payload,
    };
  }

  /** Each attempt is counted before the PIN is compared, so parallel guesses share the same limit. */
  private async checkExternalLinkPin(
    link: { id: string; tenantId: string; projectId: string | null; pinHash: string | null; viewCount: number; maxViews: number },
    secretName: string,
    pin: string | undefined,
  ): Promise<void> {
    if (!pin) throw new Error('Invalid PIN code');

    const counted = await prisma.externalShareLink.updateMany({
      where: { id: link.id, revokedAt: null, failedPinAttempts: { lt: MAX_PIN_ATTEMPTS } },
      data: { failedPinAttempts: { increment: 1 } },
    });
    if (counted.count === 0) throw new Error('This share link has been revoked');

    if (await bcrypt.compare(pin, link.pinHash as string)) {
      await prisma.externalShareLink.update({ where: { id: link.id }, data: { failedPinAttempts: 0 } });
      return;
    }

    const locked = await prisma.externalShareLink.updateMany({
      where: { id: link.id, revokedAt: null, failedPinAttempts: { gte: MAX_PIN_ATTEMPTS } },
      data: { revokedAt: new Date() },
    });
    await safeLogAuditEvent({
      tenantId: link.tenantId,
      projectId: link.projectId,
      actorId: 'external-link',
      actorType: 'EXTERNAL_LINK',
      action: locked.count > 0 ? 'EXTERNAL_LINK_PIN_LOCKED' : 'EXTERNAL_LINK_PIN_FAILED',
      resourceType: 'EXTERNAL_SHARE_LINK',
      resourceId: link.id,
      metadata: { secretName, viewCount: link.viewCount, maxViews: link.maxViews },
    });
    throw new Error(locked.count > 0 ? 'This share link has been revoked' : 'Invalid PIN code');
  }

  async acknowledgeExternalShareClose(rawToken: string, copiedConfirmed: boolean) {
    if (!copiedConfirmed) {
      throw new Error('Please confirm that you have copied this credential before closing');
    }
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const link = await prisma.externalShareLink.findUnique({
      where: { tokenHash },
      include: { secret: { select: { name: true } } },
    });
    if (!link) throw new Error('Share link not found');

    const remainingViews = Math.max(0, link.maxViews - link.viewCount);
    await safeLogAuditEvent({
      tenantId: link.tenantId,
      projectId: link.projectId,
      actorId: 'external-link',
      actorType: 'EXTERNAL_LINK',
      action: 'EXTERNAL_LINK_ACKNOWLEDGED',
      resourceType: 'EXTERNAL_SHARE_LINK',
      resourceId: link.id,
      metadata: {
        secretName: link.secret.name,
        copiedConfirmed: true,
        viewCount: link.viewCount,
        maxViews: link.maxViews,
        remainingViews,
      },
    });

    return {
      success: true,
      viewCount: link.viewCount,
      maxViews: link.maxViews,
      remainingViews,
      expiresAt: link.expiresAt,
    };
  }

  // ─── Offboarding / User Share Kill-Switch ─────────────────────────────────

  async revokeAllSharesForUserInTenant(
    tenantId: string,
    targetUserId: string,
    actorId: string,
    reason = 'Admin revoked all user shares',
    reach?: ShareReach,
  ) {
    const active = { tenantId, sharedWithUserId: targetUserId, revokedAt: null, ...withinReach(reach) };
    const [credentialShares, folderShares, scopeShares] = await Promise.all([
      prisma.credentialShare.findMany({
        where: active,
        select: { id: true, projectId: true, secret: { select: { environment: true } } },
      }),
      prisma.folderShare.findMany({ where: active, select: { id: true, projectId: true, environment: true } }),
      prisma.scopeShare.findMany({ where: active, select: { id: true, projectId: true, environment: true } }),
    ]);
    const idsWithin = (shares: Array<{ id: string; projectId: string | null; environment: string | null }>) => ({
      id: { in: shares.filter(share => isWithinReach(reach, share)).map(share => share.id) },
      revokedAt: null,
    });
    const data = { revokedAt: new Date(), revokedBy: actorId };
    const [credRes, folderRes, scopeRes] = await prisma.$transaction([
      prisma.credentialShare.updateMany({
        where: idsWithin(credentialShares.map(({ secret, ...share }) => ({ ...share, environment: secret.environment }))),
        data,
      }),
      prisma.folderShare.updateMany({ where: idsWithin(folderShares), data }),
      prisma.scopeShare.updateMany({ where: idsWithin(scopeShares), data }),
    ]);

    const totalRevoked = credRes.count + folderRes.count + scopeRes.count;

    if (totalRevoked > 0) {
      await safeLogAuditEvent({
        tenantId,
        actorId,
        actorType: actorId.startsWith('scim:') ? 'SCIM' : 'USER',
        action: 'OFFBOARD_SHARES_REVOKED',
        resourceType: 'ORGANIZATION_MEMBER',
        resourceId: targetUserId,
        metadata: {
          reason,
          credentialSharesRevoked: credRes.count,
          folderSharesRevoked: folderRes.count,
          scopeSharesRevoked: scopeRes.count,
          totalRevoked,
          // Without it, the entry would read as if the person had no shares left at all
          ...(reach && { onlyInProjects: reach.map(project => project.projectId) }),
          ...(reach?.some(project => project.environments) && {
            onlyInEnvironments: Object.fromEntries(
              reach.flatMap(project => (project.environments ? [[project.projectId, project.environments]] : [])),
            ),
          }),
        },
      });
    }

    return {
      totalRevoked,
      credentialShares: credRes.count,
      folderShares: folderRes.count,
      scopeShares: scopeRes.count,
    };
  }

  async listShareRecipients(params: {
    tenantId: string;
    actorId: string;
    query?: string;
    limit?: number;
  }) {
    const cleanQuery = String(params.query || '').trim();
    const limit = Math.min(250, Math.max(10, Number(params.limit) || 150));

    // The directory is the own organization. Somebody outside of it is only found by their complete
    // address, which is what sharing with them needs anyway. Deactivated members cannot be shared with.
    const contains = { contains: cleanQuery, mode: 'insensitive' as const };
    const whereClause: Prisma.UserWhereInput = {
      id: { not: params.actorId },
      OR: [
        {
          scimActive: true,
          memberships: { some: { tenantId: params.tenantId, suspendedAt: null } },
          ...(cleanQuery
            ? { OR: [{ email: contains }, { displayName: contains }, { jobTitle: contains }, { department: contains }] }
            : {}),
        },
        ...(cleanQuery.includes('@') ? [{ email: cleanQuery.toLowerCase() }] : []),
      ],
    };

    const users = await prisma.user.findMany({
      where: whereClause,
      take: limit,
      orderBy: [{ email: 'asc' }],
      select: {
        id: true,
        email: true,
        displayName: true,
        jobTitle: true,
        department: true,
        avatarIcon: true,
        memberships: {
          where: { tenantId: params.tenantId },
          take: 1,
          select: {
            role: true,
            customRole: { select: { name: true } },
          },
        },
      },
    });

    const formatted = users.map(u => {
      const m = u.memberships[0];
      return {
        id: u.id,
        email: u.email,
        displayName: m ? u.displayName : null,
        jobTitle: m ? u.jobTitle : null,
        department: m ? u.department : null,
        avatarIcon: m ? u.avatarIcon : null,
        inOrganization: Boolean(m),
        orgRole: m ? m.customRole?.name || m.role : null,
      };
    });

    // Sort active organization members first, then external platform users
    formatted.sort((a, b) => {
      if (a.inOrganization !== b.inOrganization) return a.inOrganization ? -1 : 1;
      return a.email.localeCompare(b.email);
    });

    await safeLogAuditEvent({
      tenantId: params.tenantId,
      actorId: params.actorId,
      actorType: 'USER',
      action: 'SHARE_RECIPIENTS_QUERY',
      resourceType: 'USER_DIRECTORY',
      resourceId: params.tenantId,
      metadata: {
        query: cleanQuery || null,
        resultCount: formatted.length,
      },
    });

    return formatted;
  }
}

export const shareService = new ShareService();
