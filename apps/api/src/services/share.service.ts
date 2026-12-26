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
import prisma from '../lib/prisma';
import { encryptionService } from './encryption';
import { decodeSecretPayload, encodeSecretPayload } from './secret-service';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';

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
    const emailLower = params.targetEmail.toLowerCase().trim();
    const targetUser = await prisma.user.findUnique({
      where: { email: emailLower },
      select: { id: true, email: true },
    });

    if (!targetUser) {
      throw new Error('Target user not found');
    }

    if (targetUser.id === params.sharedByUserId) {
      throw new Error('Cannot share a credential with yourself');
    }

    const secret = await prisma.secret.findFirst({
      where: {
        id: params.secretId,
        tenantId: params.tenantId,
        ...(params.projectId ? { projectId: params.projectId } : {}),
        isDeleted: false,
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

  async listGrantedShares(tenantId: string, projectId?: string) {
    return prisma.credentialShare.findMany({
      where: {
        tenantId,
        ...(projectId ? { projectId } : {}),
        secret: { isDeleted: false },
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
  }

  async updateShare(
    tenantId: string,
    shareId: string,
    actorId: string,
    updates: { permission?: 'READ' | 'WRITE'; expiresAt?: Date; note?: string | null },
  ) {
    const existing = await prisma.credentialShare.findFirst({
      where: { id: shareId, tenantId },
      include: {
        secret: { select: { id: true, name: true, environment: true, folderPath: true, isDeleted: true } },
        sharedWithUser: { select: { id: true, email: true } },
      },
    });
    if (!existing || existing.secret.isDeleted) {
      throw new Error('Share not found');
    }
    if (existing.revokedAt) {
      throw new Error('Cannot update a revoked share');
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

  async revokeShare(tenantId: string, shareId: string, actorId: string) {
    const existing = await prisma.credentialShare.findFirst({
      where: { id: shareId, tenantId },
      include: {
        secret: { select: { id: true, name: true, environment: true, folderPath: true } },
        sharedWithUser: { select: { email: true } },
      },
    });
    if (!existing) {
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

  async listReceivedShares(userId: string) {
    const now = new Date();
    const shares = await prisma.credentialShare.findMany({
      where: {
        sharedWithUserId: userId,
        revokedAt: null,
        expiresAt: { gt: now },
        secret: { isDeleted: false },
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

  async accessReceivedShareValue(userId: string, shareId: string) {
    const now = new Date();
    const share = await prisma.credentialShare.findFirst({
      where: {
        id: shareId,
        sharedWithUserId: userId,
      },
      include: {
        secret: true,
        tenant: { select: { id: true, name: true } },
        project: { select: { id: true, name: true } },
      },
    });

    if (!share || share.secret.isDeleted) {
      throw new Error('Shared credential not found');
    }
    if (share.revokedAt) {
      throw new Error('This share has been revoked');
    }
    if (share.expiresAt <= now) {
      throw new Error('This share has expired');
    }

    const { decryptedData, keyValid } = encryptionService.decrypt(
      share.secret.encryptedData,
      share.secret.encryptedDek,
      share.secret.iv,
      share.secret.authTag,
      share.secret.dekIv,
      share.secret.dekAuthTag,
    );

    if (!keyValid) {
      throw new Error('Decryption failed');
    }

    await prisma.credentialShare.update({
      where: { id: share.id },
      data: { lastAccessedAt: now },
    });

    await safeLogAuditEvent({
      tenantId: share.tenantId,
      projectId: share.projectId,
      actorId: userId,
      actorType: 'USER',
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
  ) {
    const now = new Date();
    const share = await prisma.credentialShare.findFirst({
      where: {
        id: shareId,
        sharedWithUserId: userId,
      },
      include: { secret: true },
    });

    if (!share || share.secret.isDeleted) {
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

    const serialized = encodeSecretPayload(input.value, input.payload);
    const encrypted = encryptionService.encrypt(serialized);

    const updated = await prisma.secret.update({
      where: { id: share.secret.id },
      data: {
        encryptedData: encrypted.encryptedData,
        encryptedDek: encrypted.encryptedDek,
        algorithm: encrypted.algorithm,
        iv: encrypted.iv,
        authTag: encrypted.authTag,
        dekIv: encrypted.dekIv,
        dekAuthTag: encrypted.dekAuthTag,
        version: { increment: 1 },
      },
      select: { id: true, name: true, credentialType: true, version: true, updatedAt: true },
    });

    await prisma.secretVersion.upsert({
      where: { secretId_version: { secretId: updated.id, version: updated.version } },
      create: {
        secretId: updated.id,
        version: updated.version,
        credentialType: updated.credentialType,
        encryptedData: encrypted.encryptedData,
        encryptedDek: encrypted.encryptedDek,
        algorithm: encrypted.algorithm,
        iv: encrypted.iv,
        authTag: encrypted.authTag,
        dekIv: encrypted.dekIv,
        dekAuthTag: encrypted.dekAuthTag,
        createdByUserId: userId,
        changeNote: 'Updated via micro-share',
      },
      update: {},
    });

    await safeLogAuditEvent({
      tenantId: share.tenantId,
      projectId: share.projectId,
      actorId: userId,
      actorType: 'USER',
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
    const emailLower = params.targetEmail.toLowerCase().trim();
    const targetUser = await prisma.user.findUnique({
      where: { email: emailLower },
      select: { id: true, email: true },
    });
    if (!targetUser) throw new Error('Target user not found');
    if (targetUser.id === params.sharedByUserId) throw new Error('Cannot share a folder with yourself');

    const project = await prisma.project.findFirst({
      where: { id: params.projectId, tenantId: params.tenantId },
      select: { id: true, name: true },
    });
    if (!project) throw new Error('Project not found');

    const normalizedFolder = params.folderPath.replace(/^\/+|\/+$/g, '').replace(/\/+/g, '/');

    const share = await prisma.folderShare.upsert({
      where: {
        tenantId_projectId_environment_folderPath_sharedWithUserId: {
          tenantId: params.tenantId,
          projectId: project.id,
          environment: params.environment,
          folderPath: normalizedFolder,
          sharedWithUserId: targetUser.id,
        },
      },
      create: {
        tenantId: params.tenantId,
        projectId: project.id,
        environment: params.environment,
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
        environment: params.environment,
        folderPath: normalizedFolder,
        sharedWithEmail: targetUser.email,
        permission: params.permission,
        expiresAt: params.expiresAt.toISOString(),
      },
    });

    return share;
  }

  async listFolderSharesForOrg(tenantId: string, projectId?: string) {
    return prisma.folderShare.findMany({
      where: { tenantId, ...(projectId ? { projectId } : {}) },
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
  }

  async revokeFolderShare(tenantId: string, folderShareId: string, actorId: string) {
    const existing = await prisma.folderShare.findFirst({
      where: { id: folderShareId, tenantId },
      include: { sharedWithUser: { select: { email: true } } },
    });
    if (!existing) throw new Error('Folder share not found');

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

  async listReceivedFolderShares(userId: string) {
    const now = new Date();
    const shares = await prisma.folderShare.findMany({
      where: {
        sharedWithUserId: userId,
        revokedAt: null,
        expiresAt: { gt: now },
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
      const secrets = await prisma.secret.findMany({
        where: {
          tenantId: fs.tenantId,
          projectId: fs.projectId,
          environment: fs.environment,
          isDeleted: false,
          OR: [
            { folderPath: fs.folderPath },
            { folderPath: { startsWith: `${fs.folderPath}/` } },
          ],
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
        credentials: secrets,
      });
    }
    return results;
  }

  async accessFolderShareSecretValue(userId: string, folderShareId: string, secretId: string) {
    const now = new Date();
    const fs = await prisma.folderShare.findFirst({
      where: { id: folderShareId, sharedWithUserId: userId },
    });
    if (!fs) throw new Error('Folder share not found');
    if (fs.revokedAt) throw new Error('This folder share has been revoked');
    if (fs.expiresAt <= now) throw new Error('This folder share has expired');

    const secret = await prisma.secret.findFirst({
      where: {
        id: secretId,
        tenantId: fs.tenantId,
        projectId: fs.projectId,
        environment: fs.environment,
        isDeleted: false,
        OR: [
          { folderPath: fs.folderPath },
          { folderPath: { startsWith: `${fs.folderPath}/` } },
        ],
      },
    });
    if (!secret) throw new Error('Credential not found in shared folder');

    const { decryptedData, keyValid } = encryptionService.decrypt(
      secret.encryptedData,
      secret.encryptedDek,
      secret.iv,
      secret.authTag,
      secret.dekIv,
      secret.dekAuthTag,
    );
    if (!keyValid) throw new Error('Decryption failed');

    await safeLogAuditEvent({
      tenantId: fs.tenantId,
      projectId: fs.projectId,
      actorId: userId,
      actorType: 'USER',
      action: 'FOLDER_SHARE_ACCESS',
      resourceType: 'FOLDER_SHARE',
      resourceId: fs.id,
      metadata: {
        secretId: secret.id,
        secretName: secret.name,
        folderPath: secret.folderPath,
        environment: secret.environment,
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
    const secret = await prisma.secret.findFirst({
      where: {
        id: params.secretId,
        tenantId: params.tenantId,
        ...(params.projectId ? { projectId: params.projectId } : {}),
        isDeleted: false,
      },
      select: { id: true, name: true, environment: true, folderPath: true, tenantId: true, projectId: true },
    });
    if (!secret) throw new Error('Credential not found');

    const maxHours = systemSettingsService.getNumber('MAX_EXTERNAL_SHARE_HOURS', 168);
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

  async listGrantedExternalLinks(tenantId: string, projectId?: string) {
    const rows = await prisma.externalShareLink.findMany({
      where: {
        tenantId,
        ...(projectId ? { projectId } : {}),
        secret: { isDeleted: false },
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

    return rows.map(r => ({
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

  async revokeExternalShareLink(tenantId: string, linkId: string, actorId: string) {
    const existing = await prisma.externalShareLink.findFirst({
      where: { id: linkId, tenantId },
    });
    if (!existing) throw new Error('External share link not found');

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
        secret: { select: { name: true, credentialType: true, environment: true, isDeleted: true } },
      },
    });
    if (!link || link.secret.isDeleted) throw new Error('Share link not found');
    if (link.revokedAt) throw new Error('This share link has been revoked');
    if (link.expiresAt <= new Date()) throw new Error('This share link has expired');
    if (link.viewCount >= link.maxViews) throw new Error('This one-time share link has already been burned');

    return {
      credentialName: link.secret.name,
      credentialType: link.secret.credentialType,
      environment: link.secret.environment,
      requiresPin: !!link.pinHash,
      remainingViews: link.maxViews - link.viewCount,
      maxViews: link.maxViews,
      expiresAt: link.expiresAt,
      note: link.note,
    };
  }

  async revealExternalShareLink(rawToken: string, pin?: string) {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const now = new Date();
    const link = await prisma.externalShareLink.findUnique({
      where: { tokenHash },
      include: { secret: true },
    });
    if (!link || link.secret.isDeleted) throw new Error('Share link not found');
    if (link.revokedAt) throw new Error('This share link has been revoked');
    if (link.expiresAt <= now) throw new Error('This share link has expired');
    if (link.viewCount >= link.maxViews) throw new Error('This one-time share link has already been burned');

    if (link.pinHash) {
      if (!pin || !(await bcrypt.compare(pin, link.pinHash))) {
        throw new Error('Invalid PIN code');
      }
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
      link.secret.encryptedData,
      link.secret.encryptedDek,
      link.secret.iv,
      link.secret.authTag,
      link.secret.dekIv,
      link.secret.dekAuthTag,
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
      remainingViews: Math.max(0, link.maxViews - (link.viewCount + 1)),
      expiresAt: link.expiresAt,
      value: decoded.value,
      payload: decoded.payload,
    };
  }
}

export const shareService = new ShareService();
