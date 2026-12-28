/**
 * Secret Service — Core Credentials & Envelope Encryption Management
 *
 * Rules:
 * 1. Plaintext secrets & structured credential payloads exist ONLY in RAM during encrypt/decrypt
 * 2. NEVER log or persist decrypted values
 * 3. Every DB query enforces Organization (tenantId) + Project isolation
 * 4. Audit logs NEVER contain secret values — only operational metadata
 * 5. Soft-deleted secrets are renamed to free the unique namespace for reuse
 */

import prisma from '../lib/prisma';
import { encryptionService } from './encryption';
import { logAuditEvent } from './audit.service';

export interface CreateCredentialInput {
  name: string;
  value?: string;
  payload?: Record<string, unknown>;
  credentialType?: string;
  folderPath?: string;
  description?: string;
  metadata?: Record<string, any>;
  ownerId?: string;
  projectId?: string;
}

export interface UpdateCredentialInput {
  value?: string;
  payload?: Record<string, unknown>;
  credentialType?: string;
  environment?: string;
  folderPath?: string;
  description?: string;
  changeNote?: string;
  metadata?: Record<string, any>;
}

const STRUCTURED_PREFIX = '__INFRA_VAULT_JSON__:';

export function encodeSecretPayload(value?: string, payload?: Record<string, unknown>): string {
  if (payload && Object.keys(payload).length > 0) {
    return `${STRUCTURED_PREFIX}${JSON.stringify({ value: value ?? '', payload })}`;
  }
  return value ?? '';
}

export function decodeSecretPayload(decrypted: string): {
  value: string;
  payload: Record<string, unknown> | null;
} {
  if (decrypted.startsWith(STRUCTURED_PREFIX)) {
    try {
      const parsed = JSON.parse(decrypted.slice(STRUCTURED_PREFIX.length)) as {
        value?: string;
        payload?: Record<string, unknown>;
      };
      const payload = parsed.payload && typeof parsed.payload === 'object' ? parsed.payload : null;
      const fallbackValue =
        parsed.value ||
        (payload
          ? String(
              payload.password ??
                payload.secretAccessKey ??
                payload.apiKey ??
                payload.token ??
                payload.privateKey ??
                payload.uri ??
                JSON.stringify(payload),
            )
          : '');
      return { value: fallbackValue, payload };
    } catch {
      return { value: decrypted, payload: null };
    }
  }
  return { value: decrypted, payload: null };
}

export class SecretService {
  /**
   * Resolve a projectId for an organization. If omitted (legacy tenant-only callers),
   * finds or creates the organization's default project so unique scoping always holds.
   */
  async resolveProjectId(tenantId: string, projectId?: string): Promise<string> {
    if (projectId) {
      const found = await prisma.project.findFirst({
        where: { id: projectId, tenantId, isDeleted: false },
        select: { id: true },
      });
      if (found) return found.id;
    }

    const existingDefault = await prisma.project.findFirst({
      where: { tenantId, isDeleted: false },
      orderBy: { createdAt: 'asc' },
      select: { id: true },
    });
    if (existingDefault) return existingDefault.id;

    const created = await prisma.project.create({
      data: {
        name: 'Project A',
        slug: 'project-a',
        description: 'Default project',
        environmentDefaults: ['development', 'quality', 'staging', 'production'],
        tenantId,
      },
      select: { id: true },
    });
    return created.id;
  }

  // ─── Version Snapshot Helper ──────────────────────────────────────────────

  private async getNextVersionNumber(secretId: string, currentSecretVersion: number): Promise<number> {
    const agg = await prisma.secretVersion.aggregate({
      where: { secretId },
      _max: { version: true },
    });
    const maxVersion = Math.max(currentSecretVersion || 1, agg._max.version ?? 0);
    return maxVersion + 1;
  }

  private async ensureVersionSnapshot(params: {
    secretId: string;
    version: number;
    credentialType: string;
    encryptedData: string;
    encryptedDek: string;
    algorithm: string;
    iv: string;
    authTag: string;
    dekIv: string;
    dekAuthTag: string;
    createdByUserId?: string;
    changeNote?: string;
    isActive?: boolean;
  }) {
    if (params.isActive) {
      await prisma.secretVersion.updateMany({
        where: { secretId: params.secretId, NOT: { version: params.version } },
        data: { isActive: false },
      });
    }

    await prisma.secretVersion.upsert({
      where: { secretId_version: { secretId: params.secretId, version: params.version } },
      create: {
        secretId: params.secretId,
        version: params.version,
        isActive: params.isActive ?? false,
        credentialType: params.credentialType,
        encryptedData: params.encryptedData,
        encryptedDek: params.encryptedDek,
        algorithm: params.algorithm,
        iv: params.iv,
        authTag: params.authTag,
        dekIv: params.dekIv,
        dekAuthTag: params.dekAuthTag,
        createdByUserId: params.createdByUserId,
        changeNote: params.changeNote,
      },
      update: params.isActive !== undefined ? { isActive: params.isActive } : {},
    });
  }

  private async recordVersionSnapshot(params: {
    secretId: string;
    version: number;
    credentialType: string;
    encryptedData: string;
    encryptedDek: string;
    algorithm: string;
    iv: string;
    authTag: string;
    dekIv: string;
    dekAuthTag: string;
    createdByUserId?: string;
    changeNote?: string;
    isActive?: boolean;
  }) {
    if (params.isActive) {
      await prisma.secretVersion.updateMany({
        where: { secretId: params.secretId },
        data: { isActive: false },
      });
    }

    await prisma.secretVersion.upsert({
      where: { secretId_version: { secretId: params.secretId, version: params.version } },
      create: {
        secretId: params.secretId,
        version: params.version,
        isActive: params.isActive ?? false,
        credentialType: params.credentialType,
        encryptedData: params.encryptedData,
        encryptedDek: params.encryptedDek,
        algorithm: params.algorithm,
        iv: params.iv,
        authTag: params.authTag,
        dekIv: params.dekIv,
        dekAuthTag: params.dekAuthTag,
        createdByUserId: params.createdByUserId,
        changeNote: params.changeNote,
      },
      update: {
        isActive: params.isActive ?? false,
        credentialType: params.credentialType,
        encryptedData: params.encryptedData,
        encryptedDek: params.encryptedDek,
        algorithm: params.algorithm,
        iv: params.iv,
        authTag: params.authTag,
        dekIv: params.dekIv,
        dekAuthTag: params.dekAuthTag,
        createdByUserId: params.createdByUserId,
        changeNote: params.changeNote,
      },
    });
  }

  // ─── Create ────────────────────────────────────────────────────────────────

  async createSecret(
    tenantId: string,
    environment: string,
    data: CreateCredentialInput,
  ) {
    const resolvedProjectId = await this.resolveProjectId(tenantId, data.projectId);
    const normalizedFolder = (data.folderPath || '').replace(/^\/+|\/+$/g, '').replace(/\/+/g, '/');
    const serialized = encodeSecretPayload(data.value, data.payload);
    const encrypted = encryptionService.encrypt(serialized);

    const created = await prisma.secret.create({
      data: {
        tenantId,
        projectId: resolvedProjectId,
        environment,
        folderPath: normalizedFolder,
        credentialType: data.credentialType || 'ENV_VAR',
        description: data.description,
        name: data.name,
        encryptedData: encrypted.encryptedData,
        encryptedDek: encrypted.encryptedDek,
        algorithm: encrypted.algorithm,
        iv: encrypted.iv,
        authTag: encrypted.authTag,
        dekIv: encrypted.dekIv,
        dekAuthTag: encrypted.dekAuthTag,
        metadata: data.metadata || {},
        ownerId: data.ownerId,
      },
    });

    await this.recordVersionSnapshot({
      secretId: created.id,
      version: created.version,
      credentialType: created.credentialType,
      encryptedData: created.encryptedData,
      encryptedDek: created.encryptedDek,
      algorithm: created.algorithm,
      iv: created.iv,
      authTag: created.authTag,
      dekIv: created.dekIv,
      dekAuthTag: created.dekAuthTag,
      createdByUserId: data.ownerId,
      changeNote: 'Initial creation',
      isActive: true,
    });

    return created;
  }

  // ─── Read (Metadata Only) ─────────────────────────────────────────────────

  async getSecret(
    tenantId: string,
    environment: string,
    name: string,
    projectId?: string,
    folderPath?: string,
  ) {
    const normalizedFolder = folderPath !== undefined
      ? folderPath.replace(/^\/+|\/+$/g, '').replace(/\/+/g, '/')
      : undefined;

    const secret = await prisma.secret.findFirst({
      where: {
        tenantId,
        environment,
        name,
        isDeleted: false,
        ...(projectId ? { projectId } : {}),
        ...(normalizedFolder !== undefined ? { folderPath: normalizedFolder } : {}),
      },
      orderBy: { createdAt: 'asc' },
      select: {
        id: true,
        name: true,
        credentialType: true,
        folderPath: true,
        description: true,
        projectId: true,
        encryptedData: true,
        encryptedDek: true,
        algorithm: true,
        iv: true,
        authTag: true,
        dekIv: true,
        dekAuthTag: true,
        version: true,
        environment: true,
        createdAt: true,
        updatedAt: true,
        metadata: true,
        isDeleted: true,
        deletedAt: true,
      },
    });

    if (!secret) throw new Error('Secret not found');
    return secret;
  }

  async getSecretById(tenantId: string, secretId: string, projectId?: string) {
    const secret = await prisma.secret.findFirst({
      where: {
        id: secretId,
        tenantId,
        isDeleted: false,
        ...(projectId ? { projectId } : {}),
      },
      select: {
        id: true,
        name: true,
        credentialType: true,
        folderPath: true,
        description: true,
        projectId: true,
        encryptedData: true,
        encryptedDek: true,
        algorithm: true,
        iv: true,
        authTag: true,
        dekIv: true,
        dekAuthTag: true,
        version: true,
        environment: true,
        createdAt: true,
        updatedAt: true,
        metadata: true,
        isDeleted: true,
        deletedAt: true,
      },
    });

    if (!secret) throw new Error('Secret not found');
    return secret;
  }

  /**
   * List secrets — metadata only, with active share counts (never returns encrypted data).
   */
  async getSecrets(
    tenantId: string,
    environment?: string,
    selectFields?: string[],
    projectId?: string,
    folderPath?: string,
  ) {
    const now = new Date();
    const normalizedFolder = folderPath !== undefined
      ? folderPath.replace(/^\/+|\/+$/g, '').replace(/\/+/g, '/')
      : undefined;

    if (selectFields) {
      const customSelect = selectFields.reduce((acc, f) => ({ ...acc, [f]: true }), {} as Record<string, boolean>);
      return prisma.secret.findMany({
        where: {
          tenantId,
          ...(environment ? { environment } : {}),
          ...(projectId ? { projectId } : {}),
          ...(normalizedFolder !== undefined ? { folderPath: normalizedFolder } : {}),
          isDeleted: false,
        },
        orderBy: [{ folderPath: 'asc' }, { name: 'asc' }],
        select: customSelect,
      });
    }

    const [rows, activeFolderShares, activeScopeShares] = await Promise.all([
      prisma.secret.findMany({
        where: {
          tenantId,
          ...(environment ? { environment } : {}),
          ...(projectId ? { projectId } : {}),
          ...(normalizedFolder !== undefined ? { folderPath: normalizedFolder } : {}),
          isDeleted: false,
        },
        orderBy: [{ folderPath: 'asc' }, { name: 'asc' }],
        select: {
          id: true,
          name: true,
          credentialType: true,
          folderPath: true,
          description: true,
          projectId: true,
          version: true,
          environment: true,
          metadata: true,
          createdAt: true,
          updatedAt: true,
          shares: {
            where: {
              revokedAt: null,
              expiresAt: { gt: now },
            },
            select: { id: true },
          },
        },
      }),
      prisma.folderShare.findMany({
        where: {
          tenantId,
          ...(projectId ? { projectId } : {}),
          ...(environment ? { environment } : {}),
          revokedAt: null,
          expiresAt: { gt: now },
        },
        select: { projectId: true, environment: true, folderPath: true },
      }),
      prisma.scopeShare.findMany({
        where: {
          tenantId,
          revokedAt: null,
          expiresAt: { gt: now },
        },
        select: { scopeLevel: true, projectId: true, environment: true },
      }),
    ]);

    return rows.map(row => {
      const folderCount = activeFolderShares.filter(
        fs =>
          fs.projectId === row.projectId &&
          fs.environment === row.environment &&
          (fs.folderPath === '' ||
            row.folderPath === fs.folderPath ||
            row.folderPath.startsWith(`${fs.folderPath}/`)),
      ).length;
      const scopeCount = activeScopeShares.filter(
        ss =>
          ss.scopeLevel === 'TENANT' ||
          (ss.scopeLevel === 'PROJECT' && ss.projectId === row.projectId) ||
          (ss.scopeLevel === 'ENVIRONMENT' &&
            ss.projectId === row.projectId &&
            ss.environment === row.environment),
      ).length;
      const sharedCount = row.shares.length + folderCount + scopeCount;

      return {
        id: row.id,
        name: row.name,
        credentialType: row.credentialType,
        folderPath: row.folderPath,
        description: row.description,
        projectId: row.projectId,
        version: row.version,
        environment: row.environment,
        metadata: row.metadata,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
        sharedCount,
        isShared: sharedCount > 0,
      };
    });
  }

  // ─── Decrypt (Memory-Only) ────────────────────────────────────────────────

  async getDecryptedSecret(
    tenantId: string,
    environment: string,
    name: string,
    projectId?: string,
    folderPath?: string,
  ): Promise<string> {
    const secret = await this.getSecret(tenantId, environment, name, projectId, folderPath);
    const { decryptedData, keyValid } = encryptionService.decrypt(
      secret.encryptedData,
      secret.encryptedDek,
      secret.iv,
      secret.authTag,
      secret.dekIv,
      secret.dekAuthTag,
    );

    if (!keyValid) {
      throw new Error('Decryption failed: invalid key or tampered data');
    }

    return decodeSecretPayload(decryptedData).value;
  }

  async getDecryptedSecretDetailById(tenantId: string, secretId: string, projectId?: string) {
    const secret = await this.getSecretById(tenantId, secretId, projectId);
    const { decryptedData, keyValid } = encryptionService.decrypt(
      secret.encryptedData,
      secret.encryptedDek,
      secret.iv,
      secret.authTag,
      secret.dekIv,
      secret.dekAuthTag,
    );

    if (!keyValid) {
      throw new Error('Decryption failed: invalid key or tampered data');
    }

    const decoded = decodeSecretPayload(decryptedData);
    return {
      id: secret.id,
      name: secret.name,
      credentialType: secret.credentialType,
      folderPath: secret.folderPath,
      description: secret.description,
      environment: secret.environment,
      version: secret.version,
      value: decoded.value,
      payload: decoded.payload,
      metadata: secret.metadata,
    };
  }

  // ─── Update & Rotate ──────────────────────────────────────────────────────

  async updateSecretById(
    tenantId: string,
    secretId: string,
    input: UpdateCredentialInput,
    projectId?: string,
    actorId?: string,
  ) {
    const existing = await this.getSecretById(tenantId, secretId, projectId);

    // Preserve currently active version snapshot if legacy row lacks one
    await this.ensureVersionSnapshot({
      secretId: existing.id,
      version: existing.version,
      credentialType: existing.credentialType,
      encryptedData: existing.encryptedData,
      encryptedDek: existing.encryptedDek,
      algorithm: existing.algorithm,
      iv: existing.iv,
      authTag: existing.authTag,
      dekIv: existing.dekIv,
      dekAuthTag: existing.dekAuthTag,
      changeNote: existing.version === 1 ? 'Initial creation' : 'Snapshot prior to update',
      isActive: false,
    });

    const nextVersion = await this.getNextVersionNumber(existing.id, existing.version);

    const updateData: Record<string, any> = {
      version: nextVersion,
    };

    if (input.credentialType !== undefined) updateData.credentialType = input.credentialType;
    if (input.environment !== undefined) {
      updateData.environment = input.environment.trim().toLowerCase();
    }
    if (input.folderPath !== undefined) {
      updateData.folderPath = input.folderPath.replace(/^\/+|\/+$/g, '').replace(/\/+/g, '/');
    }
    if (input.description !== undefined) updateData.description = input.description;
    if (input.metadata !== undefined) updateData.metadata = input.metadata;

    if (input.value !== undefined || input.payload !== undefined) {
      const serialized = encodeSecretPayload(input.value, input.payload);
      const encrypted = encryptionService.encrypt(serialized);
      updateData.encryptedData = encrypted.encryptedData;
      updateData.encryptedDek = encrypted.encryptedDek;
      updateData.algorithm = encrypted.algorithm;
      updateData.iv = encrypted.iv;
      updateData.authTag = encrypted.authTag;
      updateData.dekIv = encrypted.dekIv;
      updateData.dekAuthTag = encrypted.dekAuthTag;
    }

    const updated = await prisma.secret.update({
      where: { id: existing.id },
      data: updateData,
      select: {
        id: true,
        name: true,
        credentialType: true,
        folderPath: true,
        description: true,
        environment: true,
        version: true,
        encryptedData: true,
        encryptedDek: true,
        algorithm: true,
        iv: true,
        authTag: true,
        dekIv: true,
        dekAuthTag: true,
        updatedAt: true,
      },
    });

    await this.recordVersionSnapshot({
      secretId: updated.id,
      version: updated.version,
      credentialType: updated.credentialType,
      encryptedData: updated.encryptedData,
      encryptedDek: updated.encryptedDek,
      algorithm: updated.algorithm,
      iv: updated.iv,
      authTag: updated.authTag,
      dekIv: updated.dekIv,
      dekAuthTag: updated.dekAuthTag,
      createdByUserId: actorId,
      changeNote: input.changeNote?.trim() || 'Credential updated',
      isActive: true,
    });

    return {
      id: updated.id,
      name: updated.name,
      credentialType: updated.credentialType,
      folderPath: updated.folderPath,
      description: updated.description,
      environment: updated.environment,
      version: updated.version,
      updatedAt: updated.updatedAt,
    };
  }

  async rotateSecret(
    tenantId: string,
    environment: string,
    name: string,
    projectId?: string,
    folderPath?: string,
  ) {
    const secret = await this.getSecret(tenantId, environment, name, projectId, folderPath);
    await this.ensureVersionSnapshot({
      secretId: secret.id,
      version: secret.version,
      credentialType: secret.credentialType,
      encryptedData: secret.encryptedData,
      encryptedDek: secret.encryptedDek,
      algorithm: secret.algorithm,
      iv: secret.iv,
      authTag: secret.authTag,
      dekIv: secret.dekIv,
      dekAuthTag: secret.dekAuthTag,
      changeNote: 'Snapshot prior to DEK rotation',
      isActive: false,
    });

    const rotated = encryptionService.rotate(
      secret.encryptedData,
      secret.encryptedDek,
      secret.iv,
      secret.authTag,
      secret.dekIv,
      secret.dekAuthTag,
    );

    if (!rotated) {
      throw new Error('Rotation failed: could not decrypt existing secret');
    }

    const nextVersion = await this.getNextVersionNumber(secret.id, secret.version);

    const next = await prisma.secret.update({
      where: { id: secret.id },
      data: {
        encryptedData: rotated.encryptedData,
        encryptedDek: rotated.encryptedDek,
        algorithm: rotated.algorithm,
        iv: rotated.iv,
        authTag: rotated.authTag,
        dekIv: rotated.dekIv,
        dekAuthTag: rotated.dekAuthTag,
        version: nextVersion,
      },
    });

    await this.recordVersionSnapshot({
      secretId: next.id,
      version: next.version,
      credentialType: next.credentialType,
      encryptedData: next.encryptedData,
      encryptedDek: next.encryptedDek,
      algorithm: next.algorithm,
      iv: next.iv,
      authTag: next.authTag,
      dekIv: next.dekIv,
      dekAuthTag: next.dekAuthTag,
      changeNote: 'Key rotation (fresh DEK)',
      isActive: true,
    });

    return {
      success: true,
      rotatedAt: new Date().toISOString(),
      version: next.version,
    };
  }

  async rotateSecretWithValue(
    tenantId: string,
    environment: string,
    name: string,
    newValue: string,
    projectId?: string,
    folderPath?: string,
    newPayload?: Record<string, unknown>,
  ) {
    const secret = await this.getSecret(tenantId, environment, name, projectId, folderPath);
    await this.ensureVersionSnapshot({
      secretId: secret.id,
      version: secret.version,
      credentialType: secret.credentialType,
      encryptedData: secret.encryptedData,
      encryptedDek: secret.encryptedDek,
      algorithm: secret.algorithm,
      iv: secret.iv,
      authTag: secret.authTag,
      dekIv: secret.dekIv,
      dekAuthTag: secret.dekAuthTag,
      changeNote: 'Snapshot prior to value rotation',
      isActive: false,
    });

    const serialized = encodeSecretPayload(newValue, newPayload);
    const encrypted = encryptionService.encrypt(serialized);
    const nextVersion = await this.getNextVersionNumber(secret.id, secret.version);

    const next = await prisma.secret.update({
      where: { id: secret.id },
      data: {
        encryptedData: encrypted.encryptedData,
        encryptedDek: encrypted.encryptedDek,
        algorithm: encrypted.algorithm,
        iv: encrypted.iv,
        authTag: encrypted.authTag,
        dekIv: encrypted.dekIv,
        dekAuthTag: encrypted.dekAuthTag,
        version: nextVersion,
      },
    });

    await this.recordVersionSnapshot({
      secretId: next.id,
      version: next.version,
      credentialType: next.credentialType,
      encryptedData: next.encryptedData,
      encryptedDek: next.encryptedDek,
      algorithm: next.algorithm,
      iv: next.iv,
      authTag: next.authTag,
      dekIv: next.dekIv,
      dekAuthTag: next.dekAuthTag,
      changeNote: 'Value rotated',
      isActive: true,
    });

    return {
      success: true,
      rotatedAt: new Date().toISOString(),
      version: next.version,
    };
  }

  // ─── Version History, Activation/Rollback, Diff & References ──────────────

  async listSecretVersions(tenantId: string, secretId: string, projectId?: string) {
    const secret = await this.getSecretById(tenantId, secretId, projectId);
    await this.ensureVersionSnapshot({
      secretId: secret.id,
      version: secret.version,
      credentialType: secret.credentialType,
      encryptedData: secret.encryptedData,
      encryptedDek: secret.encryptedDek,
      algorithm: secret.algorithm,
      iv: secret.iv,
      authTag: secret.authTag,
      dekIv: secret.dekIv,
      dekAuthTag: secret.dekAuthTag,
      changeNote: secret.version === 1 ? 'Initial creation' : 'Current version',
      isActive: true,
    });

    const versions = await prisma.secretVersion.findMany({
      where: { secretId: secret.id },
      orderBy: { version: 'desc' },
      select: {
        id: true,
        version: true,
        isActive: true,
        credentialType: true,
        createdByUserId: true,
        changeNote: true,
        createdAt: true,
      },
    });

    const userIds = Array.from(
      new Set(versions.map(v => v.createdByUserId).filter((v): v is string => !!v)),
    );
    const users = userIds.length
      ? await prisma.user.findMany({ where: { id: { in: userIds } }, select: { id: true, email: true } })
      : [];
    const userMap = new Map(users.map(u => [u.id, u.email]));

    return versions.map(v => ({
      ...v,
      isActive: v.version === secret.version,
      createdByEmail: v.createdByUserId ? userMap.get(v.createdByUserId) || null : null,
    }));
  }

  async getDecryptedSecretVersion(
    tenantId: string,
    secretId: string,
    targetVersion: number,
    projectId?: string,
  ) {
    const secret = await this.getSecretById(tenantId, secretId, projectId);
    await this.ensureVersionSnapshot({
      secretId: secret.id,
      version: secret.version,
      credentialType: secret.credentialType,
      encryptedData: secret.encryptedData,
      encryptedDek: secret.encryptedDek,
      algorithm: secret.algorithm,
      iv: secret.iv,
      authTag: secret.authTag,
      dekIv: secret.dekIv,
      dekAuthTag: secret.dekAuthTag,
      changeNote: secret.version === 1 ? 'Initial creation' : 'Current version',
      isActive: true,
    });

    const target = await prisma.secretVersion.findUnique({
      where: { secretId_version: { secretId: secret.id, version: targetVersion } },
    });
    if (!target) {
      throw new Error('Target version not found');
    }

    const { decryptedData, keyValid } = encryptionService.decrypt(
      target.encryptedData,
      target.encryptedDek,
      target.iv,
      target.authTag,
      target.dekIv,
      target.dekAuthTag,
    );
    if (!keyValid) {
      throw new Error('Could not decrypt target version');
    }

    const decoded = decodeSecretPayload(decryptedData);
    return {
      id: secret.id,
      name: secret.name,
      credentialType: target.credentialType,
      environment: secret.environment,
      folderPath: secret.folderPath,
      version: target.version,
      isActive: target.version === secret.version,
      changeNote: target.changeNote,
      value: decoded.value,
      payload: decoded.payload,
      createdAt: target.createdAt,
    };
  }

  async activateSecretVersion(
    tenantId: string,
    secretId: string,
    targetVersion: number,
    projectId?: string,
    actorId?: string,
  ) {
    const secret = await this.getSecretById(tenantId, secretId, projectId);
    await this.ensureVersionSnapshot({
      secretId: secret.id,
      version: secret.version,
      credentialType: secret.credentialType,
      encryptedData: secret.encryptedData,
      encryptedDek: secret.encryptedDek,
      algorithm: secret.algorithm,
      iv: secret.iv,
      authTag: secret.authTag,
      dekIv: secret.dekIv,
      dekAuthTag: secret.dekAuthTag,
      changeNote: secret.version === 1 ? 'Initial creation' : 'Snapshot',
      isActive: true,
    });

    const target = await prisma.secretVersion.findUnique({
      where: { secretId_version: { secretId: secret.id, version: targetVersion } },
    });
    if (!target) {
      throw new Error('Target version not found');
    }

    const { decryptedData, keyValid } = encryptionService.decrypt(
      target.encryptedData,
      target.encryptedDek,
      target.iv,
      target.authTag,
      target.dekIv,
      target.dekAuthTag,
    );
    if (!keyValid) {
      throw new Error('Could not decrypt target version');
    }

    const previousVersion = secret.version;
    const reEncrypted = encryptionService.encrypt(decryptedData);

    const updated = await prisma.secret.update({
      where: { id: secret.id },
      data: {
        credentialType: target.credentialType,
        encryptedData: reEncrypted.encryptedData,
        encryptedDek: reEncrypted.encryptedDek,
        algorithm: reEncrypted.algorithm,
        iv: reEncrypted.iv,
        authTag: reEncrypted.authTag,
        dekIv: reEncrypted.dekIv,
        dekAuthTag: reEncrypted.dekAuthTag,
        version: targetVersion,
      },
      select: {
        id: true,
        name: true,
        credentialType: true,
        environment: true,
        folderPath: true,
        version: true,
        updatedAt: true,
      },
    });

    await prisma.secretVersion.updateMany({
      where: { secretId: secret.id, NOT: { version: targetVersion } },
      data: { isActive: false },
    });
    await prisma.secretVersion.update({
      where: { secretId_version: { secretId: secret.id, version: targetVersion } },
      data: { isActive: true },
    });

    return {
      ...updated,
      activatedVersion: targetVersion,
      previousVersion,
      activatedByUserId: actorId,
    };
  }

  async rollbackSecretVersion(
    tenantId: string,
    secretId: string,
    targetVersion: number,
    projectId?: string,
    actorId?: string,
  ) {
    return this.activateSecretVersion(tenantId, secretId, targetVersion, projectId, actorId);
  }

  async getDiffMatrix(tenantId: string, projectId: string, requestedEnvs?: string[]) {
    const project = await prisma.project.findFirst({
      where: { id: projectId, tenantId },
      select: { environmentDefaults: true },
    });

    const secrets = await prisma.secret.findMany({
      where: { tenantId, projectId, isDeleted: false },
      select: {
        id: true,
        name: true,
        folderPath: true,
        credentialType: true,
        environment: true,
        version: true,
        updatedAt: true,
      },
      orderBy: [{ folderPath: 'asc' }, { name: 'asc' }],
    });

    const envSet = new Set<string>(
      requestedEnvs && requestedEnvs.length > 0
        ? requestedEnvs
        : project?.environmentDefaults || ['development', 'quality', 'staging', 'production'],
    );
    for (const s of secrets) envSet.add(s.environment);
    const environments = Array.from(envSet);

    const rowMap = new Map<
      string,
      {
        name: string;
        folderPath: string;
        credentialType: string;
        cells: Record<string, { id: string; version: number; updatedAt: Date } | null>;
      }
    >();

    for (const s of secrets) {
      const key = `${s.folderPath}::${s.name}`;
      if (!rowMap.has(key)) {
        const emptyCells: Record<string, { id: string; version: number; updatedAt: Date } | null> = {};
        for (const e of environments) emptyCells[e] = null;
        rowMap.set(key, {
          name: s.name,
          folderPath: s.folderPath,
          credentialType: s.credentialType,
          cells: emptyCells,
        });
      }
      rowMap.get(key)!.cells[s.environment] = {
        id: s.id,
        version: s.version,
        updatedAt: s.updatedAt,
      };
    }

    return {
      environments,
      rows: Array.from(rowMap.values()),
    };
  }

  /**
   * Resolve `${KEY}` variable references inside the same project & environment
   * with cycle detection.
   */
  async resolveReferences(
    tenantId: string,
    projectId: string,
    environment: string,
    rawValue: string,
    visited: Set<string> = new Set(),
  ): Promise<string> {
    const matches = Array.from(rawValue.matchAll(/\$\{([A-Za-z0-9._:-]+)\}/g));
    if (matches.length === 0) return rawValue;

    let resolved = rawValue;
    for (const m of matches) {
      const refName = m[1];
      if (visited.has(refName)) continue;
      visited.add(refName);
      try {
        const val = await this.getDecryptedSecret(tenantId, environment, refName, projectId);
        const nested = await this.resolveReferences(tenantId, projectId, environment, val, visited);
        resolved = resolved.split(m[0]).join(nested);
      } catch {
        // Leave unresolved placeholder untouched if referenced key doesn't exist
      }
    }
    return resolved;
  }

  // ─── Delete ───────────────────────────────────────────────────────────────

  async softDeleteSecret(
    tenantId: string,
    environment: string,
    name: string,
    projectId?: string,
    folderPath?: string,
    deletedById?: string,
  ) {
    const secret = await this.getSecret(tenantId, environment, name, projectId, folderPath);
    const tombstoneName = `${name}__deleted_${Date.now()}`;

    return prisma.secret.update({
      where: { id: secret.id },
      data: {
        name: tombstoneName,
        isDeleted: true,
        deletedAt: new Date(),
        ...(deletedById ? { deletedById } : {}),
        version: { increment: 1 },
      },
    });
  }

  async softDeleteSecretById(tenantId: string, secretId: string, projectId?: string, deletedById?: string) {
    const secret = await this.getSecretById(tenantId, secretId, projectId);
    const tombstoneName = `${secret.name}__deleted_${Date.now()}`;

    return prisma.secret.update({
      where: { id: secret.id },
      data: {
        name: tombstoneName,
        isDeleted: true,
        deletedAt: new Date(),
        ...(deletedById ? { deletedById } : {}),
        version: { increment: 1 },
      },
    });
  }

  async listDeletedSecrets(tenantId: string, projectId: string) {
    const rows = await prisma.secret.findMany({
      where: {
        tenantId,
        projectId,
        isDeleted: true,
      },
      orderBy: [{ deletedAt: 'desc' }, { updatedAt: 'desc' }],
      select: {
        id: true,
        name: true,
        credentialType: true,
        environment: true,
        folderPath: true,
        description: true,
        version: true,
        deletedAt: true,
        deletedById: true,
        updatedAt: true,
      },
    });

    return rows.map(r => ({
      ...r,
      originalName: r.name.replace(/__deleted_\d+$/, ''),
    }));
  }

  async restoreDeletedSecret(tenantId: string, secretId: string, projectId: string) {
    const deleted = await prisma.secret.findFirst({
      where: { id: secretId, tenantId, projectId, isDeleted: true },
    });
    if (!deleted) {
      throw new Error('Deleted credential not found');
    }

    const baseName = deleted.name.replace(/__deleted_\d+$/, '');
    const conflict = await prisma.secret.findFirst({
      where: {
        tenantId,
        projectId,
        environment: deleted.environment,
        folderPath: deleted.folderPath,
        name: baseName,
        isDeleted: false,
      },
      select: { id: true },
    });

    const restoredName = conflict ? `${baseName}_restored_${Date.now().toString(36)}` : baseName;

    // Ensure target VaultEnvironment & VaultFolder exist if they were deleted meanwhile
    const envRow = await prisma.vaultEnvironment.upsert({
      where: { projectId_slug: { projectId, slug: deleted.environment } },
      create: {
        tenantId,
        projectId,
        name: deleted.environment,
        slug: deleted.environment,
      },
      update: {},
    });
    if (deleted.folderPath) {
      const segments = deleted.folderPath.split('/').filter(Boolean);
      for (let i = 1; i <= segments.length; i += 1) {
        const sub = segments.slice(0, i).join('/');
        await prisma.vaultFolder.upsert({
          where: { projectId_envSlug_path: { projectId, envSlug: deleted.environment, path: sub } },
          create: {
            tenantId,
            projectId,
            envSlug: deleted.environment,
            vaultEnvId: envRow.id,
            path: sub,
          },
          update: {},
        });
      }
    }

    const restored = await prisma.secret.update({
      where: { id: deleted.id },
      data: {
        name: restoredName,
        isDeleted: false,
        deletedAt: null,
        deletedById: null,
      },
      select: {
        id: true,
        name: true,
        credentialType: true,
        environment: true,
        folderPath: true,
        version: true,
      },
    });

    return {
      ...restored,
      originalName: baseName,
      renamedDueToConflict: Boolean(conflict),
    };
  }

  async purgeDeletedSecret(tenantId: string, secretId: string, projectId: string) {
    const deleted = await prisma.secret.findFirst({
      where: { id: secretId, tenantId, projectId, isDeleted: true },
      select: { id: true, name: true, environment: true, folderPath: true },
    });
    if (!deleted) {
      throw new Error('Deleted credential not found');
    }

    await prisma.secret.delete({ where: { id: deleted.id } });
    return {
      id: deleted.id,
      originalName: deleted.name.replace(/__deleted_\d+$/, ''),
      environment: deleted.environment,
      folderPath: deleted.folderPath,
    };
  }

  // ─── Audit Logging ────────────────────────────────────────────────────────

  async logAudit(
    tenantId: string,
    actorId: string,
    action: string,
    resourceId: string,
    metadata: any,
    actorType: string = 'USER',
    resourceType: string = 'SECRET',
    projectId?: string | null,
  ) {
    return logAuditEvent({
      tenantId,
      projectId,
      actorId,
      actorType,
      action,
      resourceType,
      resourceId,
      metadata,
    });
  }
}

export const secretService = new SecretService();
