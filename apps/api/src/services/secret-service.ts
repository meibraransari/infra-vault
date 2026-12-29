/**
 * Secret Service — Core Credentials & Envelope Encryption Management
 *
 * Rules:
 * 1. Plaintext secrets & structured credential payloads exist ONLY in RAM during encrypt/decrypt
 * 2. NEVER log or persist decrypted values
 * 3. Every DB query enforces Organization (tenantId) + Project isolation
 * 4. Audit logs NEVER contain secret values — only operational metadata
 * 5. Soft-deleted secrets are renamed to free the unique namespace for reuse
 * 6. A credential and its version history change together or not at all
 *
 * Who may do something is decided by the callers through utils/project-access.
 */

import { randomUUID } from 'crypto';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { encryptionContext, encryptionService, EncryptionResult, StoredCiphertext } from './encryption';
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
  projectId: string;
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

type Tx = Prisma.TransactionClient;

const CIPHER_COLUMNS = {
  encryptedData: true,
  encryptedDek: true,
  algorithm: true,
  iv: true,
  authTag: true,
  dekIv: true,
  dekAuthTag: true,
} as const;

const CREDENTIAL_COLUMNS = {
  id: true,
  name: true,
  credentialType: true,
  folderPath: true,
  description: true,
  projectId: true,
  version: true,
  environment: true,
  createdAt: true,
  updatedAt: true,
  metadata: true,
} as const;

const FULL_COLUMNS = { ...CREDENTIAL_COLUMNS, ...CIPHER_COLUMNS } as const;
type FullCredential = Prisma.SecretGetPayload<{ select: typeof FULL_COLUMNS }>;

const TRANSACTION_LIMITS = { maxWait: 10_000, timeout: 30_000 };

const STRUCTURED_PREFIX = '__INFRA_VAULT_JSON__:';
const REFERENCE = /\$\{([A-Za-z0-9._:-]+)\}/g;
/** Values that reference each other can multiply; nothing legitimate gets near this size. */
const MAX_RESOLVED_LENGTH = 1_000_000;

export const normalizeFolderPath = (folderPath: string): string =>
  folderPath.replace(/^\/+|\/+$/g, '').replace(/\/+/g, '/');

const cipherOf = (row: StoredCiphertext | EncryptionResult) => ({
  encryptedData: row.encryptedData,
  encryptedDek: row.encryptedDek,
  algorithm: row.algorithm || undefined,
  iv: row.iv,
  authTag: row.authTag,
  dekIv: row.dekIv,
  dekAuthTag: row.dekAuthTag,
});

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
  /** The organization's oldest project. Callers that name no project work there; it is created on first use. */
  async resolveDefaultProjectId(tenantId: string): Promise<string> {
    const findDefault = () =>
      prisma.project.findFirst({
        where: { tenantId, isDeleted: false },
        orderBy: { createdAt: 'asc' },
        select: { id: true },
      });

    const existing = await findDefault();
    if (existing) return existing.id;

    try {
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
    } catch (err: any) {
      // A simultaneous request may have created it a moment earlier.
      const concurrent = err?.code === 'P2002' ? await findDefault() : null;
      if (concurrent) return concurrent.id;
      throw err;
    }
  }

  // ─── Encryption ───────────────────────────────────────────────────────────

  private open(tenantId: string, secretId: string, record: StoredCiphertext): string {
    const { decryptedData, keyValid } = encryptionService.decrypt(record, encryptionContext.secret(tenantId, secretId));
    if (!keyValid) throw new Error('Decryption failed: invalid key or tampered data');
    return decryptedData;
  }

  private seal(tenantId: string, secretId: string, plaintext: string) {
    return cipherOf(encryptionService.encrypt(plaintext, encryptionContext.secret(tenantId, secretId)));
  }

  // ─── Versions ─────────────────────────────────────────────────────────────

  /** Runs a change while no other request can change the same credential. */
  private changeLocked<T>(
    tenantId: string,
    secretId: string,
    projectId: string,
    change: (tx: Tx, current: FullCredential) => Promise<T>,
  ): Promise<T> {
    return prisma.$transaction(async tx => {
      await tx.$queryRaw`SELECT "id" FROM "Secret" WHERE "id" = ${secretId} FOR UPDATE`;
      const current = await tx.secret.findFirst({
        where: { id: secretId, tenantId, projectId, isDeleted: false },
        select: FULL_COLUMNS,
      });
      if (!current) throw new Error('Secret not found');
      return change(tx, current);
    }, TRANSACTION_LIMITS);
  }

  /** Credentials from before versioning have no snapshot of their current version yet. */
  private async ensureSnapshot(db: Tx, secret: FullCredential): Promise<void> {
    await db.secretVersion.upsert({
      where: { secretId_version: { secretId: secret.id, version: secret.version } },
      create: {
        secretId: secret.id,
        version: secret.version,
        isActive: true,
        credentialType: secret.credentialType,
        changeNote: secret.version === 1 ? 'Initial creation' : 'Snapshot of an earlier version',
        ...cipherOf(secret),
      },
      update: {},
    });
  }

  /** Saves the change as a new version and makes that version the active one. */
  private async commitNextVersion(
    tx: Tx,
    current: FullCredential,
    change: Prisma.SecretUpdateInput,
    note: { changeNote: string; actorId?: string },
  ): Promise<FullCredential> {
    await this.ensureSnapshot(tx, current);
    const highest = await tx.secretVersion.aggregate({ where: { secretId: current.id }, _max: { version: true } });
    const version = Math.max(current.version, highest._max.version ?? 0) + 1;

    const updated = await tx.secret.update({
      where: { id: current.id },
      data: { ...change, version },
      select: FULL_COLUMNS,
    });
    await tx.secretVersion.updateMany({
      where: { secretId: current.id, isActive: true },
      data: { isActive: false },
    });
    await tx.secretVersion.create({
      data: {
        secretId: updated.id,
        version,
        isActive: true,
        credentialType: updated.credentialType,
        createdByUserId: note.actorId,
        changeNote: note.changeNote,
        ...cipherOf(updated),
      },
    });
    return updated;
  }

  // ─── Create ────────────────────────────────────────────────────────────────

  async createSecret(tenantId: string, environment: string, data: CreateCredentialInput) {
    // The ciphertext is bound to the id, so the id has to exist before encrypting.
    const id = randomUUID();
    const credentialType = data.credentialType || 'ENV_VAR';
    const cipher = this.seal(tenantId, id, encodeSecretPayload(data.value, data.payload));

    return prisma.secret.create({
      data: {
        id,
        tenantId,
        projectId: data.projectId,
        environment,
        folderPath: normalizeFolderPath(data.folderPath || ''),
        credentialType,
        description: data.description,
        name: data.name,
        metadata: data.metadata || {},
        ownerId: data.ownerId,
        ...cipher,
        versions: {
          create: {
            version: 1,
            isActive: true,
            credentialType,
            createdByUserId: data.ownerId,
            changeNote: 'Initial creation',
            ...cipher,
          },
        },
      },
      select: CREDENTIAL_COLUMNS,
    });
  }

  // ─── Read (Metadata Only) ─────────────────────────────────────────────────

  /** Metadata of every credential with this name; the caller decides which of them it may use. */
  async findByName(
    tenantId: string,
    environment: string,
    name: string,
    filter: { projectId?: string; folderPath?: string } = {},
  ) {
    return prisma.secret.findMany({
      where: {
        tenantId,
        environment,
        name,
        isDeleted: false,
        project: { isDeleted: false },
        ...(filter.projectId ? { projectId: filter.projectId } : {}),
        ...(filter.folderPath !== undefined ? { folderPath: normalizeFolderPath(filter.folderPath) } : {}),
      },
      orderBy: { createdAt: 'asc' },
      select: CREDENTIAL_COLUMNS,
    });
  }

  async getSecretById(tenantId: string, secretId: string, projectId: string) {
    const secret = await prisma.secret.findFirst({
      where: { id: secretId, tenantId, projectId, isDeleted: false },
      select: CREDENTIAL_COLUMNS,
    });
    if (!secret) throw new Error('Secret not found');
    return secret;
  }

  /**
   * List secrets — metadata only, with active share counts (never returns encrypted data).
   */
  async getSecrets(
    tenantId: string,
    filter: { projectIds: string[]; environment?: string; folderPath?: string },
  ) {
    const now = new Date();
    const { projectIds, environment } = filter;

    const [rows, activeFolderShares, activeScopeShares] = await Promise.all([
      prisma.secret.findMany({
        where: {
          tenantId,
          projectId: { in: projectIds },
          isDeleted: false,
          ...(environment ? { environment } : {}),
          ...(filter.folderPath !== undefined ? { folderPath: normalizeFolderPath(filter.folderPath) } : {}),
        },
        orderBy: [{ folderPath: 'asc' }, { name: 'asc' }],
        select: {
          ...CREDENTIAL_COLUMNS,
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
          projectId: { in: projectIds },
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

    return rows.map(({ shares, ...row }) => {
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
      const sharedCount = shares.length + folderCount + scopeCount;

      return { ...row, sharedCount, isShared: sharedCount > 0 };
    });
  }

  // ─── Decrypt (Memory-Only) ────────────────────────────────────────────────

  async getDecryptedSecretDetailById(tenantId: string, secretId: string, projectId: string) {
    const secret = await prisma.secret.findFirst({
      where: { id: secretId, tenantId, projectId, isDeleted: false },
      select: FULL_COLUMNS,
    });
    if (!secret) throw new Error('Secret not found');

    const decoded = decodeSecretPayload(this.open(tenantId, secret.id, secret));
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
    projectId: string,
    actorId?: string,
  ) {
    const change: Prisma.SecretUpdateInput = {};
    if (input.credentialType !== undefined) change.credentialType = input.credentialType;
    if (input.environment !== undefined) change.environment = input.environment;
    if (input.folderPath !== undefined) change.folderPath = normalizeFolderPath(input.folderPath);
    if (input.description !== undefined) change.description = input.description;
    if (input.metadata !== undefined) change.metadata = input.metadata;
    if (input.value !== undefined || input.payload !== undefined) {
      Object.assign(change, this.seal(tenantId, secretId, encodeSecretPayload(input.value, input.payload)));
    }

    const updated = await this.changeLocked(tenantId, secretId, projectId, (tx, current) =>
      this.commitNextVersion(tx, current, change, {
        actorId,
        changeNote: input.changeNote?.trim() || 'Credential updated',
      }),
    );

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

  /** Stores a new value, or without one encrypts the current value again with a fresh key. */
  async rotateSecretById(
    tenantId: string,
    secretId: string,
    projectId: string,
    input: { newValue?: string; actorId?: string } = {},
  ) {
    const next = await this.changeLocked(tenantId, secretId, projectId, (tx, current) => {
      const plaintext =
        input.newValue === undefined ? this.open(tenantId, secretId, current) : encodeSecretPayload(input.newValue);
      return this.commitNextVersion(tx, current, this.seal(tenantId, secretId, plaintext), {
        actorId: input.actorId,
        changeNote: input.newValue === undefined ? 'Key rotation (fresh DEK)' : 'Value rotated',
      });
    });

    return {
      success: true,
      rotatedAt: new Date().toISOString(),
      version: next.version,
    };
  }

  // ─── Version History, Activation/Rollback, Diff & References ──────────────

  private async loadWithSnapshot(tenantId: string, secretId: string, projectId: string): Promise<FullCredential> {
    const secret = await prisma.secret.findFirst({
      where: { id: secretId, tenantId, projectId, isDeleted: false },
      select: FULL_COLUMNS,
    });
    if (!secret) throw new Error('Secret not found');
    await this.ensureSnapshot(prisma, secret);
    return secret;
  }

  async listSecretVersions(tenantId: string, secretId: string, projectId: string) {
    const secret = await this.loadWithSnapshot(tenantId, secretId, projectId);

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

  async getDecryptedSecretVersion(tenantId: string, secretId: string, targetVersion: number, projectId: string) {
    const secret = await this.loadWithSnapshot(tenantId, secretId, projectId);
    const target = await prisma.secretVersion.findUnique({
      where: { secretId_version: { secretId: secret.id, version: targetVersion } },
    });
    if (!target) throw new Error('Target version not found');

    const decoded = decodeSecretPayload(this.open(tenantId, secret.id, target));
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
    projectId: string,
    actorId?: string,
  ) {
    return this.changeLocked(tenantId, secretId, projectId, async (tx, current) => {
      await this.ensureSnapshot(tx, current);
      const target = await tx.secretVersion.findUnique({
        where: { secretId_version: { secretId: current.id, version: targetVersion } },
      });
      if (!target) throw new Error('Target version not found');

      const updated = await tx.secret.update({
        where: { id: current.id },
        data: {
          credentialType: target.credentialType,
          version: targetVersion,
          ...this.seal(tenantId, current.id, this.open(tenantId, current.id, target)),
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
      await tx.secretVersion.updateMany({
        where: { secretId: current.id, NOT: { version: targetVersion } },
        data: { isActive: false },
      });
      await tx.secretVersion.update({ where: { id: target.id }, data: { isActive: true } });

      return {
        ...updated,
        activatedVersion: targetVersion,
        previousVersion: current.version,
        activatedByUserId: actorId,
      };
    });
  }

  async getDiffMatrix(
    tenantId: string,
    projectId: string,
    requestedEnvs: string[] = [],
    isVisible: (environment: string) => boolean = () => true,
  ) {
    const [project, allSecrets] = await Promise.all([
      prisma.project.findFirst({
        where: { id: projectId, tenantId },
        select: { environmentDefaults: true },
      }),
      prisma.secret.findMany({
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
      }),
    ]);
    const secrets = allSecrets.filter(s => isVisible(s.environment));

    const envSet = new Set<string>(
      (requestedEnvs.length > 0
        ? requestedEnvs
        : project?.environmentDefaults || ['development', 'quality', 'staging', 'production']
      ).filter(isVisible),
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
   * Resolve `${KEY}` variable references inside the same project & environment. References to
   * unknown credentials, cycles and expansions beyond MAX_RESOLVED_LENGTH stay as they are.
   */
  async resolveReferences(
    tenantId: string,
    projectId: string,
    environment: string,
    rawValue: string,
  ): Promise<string> {
    // null: unknown, or still being resolved further up, which makes the reference a cycle
    const known = new Map<string, string | null>();

    const expand = async (text: string): Promise<string> => {
      for (const [, name] of text.matchAll(REFERENCE)) {
        if (known.has(name)) continue;
        known.set(name, null);
        const value = await this.readReferencedValue(tenantId, projectId, environment, name);
        if (value !== null) known.set(name, await expand(value));
      }
      let length = text.length;
      return text.replace(REFERENCE, (placeholder, name: string) => {
        const value = known.get(name);
        if (value === null || value === undefined || length + value.length > MAX_RESOLVED_LENGTH) return placeholder;
        length += value.length;
        return value;
      });
    };

    return expand(rawValue);
  }

  private async readReferencedValue(
    tenantId: string,
    projectId: string,
    environment: string,
    name: string,
  ): Promise<string | null> {
    const secret = await prisma.secret.findFirst({
      where: { tenantId, projectId, environment, name, isDeleted: false },
      orderBy: { createdAt: 'asc' },
      select: { id: true, ...CIPHER_COLUMNS },
    });
    if (!secret) return null;
    try {
      return decodeSecretPayload(this.open(tenantId, secret.id, secret)).value;
    } catch {
      return null;
    }
  }

  // ─── Move & Delete ────────────────────────────────────────────────────────

  /**
   * Moves credentials to another folder. Names that already exist there are skipped and reported;
   * everything else moves together or not at all.
   */
  async moveSecrets(
    tenantId: string,
    projectId: string,
    targets: Array<{ id: string; name: string; environment: string; folderPath: string }>,
    targetFolder: string,
  ): Promise<{ movedCount: number; skipped: string[] }> {
    return prisma.$transaction(async tx => {
      if (targetFolder) {
        await tx.vaultFolder.createMany({
          data: Array.from(new Set(targets.map(t => t.environment))).map(envSlug => ({
            tenantId,
            projectId,
            envSlug,
            path: targetFolder,
          })),
          skipDuplicates: true,
        });
      }

      let movedCount = 0;
      const skipped: string[] = [];
      for (const target of targets) {
        if (target.folderPath === targetFolder) continue;
        const collision = await tx.secret.findFirst({
          where: {
            tenantId,
            projectId,
            environment: target.environment,
            folderPath: targetFolder,
            name: target.name,
            isDeleted: false,
            id: { not: target.id },
          },
          select: { id: true },
        });
        if (collision) {
          skipped.push(target.name);
          continue;
        }
        await tx.secret.update({ where: { id: target.id }, data: { folderPath: targetFolder } });
        movedCount += 1;
      }
      return { movedCount, skipped };
    }, TRANSACTION_LIMITS);
  }

  /** Moves credentials to the recycle bin, all of them or none. */
  async softDeleteSecrets(
    tenantId: string,
    projectId: string,
    targets: Array<{ id: string; name: string }>,
    deletedById?: string,
  ): Promise<number> {
    const now = new Date();
    return prisma.$transaction(async tx => {
      for (const [index, target] of targets.entries()) {
        await tx.secret.update({
          where: { id: target.id, tenantId, projectId, isDeleted: false },
          data: {
            name: `${target.name}__deleted_${now.getTime()}${index || ''}`,
            isDeleted: true,
            deletedAt: now,
            deletedById,
          },
        });
      }
      return targets.length;
    }, TRANSACTION_LIMITS);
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
