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
import { setImmediate as letOthersIn } from 'timers/promises';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { encryptionContext, encryptionService, EncryptionResult, StoredCiphertext } from './encryption';
import { logAuditEvent } from './audit.service';
import { Located, LONG_TRANSACTION, moveToRecycleBin, originalName, relocate, restoreFromRecycleBin } from './credential-moves';
import { vaultStructureService } from './vault-structure.service';
import { normalizeFolderPath } from '../utils/folder-path';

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

/** A credential for insertMany(), already validated. */
export interface NewCredential {
  projectId: string;
  environment: string;
  folderPath: string;
  name: string;
  credentialType: string;
  description?: string;
  metadata: Prisma.InputJsonObject;
  value?: string;
  payload?: Record<string, unknown>;
}

/** The complete new content of an existing credential, made for the state it had at `plannedFor`. */
export interface CredentialChange {
  id: string;
  plannedFor: Date;
  credentialType: string;
  description?: string;
  metadata: Prisma.InputJsonObject;
  value?: string;
  payload?: Record<string, unknown>;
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

interface VersionNote {
  changeNote: string;
  actorId?: string;
}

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

/** One credential can have more than a megabyte of ciphertext. */
const READ_BATCH = { maxCount: 200, maxLength: 2 * 1024 * 1024 };
/** Of ciphertext. To open that much takes some milliseconds, in which nobody else gets an answer. */
const MAX_WITHOUT_PAUSE = 256 * 1024;
/** For lists, where the length is that of the metadata. */
const LIST_BATCH = { maxCount: 500, maxLength: 512 * 1024 };
const WRITE_BATCH = { maxCount: 500, maxLength: 2 * 1024 * 1024 };

const STRUCTURED_PREFIX = '__INFRA_VAULT_JSON__:';
const REFERENCE = /\$\{([A-Za-z0-9._:-]+)\}/g;
/** The names of the credentials that a value refers to. */
export const findReferences = (value: string): string[] => [...new Set([...value.matchAll(REFERENCE)].map(([, name]) => name))];
/** Values that reference each other can multiply; nothing legitimate gets near this size. */
const MAX_RESOLVED_LENGTH = 1_000_000;

/** A credential whose value took the place of a reference. */
export interface ReferencedCredential {
  id: string;
  name: string;
  environment: string;
  folderPath: string;
  credentialType: string;
}

const cipherOf = (row: StoredCiphertext | EncryptionResult) => ({
  encryptedData: row.encryptedData,
  encryptedDek: row.encryptedDek,
  algorithm: row.algorithm || undefined,
  iv: row.iv,
  authTag: row.authTag,
  dekIv: row.dekIv,
  dekAuthTag: row.dekAuthTag,
});

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export function encodeSecretPayload(value = '', payload?: Record<string, unknown> | null): string {
  if (payload && Object.keys(payload).length > 0) {
    return `${STRUCTURED_PREFIX}${JSON.stringify({ value, payload })}`;
  }
  // A text that looks like the structured form would come back as something else
  return value.startsWith(STRUCTURED_PREFIX) ? `${STRUCTURED_PREFIX}${JSON.stringify({ value, payload: null })}` : value;
}

export interface StoredSecret {
  value: string;
  payload: Record<string, unknown> | null;
}

/** What is stored. The value of a structured credential can be empty, see withMainValue(). */
function parseStoredSecret(decrypted: string): StoredSecret {
  const asText = { value: decrypted, payload: null };
  if (!decrypted.startsWith(STRUCTURED_PREFIX)) return asText;
  try {
    const { value, payload } = JSON.parse(decrypted.slice(STRUCTURED_PREFIX.length)) as Record<string, unknown>;
    return typeof value === 'string' && (payload === null || isRecord(payload)) ? { value, payload } : asText;
  } catch {
    return asText;
  }
}

export const MAIN_FIELDS = ['password', 'secretAccessKey', 'apiKey', 'token', 'privateKey', 'uri'];

/** The field that represents a structured credential without a value of its own. */
export const findMainField = (payload: Record<string, unknown>): string | undefined =>
  MAIN_FIELDS.find(field => payload[field] !== null && payload[field] !== undefined);

export function withMainValue({ value, payload }: StoredSecret): StoredSecret {
  if (value || !payload) return { value, payload };
  const field = findMainField(payload);
  return { value: field ? String(payload[field]) : JSON.stringify(payload), payload };
}

export const decodeSecretPayload = (decrypted: string): StoredSecret => withMainValue(parseStoredSecret(decrypted));

/** In the given order, without the ones that have no size. */
function splitBySize(ids: string[], sizes: Map<string, number>, { maxCount, maxLength }: typeof READ_BATCH): string[][] {
  const batches: string[][] = [];
  let batchSize = 0;
  for (const id of ids) {
    const size = sizes.get(id);
    if (size === undefined) continue;
    const batch = batches[batches.length - 1];
    if (batch && batch.length < maxCount && batchSize + size <= maxLength) {
      batch.push(id);
      batchSize += size;
    } else {
      batches.push([id]);
      batchSize = size;
    }
  }
  return batches;
}

/** Encrypts credentials in groups, each only when the one before it is written. */
function* encryptInGroups<Item, Row extends { encryptedData: string }>(
  items: Item[],
  encrypt: (item: Item, index: number) => Row,
): Generator<Row[]> {
  let group: Row[] = [];
  let length = 0;
  for (const [index, item] of items.entries()) {
    const row = encrypt(item, index);
    group.push(row);
    length += row.encryptedData.length;
    if (group.length < WRITE_BATCH.maxCount && length < WRITE_BATCH.maxLength) continue;
    yield group;
    group = [];
    length = 0;
  }
  if (group.length > 0) yield group;
}

/** Copies credentials as they are now into their history. That can be many megabytes, so the database does it alone. */
const copyToHistory = (secretIds: string[], changeNote: Prisma.Sql, actorId?: string) => Prisma.sql`
  INSERT INTO "SecretVersion" (
    "id", "secret_id", "version", "is_active", "credential_type", "change_note", "created_by_user_id", "createdAt",
    "encryptedData", "encryptedDek", "algorithm", "iv", "authTag", "dekIv", "dekAuthTag"
  )
  SELECT gen_random_uuid(), "id", "version", true, "credential_type", ${changeNote}, ${actorId ?? null}::text, ${new Date()}::timestamp(3),
    "encryptedData", "encryptedDek", "algorithm", "iv", "authTag", "dekIv", "dekAuthTag"
  FROM "Secret" WHERE "id" = ANY(${secretIds}::text[])`;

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
    }, LONG_TRANSACTION);
  }

  /** Credentials from before versioning have no snapshot of their current version yet. */
  private async ensureSnapshots(db: Tx, secretIds: string[]): Promise<void> {
    const note = Prisma.sql`CASE "version" WHEN 1 THEN 'Initial creation' ELSE 'Snapshot of an earlier version' END`;
    await db.$executeRaw`${copyToHistory(secretIds, note)} ON CONFLICT DO NOTHING`;
  }

  /** The number that the next version of each credential gets, by the id of the credential. */
  private async prepareNextVersions(tx: Tx, secrets: Array<{ id: string; version: number }>): Promise<Map<string, number>> {
    const ids = secrets.map(({ id }) => id);
    await this.ensureSnapshots(tx, ids);
    const secretId = { in: ids };
    const highest = await tx.secretVersion.groupBy({ by: ['secretId'], where: { secretId }, _max: { version: true } });
    const highestById = new Map(highest.map(row => [row.secretId, row._max.version ?? 0]));
    return new Map(secrets.map(({ id, version }) => [id, Math.max(version, highestById.get(id) ?? 0) + 1]));
  }

  /** Keeps the new state of each credential as its active version. */
  private async addVersions(tx: Tx, secretIds: string[], { changeNote, actorId }: VersionNote): Promise<void> {
    await tx.secretVersion.updateMany({ where: { secretId: { in: secretIds }, isActive: true }, data: { isActive: false } });
    await tx.$executeRaw(copyToHistory(secretIds, Prisma.sql`${changeNote}::text`, actorId));
  }

  /** Saves a change as a new version and makes that version the active one. */
  private async commitNextVersion(
    tx: Tx,
    current: FullCredential,
    change: Prisma.SecretUpdateInput,
    note: VersionNote,
  ): Promise<FullCredential> {
    const version = (await this.prepareNextVersions(tx, [current])).get(current.id);
    const updated = await tx.secret.update({ where: { id: current.id }, data: { ...change, version }, select: FULL_COLUMNS });
    await this.addVersions(tx, [updated.id], note);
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

  /** Every credential with this name; the caller decides which of them it may use. */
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
      select: { id: true, name: true, projectId: true },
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
   * Lists credentials with their metadata and the number of active shares, but never encrypted data.
   * They come in batches, because the metadata of thousands of them can be larger than the memory.
   */
  async listSecrets(
    tenantId: string,
    filter: { projectIds: string[]; environment?: string; folderPath?: string },
  ) {
    const { projectIds, environment } = filter;
    const folderPath = filter.folderPath === undefined ? undefined : normalizeFolderPath(filter.folderPath);
    const sizes = await prisma.$queryRaw<Array<{ id: string; size: number }>>`
      SELECT "id", coalesce(length("metadata"::text), 0) AS "size" FROM "Secret"
      WHERE "tenant_id" = ${tenantId} AND "project_id" = ANY(${projectIds}::text[]) AND NOT "isDeleted"
        ${environment ? Prisma.sql`AND "environment" = ${environment}` : Prisma.empty}
        ${folderPath === undefined ? Prisma.empty : Prisma.sql`AND "folder_path" = ${folderPath}`}
      ORDER BY "folder_path", "name"`;
    return { count: sizes.length, batches: this.readList(tenantId, sizes, { projectIds, environment }) };
  }

  private async *readList(
    tenantId: string,
    sizes: Array<{ id: string; size: number }>,
    { projectIds, environment }: { projectIds: string[]; environment?: string },
  ) {
    const now = new Date();
    const [shareCounts, activeFolderShares, activeScopeShares] = await Promise.all([
      this.countShares(tenantId),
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

    const ids = sizes.map(({ id }) => id);
    for (const batch of splitBySize(ids, new Map(sizes.map(({ id, size }) => [id, size])), LIST_BATCH)) {
      const rows = await prisma.secret.findMany({
        where: { id: { in: batch }, tenantId, isDeleted: false },
        select: CREDENTIAL_COLUMNS,
      });
      const rowById = new Map(rows.map(row => [row.id, row]));
      yield batch.flatMap(id => rowById.get(id) ?? []).map(row => {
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
        const sharedCount = (shareCounts.get(row.id) ?? 0) + folderCount + scopeCount;

        return { ...row, sharedCount, isShared: sharedCount > 0 };
      });
    }
  }

  /** With how many people credentials are shared one by one at the moment, for those that are. */
  async countShares(tenantId: string): Promise<Map<string, number>> {
    const rows = await prisma.credentialShare.groupBy({
      by: ['secretId'],
      where: { tenantId, revokedAt: null, expiresAt: { gt: new Date() } },
      _count: true,
    });
    return new Map(rows.map(row => [row.secretId, row._count]));
  }

  /** After how many days credentials have to be changed, for those whose metadata says so. */
  async findRotationDays(tenantId: string): Promise<Map<string, number>> {
    const rows = await prisma.$queryRaw<Array<{ id: string; days: string }>>`
      SELECT "id", left("metadata"->>'rotationDays', 20) AS "days" FROM "Secret"
      WHERE "tenant_id" = ${tenantId} AND NOT "isDeleted" AND "metadata"->>'rotationDays' IS NOT NULL`;
    return new Map(rows.map(({ id, days }) => [id, Number(days)] as const).filter(([, days]) => days > 0 && Number.isFinite(days)));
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
    await this.ensureSnapshots(prisma, [secret.id]);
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
      await this.ensureSnapshots(tx, [current.id]);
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
   * Whoever gets the result also gets the values of the `used` credentials, so these belong into
   * the audit log as well.
   */
  async resolveReferences(
    tenantId: string,
    projectId: string,
    environment: string,
    rawValue: string,
  ): Promise<{ value: string; used: ReferencedCredential[] }> {
    // null: unknown, or still being resolved further up, which makes the reference a cycle
    const known = new Map<string, string | null>();
    const used: ReferencedCredential[] = [];

    const expand = async (text: string): Promise<string> => {
      for (const [, name] of text.matchAll(REFERENCE)) {
        if (known.has(name)) continue;
        known.set(name, null);
        const source = await this.readReferenced(tenantId, projectId, environment, name);
        if (!source) continue;
        used.push(source.credential);
        known.set(name, await expand(source.value));
      }
      let length = text.length;
      return text.replace(REFERENCE, (placeholder, name: string) => {
        const value = known.get(name);
        if (value === null || value === undefined || length + value.length > MAX_RESOLVED_LENGTH) return placeholder;
        length += value.length;
        return value;
      });
    };

    return { value: await expand(rawValue), used };
  }

  private async readReferenced(
    tenantId: string,
    projectId: string,
    environment: string,
    name: string,
  ): Promise<{ credential: ReferencedCredential; value: string } | null> {
    const secret = await prisma.secret.findFirst({
      where: { tenantId, projectId, environment, name, isDeleted: false },
      orderBy: { createdAt: 'asc' },
      select: { id: true, folderPath: true, credentialType: true, ...CIPHER_COLUMNS },
    });
    if (!secret) return null;
    const { id, folderPath, credentialType } = secret;
    try {
      const { value } = decodeSecretPayload(this.open(tenantId, id, secret));
      return { credential: { id, name, environment, folderPath, credentialType }, value };
    } catch {
      return null;
    }
  }

  // ─── Many at once (import, export and runtime bundles) ────────────────────

  /**
   * Decrypts many credentials in steps, so that other requests are not kept waiting. `secret` is
   * null when a credential cannot be decrypted. Ones that no longer exist are left out.
   */
  async *openMany(tenantId: string, secretIds: string[]) {
    const sizes = await prisma.$queryRaw<Array<{ id: string; size: number }>>`
      SELECT "id", length("encryptedData") AS "size" FROM "Secret"
      WHERE "id" = ANY(${secretIds}) AND "tenant_id" = ${tenantId} AND "isDeleted" = false`;
    const sizeById = new Map(sizes.map(({ id, size }) => [id, size]));
    let sincePause = 0;
    for (const batch of splitBySize(secretIds, sizeById, READ_BATCH)) {
      const rows = await prisma.secret.findMany({
        where: { id: { in: batch }, tenantId, isDeleted: false },
        select: FULL_COLUMNS,
      });
      const rowById = new Map(rows.map(row => [row.id, row]));
      for (const id of batch) {
        const row = rowById.get(id);
        if (!row) continue;
        const { decryptedData, keyValid } = encryptionService.decrypt(row, encryptionContext.secret(tenantId, id));
        yield { id, row, secret: keyValid ? parseStoredSecret(decryptedData) : null };
        sincePause += row.encryptedData.length;
        if (sincePause < MAX_WITHOUT_PAUSE) continue;
        sincePause = 0;
        await letOthersIn();
      }
    }
  }

  /** Creates credentials inside the caller's transaction, in the given order. Returns their ids. */
  async insertMany(tx: Tx, tenantId: string, credentials: NewCredential[], note: VersionNote): Promise<string[]> {
    const ids = credentials.map(() => randomUUID());
    const groups = encryptInGroups(credentials, ({ value, payload, ...columns }, index) => {
      const id = ids[index];
      const cipher = this.seal(tenantId, id, encodeSecretPayload(value, payload));
      return { ...columns, id, tenantId, version: 1, ownerId: note.actorId, ...cipher };
    });
    for (const data of groups) await tx.secret.createMany({ data });
    await this.addVersions(tx, ids, note);
    return ids;
  }

  /**
   * Saves a new version of each credential inside the caller's transaction and returns the version
   * numbers by id. Returns null when one of them is no longer in the state that the change was made
   * for; the caller then has to roll back.
   */
  async updateMany(
    tx: Tx,
    tenantId: string,
    changes: CredentialChange[],
    note: VersionNote,
  ): Promise<Map<string, number> | null> {
    const ids = changes.map(({ id }) => id);
    // Always in the same order, so that two imports cannot wait for each other
    const present = await tx.$queryRaw<Array<{ id: string; version: number; description: string | null; updatedAt: Date }>>`
      SELECT "id", "version", "description", "updatedAt" FROM "Secret"
      WHERE "id" = ANY(${ids}::text[]) AND "tenant_id" = ${tenantId} AND NOT "isDeleted" ORDER BY "id" FOR UPDATE`;
    const presentById = new Map(present.map(row => [row.id, row]));
    if (changes.some(({ id, plannedFor }) => presentById.get(id)?.updatedAt.getTime() !== plannedFor.getTime())) return null;

    const versions = await this.prepareNextVersions(tx, present);
    const groups = encryptInGroups(changes, ({ id, credentialType, metadata, value, payload, ...change }) => ({
      id,
      version: versions.get(id),
      credentialType,
      description: change.description ?? presentById.get(id)?.description,
      metadata,
      ...this.seal(tenantId, id, encodeSecretPayload(value, payload)),
    }));
    // One statement for each credential would take longer than all the rest of an import
    for (const group of groups) {
      await tx.$executeRaw`
        UPDATE "Secret" SET "version" = "new"."version", "credential_type" = "new"."credentialType",
          "description" = "new"."description", "metadata" = "new"."metadata", "encryptedData" = "new"."encryptedData",
          "encryptedDek" = "new"."encryptedDek", "algorithm" = coalesce("new"."algorithm", "Secret"."algorithm"),
          "iv" = "new"."iv", "authTag" = "new"."authTag", "dekIv" = "new"."dekIv", "dekAuthTag" = "new"."dekAuthTag",
          "updatedAt" = ${new Date()}
        FROM jsonb_to_recordset(${JSON.stringify(group)}::jsonb) AS "new"(
          "id" text, "version" integer, "credentialType" text, "description" text, "metadata" jsonb, "encryptedData" text,
          "encryptedDek" text, "algorithm" text, "iv" text, "authTag" text, "dekIv" text, "dekAuthTag" text
        )
        WHERE "Secret"."id" = "new"."id"`;
    }
    await this.addVersions(tx, ids, note);
    return versions;
  }

  // ─── Move & Delete ────────────────────────────────────────────────────────

  /**
   * Moves credentials to another folder. Names that already exist there are skipped and reported;
   * everything else moves together or not at all.
   */
  async moveSecrets(
    tenantId: string,
    projectId: string,
    targets: Located[],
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

      const moving = targets.filter(target => target.folderPath !== targetFolder);
      const { moved, left } = await relocate(tx, { tenantId, projectId }, moving.map(target => ({ ...target, folderPath: targetFolder })));
      return { movedCount: moved.length, skipped: left.map(({ name }) => name) };
    }, LONG_TRANSACTION);
  }

  /** Moves credentials to the recycle bin, all of them or none. */
  async softDeleteSecrets(tenantId: string, projectId: string, secretIds: string[], deletedById?: string): Promise<void> {
    await prisma.$transaction(async tx => {
      const count = await moveToRecycleBin(tx, { tenantId, projectId }, secretIds, deletedById, new Date());
      if (count < secretIds.length) throw new Error('Secret not found'); // somebody else was faster
    }, LONG_TRANSACTION);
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
      originalName: originalName(r.name),
    }));
  }

  /**
   * Brings credentials back to where they were, with their folders and environments if these were
   * deleted in the meantime. Returns them with the names that they have now.
   */
  async restoreDeletedSecrets(tenantId: string, projectId: string, secretIds: string[]) {
    await vaultStructureService.syncProjectStructure(tenantId, projectId);
    return prisma.$transaction(async tx => {
      const restored = await restoreFromRecycleBin(tx, { tenantId, projectId }, secretIds);
      await vaultStructureService.ensurePlaces(tx, tenantId, projectId, restored);
      return restored;
    }, LONG_TRANSACTION);
  }

  async restoreDeletedSecret(tenantId: string, secretId: string, projectId: string) {
    const [restored] = await this.restoreDeletedSecrets(tenantId, projectId, [secretId]);
    if (!restored) throw new Error('Deleted credential not found');
    return restored;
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
      originalName: originalName(deleted.name),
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
