import { createHmac, hkdfSync, randomUUID } from 'crypto';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { config } from '../config/env';
import { hashPassword } from '../utils/crypto';
import { logger } from '../utils/logger';
import { getRequestContext } from '../utils/request-context';
import { webhookService } from './webhook.service';

export interface AuditEventInput {
  tenantId?: string | null;
  projectId?: string | null;
  actorId: string;
  actorType?: string;
  action: string;
  resourceType: string;
  resourceId: string;
  ipAddress?: string | null;
  metadata?: Record<string, unknown>;
  /** Recorded like any other event, but not sent to alert channels, because another one sums it up. */
  silent?: boolean;
}

/** Everything that was refused or went wrong is recognized by its name, so no new kind of it is missed. */
export const isRefusal = (action: string): boolean =>
  /(^|_)(DENIED|FAILED|BLOCKED|LOCKED|REJECTED|REFUSED|REUSE)(_|$)/.test(action);

/** Chain for events that belong to the installation rather than to one organization. */
export const PLATFORM_CHAIN = 'platform';
const GENESIS = 'genesis';
const HEAD_NOT_ANCHORED = 'pending';

/** Fields a version 1 hash does not protect. Shown next to every verification result. */
export const LEGACY_FIELDS_NOT_COVERED = ['actorType', 'createdAt', 'ipAddress'] as const;

/**
 * Deterministic JSON serialization (sorted keys recursively) so PostgreSQL JSONB
 * round-trips always produce the exact same HMAC input during verification.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map(v => canonicalJson(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys
    .filter(k => obj[k] !== undefined)
    .map(k => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
    .join(',')}}`;
}

/**
 * Prefer the dedicated AUDIT_HMAC_SECRET; otherwise derive a domain-separated subkey so record
 * encryption and audit signing never share identical raw key material.
 */
export function deriveAuditSigningKey(masterKey: string): string {
  return createHmac('sha256', masterKey).update('infra-vault-audit-hmac-key-separation-v1').digest('hex');
}

function auditSigningKey(): string {
  if (config.AUDIT_HMAC_SECRET) return config.AUDIT_HMAC_SECRET;
  if (config.ENCRYPTION_MASTER_KEY) return deriveAuditSigningKey(config.ENCRYPTION_MASTER_KEY);
  throw new Error('Audit signing key is not configured');
}

// ─── Format 1 (existing records, verification only) ─────────────────────────

function computeLegacyHash(params: {
  tenantId: string | null;
  projectId: string | null;
  actorId: string | null;
  action: string;
  resourceType: string;
  resourceId: string;
  metadata: unknown;
  prevHash: string;
}): string {
  const hashInput = `${params.tenantId || 'global'}-${params.projectId || 'none'}-${params.actorId || 'system'}-${params.action}-${params.resourceType}-${params.resourceId}-${canonicalJson(params.metadata || {})}-${params.prevHash}`;
  return hashPassword(hashInput, auditSigningKey());
}

// ─── Format 2 ───────────────────────────────────────────────────────────────

export interface AuditRecordV2 {
  id: string;
  chainKey: string;
  sequence: number;
  createdAt: Date;
  projectRef: string | null;
  actorId: string | null;
  actorType: string;
  action: string;
  resourceType: string;
  resourceId: string;
  ipAddress: string | null;
  metadata: unknown;
  prevHash: string;
}

export function computeAuditHashV2(record: AuditRecordV2): string {
  const key = Buffer.from(hkdfSync('sha256', auditSigningKey(), 'infra-vault-audit', 'chain/v2', 32));
  return createHmac('sha256', key)
    .update(
      canonicalJson({
        version: 2,
        id: record.id,
        chainKey: record.chainKey,
        sequence: record.sequence,
        createdAt: record.createdAt.toISOString(),
        projectRef: record.projectRef,
        actorId: record.actorId,
        actorType: record.actorType,
        action: record.action,
        resourceType: record.resourceType,
        resourceId: record.resourceId,
        ipAddress: record.ipAddress,
        metadata: record.metadata ?? {},
        prevHash: record.prevHash,
      }),
    )
    .digest('hex');
}

/** What the database will hand back: plain JSON, without NUL characters PostgreSQL cannot store. */
function toStoredMetadata(metadata: Record<string, unknown>): Record<string, unknown> {
  return JSON.parse(
    JSON.stringify(metadata, (_key, value) => (typeof value === 'string' ? value.replace(/\0/g, '') : value)),
  ) as Record<string, unknown>;
}

// One writer per chain and process, so a burst of events waits here instead of holding one
// database connection each while waiting for the row lock.
const chainQueues = new Map<string, Promise<unknown>>();

function runInChainOrder<T>(chainKey: string, task: () => Promise<T>): Promise<T> {
  const previous = chainQueues.get(chainKey) ?? Promise.resolve();
  const current = previous.then(task, task);
  const settled = current.catch(() => undefined);
  chainQueues.set(chainKey, settled);
  void settled.then(() => {
    if (chainQueues.get(chainKey) === settled) chainQueues.delete(chainKey);
  });
  return current;
}

type ChainHead = {
  last_sequence: number;
  last_hash: string;
  pruned_sequence: number;
  pruned_hash: string | null;
  legacy_start_hash: string | null;
};

/** Locks the chain until the surrounding transaction ends, creating its head on first use. */
async function lockChainHead(tx: Prisma.TransactionClient, chainKey: string): Promise<ChainHead> {
  await tx.$executeRaw`
    INSERT INTO "audit_chain" ("chain_key", "last_sequence", "last_hash", "updated_at")
    VALUES (${chainKey}, 0, ${HEAD_NOT_ANCHORED}, CURRENT_TIMESTAMP)
    ON CONFLICT ("chain_key") DO NOTHING`;
  const [head] = await tx.$queryRaw<ChainHead[]>`
    SELECT "last_sequence", "last_hash", "pruned_sequence", "pruned_hash", "legacy_start_hash"
    FROM "audit_chain" WHERE "chain_key" = ${chainKey} FOR UPDATE`;

  if (head.last_hash === HEAD_NOT_ANCHORED) {
    // Continue from the newest record in the old format, so both parts form one chain.
    const lastLegacy = await tx.auditLog.findFirst({
      where: { hashVersion: 1, tenantId: chainKey === PLATFORM_CHAIN ? null : chainKey },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      select: { hmacHash: true },
    });
    head.last_hash = lastLegacy?.hmacHash || GENESIS;
  }
  return head;
}

const RETRYABLE_CODES = new Set(['P2002', 'P2024', 'P2028', 'P2034']);

async function withRetry<T>(task: () => Promise<T>, attempts = 5): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await task();
    } catch (err) {
      const code = (err as { code?: string })?.code;
      if (attempt >= attempts || !code || !RETRYABLE_CODES.has(code)) throw err;
      await new Promise(resolve => setTimeout(resolve, 20 * attempt + Math.random() * 30));
    }
  }
}

const TX_OPTIONS = { maxWait: 10_000, timeout: 20_000 };
const BATCH_TX_OPTIONS = { maxWait: 10_000, timeout: 60_000 };
const INSERT_BATCH = 500;

const chainOf = (tenantId: string | null | undefined): string => tenantId || PLATFORM_CHAIN;

/** An event as it is stored. Reads the current request, so it has to run while that is handled. */
function toRecord(input: AuditEventInput) {
  const reqCtx = getRequestContext();
  if (reqCtx && isRefusal(input.action)) reqCtx.refusalRecorded = true;
  return {
    tenantId: input.tenantId ?? null,
    projectId: input.projectId ?? null,
    actorId: input.actorId,
    actorType: input.actorType || 'USER',
    action: input.action,
    resourceType: input.resourceType,
    resourceId: input.resourceId.replace(/\0/g, ''),
    ipAddress: (input.ipAddress ?? reqCtx?.ipAddress ?? null) || null,
    metadata: toStoredMetadata({
      ...(reqCtx?.requestId ? { requestId: reqCtx.requestId } : {}),
      ...(input.metadata || {}),
    }),
  };
}

/**
 * The predecessor lookup, the new records and the new chain head belong to one transaction that
 * holds a lock on the chain. An interrupted write therefore leaves neither a gap nor a duplicate.
 */
async function appendToChain(tx: Prisma.TransactionClient, chainKey: string, records: Array<ReturnType<typeof toRecord>>) {
  const head = await lockChainHead(tx, chainKey);
  let sequence = head.last_sequence;
  let lastHash = head.last_hash;
  const createdAt = new Date();

  const rows = records.map(({ tenantId, projectId, ...event }) => {
    sequence += 1;
    const record: AuditRecordV2 = {
      ...event,
      id: randomUUID(),
      chainKey,
      sequence,
      createdAt,
      projectRef: projectId,
      prevHash: lastHash,
    };
    lastHash = computeAuditHashV2(record);
    return { ...record, metadata: event.metadata as Prisma.InputJsonObject, hashVersion: 2, hmacHash: lastHash, tenantId, projectId };
  });

  for (let start = 0; start < rows.length; start += INSERT_BATCH) {
    await tx.auditLog.createMany({ data: rows.slice(start, start + INSERT_BATCH) });
  }
  await tx.auditChain.update({ where: { chainKey }, data: { lastSequence: sequence, lastHash } });
  return rows;
}

type AuditRow = Awaited<ReturnType<typeof appendToChain>>[number];

function notifyAlertChannels(row: AuditRow): void {
  if (!row.tenantId) return;
  void webhookService.dispatchEvent(row.tenantId, row.action, {
    auditId: row.id,
    projectId: row.projectId,
    actorId: row.actorId,
    actorType: row.actorType,
    resourceType: row.resourceType,
    resourceId: row.resourceId,
    ipAddress: row.ipAddress,
    metadata: row.metadata,
  });
}

/** Write HMAC-chained audit log entries for one organization and trigger matching async webhooks. */
export async function logAuditEvents(inputs: AuditEventInput[]): Promise<AuditRow[]> {
  if (inputs.length === 0) return [];
  const records = inputs.map(toRecord);
  const chainKey = chainOf(records[0].tenantId);
  const rows = await runInChainOrder(chainKey, () =>
    withRetry(() =>
      prisma.$transaction(tx => appendToChain(tx, chainKey, records), records.length > 1 ? BATCH_TX_OPTIONS : TX_OPTIONS),
    ),
  );
  rows.filter((_row, index) => !inputs[index].silent).forEach(notifyAlertChannels);
  return rows;
}

export async function logAuditEvent(input: AuditEventInput): Promise<AuditRow> {
  const [row] = await logAuditEvents([input]);
  return row;
}

/**
 * Writes the entries inside the caller's transaction, so a change and its record exist together or
 * not at all. Has to be the last step: everybody else who writes to this chain waits until the
 * transaction ends. Returns a function that sends the alerts, to be called after the commit.
 */
export async function appendAuditEvents(tx: Prisma.TransactionClient, inputs: AuditEventInput[]): Promise<() => void> {
  const rows = await appendToChain(tx, chainOf(inputs[0].tenantId), inputs.map(toRecord));
  return () => rows.filter((_row, index) => !inputs[index].silent).forEach(notifyAlertChannels);
}

export async function safeLogAuditEvent(input: AuditEventInput): Promise<void> {
  try {
    await logAuditEvent(input);
  } catch (err) {
    logger.error('[Audit] Failed to persist audit entry', {
      action: input.action,
      resourceType: input.resourceType,
      error: err instanceof Error ? err.message : 'unknown',
    });
  }
}

// ─── Verification ───────────────────────────────────────────────────────────

export interface AuditChainReport {
  valid: boolean;
  totalChecked: number;
  brokenAtId?: string;
  verifiedAt: string;
  formats: {
    legacy: {
      count: number;
      valid: boolean;
      coverage: 'limited';
      fieldsNotCovered: readonly string[];
    };
    current: {
      count: number;
      valid: boolean;
      coverage: 'full';
      firstSequence: number | null;
      lastSequence: number | null;
    };
  };
  /** Set when retention has removed the oldest records; verification starts after this point. */
  prunedThroughSequence: number;
}

const VERIFY_BATCH = 1000;

export async function verifyAuditChain(tenantId: string | null): Promise<AuditChainReport> {
  const chainKey = tenantId || PLATFORM_CHAIN;
  const head = await prisma.auditChain.findUnique({ where: { chainKey } });
  let brokenAtId: string | undefined;

  // Format 1, in the order it was written.
  let legacyCount = 0;
  let legacyValid = true;
  let legacyHash = head?.legacyStartHash || GENESIS;
  let cursor: string | undefined;
  for (;;) {
    const rows = await prisma.auditLog.findMany({
      where: { tenantId, hashVersion: 1 },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      take: VERIFY_BATCH,
      ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
    });
    for (const row of rows) {
      legacyCount++;
      if (!legacyValid) continue;
      const expected = computeLegacyHash({
        tenantId: row.tenantId,
        projectId: row.projectId,
        actorId: row.actorId,
        action: row.action,
        resourceType: row.resourceType,
        resourceId: row.resourceId,
        metadata: row.metadata || {},
        prevHash: legacyHash,
      });
      if (row.hmacHash !== expected) {
        legacyValid = false;
        brokenAtId ??= row.id;
      } else {
        legacyHash = row.hmacHash;
      }
    }
    if (rows.length < VERIFY_BATCH) break;
    cursor = rows[rows.length - 1].id;
  }

  // Format 2, by sequence. Numbers must continue without a gap up to the recorded chain head.
  let currentCount = 0;
  let currentValid = true;
  const prunedThroughSequence = head?.prunedSequence ?? 0;
  let sequence = prunedThroughSequence;
  let prevHash = head?.prunedHash ?? null;
  let firstSequence: number | null = null;
  for (;;) {
    const rows = await prisma.auditLog.findMany({
      where: { chainKey, hashVersion: 2, sequence: { gt: sequence } },
      orderBy: { sequence: 'asc' },
      take: VERIFY_BATCH,
    });
    let broken = false;
    for (const row of rows) {
      if (prevHash === null) {
        // First record of this format: it must continue the records before it.
        prevHash = legacyCount > 0 && legacyValid ? legacyHash : row.prevHash;
      }
      const expected = computeAuditHashV2({
        id: row.id,
        chainKey,
        sequence: sequence + 1,
        createdAt: row.createdAt,
        projectRef: row.projectRef,
        actorId: row.actorId,
        actorType: row.actorType,
        action: row.action,
        resourceType: row.resourceType,
        resourceId: row.resourceId,
        ipAddress: row.ipAddress,
        metadata: row.metadata,
        prevHash: prevHash as string,
      });
      // The display columns may only differ from the signed ones because the organization or
      // project was deleted, which clears them.
      const labelsMatch =
        (row.tenantId === null || row.tenantId === chainKey) &&
        (row.projectId === null || row.projectId === row.projectRef);
      if (row.hmacHash !== expected || !labelsMatch) {
        brokenAtId ??= row.id;
        currentValid = false;
        broken = true;
        break;
      }
      currentCount++;
      sequence += 1;
      firstSequence ??= sequence;
      prevHash = row.hmacHash;
    }
    if (broken || rows.length < VERIFY_BATCH) break;
  }

  if (currentValid && head) {
    // Records removed from the end. The head may have moved on while this was running.
    const latest = await prisma.auditLog.count({
      where: { chainKey, hashVersion: 2, sequence: { gt: prunedThroughSequence, lte: head.lastSequence } },
    });
    if (latest !== head.lastSequence - prunedThroughSequence) currentValid = false;
  }

  return {
    valid: legacyValid && currentValid,
    totalChecked: legacyCount + currentCount,
    ...(brokenAtId ? { brokenAtId } : {}),
    verifiedAt: new Date().toISOString(),
    formats: {
      legacy: {
        count: legacyCount,
        valid: legacyValid,
        coverage: 'limited',
        fieldsNotCovered: LEGACY_FIELDS_NOT_COVERED,
      },
      current: {
        count: currentCount,
        valid: currentValid,
        coverage: 'full',
        firstSequence,
        lastSequence: currentCount > 0 ? sequence : null,
      },
    },
    prunedThroughSequence,
  };
}

// ─── Retention ──────────────────────────────────────────────────────────────

/**
 * Delete records older than `cutoff` from one chain and remember where it was cut, so what is
 * left can still be verified. The newest record always stays.
 */
export async function pruneAuditChain(tenantId: string | null, cutoff: Date): Promise<number> {
  const chainKey = tenantId || PLATFORM_CHAIN;
  return runInChainOrder(chainKey, () =>
    withRetry(() =>
      prisma.$transaction(async tx => {
        await lockChainHead(tx, chainKey);
        let removed = 0;

        const legacyKept = await tx.auditLog.findFirst({
          where: { tenantId, hashVersion: 1, createdAt: { gte: cutoff } },
          orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
          select: { id: true, createdAt: true },
        });
        const legacyRange: Prisma.AuditLogWhereInput = {
          tenantId,
          hashVersion: 1,
          createdAt: { lt: cutoff },
        };
        const lastLegacyRemoved = await tx.auditLog.findFirst({
          where: legacyRange,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          select: { hmacHash: true },
        });
        const currentExists = await tx.auditLog.findFirst({ where: { chainKey, hashVersion: 2 }, select: { id: true } });
        if (lastLegacyRemoved && (legacyKept || currentExists)) {
          removed += (await tx.auditLog.deleteMany({ where: legacyRange })).count;
          await tx.auditChain.update({
            where: { chainKey },
            data: { legacyStartHash: legacyKept ? lastLegacyRemoved.hmacHash : null },
          });
        }

        // Cut the numbered records at a sequence, never by date alone: the remainder must be
        // one contiguous run.
        const newest = await tx.auditLog.findFirst({
          where: { chainKey, hashVersion: 2 },
          orderBy: { sequence: 'desc' },
          select: { sequence: true },
        });
        const firstKept = await tx.auditLog.findFirst({
          where: { chainKey, hashVersion: 2, createdAt: { gte: cutoff } },
          orderBy: { sequence: 'asc' },
          select: { sequence: true },
        });
        const keepFrom = firstKept?.sequence ?? newest?.sequence;
        if (keepFrom && keepFrom > 1) {
          const lastRemoved = await tx.auditLog.findFirst({
            where: { chainKey, hashVersion: 2, sequence: { lt: keepFrom } },
            orderBy: { sequence: 'desc' },
            select: { sequence: true, hmacHash: true },
          });
          if (lastRemoved?.sequence) {
            removed += (
              await tx.auditLog.deleteMany({
                where: { chainKey, hashVersion: 2, sequence: { lte: lastRemoved.sequence } },
              })
            ).count;
            await tx.auditChain.update({
              where: { chainKey },
              data: { prunedSequence: lastRemoved.sequence, prunedHash: lastRemoved.hmacHash },
            });
          }
        }
        return removed;
      }, { maxWait: 10_000, timeout: 60_000 }),
    ),
  );
}
