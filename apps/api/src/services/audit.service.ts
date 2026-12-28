import { createHmac } from 'crypto';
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
}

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

function computeAuditHash(params: {
  tenantId: string | null;
  projectId: string | null;
  actorId: string | null;
  action: string;
  resourceType: string;
  resourceId: string;
  metadata: unknown;
  prevHash: string;
}): string {
  // Prefer dedicated AUDIT_HMAC_SECRET; otherwise derive a domain-separated HMAC subkey so
  // AES-256-GCM KEK encryption and immutable audit log signing never share identical raw key material.
  const signingKey = config.AUDIT_HMAC_SECRET
    ? config.AUDIT_HMAC_SECRET
    : config.ENCRYPTION_MASTER_KEY
      ? createHmac('sha256', config.ENCRYPTION_MASTER_KEY)
          .update('infra-vault-audit-hmac-key-separation-v1')
          .digest('hex')
      : '';
  if (!signingKey) {
    throw new Error('Audit signing key is not configured');
  }
  const hashInput = `${params.tenantId || 'global'}-${params.projectId || 'none'}-${params.actorId || 'system'}-${params.action}-${params.resourceType}-${params.resourceId}-${canonicalJson(params.metadata || {})}-${params.prevHash}`;
  return hashPassword(hashInput, signingKey);
}

/**
 * Write an HMAC-chained audit log entry and trigger matching async webhooks.
 */
export async function logAuditEvent(input: AuditEventInput) {
  const tenantId = input.tenantId ?? null;
  const projectId = input.projectId ?? null;
  const actorType = input.actorType || 'USER';
  const reqCtx = getRequestContext();
  const resolvedIp = (input.ipAddress ?? reqCtx?.ipAddress ?? null) || null;
  const rawMetadata = input.metadata || {};
  const metadata =
    resolvedIp && rawMetadata.ipAddress === undefined &&
    (input.action.startsWith('LOGIN') ||
      input.action === 'LOGOUT' ||
      input.action === 'REGISTER' ||
      input.action.startsWith('OTP_') ||
      input.action.startsWith('SESSION') ||
      input.action.startsWith('TOTP_') ||
      input.action === 'PASSWORD_CHANGE' ||
      input.action === 'PASSPORT_LOGIN')
      ? { ...rawMetadata, ipAddress: resolvedIp }
      : rawMetadata;

  const prevLog = await prisma.auditLog.findFirst({
    where: tenantId ? { tenantId } : { tenantId: null },
    orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    take: 1,
  });

  const prevHash = prevLog?.hmacHash || 'genesis';
  const newHash = computeAuditHash({
    tenantId,
    projectId,
    actorId: input.actorId,
    action: input.action,
    resourceType: input.resourceType,
    resourceId: input.resourceId,
    metadata,
    prevHash,
  });

  const created = await prisma.auditLog.create({
    data: {
      tenantId,
      projectId,
      actorId: input.actorId,
      actorType,
      action: input.action,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      ipAddress: resolvedIp,
      metadata: metadata as any,
      hmacHash: newHash,
    },
  });

  if (tenantId) {
    void webhookService.dispatchEvent(tenantId, input.action, {
      auditId: created.id,
      projectId,
      actorId: input.actorId,
      actorType,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      ipAddress: resolvedIp,
      metadata,
    });
  }

  return created;
}

export async function safeLogAuditEvent(input: AuditEventInput): Promise<void> {
  try {
    await logAuditEvent(input);
  } catch (err) {
    logger.warn('[Audit] Failed to persist audit entry', {
      action: input.action,
      resourceType: input.resourceType,
      error: err instanceof Error ? err.message : 'unknown',
    });
  }
}

export async function verifyAuditChain(tenantId: string): Promise<{
  valid: boolean;
  totalChecked: number;
  brokenAtId?: string;
  verifiedAt: string;
}> {
  const rows = await prisma.auditLog.findMany({
    where: { tenantId },
    orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    select: {
      id: true,
      tenantId: true,
      projectId: true,
      actorId: true,
      action: true,
      resourceType: true,
      resourceId: true,
      metadata: true,
      hmacHash: true,
    },
  });

  let prevHash = 'genesis';
  for (const row of rows) {
    const expected = computeAuditHash({
      tenantId: row.tenantId,
      projectId: row.projectId,
      actorId: row.actorId,
      action: row.action,
      resourceType: row.resourceType,
      resourceId: row.resourceId,
      metadata: row.metadata || {},
      prevHash,
    });

    if (row.hmacHash !== expected) {
      return {
        valid: false,
        totalChecked: rows.length,
        brokenAtId: row.id,
        verifiedAt: new Date().toISOString(),
      };
    }
    prevHash = row.hmacHash;
  }

  return {
    valid: true,
    totalChecked: rows.length,
    verifiedAt: new Date().toISOString(),
  };
}
