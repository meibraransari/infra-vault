import { Readable } from 'stream';
import { pipeline } from 'stream/promises';
import { Request, Response } from 'express';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { getAuthContext, isActiveTenant } from '../utils/request';
import { PermissionKey } from '../config/permissions';
import { AuthContext } from '../middlewares/auth';
import { auditDenial } from '../middlewares/rbac';
import { loadMemberAuthority } from '../services/access-policy';
import { csvLine } from '../utils/csv';
import { safeLogAuditEvent, verifyAuditChain } from '../services/audit.service';
import { tenantIdSchema, uuidSchema } from '../schemas/common-schema';
import { logger } from '../utils/logger';

/** Far beyond the last page of any log, but still a number that the database accepts. */
const MAX_PAGE = 1_000_000;

function readLimit(raw: unknown): number {
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) return 50;
  return Math.min(500, Math.max(1, Math.floor(parsed)));
}

function readDate(raw: unknown): Date | undefined {
  if (!raw || typeof raw !== 'string') return undefined;
  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) return undefined;
  return date;
}

/**
 * `scope=all` adds the other organizations in which the caller may read the audit log themselves.
 * `notExportable` are the names of those among them whose log they may read, but not export.
 * Records that belong to no organization concern the whole installation: platform administrators only.
 */
async function resolveAuditScopeWhere(
  authCtx: AuthContext,
  activeTenantId: string,
  requestedScope: string,
): Promise<{ where: Prisma.AuditLogWhereInput; effectiveScope: 'org' | 'all'; notExportable: string[] }> {
  if (requestedScope !== 'all' || authCtx.actorType !== 'USER') {
    return { where: { tenantId: activeTenantId }, effectiveScope: 'org', notExportable: [] };
  }

  const memberships = await prisma.userTenant.findMany({
    where: { userId: authCtx.actorId, tenantId: { not: activeTenantId } },
    select: { tenant: { select: { id: true, name: true } } },
  });
  const others = await Promise.all(
    memberships.map(async ({ tenant }) => {
      const authority = await loadMemberAuthority(authCtx.actorId, tenant.id);
      const isOwner = authority?.role === 'OWNER' && !authority.customRoleId;
      const holds = (permission: PermissionKey) => isOwner || Boolean(authority?.permissions.includes(permission));
      return { ...tenant, mayRead: holds('read_audit'), mayExport: holds('verify_audit') };
    }),
  );
  const readable = others.filter(({ mayRead }) => mayRead);
  const inTenants = { tenantId: { in: [activeTenantId, ...readable.map(({ id }) => id)] } };
  return {
    where: authCtx.isPlatformAdmin ? { OR: [inTenants, { tenantId: null }] } : inTenants,
    effectiveScope: 'all',
    notExportable: readable.filter(({ mayExport }) => !mayExport).map(({ name }) => name),
  };
}

const readText = (raw: unknown): string | undefined => (typeof raw === 'string' && raw.trim() ? raw.trim() : undefined);

/** Checks the organization of a request and reads its filters. Answers it and returns null if one of them is not valid. */
function readAuditRequest(req: Request, res: Response) {
  const tenantId = tenantIdSchema.safeParse(req.params.tenantId || req.params.projectId);
  if (!tenantId.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return null;
  }
  const authCtx = getAuthContext(req);
  if (!isActiveTenant(authCtx, tenantId.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return null;
  }
  const projectId = readText(req.query.projectId);
  if (projectId && !uuidSchema.safeParse(projectId).success) {
    res.status(400).json({ error: 'Invalid projectId filter' });
    return null;
  }
  return {
    authCtx,
    tenantId: tenantId.data,
    filters: {
      action: readText(req.query.action)?.toUpperCase(),
      actorType: readText(req.query.actorType)?.toUpperCase(),
      resourceType: readText(req.query.resourceType)?.toUpperCase(),
      projectId,
      from: readDate(req.query.from),
      to: readDate(req.query.to),
    },
  };
}

type AuditRequest = NonNullable<ReturnType<typeof readAuditRequest>>;

/** The entries a request asks for, and what the answer says about the filters. */
async function selectEntries({ authCtx, tenantId, filters: { from, to, ...filters } }: AuditRequest, requestedScope: unknown) {
  const { where, effectiveScope: scope, notExportable } = await resolveAuditScopeWhere(
    authCtx,
    tenantId,
    requestedScope === 'all' ? 'all' : 'org',
  );
  return {
    notExportable,
    where: { ...where, ...filters, ...(from || to ? { createdAt: { gte: from, lte: to } } : {}) } satisfies Prisma.AuditLogWhereInput,
    applied: {
      scope,
      action: filters.action ?? null,
      actorType: filters.actorType ?? null,
      resourceType: filters.resourceType ?? null,
      projectId: filters.projectId ?? null,
      from: from?.toISOString() ?? null,
      to: to?.toISOString() ?? null,
    },
  };
}

/** GET /api/v1/projects/:projectId/audit OR /api/v1/organizations/:tenantId/audit */
export async function listProjectAudit(req: Request, res: Response): Promise<void> {
  const request = readAuditRequest(req, res);
  if (!request) return;

  const limit = readLimit(req.query.limit);
  const rawPage = Number(req.query.page);
  const page = rawPage >= 1 ? Math.floor(Math.min(rawPage, MAX_PAGE)) : 1;
  const skip = (page - 1) * limit;

  try {
    const { where: whereClause, applied } = await selectEntries(request, req.query.scope);

    const [total, entries] = await Promise.all([
      prisma.auditLog.count({ where: whereClause }),
      prisma.auditLog.findMany({
        where: whereClause,
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        skip,
        take: limit,
        select: {
          id: true,
          tenantId: true,
          actorId: true,
          actorType: true,
          action: true,
          resourceType: true,
          resourceId: true,
          ipAddress: true,
          projectId: true,
          metadata: true,
          hmacHash: true,
          createdAt: true,
          tenant: { select: { id: true, name: true } },
          project: { select: { id: true, name: true } },
        },
      }),
    ]);

    const userActorIds = Array.from(
      new Set(
        entries
          .filter(e => e.actorType === 'USER' && e.actorId && /^[0-9a-f-]{36}$/i.test(e.actorId))
          .map(e => e.actorId as string),
      ),
    );
    const users = userActorIds.length
      ? await prisma.user.findMany({
          where: { id: { in: userActorIds } },
          select: { id: true, email: true },
        })
      : [];
    const emailMap = new Map(users.map(u => [u.id, u.email]));

    res.json({
      data: entries.map(entry => ({
        ...entry,
        ipAddress: entry.ipAddress || ((entry.metadata as Record<string, unknown> | null)?.ipAddress as string | undefined) || null,
        actorEmail:
          (entry.actorId && emailMap.get(entry.actorId)) ||
          (entry.actorId && entry.actorId.includes('@') ? entry.actorId : null),
      })),
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.max(1, Math.ceil(total / limit)),
      },
      chainStatus: entries.length > 0 && entries.every(entry => !!entry.hmacHash) ? 'present' : 'empty',
      scope: applied.scope,
      filters: applied,
    });
  } catch {
    logger.error('[Audit:List] Read failed', { tenantId: request.tenantId });
    res.status(500).json({ error: 'Failed to read audit logs' });
  }
}

/** GET /api/v1/organizations/:tenantId/audit/verify */
export async function verifyOrgAuditChain(req: Request, res: Response): Promise<void> {
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }

  const authCtx = getAuthContext(req);
  if (!isActiveTenant(authCtx, orgCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const result = await verifyAuditChain(orgCheck.data);
    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'AUDIT_VERIFY',
      resourceType: 'AUDIT_CHAIN',
      resourceId: orgCheck.data,
      metadata: {
        valid: result.valid,
        checkedCount: result.totalChecked,
      },
    });
    res.json(result);
  } catch {
    res.status(500).json({ error: 'Failed to verify audit chain' });
  }
}

// ─── The log as a file ──────────────────────────────────────────────────────

/** The newest entries up to this number fit into one file. The answer says how many older ones did not. */
const MAX_FILE_ENTRIES = 100_000;
const FILE_STEP = 1_000;

/** Newest first, in steps, so that a long log never has to fit into the memory as a whole. */
async function* readInSteps(where: Prisma.AuditLogWhereInput, count: number) {
  let last: { id: string; createdAt: Date } | undefined;
  for (let left = count; left > 0; left -= FILE_STEP) {
    const older = last && { OR: [{ createdAt: { lt: last.createdAt } }, { createdAt: last.createdAt, id: { lt: last.id } }] };
    const entries = await prisma.auditLog.findMany({
      where: older ? { AND: [where, older] } : where,
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      take: Math.min(left, FILE_STEP),
      include: {
        tenant: { select: { name: true } },
        project: { select: { name: true } },
      },
    });
    if (entries.length === 0) return;
    yield entries;
    last = entries[entries.length - 1];
  }
}

type Steps = ReturnType<typeof readInSteps>;

const CSV_HEADER = ['id', 'timestamp', 'organization', 'actorId', 'actorType', 'ipAddress', 'action', 'resourceType', 'resourceId', 'project', 'hmacHash', 'metadata'];

async function* writeCsv(steps: Steps) {
  yield CSV_HEADER.join(',');
  for await (const entries of steps) {
    const lines = entries.map(e =>
      csvLine([
        e.id,
        e.createdAt.toISOString(),
        e.tenant?.name || 'Global System',
        e.actorId,
        e.actorType,
        e.ipAddress || ((e.metadata as Record<string, unknown> | null)?.ipAddress as string | undefined) || '',
        e.action,
        e.resourceType,
        e.resourceId,
        e.project?.name || '',
        e.hmacHash,
        JSON.stringify(e.metadata || {}),
      ]),
    );
    yield `\n${lines.join('\n')}`;
  }
}

async function* writeJson(steps: Steps, leftOut: number) {
  let count = 0;
  yield `{\n"exportedAt": ${JSON.stringify(new Date().toISOString())},\n"entries": [`;
  for await (const entries of steps) {
    yield `${count > 0 ? ',' : ''}\n${entries.map(entry => JSON.stringify(entry)).join(',\n')}`;
    count += entries.length;
  }
  yield `\n],\n"count": ${count},\n"leftOut": ${leftOut}\n}\n`;
}

/** GET /api/v1/organizations/:tenantId/audit/export?format=csv|json, with the filters of the list */
export async function exportOrgAudit(req: Request, res: Response): Promise<void> {
  const request = readAuditRequest(req, res);
  if (!request) return;

  const { authCtx, tenantId } = request;
  const format = String(req.query.format || 'json').toLowerCase() === 'csv' ? 'csv' : 'json';
  const limit = Math.min(Number(req.query.limit) >= 1 ? Math.floor(Number(req.query.limit)) : MAX_FILE_ENTRIES, MAX_FILE_ENTRIES);
  try {
    const { where, applied, notExportable } = await selectEntries(request, req.query.scope);
    if (notExportable.length > 0) {
      // Leaving these organizations out would make the file look complete
      await auditDenial(req, authCtx, { reason: 'no right to export the audit log', organizations: notExportable });
      res.status(403).json({
        error: `Your role in ${notExportable.map(name => `"${name}"`).join(', ')} does not include exporting the audit log. Choose "Active Organization Only" to export one organization at a time.`,
        code: 'AUDIT_EXPORT_NOT_ALLOWED',
      });
      return;
    }
    // What is recorded from now on, the entry below included, is not part of the file
    const upToNow = { AND: [where, { createdAt: { lte: new Date() } }] };
    const total = await prisma.auditLog.count({ where: upToNow });
    const count = Math.min(total, limit);
    const leftOut = total - count;

    await safeLogAuditEvent({
      tenantId,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'AUDIT_EXPORT',
      resourceType: 'AUDIT_LOG',
      resourceId: tenantId,
      metadata: { format, count, leftOut, ...applied },
    });

    res.setHeader('Content-Type', format === 'csv' ? 'text/csv; charset=utf-8' : 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="infra-vault-audit-${tenantId.slice(0, 8)}.${format}"`);
    res.setHeader('X-Left-Out', leftOut);
    const steps = readInSteps(upToNow, count);
    // If something fails on the way the connection breaks off, so nobody takes a part for the whole
    await pipeline(Readable.from(format === 'csv' ? writeCsv(steps) : writeJson(steps, leftOut)), res);
  } catch (err) {
    logger.error('[Audit:Export] Failed', { tenantId, error: (err as { code?: string }).code || 'unknown' });
    if (!res.headersSent) res.status(500).json({ error: 'Failed to export audit logs' });
  }
}
