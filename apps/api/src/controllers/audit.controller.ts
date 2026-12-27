import { Request, Response } from 'express';
import prisma from '../lib/prisma';
import { getAuthContext } from '../utils/request';
import { safeLogAuditEvent, verifyAuditChain } from '../services/audit.service';
import { tenantIdSchema, uuidSchema } from '../schemas/common-schema';
import { logger } from '../utils/logger';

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

function csvEscape(val: unknown): string {
  const str = val === null || val === undefined ? '' : String(val);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/** GET /api/v1/projects/:projectId/audit OR /api/v1/organizations/:tenantId/audit */
export async function listProjectAudit(req: Request, res: Response): Promise<void> {
  const tenantIdParam = req.params.tenantId || req.params.projectId;
  const orgCheck = tenantIdSchema.safeParse(tenantIdParam);
  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }

  const authCtx = getAuthContext(req);
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const limit = readLimit(req.query.limit);
  const rawPage = Number(req.query.page);
  const page = Number.isFinite(rawPage) && rawPage >= 1 ? Math.floor(rawPage) : 1;
  const skip = (page - 1) * limit;
  const action = typeof req.query.action === 'string' && req.query.action.trim()
    ? req.query.action.trim().toUpperCase()
    : undefined;
  const actorType = typeof req.query.actorType === 'string' && req.query.actorType.trim()
    ? req.query.actorType.trim().toUpperCase()
    : undefined;
  const resourceType = typeof req.query.resourceType === 'string' && req.query.resourceType.trim()
    ? req.query.resourceType.trim().toUpperCase()
    : undefined;

  const projectIdFilterRaw = typeof req.query.projectId === 'string' && req.query.projectId.trim()
    ? req.query.projectId.trim()
    : undefined;
  const projectCheck = projectIdFilterRaw ? uuidSchema.safeParse(projectIdFilterRaw) : null;
  if (projectCheck && !projectCheck.success) {
    res.status(400).json({ error: 'Invalid projectId filter' });
    return;
  }

  const from = readDate(req.query.from);
  const to = readDate(req.query.to);
  const createdAt =
    from || to
      ? {
          ...(from ? { gte: from } : {}),
          ...(to ? { lte: to } : {}),
        }
      : undefined;

  try {
    const whereClause = {
      tenantId: orgCheck.data,
      ...(projectCheck ? { projectId: projectCheck.data } : {}),
      ...(action ? { action } : {}),
      ...(actorType ? { actorType } : {}),
      ...(resourceType ? { resourceType } : {}),
      ...(createdAt ? { createdAt } : {}),
    };

    const [total, entries] = await Promise.all([
      prisma.auditLog.count({ where: whereClause }),
      prisma.auditLog.findMany({
        where: whereClause,
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        skip,
        take: limit,
        select: {
          id: true,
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
          project: { select: { id: true, name: true } },
        },
      }),
    ]);

    const userActorIds = Array.from(
      new Set(
        entries
          .filter(e => e.actorType === 'USER' && e.actorId)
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
        actorEmail: entry.actorId ? emailMap.get(entry.actorId) || null : null,
      })),
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.max(1, Math.ceil(total / limit)),
      },
      chainStatus: entries.length > 0 && entries.every(entry => !!entry.hmacHash) ? 'present' : 'empty',
      filters: {
        action: action || null,
        actorType: actorType || null,
        resourceType: resourceType || null,
        projectId: projectCheck?.data || null,
        from: from?.toISOString() || null,
        to: to?.toISOString() || null,
      },
    });
  } catch {
    logger.error('[Audit:List] Read failed', { tenantId: orgCheck.data });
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
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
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
        valid: (result as any)?.valid ?? true,
        checkedCount: (result as any)?.totalChecked ?? (result as any)?.checkedCount ?? null,
      },
    });
    res.json(result);
  } catch {
    res.status(500).json({ error: 'Failed to verify audit chain' });
  }
}

/** GET /api/v1/organizations/:tenantId/audit/export?format=csv|json */
export async function exportOrgAudit(req: Request, res: Response): Promise<void> {
  const orgCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }

  const authCtx = getAuthContext(req);
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const format = String(req.query.format || 'json').toLowerCase();
  try {
    const entries = await prisma.auditLog.findMany({
      where: { tenantId: orgCheck.data },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      take: 1000,
      include: { project: { select: { name: true } } },
    });

    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'AUDIT_EXPORT',
      resourceType: 'AUDIT_LOG',
      resourceId: orgCheck.data,
      metadata: { format, count: entries.length },
    });

    if (format === 'csv') {
      const header = ['id', 'timestamp', 'actorId', 'actorType', 'ipAddress', 'action', 'resourceType', 'resourceId', 'project', 'hmacHash', 'metadata'].join(',');
      const lines = entries.map(e =>
        [
          csvEscape(e.id),
          csvEscape(e.createdAt.toISOString()),
          csvEscape(e.actorId),
          csvEscape(e.actorType),
          csvEscape(e.ipAddress || ((e.metadata as Record<string, unknown> | null)?.ipAddress as string | undefined) || ''),
          csvEscape(e.action),
          csvEscape(e.resourceType),
          csvEscape(e.resourceId),
          csvEscape(e.project?.name || ''),
          csvEscape(e.hmacHash),
          csvEscape(JSON.stringify(e.metadata || {})),
        ].join(','),
      );
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="infra-vault-audit-${orgCheck.data.slice(0, 8)}.csv"`);
      res.send([header, ...lines].join('\n'));
      return;
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="infra-vault-audit-${orgCheck.data.slice(0, 8)}.json"`);
    res.send(JSON.stringify({ exportedAt: new Date().toISOString(), count: entries.length, entries }, null, 2));
  } catch {
    res.status(500).json({ error: 'Failed to export audit logs' });
  }
}
