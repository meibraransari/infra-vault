import { Request, Response } from 'express';
import { randomBytes } from 'crypto';
import prisma from '../lib/prisma';
import { getAuthContext } from '../utils/request';
import { safeLogAuditEvent } from '../services/audit.service';
import {
  BUILTIN_ROLE_DESCRIPTIONS,
  BUILTIN_ROLE_PERMISSIONS,
  PERMISSION_CATALOG,
  VALID_PERMISSION_KEYS,
} from '../config/permissions';
import {
  createCustomRoleSchema,
  tenantIdSchema,
  updateCustomRoleSchema,
  uuidSchema,
} from '../schemas/common-schema';

function slugifyRoleName(name: string): string {
  return (
    name
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'role'
  );
}

/** GET /api/v1/organizations/:tenantId/roles */
export async function listOrgRoles(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const [customRoles, builtinCounts] = await Promise.all([
      prisma.customRole.findMany({
        where: { tenantId: tenantCheck.data },
        orderBy: { createdAt: 'asc' },
        include: {
          _count: { select: { memberships: true } },
        },
      }),
      prisma.userTenant.groupBy({
        by: ['role'],
        where: { tenantId: tenantCheck.data, customRoleId: null },
        _count: { role: true },
      }),
    ]);

    const countMap = new Map(builtinCounts.map(b => [b.role, b._count.role]));

    const builtinRoles = ['OWNER', 'ADMIN', 'AUDITOR', 'USER'].map(key => ({
      id: key,
      name: BUILTIN_ROLE_DESCRIPTIONS[key].label,
      slug: key.toLowerCase(),
      description: BUILTIN_ROLE_DESCRIPTIONS[key].summary,
      baseRole: key,
      color: BUILTIN_ROLE_DESCRIPTIONS[key].color,
      permissions: BUILTIN_ROLE_PERMISSIONS[key] || [],
      isSystem: true,
      memberCount: countMap.get(key as any) || 0,
    }));

    res.json({
      builtinRoles,
      customRoles: customRoles.map(r => ({
        id: r.id,
        name: r.name,
        slug: r.slug,
        description: r.description,
        baseRole: r.baseRole,
        color: r.color,
        permissions: r.permissions,
        isSystem: false,
        memberCount: r._count.memberships,
        createdAt: r.createdAt,
        updatedAt: r.updatedAt,
      })),
      permissionCatalog: PERMISSION_CATALOG,
    });
  } catch {
    res.status(500).json({ error: 'Failed to list organization roles' });
  }
}

/** POST /api/v1/organizations/:tenantId/roles */
export async function createCustomRole(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = createCustomRoleSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid custom role payload', details: parsed.error.flatten() });
    return;
  }

  const invalidPerms = parsed.data.permissions.filter(p => !VALID_PERMISSION_KEYS.has(p));
  if (invalidPerms.length > 0) {
    res.status(400).json({ error: `Unknown permissions: ${invalidPerms.join(', ')}` });
    return;
  }

  try {
    const slug = `${slugifyRoleName(parsed.data.name)}-${randomBytes(2).toString('hex')}`;
    const role = await prisma.customRole.create({
      data: {
        tenantId: tenantCheck.data,
        name: parsed.data.name,
        slug,
        description: parsed.data.description?.trim() || null,
        baseRole: parsed.data.baseRole as any,
        color: parsed.data.color || '#2dd4bf',
        permissions: Array.from(new Set(parsed.data.permissions)),
      },
    });

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'ROLE_CREATE',
      resourceType: 'CUSTOM_ROLE',
      resourceId: role.id,
      metadata: {
        name: role.name,
        baseRole: role.baseRole,
        permissions: role.permissions,
      },
    });

    res.status(201).json({
      role: {
        ...role,
        isSystem: false,
        memberCount: 0,
      },
    });
  } catch {
    res.status(500).json({ error: 'Failed to create custom role' });
  }
}

/** PATCH /api/v1/organizations/:tenantId/roles/:roleId */
export async function updateCustomRole(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(req.params.tenantId);
  const roleCheck = uuidSchema.safeParse(req.params.roleId);
  if (!tenantCheck.success || !roleCheck.success) {
    res.status(400).json({ error: 'Invalid organization or role ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = updateCustomRoleSchema.safeParse(req.body);
  if (!parsed.success || Object.keys(parsed.data).length === 0) {
    res.status(400).json({ error: 'Invalid role update payload', details: parsed.error?.flatten() });
    return;
  }

  if (parsed.data.permissions) {
    const invalidPerms = parsed.data.permissions.filter(p => !VALID_PERMISSION_KEYS.has(p));
    if (invalidPerms.length > 0) {
      res.status(400).json({ error: `Unknown permissions: ${invalidPerms.join(', ')}` });
      return;
    }
  }

  try {
    const existing = await prisma.customRole.findFirst({
      where: { id: roleCheck.data, tenantId: tenantCheck.data },
    });
    if (!existing) {
      res.status(404).json({ error: 'Custom role not found' });
      return;
    }

    const updated = await prisma.customRole.update({
      where: { id: existing.id },
      data: {
        ...(parsed.data.name ? { name: parsed.data.name } : {}),
        ...(parsed.data.description !== undefined ? { description: parsed.data.description || null } : {}),
        ...(parsed.data.baseRole ? { baseRole: parsed.data.baseRole as any } : {}),
        ...(parsed.data.color ? { color: parsed.data.color } : {}),
        ...(parsed.data.permissions ? { permissions: Array.from(new Set(parsed.data.permissions)) } : {}),
      },
      include: { _count: { select: { memberships: true } } },
    });

    if (parsed.data.baseRole) {
      await prisma.userTenant.updateMany({
        where: { tenantId: tenantCheck.data, customRoleId: updated.id },
        data: { role: updated.baseRole },
      });
    }

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'ROLE_UPDATE',
      resourceType: 'CUSTOM_ROLE',
      resourceId: updated.id,
      metadata: {
        name: updated.name,
        baseRole: updated.baseRole,
        permissions: updated.permissions,
      },
    });

    res.json({
      role: {
        ...updated,
        isSystem: false,
        memberCount: updated._count.memberships,
      },
    });
  } catch {
    res.status(500).json({ error: 'Failed to update custom role' });
  }
}

/** DELETE /api/v1/organizations/:tenantId/roles/:roleId */
export async function deleteCustomRole(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(req.params.tenantId);
  const roleCheck = uuidSchema.safeParse(req.params.roleId);
  if (!tenantCheck.success || !roleCheck.success) {
    res.status(400).json({ error: 'Invalid organization or role ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const existing = await prisma.customRole.findFirst({
      where: { id: roleCheck.data, tenantId: tenantCheck.data },
    });
    if (!existing) {
      res.status(404).json({ error: 'Custom role not found' });
      return;
    }

    await prisma.userTenant.updateMany({
      where: { tenantId: tenantCheck.data, customRoleId: existing.id },
      data: { customRoleId: null, role: 'USER' },
    });

    await prisma.customRole.delete({ where: { id: existing.id } });

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'ROLE_DELETE',
      resourceType: 'CUSTOM_ROLE',
      resourceId: existing.id,
      metadata: { name: existing.name },
    });

    res.json({ success: true });
  } catch {
    res.status(500).json({ error: 'Failed to delete custom role' });
  }
}
