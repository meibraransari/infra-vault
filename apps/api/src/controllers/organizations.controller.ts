/**
 * Organizations Controller — Multi-Organization Administration & Member RBAC
 *
 * Constraint: Restricts outputting encryptedData or decrypted payloads.
 * All queries enforce organization isolation via tenantId.
 */

import { Request, Response } from 'express';
import { Prisma } from '@prisma/client';
import { config } from '../config/env';
import { secretService } from '../services/secret-service';
import { authService } from '../services/user-auth';
import { shareService } from '../services/share.service';
import { liveSessionFilter, sessionManagerService } from '../services/session-manager.service';
import {
  BUILTIN_ROLE_PERMISSIONS,
  computeEffectivePermissions,
  VALID_PERMISSION_KEYS,
} from '../config/permissions';
import {
  canGrantAccess,
  canManageMember,
  loadMemberAuthority,
  PolicyDecision,
  resolveRoleGrant,
} from '../services/access-policy';
import { builtinRolesService } from '../services/builtin-roles.service';
import { systemSettingsService } from '../services/system-settings.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { summarizeTransfers } from '../services/transfer-metrics.service';
import prisma from '../lib/prisma';
import { getAuthContext, isActiveTenant } from '../utils/request';
import { listAccessibleProjectIds, listVisibleProjects } from '../utils/project-access';
import { logger } from '../utils/logger';
import { sendList } from '../utils/send-list';
import {
  createOrganizationSchema,
  inviteUserRequestSchema,
  resetMemberPasswordSchema,
  tenantIdSchema,
  tenantSettingsSchema,
  updateMemberPermissionsSchema,
  updateOrgMemberRoleSchema,
  updateOrganizationSchema,
  uuidSchema,
} from '../schemas/common-schema';

/** Changes to who owns an organization run one after the other, so two of them cannot remove the last owner. */
async function withOwnerLock<T>(tenantId: string, change: (tx: Prisma.TransactionClient) => Promise<T>): Promise<T> {
  return prisma.$transaction(async tx => {
    await tx.$queryRaw`SELECT id FROM "Tenant" WHERE id = ${tenantId} FOR UPDATE`;
    return change(tx);
  });
}

const isLastOwner = async (tx: Prisma.TransactionClient, tenantId: string, userId: string): Promise<boolean> =>
  (await tx.userTenant.count({ where: { tenantId, role: 'OWNER', userId: { not: userId } } })) === 0;

async function refuseMemberChange(
  res: Response,
  event: { tenantId: string; actorId: string; targetUserId: string; attempted: string },
  decision: Extract<PolicyDecision, { allowed: false }>,
): Promise<void> {
  await safeLogAuditEvent({
    tenantId: event.tenantId,
    actorId: event.actorId,
    actorType: 'USER',
    action: 'MEMBER_CHANGE_DENIED',
    resourceType: 'ORGANIZATION_MEMBER',
    resourceId: event.targetUserId,
    metadata: { attempted: event.attempted, reason: decision.reason },
  });
  res.status(decision.status).json({ error: decision.reason });
}

/** GET /api/v1/organizations */
export async function listOrganizations(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Only human users can list organizations' });
    return;
  }

  try {
    const organizations = await authService.getUserOrganizations(authCtx.actorId);
    res.json({ data: organizations });
  } catch {
    res.status(500).json({ error: 'Failed to list organizations' });
  }
}

/** POST /api/v1/organizations */
export async function createOrganization(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Only human users can create organizations' });
    return;
  }

  const parsed = createOrganizationSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid organization payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const organization = await authService.createOrganization(
      authCtx.actorId,
      parsed.data.name,
      parsed.data.defaultProjectName,
      {
        description: parsed.data.description,
        icon: parsed.data.icon,
        imageUrl: parsed.data.imageUrl,
      },
    );
    res.status(201).json({ organization });
  } catch {
    res.status(500).json({ error: 'Failed to create organization' });
  }
}

/** GET /api/v1/organizations/:tenantId */
export async function getOrganizationDetails(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const org = await prisma.tenant.findUnique({
      where: { id: tenantCheck.data },
      include: {
        _count: {
          select: {
            projects: { where: { isDeleted: false } },
            memberships: true,
            secrets: { where: { isDeleted: false, OR: [{ projectId: null }, { project: { isDeleted: false } }] } },
            credentialShares: { where: { revokedAt: null } },
            folderShares: { where: { revokedAt: null } },
          },
        },
      },
    });
    if (!org) {
      res.status(404).json({ error: 'Organization not found' });
      return;
    }

    res.json({
      organization: {
        id: org.id,
        name: org.name,
        slug: org.slug,
        description: org.description,
        icon: org.icon,
        imageUrl: org.imageUrl,
        role: authCtx.orgRole || 'USER',
        createdAt: org.createdAt,
        updatedAt: org.updatedAt,
        counts: org._count,
      },
    });
  } catch {
    res.status(500).json({ error: 'Failed to load organization details' });
  }
}

/** PATCH /api/v1/organizations/:tenantId */
export async function updateOrganization(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = updateOrganizationSchema.safeParse(req.body);
  if (!parsed.success || Object.keys(parsed.data).length === 0) {
    res.status(400).json({ error: 'Invalid organization update payload', details: parsed.error?.flatten() });
    return;
  }

  try {
    const existing = await prisma.tenant.findUnique({ where: { id: tenantCheck.data } });
    if (!existing) {
      res.status(404).json({ error: 'Organization not found' });
      return;
    }

    const updated = await prisma.tenant.update({
      where: { id: existing.id },
      data: {
        ...(parsed.data.name ? { name: parsed.data.name } : {}),
        ...(parsed.data.description !== undefined ? { description: parsed.data.description || null } : {}),
        ...(parsed.data.icon ? { icon: parsed.data.icon } : {}),
        ...(parsed.data.imageUrl !== undefined ? { imageUrl: parsed.data.imageUrl || null } : {}),
      },
      select: {
        id: true,
        name: true,
        slug: true,
        description: true,
        icon: true,
        imageUrl: true,
        createdAt: true,
        updatedAt: true,
      },
    });

    await safeLogAuditEvent({
      tenantId: existing.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'ORG_UPDATE',
      resourceType: 'ORGANIZATION',
      resourceId: existing.id,
      metadata: {
        previousName: existing.name,
        name: updated.name,
        iconChanged: parsed.data.icon !== undefined || parsed.data.imageUrl !== undefined,
      },
    });

    res.json({ organization: updated });
  } catch {
    res.status(500).json({ error: 'Failed to update organization' });
  }
}

/** DELETE /api/v1/organizations/:tenantId */
export async function deleteOrganization(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const memberships = await prisma.userTenant.findMany({
      where: { userId: authCtx.actorId },
      select: { tenantId: true },
    });
    if (memberships.length <= 1) {
      res.status(400).json({ error: 'Cannot delete your only organization' });
      return;
    }

    const existing = await prisma.tenant.findUnique({
      where: { id: tenantCheck.data },
      select: { id: true, name: true },
    });
    if (!existing) {
      res.status(404).json({ error: 'Organization not found' });
      return;
    }

    const confirmName =
      typeof req.body?.confirmName === 'string'
        ? req.body.confirmName.trim()
        : typeof req.query?.confirmName === 'string'
          ? req.query.confirmName.trim()
          : '';
    if (confirmName !== existing.name) {
      res.status(400).json({
        error: `Confirmation required: pass confirmName equal to "${existing.name}".`,
      });
      return;
    }

    await safeLogAuditEvent({
      tenantId: null,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'ORG_DELETE',
      resourceType: 'ORGANIZATION',
      resourceId: existing.id,
      metadata: { name: existing.name },
    });

    await prisma.tenant.delete({ where: { id: existing.id } });
    res.json({ success: true });
  } catch {
    res.status(500).json({ error: 'Failed to delete organization' });
  }
}

/** GET /api/v1/organizations/:tenantId/members */
export async function listOrgMembers(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const [members, builtinRoles] = await Promise.all([
      prisma.userTenant.findMany({
        where: { tenantId: tenantCheck.data },
        orderBy: { createdAt: 'asc' },
        select: {
          id: true,
          role: true,
          customRoleId: true,
          grantedPermissions: true,
          revokedPermissions: true,
          createdAt: true,
          customRole: {
            select: { id: true, name: true, color: true, baseRole: true, permissions: true },
          },
          user: {
            select: {
              id: true,
              email: true,
              displayName: true,
              jobTitle: true,
              avatarIcon: true,
              avatarUrl: true,
              createdAt: true,
            },
          },
        },
      }),
      builtinRolesService.getEffectiveBuiltinRoles(tenantCheck.data),
    ]);
    const builtinMap = new Map(builtinRoles.map(r => [r.id, r.permissions]));

    res.json({
      data: members.map(m => {
        const isUnrestrictedOwner = m.role === 'OWNER' && !m.customRoleId;
        const basePerms = m.customRole
          ? [...m.customRole.permissions]
          : [...(builtinMap.get(String(m.role) as any) || BUILTIN_ROLE_PERMISSIONS[m.role] || [])];
        const granted = isUnrestrictedOwner ? [] : m.grantedPermissions || [];
        const revoked = isUnrestrictedOwner ? [] : m.revokedPermissions || [];
        const effectivePerms = isUnrestrictedOwner
          ? basePerms
          : computeEffectivePermissions(basePerms, granted, revoked);

        return {
          membershipId: m.id,
          userId: m.user.id,
          email: m.user.email,
          displayName: m.user.displayName || null,
          jobTitle: m.user.jobTitle || null,
          avatarIcon: m.user.avatarIcon || null,
          avatarUrl: m.user.avatarUrl || null,
          role: m.role,
          customRoleId: m.customRoleId,
          customRoleName: m.customRole?.name || null,
          customRoleColor: m.customRole?.color || null,
          basePermissions: basePerms,
          grantedPermissions: granted,
          revokedPermissions: revoked,
          permissions: effectivePerms,
          effectivePermissions: effectivePerms,
          joinedAt: m.createdAt,
        };
      }),
    });
  } catch {
    res.status(500).json({ error: 'Failed to list organization members' });
  }
}

/** GET /api/v1/organizations/:tenantId/member-candidates */
export async function listOrgMemberCandidates(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 120) : '';
  const contains = q ? { contains: q, mode: 'insensitive' as const } : null;

  try {
    let allowedTenantIds: string[] | null = null;
    if (!authCtx.isPlatformAdmin) {
      const callerMemberships = await prisma.userTenant.findMany({
        where: { userId: authCtx.actorId, tenantId: { not: tenantCheck.data } },
        select: {
          tenantId: true,
          role: true,
          grantedPermissions: true,
          revokedPermissions: true,
          customRole: { select: { permissions: true } },
        },
      });
      const orgIds: string[] = [];
      for (const m of callerMemberships) {
        if (m.role === 'OWNER' && !m.customRole) {
          orgIds.push(m.tenantId);
          continue;
        }
        const base = m.customRole
          ? m.customRole.permissions
          : await builtinRolesService.getEffectiveRolePermissions(m.tenantId, m.role);
        const eff = computeEffectivePermissions(base, m.grantedPermissions, m.revokedPermissions);
        if (eff.includes('invite_users')) orgIds.push(m.tenantId);
      }
      allowedTenantIds = orgIds;
      if (allowedTenantIds.length === 0) {
        res.json({ data: [] });
        return;
      }
    }

    const candidates = await prisma.user.findMany({
      where: {
        memberships: {
          none: { tenantId: tenantCheck.data },
          ...(allowedTenantIds ? { some: { tenantId: { in: allowedTenantIds } } } : {}),
        },
        ...(contains
          ? {
              OR: [
                { email: contains },
                { displayName: contains },
                { jobTitle: contains },
                { department: contains },
              ],
            }
          : {}),
      },
      orderBy: { email: 'asc' },
      take: 200,
      select: {
        id: true,
        email: true,
        displayName: true,
        jobTitle: true,
        avatarIcon: true,
        avatarUrl: true,
      },
    });

    res.json({
      data: candidates.map(u => ({
        userId: u.id,
        email: u.email,
        displayName: u.displayName || null,
        jobTitle: u.jobTitle || null,
        avatarIcon: u.avatarIcon || null,
        avatarUrl: u.avatarUrl || null,
      })),
    });
  } catch {
    res.status(500).json({ error: 'Failed to load member candidates' });
  }
}

/** POST /api/v1/organizations/:tenantId/members */
export async function addOrgMember(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = inviteUserRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid member payload', details: parsed.error.flatten() });
    return;
  }

  const result = await authService.inviteUserToTenant(authCtx.actorId, tenantCheck.data, parsed.data);
  if (!result.success) {
    const status = result.forbidden ? 403 : result.code ? 409 : 400;
    res.status(status).json({ error: result.message, ...(result.code ? { code: result.code } : {}) });
    return;
  }

  res.status(201).json(result);
}

/** PATCH /api/v1/organizations/:tenantId/members/:userId */
export async function updateOrgMemberRole(req: Request, res: Response): Promise<void> {
  const { tenantId, userId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);
  const userCheck = uuidSchema.safeParse(userId);

  if (!tenantCheck.success || !userCheck.success) {
    res.status(400).json({ error: 'Invalid organization or user ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = updateOrgMemberRoleSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid role', details: parsed.error.flatten() });
    return;
  }

  try {
    const [actor, existing, grant] = await Promise.all([
      loadMemberAuthority(authCtx.actorId, tenantCheck.data),
      loadMemberAuthority(userCheck.data, tenantCheck.data),
      resolveRoleGrant(tenantCheck.data, parsed.data),
    ]);
    if (!existing) {
      res.status(404).json({ error: 'Member not found' });
      return;
    }
    if (!grant) {
      res.status(404).json({ error: 'Selected custom role not found in organization' });
      return;
    }
    const isChange = existing.role !== grant.role || existing.customRoleId !== grant.customRoleId;
    if (userCheck.data === authCtx.actorId && isChange) {
      res.status(400).json({ error: 'You cannot change your own organization role' });
      return;
    }

    const manage = canManageMember(actor, existing);
    const decision = manage.allowed ? canGrantAccess(actor, grant) : manage;
    if (!decision.allowed) {
      await refuseMemberChange(
        res,
        {
          tenantId: tenantCheck.data,
          actorId: authCtx.actorId,
          targetUserId: userCheck.data,
          attempted: `role ${grant.customRoleName || grant.role}`,
        },
        decision,
      );
      return;
    }

    const updated = await withOwnerLock(tenantCheck.data, async tx => {
      if (grant.role !== 'OWNER' && (await isLastOwner(tx, tenantCheck.data, userCheck.data))) return null;
      return tx.userTenant.update({
        where: { userId_tenantId: { userId: userCheck.data, tenantId: tenantCheck.data } },
        data: {
          role: grant.role,
          customRoleId: grant.customRoleId,
          ...(isChange || parsed.data.clearPermissionOverrides
            ? { grantedPermissions: [], revokedPermissions: [] }
            : {}),
        },
        include: { user: { select: { email: true } } },
      });
    });
    if (!updated) {
      res.status(400).json({ error: 'Organization must retain at least one OWNER' });
      return;
    }

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'MEMBER_ROLE_UPDATE',
      resourceType: 'ORGANIZATION_MEMBER',
      resourceId: userCheck.data,
      metadata: {
        email: updated.user.email,
        previousRole: existing.role,
        newRole: grant.role,
        ...(grant.customRoleName ? { customRoleName: grant.customRoleName } : {}),
      },
    });

    res.json({ success: true, role: updated.role, customRoleId: updated.customRoleId });
  } catch {
    res.status(500).json({ error: 'Failed to update member role' });
  }
}

/** PUT /api/v1/organizations/:tenantId/members/:userId/permissions */
export async function updateOrgMemberPermissions(req: Request, res: Response): Promise<void> {
  const { tenantId, userId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);
  const userCheck = uuidSchema.safeParse(userId);

  if (!tenantCheck.success || !userCheck.success) {
    res.status(400).json({ error: 'Invalid organization or user ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = updateMemberPermissionsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid permissions payload', details: parsed.error.flatten() });
    return;
  }

  const invalidKeys = [...parsed.data.grantedPermissions, ...parsed.data.revokedPermissions].filter(
    k => !VALID_PERMISSION_KEYS.has(k),
  );
  if (invalidKeys.length > 0) {
    res.status(400).json({ error: `Unknown permission key(s): ${invalidKeys.join(', ')}` });
    return;
  }

  if (userCheck.data === authCtx.actorId) {
    res.status(400).json({ error: 'You cannot modify your own permission overrides' });
    return;
  }

  try {
    const [actor, existing] = await Promise.all([
      loadMemberAuthority(authCtx.actorId, tenantCheck.data),
      loadMemberAuthority(userCheck.data, tenantCheck.data),
    ]);
    if (!existing) {
      res.status(404).json({ error: 'Member not found' });
      return;
    }

    const manage = canManageMember(actor, existing);
    if (!manage.allowed) {
      await refuseMemberChange(
        res,
        {
          tenantId: tenantCheck.data,
          actorId: authCtx.actorId,
          targetUserId: userCheck.data,
          attempted: `permissions [+${parsed.data.grantedPermissions.join(',')} -${parsed.data.revokedPermissions.join(',')}]`,
        },
        manage,
      );
      return;
    }

    if (existing.role === 'OWNER' && !existing.customRoleId) {
      res.status(400).json({
        error: 'Organization OWNER retains full permissions; assign a non-OWNER or Custom Role first',
      });
      return;
    }

    const grant = await resolveRoleGrant(tenantCheck.data, {
      role: existing.role,
      customRoleId: existing.customRoleId,
      grantedPermissions: parsed.data.grantedPermissions,
      revokedPermissions: parsed.data.revokedPermissions,
    });
    if (!grant) {
      res.status(404).json({ error: 'Role definition not found' });
      return;
    }

    const decision = canGrantAccess(actor, grant);
    if (!decision.allowed) {
      await refuseMemberChange(
        res,
        {
          tenantId: tenantCheck.data,
          actorId: authCtx.actorId,
          targetUserId: userCheck.data,
          attempted: `permissions [+${grant.grantedPermissions.join(',')} -${grant.revokedPermissions.join(',')}]`,
        },
        decision,
      );
      return;
    }

    const updated = await prisma.userTenant.update({
      where: { userId_tenantId: { userId: userCheck.data, tenantId: tenantCheck.data } },
      data: {
        grantedPermissions: grant.grantedPermissions,
        revokedPermissions: grant.revokedPermissions,
      },
      include: { user: { select: { email: true } } },
    });

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'MEMBER_PERMISSIONS_UPDATE',
      resourceType: 'ORGANIZATION_MEMBER',
      resourceId: userCheck.data,
      metadata: {
        email: updated.user.email,
        role: grant.customRoleName || grant.role,
        previousGranted: existing.grantedPermissions,
        previousRevoked: existing.revokedPermissions,
        grantedPermissions: grant.grantedPermissions,
        revokedPermissions: grant.revokedPermissions,
        effectivePermissions: grant.permissions,
      },
    });

    res.json({
      success: true,
      role: updated.role,
      customRoleId: updated.customRoleId,
      basePermissions: grant.basePermissions,
      grantedPermissions: grant.grantedPermissions,
      revokedPermissions: grant.revokedPermissions,
      effectivePermissions: grant.permissions,
    });
  } catch {
    res.status(500).json({ error: 'Failed to update member permissions' });
  }
}

/** DELETE /api/v1/organizations/:tenantId/members/:userId */
export async function removeOrgMember(req: Request, res: Response): Promise<void> {
  const { tenantId, userId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);
  const userCheck = uuidSchema.safeParse(userId);

  if (!tenantCheck.success || !userCheck.success) {
    res.status(400).json({ error: 'Invalid organization or user ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const existing = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId: userCheck.data, tenantId: tenantCheck.data } },
      include: {
        user: { select: { id: true, email: true, displayName: true } },
        customRole: { select: { id: true, name: true } },
      },
    });
    if (!existing) {
      res.status(404).json({ error: 'Member not found' });
      return;
    }

    if (userCheck.data === authCtx.actorId) {
      res.status(400).json({ error: 'You cannot remove yourself from the organization' });
      return;
    }

    const [actor, target] = await Promise.all([
      loadMemberAuthority(authCtx.actorId, tenantCheck.data),
      loadMemberAuthority(userCheck.data, tenantCheck.data),
    ]);
    const decision = target && canManageMember(actor, target);
    if (decision && !decision.allowed) {
      await refuseMemberChange(
        res,
        {
          tenantId: tenantCheck.data,
          actorId: authCtx.actorId,
          targetUserId: userCheck.data,
          attempted: 'removal',
        },
        decision,
      );
      return;
    }

    const [actorUser, projectMemberships] = await Promise.all([
      prisma.user.findUnique({
        where: { id: authCtx.actorId },
        select: { email: true },
      }),
      prisma.projectMember.findMany({
        where: {
          userId: userCheck.data,
          project: { tenantId: tenantCheck.data },
        },
        include: { project: { select: { id: true, name: true, isDeleted: true } } },
      }),
    ]);

    const removed = await withOwnerLock(tenantCheck.data, async tx => {
      if (await isLastOwner(tx, tenantCheck.data, userCheck.data)) return false;
      await tx.projectMember.deleteMany({
        where: { userId: userCheck.data, project: { tenantId: tenantCheck.data } },
      });
      await tx.userTenant.delete({
        where: { userId_tenantId: { userId: userCheck.data, tenantId: tenantCheck.data } },
      });
      return true;
    });
    if (!removed) {
      res.status(400).json({ error: 'Cannot remove the last OWNER of an organization' });
      return;
    }

    // Membership is checked on every request, so access to this organization ends at once. Sessions
    // in other organizations are none of this administrator's business and stay as they are.
    await sessionManagerService.revokeAllActiveForUser(
      userCheck.data,
      authCtx.actorId,
      'Organization membership removed',
      { tenantId: tenantCheck.data },
    );

    const keepShares = req.query.keepShares === 'true';
    const revokedSummary = keepShares
      ? { totalRevoked: 0 }
      : await shareService.revokeAllSharesForUserInTenant(
          tenantCheck.data,
          userCheck.data,
          authCtx.actorId,
          'Automatic offboarding share cleanup on member removal',
        );

    const activeProjectBindings = projectMemberships
      // Temporary access is not brought back by restoring the member
      .filter(pm => !pm.project.isDeleted && !pm.jitExpiresAt)
      .map(pm => ({ projectId: pm.projectId, projectName: pm.project.name, role: pm.role }));

    await prisma.recycleBinEntry.create({
      data: {
        tenantId: tenantCheck.data,
        projectId: null,
        entityType: 'ORG_MEMBER',
        entityId: existing.userId,
        title: existing.user.displayName
          ? `${existing.user.displayName} (${existing.user.email})`
          : existing.user.email,
        subtitle: `Role: ${existing.customRole?.name || existing.role} · ${activeProjectBindings.length} project(s) · ${revokedSummary.totalRevoked} share(s) revoked`,
        deletedById: authCtx.actorId,
        deletedByEmail: actorUser?.email || null,
        snapshot: {
          userId: existing.userId,
          email: existing.user.email,
          displayName: existing.user.displayName,
          role: existing.role,
          customRoleId: existing.customRoleId,
          customRoleName: existing.customRole?.name || null,
          grantedPermissions: existing.grantedPermissions,
          revokedPermissions: existing.revokedPermissions,
          projectMemberships: activeProjectBindings,
          revokedSharesCount: revokedSummary.totalRevoked,
        },
        metadata: {
          email: existing.user.email,
          role: existing.role,
          customRoleName: existing.customRole?.name || null,
          projectsCount: activeProjectBindings.length,
          revokedSharesCount: revokedSummary.totalRevoked,
        },
      },
    });

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'MEMBER_REMOVE',
      resourceType: 'ORGANIZATION_MEMBER',
      resourceId: userCheck.data,
      metadata: {
        email: existing.user.email,
        previousRole: existing.role,
        revokedSharesCount: revokedSummary.totalRevoked,
        softDeleted: true,
        recycleBin: true,
      },
    });

    res.json({ success: true, revokedSharesCount: revokedSummary.totalRevoked });
  } catch {
    res.status(500).json({ error: 'Failed to remove member' });
  }
}

/** POST /api/v1/organizations/:tenantId/members/:userId/reset-password */
export async function resetOrgMemberPassword(req: Request, res: Response): Promise<void> {
  const { tenantId, userId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);
  const userCheck = uuidSchema.safeParse(userId);

  if (!tenantCheck.success || !userCheck.success) {
    res.status(400).json({ error: 'Invalid organization or user ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = resetMemberPasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid password reset payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const { status, ...result } = await authService.resetUserPasswordByAdmin(
      { userId: authCtx.actorId, isPlatformAdmin: Boolean(authCtx.isPlatformAdmin) },
      tenantCheck.data,
      userCheck.data,
      parsed.data.password,
    );
    res.status(status).json(result.success ? result : { ...result, error: result.message });
  } catch {
    res.status(500).json({ error: 'Failed to reset member password' });
  }
}

/** GET /api/v1/tenants/:tenantId/settings */
export async function getTenantSettings(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid tenantId' });
    return;
  }

  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-tenant access blocked' });
    return;
  }

  try {
    const tenant = await prisma.tenant.findUnique({
      where: { id: tenantCheck.data },
      select: { settings: true },
    });
    res.json({ settings: tenant?.settings || {} });
  } catch {
    res.status(500).json({ error: 'Failed to read settings' });
  }
}

/** PUT /api/v1/tenants/:tenantId/settings */
export async function updateTenantSettings(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid tenantId' });
    return;
  }

  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-tenant access blocked' });
    return;
  }

  const parsedSettings = tenantSettingsSchema.safeParse(req.body);
  if (!parsedSettings.success) {
    res.status(400).json({ error: 'Invalid settings payload', details: parsedSettings.error.flatten() });
    return;
  }

  try {
    const existing = await prisma.tenant.findUnique({
      where: { id: tenantCheck.data },
      select: { settings: true },
    });
    const existingSettings = (existing?.settings || {}) as Record<string, unknown>;
    const incoming = parsedSettings.data as Record<string, unknown>;
    const mergedSettings = {
      ...existingSettings,
      ...incoming,
      secretGuardrails: {
        ...((existingSettings.secretGuardrails as Record<string, unknown> | undefined) || {}),
        ...((incoming.secretGuardrails as Record<string, unknown> | undefined) || {}),
      },
    };

    await prisma.tenant.update({
      where: { id: tenantCheck.data },
      data: { settings: mergedSettings as any },
    });

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'ORG_SETTINGS_UPDATE',
      resourceType: 'ORGANIZATION',
      resourceId: tenantCheck.data,
      metadata: { updatedKeys: Object.keys(incoming) },
    });

    logger.audit('Organization settings updated', { tenantId: tenantCheck.data, updatedBy: authCtx.actorId });

    res.json({ success: true });
  } catch {
    logger.error('[Organizations:Settings] Update failed', { tenantId: tenantCheck.data });
    res.status(500).json({ error: 'Update failed' });
  }
}

/** GET /api/v1/organizations/:tenantId/analytics */
export async function getOrganizationAnalytics(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const rawProjectId = typeof req.query.projectId === 'string' && req.query.projectId.trim() ? req.query.projectId.trim() : undefined;
  let scopedProjectId: string | undefined;
  if (rawProjectId) {
    const pCheck = uuidSchema.safeParse(rawProjectId);
    if (!pCheck.success) {
      res.status(400).json({ error: 'Invalid projectId filter' });
      return;
    }
    scopedProjectId = pCheck.data;
  }

  try {
    const tid = tenantCheck.data;
    const now = new Date();
    const soon48h = new Date(now.getTime() + 48 * 3600 * 1000);
    const ago24h = new Date(now.getTime() - 24 * 3600 * 1000);
    const start14d = new Date(now);
    start14d.setUTCHours(0, 0, 0, 0);
    start14d.setUTCDate(start14d.getUTCDate() - 13);

    // People see figures for the projects they can see. Audit figures need the audit permission.
    const visible = await listVisibleProjects(authCtx);
    if (scopedProjectId && !visible.ids.includes(scopedProjectId)) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }
    const isUnrestrictedOwner = authCtx.orgRole === 'OWNER' && !authCtx.customRoleId;
    const callerPerms = new Set(authCtx.permissions || []);
    const mayReadAudit = isUnrestrictedOwner || callerPerms.has('read_audit');
    const mayViewOrgMembers =
      isUnrestrictedOwner ||
      callerPerms.has('invite_users') ||
      callerPerms.has('manage_roles') ||
      callerPerms.has('manage_tenant');
    const mayViewPassports = isUnrestrictedOwner || callerPerms.has('manage_identities');
    const mayViewWebhooks = isUnrestrictedOwner || callerPerms.has('manage_webhooks');
    const mayViewRecycleBin =
      isUnrestrictedOwner ||
      authCtx.orgRole === 'AUDITOR' ||
      ['delete_secrets', 'manage_secrets', 'manage_projects', 'manage_roles', 'manage_webhooks', 'invite_users', 'manage_tenant'].some(p =>
        callerPerms.has(p),
      );
    const projectFilter = scopedProjectId
      ? { projectId: scopedProjectId }
      : visible.all
        ? {}
        : { projectId: { in: visible.ids } };

    const [
      callerOrgs,
      projects,
      secrets,
      rotationDays,
      trashCount,
      totalSecretVersions,
      environments,
      folders,
      grantedCredShares,
      grantedFolderShares,
      grantedScopeShares,
      externalLinks,
      receivedCredCount,
      receivedFolderCount,
      receivedScopeCount,
      memberships,
      activeOrgSessions,
      customRolesCount,
      projectMembersCount,
      accessRequests,
      passports,
      webhooks,
      recentAudits,
      totalAuditCount,
      deletedProjectsCount,
      recycleEntries,
      transfers,
    ] = await Promise.all([
      authCtx.actorType === 'USER' && authCtx.actorId
        ? prisma.userTenant.findMany({
            where: { userId: authCtx.actorId },
            include: {
              tenant: {
                include: {
                  _count: {
                    select: {
                      projects: { where: { isDeleted: false } },
                      memberships: true,
                      secrets: { where: { isDeleted: false, OR: [{ projectId: null }, { project: { isDeleted: false } }] } },
                      credentialShares: { where: { revokedAt: null } },
                    },
                  },
                },
              },
              customRole: { select: { name: true } },
            },
            orderBy: { createdAt: 'asc' },
          })
        : Promise.resolve([]),
      prisma.project.findMany({
        where: { tenantId: tid, isDeleted: false, ...(visible.all ? {} : { id: { in: visible.ids } }) },
        include: {
          _count: {
            select: {
              secrets: { where: { isDeleted: false } },
              vaultEnvironments: true,
              vaultFolders: true,
              memberships: true,
              credentialShares: { where: { revokedAt: null } },
              folderShares: { where: { revokedAt: null } },
              scopeShares: { where: { revokedAt: null } },
            },
          },
        },
        orderBy: { createdAt: 'asc' },
      }),
      prisma.secret.findMany({
        where: {
          tenantId: tid,
          isDeleted: false,
          OR: [{ projectId: null }, { project: { isDeleted: false } }],
          ...projectFilter,
        },
        select: {
          id: true,
          environment: true,
          credentialType: true,
          folderPath: true,
          version: true,
          projectId: true,
          createdAt: true,
          updatedAt: true,
        },
      }),
      secretService.findRotationDays(tid),
      prisma.secret.count({
        where: {
          tenantId: tid,
          isDeleted: true,
          OR: [{ projectId: null }, { project: { isDeleted: false } }],
          ...projectFilter,
        },
      }),
      prisma.secretVersion.count({
        where: {
          secret: {
            tenantId: tid,
            isDeleted: false,
            OR: [{ projectId: null }, { project: { isDeleted: false } }],
            ...projectFilter,
          },
        },
      }),
      prisma.vaultEnvironment.findMany({
        where: { tenantId: tid, project: { isDeleted: false }, ...projectFilter },
        select: { id: true, slug: true, name: true, icon: true, color: true, isProtected: true },
      }),
      prisma.vaultFolder.findMany({
        where: { tenantId: tid, project: { isDeleted: false }, ...projectFilter },
        select: { id: true, envSlug: true, path: true, createdAt: true },
      }),
      prisma.credentialShare.findMany({
        where: { tenantId: tid, ...projectFilter },
        select: { id: true, permission: true, expiresAt: true, revokedAt: true, lastAccessedAt: true, createdAt: true },
      }),
      prisma.folderShare.findMany({
        where: { tenantId: tid, ...projectFilter },
        select: { id: true, permission: true, expiresAt: true, revokedAt: true, createdAt: true },
      }),
      prisma.scopeShare.findMany({
        where: {
          tenantId: tid,
          // A share of the whole organization opens the selected project, too
          ...(visible.all && scopedProjectId ? { OR: [{ projectId: scopedProjectId }, { projectId: null }] } : projectFilter),
        },
        select: { id: true, scopeLevel: true, permission: true, expiresAt: true, revokedAt: true, createdAt: true },
      }),
      prisma.externalShareLink.findMany({
        where: { tenantId: tid, ...projectFilter },
        select: { id: true, maxViews: true, viewCount: true, expiresAt: true, revokedAt: true, createdAt: true },
      }),
      authCtx.actorType === 'USER' && authCtx.actorId
        ? prisma.credentialShare.count({
            where: { sharedWithUserId: authCtx.actorId, revokedAt: null, expiresAt: { gt: now } },
          })
        : Promise.resolve(0),
      authCtx.actorType === 'USER' && authCtx.actorId
        ? prisma.folderShare.count({
            where: { sharedWithUserId: authCtx.actorId, revokedAt: null, expiresAt: { gt: now } },
          })
        : Promise.resolve(0),
      authCtx.actorType === 'USER' && authCtx.actorId
        ? prisma.scopeShare.count({
            where: { sharedWithUserId: authCtx.actorId, revokedAt: null, expiresAt: { gt: now } },
          })
        : Promise.resolve(0),
      mayViewOrgMembers
        ? prisma.userTenant.findMany({
            where: { tenantId: tid },
            select: {
              role: true,
              customRoleId: true,
              customRole: { select: { name: true } },
              user: { select: { totpEnabled: true } },
              createdAt: true,
            },
          })
        : Promise.resolve([]),
      mayViewOrgMembers
        ? prisma.userSession.findMany({
            where: { ...liveSessionFilter(now), tenantId: tid, user: { memberships: { some: { tenantId: tid } } } },
            select: { id: true, userId: true, ipAddress: true, authMethod: true },
          })
        : Promise.resolve([]),
      mayViewOrgMembers ? prisma.customRole.count({ where: { tenantId: tid } }) : Promise.resolve(0),
      prisma.projectMember.count({
        where: { project: { tenantId: tid }, ...projectFilter },
      }),
      prisma.accessRequest.findMany({
        where: {
          tenantId: tid,
          ...projectFilter,
          ...(isUnrestrictedOwner || callerPerms.has('invite_users') ? {} : { requesterUserId: authCtx.actorId }),
        },
        select: { id: true, status: true, requestedRole: true, durationHours: true, expiresAt: true, createdAt: true },
      }),
      mayViewPassports
        ? prisma.machineIdentity.findMany({
            where: { tenantId: tid, ...(scopedProjectId ? { OR: [{ projectId: scopedProjectId }, { projectId: null }] } : {}) },
            select: { id: true, name: true, isActive: true, allowedIps: true, scopes: true, expiresAt: true, lastUsedAt: true, createdAt: true },
          })
        : Promise.resolve([]),
      mayViewWebhooks
        ? prisma.webhookEndpoint.findMany({
            where: { tenantId: tid },
            select: { id: true, name: true, channelType: true, isActive: true, lastStatus: true, lastError: true, lastTriggeredAt: true, events: true },
          })
        : Promise.resolve([]),
      // An export or import writes one entry per credential, all with the same time. Grouped, each
      // of them is one row here instead of thousands.
      mayReadAudit
        ? prisma.auditLog.groupBy({
            by: ['action', 'actorType', 'ipAddress', 'createdAt'],
            where: { tenantId: tid, ...projectFilter, createdAt: { gte: start14d } },
            _count: { id: true },
            orderBy: { createdAt: 'asc' },
          })
        : Promise.resolve([]),
      mayReadAudit ? prisma.auditLog.count({ where: { tenantId: tid, ...projectFilter } }) : Promise.resolve(0),
      !mayViewRecycleBin || scopedProjectId || !visible.all
        ? Promise.resolve(0)
        : prisma.project.count({ where: { tenantId: tid, isDeleted: true } }),
      mayViewRecycleBin
        ? prisma.recycleBinEntry.findMany({
            where: { tenantId: tid, ...projectFilter },
            select: { entityType: true },
          })
        : Promise.resolve([]),
      mayReadAudit
        ? summarizeTransfers(tid, scopedProjectId ? [scopedProjectId] : visible.all ? null : visible.ids)
        : Promise.resolve(null),
    ]);

    const recycleByType = {
      SECRET: trashCount,
      PROJECT: deletedProjectsCount,
      VAULT_ENVIRONMENT: recycleEntries.filter(e => e.entityType === 'VAULT_ENVIRONMENT').length,
      VAULT_FOLDER: recycleEntries.filter(e => e.entityType === 'VAULT_FOLDER').length,
      CUSTOM_ROLE: recycleEntries.filter(e => e.entityType === 'CUSTOM_ROLE').length,
      WEBHOOK: recycleEntries.filter(e => e.entityType === 'WEBHOOK').length,
      ORG_MEMBER: recycleEntries.filter(e => e.entityType === 'ORG_MEMBER').length,
    };
    const unifiedTrashTotal =
      recycleByType.SECRET +
      recycleByType.PROJECT +
      recycleByType.VAULT_ENVIRONMENT +
      recycleByType.VAULT_FOLDER +
      recycleByType.CUSTOM_ROLE +
      recycleByType.WEBHOOK +
      recycleByType.ORG_MEMBER;

    // ─── Secret distributions & rotation cadence ────────────────────────────
    const envCountMap = new Map<string, number>();
    const typeCountMap = new Map<string, number>();
    const protectedEnvSlugs = new Set(environments.filter(e => e.isProtected).map(e => e.slug));
    let protectedEnvSecrets = 0;
    let multiVersionSecrets = 0;
    let rotationOverdueCount = 0;
    let rotationDueSoonCount = 0;

    for (const s of secrets) {
      envCountMap.set(s.environment, (envCountMap.get(s.environment) || 0) + 1);
      typeCountMap.set(s.credentialType, (typeCountMap.get(s.credentialType) || 0) + 1);
      if (protectedEnvSlugs.has(s.environment) || s.environment === 'production' || s.environment === 'prod') {
        protectedEnvSecrets += 1;
      }
      if (s.version > 1) multiVersionSecrets += 1;
      const rotDays = rotationDays.get(s.id) ?? systemSettingsService.getNumber('DEFAULT_ROTATION_DAYS');
      if (Number.isFinite(rotDays) && rotDays > 0) {
        const ageDays = Math.floor((now.getTime() - s.updatedAt.getTime()) / (1000 * 60 * 60 * 24));
        const remaining = Math.ceil(rotDays - ageDays);
        if (remaining <= 0) rotationOverdueCount += 1;
        else if (remaining <= 14) rotationDueSoonCount += 1;
      }
    }

    const folderPerEnvMap = new Map<string, number>();
    for (const f of folders) {
      folderPerEnvMap.set(f.envSlug, (folderPerEnvMap.get(f.envSlug) || 0) + 1);
    }

    // ─── Shares breakdown (Cred + Folder + Scope) ───────────────────────────
    let activeCredShares = 0;
    let expiringSoonShares = 0;
    let revokedShares = 0;
    let expiredShares = 0;
    let readShares = 0;
    let writeShares = 0;
    for (const sh of grantedCredShares) {
      if (sh.permission === 'WRITE') writeShares += 1;
      else readShares += 1;
      if (sh.revokedAt) {
        revokedShares += 1;
      } else if (sh.expiresAt <= now) {
        expiredShares += 1;
      } else {
        activeCredShares += 1;
        if (sh.expiresAt <= soon48h) expiringSoonShares += 1;
      }
    }

    let activeScopeShares = 0;
    for (const sc of grantedScopeShares) {
      if (sc.permission === 'WRITE') writeShares += 1;
      else readShares += 1;
      if (!sc.revokedAt && sc.expiresAt > now) {
        activeScopeShares += 1;
        if (sc.expiresAt <= soon48h) expiringSoonShares += 1;
      }
    }

    const activeFolderShares = grantedFolderShares.filter(s => !s.revokedAt && s.expiresAt > now).length;
    const activeExternalLinks = externalLinks.filter(l => !l.revokedAt && l.expiresAt > now && l.viewCount < l.maxViews).length;
    const externalLinksTotalViews = externalLinks.reduce((acc, l) => acc + l.viewCount, 0);

    // ─── RBAC, TOTP 2FA & Live Sessions ──────────────────────────────────────
    const roleCounts: Record<string, number> = {};
    let totpEnrolledCount = 0;
    for (const m of memberships) {
      const key = m.customRole?.name || m.role;
      roleCounts[key] = (roleCounts[key] || 0) + 1;
      if (m.user?.totpEnabled) totpEnrolledCount += 1;
    }

    const activeIpSet = new Set<string>();
    const sessionsByAuthMap = new Map<string, number>();
    for (const sess of activeOrgSessions) {
      if (sess.ipAddress) activeIpSet.add(sess.ipAddress);
      const method = sess.authMethod || 'PASSWORD';
      sessionsByAuthMap.set(method, (sessionsByAuthMap.get(method) || 0) + 1);
    }

    const jitPending = accessRequests.filter(r => r.status === 'PENDING').length;
    const jitApproved = accessRequests.filter(r => r.status === 'APPROVED').length;
    const jitDenied = accessRequests.filter(r => r.status === 'DENIED').length;
    const activeJitLeases = accessRequests.filter(
      r => r.status === 'APPROVED' && r.expiresAt && r.expiresAt > now,
    ).length;

    const in7d = new Date(now.getTime() + 7 * 24 * 3600 * 1000);
    const activePassports = passports.filter(p => p.isActive).length;
    const ipBoundPassports = passports.filter(p => p.isActive && Array.isArray(p.allowedIps) && p.allowedIps.length > 0).length;
    const passportsExpiring7d = passports.filter(
      p => p.isActive && p.expiresAt && p.expiresAt > now && p.expiresAt <= in7d,
    ).length;

    // ─── Webhooks & Alerts ──────────────────────────────────────────────────
    const activeWebhooks = webhooks.filter(w => w.isActive).length;
    const healthyWebhooks = webhooks.filter(w => w.isActive && w.lastStatus !== null && w.lastStatus >= 200 && w.lastStatus < 300).length;
    const failingWebhooks = webhooks.filter(w => w.isActive && ((w.lastStatus !== null && w.lastStatus >= 400) || Boolean(w.lastError))).length;
    const webhookChannelCounts: Record<string, number> = {};
    for (const w of webhooks) {
      const ch = w.channelType || 'CUSTOM';
      webhookChannelCounts[ch] = (webhookChannelCounts[ch] || 0) + 1;
    }

    // ─── 14-day Audit & Activity Trends ─────────────────────────────────────
    const dayBuckets = new Map<
      string,
      { date: string; label: string; auditTotal: number; writes: number; reads: number; shares: number; securityAlerts: number }
    >();
    const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    for (let i = 0; i < 14; i++) {
      const d = new Date(start14d);
      d.setUTCDate(start14d.getUTCDate() + i);
      const iso = d.toISOString().slice(0, 10);
      dayBuckets.set(iso, {
        date: iso,
        label: `${MONTH_NAMES[d.getUTCMonth()]} ${d.getUTCDate()}`,
        auditTotal: 0,
        writes: 0,
        reads: 0,
        shares: 0,
        securityAlerts: 0,
      });
    }

    const actionCounts = new Map<string, number>();
    const ipCounts = new Map<string, number>();
    const actorTypeCounts: Record<string, number> = { USER: 0, MACHINE: 0, SYSTEM: 0 };
    let audit14d = 0;
    let audit24h = 0;
    let securityAlerts24h = 0;
    let machineAuth24h = 0;

    const WRITE_ACTIONS = new Set(['CREATE', 'UPDATE', 'ROTATE', 'ROLLBACK', 'VERSION_ACTIVATE', 'BULK_IMPORT', 'BULK_MOVE', 'BULK_DELETE']);
    const SHARE_ACTIONS = new Set(['SHARE_CREATE', 'SHARE_UPDATE', 'FOLDER_SHARE_CREATE', 'SCOPE_SHARE_CREATE', 'SCOPE_SHARE_UPDATE', 'EXTERNAL_LINK_CREATE']);
    const ALERT_ACTIONS = new Set(['LOGIN_FAILED', 'LOGIN_LOCKED', 'PASSPORT_IP_DENIED', 'GLOBAL_IP_DENIED', 'DELETE', 'SYSTEM_SETTINGS_UPDATE', 'MEMBER_REMOVE', 'SESSION_KICK', 'SESSION_KICK_USER_ALL', 'OFFBOARD_SHARES_REVOKED', 'CREDENTIAL_EXPORT', 'CREDENTIAL_EXPORT_DENIED', 'CREDENTIAL_IMPORT_DENIED']);

    for (const ev of recentAudits) {
      const count = ev._count.id;
      audit14d += count;
      actionCounts.set(ev.action, (actionCounts.get(ev.action) || 0) + count);
      actorTypeCounts[ev.actorType] = (actorTypeCounts[ev.actorType] || 0) + count;
      if (ev.ipAddress) {
        ipCounts.set(ev.ipAddress, (ipCounts.get(ev.ipAddress) || 0) + count);
      }

      const dayKey = ev.createdAt.toISOString().slice(0, 10);
      const bucket = dayBuckets.get(dayKey);
      if (bucket) {
        bucket.auditTotal += count;
        if (WRITE_ACTIONS.has(ev.action)) bucket.writes += count;
        if (ev.action === 'ACCESS_VALUE' || ev.action === 'SHARE_ACCESS' || ev.action === 'EXTERNAL_LINK_ACCESS') bucket.reads += count;
        if (SHARE_ACTIONS.has(ev.action)) bucket.shares += count;
        if (ALERT_ACTIONS.has(ev.action)) bucket.securityAlerts += count;
      }

      if (ev.createdAt >= ago24h) {
        audit24h += count;
        if (ALERT_ACTIONS.has(ev.action)) securityAlerts24h += count;
        if (ev.actorType === 'MACHINE' || ev.action === 'PASSPORT_LOGIN') machineAuth24h += count;
      }
    }

    const portfolioOrgs = callerOrgs
      .map(m => ({
        id: m.tenant.id,
        name: m.tenant.name,
        slug: m.tenant.slug,
        icon: m.tenant.icon,
        role: m.customRole?.name || m.role,
        projectsCount: m.tenant._count.projects,
        secretsCount: m.tenant._count.secrets,
        membersCount: m.tenant._count.memberships,
        sharesCount: m.tenant._count.credentialShares,
      }))
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true }));

    res.json({
      generatedAt: now.toISOString(),
      scope: { tenantId: tid, projectId: scopedProjectId || null },
      visibility: { allProjects: visible.all, audit: mayReadAudit },
      portfolio: {
        totalOrganizations: portfolioOrgs.length,
        totalProjects: portfolioOrgs.reduce((s, o) => s + o.projectsCount, 0),
        totalSecrets: portfolioOrgs.reduce((s, o) => s + o.secretsCount, 0),
        totalMemberships: portfolioOrgs.reduce((s, o) => s + o.membersCount, 0),
        organizations: portfolioOrgs,
      },
      vault: {
        projectsCount: projects.length,
        secretsCount: secrets.length,
        trashCount: unifiedTrashTotal,
        recycleBin: {
          total: unifiedTrashTotal,
          ...recycleByType,
        },
        versionsCount: totalSecretVersions,
        multiVersionSecretsCount: multiVersionSecrets,
        rotationOverdueCount,
        rotationDueSoonCount,
        environmentsCount: environments.length,
        foldersCount: folders.length,
        protectedEnvSecretsCount: protectedEnvSecrets,
        byEnvironment: Array.from(envCountMap.entries())
          .map(([slug, count]) => ({
            slug,
            count,
            folders: folderPerEnvMap.get(slug) || 0,
            isProtected: protectedEnvSlugs.has(slug) || slug === 'production' || slug === 'prod',
          }))
          .sort((a, b) => b.count - a.count),
        byCredentialType: Array.from(typeCountMap.entries())
          .map(([type, count]) => ({ type, count }))
          .sort((a, b) => b.count - a.count),
        byProject: projects
          .map(p => ({
            id: p.id,
            name: p.name,
            slug: p.slug,
            secretCount: p._count.secrets,
            envCount: p._count.vaultEnvironments,
            folderCount: p._count.vaultFolders,
            memberCount: p._count.memberships,
            shareCount: p._count.credentialShares + p._count.folderShares + p._count.scopeShares,
            metadata: (p.metadata as Record<string, unknown> | null) || null,
            updatedAt: p.updatedAt,
          }))
          .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true })),
      },
      shares: {
        receivedCredCount,
        receivedFolderCount,
        receivedScopeCount,
        grantedTotal: grantedCredShares.length + grantedScopeShares.length,
        grantedActive: activeCredShares,
        expiringSoon48h: expiringSoonShares,
        revoked: revokedShares,
        expired: expiredShares,
        folderSharesActive: activeFolderShares,
        scopeSharesActive: activeScopeShares,
        externalLinksActive: activeExternalLinks,
        externalLinksTotal: externalLinks.length,
        externalLinksTotalViews,
        readVsWrite: { read: readShares, write: writeShares },
      },
      access: {
        membersCount: memberships.length,
        totpEnrolledCount,
        totpPendingCount: Math.max(0, memberships.length - totpEnrolledCount),
        requireTotp2fa: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA'),
        activeSessionsCount: activeOrgSessions.length,
        uniqueActiveIpsCount: activeIpSet.size,
        sessionsByAuthMethod: Array.from(sessionsByAuthMap.entries()).map(([method, count]) => ({ method, count })),
        customRolesCount,
        builtinRolesCount: 4,
        projectMembersCount,
        rolesBreakdown: Object.entries(roleCounts).map(([role, count]) => ({ role, count })),
        jitPending,
        jitApproved,
        jitDenied,
        jitTotal: accessRequests.length,
        activeJitLeases,
        allowSelfJitApproval: systemSettingsService.getBoolean('ALLOW_SELF_JIT_APPROVAL'),
        passportsTotal: passports.length,
        passportsActive: activePassports,
        passportsRevoked: passports.length - activePassports,
        passportsIpBound: ipBoundPassports,
        passportsExpiring7d,
      },
      alerts: {
        webhooksTotal: webhooks.length,
        webhooksActive: activeWebhooks,
        webhooksHealthy: healthyWebhooks,
        webhooksFailing: failingWebhooks,
        byChannel: Object.entries(webhookChannelCounts).map(([channel, count]) => ({ channel, count })),
      },
      audit: {
        totalCount: totalAuditCount,
        recent14dCount: audit14d,
        recent24hCount: audit24h,
        securityAlerts24h,
        machineAuth24h,
        uniqueSourceIpsCount: ipCounts.size,
        topSourceIps: Array.from(ipCounts.entries())
          .map(([ip, count]) => ({ ip, count }))
          .sort((a, b) => b.count - a.count)
          .slice(0, 8),
        chainStatus: totalAuditCount > 0 ? 'present' : 'empty',
        byAction: Array.from(actionCounts.entries())
          .map(([action, count]) => ({ action, count }))
          .sort((a, b) => b.count - a.count)
          .slice(0, 12),
        byActorType: Object.entries(actorTypeCounts).map(([actorType, count]) => ({ actorType, count })),
        dailyTrends: Array.from(dayBuckets.values()),
      },
      // Null for people who may not read the audit log
      transfers,
      governance: {
        vaultReadOnlyMode: systemSettingsService.getBoolean('VAULT_READ_ONLY_MODE'),
        credentialExportMode: systemSettingsService.get('CREDENTIAL_EXPORT_MODE'),
        maintenanceBannerActive: systemSettingsService.get('MAINTENANCE_BANNER_TEXT').trim().length > 0,
        allowExternalShareLinks: systemSettingsService.getBoolean('ALLOW_EXTERNAL_SHARE_LINKS'),
        requireExternalSharePin: systemSettingsService.getBoolean('REQUIRE_EXTERNAL_SHARE_PIN'),
        maxExternalShareViews: systemSettingsService.getNumber('MAX_EXTERNAL_SHARE_VIEWS'),
        maxJitDurationHours: systemSettingsService.getNumber('MAX_JIT_DURATION_HOURS'),
        requirePassportIpAllowlist: systemSettingsService.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST'),
        maxPassportTokenTtl: systemSettingsService.get('MAX_PASSPORT_TOKEN_TTL'),
        trashRetentionDays: systemSettingsService.getNumber('TRASH_RETENTION_DAYS'),
        enableScheduledSecurityDigest: systemSettingsService.getBoolean('ENABLE_SCHEDULED_SECURITY_DIGEST'),
        requireTotp2fa: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA'),
        globalIpRestrictionEnabled: systemSettingsService.getBoolean('ENABLE_GLOBAL_IP_RESTRICTION'),
        allowSelfJitApproval: systemSettingsService.getBoolean('ALLOW_SELF_JIT_APPROVAL'),
        auditAutoPruneEnabled: systemSettingsService.getBoolean('AUDIT_AUTO_PRUNE_ENABLED'),
        dedicatedAuditHmacSecret: Boolean(config.AUDIT_HMAC_SECRET),
      },
    });
  } catch (err) {
    logger.error('[Organizations:Analytics] Failed', { tenantId: tenantCheck.data, error: (err as Error).message });
    res.status(500).json({ error: 'Failed to load organization analytics' });
  }
}

/** GET /api/v1/tenants/:tenantId/secrets */
export async function listTenantSecrets(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(req.params.tenantId);
  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid tenantId' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-tenant access blocked' });
    return;
  }

  try {
    const { count, batches } = await secretService.listSecrets(tenantCheck.data, {
      projectIds: await listAccessibleProjectIds(authCtx, 'VIEWER'),
    });
    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'TENANT_SECRET_LIST',
      resourceType: 'TENANT',
      resourceId: tenantCheck.data,
      metadata: { count },
    });

    await sendList(res, 'secrets', batches);
  } catch {
    logger.error('[Organizations:Secrets] Read failed', { tenantId: tenantCheck.data });
    res.status(500).json({ error: 'Failed to read secrets' });
  }
}

/** GET /api/v1/organizations/:tenantId/sessions */
export async function listOrgSessions(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (authCtx.actorType !== 'USER') {
    res.status(403).json({ error: 'Only human users can view session manager' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const data = await sessionManagerService.listOrgActiveSessions(tenantCheck.data, {
      actorId: authCtx.actorId,
      orgRole: authCtx.orgRole,
      permissions: authCtx.permissions,
      currentSessionId: authCtx.sessionId,
    });
    res.json({ success: true, ...data });
  } catch {
    res.status(500).json({ error: 'Failed to list active sessions' });
  }
}

/** DELETE /api/v1/organizations/:tenantId/sessions/:sessionId */
export async function kickOrgSession(req: Request, res: Response): Promise<void> {
  const { tenantId, sessionId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);
  const sessionCheck = uuidSchema.safeParse(sessionId);

  if (!tenantCheck.success || !sessionCheck.success) {
    res.status(400).json({ error: 'Invalid organization or session ID' });
    return;
  }
  if (authCtx.actorType !== 'USER') {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const result = await sessionManagerService.kickSingleSession(
      tenantCheck.data,
      sessionCheck.data,
      {
        actorId: authCtx.actorId,
        orgRole: authCtx.orgRole,
        permissions: authCtx.permissions,
        currentSessionId: authCtx.sessionId,
      },
    );
    if (result.status !== 200) {
      res.status(result.status).json({ error: result.error || 'Failed to kick session' });
      return;
    }
    res.json({ success: true, session: result.session });
  } catch {
    res.status(500).json({ error: 'Failed to terminate session' });
  }
}

/** POST /api/v1/organizations/:tenantId/sessions/user/:userId/kick-all */
export async function kickOrgUserAllSessions(req: Request, res: Response): Promise<void> {
  const { tenantId, userId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);
  const userCheck = uuidSchema.safeParse(userId);

  if (!tenantCheck.success || !userCheck.success) {
    res.status(400).json({ error: 'Invalid organization or user ID' });
    return;
  }
  if (authCtx.actorType !== 'USER') {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  if (!isActiveTenant(authCtx, tenantCheck.data)) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const result = await sessionManagerService.kickAllSessionsForUser(
      tenantCheck.data,
      userCheck.data,
      {
        actorId: authCtx.actorId,
        orgRole: authCtx.orgRole,
        permissions: authCtx.permissions,
        currentSessionId: authCtx.sessionId,
      },
    );
    if (result.status !== 200) {
      res.status(result.status).json({ error: result.error || 'Failed to kick user sessions' });
      return;
    }
    res.json({
      success: true,
      revokedCount: result.revokedCount ?? 0,
      targetEmail: result.targetEmail,
    });
  } catch {
    res.status(500).json({ error: 'Failed to terminate user sessions' });
  }
}
