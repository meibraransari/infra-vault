/**
 * Organizations Controller — Multi-Organization Administration & Member RBAC
 *
 * Constraint: Restricts outputting encryptedData or decrypted payloads.
 * All queries enforce organization isolation via tenantId.
 */

import { Request, Response } from 'express';
import { config } from '../config/env';
import { SecretService } from '../services/secret-service';
import { cacheService } from '../services/cache.service';
import { authService } from '../services/user-auth';
import { shareService } from '../services/share.service';
import { sessionManagerService } from '../services/session-manager.service';
import { systemSettingsService } from '../services/system-settings.service';
import { safeLogAuditEvent } from '../services/audit.service';
import prisma from '../lib/prisma';
import { getAuthContext } from '../utils/request';
import { logger } from '../utils/logger';
import {
  createOrganizationSchema,
  inviteUserRequestSchema,
  resetMemberPasswordSchema,
  tenantIdSchema,
  tenantSettingsSchema,
  updateOrgMemberRoleSchema,
  updateOrganizationSchema,
  uuidSchema,
} from '../schemas/common-schema';

const secretService = new SecretService();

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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const members = await prisma.userTenant.findMany({
      where: { tenantId: tenantCheck.data },
      orderBy: { createdAt: 'asc' },
      select: {
        id: true,
        role: true,
        customRoleId: true,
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
    });

    res.json({
      data: members.map(m => ({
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
        permissions: m.customRole?.permissions || null,
        joinedAt: m.createdAt,
      })),
    });
  } catch {
    res.status(500).json({ error: 'Failed to list organization members' });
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = inviteUserRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid member payload', details: parsed.error.flatten() });
    return;
  }

  const requestedRole = parsed.data.role || 'USER';
  if (requestedRole === 'OWNER' && authCtx.orgRole !== 'OWNER') {
    res.status(403).json({ error: 'Only an organization OWNER can provision another OWNER' });
    return;
  }

  const result = await authService.inviteUserToTenant(
    authCtx.actorId,
    tenantCheck.data,
    parsed.data.email,
    requestedRole,
    parsed.data.password,
    parsed.data.customRoleId,
  );

  if (!result.success) {
    res.status(400).json({ error: result.message });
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = updateOrgMemberRoleSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid role', details: parsed.error.flatten() });
    return;
  }

  try {
    const existing = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId: userCheck.data, tenantId: tenantCheck.data } },
    });
    if (!existing) {
      res.status(404).json({ error: 'Member not found' });
      return;
    }

    let nextRole = parsed.data.role;
    let nextCustomRoleId: string | null = parsed.data.customRoleId ?? null;
    let nextCustomRoleName: string | null = null;

    if (nextCustomRoleId) {
      const cr = await prisma.customRole.findFirst({
        where: { id: nextCustomRoleId, tenantId: tenantCheck.data },
        select: { id: true, name: true, baseRole: true },
      });
      if (!cr) {
        res.status(404).json({ error: 'Selected custom role not found in organization' });
        return;
      }
      nextRole = cr.baseRole as any;
      nextCustomRoleName = cr.name;
    }

    if ((existing.role === 'OWNER' || nextRole === 'OWNER') && authCtx.orgRole !== 'OWNER') {
      res.status(403).json({ error: 'Only an organization OWNER can assign or modify the OWNER role' });
      return;
    }

    if (userCheck.data === authCtx.actorId && (existing.role !== nextRole || existing.customRoleId !== nextCustomRoleId)) {
      res.status(400).json({ error: 'You cannot change your own organization role' });
      return;
    }

    if (existing.role === 'OWNER' && nextRole !== 'OWNER') {
      const ownerCount = await prisma.userTenant.count({
        where: { tenantId: tenantCheck.data, role: 'OWNER' },
      });
      if (ownerCount <= 1) {
        res.status(400).json({ error: 'Organization must retain at least one OWNER' });
        return;
      }
    }

    const updated = await prisma.userTenant.update({
      where: { userId_tenantId: { userId: userCheck.data, tenantId: tenantCheck.data } },
      data: {
        role: nextRole as any,
        customRoleId: nextCustomRoleId,
      },
      include: { user: { select: { email: true } } },
    });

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
        newRole: nextRole,
        ...(nextCustomRoleName ? { customRoleName: nextCustomRoleName } : {}),
      },
    });

    res.json({ success: true, role: updated.role, customRoleId: updated.customRoleId });
  } catch {
    res.status(500).json({ error: 'Failed to update member role' });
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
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

    if (existing.role === 'OWNER' && authCtx.orgRole !== 'OWNER') {
      res.status(403).json({ error: 'Only an organization OWNER can remove an OWNER' });
      return;
    }

    if (existing.role === 'OWNER') {
      const ownerCount = await prisma.userTenant.count({
        where: { tenantId: tenantCheck.data, role: 'OWNER' },
      });
      if (ownerCount <= 1) {
        res.status(400).json({ error: 'Cannot remove the last OWNER of an organization' });
        return;
      }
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

    await prisma.projectMember.deleteMany({
      where: {
        userId: userCheck.data,
        project: { tenantId: tenantCheck.data },
      },
    });

    await prisma.userTenant.delete({
      where: { userId_tenantId: { userId: userCheck.data, tenantId: tenantCheck.data } },
    });

    const kickedJtis = await sessionManagerService.revokeAllActiveForUser(
      userCheck.data,
      authCtx.actorId,
      'Organization membership removed',
    );
    for (const jti of kickedJtis) {
      await authService.revokeJti(jti);
    }
    await prisma.user.update({
      where: { id: userCheck.data },
      data: { tokenEpoch: { increment: 1 }, tokensValidAfter: new Date() },
    });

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
      .filter(pm => !pm.project.isDeleted)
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = resetMemberPasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid password reset payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const existing = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId: userCheck.data, tenantId: tenantCheck.data } },
    });
    if (!existing) {
      res.status(404).json({ error: 'Member not found' });
      return;
    }
    if (existing.role === 'OWNER' && authCtx.orgRole !== 'OWNER') {
      res.status(403).json({ error: 'Only an organization OWNER can reset an OWNER password' });
      return;
    }

    const result = await authService.resetUserPasswordByAdmin(
      authCtx.actorId,
      tenantCheck.data,
      userCheck.data,
      parsed.data.password,
    );
    res.status(result.success ? 200 : 400).json(result);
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

  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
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

  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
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

    const projectFilter = scopedProjectId ? { projectId: scopedProjectId } : {};

    const [
      callerOrgs,
      projects,
      secrets,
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
        where: { tenantId: tid, isDeleted: false },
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
          metadata: true,
          createdAt: true,
          updatedAt: true,
        },
      }),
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
        where: { tenantId: tid, ...(scopedProjectId ? { OR: [{ projectId: scopedProjectId }, { projectId: null }] } : {}) },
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
      prisma.userTenant.findMany({
        where: { tenantId: tid },
        select: {
          role: true,
          customRoleId: true,
          customRole: { select: { name: true } },
          user: { select: { totpEnabled: true } },
          createdAt: true,
        },
      }),
      prisma.userSession.findMany({
        where: {
          revokedAt: null,
          expiresAt: { gt: now },
          user: { memberships: { some: { tenantId: tid } } },
        },
        select: { id: true, userId: true, ipAddress: true, authMethod: true },
      }),
      prisma.customRole.count({ where: { tenantId: tid } }),
      prisma.projectMember.count({
        where: scopedProjectId ? { projectId: scopedProjectId } : { project: { tenantId: tid } },
      }),
      prisma.accessRequest.findMany({
        where: { tenantId: tid, ...projectFilter },
        select: { id: true, status: true, requestedRole: true, durationHours: true, expiresAt: true, createdAt: true },
      }),
      prisma.machineIdentity.findMany({
        where: { tenantId: tid, ...(scopedProjectId ? { OR: [{ projectId: scopedProjectId }, { projectId: null }] } : {}) },
        select: { id: true, name: true, isActive: true, allowedIps: true, scopes: true, expiresAt: true, lastUsedAt: true, createdAt: true },
      }),
      prisma.webhookEndpoint.findMany({
        where: { tenantId: tid },
        select: { id: true, name: true, channelType: true, isActive: true, lastStatus: true, lastError: true, lastTriggeredAt: true, events: true },
      }),
      prisma.auditLog.findMany({
        where: {
          tenantId: tid,
          ...(scopedProjectId ? { projectId: scopedProjectId } : {}),
          createdAt: { gte: start14d },
        },
        select: { action: true, actorType: true, resourceType: true, ipAddress: true, createdAt: true },
        orderBy: { createdAt: 'asc' },
      }),
      prisma.auditLog.count({
        where: { tenantId: tid, ...(scopedProjectId ? { projectId: scopedProjectId } : {}) },
      }),
      scopedProjectId
        ? Promise.resolve(0)
        : prisma.project.count({ where: { tenantId: tid, isDeleted: true } }),
      prisma.recycleBinEntry.findMany({
        where: { tenantId: tid, ...(scopedProjectId ? { projectId: scopedProjectId } : {}) },
        select: { entityType: true },
      }),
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
      const metaRot = Number((s.metadata as Record<string, unknown> | null)?.rotationDays);
      const defaultRot = systemSettingsService.getNumber('DEFAULT_ROTATION_DAYS', 90);
      const rotDays = Number.isFinite(metaRot) && metaRot > 0 ? metaRot : defaultRot;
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
    let audit24h = 0;
    let securityAlerts24h = 0;
    let machineAuth24h = 0;

    const WRITE_ACTIONS = new Set(['CREATE', 'UPDATE', 'ROTATE', 'ROLLBACK', 'VERSION_ACTIVATE', 'BULK_IMPORT', 'BULK_MOVE', 'BULK_DELETE']);
    const SHARE_ACTIONS = new Set(['SHARE_CREATE', 'SHARE_UPDATE', 'FOLDER_SHARE_CREATE', 'SCOPE_SHARE_CREATE', 'SCOPE_SHARE_UPDATE', 'EXTERNAL_LINK_CREATE']);
    const ALERT_ACTIONS = new Set(['LOGIN_FAILED', 'LOGIN_LOCKED', 'PASSPORT_IP_DENIED', 'GLOBAL_IP_DENIED', 'DELETE', 'SYSTEM_SETTINGS_UPDATE', 'MEMBER_REMOVE', 'SESSION_KICK', 'SESSION_KICK_USER_ALL', 'OFFBOARD_SHARES_REVOKED']);

    for (const ev of recentAudits) {
      actionCounts.set(ev.action, (actionCounts.get(ev.action) || 0) + 1);
      actorTypeCounts[ev.actorType] = (actorTypeCounts[ev.actorType] || 0) + 1;
      if (ev.ipAddress) {
        ipCounts.set(ev.ipAddress, (ipCounts.get(ev.ipAddress) || 0) + 1);
      }

      const dayKey = ev.createdAt.toISOString().slice(0, 10);
      const bucket = dayBuckets.get(dayKey);
      if (bucket) {
        bucket.auditTotal += 1;
        if (WRITE_ACTIONS.has(ev.action)) bucket.writes += 1;
        if (ev.action === 'ACCESS_VALUE' || ev.action === 'SHARE_ACCESS' || ev.action === 'EXTERNAL_LINK_ACCESS') bucket.reads += 1;
        if (SHARE_ACTIONS.has(ev.action)) bucket.shares += 1;
        if (ALERT_ACTIONS.has(ev.action)) bucket.securityAlerts += 1;
      }

      if (ev.createdAt >= ago24h) {
        audit24h += 1;
        if (ALERT_ACTIONS.has(ev.action)) securityAlerts24h += 1;
        if (ev.actorType === 'MACHINE' || ev.action === 'PASSPORT_LOGIN') machineAuth24h += 1;
      }
    }

    const portfolioOrgs = callerOrgs.map(m => ({
      id: m.tenant.id,
      name: m.tenant.name,
      slug: m.tenant.slug,
      icon: m.tenant.icon,
      role: m.customRole?.name || m.role,
      projectsCount: m.tenant._count.projects,
      secretsCount: m.tenant._count.secrets,
      membersCount: m.tenant._count.memberships,
      sharesCount: m.tenant._count.credentialShares,
    }));

    res.json({
      generatedAt: now.toISOString(),
      scope: { tenantId: tid, projectId: scopedProjectId || null },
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
        byProject: projects.map(p => ({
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
        })),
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
        requireTotp2fa: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA', false),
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
        allowSelfJitApproval: systemSettingsService.getBoolean('ALLOW_SELF_JIT_APPROVAL', true),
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
        recent14dCount: recentAudits.length,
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
      governance: {
        vaultReadOnlyMode: systemSettingsService.getBoolean('VAULT_READ_ONLY_MODE', false),
        maintenanceBannerActive: systemSettingsService.get('MAINTENANCE_BANNER_TEXT', '').trim().length > 0,
        allowExternalShareLinks: systemSettingsService.getBoolean('ALLOW_EXTERNAL_SHARE_LINKS', true),
        requireExternalSharePin: systemSettingsService.getBoolean('REQUIRE_EXTERNAL_SHARE_PIN', false),
        maxExternalShareViews: systemSettingsService.getNumber('MAX_EXTERNAL_SHARE_VIEWS', 10),
        maxJitDurationHours: systemSettingsService.getNumber('MAX_JIT_DURATION_HOURS', 168),
        requirePassportIpAllowlist: systemSettingsService.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST', false),
        maxPassportTokenTtl: systemSettingsService.get('MAX_PASSPORT_TOKEN_TTL', '24h'),
        trashRetentionDays: systemSettingsService.getNumber('TRASH_RETENTION_DAYS', 30),
        enableScheduledSecurityDigest: systemSettingsService.getBoolean('ENABLE_SCHEDULED_SECURITY_DIGEST', true),
        requireTotp2fa: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA', false),
        globalIpRestrictionEnabled: systemSettingsService.getBoolean('ENABLE_GLOBAL_IP_RESTRICTION', false),
        allowSelfJitApproval: systemSettingsService.getBoolean('ALLOW_SELF_JIT_APPROVAL', true),
        auditAutoPruneEnabled: systemSettingsService.getBoolean('AUDIT_AUTO_PRUNE_ENABLED', false),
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
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const tenantCheck = tenantIdSchema.safeParse(tenantId);

  if (!tenantCheck.success) {
    res.status(400).json({ error: 'Invalid tenantId' });
    return;
  }

  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-tenant access blocked' });
    return;
  }

  try {
    const cacheKey = `tenant-secrets:${tenantCheck.data}:all`;
    const cached = await cacheService.getJSON<{ secrets: Array<Record<string, unknown>> }>(cacheKey);
    if (cached) {
      await safeLogAuditEvent({
        tenantId: tenantCheck.data,
        actorId: authCtx.actorId,
        actorType: authCtx.actorType,
        action: 'TENANT_SECRET_LIST',
        resourceType: 'TENANT',
        resourceId: tenantCheck.data,
        metadata: { count: cached.secrets.length, cached: true },
      });
      res.json(cached);
      return;
    }

    const secrets = await secretService.getSecrets(tenantCheck.data);

    const payload = { secrets };
    await cacheService.setJSON(cacheKey, payload, 30);

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'TENANT_SECRET_LIST',
      resourceType: 'TENANT',
      resourceId: tenantCheck.data,
      metadata: { count: secrets.length, cached: false },
    });

    res.json(payload);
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const data = await sessionManagerService.listOrgActiveSessions(tenantCheck.data, {
      actorId: authCtx.actorId,
      orgRole: authCtx.orgRole,
      permissions: authCtx.permissions,
      currentJti: authCtx.jti,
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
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
        currentJti: authCtx.jti,
      },
      jti => authService.revokeJti(jti),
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
  if (authCtx.tenantId && authCtx.tenantId !== tenantCheck.data) {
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
        currentJti: authCtx.jti,
      },
      jti => authService.revokeJti(jti),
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
