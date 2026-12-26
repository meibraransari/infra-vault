/**
 * Organizations Controller — Multi-Organization Administration & Member RBAC
 *
 * Constraint: Restricts outputting encryptedData or decrypted payloads.
 * All queries enforce organization isolation via tenantId.
 */

import { Request, Response } from 'express';
import { SecretService } from '../services/secret-service';
import { cacheService } from '../services/cache.service';
import { authService } from '../services/user-auth';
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
            projects: true,
            memberships: true,
            secrets: { where: { isDeleted: false } },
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
      include: { user: { select: { email: true } } },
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

    await prisma.projectMember.deleteMany({
      where: {
        userId: userCheck.data,
        project: { tenantId: tenantCheck.data },
      },
    });

    await prisma.userTenant.delete({
      where: { userId_tenantId: { userId: userCheck.data, tenantId: tenantCheck.data } },
    });

    await safeLogAuditEvent({
      tenantId: tenantCheck.data,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'MEMBER_REMOVE',
      resourceType: 'ORGANIZATION_MEMBER',
      resourceId: userCheck.data,
      metadata: { email: existing.user.email, previousRole: existing.role },
    });

    res.json({ success: true });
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
      res.json(cached);
      return;
    }

    const secrets = await secretService.getSecrets(tenantCheck.data);

    const payload = { secrets };
    await cacheService.setJSON(cacheKey, payload, 30);

    res.json(payload);
  } catch {
    logger.error('[Organizations:Secrets] Read failed', { tenantId: tenantCheck.data });
    res.status(500).json({ error: 'Failed to read secrets' });
  }
}
