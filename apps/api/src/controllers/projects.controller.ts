import { Request, Response } from 'express';
import { randomBytes } from 'crypto';
import prisma from '../lib/prisma';
import { getAuthContext } from '../utils/request';
import { logger } from '../utils/logger';
import { safeLogAuditEvent } from '../services/audit.service';
import { cacheService } from '../services/cache.service';
import {
  createProjectSchema,
  projectMemberSchema,
  tenantIdSchema,
  updateProjectMemberRoleSchema,
  updateProjectSchema,
  uuidSchema,
} from '../schemas/common-schema';

function slugifyName(name: string): string {
  return (
    name
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'project'
  );
}

function uniqueSlug(base: string): string {
  return `${base}-${randomBytes(3).toString('hex')}`;
}

// ─── Organization-Scoped Projects (Organization -> Project -> Env -> Creds) ─

/** GET /api/v1/organizations/:tenantId/projects */
export async function listOrgProjects(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(tenantId);

  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const orgMembership = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId: authCtx.actorId, tenantId: orgCheck.data } },
      select: { role: true },
    });
    if (!orgMembership) {
      res.status(403).json({ error: 'Not a member of this organization' });
      return;
    }

    const isOrgAdmin =
      orgMembership.role === 'OWNER' || orgMembership.role === 'ADMIN' || orgMembership.role === 'AUDITOR';

    const projects = await prisma.project.findMany({
      where: {
        tenantId: orgCheck.data,
        isDeleted: false,
        ...(isOrgAdmin ? {} : { memberships: { some: { userId: authCtx.actorId } } }),
      },
      orderBy: { createdAt: 'asc' },
      include: {
        memberships: {
          where: { userId: authCtx.actorId },
          select: { role: true },
        },
        _count: {
          select: {
            secrets: { where: { isDeleted: false } },
            memberships: true,
          },
        },
      },
    });

    res.json({
      data: projects.map(p => ({
        id: p.id,
        name: p.name,
        slug: p.slug,
        description: p.description,
        environmentDefaults: p.environmentDefaults,
        metadata: p.metadata,
        tenantId: p.tenantId,
        role: orgMembership.role === 'OWNER' || orgMembership.role === 'ADMIN'
          ? 'ADMIN'
          : p.memberships[0]?.role || 'VIEWER',
        secretCount: p._count.secrets,
        memberCount: p._count.memberships,
        createdAt: p.createdAt,
        updatedAt: p.updatedAt,
      })),
    });
  } catch {
    res.status(500).json({ error: 'Failed to list projects' });
  }
}

/** POST /api/v1/organizations/:tenantId/projects */
export async function createOrgProject(req: Request, res: Response): Promise<void> {
  const { tenantId } = req.params;
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(tenantId);

  if (!orgCheck.success) {
    res.status(400).json({ error: 'Invalid organization ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = createProjectSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid project payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const project = await prisma.project.create({
      data: {
        name: parsed.data.name,
        slug: `${slugifyName(parsed.data.name)}-${randomBytes(2).toString('hex')}`,
        description: parsed.data.description,
        environmentDefaults: parsed.data.environmentDefaults || ['development', 'quality', 'staging', 'production'],
        metadata: parsed.data.metadata ? (parsed.data.metadata as any) : undefined,
        tenantId: orgCheck.data,
      },
    });

    await prisma.projectMember.create({
      data: {
        userId: authCtx.actorId,
        projectId: project.id,
        role: 'ADMIN',
      },
    });

    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      projectId: project.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'PROJECT_CREATE',
      resourceType: 'PROJECT',
      resourceId: project.id,
      metadata: { name: project.name, slug: project.slug },
    });

    res.status(201).json({
      project: {
        id: project.id,
        name: project.name,
        slug: project.slug,
        description: project.description,
        environmentDefaults: project.environmentDefaults,
        metadata: project.metadata,
        tenantId: project.tenantId,
        role: 'ADMIN',
        secretCount: 0,
        memberCount: 1,
        createdAt: project.createdAt,
        updatedAt: project.updatedAt,
      },
    });
  } catch (err: any) {
    if (err?.code === 'P2002') {
      res.status(409).json({ error: 'Project slug conflict. Retry request.' });
      return;
    }
    res.status(500).json({ error: 'Failed to create project' });
  }
}

/** GET /api/v1/organizations/:tenantId/projects/:projectId */
export async function getOrgProjectDetails(req: Request, res: Response): Promise<void> {
  const { tenantId, projectId } = req.params;
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(tenantId);
  const projCheck = uuidSchema.safeParse(projectId);

  if (!orgCheck.success || !projCheck.success) {
    res.status(400).json({ error: 'Invalid organization or project ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const project = await prisma.project.findFirst({
      where: { id: projCheck.data, tenantId: orgCheck.data, isDeleted: false },
      include: {
        memberships: {
          include: { user: { select: { id: true, email: true } } },
          orderBy: { createdAt: 'asc' },
        },
        _count: {
          select: {
            secrets: { where: { isDeleted: false } },
            credentialShares: { where: { revokedAt: null } },
            folderShares: { where: { revokedAt: null } },
            externalShareLinks: { where: { revokedAt: null } },
          },
        },
      },
    });
    if (!project) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }

    res.json({
      project: {
        id: project.id,
        name: project.name,
        slug: project.slug,
        description: project.description,
        environmentDefaults: project.environmentDefaults,
        metadata: project.metadata,
        tenantId: project.tenantId,
        createdAt: project.createdAt,
        updatedAt: project.updatedAt,
        secretCount: project._count.secrets,
        memberCount: project.memberships.length,
        shareCount: project._count.credentialShares + project._count.folderShares + project._count.externalShareLinks,
        members: project.memberships.map(m => ({
          id: m.id,
          userId: m.user.id,
          email: m.user.email,
          role: m.role,
        })),
      },
    });
  } catch {
    res.status(500).json({ error: 'Failed to load project details' });
  }
}

/** PATCH /api/v1/organizations/:tenantId/projects/:projectId */
export async function updateOrgProject(req: Request, res: Response): Promise<void> {
  const { tenantId, projectId } = req.params;
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(tenantId);
  const projCheck = uuidSchema.safeParse(projectId);

  if (!orgCheck.success || !projCheck.success) {
    res.status(400).json({ error: 'Invalid organization or project ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = updateProjectSchema.safeParse(req.body);
  if (!parsed.success || Object.keys(parsed.data).length === 0) {
    res.status(400).json({ error: 'Invalid project update payload' });
    return;
  }

  try {
    const existing = await prisma.project.findFirst({
      where: { id: projCheck.data, tenantId: orgCheck.data, isDeleted: false },
    });
    if (!existing) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }

    const updated = await prisma.project.update({
      where: { id: existing.id },
      data: {
        ...(parsed.data.name ? { name: parsed.data.name } : {}),
        ...(parsed.data.description !== undefined ? { description: parsed.data.description || null } : {}),
        ...(parsed.data.environmentDefaults ? { environmentDefaults: parsed.data.environmentDefaults } : {}),
        ...(parsed.data.metadata !== undefined ? { metadata: parsed.data.metadata as any } : {}),
      },
    });

    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      projectId: updated.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'PROJECT_UPDATE',
      resourceType: 'PROJECT',
      resourceId: updated.id,
      metadata: { name: updated.name },
    });

    res.json({ project: updated });
  } catch {
    res.status(500).json({ error: 'Failed to update project' });
  }
}

/** DELETE /api/v1/organizations/:tenantId/projects/:projectId */
export async function deleteOrgProject(req: Request, res: Response): Promise<void> {
  const { tenantId, projectId } = req.params;
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(tenantId);
  const projCheck = uuidSchema.safeParse(projectId);

  if (!orgCheck.success || !projCheck.success) {
    res.status(400).json({ error: 'Invalid organization or project ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const existing = await prisma.project.findFirst({
      where: { id: projCheck.data, tenantId: orgCheck.data, isDeleted: false },
    });
    if (!existing) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }

    const count = await prisma.project.count({ where: { tenantId: orgCheck.data, isDeleted: false } });
    if (count <= 1) {
      res.status(400).json({ error: 'Organization must retain at least one project' });
      return;
    }

    await prisma.project.update({
      where: { id: existing.id },
      data: {
        isDeleted: true,
        deletedAt: new Date(),
        deletedById: authCtx.actorId,
        slug: `${existing.slug}__deleted_${Date.now()}`,
      },
    });

    await cacheService.deleteByPrefix(`secrets:${orgCheck.data}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${orgCheck.data}:`);

    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      projectId: existing.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'PROJECT_DELETE',
      resourceType: 'PROJECT',
      resourceId: existing.id,
      metadata: { name: existing.name, softDeleted: true, recycleBin: true },
    });

    res.json({ success: true });
  } catch {
    res.status(500).json({ error: 'Failed to delete project' });
  }
}

// ─── Project Members & Role Management ──────────────────────────────────────

/** GET /api/v1/organizations/:tenantId/projects/:projectId/members */
export async function listProjectMembers(req: Request, res: Response): Promise<void> {
  const { tenantId, projectId } = req.params;
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(tenantId);
  const projCheck = uuidSchema.safeParse(projectId);

  if (!orgCheck.success || !projCheck.success) {
    res.status(400).json({ error: 'Invalid organization or project ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const project = await prisma.project.findFirst({
      where: { id: projCheck.data, tenantId: orgCheck.data, isDeleted: false },
      select: { id: true },
    });
    if (!project) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }

    // Prune any expired JIT temporary elevations before listing
    await prisma.projectMember.deleteMany({
      where: {
        projectId: projCheck.data,
        jitExpiresAt: { lte: new Date() },
      },
    });

    const members = await prisma.projectMember.findMany({
      where: { projectId: projCheck.data },
      include: { user: { select: { id: true, email: true } } },
      orderBy: { createdAt: 'asc' },
    });

    res.json({
      data: members.map(m => ({
        id: m.id,
        userId: m.user.id,
        email: m.user.email,
        role: m.role,
        jitExpiresAt: m.jitExpiresAt,
        createdAt: m.createdAt,
      })),
    });
  } catch {
    res.status(500).json({ error: 'Failed to list project members' });
  }
}

/** POST /api/v1/organizations/:tenantId/projects/:projectId/members */
export async function upsertProjectMember(req: Request, res: Response): Promise<void> {
  const { tenantId, projectId } = req.params;
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(tenantId);
  const projCheck = uuidSchema.safeParse(projectId);

  if (!orgCheck.success || !projCheck.success) {
    res.status(400).json({ error: 'Invalid organization or project ID' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = projectMemberSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid project member payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const project = await prisma.project.findFirst({
      where: { id: projCheck.data, tenantId: orgCheck.data, isDeleted: false },
      select: { id: true, name: true },
    });
    if (!project) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }

    const targetUser = await prisma.user.findUnique({
      where: { email: parsed.data.email.toLowerCase().trim() },
      select: { id: true, email: true },
    });
    if (!targetUser) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    // Ensure user belongs to the parent organization (as USER if not yet member)
    await prisma.userTenant.upsert({
      where: { userId_tenantId: { userId: targetUser.id, tenantId: orgCheck.data } },
      create: { userId: targetUser.id, tenantId: orgCheck.data, role: 'USER' },
      update: {},
    });

    const member = await prisma.projectMember.upsert({
      where: { userId_projectId: { userId: targetUser.id, projectId: project.id } },
      create: { userId: targetUser.id, projectId: project.id, role: parsed.data.role, jitExpiresAt: null },
      update: { role: parsed.data.role, jitExpiresAt: null },
    });

    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      projectId: project.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'PROJECT_MEMBER_ADD',
      resourceType: 'PROJECT_MEMBER',
      resourceId: targetUser.id,
      metadata: { email: targetUser.email, role: parsed.data.role, projectName: project.name },
    });

    res.status(201).json({
      member: {
        id: member.id,
        userId: targetUser.id,
        email: targetUser.email,
        role: member.role,
      },
    });
  } catch {
    res.status(500).json({ error: 'Failed to assign project member' });
  }
}

/** PATCH /api/v1/organizations/:tenantId/projects/:projectId/members/:userId */
export async function updateProjectMemberRole(req: Request, res: Response): Promise<void> {
  const { tenantId, projectId, userId } = req.params;
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(tenantId);
  const projCheck = uuidSchema.safeParse(projectId);
  const userCheck = uuidSchema.safeParse(userId);

  if (!orgCheck.success || !projCheck.success || !userCheck.success) {
    res.status(400).json({ error: 'Invalid identifiers' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  const parsed = updateProjectMemberRoleSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid role' });
    return;
  }

  try {
    const project = await prisma.project.findFirst({
      where: { id: projCheck.data, tenantId: orgCheck.data, isDeleted: false },
      select: { id: true },
    });
    if (!project) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }

    const updated = await prisma.projectMember.update({
      where: { userId_projectId: { userId: userCheck.data, projectId: project.id } },
      data: { role: parsed.data.role },
      include: { user: { select: { email: true } } },
    });

    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      projectId: project.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'PROJECT_MEMBER_UPDATE',
      resourceType: 'PROJECT_MEMBER',
      resourceId: userCheck.data,
      metadata: { email: updated.user.email, role: updated.role },
    });

    res.json({ success: true, role: updated.role });
  } catch {
    res.status(500).json({ error: 'Failed to update project member role' });
  }
}

/** DELETE /api/v1/organizations/:tenantId/projects/:projectId/members/:userId */
export async function removeProjectMember(req: Request, res: Response): Promise<void> {
  const { tenantId, projectId, userId } = req.params;
  const authCtx = getAuthContext(req);
  const orgCheck = tenantIdSchema.safeParse(tenantId);
  const projCheck = uuidSchema.safeParse(projectId);
  const userCheck = uuidSchema.safeParse(userId);

  if (!orgCheck.success || !projCheck.success || !userCheck.success) {
    res.status(400).json({ error: 'Invalid identifiers' });
    return;
  }
  if (authCtx.tenantId && authCtx.tenantId !== orgCheck.data) {
    res.status(403).json({ error: 'Cross-organization access blocked' });
    return;
  }

  try {
    const project = await prisma.project.findFirst({
      where: { id: projCheck.data, tenantId: orgCheck.data, isDeleted: false },
      select: { id: true },
    });
    if (!project) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }

    await prisma.projectMember.delete({
      where: { userId_projectId: { userId: userCheck.data, projectId: project.id } },
    });

    await safeLogAuditEvent({
      tenantId: orgCheck.data,
      projectId: project.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'PROJECT_MEMBER_REMOVE',
      resourceType: 'PROJECT_MEMBER',
      resourceId: userCheck.data,
      metadata: {},
    });

    res.json({ success: true });
  } catch {
    res.status(500).json({ error: 'Failed to remove project member' });
  }
}

// ─── Legacy /api/v1/projects compatibility (Tenant-level) ────────────────────

export async function listProjects(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Only human users can list projects' });
    return;
  }

  try {
    const memberships = await prisma.userTenant.findMany({
      where: { userId: authCtx.actorId },
      select: {
        role: true,
        tenant: {
          select: {
            id: true,
            name: true,
            slug: true,
            createdAt: true,
            updatedAt: true,
          },
        },
      },
      orderBy: { createdAt: 'asc' },
    });

    res.json({
      data: memberships.map(m => ({
        id: m.tenant.id,
        name: m.tenant.name,
        slug: m.tenant.slug,
        role: m.role,
        createdAt: m.tenant.createdAt,
        updatedAt: m.tenant.updatedAt,
      })),
    });
  } catch {
    res.status(500).json({ error: 'Failed to list projects' });
  }
}

export async function createProject(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || !authCtx.actorId) {
    res.status(403).json({ error: 'Only human users can create projects' });
    return;
  }

  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  if (!name || name.length < 2 || name.length > 80) {
    res.status(400).json({ error: 'name must be between 2 and 80 characters' });
    return;
  }

  const base = slugifyName(name);

  try {
    const tenant = await prisma.tenant.create({
      data: {
        name,
        slug: uniqueSlug(base),
        settings: { defaultRegion: 'us-east-1' },
      },
    });

    await prisma.userTenant.create({
      data: {
        userId: authCtx.actorId,
        tenantId: tenant.id,
        role: 'OWNER',
      },
    });

    await prisma.project.create({
      data: {
        name: 'Project A',
        slug: 'project-a',
        environmentDefaults: ['development', 'quality', 'staging', 'production'],
        tenantId: tenant.id,
      },
    });

    logger.audit('Organization created', { tenantId: tenant.id, userId: authCtx.actorId });
    await safeLogAuditEvent({
      tenantId: tenant.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'ORG_CREATE',
      resourceType: 'ORGANIZATION',
      resourceId: tenant.id,
      metadata: { name: tenant.name },
    });

    res.status(201).json({
      project: {
        id: tenant.id,
        name: tenant.name,
        slug: tenant.slug,
        role: 'OWNER',
      },
    });
  } catch (err: any) {
    if (err?.code === 'P2002') {
      res.status(409).json({ error: 'Project slug conflict. Retry request.' });
      return;
    }
    res.status(500).json({ error: 'Failed to create project' });
  }
}

export async function updateProject(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projectId = req.params.projectId;
  const projectName = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  if (!projectName || projectName.length < 2 || projectName.length > 80) {
    res.status(400).json({ error: 'name must be between 2 and 80 characters' });
    return;
  }

  try {
    const updated = await prisma.tenant.update({
      where: { id: projectId },
      data: { name: projectName },
      select: { id: true, name: true, slug: true, updatedAt: true },
    });

    logger.audit('Organization updated', { tenantId: updated.id, name: updated.name });
    await safeLogAuditEvent({
      tenantId: updated.id,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'ORG_UPDATE',
      resourceType: 'ORGANIZATION',
      resourceId: updated.id,
      metadata: { name: updated.name },
    });
    res.json({ project: updated });
  } catch {
    res.status(500).json({ error: 'Failed to update project' });
  }
}
