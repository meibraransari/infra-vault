import prisma from '../lib/prisma';
import { AuthContext } from '../middlewares/auth';
import { safeLogAuditEvent } from '../services/audit.service';
import { builtinRolesService } from '../services/builtin-roles.service';

export type ProjectAccessLevel = 'VIEWER' | 'EDITOR' | 'ADMIN';

const PROJECT_HIERARCHY: Record<ProjectAccessLevel, ProjectAccessLevel[]> = {
  ADMIN: ['ADMIN'],
  EDITOR: ['ADMIN', 'EDITOR'],
  VIEWER: ['ADMIN', 'EDITOR', 'VIEWER'],
};

function customPermsToProjectLevel(permissions: string[]): ProjectAccessLevel | null {
  if (permissions.includes('delete_secrets') || permissions.includes('share_secrets') || permissions.includes('manage_projects')) {
    return 'ADMIN';
  }
  if (permissions.includes('manage_secrets') || permissions.includes('rotate_secrets')) {
    return 'EDITOR';
  }
  if (permissions.includes('read_secrets')) {
    return 'VIEWER';
  }
  return null;
}

export async function assertProjectAccess(
  authCtx: AuthContext,
  projectId: string,
  required: ProjectAccessLevel,
  requiredPermissions?: string[],
): Promise<{ allowed: true; projectId: string; tenantId: string } | { allowed: false; status: number; error: string }> {
  if (!authCtx.tenantId) {
    return { allowed: false, status: 403, error: 'Forbidden: No organization context' };
  }

  const project = await prisma.project.findFirst({
    where: { id: projectId, tenantId: authCtx.tenantId, isDeleted: false },
    select: { id: true, tenantId: true },
  });

  if (!project) {
    return { allowed: false, status: 404, error: 'Project not found in active organization' };
  }

  if (authCtx.actorType === 'MACHINE_IDENTITY') {
    return { allowed: true, projectId: project.id, tenantId: project.tenantId };
  }

  const orgMembership = await prisma.userTenant.findUnique({
    where: { userId_tenantId: { userId: authCtx.actorId, tenantId: authCtx.tenantId } },
    select: {
      role: true,
      customRole: {
        select: { baseRole: true, permissions: true },
      },
    },
  });

  if (!orgMembership) {
    return { allowed: false, status: 403, error: 'Forbidden: Not a member of this organization' };
  }

  if (!orgMembership.customRole && orgMembership.role === 'OWNER') {
    return { allowed: true, projectId: project.id, tenantId: project.tenantId };
  }

  if (!orgMembership.customRole && orgMembership.role === 'ADMIN') {
    if (requiredPermissions && requiredPermissions.length > 0) {
      const effectiveAdminPerms = await builtinRolesService.getEffectiveRolePermissions(authCtx.tenantId, 'ADMIN');
      if (!requiredPermissions.some(p => effectiveAdminPerms.includes(p))) {
        return {
          allowed: false,
          status: 403,
          error: `Forbidden: Role 'ADMIN' lacks '${requiredPermissions.join(' or ')}' permission`,
        };
      }
    }
    return { allowed: true, projectId: project.id, tenantId: project.tenantId };
  }

  // Custom Role enforcement when assigned
  if (orgMembership.customRole) {
    const perms = orgMembership.customRole.permissions;
    if (requiredPermissions && requiredPermissions.length > 0 && !requiredPermissions.some(p => perms.includes(p))) {
      return {
        allowed: false,
        status: 403,
        error: `Forbidden: Custom role lacks '${requiredPermissions.join(' or ')}' permission`,
      };
    }
    const customLevel = customPermsToProjectLevel(perms);
    const hasOrgWideProjectScope = perms.includes('access_all_projects') || perms.includes('manage_projects');

    if (hasOrgWideProjectScope) {
      if (customLevel && PROJECT_HIERARCHY[required].includes(customLevel)) {
        return { allowed: true, projectId: project.id, tenantId: project.tenantId };
      }
      return {
        allowed: false,
        status: 403,
        error: `Forbidden: Custom role lacks project '${required}' permissions`,
      };
    }

    const projectMember = await prisma.projectMember.findUnique({
      where: { userId_projectId: { userId: authCtx.actorId, projectId: project.id } },
      select: { id: true, role: true, jitExpiresAt: true },
    });

    if (projectMember?.jitExpiresAt && projectMember.jitExpiresAt.getTime() <= Date.now()) {
      await prisma.projectMember.deleteMany({ where: { id: projectMember.id } });
      await safeLogAuditEvent({
        tenantId: project.tenantId,
        projectId: project.id,
        actorId: authCtx.actorId,
        actorType: 'SYSTEM',
        action: 'JIT_EXPIRE',
        resourceType: 'PROJECT_MEMBER',
        resourceId: projectMember.id,
        metadata: { expiredRole: projectMember.role, expiredAt: projectMember.jitExpiresAt.toISOString() },
      });
      return { allowed: false, status: 403, error: 'Forbidden: Temporary JIT project access has expired' };
    }

    if (!projectMember) {
      return { allowed: false, status: 403, error: 'Forbidden: You do not have access to this project' };
    }

    const memberLevel = projectMember.role as ProjectAccessLevel;
    // Allow either the explicit project role OR elevated custom role permission inside assigned projects
    if (
      PROJECT_HIERARCHY[required].includes(memberLevel) ||
      (customLevel && PROJECT_HIERARCHY[required].includes(customLevel))
    ) {
      return { allowed: true, projectId: project.id, tenantId: project.tenantId };
    }

    return {
      allowed: false,
      status: 403,
      error: `Forbidden: Requires project '${required}' role, you have '${memberLevel}'`,
    };
  }

  if (orgMembership.role === 'AUDITOR') {
    const effectiveAuditorPerms = await builtinRolesService.getEffectiveRolePermissions(authCtx.tenantId, 'AUDITOR');
    if (requiredPermissions && requiredPermissions.length > 0) {
      if (requiredPermissions.some(p => effectiveAuditorPerms.includes(p))) {
        return { allowed: true, projectId: project.id, tenantId: project.tenantId };
      }
      return { allowed: false, status: 403, error: 'Forbidden: Auditors have read-only metadata access' };
    }
    if (required === 'VIEWER') {
      return { allowed: true, projectId: project.id, tenantId: project.tenantId };
    }
    return { allowed: false, status: 403, error: 'Forbidden: Auditors have read-only metadata access' };
  }

  const projectMember = await prisma.projectMember.findUnique({
    where: { userId_projectId: { userId: authCtx.actorId, projectId: project.id } },
    select: { id: true, role: true, jitExpiresAt: true },
  });

  if (projectMember?.jitExpiresAt && projectMember.jitExpiresAt.getTime() <= Date.now()) {
    await prisma.projectMember.deleteMany({ where: { id: projectMember.id } });
    await safeLogAuditEvent({
      tenantId: project.tenantId,
      projectId: project.id,
      actorId: authCtx.actorId,
      actorType: 'SYSTEM',
      action: 'JIT_EXPIRE',
      resourceType: 'PROJECT_MEMBER',
      resourceId: projectMember.id,
      metadata: { expiredRole: projectMember.role, expiredAt: projectMember.jitExpiresAt.toISOString() },
    });
    return { allowed: false, status: 403, error: 'Forbidden: Temporary JIT project access has expired' };
  }

  if (!projectMember) {
    return { allowed: false, status: 403, error: 'Forbidden: You do not have access to this project' };
  }

  const effectiveRole = projectMember.role as ProjectAccessLevel;
  if (!PROJECT_HIERARCHY[required].includes(effectiveRole)) {
    return {
      allowed: false,
      status: 403,
      error: `Forbidden: Requires project '${required}' role, you have '${effectiveRole}'`,
    };
  }

  return { allowed: true, projectId: project.id, tenantId: project.tenantId };
}
