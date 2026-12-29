/**
 * The one place that decides whether somebody may work in a project.
 *
 * Human users need a sufficient project role or permission. Machine identities are refused unless
 * the calling operation states which action it needs in which environments, and the passport
 * covers all of them in exactly this project.
 */

import prisma from '../lib/prisma';
import { AuthContext } from '../middlewares/auth';
import { safeLogAuditEvent } from '../services/audit.service';
import { builtinRolesService } from '../services/builtin-roles.service';
import { MachineAction, MachineIdentityService } from '../services/machine-identity.service';

export type ProjectAccessLevel = 'VIEWER' | 'EDITOR' | 'ADMIN';

type Denial = { allowed: false; status: number; error: string; code?: string };

export type ProjectAccessResult = { allowed: true; projectId: string; tenantId: string } | Denial;

/** What a machine identity needs for an operation. Omit it and machines are refused. */
export interface MachineRequirement {
  action: MachineAction;
  /**
   * Every environment the operation touches; all of them must be covered. 'covered-only' is for
   * overviews that leave out what coversEnvironment() does not confirm.
   */
  environments: string[] | 'covered-only';
}

const PROJECT_HIERARCHY: Record<ProjectAccessLevel, ProjectAccessLevel[]> = {
  ADMIN: ['ADMIN'],
  EDITOR: ['ADMIN', 'EDITOR'],
  VIEWER: ['ADMIN', 'EDITOR', 'VIEWER'],
};

const isSufficient = (required: ProjectAccessLevel, level: ProjectAccessLevel | null): boolean =>
  level !== null && PROJECT_HIERARCHY[required].includes(level);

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

const denied = (status: number, error: string, code?: string): Denial => ({
  allowed: false,
  status,
  error,
  ...(code ? { code } : {}),
});

// ─── Machine identities ─────────────────────────────────────────────────────

/** False only for a passport whose scopes do not include the environment. */
export function coversEnvironment(authCtx: AuthContext, environment: string, action: MachineAction): boolean {
  return (
    authCtx.actorType === 'USER' || MachineIdentityService.canAccess(authCtx.scopes || [], `${environment}:${action}`)
  );
}

function checkMachine(
  authCtx: AuthContext,
  project: { id: string; tenantId: string },
  machine: MachineRequirement | undefined,
): ProjectAccessResult {
  if (!machine) {
    return denied(403, 'Forbidden: Machine identities cannot use this function', 'MACHINE_NOT_ALLOWED');
  }
  if (!authCtx.projectId) {
    return denied(
      403,
      'Forbidden: This passport is not assigned to a project yet. An administrator has to choose its project under Access & Roles.',
      'PASSPORT_UNBOUND',
    );
  }
  if (authCtx.projectId !== project.id) {
    return denied(403, 'Forbidden: This passport belongs to a different project', 'PASSPORT_PROJECT_MISMATCH');
  }

  const granted: ProjectAccessResult = { allowed: true, projectId: project.id, tenantId: project.tenantId };
  if (machine.environments === 'covered-only') {
    const hasAction = (authCtx.scopes || []).some(scope => ['*', machine.action].includes(scope.split(':')[1]));
    return hasAction ? granted : denied(403, `Forbidden: Passport lacks scope '${machine.action}'`, 'PASSPORT_SCOPE');
  }

  const missing = machine.environments.filter(environment => !coversEnvironment(authCtx, environment, machine.action));
  if (machine.environments.length === 0 || missing.length > 0) {
    const scopes = Array.from(new Set(missing)).map(environment => `${environment}:${machine.action}`);
    return denied(403, `Forbidden: Passport lacks scope '${scopes.join("', '") || machine.action}'`, 'PASSPORT_SCOPE');
  }
  return granted;
}

// ─── Human users ────────────────────────────────────────────────────────────

/**
 * What the organization membership alone decides. 'member' means it depends on the project role,
 * which `elevated` can exceed.
 */
type OrgDecision = 'granted' | Denial | { member: true; elevated: ProjectAccessLevel | null };

async function decideForOrganization(
  authCtx: AuthContext,
  required: ProjectAccessLevel,
  requiredPermissions: string[],
): Promise<OrgDecision> {
  const tenantId = authCtx.tenantId as string;
  const membership = await prisma.userTenant.findUnique({
    where: { userId_tenantId: { userId: authCtx.actorId, tenantId } },
    select: { role: true, customRole: { select: { permissions: true } } },
  });
  if (!membership) return denied(403, 'Forbidden: Not a member of this organization');

  const holdsOne = (permissions: string[]) =>
    requiredPermissions.length === 0 || requiredPermissions.some(p => permissions.includes(p));

  if (membership.customRole) {
    const permissions = membership.customRole.permissions;
    if (!holdsOne(permissions)) {
      return denied(403, `Forbidden: Custom role lacks '${requiredPermissions.join(' or ')}' permission`);
    }
    const level = customPermsToProjectLevel(permissions);
    if (permissions.includes('access_all_projects') || permissions.includes('manage_projects')) {
      return isSufficient(required, level)
        ? 'granted'
        : denied(403, `Forbidden: Custom role lacks project '${required}' permissions`);
    }
    return { member: true, elevated: level };
  }

  if (membership.role === 'OWNER') return 'granted';

  const permissions = await builtinRolesService.getEffectiveRolePermissions(tenantId, membership.role);
  if (membership.role === 'ADMIN') {
    return holdsOne(permissions)
      ? 'granted'
      : denied(403, `Forbidden: Role 'ADMIN' lacks '${requiredPermissions.join(' or ')}' permission`);
  }
  if (membership.role === 'AUDITOR') {
    const allowed = requiredPermissions.length > 0 ? holdsOne(permissions) : required === 'VIEWER';
    return allowed ? 'granted' : denied(403, 'Forbidden: Auditors have read-only metadata access');
  }

  // For ordinary users the project role says what they may do. The one permission of their
  // organization role is reading credentials, and an organization can take that away.
  if (requiredPermissions.includes('read_secrets') && !permissions.includes('read_secrets')) {
    return denied(403, "Forbidden: Role 'USER' lacks 'read_secrets' permission");
  }
  return { member: true, elevated: null };
}

/** A membership that ran out counts as none, and is cleaned up on the way. */
async function findActiveProjectMember(authCtx: AuthContext, project: { id: string; tenantId: string }) {
  const member = await prisma.projectMember.findUnique({
    where: { userId_projectId: { userId: authCtx.actorId, projectId: project.id } },
    select: { id: true, role: true, jitExpiresAt: true },
  });
  if (!member?.jitExpiresAt || member.jitExpiresAt.getTime() > Date.now()) return { member, expired: false };

  await prisma.projectMember.deleteMany({ where: { id: member.id, jitExpiresAt: { lte: new Date() } } });
  await safeLogAuditEvent({
    tenantId: project.tenantId,
    projectId: project.id,
    actorId: authCtx.actorId,
    actorType: 'SYSTEM',
    action: 'JIT_EXPIRE',
    resourceType: 'PROJECT_MEMBER',
    resourceId: member.id,
    metadata: { expiredRole: member.role, expiredAt: member.jitExpiresAt.toISOString() },
  });
  return { member: null, expired: true };
}

// ─── Checks ─────────────────────────────────────────────────────────────────

export async function assertProjectAccess(
  authCtx: AuthContext,
  projectId: string,
  required: ProjectAccessLevel,
  requiredPermissions: string[] = [],
  machine?: MachineRequirement,
): Promise<ProjectAccessResult> {
  if (!authCtx.tenantId) {
    return denied(403, 'Forbidden: No organization context');
  }

  const project = await prisma.project.findFirst({
    where: { id: projectId, tenantId: authCtx.tenantId, isDeleted: false },
    select: { id: true, tenantId: true },
  });
  if (!project) {
    return denied(404, 'Project not found in active organization');
  }

  if (authCtx.actorType !== 'USER') {
    const result = checkMachine(authCtx, project, machine);
    if (!result.allowed) {
      await safeLogAuditEvent({
        tenantId: project.tenantId,
        projectId: project.id,
        actorId: authCtx.actorId,
        actorType: authCtx.actorType,
        action: 'PASSPORT_ACCESS_DENIED',
        resourceType: 'PROJECT',
        resourceId: project.id,
        metadata: { code: result.code || null, action: machine?.action || null, scopes: authCtx.scopes || [] },
      });
    }
    return result;
  }

  const granted: ProjectAccessResult = { allowed: true, projectId: project.id, tenantId: project.tenantId };
  const decision = await decideForOrganization(authCtx, required, requiredPermissions);
  if (decision === 'granted') return granted;
  if ('allowed' in decision) return decision;

  const { member, expired } = await findActiveProjectMember(authCtx, project);
  if (expired) return denied(403, 'Forbidden: Temporary JIT project access has expired');
  if (!member) return denied(403, 'Forbidden: You do not have access to this project');

  const memberLevel = member.role as ProjectAccessLevel;
  if (isSufficient(required, memberLevel) || isSufficient(required, decision.elevated)) return granted;
  return denied(403, `Forbidden: Requires project '${required}' role, you have '${memberLevel}'`);
}

const PROJECT_ROLE_PERMISSIONS: Record<ProjectAccessLevel, string[]> = {
  VIEWER: ['read_secrets'],
  EDITOR: ['read_secrets', 'manage_secrets'],
  ADMIN: ['read_secrets', 'manage_secrets', 'delete_secrets', 'share_secrets'],
};

/** Whoever gives somebody a project role, permanently or for a time, needs all of that access themselves. */
export async function assertCanGrantProjectRole(
  actor: Pick<AuthContext, 'actorType' | 'actorId' | 'tenantId'>,
  projectId: string,
  role: ProjectAccessLevel,
): Promise<ProjectAccessResult> {
  let result: ProjectAccessResult = denied(403, 'Forbidden');
  for (const permission of PROJECT_ROLE_PERMISSIONS[role]) {
    result = await assertProjectAccess(actor as AuthContext, projectId, role, [permission]);
    if (!result.allowed) {
      return result.status === 404
        ? result
        : denied(403, `Forbidden: You cannot give '${role}' access to a project without having it yourself`);
    }
  }
  return result;
}

/** Every project of the active organization in which assertProjectAccess() would agree. */
export async function listAccessibleProjectIds(
  authCtx: AuthContext,
  required: ProjectAccessLevel,
  requiredPermissions: string[] = [],
  machine?: MachineRequirement,
): Promise<string[]> {
  if (!authCtx.tenantId) return [];

  if (authCtx.actorType !== 'USER') {
    if (!authCtx.projectId) return [];
    const result = await assertProjectAccess(authCtx, authCtx.projectId, required, requiredPermissions, machine);
    return result.allowed ? [result.projectId] : [];
  }

  const decision = await decideForOrganization(authCtx, required, requiredPermissions);
  if (decision !== 'granted' && 'allowed' in decision) return [];

  const projects = await prisma.project.findMany({
    where: {
      tenantId: authCtx.tenantId,
      isDeleted: false,
      ...(decision === 'granted'
        ? {}
        : {
            memberships: {
              some: {
                userId: authCtx.actorId,
                OR: [{ jitExpiresAt: null }, { jitExpiresAt: { gt: new Date() } }],
                ...(isSufficient(required, decision.elevated) ? {} : { role: { in: PROJECT_HIERARCHY[required] } }),
              },
            },
          }),
    },
    orderBy: { createdAt: 'asc' },
    select: { id: true },
  });
  return projects.map(project => project.id);
}

/**
 * Projects whose name, members and statistics the user may see. Roles with access_all_projects or
 * manage_projects see every project, even when they cannot open its credentials.
 */
export async function listVisibleProjects(authCtx: AuthContext): Promise<{ all: boolean; ids: string[] }> {
  if (!authCtx.tenantId || authCtx.actorType !== 'USER') return { all: false, ids: [] };

  const membership = await prisma.userTenant.findUnique({
    where: { userId_tenantId: { userId: authCtx.actorId, tenantId: authCtx.tenantId } },
    select: { role: true, customRole: { select: { permissions: true } } },
  });
  if (!membership) return { all: false, ids: [] };

  const all = membership.customRole
    ? membership.customRole.permissions.some(p => p === 'access_all_projects' || p === 'manage_projects')
    : membership.role !== 'USER';
  const projects = await prisma.project.findMany({
    where: {
      tenantId: authCtx.tenantId,
      isDeleted: false,
      ...(all
        ? {}
        : {
            memberships: {
              some: {
                userId: authCtx.actorId,
                OR: [{ jitExpiresAt: null }, { jitExpiresAt: { gt: new Date() } }],
              },
            },
          }),
    },
    select: { id: true },
  });
  return { all, ids: projects.map(project => project.id) };
}
