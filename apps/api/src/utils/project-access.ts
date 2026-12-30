/**
 * The one place that decides whether somebody may work in a project.
 *
 * Human users need a sufficient project role or permission. Machine identities are refused unless
 * the calling operation states which action it needs in which environments, and the passport
 * covers all of them in exactly this project.
 */

import prisma from '../lib/prisma';
import { AuthContext } from '../middlewares/auth';
import { computeEffectivePermissions } from '../config/permissions';
import { safeLogAuditEvent } from '../services/audit.service';
import { builtinRolesService } from '../services/builtin-roles.service';
import { MachineAction, MachineIdentityService } from '../services/machine-identity.service';

export type ProjectAccessLevel = 'VIEWER' | 'EDITOR' | 'ADMIN';

type Denial = { allowed: false; status: number; error: string; code?: string };

export type ProjectAccessResult =
  | {
      allowed: true;
      projectId: string;
      tenantId: string;
      /** When temporary access runs out. Null for access without an end date. */
      endsAt: Date | null;
      /** Null means all environments are allowed; non-empty array restricts to listed lowercase env slugs. */
      allowedEnvironments: string[] | null;
    }
  | Denial;

export function isEnvironmentAllowed(
  allowedEnvironments: string[] | null | undefined,
  environment: string,
): boolean {
  if (!allowedEnvironments || allowedEnvironments.length === 0) return true;
  return allowedEnvironments.includes(environment.trim().toLowerCase());
}

function machineAllowedEnvironments(authCtx: AuthContext): string[] | null {
  const scopes = authCtx.scopes || [];
  if (scopes.some(s => s.startsWith('*:'))) return null;
  const envs = Array.from(new Set(scopes.map(s => s.split(':')[0]?.trim().toLowerCase()).filter(Boolean)));
  return envs;
}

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

  const granted: ProjectAccessResult = {
    allowed: true,
    projectId: project.id,
    tenantId: project.tenantId,
    endsAt: null,
    allowedEnvironments: machineAllowedEnvironments(authCtx),
  };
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

/** Somebody's role in an organization. A custom role replaces the built-in one completely. */
interface Membership {
  role: string;
  customRole: { permissions: string[] } | null;
  grantedPermissions: string[];
  revokedPermissions: string[];
}

const loadMembership = (authCtx: AuthContext) =>
  prisma.userTenant.findUnique({
    where: { userId_tenantId: { userId: authCtx.actorId, tenantId: authCtx.tenantId as string } },
    select: {
      role: true,
      grantedPermissions: true,
      revokedPermissions: true,
      customRole: { select: { permissions: true } },
    },
  });

const reachesEveryProject = (permissions: string[]): boolean =>
  permissions.includes('access_all_projects') || permissions.includes('manage_projects');

/** `permissions` are effective permissions after custom role / built-in overrides + per-user grants/revokes. */
function decide(
  membership: Membership,
  permissions: string[],
  required: ProjectAccessLevel,
  requiredPermissions: string[],
): OrgDecision {
  const holdsOne = requiredPermissions.length === 0 || requiredPermissions.some(p => permissions.includes(p));

  if (membership.customRole) {
    if (!holdsOne) {
      return denied(403, `Forbidden: Custom role lacks '${requiredPermissions.join(' or ')}' permission`);
    }
    const level = customPermsToProjectLevel(permissions);
    if (reachesEveryProject(permissions)) {
      return isSufficient(required, level)
        ? 'granted'
        : denied(403, `Forbidden: Custom role lacks project '${required}' permissions`);
    }
    return { member: true, elevated: level };
  }

  if (membership.role === 'OWNER') return 'granted';
  if (membership.role === 'ADMIN') {
    return holdsOne
      ? 'granted'
      : denied(403, `Forbidden: Permission '${requiredPermissions.join(' or ')}' was revoked for your account`);
  }
  if (membership.role === 'AUDITOR') {
    const allowed = requiredPermissions.length > 0 ? holdsOne : required === 'VIEWER';
    return allowed ? 'granted' : denied(403, 'Forbidden: Auditors have read-only metadata access');
  }

  // If an organization explicitly revoked read_secrets from this user, block secret reads everywhere.
  if (requiredPermissions.includes('read_secrets') && !permissions.includes('read_secrets')) {
    return denied(403, "Forbidden: Account lacks 'read_secrets' permission");
  }
  // If an organization explicitly granted extra permissions to this USER account, reflect their elevated scope.
  if (membership.grantedPermissions.length > 0) {
    const level = customPermsToProjectLevel(permissions);
    if (reachesEveryProject(permissions)) {
      if (!holdsOne) {
        return denied(403, `Forbidden: Account lacks '${requiredPermissions.join(' or ')}' permission`);
      }
      return isSufficient(required, level)
        ? 'granted'
        : denied(403, `Forbidden: Account lacks project '${required}' permissions`);
    }
    if (holdsOne && isSufficient(required, level)) {
      return { member: true, elevated: level };
    }
  }
  return { member: true, elevated: null };
}

async function decideForOrganization(
  authCtx: AuthContext,
  required: ProjectAccessLevel,
  requiredPermissions: string[],
): Promise<OrgDecision> {
  const membership = await loadMembership(authCtx);
  if (!membership) return denied(403, 'Forbidden: Not a member of this organization');
  const basePermissions =
    membership.customRole?.permissions ??
    // An owner may do everything, whatever the list says
    (membership.role === 'OWNER'
      ? []
      : await builtinRolesService.getEffectiveRolePermissions(authCtx.tenantId as string, membership.role));
  const permissions =
    membership.role === 'OWNER' && !membership.customRole
      ? []
      : computeEffectivePermissions(basePermissions, membership.grantedPermissions, membership.revokedPermissions);
  return decide(membership, permissions, required, requiredPermissions);
}

/** The project roles with which somebody has the right: null when it needs none, an empty list when none is enough. */
function sufficientRoles(decision: OrgDecision, required: ProjectAccessLevel): ProjectAccessLevel[] | null {
  if (decision === 'granted') return null;
  if ('allowed' in decision) return [];
  return isSufficient(required, decision.elevated) ? PROJECT_HIERARCHY.VIEWER : PROJECT_HIERARCHY[required];
}

/** A membership that ran out counts as none, and is cleaned up on the way. */
async function findActiveProjectMember(authCtx: AuthContext, project: { id: string; tenantId: string }) {
  const member = await prisma.projectMember.findUnique({
    where: { userId_projectId: { userId: authCtx.actorId, projectId: project.id } },
    select: { id: true, role: true, allowedEnvironments: true, jitExpiresAt: true },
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
  environments?: string[],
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

  const requestedEnvs =
    environments ?? (Array.isArray(machine?.environments) ? machine.environments : undefined);

  const granted = { allowed: true as const, projectId: project.id, tenantId: project.tenantId };
  const decision = await decideForOrganization(authCtx, required, requiredPermissions);
  if (decision === 'granted') return { ...granted, endsAt: null, allowedEnvironments: null };
  if ('allowed' in decision) return decision;

  const { member, expired } = await findActiveProjectMember(authCtx, project);
  if (expired) return denied(403, 'Forbidden: Temporary JIT project access has expired');
  if (!member) {
    return denied(403, 'Forbidden: You do not have access to this project');
  }

  const memberLevel = member.role as ProjectAccessLevel;
  if (isSufficient(required, memberLevel) || isSufficient(required, decision.elevated)) {
    const allowedEnvironments =
      member.allowedEnvironments && member.allowedEnvironments.length > 0
        ? member.allowedEnvironments.map(e => e.trim().toLowerCase()).filter(Boolean)
        : null;
    if (
      allowedEnvironments &&
      requestedEnvs &&
      requestedEnvs.some(env => !isEnvironmentAllowed(allowedEnvironments, env))
    ) {
      return denied(
        403,
        `Forbidden: Your project role is restricted to environment(s): ${allowedEnvironments.join(', ')}`,
        'ENV_SCOPE_DENIED',
      );
    }
    return { ...granted, endsAt: member.jitExpiresAt, allowedEnvironments };
  }
  return denied(403, `Forbidden: Requires project '${required}' role, you have '${memberLevel}'`);
}

const PROJECT_ROLE_PERMISSIONS: Record<ProjectAccessLevel, string[]> = {
  VIEWER: ['read_secrets'],
  EDITOR: ['read_secrets', 'manage_secrets'],
  ADMIN: ['read_secrets', 'manage_secrets', 'delete_secrets', 'share_secrets', 'export_secrets'],
};

/**
 * Nobody hands out access to a project that lasts longer than their own. `until` is the end of what
 * they hand out; null stands for no end.
 */
export function limitToOwnEnd(access: ProjectAccessResult, until: Date | null): ProjectAccessResult {
  if (!access.allowed || !access.endsAt || (until && until <= access.endsAt)) return access;
  return denied(
    403,
    'Forbidden: Your access to this project is temporary. What you give to others cannot last longer',
    'OUTLASTS_OWN_ACCESS',
  );
}

/**
 * Whoever gives somebody a project role needs all of that access themselves, for at least as long.
 * `until` is the end of temporary access; without it the role has no end date.
 */
export async function assertCanGrantProjectRole(
  actor: Pick<AuthContext, 'actorType' | 'actorId' | 'tenantId'>,
  projectId: string,
  role: ProjectAccessLevel,
  until: Date | null = null,
  requestedEnvironments?: string[] | null,
): Promise<ProjectAccessResult> {
  let result: ProjectAccessResult = denied(403, 'Forbidden');
  for (const permission of PROJECT_ROLE_PERMISSIONS[role]) {
    // Temporary access never includes exporting, so there is nothing to hand out
    if (permission === 'export_secrets' && until) continue;
    result =
      permission === 'export_secrets'
        ? await assertExportAccess(actor as AuthContext, projectId)
        : await assertProjectAccess(actor as AuthContext, projectId, role, [permission]);
    if (!result.allowed) {
      return result.status === 404
        ? result
        : denied(403, `Forbidden: You cannot give '${role}' access to a project without having it yourself`);
    }
    result = limitToOwnEnd(result, until);
    if (!result.allowed) return result;
  }

  if (result.allowed && result.allowedEnvironments !== null) {
    const cleanReq = (requestedEnvironments || []).map(e => e.trim().toLowerCase()).filter(Boolean);
    if (cleanReq.length === 0) {
      return denied(
        403,
        `Forbidden: Your access is limited to [${result.allowedEnvironments.join(', ')}]; you cannot grant All Environments`,
        'ENV_SCOPE_DENIED',
      );
    }
    const unauthorized = cleanReq.filter(env => !isEnvironmentAllowed(result.allowedEnvironments, env));
    if (unauthorized.length > 0) {
      return denied(
        403,
        `Forbidden: You cannot grant access to environment(s): ${unauthorized.join(', ')}`,
        'ENV_SCOPE_DENIED',
      );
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

  const roles = sufficientRoles(await decideForOrganization(authCtx, required, requiredPermissions), required);
  if (roles?.length === 0) return [];

  const requiredEnvs = Array.isArray(machine?.environments)
    ? machine.environments.map(e => e.trim().toLowerCase()).filter(Boolean)
    : null;

  const projects = await prisma.project.findMany({
    where: {
      tenantId: authCtx.tenantId,
      isDeleted: false,
      ...(roles && {
        memberships: {
          some: {
            userId: authCtx.actorId,
            OR: [{ jitExpiresAt: null }, { jitExpiresAt: { gt: new Date() } }],
            role: { in: roles },
          },
        },
      }),
    },
    orderBy: { createdAt: 'asc' },
    select: {
      id: true,
      ...(roles && requiredEnvs
        ? {
            memberships: {
              where: { userId: authCtx.actorId },
              select: { allowedEnvironments: true },
            },
          }
        : {}),
    },
  });

  if (!roles || !requiredEnvs) return projects.map(project => project.id);

  return projects
    .filter(project => {
      const m = (project as { memberships?: Array<{ allowedEnvironments: string[] }> }).memberships?.[0];
      if (!m || !m.allowedEnvironments || m.allowedEnvironments.length === 0) return true;
      const allowed = m.allowedEnvironments.map(e => e.trim().toLowerCase());
      return requiredEnvs.every(env => allowed.includes(env));
    })
    .map(project => project.id);
}

// ─── Sharing ────────────────────────────────────────────────────────────────

/** The project roles that include sharing for a member with these permissions, like listExportingRoles(). */
export const listSharingRoles = (membership: Membership, permissions: string[]): ProjectAccessLevel[] | null =>
  sufficientRoles(decide(membership, permissions, 'ADMIN', ['share_secrets']), 'ADMIN');

/**
 * The projects whose shares somebody may see, change and take back. Undefined stands for the whole
 * organization, including the shares that open all of it.
 */
export async function findShareReach(authCtx: AuthContext): Promise<string[] | undefined> {
  if (!authCtx.tenantId || authCtx.actorType !== 'USER') return [];
  const decision = await decideForOrganization(authCtx, 'ADMIN', ['share_secrets']);
  return decision === 'granted' ? undefined : listAccessibleProjectIds(authCtx, 'ADMIN', ['share_secrets']);
}

// ─── Export ─────────────────────────────────────────────────────────────────

/**
 * The project roles that include exporting for a member with these permissions: null stands for
 * every project of the organization, an empty list for none.
 */
export function listExportingRoles(membership: Membership, permissions: string[]): ProjectAccessLevel[] | null {
  const mayExport = permissions.includes('read_secrets') && permissions.includes('export_secrets');
  if (membership.customRole) {
    if (!mayExport) return [];
    return reachesEveryProject(permissions) ? null : PROJECT_HIERARCHY.VIEWER;
  }
  if (membership.role === 'OWNER') return null;
  if (membership.role === 'USER') {
    if (!permissions.includes('read_secrets')) return [];
    if (membership.grantedPermissions.includes('export_secrets')) {
      return reachesEveryProject(permissions) ? null : PROJECT_HIERARCHY.VIEWER;
    }
    return PROJECT_HIERARCHY.ADMIN;
  }
  return mayExport ? null : [];
}

/**
 * Projects whose credentials the user may take out as a file. That needs the right to read and to
 * export them, and access without an end date: a file would outlive it. Temporary project access
 * and shares therefore never include it.
 */
export async function listExportableProjectIds(authCtx: AuthContext): Promise<string[]> {
  if (!authCtx.tenantId || authCtx.actorType !== 'USER') return [];
  const membership = await loadMembership(authCtx);
  if (!membership) return [];

  const basePermissions =
    membership.customRole?.permissions ??
    (await builtinRolesService.getEffectiveRolePermissions(authCtx.tenantId, membership.role));
  const permissions =
    membership.role === 'OWNER' && !membership.customRole
      ? basePermissions
      : computeEffectivePermissions(basePermissions, membership.grantedPermissions, membership.revokedPermissions);
  const memberRoles = listExportingRoles(membership, permissions);

  const projects = await prisma.project.findMany({
    where: {
      tenantId: authCtx.tenantId,
      isDeleted: false,
      ...(memberRoles && {
        memberships: { some: { userId: authCtx.actorId, jitExpiresAt: null, role: { in: memberRoles } } },
      }),
    },
    orderBy: { createdAt: 'asc' },
    select: { id: true },
  });
  return projects.map(project => project.id);
}

export async function assertExportAccess(authCtx: AuthContext, projectId: string): Promise<ProjectAccessResult> {
  const access = await assertProjectAccess(authCtx, projectId, 'VIEWER', ['read_secrets']);
  if (!access.allowed || (await listExportableProjectIds(authCtx)).includes(projectId)) return access;
  return access.endsAt
    ? denied(
        403,
        'Forbidden: Your access to this project is temporary. It does not include exporting credentials, because a file would outlive it',
        'EXPORT_TEMPORARY_ACCESS',
      )
    : denied(
        403,
        "Forbidden: Exporting credentials needs the project role 'ADMIN' or a role with the 'export_secrets' permission",
        'EXPORT_NOT_ALLOWED',
      );
}

/**
 * Projects whose name, members and statistics the user may see. Roles with access_all_projects or
 * manage_projects see every project, even when they cannot open its credentials.
 */
export async function listVisibleProjects(authCtx: AuthContext): Promise<{ all: boolean; ids: string[] }> {
  if (!authCtx.tenantId || authCtx.actorType !== 'USER') return { all: false, ids: [] };

  const membership = await loadMembership(authCtx);
  if (!membership) return { all: false, ids: [] };

  const basePerms =
    membership.customRole?.permissions ??
    (membership.role === 'OWNER'
      ? []
      : await builtinRolesService.getEffectiveRolePermissions(authCtx.tenantId, membership.role));
  const permissions =
    membership.role === 'OWNER' && !membership.customRole
      ? []
      : computeEffectivePermissions(basePerms, membership.grantedPermissions, membership.revokedPermissions);
  const all =
    membership.role === 'OWNER' && !membership.customRole
      ? true
      : membership.customRole
        ? reachesEveryProject(permissions)
        : membership.role === 'AUDITOR'
          ? permissions.includes('access_all_projects')
          : reachesEveryProject(permissions);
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
