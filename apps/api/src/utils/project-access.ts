/**
 * The one place that decides whether somebody may work in a project.
 *
 * Human users need a sufficient project role or permission. Machine identities are refused unless
 * the calling operation states which action it needs in which environments, and the passport
 * covers all of them in exactly this project.
 */

import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { AuthContext } from '../middlewares/auth';
import { computeEffectivePermissions, PermissionKey } from '../config/permissions';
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

/** A project somebody reaches. `environments` are the lower-case names the access is limited to, null means all. */
export interface ProjectReach {
  projectId: string;
  environments: string[] | null;
}

/** Null means every environment is allowed. An empty list allows none. */
export function isEnvironmentAllowed(allowedEnvironments: string[] | null | undefined, environment: string): boolean {
  return !allowedEnvironments || allowedEnvironments.includes(environment.trim().toLowerCase());
}

/** The limit stored with a project member, where an empty list stands for no limit. */
export const environmentLimit = (stored: readonly string[]): string[] | null =>
  stored.length > 0 ? stored.map(name => name.trim().toLowerCase()).filter(Boolean) : null;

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
export interface Membership {
  role: string;
  customRole: { permissions: string[] } | null;
  grantedPermissions: string[];
  revokedPermissions: string[];
}

/** Somebody's role in a project. */
export interface ProjectMembership {
  role: ProjectAccessLevel;
  allowedEnvironments: string[];
  jitExpiresAt: Date | null;
  elevatedRole: ProjectAccessLevel | null;
  elevatedUntil: Date | null;
}

export const PROJECT_MEMBERSHIP_FIELDS = {
  role: true,
  allowedEnvironments: true,
  jitExpiresAt: true,
  elevatedRole: true,
  elevatedUntil: true,
} as const;

const isUnrestrictedOwner = (membership: Membership): boolean => membership.role === 'OWNER' && !membership.customRole;

/** Null for somebody who does not belong to the organization, or whom its directory has deactivated. */
async function loadMembership(authCtx: AuthContext): Promise<Membership | null> {
  const membership = await prisma.userTenant.findUnique({
    where: { userId_tenantId: { userId: authCtx.actorId, tenantId: authCtx.tenantId as string } },
    select: {
      role: true,
      suspendedAt: true,
      grantedPermissions: true,
      revokedPermissions: true,
      customRole: { select: { permissions: true } },
    },
  });
  return membership && !membership.suspendedAt ? membership : null;
}

/** Effective permissions. Empty for an unrestricted owner, who may do everything whatever a list says. */
async function loadPermissions(membership: Membership, tenantId: string): Promise<string[]> {
  if (isUnrestrictedOwner(membership)) return [];
  const base =
    membership.customRole?.permissions ??
    (await builtinRolesService.getEffectiveRolePermissions(tenantId, membership.role));
  return computeEffectivePermissions(base, membership.grantedPermissions, membership.revokedPermissions);
}

const reachesEveryProject = (membership: Membership, permissions: string[]): boolean =>
  isUnrestrictedOwner(membership) ||
  permissions.includes('access_all_projects') ||
  permissions.includes('manage_projects');

/** `permissions` are the effective ones: custom role or built-in role, plus and minus what was set for this person. */
function decide(
  membership: Membership,
  permissions: string[],
  required: ProjectAccessLevel,
  requiredPermissions: string[],
): OrgDecision {
  if (isUnrestrictedOwner(membership)) return 'granted';

  const wanted = requiredPermissions.join(' or ');
  const isRevoked = (permission: string) => membership.revokedPermissions.includes(permission);
  // What was taken away from this person is gone in every project, whatever their role there.
  // The right to edit does not stand in for rotating, or taking rotation away would change nothing.
  if (
    (requiredPermissions.length > 0 && requiredPermissions.every(isRevoked)) ||
    (requiredPermissions.includes('rotate_secrets') && isRevoked('rotate_secrets'))
  ) {
    return denied(403, `Forbidden: Permission '${wanted}' was revoked for your account`);
  }

  const holdsOne = requiredPermissions.length === 0 || requiredPermissions.some(p => permissions.includes(p));
  const level = customPermsToProjectLevel(permissions);
  const everywhere = reachesEveryProject(membership, permissions);

  if (membership.customRole) {
    if (!holdsOne) return denied(403, `Forbidden: Custom role lacks '${wanted}' permission`);
    if (!everywhere) return { member: true, elevated: level };
    return isSufficient(required, level)
      ? 'granted'
      : denied(403, `Forbidden: Custom role lacks project '${required}' permissions`);
  }

  if (membership.role === 'AUDITOR') {
    const allowed = isSufficient(required, level)
      ? holdsOne
      : required === 'VIEWER' && (requiredPermissions.length === 0 || holdsOne);
    if (!allowed) return denied(403, 'Forbidden: Auditors have read-only metadata access');
    return everywhere ? 'granted' : { member: true, elevated: required };
  }

  if (membership.role === 'ADMIN' && !holdsOne) {
    return denied(403, `Forbidden: Your role lacks the '${wanted}' permission`);
  }
  if (requiredPermissions.includes('read_secrets') && !permissions.includes('read_secrets')) {
    return denied(403, "Forbidden: Account lacks 'read_secrets' permission");
  }
  // What the organization role adds counts on top of the project role and never replaces it
  const elevated = holdsOne && isSufficient(required, level) ? level : null;
  return elevated && everywhere ? 'granted' : { member: true, elevated };
}

async function decideForOrganization(
  authCtx: AuthContext,
  required: ProjectAccessLevel,
  requiredPermissions: string[],
): Promise<OrgDecision> {
  const membership = await loadMembership(authCtx);
  if (!membership) return denied(403, 'Forbidden: Not a member of this organization');
  return decide(membership, await loadPermissions(membership, authCtx.tenantId as string), required, requiredPermissions);
}

const earlier = (a: Date | null, b: Date | null): Date | null => (!a || (b && b < a) ? b : a);

/** Whether the project membership completes the decision, and until when. Null when it does not. */
function applyMembership(
  decision: { elevated: ProjectAccessLevel | null },
  required: ProjectAccessLevel,
  member: ProjectMembership,
  now = new Date(),
): { endsAt: Date | null } | null {
  if (member.jitExpiresAt && member.jitExpiresAt <= now) return null;
  if (isSufficient(required, decision.elevated) || isSufficient(required, member.role)) {
    return { endsAt: member.jitExpiresAt };
  }
  return member.elevatedUntil && member.elevatedUntil > now && isSufficient(required, member.elevatedRole)
    ? { endsAt: earlier(member.elevatedUntil, member.jitExpiresAt) }
    : null;
}

/** The project roles with which somebody has the right: null when it needs none, an empty list when none is enough. */
function sufficientRoles(decision: OrgDecision, required: ProjectAccessLevel): ProjectAccessLevel[] | null {
  if (decision === 'granted') return null;
  if ('allowed' in decision) return [];
  return isSufficient(required, decision.elevated) ? PROJECT_HIERARCHY.VIEWER : PROJECT_HIERARCHY[required];
}

/** The memberships of somebody that currently carry one of these project roles, as a database filter. */
const carryingRole = (userId: string, roles: ProjectAccessLevel[]): Prisma.ProjectMemberWhereInput => {
  const now = new Date();
  return {
    userId,
    AND: [{ OR: [{ jitExpiresAt: null }, { jitExpiresAt: { gt: now } }] }],
    OR: [{ role: { in: roles } }, { elevatedRole: { in: roles }, elevatedUntil: { gt: now } }],
  };
};

const STORED_MEMBERSHIP = {
  id: true,
  userId: true,
  projectId: true,
  project: { select: { tenantId: true } },
  ...PROJECT_MEMBERSHIP_FIELDS,
} as const;
type StoredMembership = Prisma.ProjectMemberGetPayload<{ select: typeof STORED_MEMBERSHIP }>;

/** Takes back what has run out, and records it. Returns what is left of the membership. */
async function endExpired(member: StoredMembership): Promise<ProjectMembership | null> {
  const now = new Date();
  const recordEnd = (metadata: Record<string, unknown>) =>
    safeLogAuditEvent({
      tenantId: member.project.tenantId,
      projectId: member.projectId,
      actorId: member.userId,
      actorType: 'SYSTEM',
      action: 'JIT_EXPIRE',
      resourceType: 'PROJECT_MEMBER',
      resourceId: member.id,
      metadata,
    });

  if (member.jitExpiresAt && member.jitExpiresAt <= now) {
    const { count } = await prisma.projectMember.deleteMany({ where: { id: member.id, jitExpiresAt: { lte: now } } });
    if (count > 0) await recordEnd({ expiredRole: member.role, expiredAt: member.jitExpiresAt.toISOString() });
    return null;
  }
  if (!member.elevatedUntil || member.elevatedUntil > now) return member;

  const { count } = await prisma.projectMember.updateMany({
    where: { id: member.id, elevatedUntil: { lte: now } },
    data: { elevatedRole: null, elevatedUntil: null },
  });
  if (count > 0) {
    await recordEnd({
      expiredRole: member.elevatedRole,
      expiredAt: member.elevatedUntil.toISOString(),
      remainingRole: member.role,
    });
  }
  return { ...member, elevatedRole: null, elevatedUntil: null };
}

/** Ends all temporary access that has run out. It counts as none before that already. */
export async function endExpiredAccess(where: Prisma.ProjectMemberWhereInput = {}): Promise<number> {
  const now = new Date();
  const expired = await prisma.projectMember.findMany({
    where: { AND: [where, { OR: [{ jitExpiresAt: { lte: now } }, { elevatedUntil: { lte: now } }] }] },
    select: STORED_MEMBERSHIP,
  });
  for (const member of expired) await endExpired(member);
  return expired.length;
}

async function findActiveProjectMember(
  userId: string,
  projectId: string,
): Promise<{ member: ProjectMembership | null; expired: boolean }> {
  const stored = await prisma.projectMember.findUnique({
    where: { userId_projectId: { userId, projectId } },
    select: STORED_MEMBERSHIP,
  });
  const member = stored && (await endExpired(stored));
  return { member, expired: stored !== null && member === null };
}

const ROLE_RANK: Record<ProjectAccessLevel, number> = { VIEWER: 1, EDITOR: 2, ADMIN: 3 };

/**
 * A project membership after a temporary role was added. The own role stays and is back when the
 * temporary one ends. Of several temporary roles, the longest and the highest remain.
 */
export function addTemporaryRole(
  current: ProjectMembership | null,
  role: ProjectAccessLevel,
  until: Date,
): Omit<ProjectMembership, 'allowedEnvironments'> {
  type Grant = { role: ProjectAccessLevel; until: Date | null };
  const lasts = (grant: Grant): number => grant.until?.getTime() ?? Infinity;
  const grants: Grant[] = [
    ...(current ? [{ role: current.role, until: current.jitExpiresAt }] : []),
    ...(current?.elevatedRole ? [{ role: current.elevatedRole, until: current.elevatedUntil }] : []),
    { role, until },
  ];
  // The one that lasts longest comes first. Behind it, only a higher role adds something.
  const [base, ...others] = grants.sort((a, b) => lasts(b) - lasts(a) || ROLE_RANK[b.role] - ROLE_RANK[a.role]);
  const highest = others.reduce((best, grant) => (ROLE_RANK[grant.role] > ROLE_RANK[best.role] ? grant : best), base);
  return {
    role: base.role,
    jitExpiresAt: base.until,
    elevatedRole: highest === base ? null : highest.role,
    elevatedUntil: highest === base ? null : highest.until,
  };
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

  const { member, expired } = await findActiveProjectMember(authCtx.actorId, project.id);
  if (expired) return denied(403, 'Forbidden: Temporary JIT project access has expired');
  if (!member) {
    return denied(403, 'Forbidden: You do not have access to this project');
  }

  const access = applyMembership(decision, required, member);
  if (!access) return denied(403, `Forbidden: Requires project '${required}' role, you have '${member.role}'`);

  const allowedEnvironments = environmentLimit(member.allowedEnvironments);
  if (requestedEnvs?.some(env => !isEnvironmentAllowed(allowedEnvironments, env))) {
    return denied(
      403,
      `Forbidden: Your project role is restricted to environment(s): ${allowedEnvironments?.join(', ')}`,
      'ENV_SCOPE_DENIED',
    );
  }
  return { ...granted, endsAt: access.endsAt, allowedEnvironments };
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
  let limit: string[] | null = null;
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
    // One permission can come from the organization role and another from a limited project role
    const own = result.allowedEnvironments;
    if (own) limit = limit ? limit.filter(name => own.includes(name)) : own;
  }

  if (limit) {
    const asked = environmentLimit(requestedEnvironments ?? []);
    if (!asked) {
      return denied(
        403,
        `Forbidden: Your access is limited to [${limit.join(', ')}]; you cannot grant All Environments`,
        'ENV_SCOPE_DENIED',
      );
    }
    const unauthorized = asked.filter(env => !isEnvironmentAllowed(limit, env));
    if (unauthorized.length > 0) {
      return denied(
        403,
        `Forbidden: You cannot grant access to environment(s): ${unauthorized.join(', ')}`,
        'ENV_SCOPE_DENIED',
      );
    }
  }
  return result.allowed ? { ...result, allowedEnvironments: limit } : result;
}

/** Whether the actor could have given somebody everything this project membership holds. */
export async function assertCoversProjectMembership(
  actor: Pick<AuthContext, 'actorType' | 'actorId' | 'tenantId'>,
  projectId: string,
  member: ProjectMembership,
): Promise<ProjectAccessResult> {
  const own = await assertCanGrantProjectRole(
    actor,
    projectId,
    member.role,
    member.jitExpiresAt,
    member.allowedEnvironments,
  );
  if (!own.allowed || !member.elevatedRole || !member.elevatedUntil || member.elevatedUntil <= new Date()) return own;
  return assertCanGrantProjectRole(
    actor,
    projectId,
    member.elevatedRole,
    member.elevatedUntil,
    member.allowedEnvironments,
  );
}

/** A machine with "write" can create, change and delete. */
const MACHINE_ACTION_NEEDS: Record<'read' | 'write', Array<[ProjectAccessLevel, PermissionKey]>> = {
  read: [['VIEWER', 'read_secrets']],
  write: [
    ['EDITOR', 'manage_secrets'],
    ['ADMIN', 'delete_secrets'],
  ],
};

/**
 * A machine acts with its own scopes, so whoever hands them out needs all of that access
 * themselves: in the same environments, and without a limit for a scope that opens all of them.
 */
export async function assertCanDelegateScopes(
  authCtx: AuthContext,
  projectId: string,
  scopes: string[],
): Promise<ProjectAccessResult> {
  let result = await assertProjectAccess(authCtx, projectId, 'VIEWER');
  let endsAt = result.allowed ? result.endsAt : null;
  for (const action of ['read', 'write'] as const) {
    const environments = scopes
      .map(scope => scope.split(':'))
      .filter(([, given]) => given === action || given === '*')
      .map(([environment]) => environment);
    if (environments.length === 0) continue;
    for (const [level, permission] of MACHINE_ACTION_NEEDS[action]) {
      const named = environments.filter(environment => environment !== '*');
      if (result.allowed) result = await assertProjectAccess(authCtx, projectId, level, [permission], undefined, named);
      if (!result.allowed) return result;
      if (result.allowedEnvironments && named.length < environments.length) {
        const own = result.allowedEnvironments.join(', ');
        return denied(403, `Forbidden: Your project role is restricted to environment(s): ${own}`, 'ENV_SCOPE_DENIED');
      }
      endsAt = earlier(result.endsAt, endsAt);
    }
  }
  return result.allowed ? { ...result, endsAt } : result;
}

/** Projects of the active organization, or only those in which somebody has a matching membership. */
async function findReach(authCtx: AuthContext, membership: Prisma.ProjectMemberWhereInput | null): Promise<ProjectReach[]> {
  const projects = await prisma.project.findMany({
    where: {
      tenantId: authCtx.tenantId,
      isDeleted: false,
      ...(membership && { memberships: { some: membership } }),
    },
    orderBy: { createdAt: 'asc' },
    select: {
      id: true,
      memberships: { where: { userId: authCtx.actorId }, select: { allowedEnvironments: true } },
    },
  });
  return projects.map(({ id, memberships: [own] }) => ({
    projectId: id,
    environments: !membership ? null : own ? environmentLimit(own.allowedEnvironments) : [],
  }));
}

/** Every project of the active organization in which assertProjectAccess() would agree, and how far it goes there. */
export async function listProjectReach(
  authCtx: AuthContext,
  required: ProjectAccessLevel,
  requiredPermissions: string[] = [],
  machine?: MachineRequirement,
): Promise<ProjectReach[]> {
  if (!authCtx.tenantId) return [];

  if (authCtx.actorType !== 'USER') {
    if (!authCtx.projectId) return [];
    const result = await assertProjectAccess(authCtx, authCtx.projectId, required, requiredPermissions, machine);
    return result.allowed ? [{ projectId: result.projectId, environments: result.allowedEnvironments }] : [];
  }

  const roles = sufficientRoles(await decideForOrganization(authCtx, required, requiredPermissions), required);
  if (roles?.length === 0) return [];
  return findReach(authCtx, roles && carryingRole(authCtx.actorId, roles));
}

/** The credentials within the reach, as a database filter. Their environments can be stored with upper-case letters. */
export async function credentialsWithin(reach: ProjectReach[]): Promise<Prisma.SecretWhereInput> {
  const limited = reach.filter(({ environments }) => environments !== null);
  const stored =
    limited.length === 0
      ? []
      : await prisma.secret.groupBy({
          by: ['projectId', 'environment'],
          where: { projectId: { in: limited.map(({ projectId }) => projectId) } },
        });
  return {
    OR: [
      { projectId: { in: reach.filter(({ environments }) => environments === null).map(({ projectId }) => projectId) } },
      ...limited.map(({ projectId, environments }) => ({
        projectId,
        environment: {
          in: stored
            .filter(row => row.projectId === projectId && isEnvironmentAllowed(environments, row.environment))
            .map(row => row.environment),
        },
      })),
    ],
  };
}

/** The projects of listProjectReach(). Where `machine` names environments, only those whose limit covers all of them. */
export async function listAccessibleProjectIds(
  authCtx: AuthContext,
  required: ProjectAccessLevel,
  requiredPermissions: string[] = [],
  machine?: MachineRequirement,
): Promise<string[]> {
  const reach = await listProjectReach(authCtx, required, requiredPermissions, machine);
  const named = Array.isArray(machine?.environments) ? machine.environments : [];
  return reach
    .filter(({ environments }) => named.every(environment => isEnvironmentAllowed(environments, environment)))
    .map(({ projectId }) => projectId);
}

// ─── Sharing ────────────────────────────────────────────────────────────────

/** The project roles that include sharing for a member with these permissions, like listExportingRoles(). */
export const listSharingRoles = (membership: Membership, permissions: string[]): ProjectAccessLevel[] | null =>
  sufficientRoles(decide(membership, permissions, 'ADMIN', ['share_secrets']), 'ADMIN');

/** The projects whose shares somebody manages. Undefined stands for the whole organization. */
export type ShareReach = ProjectReach[] | undefined;

/**
 * The projects, and the environments in them, whose shares somebody may see, change and take back.
 * Undefined stands for the whole organization, including the shares that open all of it.
 */
export async function findShareReach(authCtx: AuthContext): Promise<ShareReach> {
  if (!authCtx.tenantId || authCtx.actorType !== 'USER') return [];
  const decision = await decideForOrganization(authCtx, 'ADMIN', ['share_secrets']);
  return decision === 'granted' ? undefined : listProjectReach(authCtx, 'ADMIN', ['share_secrets']);
}

// ─── Export ─────────────────────────────────────────────────────────────────

/**
 * The project roles that include exporting for a member with these permissions: null stands for
 * every project of the organization, an empty list for none.
 */
export function listExportingRoles(membership: Membership, permissions: string[]): ProjectAccessLevel[] | null {
  if (isUnrestrictedOwner(membership)) return null;
  if (!permissions.includes('read_secrets') || membership.revokedPermissions.includes('export_secrets')) return [];
  if (permissions.includes('export_secrets')) {
    return reachesEveryProject(membership, permissions) ? null : PROJECT_HIERARCHY.VIEWER;
  }
  // For people without an organization role of their own, the project role ADMIN includes it
  return membership.role === 'USER' && !membership.customRole ? PROJECT_HIERARCHY.ADMIN : [];
}

/**
 * Projects whose credentials the user may take out as a file, and the environments of them. That
 * needs the right to read and to export them, and access without an end date: a file would outlive
 * it. Temporary project access and shares therefore never include it.
 */
export async function listExportableProjects(authCtx: AuthContext): Promise<ProjectReach[]> {
  if (!authCtx.tenantId || authCtx.actorType !== 'USER') return [];
  const membership = await loadMembership(authCtx);
  if (!membership) return [];
  const roles = listExportingRoles(membership, await loadPermissions(membership, authCtx.tenantId));
  if (roles?.length === 0) return [];
  return findReach(authCtx, roles && { userId: authCtx.actorId, jitExpiresAt: null, role: { in: roles } });
}

export async function assertExportAccess(authCtx: AuthContext, projectId: string): Promise<ProjectAccessResult> {
  const access = await assertProjectAccess(authCtx, projectId, 'VIEWER', ['read_secrets']);
  if (!access.allowed || (await listExportableProjects(authCtx)).some(project => project.projectId === projectId)) return access;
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
export async function listVisibleProjects(
  authCtx: AuthContext,
): Promise<{ all: boolean; ids: string[]; reach: ProjectReach[] }> {
  const membership = authCtx.tenantId && authCtx.actorType === 'USER' ? await loadMembership(authCtx) : null;
  if (!membership) return { all: false, ids: [], reach: [] };

  const all = reachesEveryProject(membership, await loadPermissions(membership, authCtx.tenantId as string));
  const reach = await findReach(authCtx, all ? null : carryingRole(authCtx.actorId, PROJECT_HIERARCHY.VIEWER));
  return { all, ids: reach.map(({ projectId }) => projectId), reach };
}

/** The answer of assertProjectAccess() for rows that are loaded already. Without an environment, the limit is up to the caller. */
function allowsInProject(
  membership: Membership,
  permissions: string[],
  member: ProjectMembership | undefined,
  required: ProjectAccessLevel,
  requiredPermissions: string[] = [],
  environment?: string,
): boolean {
  const decision = decide(membership, permissions, required, requiredPermissions);
  if (decision === 'granted') return true;
  if ('allowed' in decision || !member || !applyMembership(decision, required, member)) return false;
  return environment === undefined || isEnvironmentAllowed(environmentLimit(member.allowedEnvironments), environment);
}

/** What somebody may do in the organization and all of its projects, for lists with many items. */
export interface MemberRights {
  isOwner: boolean;
  /** The built-in role that sees everything about the organization, but no credentials. */
  isAuditor: boolean;
  hasCustomRole: boolean;
  /** Whether their role in at least one project is EDITOR or higher. */
  editsProject: boolean;
  holds(permission: PermissionKey): boolean;
  /** Null as the environment stands for the whole project, which is beyond a limit to some environments. */
  allows(
    item: { projectId: string | null; environment: string | null },
    required: ProjectAccessLevel,
    requiredPermissions?: PermissionKey[],
  ): boolean;
}

export async function loadMemberRights(authCtx: AuthContext): Promise<MemberRights | null> {
  if (!authCtx.tenantId || authCtx.actorType !== 'USER') return null;
  const membership = await loadMembership(authCtx);
  if (!membership) return null;

  const [permissions, rows] = await Promise.all([
    loadPermissions(membership, authCtx.tenantId),
    prisma.projectMember.findMany({
      where: { userId: authCtx.actorId, project: { tenantId: authCtx.tenantId } },
      select: { projectId: true, ...PROJECT_MEMBERSHIP_FIELDS },
    }),
  ]);
  const members = new Map<string, ProjectMembership>(rows.map(row => [row.projectId, row]));
  const isOwner = isUnrestrictedOwner(membership);
  return {
    isOwner,
    isAuditor: membership.role === 'AUDITOR' && !membership.customRole,
    hasCustomRole: membership.customRole !== null,
    editsProject: rows.some(row => applyMembership({ elevated: null }, 'EDITOR', row) !== null),
    holds: permission => isOwner || permissions.includes(permission),
    allows: ({ projectId, environment }, required, requiredPermissions) =>
      projectId !== null &&
      allowsInProject(membership, permissions, members.get(projectId), required, requiredPermissions, environment ?? ''),
  };
}

/**
 * What somebody can do in one project, for overviews that have loaded the rows already. Null when
 * the project is not even visible to them.
 */
export function describeProjectAccess(
  membership: Membership,
  permissions: string[],
  member: ProjectMembership | undefined,
) {
  const everywhere = reachesEveryProject(membership, permissions);
  const active = member && !(member.jitExpiresAt && member.jitExpiresAt <= new Date()) ? member : undefined;
  if (!everywhere && !active) return null;

  const allows = (required: ProjectAccessLevel, requiredPermissions?: PermissionKey[]): boolean =>
    allowsInProject(membership, permissions, active, required, requiredPermissions);
  const exporting = listExportingRoles(membership, permissions);
  const role: ProjectAccessLevel = allows('ADMIN') ? 'ADMIN' : allows('EDITOR') ? 'EDITOR' : 'VIEWER';
  return {
    role,
    allowedEnvironments: everywhere || !active ? null : environmentLimit(active.allowedEnvironments),
    // What the web app offers. Each line asks for the same as the routes behind the button
    rights: {
      canReveal: allows('VIEWER', ['read_secrets']),
      canEdit: allows('EDITOR', ['manage_secrets']),
      canRotate: allows('EDITOR', ['rotate_secrets', 'manage_secrets']),
      canDelete: allows('ADMIN', ['delete_secrets']),
      canShare: allows('ADMIN', ['share_secrets']),
      canExport: exporting === null || (active !== undefined && !active.jitExpiresAt && exporting.includes(active.role)),
      canManageFolders: allows('EDITOR', ['manage_projects', 'manage_secrets']),
      canManageEnvironments: allows('ADMIN', ['manage_projects', 'manage_secrets']),
      // Environments, and folders together with the credentials in them
      canDeleteEnvironments: allows('ADMIN', ['manage_projects', 'delete_secrets']),
    },
  };
}
