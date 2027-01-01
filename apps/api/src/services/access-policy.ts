/**
 * Who may hand out which organization access.
 *
 * Every way of giving somebody access (both invitation endpoints, role changes, custom and built-in
 * role edits, restores from the recycle bin, project members) asks the functions in this file, so
 * the rules cannot drift apart. They always use the actor's live membership, never token claims.
 */

import prisma from '../lib/prisma';
import {
  BUILTIN_ROLE_PERMISSIONS,
  computeEffectivePermissions,
  normalizePermissionOverrides,
} from '../config/permissions';
import { assertCoversProjectMembership, PROJECT_MEMBERSHIP_FIELDS } from '../utils/project-access';
import { builtinRolesService } from './builtin-roles.service';
import { getEffectiveRoleRank } from './session-manager.service';

export type OrgRole = 'OWNER' | 'ADMIN' | 'AUDITOR' | 'USER';

export interface OrgAuthority {
  role: OrgRole;
  customRoleId: string | null;
  customRoleName: string | null;
  basePermissions: string[];
  grantedPermissions: string[];
  revokedPermissions: string[];
  permissions: string[];
}

export type PolicyDecision = { allowed: true } | { allowed: false; status: 400 | 403 | 404; reason: string };

const ALLOWED: PolicyDecision = { allowed: true };
const deny = (reason: string, status: 400 | 403 | 404 = 403): PolicyDecision => ({ allowed: false, status, reason });

/** What a role assignment is worth: base role/custom role permissions merged with per-user overrides. */
export async function resolveRoleGrant(
  tenantId: string,
  requested: {
    role?: string | null;
    customRoleId?: string | null;
    grantedPermissions?: readonly string[] | null;
    revokedPermissions?: readonly string[] | null;
  },
): Promise<OrgAuthority | null> {
  const { grantedPermissions, revokedPermissions } = normalizePermissionOverrides(
    requested.grantedPermissions,
    requested.revokedPermissions,
  );

  if (requested.customRoleId) {
    const custom = await prisma.customRole.findFirst({
      where: { id: requested.customRoleId, tenantId },
      select: { id: true, name: true, baseRole: true, permissions: true },
    });
    if (!custom) return null;
    const basePermissions = [...custom.permissions];
    return {
      role: custom.baseRole as OrgRole,
      customRoleId: custom.id,
      customRoleName: custom.name,
      basePermissions,
      grantedPermissions,
      revokedPermissions,
      permissions: computeEffectivePermissions(basePermissions, grantedPermissions, revokedPermissions),
    };
  }
  const role = (requested.role || 'USER').toUpperCase() as OrgRole;
  if (!['OWNER', 'ADMIN', 'AUDITOR', 'USER'].includes(role)) return null;
  if (role === 'OWNER') {
    const full = [...BUILTIN_ROLE_PERMISSIONS.OWNER];
    return {
      role,
      customRoleId: null,
      customRoleName: null,
      basePermissions: full,
      grantedPermissions: [],
      revokedPermissions: [],
      permissions: full,
    };
  }
  const basePermissions = await builtinRolesService.getEffectiveRolePermissions(tenantId, role);
  return {
    role,
    customRoleId: null,
    customRoleName: null,
    basePermissions,
    grantedPermissions,
    revokedPermissions,
    permissions: computeEffectivePermissions(basePermissions, grantedPermissions, revokedPermissions),
  };
}

/** Live authority of a member, or null when the user does not belong to the organization. */
export async function loadMemberAuthority(userId: string, tenantId: string): Promise<OrgAuthority | null> {
  const membership = await prisma.userTenant.findUnique({
    where: { userId_tenantId: { userId, tenantId } },
    select: {
      role: true,
      customRoleId: true,
      grantedPermissions: true,
      revokedPermissions: true,
    },
  });
  if (!membership) return null;
  return resolveRoleGrant(tenantId, membership);
}

const isOwner = (authority: OrgAuthority) => authority.role === 'OWNER' && !authority.customRoleId;

/**
 * A plain member, whose access depends on their projects. An organization can give the role USER
 * more than that, and then it is a grant like any other.
 */
const isPlainMember = ({ role, customRoleId, permissions }: OrgAuthority): boolean =>
  role === 'USER' && !customRoleId && permissions.every(held => BUILTIN_ROLE_PERMISSIONS.USER.some(usual => usual === held));

/** May the actor give this level of access to somebody? */
export function canGrantAccess(actor: OrgAuthority | null, grant: OrgAuthority): PolicyDecision {
  if (!actor) return deny('You are not a member of this organization');
  if (isOwner(actor)) return ALLOWED;
  if (grant.role === 'OWNER') return deny('Only an organization OWNER can assign the OWNER role');
  if (!actor.permissions.includes('invite_users')) return deny('Requires the invite_users permission');

  if (isPlainMember(grant)) return ALLOWED;

  if (getEffectiveRoleRank(grant.role) > getEffectiveRoleRank(actor.role)) {
    return deny(`You cannot assign a role above your own (${grant.customRoleName || grant.role})`);
  }
  return holdsAllPermissions(actor, grant.permissions);
}

/** Nobody can put a permission into a role that they do not hold themselves. */
export function holdsAllPermissions(actor: OrgAuthority | null, permissions: string[]): PolicyDecision {
  if (!actor) return deny('You are not a member of this organization');
  if (isOwner(actor)) return ALLOWED;
  const missing = permissions.filter(p => !actor.permissions.includes(p));
  return missing.length === 0
    ? ALLOWED
    : deny(`You cannot grant permissions you do not have: ${missing.join(', ')}`);
}

/**
 * Any organization can create an account for any address, so an account from outside may be held by
 * somebody other than the person the address names. Returns the warning that has to be confirmed
 * before that account gets access, or null for members and accounts of the organization itself.
 */
export async function outsideAccountWarning(email: string, tenantId: string): Promise<string | null> {
  const address = email.toLowerCase().trim();
  const user = await prisma.user.findUnique({
    where: { email: address },
    select: { homeTenantId: true, createdAt: true, memberships: { where: { tenantId }, select: { id: true } } },
  });
  if (!user || user.memberships.length > 0 || user.homeTenantId === tenantId) return null;
  return (
    `The account ${address} was created outside your organization on ${user.createdAt.toISOString().slice(0, 10)}. ` +
    'Infra Vault has not verified who uses it. Ask the person whether it is theirs before you give it access.'
  );
}

/** May the actor change, remove or reset this member? */
export function canManageMember(actor: OrgAuthority | null, target: OrgAuthority): PolicyDecision {
  if (!actor) return deny('You are not a member of this organization');
  if (isOwner(actor)) return ALLOWED;
  if (!actor.permissions.includes('invite_users')) return deny('Requires the invite_users permission');
  if (target.role === 'OWNER') return deny('Only an organization OWNER can manage an OWNER');
  if (getEffectiveRoleRank(target.role) > getEffectiveRoleRank(actor.role)) {
    return deny('You cannot manage a member with a higher role than your own');
  }
  if (isPlainMember(target)) return ALLOWED;
  // Two roles of the same rank can hold very different permissions
  return holdsAllPermissions(actor, target.permissions).allowed
    ? ALLOWED
    : deny('You cannot manage a member who has permissions you do not have');
}

/** May the actor edit the role itself? Editing a role you hold, or one above you, would be self-promotion. */
export function canEditRole(
  actor: OrgAuthority | null,
  role: { baseRole: string; customRoleId?: string | null; permissions: string[] },
): PolicyDecision {
  if (!actor) return deny('You are not a member of this organization');
  if (isOwner(actor)) return ALLOWED;
  if (!actor.permissions.includes('manage_roles')) return deny('Requires the manage_roles permission');
  const isOwnRole = role.customRoleId
    ? role.customRoleId === actor.customRoleId
    : !actor.customRoleId && role.baseRole === actor.role;
  if (isOwnRole) return deny('You cannot edit the role that is assigned to you');
  if (getEffectiveRoleRank(role.baseRole) > getEffectiveRoleRank(actor.role)) {
    return deny('You cannot edit a role above your own');
  }
  return holdsAllPermissions(actor, role.permissions);
}

/**
 * A password belongs to the person, not to one organization. An organization may only reset it for
 * accounts it created itself and that have no ties to any other organization; everything else is
 * up to a platform administrator. Whoever sets a password could sign in with it, so the actor also
 * needs all the access of that account.
 */
export async function canResetMemberPassword(
  actor: { userId: string; isPlatformAdmin: boolean },
  tenantId: string,
  targetUserId: string,
): Promise<PolicyDecision> {
  const [actorAuthority, targetAuthority, target] = await Promise.all([
    loadMemberAuthority(actor.userId, tenantId),
    loadMemberAuthority(targetUserId, tenantId),
    prisma.user.findUnique({
      where: { id: targetUserId },
      select: {
        isPlatformAdmin: true,
        homeTenantId: true,
        externalSubject: true,
        _count: {
          select: {
            memberships: { where: { tenantId: { not: tenantId } } },
            receivedShares: { where: { tenantId: { not: tenantId }, revokedAt: null } },
            receivedFolderShares: { where: { tenantId: { not: tenantId }, revokedAt: null } },
            receivedScopeShares: { where: { tenantId: { not: tenantId }, revokedAt: null } },
          },
        },
        projectMemberships: { where: { project: { tenantId } }, select: { projectId: true, ...PROJECT_MEMBERSHIP_FIELDS } },
      },
    }),
  ]);
  if (!target || !targetAuthority) return deny('Member not found', 404);
  if (actor.userId === targetUserId) return deny('Use "Change password" for your own account', 400);
  if (actor.isPlatformAdmin) return ALLOWED;

  const manage = canManageMember(actorAuthority, targetAuthority);
  if (!manage.allowed) return manage;

  if (target.externalSubject) {
    // A password would be a second way into an account that belongs to an identity at the provider
    return deny('This person signs in through single sign-on or the company directory, which manages the password.');
  }
  const foreignTies = Object.values(target._count).some(count => count > 0);
  if (target.isPlatformAdmin || target.homeTenantId !== tenantId || foreignTies) {
    return deny(
      'This account is not managed by your organization alone. Ask a platform administrator to reset the password.',
    );
  }
  if (actorAuthority && isOwner(actorAuthority)) return ALLOWED;

  const refusal = deny('You cannot reset the password of a member who has access you do not have');
  for (const membership of target.projectMemberships) {
    const grant = await assertCoversProjectMembership(
      { actorType: 'USER', actorId: actor.userId, tenantId },
      membership.projectId,
      membership,
    );
    if (!grant.allowed && grant.status !== 404) return refusal;
  }
  const where = { sharedWithUserId: targetUserId, tenantId, revokedAt: null };
  const shares = await Promise.all([
    prisma.credentialShare.count({ where }),
    prisma.folderShare.count({ where }),
    prisma.scopeShare.count({ where }),
  ]);
  const coversShares = ['access_all_projects', 'read_secrets', 'manage_secrets'].every(p =>
    actorAuthority?.permissions.includes(p),
  );
  return shares.some(count => count > 0) && !coversShares ? refusal : ALLOWED;
}
