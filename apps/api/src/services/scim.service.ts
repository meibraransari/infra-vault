/**
 * SCIM 2.0: the company directory creates, changes and deactivates the members of one organization.
 *
 * A token speaks for its organization only. Everybody can create an organization and a token for it,
 * so nothing here may reach beyond the membership: whether somebody is active, their id in the
 * directory and their groups all belong to it. The account itself is only touched by the
 * organization that created it.
 */

import crypto from 'crypto';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { NO_LOCAL_PASSWORD } from '../utils/account-password';
import { RequestError } from '../utils/client-error';
import { parseAllowlistEntries, validateIpOrCidr } from '../utils/ip-allowlist';
import {
  ENTERPRISE_USER,
  GROUP_SCHEMAS,
  GroupChanges,
  LIST_SCHEMAS,
  readFilter,
  readGroup,
  readGroupPatch,
  readPaging,
  readUserChanges,
  readUserEmail,
  readUserPatch,
  ScimBody,
  ScimError,
  ScimGroupResource,
  ScimUserResource,
  splitName,
  USER_SCHEMAS,
  UserChanges,
} from '../utils/scim-protocol';
import { loadMemberAuthority } from './access-policy';
import { safeLogAuditEvent } from './audit.service';
import { normalizeEmail } from './external-account.service';
import { isLastOwner, removeMember, withOwnerLock } from './membership.service';
import { roleMappingService } from './role-mapping.service';
import { sessionManagerService } from './session-manager.service';
import { shareService } from './share.service';
import { systemSettingsService } from './system-settings.service';

const BASE_PATH = '/api/v1/scim/v2';
const MAX_TOKEN_DAYS = 3650;
/** Members whose roles are worked out at the same time. */
const PARALLEL_MEMBERS = 10;

/** The caller: which organization a request is for, and with which token it was made. */
export interface ScimCaller {
  tenantId: string;
  tokenId: string;
  ipAddress?: string;
}

export const hashScimToken = (raw: string): string => crypto.createHash('sha256').update(raw).digest('hex');

const isUniqueConflict = (err: unknown): boolean =>
  err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002';

const MEMBER_FIELDS = {
  id: true,
  role: true,
  customRoleId: true,
  suspendedAt: true,
  scimExternalId: true,
  scimGroups: { select: { group: { select: { id: true, displayName: true } } } },
  user: {
    select: {
      id: true,
      email: true,
      displayName: true,
      jobTitle: true,
      department: true,
      scimActive: true,
      isPlatformAdmin: true,
      homeTenantId: true,
      createdAt: true,
      updatedAt: true,
    },
  },
} satisfies Prisma.UserTenantSelect;

type Member = Prisma.UserTenantGetPayload<{ select: typeof MEMBER_FIELDS }>;

const isActive = (member: Member): boolean => member.user.scimActive && !member.suspendedAt;

const nameOf = ({ user }: Member): string => user.displayName || user.email.split('@')[0];

function toScimUser(member: Member, active = isActive(member)): ScimUserResource {
  const { user } = member;
  const displayName = nameOf(member);
  const { givenName, familyName } = splitName(displayName);
  return {
    schemas: USER_SCHEMAS,
    id: user.id,
    ...(member.scimExternalId ? { externalId: member.scimExternalId } : {}),
    userName: user.email,
    displayName,
    name: { formatted: displayName, givenName, ...(familyName ? { familyName } : {}) },
    ...(user.jobTitle ? { title: user.jobTitle } : {}),
    active,
    emails: [{ value: user.email, type: 'work', primary: true }],
    groups: member.scimGroups.map(({ group }) => ({ value: group.id, display: group.displayName })),
    ...(user.department ? { [ENTERPRISE_USER]: { department: user.department } } : {}),
    meta: {
      resourceType: 'User',
      created: user.createdAt.toISOString(),
      lastModified: user.updatedAt.toISOString(),
      location: `${BASE_PATH}/Users/${user.id}`,
    },
  };
}

const GROUP_FIELDS = {
  id: true,
  displayName: true,
  externalId: true,
  createdAt: true,
  updatedAt: true,
  members: { select: { membership: { select: { user: { select: { id: true, email: true, displayName: true } } } } } },
} satisfies Prisma.ScimGroupSelect;

type Group = Prisma.ScimGroupGetPayload<{ select: typeof GROUP_FIELDS }>;

const toScimGroup = (group: Group, withMembers = true): ScimGroupResource => ({
  schemas: GROUP_SCHEMAS,
  id: group.id,
  ...(group.externalId ? { externalId: group.externalId } : {}),
  displayName: group.displayName,
  ...(withMembers
    ? {
        members: group.members.map(({ membership: { user } }) => ({
          value: user.id,
          display: user.displayName || user.email,
        })),
      }
    : {}),
  meta: {
    resourceType: 'Group',
    created: group.createdAt.toISOString(),
    lastModified: group.updatedAt.toISOString(),
    location: `${BASE_PATH}/Groups/${group.id}`,
  },
});

const toList = <T>(Resources: T[], totalResults: number, startIndex: number) => ({
  schemas: LIST_SCHEMAS,
  totalResults,
  startIndex,
  itemsPerPage: Resources.length,
  Resources,
});

const TOKEN_FIELDS = {
  id: true,
  tenantId: true,
  name: true,
  tokenPrefix: true,
  allowedIps: true,
  isActive: true,
  expiresAt: true,
  lastUsedAt: true,
  revokedAt: true,
  createdByUserId: true,
  createdAt: true,
} satisfies Prisma.ScimTokenSelect;

export class ScimService {
  // ─── Tokens ────────────────────────────────────────────────────────────────

  async listTokens(tenantId: string) {
    return prisma.scimToken.findMany({ where: { tenantId }, select: TOKEN_FIELDS, orderBy: { createdAt: 'desc' } });
  }

  async createToken(
    tenantId: string,
    actorId: string,
    input: { name: string; allowedIps?: string[] | string; expiresInDays?: number },
  ) {
    const name = input.name.trim();
    if (!name || name.length > 100) throw new RequestError('SCIM token name must be 1 to 100 characters');
    const allowedIps = parseAllowlistEntries(input.allowedIps).map(entry => {
      const check = validateIpOrCidr(entry);
      if (!check.valid || !check.normalized) throw new RequestError(check.error || `Invalid CIDR entry: ${entry}`);
      return check.normalized;
    });

    const token = `scim_${crypto.randomBytes(32).toString('hex')}`;
    const days = Math.min(input.expiresInDays ?? 0, MAX_TOKEN_DAYS);
    const expiresAt = days > 0 ? new Date(Date.now() + days * 24 * 60 * 60 * 1000) : null;
    const record = await prisma.scimToken.create({
      data: {
        tenantId,
        name,
        tokenHash: hashScimToken(token),
        tokenPrefix: token.slice(0, 14),
        allowedIps,
        isActive: true,
        expiresAt,
        createdByUserId: actorId,
      },
      select: TOKEN_FIELDS,
    });

    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'SCIM_TOKEN_CREATE',
      resourceType: 'SCIM_TOKEN',
      resourceId: record.id,
      metadata: { name, tokenPrefix: record.tokenPrefix, allowedIps, expiresAt: expiresAt?.toISOString() ?? null },
    });
    return { token, record };
  }

  async revokeToken(tenantId: string, tokenId: string, actorId: string) {
    const existing = await prisma.scimToken.findFirst({ where: { id: tokenId, tenantId } });
    if (!existing) throw new RequestError('SCIM token not found', 404);
    const revoked = await prisma.scimToken.update({
      where: { id: existing.id },
      data: { isActive: false, revokedAt: existing.revokedAt || new Date() },
      select: { id: true, name: true, revokedAt: true },
    });
    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'SCIM_TOKEN_REVOKE',
      resourceType: 'SCIM_TOKEN',
      resourceId: revoked.id,
      metadata: { name: revoked.name, tokenPrefix: existing.tokenPrefix },
    });
    return revoked;
  }

  // ─── Description of the service ────────────────────────────────────────────

  getServiceProviderConfig() {
    return {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
      documentationUri: 'https://datatracker.ietf.org/doc/html/rfc7644',
      patch: { supported: true },
      bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: 200 },
      changePassword: { supported: false },
      sort: { supported: false },
      etag: { supported: false },
      authenticationSchemes: [
        {
          type: 'oauthbearertoken',
          name: 'SCIM Bearer Token',
          description: 'Organization-scoped SHA-256 hashed SCIM 2.0 Bearer Token',
          primary: true,
        },
      ],
    };
  }

  getResourceTypes() {
    const describe = (name: string, endpoint: string, schema: string) => ({
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
      id: name,
      name,
      endpoint,
      schema,
    });
    return toList([describe('User', '/Users', USER_SCHEMAS[0]), describe('Group', '/Groups', GROUP_SCHEMAS[0])], 2, 1);
  }

  getSchemas() {
    return toList(
      [
        { id: USER_SCHEMAS[0], name: 'User' },
        { id: ENTERPRISE_USER, name: 'EnterpriseUser' },
        { id: GROUP_SCHEMAS[0], name: 'Group' },
      ],
      3,
      1,
    );
  }

  // ─── Users ─────────────────────────────────────────────────────────────────

  private audit(
    caller: ScimCaller,
    action: string,
    resource: { type: 'USER' | 'SCIM_GROUP'; id: string },
    metadata: Record<string, unknown>,
  ): Promise<unknown> {
    return safeLogAuditEvent({
      tenantId: caller.tenantId,
      actorId: `scim:${caller.tokenId}`,
      actorType: 'SCIM',
      action,
      resourceType: resource.type,
      resourceId: resource.id,
      ipAddress: caller.ipAddress,
      metadata,
    });
  }

  private async findMember({ tenantId }: ScimCaller, userId: string): Promise<Member> {
    const member = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId, tenantId } },
      select: MEMBER_FIELDS,
    });
    if (!member) throw new ScimError(404, 'User not found in this organization');
    return member;
  }

  async listUsers({ tenantId }: ScimCaller, query: { filter?: unknown; startIndex?: unknown; count?: unknown }) {
    const { startIndex, count } = readPaging(query);
    const filter = readFilter(query.filter, ['userName', 'externalId', 'emails.value', 'displayName']);
    const where: Prisma.UserTenantWhereInput = {
      tenantId,
      ...(filter?.attribute === 'externalId'
        ? { scimExternalId: filter.value }
        : filter?.attribute === 'displayName'
          ? { user: { displayName: filter.value } }
          : filter
            ? { user: { email: filter.value.toLowerCase() } }
            : {}),
    };
    const [total, members] = await Promise.all([
      prisma.userTenant.count({ where }),
      prisma.userTenant.findMany({
        where,
        skip: startIndex - 1,
        take: count,
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        select: MEMBER_FIELDS,
      }),
    ]);
    return toList(members.map(member => toScimUser(member)), total, startIndex);
  }

  async getUser(caller: ScimCaller, userId: string): Promise<ScimUserResource> {
    return toScimUser(await this.findMember(caller, userId));
  }

  async createUser(caller: ScimCaller, body: ScimBody): Promise<ScimUserResource> {
    const { tenantId } = caller;
    const email = normalizeEmail(readUserEmail(body));
    if (!email) {
      throw new ScimError(400, 'Valid work email (userName or emails[0].value) is required', 'invalidValue');
    }
    const changes = readUserChanges(body);
    const existing = await prisma.user.findUnique({
      where: { email },
      select: {
        id: true,
        isPlatformAdmin: true,
        homeTenantId: true,
        externalSubject: true,
        memberships: { where: { tenantId }, select: { id: true } },
      },
    });
    if (existing) await this.refuseForeignAccount(caller, email, existing);

    const wantsActive = changes.active ?? true;
    const membership = {
      tenantId,
      role: 'USER' as const,
      roleSource: 'SCIM',
      scimExternalId: changes.externalId ?? null,
      suspendedAt: wantsActive ? null : new Date(),
    };
    const { userId } = await (
      existing
        ? prisma.$transaction(async tx => {
            // Somebody the directory had removed from their home organization comes back
            if (wantsActive && existing.homeTenantId === tenantId) {
              await tx.user.update({ where: { id: existing.id }, data: { scimActive: true, lastSyncedAt: new Date() } });
            }
            return tx.userTenant.create({ data: { userId: existing.id, ...membership }, select: { userId: true } });
          })
        : prisma.user
            .create({
              data: {
                email,
                // Nobody has a password for it: the person signs in through the identity provider
                password: NO_LOCAL_PASSWORD,
                homeTenantId: tenantId,
                externalProvider: 'SCIM',
                displayName: changes.displayName ?? email.split('@')[0],
                jobTitle: changes.jobTitle ?? null,
                department: changes.department ?? null,
                lastSyncedAt: new Date(),
                memberships: { create: membership },
              },
              select: { id: true },
            })
            .then(({ id }) => ({ userId: id }))
    ).catch((err: unknown) => {
      if (isUniqueConflict(err)) throw new ScimError(409, 'This user or externalId already exists', 'uniqueness');
      throw err;
    });

    await this.audit(caller, 'SCIM_USER_PROVISION', { type: 'USER', id: userId }, {
      email,
      active: wantsActive,
      ...(existing ? { mode: 'linked_existing_user' } : {}),
    });
    await roleMappingService.applyForScim(tenantId, userId, `scim:${caller.tokenId}`);
    return this.getUser(caller, userId);
  }

  /**
   * An account from outside can be in the hands of somebody else than its address says: any
   * organization can create one for any address, with a password it knows. It only joins by itself
   * when the identity provider has confirmed whose it is.
   */
  private async refuseForeignAccount(
    caller: ScimCaller,
    email: string,
    account: {
      id: string;
      isPlatformAdmin: boolean;
      homeTenantId: string | null;
      externalSubject: string | null;
      memberships: unknown[];
    },
  ): Promise<void> {
    if (account.memberships.length > 0) {
      throw new ScimError(409, `User "${email}" already exists in this organization`, 'uniqueness');
    }
    const isOwnAccount = account.homeTenantId === caller.tenantId || account.externalSubject !== null;
    if (!account.isPlatformAdmin && isOwnAccount) return;
    await this.audit(caller, 'SCIM_PREHIJACK_BLOCKED', { type: 'USER', id: account.id }, {
      email,
      reason: account.isPlatformAdmin ? 'platform administrator' : 'account was created outside this organization',
    });
    if (account.isPlatformAdmin) {
      throw new ScimError(403, 'SCIM cannot add the account of a platform administrator. Add it under Members.');
    }
    throw new ScimError(
      409,
      `An account for "${email}" was created outside this organization. If it belongs to this person, add it under Members first.`,
      'uniqueness',
    );
  }

  async replaceUser(caller: ScimCaller, userId: string, body: ScimBody): Promise<ScimUserResource> {
    const member = await this.findMember(caller, userId);
    return this.updateUser(caller, member, readUserChanges(body, nameOf(member)), 'SCIM PUT active=false');
  }

  async patchUser(caller: ScimCaller, userId: string, body: ScimBody): Promise<ScimUserResource> {
    const member = await this.findMember(caller, userId);
    return this.updateUser(caller, member, readUserPatch(body, nameOf(member)), 'SCIM PATCH active=false');
  }

  private async updateUser(
    caller: ScimCaller,
    member: Member,
    changes: UserChanges,
    reason: string,
  ): Promise<ScimUserResource> {
    const { user } = member;
    if (changes.active === false && isActive(member)) {
      const { isStillMember } = await this.deprovision(caller, member, reason);
      if (!isStillMember) return toScimUser(member, false);
    }

    // The person belongs to several organizations. Only the one that created the account describes them.
    const isHome = user.homeTenantId === caller.tenantId && !user.isPlatformAdmin;
    const { displayName, jobTitle, department, externalId } = changes;
    const profile = Object.fromEntries(
      Object.entries(isHome ? { displayName, jobTitle, department } : {}).filter(
        ([field, value]) => value !== undefined && value !== user[field as 'displayName' | 'jobTitle' | 'department'],
      ),
    );
    const newExternalId = externalId !== undefined && externalId !== member.scimExternalId;
    const returns = changes.active === true && !isActive(member) && (isHome || user.scimActive);

    if (Object.keys(profile).length > 0 || newExternalId || returns) {
      await prisma
        .$transaction([
          prisma.user.update({
            where: { id: user.id },
            data: { ...profile, ...(returns && isHome ? { scimActive: true } : {}), lastSyncedAt: new Date() },
          }),
          prisma.userTenant.update({
            where: { id: member.id },
            data: { ...(newExternalId ? { scimExternalId: externalId } : {}), ...(returns ? { suspendedAt: null } : {}) },
          }),
        ])
        .catch((err: unknown) => {
          if (isUniqueConflict(err)) throw new ScimError(409, 'Another user has this externalId', 'uniqueness');
          throw err;
        });
      await this.audit(caller, returns ? 'SCIM_USER_REACTIVATE' : 'SCIM_USER_UPDATE', { type: 'USER', id: user.id }, {
        email: user.email,
        changed: [...Object.keys(profile), ...(newExternalId ? ['externalId'] : []), ...(returns ? ['active'] : [])],
      });
      if (newExternalId || returns) {
        await roleMappingService.applyForScim(caller.tenantId, user.id, `scim:${caller.tokenId}`);
      }
    }
    return this.getUser(caller, user.id);
  }

  /** What SCIM may not do to a member, whatever the directory says. */
  private async findObstacle({ tenantId, tokenId }: ScimCaller, member: Member): Promise<string | null> {
    if (member.user.isPlatformAdmin) return 'SCIM cannot deactivate a platform administrator';
    if (member.role !== 'OWNER' || member.customRoleId) return null;
    // By hand, only an owner can do this to another one
    const token = await prisma.scimToken.findUnique({ where: { id: tokenId }, select: { createdByUserId: true } });
    const creator = token?.createdByUserId ? await loadMemberAuthority(token.createdByUserId, tenantId) : null;
    return creator?.role === 'OWNER' && !creator.customRoleId
      ? null
      : 'This token was not created by an owner, so it cannot deactivate one';
  }

  /** Ends the access of somebody the directory has deactivated, in this organization. */
  private async deprovision(caller: ScimCaller, member: Member, reason: string): Promise<{ isStillMember: boolean }> {
    const { tenantId } = caller;
    const { user } = member;
    const actorId = `scim:${caller.tokenId}`;
    const target = { type: 'USER', id: user.id } as const;
    const removes = systemSettingsService.get('SCIM_DEPROVISION_MODE') === 'REMOVE_FROM_ORG';

    const refuse = async (obstacle: string): Promise<never> => {
      await this.audit(caller, 'SCIM_USER_DEPROVISION_REFUSED', target, { email: user.email, reason: obstacle });
      throw new ScimError(403, obstacle);
    };
    const obstacle = await this.findObstacle(caller, member);
    if (obstacle) return refuse(obstacle);

    const ended = removes
      ? await removeMember({ tenantId, userId: user.id, removedBy: { id: actorId, email: 'SCIM directory' }, reason })
      : await this.suspend(tenantId, member, actorId, reason);
    if (!ended) return refuse('SCIM cannot deactivate the last owner of an organization');

    // The account as a whole is only locked by the organization that created it, and when nobody else needs it
    const activeElsewhere = await prisma.userTenant.count({
      where: { userId: user.id, tenantId: { not: tenantId }, suspendedAt: null },
    });
    const locksAccount = activeElsewhere === 0 && user.homeTenantId === tenantId;
    await prisma.user.update({
      where: { id: user.id },
      data: { ...(locksAccount ? { scimActive: false } : {}), lastSyncedAt: new Date() },
    });
    if (activeElsewhere === 0) await sessionManagerService.revokeAllActiveForUser(user.id, actorId, reason);

    await this.audit(caller, removes ? 'SCIM_USER_DELETE' : 'SCIM_USER_DEPROVISION', target, {
      email: user.email,
      mode: removes ? 'REMOVE_FROM_ORG' : 'DISABLE',
      reason,
      previousRole: member.role,
      revokedShares: ended.revokedShares,
      preservedOtherOrgs: activeElsewhere > 0,
    });
    return { isStillMember: !removes };
  }

  /** Keeps the membership without any access. Returns null for the last owner. */
  private async suspend(
    tenantId: string,
    member: Member,
    actorId: string,
    reason: string,
  ): Promise<{ revokedShares: number } | null> {
    const userId = member.user.id;
    const isSuspended = await withOwnerLock(tenantId, async tx => {
      if (await isLastOwner(tx, tenantId, userId)) return false;
      await tx.userTenant.updateMany({ where: { id: member.id, suspendedAt: null }, data: { suspendedAt: new Date() } });
      return true;
    });
    if (!isSuspended) return null;
    await sessionManagerService.revokeAllActiveForUser(userId, actorId, reason, { tenantId });
    const { totalRevoked } = await shareService.revokeAllSharesForUserInTenant(tenantId, userId, actorId, reason);
    return { revokedShares: totalRevoked };
  }

  async deleteUser(caller: ScimCaller, userId: string): Promise<void> {
    await this.deprovision(caller, await this.findMember(caller, userId), 'SCIM DELETE /Users');
  }

  // ─── Groups ────────────────────────────────────────────────────────────────

  /** By id, or by the name that earlier versions used as the id. */
  private async findGroup({ tenantId }: ScimCaller, idOrName: string): Promise<Group> {
    const group = await prisma.scimGroup.findFirst({
      where: { tenantId, OR: [{ id: idOrName }, { displayName: idOrName }] },
      select: GROUP_FIELDS,
    });
    if (!group) throw new ScimError(404, 'Group not found in this organization');
    return group;
  }

  async listGroups(
    { tenantId }: ScimCaller,
    query: { filter?: unknown; startIndex?: unknown; count?: unknown; excludedAttributes?: unknown },
  ) {
    const { startIndex, count } = readPaging(query);
    const filter = readFilter(query.filter, ['displayName', 'externalId']);
    const where = { tenantId, ...(filter ? { [filter.attribute]: filter.value } : {}) };
    const [total, groups] = await Promise.all([
      prisma.scimGroup.count({ where }),
      prisma.scimGroup.findMany({
        where,
        skip: startIndex - 1,
        take: count,
        orderBy: [{ displayName: 'asc' }, { id: 'asc' }],
        select: GROUP_FIELDS,
      }),
    ]);
    const withMembers = !String(query.excludedAttributes ?? '').toLowerCase().includes('members');
    return toList(groups.map(group => toScimGroup(group, withMembers)), total, startIndex);
  }

  async getGroup(caller: ScimCaller, idOrName: string): Promise<ScimGroupResource> {
    return toScimGroup(await this.findGroup(caller, idOrName));
  }

  async createGroup(caller: ScimCaller, body: ScimBody): Promise<ScimGroupResource> {
    const { displayName = '', externalId, members } = readGroup(body);
    const group = await prisma.scimGroup
      .create({ data: { tenantId: caller.tenantId, displayName, externalId }, select: GROUP_FIELDS })
      .catch((err: unknown) => {
        if (isUniqueConflict(err)) throw new ScimError(409, `The group "${displayName}" already exists`, 'uniqueness');
        throw err;
      });
    return this.updateGroup(caller, group, { members }, 'create');
  }

  async replaceGroup(caller: ScimCaller, idOrName: string, body: ScimBody): Promise<ScimGroupResource> {
    const group = await this.findGroup(caller, idOrName);
    return this.updateGroup(caller, group, readGroup(body, group.displayName), 'replace');
  }

  async patchGroup(caller: ScimCaller, idOrName: string, body: ScimBody): Promise<ScimGroupResource> {
    return this.updateGroup(caller, await this.findGroup(caller, idOrName), readGroupPatch(body), 'patch');
  }

  private async updateGroup(
    caller: ScimCaller,
    group: Group,
    changes: GroupChanges,
    mode: 'create' | 'replace' | 'patch',
  ): Promise<ScimGroupResource> {
    const { tenantId } = caller;
    const before = group.members.map(({ membership }) => membership.user.id);
    const named = Array.from(new Set(changes.members.flatMap(({ userIds }) => (userIds === 'everybody' ? [] : userIds))));
    // Only members of this organization count
    const memberships = await prisma.userTenant.findMany({
      where: { tenantId, userId: { in: named } },
      select: { id: true, userId: true },
    });
    const isRenamed = changes.displayName !== undefined && changes.displayName !== group.displayName;

    await prisma
      .$transaction(async tx => {
        await tx.scimGroup.update({
          where: { id: group.id },
          data: {
            ...(isRenamed ? { displayName: changes.displayName } : {}),
            ...(changes.externalId !== undefined ? { externalId: changes.externalId } : {}),
            updatedAt: new Date(),
          },
        });
        for (const { action, userIds } of changes.members) {
          const ids = memberships.filter(({ userId }) => userIds !== 'everybody' && userIds.includes(userId)).map(({ id }) => id);
          if (action === 'remove') {
            await tx.scimGroupMember.deleteMany({
              where: { groupId: group.id, ...(userIds === 'everybody' ? {} : { membershipId: { in: ids } }) },
            });
            continue;
          }
          if (action === 'replace') {
            await tx.scimGroupMember.deleteMany({ where: { groupId: group.id, membershipId: { notIn: ids } } });
          }
          await tx.scimGroupMember.createMany({
            data: ids.map(membershipId => ({ groupId: group.id, membershipId })),
            skipDuplicates: true,
          });
        }
      })
      .catch((err: unknown) => {
        if (isUniqueConflict(err)) throw new ScimError(409, 'Another group has this displayName', 'uniqueness');
        throw err;
      });

    const updated = await this.findGroup(caller, group.id);
    const after = updated.members.map(({ membership }) => membership.user.id);
    const added = after.filter(id => !before.includes(id));
    const removed = before.filter(id => !after.includes(id));
    if (mode === 'create' || isRenamed || added.length > 0 || removed.length > 0) {
      await this.audit(caller, 'SCIM_GROUP_SYNC', { type: 'SCIM_GROUP', id: group.id }, {
        groupName: updated.displayName,
        ...(isRenamed ? { previousName: group.displayName } : {}),
        mode,
        added,
        removed,
        memberCount: after.length,
      });
    }
    // Everybody the request names, so that repeating it completes what an interrupted one has left out
    await this.syncRoles(caller, [...memberships.map(({ userId }) => userId), ...removed, ...(isRenamed ? after : [])]);
    return toScimGroup(updated);
  }

  async deleteGroup(caller: ScimCaller, idOrName: string): Promise<void> {
    const group = await this.findGroup(caller, idOrName);
    const members = group.members.map(({ membership }) => membership.user.id);
    await prisma.scimGroup.delete({ where: { id: group.id } });
    await this.audit(caller, 'SCIM_GROUP_DELETE', { type: 'SCIM_GROUP', id: group.id }, {
      groupName: group.displayName,
      removed: members,
    });
    await this.syncRoles(caller, members);
  }

  /** Works out the roles again for people whose groups have changed. */
  private async syncRoles({ tenantId, tokenId }: ScimCaller, userIds: string[]): Promise<void> {
    const pending = Array.from(new Set(userIds));
    while (pending.length > 0) {
      const batch = pending.splice(0, PARALLEL_MEMBERS);
      await Promise.all(batch.map(userId => roleMappingService.applyForScim(tenantId, userId, `scim:${tokenId}`)));
    }
  }
}

export const scimService = new ScimService();
