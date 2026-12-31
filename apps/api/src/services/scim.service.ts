import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import prisma from '../lib/prisma';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';
import { roleMappingService } from './role-mapping.service';
import { sessionManagerService } from './session-manager.service';
import { shareService } from './share.service';
import { parseAllowlistEntries, validateIpOrCidr } from '../utils/ip-allowlist';

export class ScimError extends Error {
  status: number;
  scimType?: string;

  constructor(status: number, message: string, scimType?: string) {
    super(message);
    this.status = status;
    this.scimType = scimType;
  }
}

export interface ScimUserResource {
  schemas: string[];
  id: string;
  externalId?: string;
  userName: string;
  displayName?: string;
  name?: {
    formatted?: string;
    givenName?: string;
    familyName?: string;
  };
  title?: string;
  active: boolean;
  emails: Array<{ value: string; type: string; primary: boolean }>;
  groups?: Array<{ value: string; display: string }>;
  'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User'?: {
    department?: string;
  };
  meta: {
    resourceType: 'User';
    created: string;
    lastModified: string;
    location: string;
  };
}

export interface ScimGroupResource {
  schemas: string[];
  id: string;
  displayName: string;
  members: Array<{ value: string; display: string }>;
  meta: {
    resourceType: 'Group';
    location: string;
  };
}

const SCIM_USER_SCHEMAS = [
  'urn:ietf:params:scim:schemas:core:2.0:User',
  'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User',
];
const SCIM_GROUP_SCHEMAS = ['urn:ietf:params:scim:schemas:core:2.0:Group'];
const SCIM_LIST_SCHEMA = ['urn:ietf:params:scim:api:messages:2.0:ListResponse'];

function hashScimToken(raw: string): string {
  return crypto.createHash('sha256').update(raw).digest('hex');
}

function toScimUser(
  user: {
    id: string;
    email: string;
    displayName: string | null;
    jobTitle: string | null;
    department: string | null;
    externalSubject: string | null;
    scimActive: boolean;
    externalGroups: string[];
    createdAt: Date;
    updatedAt: Date;
  },
  basePath = '/api/v1/scim/v2',
): ScimUserResource {
  const display = user.displayName || user.email.split('@')[0];
  const parts = display.trim().split(/\s+/);
  return {
    schemas: SCIM_USER_SCHEMAS,
    id: user.id,
    ...(user.externalSubject ? { externalId: user.externalSubject } : {}),
    userName: user.email,
    displayName: display,
    name: {
      formatted: display,
      givenName: parts[0] || display,
      ...(parts.length > 1 ? { familyName: parts.slice(1).join(' ') } : {}),
    },
    ...(user.jobTitle ? { title: user.jobTitle } : {}),
    active: user.scimActive,
    emails: [{ value: user.email, type: 'work', primary: true }],
    groups: (user.externalGroups || []).map(g => ({ value: g, display: g })),
    ...(user.department
      ? {
          'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User': {
            department: user.department,
          },
        }
      : {}),
    meta: {
      resourceType: 'User',
      created: user.createdAt.toISOString(),
      lastModified: user.updatedAt.toISOString(),
      location: `${basePath}/Users/${user.id}`,
    },
  };
}

/**
 * Parse simple RFC 7644 filter expressions safely (no raw SQL or arbitrary AST injection).
 * Supports: userName eq "...", emails.value eq "...", externalId eq "...", displayName eq "..."
 */
function parseSimpleScimFilter(filterRaw?: string): { field: 'email' | 'externalSubject' | 'displayName'; value: string } | null {
  if (!filterRaw) return null;
  const trimmed = filterRaw.trim();
  if (trimmed.length > 300) {
    throw new ScimError(400, 'SCIM filter expression is too long', 'invalidFilter');
  }
  const m = trimmed.match(/^(userName|emails\.value|externalId|displayName)\s+eq\s+"([^"]{1,200})"$/i);
  if (!m) {
    throw new ScimError(400, `Unsupported SCIM filter: "${trimmed}". Supported: userName eq "...", externalId eq "...", emails.value eq "...".`, 'invalidFilter');
  }
  const attr = m[1].toLowerCase();
  const val = m[2].trim();
  if (attr === 'username' || attr === 'emails.value') {
    return { field: 'email', value: val.toLowerCase() };
  }
  if (attr === 'externalid') {
    return { field: 'externalSubject', value: val };
  }
  return { field: 'displayName', value: val };
}

function extractPrimaryEmail(body: Record<string, unknown>): string {
  if (Array.isArray(body.emails)) {
    const primary = body.emails.find(
      e => e && typeof e === 'object' && (e as Record<string, unknown>).primary === true && typeof (e as Record<string, unknown>).value === 'string',
    ) as Record<string, unknown> | undefined;
    if (primary) return String(primary.value).trim().toLowerCase();
    const first = body.emails.find(
      e => e && typeof e === 'object' && typeof (e as Record<string, unknown>).value === 'string',
    ) as Record<string, unknown> | undefined;
    if (first) return String(first.value).trim().toLowerCase();
  }
  if (typeof body.userName === 'string' && body.userName.includes('@')) {
    return body.userName.trim().toLowerCase();
  }
  throw new ScimError(400, 'Valid work email (userName or emails[0].value) is required', 'invalidValue');
}

function extractProfileFields(body: Record<string, unknown>) {
  const nameObj = body.name && typeof body.name === 'object' ? (body.name as Record<string, unknown>) : undefined;
  const fullNameFromParts = [nameObj?.givenName, nameObj?.familyName]
    .filter(v => typeof v === 'string' && v.trim())
    .map(v => String(v).trim())
    .join(' ');
  const displayNameRaw =
    (typeof body.displayName === 'string' && body.displayName.trim()) ||
    (typeof nameObj?.formatted === 'string' && nameObj.formatted.trim()) ||
    fullNameFromParts ||
    undefined;
  const enterprise = body['urn:ietf:params:scim:schemas:extension:enterprise:2.0:User'];
  const department =
    enterprise && typeof enterprise === 'object' && typeof (enterprise as Record<string, unknown>).department === 'string'
      ? String((enterprise as Record<string, unknown>).department).trim().slice(0, 120)
      : undefined;
  const jobTitle = typeof body.title === 'string' ? body.title.trim().slice(0, 120) : undefined;
  const externalSubject = typeof body.externalId === 'string' ? body.externalId.trim().slice(0, 200) : undefined;
  const active = typeof body.active === 'boolean' ? body.active : undefined;

  return {
    ...(displayNameRaw ? { displayName: displayNameRaw.slice(0, 120) } : {}),
    ...(department !== undefined ? { department: department || null } : {}),
    ...(jobTitle !== undefined ? { jobTitle: jobTitle || null } : {}),
    ...(externalSubject !== undefined ? { externalSubject: externalSubject || null } : {}),
    ...(active !== undefined ? { active } : {}),
  };
}

export class ScimService {
  // ─── Admin SCIM Token Lifecycle ───────────────────────────────────────────

  async listTokens(tenantId: string) {
    return prisma.scimToken.findMany({
      where: { tenantId },
      select: {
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
      },
      orderBy: { createdAt: 'desc' },
    });
  }

  async createToken(
    tenantId: string,
    actorId: string,
    input: { name: string; allowedIps?: string[] | string; expiresInDays?: number },
  ) {
    const cleanName = input.name.trim();
    if (!cleanName || cleanName.length > 100) {
      throw new Error('SCIM token name must be 1 to 100 characters');
    }

    const rawIps = parseAllowlistEntries(input.allowedIps);
    const allowedIps: string[] = [];
    for (const entry of rawIps) {
      const check = validateIpOrCidr(entry);
      if (!check.valid || !check.normalized) {
        throw new Error(check.error || `Invalid CIDR entry: ${entry}`);
      }
      allowedIps.push(check.normalized);
    }

    const rawToken = `scim_${crypto.randomBytes(32).toString('hex')}`;
    const expiresAt =
      typeof input.expiresInDays === 'number' && input.expiresInDays > 0
        ? new Date(Date.now() + Math.min(input.expiresInDays, 3650) * 24 * 60 * 60 * 1000)
        : null;

    const record = await prisma.scimToken.create({
      data: {
        tenantId,
        name: cleanName,
        tokenHash: hashScimToken(rawToken),
        tokenPrefix: rawToken.slice(0, 14),
        allowedIps,
        isActive: true,
        expiresAt,
        createdByUserId: actorId,
      },
      select: {
        id: true,
        tenantId: true,
        name: true,
        tokenPrefix: true,
        allowedIps: true,
        isActive: true,
        expiresAt: true,
        createdAt: true,
      },
    });

    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'SCIM_TOKEN_CREATE',
      resourceType: 'SCIM_TOKEN',
      resourceId: record.id,
      metadata: {
        name: record.name,
        tokenPrefix: record.tokenPrefix,
        allowedIps,
        expiresAt: expiresAt?.toISOString() || null,
      },
    });

    return { token: rawToken, record };
  }

  async revokeToken(tenantId: string, tokenId: string, actorId: string) {
    const existing = await prisma.scimToken.findFirst({ where: { id: tokenId, tenantId } });
    if (!existing) throw new Error('SCIM token not found');
    const updated = await prisma.scimToken.update({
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
      resourceId: updated.id,
      metadata: { name: updated.name },
    });
    return updated;
  }

  // ─── SCIM 2.0 Discovery Docs ──────────────────────────────────────────────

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
    return {
      schemas: SCIM_LIST_SCHEMA,
      totalResults: 2,
      Resources: [
        {
          schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
          id: 'User',
          name: 'User',
          endpoint: '/Users',
          schema: 'urn:ietf:params:scim:schemas:core:2.0:User',
        },
        {
          schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
          id: 'Group',
          name: 'Group',
          endpoint: '/Groups',
          schema: 'urn:ietf:params:scim:schemas:core:2.0:Group',
        },
      ],
    };
  }

  getSchemas() {
    return {
      schemas: SCIM_LIST_SCHEMA,
      totalResults: 2,
      Resources: [
        { id: 'urn:ietf:params:scim:schemas:core:2.0:User', name: 'User' },
        { id: 'urn:ietf:params:scim:schemas:core:2.0:Group', name: 'Group' },
      ],
    };
  }

  // ─── SCIM 2.0 Users (Strictly Tenant-Scoped, Zero-BOLA) ──────────────────

  async listUsers(tenantId: string, opts: { filter?: string; startIndex?: number; count?: number }) {
    const startIndex = Math.max(1, opts.startIndex || 1);
    const count = Math.min(200, Math.max(1, opts.count || 50));
    const parsedFilter = parseSimpleScimFilter(opts.filter);

    const where = {
      memberships: { some: { tenantId } },
      ...(parsedFilter
        ? parsedFilter.field === 'email'
          ? { email: parsedFilter.value }
          : parsedFilter.field === 'externalSubject'
            ? { externalSubject: parsedFilter.value }
            : { displayName: parsedFilter.value }
        : {}),
    };

    const [totalResults, rows] = await Promise.all([
      prisma.user.count({ where }),
      prisma.user.findMany({
        where,
        skip: startIndex - 1,
        take: count,
        orderBy: { createdAt: 'asc' },
      }),
    ]);

    return {
      schemas: SCIM_LIST_SCHEMA,
      totalResults,
      startIndex,
      itemsPerPage: rows.length,
      Resources: rows.map(r => toScimUser(r)),
    };
  }

  async getUser(tenantId: string, userId: string): Promise<ScimUserResource> {
    const user = await prisma.user.findFirst({
      where: { id: userId, memberships: { some: { tenantId } } },
    });
    if (!user) throw new ScimError(404, `SCIM user "${userId}" not found in this organization`);
    return toScimUser(user);
  }

  async createUser(tenantId: string, tokenId: string, body: Record<string, unknown>): Promise<{ user: ScimUserResource; created: boolean }> {
    const email = extractPrimaryEmail(body);
    const profile = extractProfileFields(body);
    const requestedActive = profile.active ?? true;

    const existing = await prisma.user.findUnique({
      where: { email },
      include: { memberships: { select: { tenantId: true, role: true } } },
    });

    if (existing) {
      const alreadyInTenant = existing.memberships.some(m => m.tenantId === tenantId);
      if (alreadyInTenant) {
        throw new ScimError(409, `User "${email}" already exists in this organization`, 'uniqueness');
      }
      if (existing.isPlatformAdmin) {
        throw new ScimError(403, 'Cannot provision or take over a Platform Administrator account via tenant SCIM');
      }

      // Attach existing global identity safely into this tenant without overwriting other organizations' metadata
      await prisma.userTenant.create({
        data: { userId: existing.id, tenantId, role: 'USER' },
      });
      if (profile.externalSubject && !existing.externalSubject) {
        await prisma.user.update({
          where: { id: existing.id },
          data: {
            externalSubject: profile.externalSubject,
            externalProvider: existing.externalProvider || 'SCIM',
            lastSyncedAt: new Date(),
          },
        });
      }

      await roleMappingService.applyMappingsForUser(
        existing.id,
        'SCIM',
        { email: existing.email, externalId: profile.externalSubject || existing.externalSubject },
        existing.externalGroups || [],
      );

      await safeLogAuditEvent({
        tenantId,
        actorId: `scim:${tokenId}`,
        actorType: 'SCIM',
        action: 'SCIM_USER_PROVISION',
        resourceType: 'USER',
        resourceId: existing.id,
        metadata: { email, mode: 'linked_existing_user' },
      });

      const refreshed = await prisma.user.findUniqueOrThrow({ where: { id: existing.id } });
      return { user: toScimUser(refreshed), created: true };
    }

    const unusableSecret = await bcrypt.hash(crypto.randomBytes(48).toString('hex'), 12);
    const createdUser = await prisma.user.create({
      data: {
        email,
        password: unusableSecret,
        displayName: profile.displayName || email.split('@')[0],
        jobTitle: profile.jobTitle ?? null,
        department: profile.department ?? null,
        externalSubject: profile.externalSubject ?? null,
        externalProvider: 'SCIM',
        authProviderId: 'scim-2.0',
        scimActive: requestedActive,
        lastSyncedAt: new Date(),
        memberships: {
          create: { tenantId, role: 'USER' },
        },
      },
    });

    await roleMappingService.applyMappingsForUser(
      createdUser.id,
      'SCIM',
      { email, department: profile.department, title: profile.jobTitle },
      createdUser.externalGroups || [],
    );

    await safeLogAuditEvent({
      tenantId,
      actorId: `scim:${tokenId}`,
      actorType: 'SCIM',
      action: 'SCIM_USER_PROVISION',
      resourceType: 'USER',
      resourceId: createdUser.id,
      metadata: { email, active: requestedActive },
    });

    return { user: toScimUser(createdUser), created: true };
  }

  private async deprovisionOrSuspend(
    tenantId: string,
    tokenId: string,
    targetUser: { id: string; email: string; isPlatformAdmin: boolean },
    reason: string,
    mode: 'SUSPEND' | 'DELETE',
  ) {
    if (targetUser.isPlatformAdmin) {
      throw new ScimError(403, 'Tenant-scoped SCIM cannot deactivate or delete a Platform Administrator');
    }

    const otherMembershipsCount = await prisma.userTenant.count({
      where: { userId: targetUser.id, tenantId: { not: tenantId } },
    });

    const tenantProjects = await prisma.project.findMany({
      where: { tenantId, isDeleted: false },
      select: { id: true },
    });
    const projectIds = tenantProjects.map(p => p.id);

    const revokedShares = await shareService.revokeAllSharesForUserInTenant(
      tenantId,
      targetUser.id,
      `scim:${tokenId}`,
      reason,
    );

    const revokedSessions = await sessionManagerService.revokeAllActiveForUser(
      targetUser.id,
      `scim:${tokenId}`,
      reason,
      otherMembershipsCount === 0 ? undefined : { tenantId },
    );

    if (mode === 'DELETE') {
      if (projectIds.length > 0) {
        await prisma.projectMember.deleteMany({
          where: { userId: targetUser.id, projectId: { in: projectIds } },
        });
      }
      await prisma.userTenant.deleteMany({
        where: { tenantId, userId: targetUser.id },
      });
    }

    if (otherMembershipsCount === 0) {
      await prisma.user.update({
        where: { id: targetUser.id },
        data: { scimActive: false, lastSyncedAt: new Date() },
      });
    }

    await safeLogAuditEvent({
      tenantId,
      actorId: `scim:${tokenId}`,
      actorType: 'SCIM',
      action: mode === 'DELETE' ? 'SCIM_USER_DELETE' : 'SCIM_USER_DEPROVISION',
      resourceType: 'USER',
      resourceId: targetUser.id,
      metadata: {
        email: targetUser.email,
        mode,
        revokedSessions,
        revokedShares: revokedShares.totalRevoked,
        preservedOtherOrgs: otherMembershipsCount > 0,
      },
    });
  }

  async replaceUser(tenantId: string, tokenId: string, userId: string, body: Record<string, unknown>): Promise<ScimUserResource> {
    const existing = await prisma.user.findFirst({
      where: { id: userId, memberships: { some: { tenantId } } },
    });
    if (!existing) throw new ScimError(404, `SCIM user "${userId}" not found in this organization`);

    const profile = extractProfileFields(body);
    const otherOrgs = await prisma.userTenant.count({
      where: { userId: existing.id, tenantId: { not: tenantId } },
    });

    if (profile.active === false) {
      const mode = systemSettingsService.get('SCIM_DEPROVISION_MODE') === 'DELETE' ? 'DELETE' : 'SUSPEND';
      await this.deprovisionOrSuspend(tenantId, tokenId, existing, 'SCIM PUT active=false', mode);
    }

    // Only update global profile attributes when the user belongs solely to this org or was SCIM-provisioned, and never touch Platform Admins' active state
    const canMutateGlobalProfile = !existing.isPlatformAdmin && (otherOrgs === 0 || existing.externalProvider === 'SCIM');
    const updated = canMutateGlobalProfile
      ? await prisma.user.update({
          where: { id: existing.id },
          data: {
            ...(profile.displayName ? { displayName: profile.displayName } : {}),
            ...(profile.jobTitle !== undefined ? { jobTitle: profile.jobTitle } : {}),
            ...(profile.department !== undefined ? { department: profile.department } : {}),
            ...(profile.externalSubject !== undefined ? { externalSubject: profile.externalSubject } : {}),
            ...(profile.active === true ? { scimActive: true } : {}),
            lastSyncedAt: new Date(),
          },
        })
      : existing;

    await safeLogAuditEvent({
      tenantId,
      actorId: `scim:${tokenId}`,
      actorType: 'SCIM',
      action: 'SCIM_USER_UPDATE',
      resourceType: 'USER',
      resourceId: existing.id,
      metadata: { email: existing.email, active: profile.active },
    });

    return toScimUser(updated);
  }

  async patchUser(tenantId: string, tokenId: string, userId: string, body: Record<string, unknown>): Promise<ScimUserResource> {
    const existing = await prisma.user.findFirst({
      where: { id: userId, memberships: { some: { tenantId } } },
    });
    if (!existing) throw new ScimError(404, `SCIM user "${userId}" not found in this organization`);

    const ops = Array.isArray(body.Operations) ? (body.Operations as Array<Record<string, unknown>>) : [];
    const patchBody: Record<string, unknown> = {};

    for (const op of ops) {
      const action = String(op.op || 'replace').toLowerCase();
      const path = typeof op.path === 'string' ? op.path.trim() : '';
      if (action !== 'replace' && action !== 'add' && action !== 'remove') continue;

      if (!path && op.value && typeof op.value === 'object' && !Array.isArray(op.value)) {
        const valObj = op.value as Record<string, unknown>;
        for (const allowedKey of ['active', 'displayName', 'title', 'externalId', 'name']) {
          if (Object.prototype.hasOwnProperty.call(valObj, allowedKey)) {
            patchBody[allowedKey] = action === 'remove' ? null : valObj[allowedKey];
          }
        }
        const entKey = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
        if (Object.prototype.hasOwnProperty.call(valObj, entKey)) {
          patchBody[entKey] = valObj[entKey];
        }
        continue;
      }

      const lowerPath = path.toLowerCase();
      if (lowerPath === 'active') patchBody.active = Boolean(op.value);
      else if (lowerPath === 'displayname') patchBody.displayName = action === 'remove' ? '' : String(op.value ?? '');
      else if (lowerPath === 'title') patchBody.title = action === 'remove' ? '' : String(op.value ?? '');
      else if (lowerPath === 'externalid') patchBody.externalId = action === 'remove' ? '' : String(op.value ?? '');
      else if (lowerPath === 'name.formatted') {
        patchBody.name = { ...(patchBody.name as object), formatted: String(op.value ?? '') };
      } else if (lowerPath === 'name.givenname') {
        patchBody.name = { ...(patchBody.name as object), givenName: String(op.value ?? '') };
      } else if (lowerPath === 'name.familyname') {
        patchBody.name = { ...(patchBody.name as object), familyName: String(op.value ?? '') };
      } else if (lowerPath === 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:user:department') {
        patchBody['urn:ietf:params:scim:schemas:extension:enterprise:2.0:User'] = {
          department: action === 'remove' ? '' : String(op.value ?? ''),
        };
      }
    }

    return this.replaceUser(tenantId, tokenId, userId, patchBody);
  }

  async deleteUser(tenantId: string, tokenId: string, userId: string): Promise<void> {
    const existing = await prisma.user.findFirst({
      where: { id: userId, memberships: { some: { tenantId } } },
    });
    if (!existing) throw new ScimError(404, `SCIM user "${userId}" not found in this organization`);

    const configuredMode = systemSettingsService.get('SCIM_DEPROVISION_MODE') === 'DELETE' ? 'DELETE' : 'SUSPEND';
    await this.deprovisionOrSuspend(tenantId, tokenId, existing, 'SCIM DELETE /Users', configuredMode);
  }

  // ─── SCIM 2.0 Groups (Syncs User.externalGroups + RoleMappingRules) ───────

  async listGroups(tenantId: string): Promise<{ schemas: string[]; totalResults: number; Resources: ScimGroupResource[] }> {
    const users = await prisma.user.findMany({
      where: { memberships: { some: { tenantId } } },
      select: { id: true, displayName: true, email: true, externalGroups: true },
    });
    const groupMap = new Map<string, Array<{ value: string; display: string }>>();
    for (const u of users) {
      for (const g of u.externalGroups || []) {
        const list = groupMap.get(g) || [];
        list.push({ value: u.id, display: u.displayName || u.email });
        groupMap.set(g, list);
      }
    }
    const rules = await prisma.roleMappingRule.findMany({
      where: { tenantId, claimName: 'groups', matchType: 'EXACT' },
      select: { claimValue: true },
    });
    for (const r of rules) {
      if (!groupMap.has(r.claimValue)) groupMap.set(r.claimValue, []);
    }

    const resources: ScimGroupResource[] = Array.from(groupMap.entries()).map(([name, members]) => ({
      schemas: SCIM_GROUP_SCHEMAS,
      id: encodeURIComponent(name),
      displayName: name,
      members,
      meta: { resourceType: 'Group', location: `/api/v1/scim/v2/Groups/${encodeURIComponent(name)}` },
    }));

    return {
      schemas: SCIM_LIST_SCHEMA,
      totalResults: resources.length,
      Resources: resources,
    };
  }

  async syncGroupMembership(
    tenantId: string,
    tokenId: string,
    groupNameRaw: string,
    memberUserIds: string[],
    mode: 'replace' | 'add' | 'remove',
  ): Promise<ScimGroupResource> {
    const groupName = decodeURIComponent(groupNameRaw).trim();
    if (!groupName || groupName.length > 120) {
      throw new ScimError(400, 'Group displayName must be 1 to 120 characters');
    }

    const tenantUsers = await prisma.user.findMany({
      where: { memberships: { some: { tenantId } } },
      select: { id: true, email: true, displayName: true, externalGroups: true },
    });
    const allowedSet = new Set(tenantUsers.map(u => u.id));
    const targetIds = memberUserIds.filter(id => allowedSet.has(id));

    const updatedMembers: Array<{ value: string; display: string }> = [];
    for (const u of tenantUsers) {
      const current = new Set(u.externalGroups || []);
      const isListed = targetIds.includes(u.id);
      let changed = false;

      if (mode === 'replace') {
        if (isListed && !current.has(groupName)) {
          current.add(groupName);
          changed = true;
        } else if (!isListed && current.has(groupName)) {
          current.delete(groupName);
          changed = true;
        }
      } else if (mode === 'add' && isListed && !current.has(groupName)) {
        current.add(groupName);
        changed = true;
      } else if (mode === 'remove' && isListed && current.has(groupName)) {
        current.delete(groupName);
        changed = true;
      }

      if (current.has(groupName)) {
        updatedMembers.push({ value: u.id, display: u.displayName || u.email });
      }

      if (changed) {
        const nextGroups = Array.from(current);
        await prisma.user.update({
          where: { id: u.id },
          data: { externalGroups: nextGroups, lastSyncedAt: new Date() },
        });
        await roleMappingService.applyMappingsForUser(u.id, 'SCIM', { email: u.email }, nextGroups);
      }
    }

    await safeLogAuditEvent({
      tenantId,
      actorId: `scim:${tokenId}`,
      actorType: 'SCIM',
      action: 'SCIM_GROUP_SYNC',
      resourceType: 'SCIM_GROUP',
      resourceId: groupName,
      metadata: { groupName, mode, memberCount: updatedMembers.length },
    });

    return {
      schemas: SCIM_GROUP_SCHEMAS,
      id: encodeURIComponent(groupName),
      displayName: groupName,
      members: updatedMembers,
      meta: { resourceType: 'Group', location: `/api/v1/scim/v2/Groups/${encodeURIComponent(groupName)}` },
    };
  }
}

export const scimService = new ScimService();
