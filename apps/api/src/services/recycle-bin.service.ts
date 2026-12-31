import { randomBytes } from 'crypto';
import type { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { AuthContext } from '../middlewares/auth';
import { BUILTIN_ROLE_PERMISSIONS, computeEffectivePermissions } from '../config/permissions';
import { builtinRolesService } from './builtin-roles.service';
import {
  Located,
  LOCATION_COLUMNS,
  LONG_TRANSACTION,
  originalName,
  purgeFromRecycleBin,
  restoreFromRecycleBin,
  returnToFolders,
} from './credential-moves';
import { secretService } from './secret-service';
import { logAuditEvents, safeLogAuditEvent } from './audit.service';
import { canEditRole, canGrantAccess, canManageMember, loadMemberAuthority, resolveRoleGrant } from './access-policy';
import { messageForCaller } from '../utils/client-error';
import { parentFolders } from '../utils/folder-path';
import { assertCanGrantProjectRole } from '../utils/project-access';

/** Each credential gets an audit entry. Beyond that many, only the one with the numbers alerts somebody. */
const MAX_ALERTS = 20;

export type RecycleBinItemKind =
  | 'SECRET'
  | 'PROJECT'
  | 'VAULT_ENVIRONMENT'
  | 'VAULT_FOLDER'
  | 'CUSTOM_ROLE'
  | 'WEBHOOK'
  | 'ORG_MEMBER';

export type RecycleBinTarget = { itemKind: RecycleBinItemKind; id: string };
type DeletedSecret = Located & { projectId: string | null };

export interface UnifiedRecycleBinItem {
  id: string;
  itemKind: RecycleBinItemKind;
  entityId: string;
  title: string;
  subtitle: string | null;
  projectId: string | null;
  projectName: string | null;
  environment: string | null;
  folderPath: string | null;
  credentialType: string | null;
  version: number | null;
  deletedById: string | null;
  deletedByEmail: string | null;
  deletedAt: string;
  canRestore: boolean;
  canPurge: boolean;
  details: Record<string, unknown>;
}

export interface RecycleBinCounts {
  total: number;
  SECRET: number;
  PROJECT: number;
  VAULT_ENVIRONMENT: number;
  VAULT_FOLDER: number;
  CUSTOM_ROLE: number;
  WEBHOOK: number;
  ORG_MEMBER: number;
}

interface ActorCapabilities {
  isOwner: boolean;
  isOwnerOrAdmin: boolean;
  isAuditor: boolean;
  hasCustomRole: boolean;
  permissions: Set<string>;
  projectRoles: Map<string, 'VIEWER' | 'EDITOR' | 'ADMIN'>;
  projectAllowedEnvs: Map<string, string[] | null>;
}

function isProjectEnvPermitted(caps: ActorCapabilities, projectId: string | null, environment?: string | null): boolean {
  if (!environment || !projectId) return true;
  if (caps.isOwnerOrAdmin || caps.isAuditor) return true;
  if (caps.permissions.has('access_all_projects') || caps.permissions.has('manage_projects')) return true;
  const allowed = caps.projectAllowedEnvs.get(projectId);
  if (!allowed || allowed.length === 0) return true;
  return allowed.includes(environment.trim().toLowerCase());
}

async function resolveActorCapabilities(authCtx: AuthContext, tenantId: string): Promise<ActorCapabilities> {
  if (authCtx.actorType !== 'USER') {
    return {
      isOwner: false,
      isOwnerOrAdmin: false,
      isAuditor: false,
      hasCustomRole: false,
      permissions: new Set(),
      projectRoles: new Map(),
      projectAllowedEnvs: new Map(),
    };
  }

  const membership = await prisma.userTenant.findUnique({
    where: { userId_tenantId: { userId: authCtx.actorId, tenantId } },
    select: {
      role: true,
      customRoleId: true,
      grantedPermissions: true,
      revokedPermissions: true,
      customRole: { select: { permissions: true, baseRole: true } },
    },
  });

  if (!membership) {
    return {
      isOwner: false,
      isOwnerOrAdmin: false,
      isAuditor: false,
      hasCustomRole: false,
      permissions: new Set(),
      projectRoles: new Map(),
      projectAllowedEnvs: new Map(),
    };
  }

  const isOwner = membership.role === 'OWNER' && !membership.customRole;
  const isAuditor = !membership.customRole && membership.role === 'AUDITOR' && membership.grantedPermissions.length === 0;

  let basePerms: string[] = [];
  if (isOwner) {
    basePerms = [...BUILTIN_ROLE_PERMISSIONS.OWNER];
  } else if (membership.customRole) {
    basePerms = [...membership.customRole.permissions];
  } else {
    const effectiveBuiltins = await builtinRolesService.getEffectiveBuiltinRoles(tenantId);
    const match = effectiveBuiltins.find(r => r.id === membership.role);
    basePerms = [...(match?.permissions || BUILTIN_ROLE_PERMISSIONS[membership.role] || [])];
  }
  const permissions = new Set<string>(
    isOwner
      ? basePerms
      : computeEffectivePermissions(basePerms, membership.grantedPermissions, membership.revokedPermissions),
  );

  // Only treat ADMIN as full-admin if neither BuiltinRoleOverride nor revokedPermissions removed admin permissions
  const isOwnerOrAdmin =
    isOwner ||
    (!membership.customRole &&
      membership.role === 'ADMIN' &&
      BUILTIN_ROLE_PERMISSIONS.ADMIN.every(p => permissions.has(p)));

  const projMemberships = await prisma.projectMember.findMany({
    where: {
      userId: authCtx.actorId,
      project: { tenantId },
      OR: [{ jitExpiresAt: null }, { jitExpiresAt: { gt: new Date() } }],
    },
    select: { projectId: true, role: true, allowedEnvironments: true },
  });

  const projectRoles = new Map<string, 'VIEWER' | 'EDITOR' | 'ADMIN'>();
  const projectAllowedEnvs = new Map<string, string[] | null>();
  for (const pm of projMemberships) {
    projectRoles.set(pm.projectId, pm.role);
    projectAllowedEnvs.set(
      pm.projectId,
      pm.allowedEnvironments && pm.allowedEnvironments.length > 0
        ? pm.allowedEnvironments.map(e => e.trim().toLowerCase())
        : null,
    );
  }

  return {
    isOwner,
    isOwnerOrAdmin,
    isAuditor,
    hasCustomRole: Boolean(membership.customRole),
    permissions,
    projectRoles,
    projectAllowedEnvs,
  };
}

function canViewVaultItem(caps: ActorCapabilities, projectId: string | null, environment?: string | null): boolean {
  if (!isProjectEnvPermitted(caps, projectId, environment)) return false;
  if (caps.isOwnerOrAdmin || caps.isAuditor) return true;
  if (caps.permissions.has('access_all_projects') || caps.permissions.has('manage_projects')) return true;
  if (!projectId) return false;
  return caps.projectRoles.has(projectId);
}

function canRestoreVaultItem(caps: ActorCapabilities, projectId: string | null, environment?: string | null): boolean {
  if (!isProjectEnvPermitted(caps, projectId, environment)) return false;
  if (caps.isOwnerOrAdmin) return true;
  if (caps.isAuditor) return false;
  if (caps.permissions.has('manage_secrets') || caps.permissions.has('delete_secrets')) {
    if (caps.permissions.has('access_all_projects') || caps.permissions.has('manage_projects')) return true;
    return Boolean(projectId && caps.projectRoles.has(projectId));
  }
  // What a custom role leaves out, a project role does not add
  if (caps.hasCustomRole) return false;
  const role = projectId ? caps.projectRoles.get(projectId) : undefined;
  return role === 'ADMIN' || role === 'EDITOR';
}

function canPurgeVaultItem(caps: ActorCapabilities, projectId: string | null, environment?: string | null): boolean {
  if (!isProjectEnvPermitted(caps, projectId, environment)) return false;
  if (caps.isOwnerOrAdmin) return true;
  if (caps.isAuditor) return false;
  if (caps.permissions.has('delete_secrets')) {
    if (caps.permissions.has('access_all_projects') || caps.permissions.has('manage_projects')) return true;
    return Boolean(projectId && caps.projectRoles.has(projectId));
  }
  // What a custom role leaves out, a project role does not add
  if (caps.hasCustomRole) return false;
  const role = projectId ? caps.projectRoles.get(projectId) : undefined;
  return role === 'ADMIN';
}

function buildUserEmailLookup(userIds: Array<string | null | undefined>) {
  const uniqueIds = Array.from(new Set(userIds.filter((id): id is string => Boolean(id))));
  if (uniqueIds.length === 0) return Promise.resolve(new Map<string, string>());
  return prisma.user
    .findMany({
      where: { id: { in: uniqueIds } },
      select: { id: true, email: true },
    })
    .then(rows => new Map(rows.map(u => [u.id, u.email])));
}

export class RecycleBinService {
  async listItems(
    authCtx: AuthContext,
    tenantId: string,
    filters?: {
      type?: RecycleBinItemKind | 'ALL';
      projectId?: string;
      search?: string;
    },
  ): Promise<{ items: UnifiedRecycleBinItem[]; counts: RecycleBinCounts }> {
    const caps = await resolveActorCapabilities(authCtx, tenantId);
    if (!caps.isOwnerOrAdmin && !caps.isAuditor && caps.permissions.size === 0 && caps.projectRoles.size === 0) {
      throw new Error('Forbidden: Not a member of this organization');
    }
    const hasRecyclePermission =
      caps.isOwnerOrAdmin ||
      caps.isAuditor ||
      [
        'delete_secrets',
        'manage_secrets',
        'manage_projects',
        'manage_roles',
        'manage_webhooks',
        'invite_users',
        'manage_tenant',
      ].some(p => caps.permissions.has(p)) ||
      (!caps.hasCustomRole &&
        Array.from(caps.projectRoles.values()).some(role => role === 'ADMIN' || role === 'EDITOR'));
    if (!hasRecyclePermission) {
      throw new Error('Forbidden: You do not have permission to access Recycle Bin');
    }

    const canSeeProjects = caps.isOwnerOrAdmin || caps.isAuditor || caps.permissions.has('manage_projects');
    const canSeeRoles = caps.isOwnerOrAdmin || caps.isAuditor || caps.permissions.has('manage_roles');
    const canSeeWebhooks = caps.isOwnerOrAdmin || caps.isAuditor || caps.permissions.has('manage_webhooks');
    const canSeeUsers = caps.isOwnerOrAdmin || caps.isAuditor || caps.permissions.has('invite_users');

    const [deletedSecrets, deletedProjects, binEntries] = await Promise.all([
      prisma.secret.findMany({
        where: {
          tenantId,
          isDeleted: true,
          OR: [{ projectId: null }, { project: { isDeleted: false } }],
        },
        orderBy: [{ deletedAt: 'desc' }, { updatedAt: 'desc' }],
        select: {
          id: true,
          name: true,
          credentialType: true,
          environment: true,
          folderPath: true,
          description: true,
          version: true,
          deletedAt: true,
          deletedById: true,
          updatedAt: true,
          projectId: true,
          project: { select: { id: true, name: true } },
        },
      }),
      canSeeProjects
        ? prisma.project.findMany({
            where: { tenantId, isDeleted: true },
            orderBy: [{ deletedAt: 'desc' }, { updatedAt: 'desc' }],
            include: {
              _count: {
                select: {
                  secrets: true,
                  vaultEnvironments: true,
                  vaultFolders: true,
                  memberships: true,
                },
              },
            },
          })
        : Promise.resolve([]),
      prisma.recycleBinEntry.findMany({
        where: { tenantId },
        orderBy: { deletedAt: 'desc' },
      }),
    ]);

    const projectNameMap = await prisma.project
      .findMany({
        where: { tenantId },
        select: { id: true, name: true, isDeleted: true },
      })
      .then(rows => new Map(rows.map(r => [r.id, r])));

    const userEmails = await buildUserEmailLookup([
      ...deletedSecrets.map(s => s.deletedById),
      ...deletedProjects.map(p => p.deletedById),
      ...binEntries.map(e => e.deletedById),
    ]);

    const allItems: UnifiedRecycleBinItem[] = [];

    for (const s of deletedSecrets) {
      if (!canViewVaultItem(caps, s.projectId, s.environment)) continue;
      allItems.push({
        id: s.id,
        itemKind: 'SECRET',
        entityId: s.id,
        title: originalName(s.name),
        subtitle: s.description || `${s.credentialType} in ${s.environment}${s.folderPath ? ` / ${s.folderPath}` : ''}`,
        projectId: s.projectId,
        projectName: s.project?.name || (s.projectId ? projectNameMap.get(s.projectId)?.name || null : null),
        environment: s.environment,
        folderPath: s.folderPath || '',
        credentialType: s.credentialType,
        version: s.version,
        deletedById: s.deletedById || null,
        deletedByEmail: s.deletedById ? userEmails.get(s.deletedById) || null : null,
        deletedAt: (s.deletedAt || s.updatedAt).toISOString(),
        canRestore: canRestoreVaultItem(caps, s.projectId, s.environment),
        canPurge: canPurgeVaultItem(caps, s.projectId, s.environment),
        details: {
          version: s.version,
          credentialType: s.credentialType,
          environment: s.environment,
          folderPath: s.folderPath || '/',
        },
      });
    }

    for (const p of deletedProjects) {
      const canManageProject = caps.isOwnerOrAdmin || (!caps.isAuditor && caps.permissions.has('manage_projects'));
      const originalSlug = p.slug.replace(/__deleted_\d+$/, '');
      allItems.push({
        id: p.id,
        itemKind: 'PROJECT',
        entityId: p.id,
        title: p.name,
        subtitle:
          p.description ||
          `${p._count.vaultEnvironments} env(s) · ${p._count.vaultFolders} folder(s) · ${p._count.secrets} credential(s)`,
        projectId: p.id,
        projectName: p.name,
        environment: null,
        folderPath: null,
        credentialType: null,
        version: null,
        deletedById: p.deletedById || null,
        deletedByEmail: p.deletedById ? userEmails.get(p.deletedById) || null : null,
        deletedAt: (p.deletedAt || p.updatedAt).toISOString(),
        canRestore: canManageProject,
        canPurge: canManageProject,
        details: {
          slug: originalSlug,
          secretsCount: p._count.secrets,
          environmentsCount: p._count.vaultEnvironments,
          foldersCount: p._count.vaultFolders,
          membersCount: p._count.memberships,
        },
      });
    }

    for (const entry of binEntries) {
      const kind = entry.entityType as RecycleBinItemKind;
      const parentProj = entry.projectId ? projectNameMap.get(entry.projectId) : null;
      if (parentProj?.isDeleted) continue;

      if (kind === 'CUSTOM_ROLE') {
        if (!canSeeRoles) continue;
        const canManage = caps.isOwnerOrAdmin || (!caps.isAuditor && caps.permissions.has('manage_roles'));
        const snap = (entry.snapshot || {}) as {
          baseRole?: string;
          color?: string;
          description?: string | null;
          permissions?: string[];
        };
        allItems.push({
          id: entry.id,
          itemKind: 'CUSTOM_ROLE',
          entityId: entry.entityId,
          title: entry.title,
          subtitle: entry.subtitle,
          projectId: null,
          projectName: null,
          environment: null,
          folderPath: null,
          credentialType: null,
          version: null,
          deletedById: entry.deletedById,
          deletedByEmail: entry.deletedByEmail || (entry.deletedById ? userEmails.get(entry.deletedById) || null : null),
          deletedAt: entry.deletedAt.toISOString(),
          canRestore: canManage,
          canPurge: canManage,
          details: {
            ...((entry.metadata as Record<string, unknown>) || {}),
            baseRole: snap.baseRole || 'USER',
            color: snap.color || '#2dd4bf',
            description: snap.description || null,
            permissions: Array.isArray(snap.permissions) ? snap.permissions : [],
          },
        });
        continue;
      }

      if (kind === 'WEBHOOK') {
        if (!canSeeWebhooks) continue;
        const canManage = caps.isOwnerOrAdmin || (!caps.isAuditor && caps.permissions.has('manage_webhooks'));
        const snap = (entry.snapshot || {}) as {
          channelType?: string;
          url?: string;
          events?: string[];
          isActive?: boolean;
        };
        let maskedUrl = 'Configured webhook URL';
        if (snap.url) {
          try {
            const parsedUrl = new URL(snap.url);
            maskedUrl = `${parsedUrl.protocol}//${parsedUrl.host}/***`;
          } catch {
            maskedUrl = 'Configured webhook URL';
          }
        }
        allItems.push({
          id: entry.id,
          itemKind: 'WEBHOOK',
          entityId: entry.entityId,
          title: entry.title,
          subtitle: entry.subtitle,
          projectId: null,
          projectName: null,
          environment: null,
          folderPath: null,
          credentialType: null,
          version: null,
          deletedById: entry.deletedById,
          deletedByEmail: entry.deletedByEmail || (entry.deletedById ? userEmails.get(entry.deletedById) || null : null),
          deletedAt: entry.deletedAt.toISOString(),
          canRestore: canManage,
          canPurge: canManage,
          details: {
            ...((entry.metadata as Record<string, unknown>) || {}),
            channelType: snap.channelType || 'CUSTOM',
            webhookHost: maskedUrl,
            events: Array.isArray(snap.events) ? snap.events : [],
            wasActive: snap.isActive !== false,
          },
        });
        continue;
      }

      if (kind === 'ORG_MEMBER') {
        if (!canSeeUsers) continue;
        const snap = (entry.snapshot || {}) as {
          email?: string;
          displayName?: string | null;
          role?: string;
          customRoleName?: string | null;
          projectMemberships?: Array<{ projectId: string; projectName?: string; role: string }>;
          revokedSharesCount?: number;
        };
        const snapRole = snap.role || 'USER';
        const canManage =
          (caps.isOwnerOrAdmin || (!caps.isAuditor && caps.permissions.has('invite_users'))) &&
          (snapRole !== 'OWNER' || caps.isOwner);
        allItems.push({
          id: entry.id,
          itemKind: 'ORG_MEMBER',
          entityId: entry.entityId,
          title: entry.title,
          subtitle: entry.subtitle,
          projectId: null,
          projectName: null,
          environment: null,
          folderPath: null,
          credentialType: null,
          version: null,
          deletedById: entry.deletedById,
          deletedByEmail: entry.deletedByEmail || (entry.deletedById ? userEmails.get(entry.deletedById) || null : null),
          deletedAt: entry.deletedAt.toISOString(),
          canRestore: canManage,
          canPurge: canManage,
          details: {
            ...((entry.metadata as Record<string, unknown>) || {}),
            email: snap.email || entry.title,
            displayName: snap.displayName || null,
            role: snapRole,
            customRoleName: snap.customRoleName || null,
            projectMemberships: Array.isArray(snap.projectMemberships) ? snap.projectMemberships : [],
            revokedSharesCount: snap.revokedSharesCount ?? 0,
          },
        });
        continue;
      }

      if (kind === 'VAULT_ENVIRONMENT' || kind === 'VAULT_FOLDER') {
        if (!canViewVaultItem(caps, entry.projectId, entry.environment)) continue;
        const snap = (entry.snapshot || {}) as {
          env?: { slug?: string; isProtected?: boolean; description?: string | null };
          folders?: Array<{ path: string }>;
          subfolders?: Array<{ path: string }>;
          mode?: string;
          description?: string | null;
        };
        allItems.push({
          id: entry.id,
          itemKind: kind,
          entityId: entry.entityId,
          title: entry.title,
          subtitle: entry.subtitle,
          projectId: entry.projectId,
          projectName: parentProj?.name || null,
          environment: entry.environment,
          folderPath: entry.folderPath,
          credentialType: null,
          version: null,
          deletedById: entry.deletedById,
          deletedByEmail: entry.deletedByEmail || (entry.deletedById ? userEmails.get(entry.deletedById) || null : null),
          deletedAt: entry.deletedAt.toISOString(),
          canRestore: canRestoreVaultItem(caps, entry.projectId, entry.environment),
          canPurge: canPurgeVaultItem(caps, entry.projectId, entry.environment),
          details: {
            ...((entry.metadata as Record<string, unknown>) || {}),
            relatedSecretsCount: entry.relatedSecretIds.length,
            ...(kind === 'VAULT_ENVIRONMENT'
              ? {
                  slug: snap.env?.slug || entry.environment,
                  isProtected: Boolean(snap.env?.isProtected),
                  description: snap.env?.description || null,
                  folders: (snap.folders || []).map(f => f.path),
                }
              : {
                  mode: snap.mode || 'unlink',
                  description: snap.description || null,
                  subfolders: (snap.subfolders || []).map(s => s.path),
                }),
          },
        });
      }
    }

    allItems.sort((a, b) => new Date(b.deletedAt).getTime() - new Date(a.deletedAt).getTime());

    const counts: RecycleBinCounts = {
      total: allItems.length,
      SECRET: 0,
      PROJECT: 0,
      VAULT_ENVIRONMENT: 0,
      VAULT_FOLDER: 0,
      CUSTOM_ROLE: 0,
      WEBHOOK: 0,
      ORG_MEMBER: 0,
    };
    for (const item of allItems) {
      counts[item.itemKind] += 1;
    }

    let filtered = allItems;
    if (filters?.type && filters.type !== 'ALL') {
      filtered = filtered.filter(i => i.itemKind === filters.type);
    }
    if (filters?.projectId) {
      filtered = filtered.filter(i => i.projectId === filters.projectId);
    }
    if (filters?.search?.trim()) {
      const q = filters.search.trim().toLowerCase();
      filtered = filtered.filter(
        i =>
          i.title.toLowerCase().includes(q) ||
          (i.subtitle || '').toLowerCase().includes(q) ||
          (i.projectName || '').toLowerCase().includes(q) ||
          (i.environment || '').toLowerCase().includes(q) ||
          (i.folderPath || '').toLowerCase().includes(q) ||
          (i.deletedByEmail || '').toLowerCase().includes(q),
      );
    }

    return { items: filtered, counts };
  }

  async restoreItem(
    authCtx: AuthContext,
    tenantId: string,
    itemKind: RecycleBinItemKind,
    id: string,
  ) {
    const caps = await resolveActorCapabilities(authCtx, tenantId);
    if (caps.isAuditor) {
      throw new Error('Forbidden: Auditors have read-only access');
    }

    if (itemKind === 'SECRET') {
      const sec = await prisma.secret.findFirst({
        where: { id, tenantId, isDeleted: true },
        select: { id: true, projectId: true, environment: true },
      });
      if (!sec || !sec.projectId) throw new Error('Deleted item not found');
      if (!canRestoreVaultItem(caps, sec.projectId, sec.environment)) {
        throw new Error('Forbidden: Missing permission to restore this credential');
      }
      const restored = await secretService.restoreDeletedSecret(tenantId, sec.id, sec.projectId);
      await secretService.logAudit(
        tenantId,
        authCtx.actorId,
        'SECRET_RESTORE',
        restored.name,
        {
          secretId: restored.id,
          environment: restored.environment,
          folderPath: restored.folderPath,
          renamedDueToConflict: restored.renamedDueToConflict,
          via: 'RECYCLE_BIN',
        },
        authCtx.actorType,
        'SECRET',
        sec.projectId,
      );
      return { itemKind, restored };
    }

    if (itemKind === 'PROJECT') {
      if (!caps.isOwnerOrAdmin && !caps.permissions.has('manage_projects')) {
        throw new Error('Forbidden: Missing manage_projects permission');
      }
      const proj = await prisma.project.findFirst({
        where: { id, tenantId, isDeleted: true },
      });
      if (!proj) throw new Error('Deleted project not found');

      const baseSlug = proj.slug.replace(/__deleted_\d+$/, '');
      const slugConflict = await prisma.project.findFirst({
        where: { tenantId, slug: baseSlug, id: { not: proj.id } },
        select: { id: true },
      });
      const restoredSlug = slugConflict ? `${baseSlug}-restored-${randomBytes(2).toString('hex')}` : baseSlug;

      const restored = await prisma.project.update({
        where: { id: proj.id },
        data: {
          slug: restoredSlug,
          isDeleted: false,
          deletedAt: null,
          deletedById: null,
        },
      });

      await safeLogAuditEvent({
        tenantId,
        projectId: restored.id,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'PROJECT_RESTORE',
        resourceType: 'PROJECT',
        resourceId: restored.id,
        metadata: { name: restored.name, slug: restored.slug, renamedDueToConflict: Boolean(slugConflict) },
      });
      return { itemKind, restored };
    }

    const entry = await prisma.recycleBinEntry.findFirst({
      where: { id, tenantId, entityType: itemKind },
    });
    if (!entry) throw new Error('Deleted item not found');

    if (itemKind === 'CUSTOM_ROLE') {
      if (!caps.isOwnerOrAdmin && !caps.permissions.has('manage_roles')) {
        throw new Error('Forbidden: Missing manage_roles permission');
      }
      const snap = (entry.snapshot || {}) as {
        name?: string;
        slug?: string;
        description?: string | null;
        baseRole?: string;
        color?: string;
        permissions?: string[];
      };
      const restoredPermissions = Array.isArray(snap.permissions) ? snap.permissions : ['read_secrets'];
      const decision = canEditRole(await loadMemberAuthority(authCtx.actorId, tenantId), {
        baseRole: snap.baseRole || 'USER',
        permissions: restoredPermissions,
      });
      if (!decision.allowed) throw new Error(`Forbidden: ${decision.reason}`);

      const baseName = snap.name || entry.title;
      const baseSlug =
        snap.slug ||
        (baseName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-+|-+$/g, '')
          .slice(0, 48) ||
          'role');
      const existingRole = await prisma.customRole.findFirst({
        where: { tenantId, OR: [{ name: baseName }, { slug: baseSlug }] },
        select: { id: true },
      });
      const suffix = randomBytes(2).toString('hex');
      const finalName = existingRole ? `${baseName} (Restored ${suffix})` : baseName;
      const finalSlug = existingRole ? `${baseSlug}-${suffix}` : baseSlug;

      const restored = await prisma.$transaction(async tx => {
        const created = await tx.customRole.create({
          data: {
            tenantId,
            name: finalName,
            slug: finalSlug,
            description: snap.description || null,
            baseRole: (snap.baseRole as any) || 'USER',
            color: snap.color || '#2dd4bf',
            permissions: restoredPermissions,
          },
        });
        await tx.recycleBinEntry.delete({ where: { id: entry.id } });
        return created;
      });

      await safeLogAuditEvent({
        tenantId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'ROLE_RESTORE',
        resourceType: 'CUSTOM_ROLE',
        resourceId: restored.id,
        metadata: { name: restored.name, via: 'RECYCLE_BIN' },
      });
      return { itemKind, restored };
    }

    if (itemKind === 'WEBHOOK') {
      if (!caps.isOwnerOrAdmin && !caps.permissions.has('manage_webhooks')) {
        throw new Error('Forbidden: Missing manage_webhooks permission');
      }
      const snap = (entry.snapshot || {}) as {
        name?: string;
        channelType?: string;
        url?: string;
        signingSecret?: string;
        events?: string[];
        isActive?: boolean;
      };
      if (!snap.url) throw new Error('Webhook snapshot is corrupted');

      const restored = await prisma.$transaction(async tx => {
        const created = await tx.webhookEndpoint.create({
          data: {
            // The signing secret is encrypted for this id
            id: entry.entityId,
            tenantId,
            name: snap.name || entry.title,
            channelType: snap.channelType || 'CUSTOM',
            url: snap.url!,
            signingSecret: snap.signingSecret || randomBytes(24).toString('hex'),
            events: Array.isArray(snap.events) && snap.events.length > 0 ? snap.events : ['*'],
            isActive: snap.isActive !== false,
          },
        });
        await tx.recycleBinEntry.delete({ where: { id: entry.id } });
        return created;
      });

      await safeLogAuditEvent({
        tenantId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'WEBHOOK_RESTORE',
        resourceType: 'WEBHOOK',
        resourceId: restored.id,
        metadata: { name: restored.name, channelType: restored.channelType, via: 'RECYCLE_BIN' },
      });
      return { itemKind, restored };
    }

    if (itemKind === 'VAULT_ENVIRONMENT') {
      if (!entry.projectId || !canRestoreVaultItem(caps, entry.projectId, entry.environment)) {
        throw new Error('Forbidden: Missing permission to restore this environment');
      }
      const project = await prisma.project.findFirst({
        where: { id: entry.projectId, tenantId, isDeleted: false },
        select: { id: true },
      });
      if (!project) throw new Error('Parent project is deleted or missing — restore the project first');

      const snap = (entry.snapshot || {}) as {
        env?: {
          name?: string;
          slug?: string;
          description?: string | null;
          icon?: string;
          color?: string;
          isProtected?: boolean;
          metadata?: unknown;
          sortOrder?: number;
        };
        folders?: Array<{ path: string; description?: string | null; metadata?: unknown }>;
      };

      const rawSlug = (snap.env?.slug || entry.environment || 'restored').toLowerCase();
      const conflictEnv = await prisma.vaultEnvironment.findUnique({
        where: { projectId_slug: { projectId: project.id, slug: rawSlug } },
        select: { id: true },
      });
      const finalSlug = conflictEnv ? `${rawSlug}-restored-${randomBytes(2).toString('hex')}` : rawSlug;
      const finalName = conflictEnv ? `${snap.env?.name || entry.title} (Restored)` : (snap.env?.name || entry.title);

      const restoredEnv = await prisma.$transaction(async tx => {
        const createdEnv = await tx.vaultEnvironment.create({
          data: {
            tenantId,
            projectId: project.id,
            name: finalName,
            slug: finalSlug,
            description: snap.env?.description || null,
            icon: snap.env?.icon || '🌿',
            color: snap.env?.color || '#2dd4bf',
            isProtected: Boolean(snap.env?.isProtected),
            metadata: snap.env?.metadata ? (snap.env.metadata as any) : undefined,
            sortOrder: snap.env?.sortOrder ?? 90,
          },
        });

        await tx.vaultFolder.createMany({
          data: (snap.folders || []).map(folder => ({
            tenantId,
            projectId: project.id,
            envSlug: finalSlug,
            vaultEnvId: createdEnv.id,
            path: folder.path,
            description: folder.description || null,
            metadata: folder.metadata ? (folder.metadata as Prisma.InputJsonValue) : undefined,
          })),
          skipDuplicates: true,
        });
        await restoreFromRecycleBin(tx, { tenantId, projectId: project.id, environment: finalSlug }, entry.relatedSecretIds);

        const envs = await tx.vaultEnvironment.findMany({
          where: { projectId: project.id },
          orderBy: [{ sortOrder: 'asc' }, { createdAt: 'asc' }],
          select: { slug: true },
        });
        await tx.project.update({
          where: { id: project.id },
          data: { environmentDefaults: envs.map(e => e.slug) },
        });

        await tx.recycleBinEntry.delete({ where: { id: entry.id } });
        return createdEnv;
      }, LONG_TRANSACTION);

      await safeLogAuditEvent({
        tenantId,
        projectId: project.id,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'ENV_RESTORE',
        resourceType: 'VAULT_ENVIRONMENT',
        resourceId: restoredEnv.id,
        metadata: { slug: restoredEnv.slug, name: restoredEnv.name, via: 'RECYCLE_BIN' },
      });
      return { itemKind, restored: restoredEnv };
    }

    if (itemKind === 'VAULT_FOLDER') {
      if (!entry.projectId || !canRestoreVaultItem(caps, entry.projectId, entry.environment)) {
        throw new Error('Forbidden: Missing permission to restore this folder');
      }
      const project = await prisma.project.findFirst({
        where: { id: entry.projectId, tenantId, isDeleted: false },
        select: { id: true },
      });
      if (!project) throw new Error('Parent project is deleted or missing — restore the project first');

      const snap = (entry.snapshot || {}) as {
        envSlug?: string;
        path?: string;
        description?: string | null;
        metadata?: unknown;
        mode?: 'unlink' | 'purge';
        subfolders?: Array<{ path: string; description?: string | null; metadata?: unknown }>;
        affectedSecrets?: Array<{ id: string; folderPath: string }>;
      };

      const envSlug = (snap.envSlug || entry.environment || 'development').toLowerCase();
      const targetPath = snap.path || entry.folderPath || entry.title;

      await prisma.$transaction(async tx => {
        const envRow = await tx.vaultEnvironment.upsert({
          where: { projectId_slug: { projectId: project.id, slug: envSlug } },
          create: {
            tenantId,
            projectId: project.id,
            name: envSlug,
            slug: envSlug,
          },
          update: {},
        });

        const folders: Array<{ path: string; description?: string | null; metadata?: unknown }> = [
          ...parentFolders(targetPath).map(path => ({ path })),
          { path: targetPath, description: snap.description, metadata: snap.metadata },
          ...(snap.subfolders || []),
        ];
        await tx.vaultFolder.createMany({
          data: folders.map(folder => ({
            tenantId,
            projectId: project.id,
            envSlug,
            vaultEnvId: envRow.id,
            path: folder.path,
            description: folder.description || null,
            metadata: folder.metadata ? (folder.metadata as Prisma.InputJsonValue) : undefined,
          })),
          skipDuplicates: true,
        });

        if (entry.relatedSecretIds.length > 0) {
          await restoreFromRecycleBin(tx, { tenantId, projectId: project.id }, entry.relatedSecretIds);
        } else if (snap.mode === 'unlink' && Array.isArray(snap.affectedSecrets)) {
          await returnToFolders(tx, { tenantId, projectId: project.id, environment: envSlug }, snap.affectedSecrets);
        }

        await tx.recycleBinEntry.delete({ where: { id: entry.id } });
      }, LONG_TRANSACTION);

      await safeLogAuditEvent({
        tenantId,
        projectId: project.id,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'FOLDER_RESTORE',
        resourceType: 'VAULT_FOLDER',
        resourceId: entry.entityId,
        metadata: { envSlug, path: targetPath, via: 'RECYCLE_BIN' },
      });
      return { itemKind, restored: { envSlug, path: targetPath } };
    }

    if (itemKind === 'ORG_MEMBER') {
      if (!caps.isOwnerOrAdmin && !caps.permissions.has('invite_users')) {
        throw new Error('Forbidden: Missing invite_users permission');
      }
      const snap = (entry.snapshot || {}) as {
        userId?: string;
        email?: string;
        role?: string;
        customRoleId?: string | null;
        grantedPermissions?: string[];
        revokedPermissions?: string[];
        projectMemberships?: Array<{ projectId: string; role: string; allowedEnvironments?: string[] }>;
      };
      const targetRole = snap.role || 'USER';
      if (targetRole === 'OWNER' && !caps.isOwner) {
        throw new Error('Forbidden: Only an organization OWNER can restore an OWNER');
      }

      const targetUserId = snap.userId || entry.entityId;
      // Only the same account: a newer one with this address may belong to somebody else
      const targetUser = await prisma.user.findUnique({ where: { id: targetUserId }, select: { id: true, email: true } });
      if (!targetUser) {
        throw new Error('User account no longer exists in platform');
      }

      if (await loadMemberAuthority(targetUser.id, tenantId)) {
        throw new Error('This person is already a member of the organization again');
      }

      // A custom role that was deleted meanwhile is replaced by the least privileged one, not by the
      // built-in role underneath it.
      const resolvedPrimary = await resolveRoleGrant(tenantId, {
        role: targetRole,
        customRoleId: snap.customRoleId,
        grantedPermissions: snap.grantedPermissions,
        revokedPermissions: snap.revokedPermissions,
      });
      const grant = resolvedPrimary || (await resolveRoleGrant(tenantId, { role: 'USER' }));
      const decision = grant && canGrantAccess(await loadMemberAuthority(authCtx.actorId, tenantId), grant);
      if (!grant || !decision?.allowed) {
        throw new Error(`Forbidden: ${decision && !decision.allowed ? decision.reason : 'Role is not available'}`);
      }

      const validProjIds = new Set<string>();
      if (Array.isArray(snap.projectMemberships) && snap.projectMemberships.length > 0) {
        const existingProjects = await prisma.project.findMany({
          where: {
            tenantId,
            isDeleted: false,
            id: { in: snap.projectMemberships.map(pm => pm.projectId) },
          },
          select: { id: true },
        });
        for (const ep of existingProjects) validProjIds.add(ep.id);
      }
      for (const pm of snap.projectMemberships || []) {
        if (!validProjIds.has(pm.projectId)) continue;
        const role = pm.role === 'ADMIN' || pm.role === 'EDITOR' ? pm.role : 'VIEWER';
        const projectGrant = await assertCanGrantProjectRole(authCtx, pm.projectId, role);
        if (!projectGrant.allowed) throw new Error(projectGrant.error);
      }

      let restoredProjectsCount = 0;
      await prisma.$transaction(async tx => {
        await tx.userTenant.create({
          data: {
            userId: targetUser.id,
            tenantId,
            role: grant.role,
            customRoleId: grant.customRoleId,
            grantedPermissions: grant.grantedPermissions,
            revokedPermissions: grant.revokedPermissions,
          },
        });

        for (const pm of snap.projectMemberships || []) {
          if (!validProjIds.has(pm.projectId)) continue;
          await tx.projectMember.upsert({
            where: { userId_projectId: { userId: targetUser.id, projectId: pm.projectId } },
            create: {
              userId: targetUser.id,
              projectId: pm.projectId,
              role: (pm.role as any) || 'VIEWER',
            },
            update: {
              role: (pm.role as any) || 'VIEWER',
              jitExpiresAt: null,
            },
          });
          restoredProjectsCount += 1;
        }

        await tx.recycleBinEntry.delete({ where: { id: entry.id } });
      });

      await safeLogAuditEvent({
        tenantId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'MEMBER_RESTORE',
        resourceType: 'ORGANIZATION_MEMBER',
        resourceId: targetUser.id,
        metadata: {
          email: targetUser.email,
          restoredRole: grant.customRoleName || grant.role,
          restoredProjectsCount,
          sharesKeptRevoked: true,
          via: 'RECYCLE_BIN',
        },
      });
      return { itemKind, restored: { userId: targetUser.id, email: targetUser.email, restoredProjectsCount } };
    }

    throw new Error('Unsupported item kind');
  }

  async purgeItem(
    authCtx: AuthContext,
    tenantId: string,
    itemKind: RecycleBinItemKind,
    id: string,
  ) {
    const caps = await resolveActorCapabilities(authCtx, tenantId);
    if (caps.isAuditor) {
      throw new Error('Forbidden: Auditors have read-only access');
    }

    if (itemKind === 'SECRET') {
      const sec = await prisma.secret.findFirst({
        where: { id, tenantId, isDeleted: true },
        select: { id: true, projectId: true, environment: true },
      });
      if (!sec || !sec.projectId) throw new Error('Deleted item not found');
      if (!canPurgeVaultItem(caps, sec.projectId, sec.environment)) {
        throw new Error('Forbidden: Missing permission to permanently delete this credential');
      }
      const purged = await secretService.purgeDeletedSecret(tenantId, sec.id, sec.projectId);
      await secretService.logAudit(
        tenantId,
        authCtx.actorId,
        'SECRET_PURGE',
        purged.originalName,
        {
          secretId: purged.id,
          environment: purged.environment,
          folderPath: purged.folderPath,
          via: 'RECYCLE_BIN',
        },
        authCtx.actorType,
        'SECRET',
        sec.projectId,
      );
      return { success: true, itemKind, purged };
    }

    if (itemKind === 'PROJECT') {
      if (!caps.isOwnerOrAdmin && !caps.permissions.has('manage_projects')) {
        throw new Error('Forbidden: Missing manage_projects permission');
      }
      const proj = await prisma.project.findFirst({
        where: { id, tenantId, isDeleted: true },
        select: { id: true, name: true },
      });
      if (!proj) throw new Error('Deleted project not found');

      await prisma.$transaction(async tx => {
        await tx.recycleBinEntry.deleteMany({ where: { tenantId, projectId: proj.id } });
        await tx.project.delete({ where: { id: proj.id } });
      }, LONG_TRANSACTION);

      await safeLogAuditEvent({
        tenantId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'PROJECT_PURGE',
        resourceType: 'PROJECT',
        resourceId: proj.id,
        metadata: { name: proj.name, via: 'RECYCLE_BIN' },
      });
      return { success: true, itemKind, purged: { id: proj.id, name: proj.name } };
    }

    const entry = await prisma.recycleBinEntry.findFirst({
      where: { id, tenantId, entityType: itemKind },
    });
    if (!entry) throw new Error('Deleted item not found');

    if (itemKind === 'CUSTOM_ROLE') {
      if (!caps.isOwnerOrAdmin && !caps.permissions.has('manage_roles')) {
        throw new Error('Forbidden: Missing manage_roles permission');
      }
      await prisma.recycleBinEntry.delete({ where: { id: entry.id } });
      await safeLogAuditEvent({
        tenantId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'ROLE_PURGE',
        resourceType: 'CUSTOM_ROLE',
        resourceId: entry.entityId,
        metadata: { name: entry.title, via: 'RECYCLE_BIN' },
      });
      return { success: true, itemKind, purged: { id: entry.id, title: entry.title } };
    }

    if (itemKind === 'WEBHOOK') {
      if (!caps.isOwnerOrAdmin && !caps.permissions.has('manage_webhooks')) {
        throw new Error('Forbidden: Missing manage_webhooks permission');
      }
      await prisma.recycleBinEntry.delete({ where: { id: entry.id } });
      await safeLogAuditEvent({
        tenantId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'WEBHOOK_PURGE',
        resourceType: 'WEBHOOK',
        resourceId: entry.entityId,
        metadata: { name: entry.title, via: 'RECYCLE_BIN' },
      });
      return { success: true, itemKind, purged: { id: entry.id, title: entry.title } };
    }

    if (itemKind === 'VAULT_ENVIRONMENT' || itemKind === 'VAULT_FOLDER') {
      if (!entry.projectId || !canPurgeVaultItem(caps, entry.projectId, entry.environment)) {
        throw new Error('Forbidden: Missing permission to permanently delete this item');
      }
      await prisma.$transaction(async tx => {
        await purgeFromRecycleBin(tx, tenantId, entry.relatedSecretIds);
        await tx.recycleBinEntry.delete({ where: { id: entry.id } });
      }, LONG_TRANSACTION);

      await safeLogAuditEvent({
        tenantId,
        projectId: entry.projectId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: itemKind === 'VAULT_ENVIRONMENT' ? 'ENV_PURGE' : 'FOLDER_PURGE',
        resourceType: itemKind,
        resourceId: entry.entityId,
        metadata: {
          title: entry.title,
          environment: entry.environment,
          purgedRelatedSecrets: entry.relatedSecretIds.length,
          via: 'RECYCLE_BIN',
        },
      });
      return { success: true, itemKind, purged: { id: entry.id, title: entry.title } };
    }

    if (itemKind === 'ORG_MEMBER') {
      if (!caps.isOwnerOrAdmin && !caps.permissions.has('invite_users')) {
        throw new Error('Forbidden: Missing invite_users permission');
      }
      const snap = (entry.snapshot || {}) as {
        userId?: string;
        email?: string;
        role?: string;
        customRoleId?: string | null;
      };
      if ((snap.role || 'USER') === 'OWNER' && !caps.isOwner) {
        throw new Error('Forbidden: Only an organization OWNER can permanently delete an OWNER');
      }
      const former =
        (await resolveRoleGrant(tenantId, { role: snap.role, customRoleId: snap.customRoleId })) ||
        (await resolveRoleGrant(tenantId, { role: snap.role }));
      const manage = former && canManageMember(await loadMemberAuthority(authCtx.actorId, tenantId), former);
      if (!manage?.allowed) throw new Error(`Forbidden: ${manage ? manage.reason : 'Role is not available'}`);

      const targetUserId = snap.userId || entry.entityId;
      let userAccountPurged = false;

      await prisma.$transaction(async tx => {
        await tx.recycleBinEntry.delete({ where: { id: entry.id } });
        if (targetUserId && targetUserId !== authCtx.actorId) {
          const [otherMemberships, otherPendingEntries] = await Promise.all([
            tx.userTenant.count({ where: { userId: targetUserId } }),
            tx.recycleBinEntry.count({
              where: { entityType: 'ORG_MEMBER', entityId: targetUserId },
            }),
          ]);
          if (otherMemberships === 0 && otherPendingEntries === 0) {
            const purged = await tx.user.deleteMany({ where: { id: targetUserId, isPlatformAdmin: false } });
            userAccountPurged = purged.count > 0;
          }
        }
      });

      await safeLogAuditEvent({
        tenantId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'MEMBER_PURGE',
        resourceType: 'ORGANIZATION_MEMBER',
        resourceId: targetUserId,
        metadata: {
          email: snap.email || entry.title,
          userAccountPurged,
          via: 'RECYCLE_BIN',
        },
      });
      return { success: true, itemKind, purged: { id: entry.id, title: entry.title, userAccountPurged } };
    }

    throw new Error('Unsupported item kind');
  }

  async emptyRecycleBin(
    authCtx: AuthContext,
    tenantId: string,
    itemKind?: RecycleBinItemKind | 'ALL',
  ) {
    const caps = await resolveActorCapabilities(authCtx, tenantId);
    if (caps.isAuditor) {
      throw new Error('Forbidden: Auditors have read-only access');
    }

    const kindFilter = itemKind && itemKind !== 'ALL' ? itemKind : undefined;
    const { items } = await this.listItems(authCtx, tenantId, {
      type: kindFilter || 'ALL',
    });
    const purgeable = items.filter(i => i.canPurge);
    if (items.length > 0 && purgeable.length === 0) {
      throw new Error('Forbidden: Missing permission to permanently empty these Recycle Bin items');
    }

    // First, because they can also belong to the folders and environments that follow
    const secrets = purgeable.filter(item => item.itemKind === 'SECRET').map(({ title, ...item }) => ({ ...item, name: title }));
    await purgeFromRecycleBin(prisma, tenantId, secrets.map(({ id }) => id));
    await this.logSecrets(authCtx, tenantId, 'SECRET_PURGE', secrets);
    let purgedProjects = 0;
    let purgedEntries = 0;

    for (const item of purgeable) {
      if (item.itemKind === 'SECRET') continue;
      try {
        await this.purgeItem(authCtx, tenantId, item.itemKind, item.id);
      } catch (err) {
        // Former members above the caller's own access stay; the rest is still emptied
        if (err instanceof Error && err.message.startsWith('Forbidden')) continue;
        throw err;
      }
      if (item.itemKind === 'PROJECT') purgedProjects += 1;
      else purgedEntries += 1;
    }

    await safeLogAuditEvent({
      tenantId,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'RECYCLE_BIN_EMPTY',
      resourceType: 'RECYCLE_BIN',
      resourceId: tenantId,
      metadata: {
        filter: kindFilter || 'ALL',
        purgedSecrets: secrets.length,
        purgedProjects,
        purgedEntries,
      },
    });

    return {
      success: true,
      purgedSecrets: secrets.length,
      purgedProjects,
      purgedEntries,
      totalPurged: secrets.length + purgedProjects + purgedEntries,
    };
  }

  private async logSecrets(
    { actorId, actorType }: AuthContext,
    tenantId: string,
    action: 'SECRET_RESTORE' | 'SECRET_PURGE',
    secrets: Array<{
      id: string;
      name: string;
      projectId: string | null;
      environment: string | null;
      folderPath: string | null;
      renamedDueToConflict?: boolean;
    }>,
  ): Promise<void> {
    await logAuditEvents(
      secrets.map(({ id, name, projectId, environment, folderPath, renamedDueToConflict }, index) => ({
        tenantId,
        projectId,
        actorId,
        actorType,
        action,
        resourceType: 'SECRET',
        resourceId: name,
        metadata: { secretId: id, environment, folderPath, renamedDueToConflict, via: 'RECYCLE_BIN' },
        silent: index >= MAX_ALERTS,
      })),
    );
  }

  /**
   * Credentials can be thousands, so those of a project are handled together, everything else one
   * by one. Whatever fails is reported and does not stop the rest.
   */
  private async forEachTarget(
    authCtx: AuthContext,
    tenantId: string,
    targets: RecycleBinTarget[],
    { canHandle, handleSecrets, handleItem, action }: {
      canHandle: typeof canRestoreVaultItem;
      handleSecrets: (projectId: string, secrets: DeletedSecret[]) => Promise<void>;
      handleItem: (target: RecycleBinTarget) => Promise<unknown>;
      action: 'restore' | 'permanently delete';
    },
  ) {
    const failed: Array<RecycleBinTarget & { error: string }> = [];
    const attempt = async (affected: RecycleBinTarget[], run: () => Promise<unknown>) => {
      try {
        await run();
      } catch (err) {
        const message = `Could not ${action} this item`;
        const error = messageForCaller(err, message) ?? message;
        failed.push(...affected.map(({ itemKind, id }) => ({ itemKind, id, error })));
      }
    };

    const secretTargets = targets.filter(target => target.itemKind === 'SECRET');
    if (secretTargets.length > 0) {
      const caps = await resolveActorCapabilities(authCtx, tenantId);
      const rows = await prisma.secret.findMany({
        where: { id: { in: secretTargets.map(({ id }) => id) }, tenantId, isDeleted: true },
        select: { ...LOCATION_COLUMNS, projectId: true },
      });
      const found = new Map(rows.map(row => [row.id, row]));
      const byProject = new Map<string, DeletedSecret[]>();
      for (const target of secretTargets) {
        const row = found.get(target.id);
        if (!row?.projectId) {
          failed.push({ ...target, error: 'Deleted item not found' });
          continue;
        }
        const group = byProject.get(row.projectId) ?? [];
        group.push(row);
        byProject.set(row.projectId, group);
      }
      for (const [projectId, secrets] of byProject) {
        await attempt(secrets.map(({ id }) => ({ itemKind: 'SECRET', id })), async () => {
          if (!secrets.every(s => canHandle(caps, projectId, s.environment))) {
            throw new Error(`Forbidden: Missing permission to ${action} this credential`);
          }
          await handleSecrets(projectId, secrets);
        });
      }
    }
    for (const target of targets) {
      if (target.itemKind !== 'SECRET') await attempt([target], () => handleItem(target));
    }
    return failed;
  }

  async bulkRestoreItems(authCtx: AuthContext, tenantId: string, targets: RecycleBinTarget[]) {
    const failed = await this.forEachTarget(authCtx, tenantId, targets, {
      action: 'restore',
      canHandle: canRestoreVaultItem,
      handleItem: ({ itemKind, id }) => this.restoreItem(authCtx, tenantId, itemKind, id),
      handleSecrets: async (projectId, secrets) => {
        const restored = await secretService.restoreDeletedSecrets(tenantId, projectId, secrets.map(({ id }) => id));
        await this.logSecrets(authCtx, tenantId, 'SECRET_RESTORE', restored.map(secret => ({ ...secret, projectId })));
      },
    });
    const restoredCount = targets.length - failed.length;

    if (restoredCount > 0) {
      await safeLogAuditEvent({
        tenantId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'RECYCLE_BIN_BULK_RESTORE',
        resourceType: 'RECYCLE_BIN',
        resourceId: tenantId,
        metadata: {
          requestedCount: targets.length,
          restoredCount,
          failedCount: failed.length,
        },
      });
    }

    return {
      success: restoredCount > 0 || failed.length === 0,
      restoredCount,
      failed,
    };
  }

  async bulkPurgeItems(authCtx: AuthContext, tenantId: string, targets: RecycleBinTarget[]) {
    const failed = await this.forEachTarget(authCtx, tenantId, targets, {
      action: 'permanently delete',
      canHandle: canPurgeVaultItem,
      handleItem: ({ itemKind, id }) => this.purgeItem(authCtx, tenantId, itemKind, id),
      handleSecrets: async (_projectId, secrets) => {
        await purgeFromRecycleBin(prisma, tenantId, secrets.map(({ id }) => id));
        await this.logSecrets(authCtx, tenantId, 'SECRET_PURGE', secrets.map(secret => ({ ...secret, name: originalName(secret.name) })));
      },
    });
    const purgedCount = targets.length - failed.length;

    if (purgedCount > 0) {
      await safeLogAuditEvent({
        tenantId,
        actorId: authCtx.actorId,
        actorType: 'USER',
        action: 'RECYCLE_BIN_BULK_PURGE',
        resourceType: 'RECYCLE_BIN',
        resourceId: tenantId,
        metadata: {
          requestedCount: targets.length,
          purgedCount,
          failedCount: failed.length,
        },
      });
    }

    return {
      success: purgedCount > 0 || failed.length === 0,
      purgedCount,
      failed,
    };
  }
}

export const recycleBinService = new RecycleBinService();
