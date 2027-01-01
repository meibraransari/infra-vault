/**
 * Vault Structure Service — Persistent PostgreSQL management for Project
 * Environments (dev, preview, prod, custom) and Folders (server-9/db, etc.)
 * including metadata, atomic rename cascades, and safe delete.
 */

import { randomBytes } from 'crypto';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { safeLogAuditEvent } from './audit.service';
import { LOCATION_COLUMNS, LONG_TRANSACTION, moveFolderContent, moveToRecycleBin, relocate } from './credential-moves';
import { belowFolder, inFolderTree, parentFolders } from '../utils/folder-path';

const DEFAULT_ENV_SLUGS = ['development', 'quality', 'staging', 'production'];

/** Maps, because an environment can also be called "constructor", which every plain object has. */
const DEFAULT_ENV_DISPLAY_NAMES = new Map([
  ['development', 'Development'],
  ['quality', 'Quality'],
  ['staging', 'Staging'],
  ['production', 'Production'],
]);

const DEFAULT_ENV_ICONS = new Map([
  ['development', '🛠️'],
  ['dev', '🛠️'],
  ['quality', '🧪'],
  ['qa', '🧪'],
  ['staging', '🚀'],
  ['preview', '🚀'],
  ['production', '🛡️'],
  ['prod', '🛡️'],
  ['sandbox', '💻'],
  ['local', '💻'],
]);

const DEFAULT_ENV_COLORS = new Map([
  ['development', '#38bdf8'],
  ['dev', '#38bdf8'],
  ['quality', '#a78bfa'],
  ['qa', '#a78bfa'],
  ['staging', '#f59e0b'],
  ['preview', '#f59e0b'],
  ['production', '#10b981'],
  ['prod', '#10b981'],
]);

const isProtectedByDefault = (slug: string): boolean => slug === 'production' || slug === 'prod';

const newEnvironmentRow = (tenantId: string, projectId: string, slug: string, sortOrder: number) => ({
  tenantId,
  projectId,
  name: DEFAULT_ENV_DISPLAY_NAMES.get(slug) || slug,
  slug,
  icon: DEFAULT_ENV_ICONS.get(slug) || '🌿',
  color: DEFAULT_ENV_COLORS.get(slug) || '#2dd4bf',
  isProtected: isProtectedByDefault(slug),
  sortOrder,
});

const toEnvSlug = (raw: string): string =>
  raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, '-')
    .replace(/^-+|-+$/g, '');

/**
 * Members, passports and workloads can be limited to environments by name. The limit follows a rename.
 * Otherwise they would be locked out, and could open whatever gets the old name next.
 */
async function renameInLimits(tx: Prisma.TransactionClient, projectId: string, from: string, to: string) {
  const rename = (name: string) => (name.trim().toLowerCase() === from ? to : name);
  const renameScope = (scope: string) => {
    const [name, ...action] = scope.split(':');
    return [rename(name), ...action].join(':');
  };
  const changes = (before: string[], renameOne: (entry: string) => string): string[] | null => {
    const after = [...new Set(before.map(renameOne))];
    return after.join() === before.join() ? null : after;
  };

  const [members, passports, workloads] = await Promise.all([
    tx.projectMember.findMany({
      where: { projectId, allowedEnvironments: { isEmpty: false } },
      select: { id: true, allowedEnvironments: true },
    }),
    tx.machineIdentity.findMany({ where: { projectId, isActive: true }, select: { id: true, scopes: true } }),
    tx.federatedCredentialPolicy.findMany({ where: { projectId }, select: { id: true, scopes: true } }),
  ]);
  const followed = { members: 0, passports: 0, workloads: 0 };
  for (const { id, allowedEnvironments: before } of members) {
    const allowedEnvironments = changes(before, rename);
    if (!allowedEnvironments) continue;
    await tx.projectMember.update({ where: { id }, data: { allowedEnvironments } });
    followed.members += 1;
  }
  for (const { id, scopes: before } of passports) {
    const scopes = changes(before, renameScope);
    if (!scopes) continue;
    await tx.machineIdentity.update({ where: { id }, data: { scopes } });
    followed.passports += 1;
  }
  for (const { id, scopes: before } of workloads) {
    const scopes = changes(before, renameScope);
    if (!scopes) continue;
    await tx.federatedCredentialPolicy.update({ where: { id }, data: { scopes } });
    followed.workloads += 1;
  }
  return followed;
}

/** The content of a folder cannot move to the folder above, because a name would exist there twice. */
export class NameConflictError extends Error {
  constructor(names: string[]) {
    const different = [...new Set(names)];
    const listed = different.slice(0, 5).map(name => `"${name}"`).join(', ');
    super(
      `The folder above can hold each name only once, but ${listed}${different.length > 5 ? ' and more' : ''} would be there twice. ` +
        'Rename or move these credentials first, or delete the folder with its content.',
    );
  }
}

export class VaultStructureService {
  /** Whoever creates a project becomes its administrator. */
  async createProject(
    db: Prisma.TransactionClient,
    tenantId: string,
    actorId: string,
    input: {
      name: string;
      description?: string;
      environmentDefaults?: string[];
      metadata?: Record<string, unknown>;
    },
  ) {
    const readableSlug = input.name
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48);
    return db.project.create({
      data: {
        name: input.name,
        slug: `${readableSlug || 'project'}-${randomBytes(2).toString('hex')}`,
        description: input.description,
        environmentDefaults: input.environmentDefaults || DEFAULT_ENV_SLUGS,
        metadata: input.metadata as Prisma.InputJsonObject | undefined,
        tenantId,
        memberships: { create: { userId: actorId, role: 'ADMIN' } },
      },
    });
  }

  /**
   * Ensure project.environmentDefaults and any implicit environments/folders
   * from existing secrets exist in VaultEnvironment and VaultFolder tables.
   */
  async syncProjectStructure(tenantId: string, projectId: string): Promise<void> {
    const project = await prisma.project.findFirst({
      where: { id: projectId, tenantId, isDeleted: false },
      select: { environmentDefaults: true },
    });
    if (!project) return;

    const existingEnvs = await prisma.vaultEnvironment.findMany({
      where: { projectId, tenantId },
      select: { id: true, slug: true },
    });
    const envBySlug = new Map(existingEnvs.map(e => [e.slug, e.id]));

    const secrets = await prisma.secret.findMany({
      where: { projectId, tenantId, isDeleted: false },
      select: { environment: true, folderPath: true },
    });

    const targetEnvs: string[] = [];
    const seen = new Set<string>();
    const addUnique = (slug: string) => {
      const clean = slug.trim().toLowerCase();
      if (!clean || seen.has(clean)) return;
      seen.add(clean);
      targetEnvs.push(clean);
    };

    if (existingEnvs.length === 0) {
      for (const def of project.environmentDefaults || DEFAULT_ENV_SLUGS) {
        addUnique(def);
      }
    }
    for (const s of secrets) {
      addUnique(s.environment);
    }

    let orderIdx = existingEnvs.length * 10;
    const missingEnvRows: Array<ReturnType<typeof newEnvironmentRow>> = [];
    for (const slug of targetEnvs) {
      if (!envBySlug.has(slug)) {
        missingEnvRows.push(newEnvironmentRow(tenantId, projectId, slug, orderIdx));
        orderIdx += 10;
      }
    }

    if (missingEnvRows.length > 0) {
      await prisma.vaultEnvironment.createMany({
        data: missingEnvRows,
        skipDuplicates: true,
      });
      const syncedEnvs = await prisma.vaultEnvironment.findMany({
        where: { projectId, tenantId },
        select: { id: true, slug: true },
      });
      for (const e of syncedEnvs) {
        envBySlug.set(e.slug, e.id);
      }
    }

    // Sync any implicit folders (plus their ancestor folders) from Secret rows
    const folderRows: Array<{
      tenantId: string;
      projectId: string;
      envSlug: string;
      vaultEnvId: string | null;
      path: string;
    }> = [];
    const folderSeen = new Set<string>();
    for (const s of secrets) {
      const p = (s.folderPath || '').trim();
      if (!p) continue;
      const env = s.environment.trim().toLowerCase();
      for (const candidate of [...parentFolders(p), p]) {
        const key = `${env}::${candidate}`;
        if (folderSeen.has(key)) continue;
        folderSeen.add(key);
        folderRows.push({
          tenantId,
          projectId,
          envSlug: env,
          vaultEnvId: envBySlug.get(env) || null,
          path: candidate,
        });
      }
    }
    if (folderRows.length > 0) {
      await prisma.vaultFolder.createMany({
        data: folderRows,
        skipDuplicates: true,
      });
    }
  }

  /**
   * The environments each project has, with whether they are protected. Includes the ones that
   * syncProjectStructure() would add, without writing anything.
   */
  async describeEnvironments(tenantId: string, projectIds: string[]): Promise<Map<string, Map<string, boolean>>> {
    const [projects, rows, used] = await Promise.all([
      prisma.project.findMany({
        where: { tenantId, id: { in: projectIds }, isDeleted: false },
        select: { id: true, environmentDefaults: true },
      }),
      prisma.vaultEnvironment.findMany({
        where: { tenantId, projectId: { in: projectIds } },
        select: { projectId: true, slug: true, isProtected: true },
      }),
      prisma.secret.groupBy({
        by: ['projectId', 'environment'],
        where: { tenantId, projectId: { in: projectIds }, isDeleted: false },
      }),
    ]);

    return new Map(
      projects.map(project => {
        const own = rows.filter(row => row.projectId === project.id);
        const implied = [
          ...(own.length === 0 ? project.environmentDefaults : []),
          ...used.filter(row => row.projectId === project.id).map(row => row.environment),
        ].map(slug => slug.trim().toLowerCase());
        return [
          project.id,
          new Map([
            ...implied.map((slug): [string, boolean] => [slug, isProtectedByDefault(slug)]),
            ...own.map((row): [string, boolean] => [row.slug, row.isProtected]),
          ]),
        ];
      }),
    );
  }

  /**
   * Creates the environments and folders that these places still need, inside the caller's
   * transaction. Call syncProjectStructure() before, or the project would lose its default
   * environments: they are only added as long as it has none. Returns the new environments.
   */
  async ensurePlaces(
    tx: Prisma.TransactionClient,
    tenantId: string,
    projectId: string,
    places: Array<{ environment: string; folderPath: string }>,
  ) {
    const loadEnvironments = () =>
      tx.vaultEnvironment.findMany({
        where: { tenantId, projectId },
        orderBy: { sortOrder: 'asc' },
        select: { id: true, slug: true, sortOrder: true, isProtected: true },
      });

    let environments = await loadEnvironments();
    const known = new Set(environments.map(environment => environment.slug));
    const missing = [...new Set(places.map(place => place.environment))].filter(slug => !known.has(slug));
    if (missing.length > 0) {
      const last = environments[environments.length - 1]?.sortOrder ?? 0;
      await tx.vaultEnvironment.createMany({
        data: missing.map((slug, index) => newEnvironmentRow(tenantId, projectId, slug, last + 10 * (index + 1))),
        skipDuplicates: true,
      });
      await this.syncProjectEnvironmentDefaults(projectId, tx);
      environments = await loadEnvironments();
    }

    const idBySlug = new Map(environments.map(environment => [environment.slug, environment.id]));
    const folders = new Map<string, Prisma.VaultFolderCreateManyInput>();
    for (const { environment, folderPath } of places) {
      if (!folderPath) continue;
      for (const path of [...parentFolders(folderPath), folderPath]) {
        folders.set(`${environment}:${path}`, {
          tenantId,
          projectId,
          envSlug: environment,
          vaultEnvId: idBySlug.get(environment),
          path,
        });
      }
    }
    if (folders.size > 0) await tx.vaultFolder.createMany({ data: [...folders.values()], skipDuplicates: true });

    return environments.filter(environment => missing.includes(environment.slug));
  }

  async listEnvironments(tenantId: string, projectId: string) {
    await this.syncProjectStructure(tenantId, projectId);

    const [envs, secrets, folders] = await Promise.all([
      prisma.vaultEnvironment.findMany({
        where: { tenantId, projectId },
        orderBy: [{ sortOrder: 'asc' }, { createdAt: 'asc' }],
      }),
      prisma.secret.groupBy({
        by: ['environment'],
        where: { tenantId, projectId, isDeleted: false },
        _count: { environment: true },
      }),
      prisma.vaultFolder.groupBy({
        by: ['envSlug'],
        where: { tenantId, projectId },
        _count: { envSlug: true },
      }),
    ]);

    const secretMap = new Map(secrets.map(s => [s.environment, s._count.environment]));
    const folderMap = new Map(folders.map(f => [f.envSlug, f._count.envSlug]));

    return envs.map(e => ({
      id: e.id,
      name: e.name,
      slug: e.slug,
      description: e.description,
      icon: e.icon || DEFAULT_ENV_ICONS.get(e.slug) || '🌿',
      color: e.color,
      isProtected: e.isProtected,
      metadata: e.metadata as Record<string, unknown> | null,
      sortOrder: e.sortOrder,
      secretCount: secretMap.get(e.slug) || 0,
      folderCount: folderMap.get(e.slug) || 0,
      createdAt: e.createdAt,
      updatedAt: e.updatedAt,
    }));
  }

  async getEnvironmentDetails(tenantId: string, projectId: string, envSlug: string) {
    const slug = envSlug.trim().toLowerCase();
    await this.syncProjectStructure(tenantId, projectId);

    const env = await prisma.vaultEnvironment.findUnique({
      where: { projectId_slug: { projectId, slug } },
    });
    if (!env || env.tenantId !== tenantId) {
      throw new Error('Environment not found');
    }

    const [secretCount, folderCount, shareCount] = await Promise.all([
      prisma.secret.count({ where: { tenantId, projectId, environment: slug, isDeleted: false } }),
      prisma.vaultFolder.count({ where: { tenantId, projectId, envSlug: slug } }),
      prisma.folderShare.count({ where: { tenantId, projectId, environment: slug, revokedAt: null } }),
    ]);

    return {
      ...env,
      secretCount,
      folderCount,
      shareCount,
    };
  }

  async createEnvironment(
    tenantId: string,
    projectId: string,
    actorId: string,
    input: {
      name: string;
      description?: string;
      icon?: string;
      color?: string;
      isProtected?: boolean;
      metadata?: Record<string, unknown>;
    },
  ) {
    await this.syncProjectStructure(tenantId, projectId);
    const slug = toEnvSlug(input.name);
    if (!slug) {
      throw new Error('Environment name must contain letters or numbers');
    }

    const existing = await prisma.vaultEnvironment.findUnique({
      where: { projectId_slug: { projectId, slug } },
    });
    if (existing) {
      throw new Error(`Environment "${slug}" already exists in this project`);
    }

    const maxOrder = await prisma.vaultEnvironment.aggregate({
      where: { projectId, tenantId },
      _max: { sortOrder: true },
    });

    const created = await prisma.vaultEnvironment.create({
      data: {
        tenantId,
        projectId,
        name: input.name.trim(),
        slug,
        description: input.description?.trim() || null,
        icon: input.icon?.trim() || DEFAULT_ENV_ICONS.get(slug) || '🌿',
        color: input.color || DEFAULT_ENV_COLORS.get(slug) || '#2dd4bf',
        isProtected: Boolean(input.isProtected),
        metadata: input.metadata ? (input.metadata as any) : undefined,
        sortOrder: (maxOrder._max.sortOrder ?? 0) + 10,
      },
    });

    await this.syncProjectEnvironmentDefaults(projectId);

    await safeLogAuditEvent({
      tenantId,
      projectId,
      actorId,
      actorType: 'USER',
      action: 'ENV_CREATE',
      resourceType: 'VAULT_ENVIRONMENT',
      resourceId: created.id,
      metadata: { slug: created.slug, name: created.name, isProtected: created.isProtected },
    });

    return { ...created, secretCount: 0, folderCount: 0 };
  }

  async updateEnvironment(
    tenantId: string,
    projectId: string,
    currentSlug: string,
    actorId: string,
    input: {
      name?: string;
      description?: string | null;
      icon?: string;
      color?: string;
      isProtected?: boolean;
      metadata?: Record<string, unknown>;
    },
  ) {
    const oldSlug = currentSlug.trim().toLowerCase();
    await this.syncProjectStructure(tenantId, projectId);

    const existing = await prisma.vaultEnvironment.findUnique({
      where: { projectId_slug: { projectId, slug: oldSlug } },
    });
    if (!existing || existing.tenantId !== tenantId) {
      throw new Error('Environment not found');
    }

    const nextSlug = input.name ? toEnvSlug(input.name) : oldSlug;
    if (!nextSlug) {
      throw new Error('Environment name must contain letters or numbers');
    }
    if (nextSlug !== oldSlug) {
      const collision = await prisma.vaultEnvironment.findUnique({
        where: { projectId_slug: { projectId, slug: nextSlug } },
      });
      if (collision) {
        throw new Error(`Environment "${nextSlug}" already exists`);
      }
    }

    const { updated, limitsFollowed } = await prisma.$transaction(async tx => {
      const envRow = await tx.vaultEnvironment.update({
        where: { id: existing.id },
        data: {
          ...(input.name ? { name: input.name.trim(), slug: nextSlug } : {}),
          ...(input.description !== undefined ? { description: input.description?.trim() || null } : {}),
          ...(input.icon ? { icon: input.icon.trim() } : {}),
          ...(input.color ? { color: input.color } : {}),
          ...(input.isProtected !== undefined ? { isProtected: input.isProtected } : {}),
          ...(input.metadata !== undefined ? { metadata: input.metadata as any } : {}),
        },
      });

      if (nextSlug !== oldSlug) {
        await tx.vaultFolder.updateMany({
          where: { projectId, envSlug: oldSlug },
          data: { envSlug: nextSlug },
        });
        await tx.secret.updateMany({
          where: { projectId, tenantId, environment: oldSlug },
          data: { environment: nextSlug },
        });
        await tx.folderShare.updateMany({
          where: { projectId, tenantId, environment: oldSlug },
          data: { environment: nextSlug },
        });
        await tx.scopeShare.updateMany({
          where: { projectId, tenantId, environment: oldSlug, scopeLevel: 'ENVIRONMENT' },
          data: { environment: nextSlug },
        });
      }

      return {
        updated: envRow,
        limitsFollowed: nextSlug !== oldSlug ? await renameInLimits(tx, projectId, oldSlug, nextSlug) : null,
      };
    }, LONG_TRANSACTION);

    await this.syncProjectEnvironmentDefaults(projectId);

    await safeLogAuditEvent({
      tenantId,
      projectId,
      actorId,
      actorType: 'USER',
      action: nextSlug !== oldSlug ? 'ENV_RENAME' : 'ENV_UPDATE',
      resourceType: 'VAULT_ENVIRONMENT',
      resourceId: updated.id,
      metadata: {
        previousSlug: oldSlug,
        slug: updated.slug,
        name: updated.name,
        isProtected: updated.isProtected,
        ...(limitsFollowed && { limitsFollowed }),
      },
    });

    return updated;
  }

  async deleteEnvironment(
    tenantId: string,
    projectId: string,
    envSlug: string,
    actorId: string,
    force = false,
  ) {
    const slug = envSlug.trim().toLowerCase();
    await this.syncProjectStructure(tenantId, projectId);

    const existing = await prisma.vaultEnvironment.findUnique({
      where: { projectId_slug: { projectId, slug } },
    });
    if (!existing || existing.tenantId !== tenantId) {
      throw new Error('Environment not found');
    }
    if (existing.isProtected && !force) {
      throw new Error(`Environment "${slug}" is protected. Edit it to disable protection before deleting.`);
    }

    const totalEnvs = await prisma.vaultEnvironment.count({ where: { tenantId, projectId } });
    if (totalEnvs <= 1) {
      throw new Error('Project must retain at least one environment');
    }

    const now = new Date();
    const actorUser = await prisma.user.findUnique({
      where: { id: actorId },
      select: { email: true },
    });

    const deletedSecretsCount = await prisma.$transaction(async tx => {
      const secretsToDelete = await tx.secret.findMany({
        where: { tenantId, projectId, environment: slug, isDeleted: false },
        select: { id: true },
      });
      const foldersToDelete = await tx.vaultFolder.findMany({
        where: { tenantId, projectId, envSlug: slug },
        orderBy: { path: 'asc' },
      });

      const secretIds = secretsToDelete.map(({ id }) => id);
      await moveToRecycleBin(tx, { tenantId, projectId }, secretIds, actorId, now);

      await tx.recycleBinEntry.create({
        data: {
          tenantId,
          projectId,
          entityType: 'VAULT_ENVIRONMENT',
          entityId: existing.id,
          title: existing.name,
          subtitle: `${slug} · ${foldersToDelete.length} folder(s) · ${secretsToDelete.length} credential(s)`,
          environment: slug,
          deletedById: actorId,
          deletedByEmail: actorUser?.email || null,
          deletedAt: now,
          relatedSecretIds: secretIds,
          snapshot: {
            env: {
              name: existing.name,
              slug: existing.slug,
              description: existing.description,
              icon: existing.icon,
              color: existing.color,
              isProtected: existing.isProtected,
              metadata: existing.metadata,
              sortOrder: existing.sortOrder,
            },
            folders: foldersToDelete.map(f => ({
              path: f.path,
              description: f.description,
              metadata: f.metadata,
            })),
          },
          metadata: {
            folderCount: foldersToDelete.length,
            secretCount: secretsToDelete.length,
          },
        },
      });

      await tx.folderShare.deleteMany({ where: { tenantId, projectId, environment: slug } });
      await tx.scopeShare.deleteMany({ where: { tenantId, projectId, environment: slug, scopeLevel: 'ENVIRONMENT' } });
      await tx.vaultFolder.deleteMany({ where: { tenantId, projectId, envSlug: slug } });
      await tx.vaultEnvironment.delete({ where: { id: existing.id } });

      return secretsToDelete.length;
    }, LONG_TRANSACTION);

    await this.syncProjectEnvironmentDefaults(projectId);

    await safeLogAuditEvent({
      tenantId,
      projectId,
      actorId,
      actorType: 'USER',
      action: 'ENV_DELETE',
      resourceType: 'VAULT_ENVIRONMENT',
      resourceId: existing.id,
      metadata: { slug, deletedSecretsCount },
    });

    return { success: true, deletedSecretsCount };
  }

  private async syncProjectEnvironmentDefaults(projectId: string, db: Prisma.TransactionClient = prisma) {
    const envs = await db.vaultEnvironment.findMany({
      where: { projectId },
      orderBy: [{ sortOrder: 'asc' }, { createdAt: 'asc' }],
      select: { slug: true },
    });
    if (envs.length > 0) {
      await db.project.update({
        where: { id: projectId },
        data: { environmentDefaults: envs.map(e => e.slug) },
      });
    }
  }

  // ─── Folder CRUD ──────────────────────────────────────────────────────────

  async listFolders(tenantId: string, projectId: string, envSlug: string) {
    const slug = envSlug.trim().toLowerCase();
    await this.syncProjectStructure(tenantId, projectId);

    const [folders, secretGroups, shareGroups] = await Promise.all([
      prisma.vaultFolder.findMany({
        where: { tenantId, projectId, envSlug: slug },
        orderBy: { path: 'asc' },
      }),
      prisma.secret.groupBy({
        by: ['folderPath'],
        where: { tenantId, projectId, environment: slug, isDeleted: false, NOT: { folderPath: '' } },
        _count: { folderPath: true },
      }),
      prisma.folderShare.groupBy({
        by: ['folderPath'],
        where: { tenantId, projectId, environment: slug, revokedAt: null },
        _count: { folderPath: true },
      }),
    ]);

    const secretMap = new Map(secretGroups.map(s => [s.folderPath, s._count.folderPath]));
    const shareMap = new Map(shareGroups.map(s => [s.folderPath, s._count.folderPath]));

    return folders.map(f => {
      const prefix = `${f.path}/`;
      const subfolderCount = folders.filter(other => other.path.startsWith(prefix)).length;
      let totalSecretCount = secretMap.get(f.path) || 0;
      for (const [sp, cnt] of secretMap.entries()) {
        if (sp.startsWith(prefix)) totalSecretCount += cnt;
      }
      return {
        id: f.id,
        envSlug: f.envSlug,
        path: f.path,
        description: f.description,
        metadata: f.metadata as Record<string, unknown> | null,
        secretCount: secretMap.get(f.path) || 0,
        totalSecretCount,
        subfolderCount,
        shareCount: shareMap.get(f.path) || 0,
        createdAt: f.createdAt,
        updatedAt: f.updatedAt,
      };
    });
  }

  async getFolderDetails(tenantId: string, projectId: string, envSlug: string, path: string) {
    const slug = envSlug.trim().toLowerCase();
    await this.syncProjectStructure(tenantId, projectId);

    const folder = await prisma.vaultFolder.findUnique({
      where: { projectId_envSlug_path: { projectId, envSlug: slug, path } },
    });
    if (!folder || folder.tenantId !== tenantId) {
      throw new Error('Folder not found');
    }

    const [secretCount, totalSecretCount, subfolderCount, shareCount] = await Promise.all([
      prisma.secret.count({ where: { tenantId, projectId, environment: slug, folderPath: path, isDeleted: false } }),
      prisma.secret.count({
        where: {
          tenantId,
          projectId,
          environment: slug,
          isDeleted: false,
          ...inFolderTree(path),
        },
      }),
      prisma.vaultFolder.count({
        where: { tenantId, projectId, envSlug: slug, path: belowFolder(path) },
      }),
      prisma.folderShare.count({ where: { tenantId, projectId, environment: slug, folderPath: path, revokedAt: null } }),
    ]);

    return {
      ...folder,
      secretCount,
      totalSecretCount,
      subfolderCount,
      shareCount,
    };
  }

  async createFolder(
    tenantId: string,
    projectId: string,
    envSlug: string,
    actorId: string,
    input: {
      path: string;
      description?: string;
      metadata?: Record<string, unknown>;
    },
  ) {
    const slug = envSlug.trim().toLowerCase();
    await this.syncProjectStructure(tenantId, projectId);

    let envRow = await prisma.vaultEnvironment.findUnique({
      where: { projectId_slug: { projectId, slug } },
    });
    if (!envRow) {
      envRow = await prisma.vaultEnvironment.create({ data: newEnvironmentRow(tenantId, projectId, slug, 90) });
      await this.syncProjectEnvironmentDefaults(projectId);
    }

    const existing = await prisma.vaultFolder.findUnique({
      where: { projectId_envSlug_path: { projectId, envSlug: slug, path: input.path } },
    });
    if (existing) {
      throw new Error(`Folder "${input.path}" already exists in ${slug}`);
    }

    // Ensure any intermediate parent folders exist (mkdir -p behavior)
    const ancestors = parentFolders(input.path);
    if (ancestors.length > 0) {
      await prisma.vaultFolder.createMany({
        data: ancestors.map(ancPath => ({
          tenantId,
          projectId,
          envSlug: slug,
          vaultEnvId: envRow!.id,
          path: ancPath,
        })),
        skipDuplicates: true,
      });
    }

    const created = await prisma.vaultFolder.create({
      data: {
        tenantId,
        projectId,
        envSlug: slug,
        vaultEnvId: envRow.id,
        path: input.path,
        description: input.description?.trim() || null,
        metadata: input.metadata ? (input.metadata as any) : undefined,
      },
    });

    await safeLogAuditEvent({
      tenantId,
      projectId,
      actorId,
      actorType: 'USER',
      action: 'FOLDER_CREATE',
      resourceType: 'VAULT_FOLDER',
      resourceId: created.id,
      metadata: { envSlug: slug, path: created.path, ancestorsCreated: ancestors.length },
    });

    return { ...created, secretCount: 0, totalSecretCount: 0, subfolderCount: 0, shareCount: 0 };
  }

  async updateFolder(
    tenantId: string,
    projectId: string,
    envSlug: string,
    actorId: string,
    input: {
      path: string;
      newPath?: string;
      description?: string | null;
      metadata?: Record<string, unknown>;
    },
  ) {
    const slug = envSlug.trim().toLowerCase();
    await this.syncProjectStructure(tenantId, projectId);

    const existing = await prisma.vaultFolder.findUnique({
      where: { projectId_envSlug_path: { projectId, envSlug: slug, path: input.path } },
    });
    if (!existing || existing.tenantId !== tenantId) {
      throw new Error('Folder not found');
    }

    const targetPath = input.newPath || input.path;
    const isRename = targetPath !== input.path;
    if (isRename && targetPath.startsWith(`${input.path}/`)) {
      throw new Error('Cannot move a folder inside itself');
    }

    const descendants = isRename
      ? await prisma.vaultFolder.findMany({
          where: { tenantId, projectId, envSlug: slug, path: belowFolder(input.path) },
          orderBy: { path: 'asc' },
        })
      : [];

    if (isRename) {
      const candidatePaths = [
        targetPath,
        ...descendants.map(d => `${targetPath}${d.path.slice(input.path.length)}`),
      ];
      const movingIds = new Set([existing.id, ...descendants.map(d => d.id)]);
      const collisions = await prisma.vaultFolder.findMany({
        where: { projectId, envSlug: slug, path: { in: candidatePaths } },
        select: { id: true, path: true },
      });
      const realCollision = collisions.find(c => !movingIds.has(c.id));
      if (realCollision) {
        throw new Error(`Folder "${realCollision.path}" already exists in ${slug}`);
      }
    }

    const updated = await prisma.$transaction(async tx => {
      if (isRename) {
        const ancestors = parentFolders(targetPath);
        if (ancestors.length > 0) {
          await tx.vaultFolder.createMany({
            data: ancestors.map(ancPath => ({
              tenantId,
              projectId,
              envSlug: slug,
              vaultEnvId: existing.vaultEnvId,
              path: ancPath,
            })),
            skipDuplicates: true,
          });
        }
      }

      const row = await tx.vaultFolder.update({
        where: { id: existing.id },
        data: {
          path: targetPath,
          ...(input.description !== undefined ? { description: input.description?.trim() || null } : {}),
          ...(input.metadata !== undefined ? { metadata: input.metadata as any } : {}),
        },
      });

      if (isRename) await moveFolderContent(tx, { tenantId, projectId, environment: slug }, input.path, targetPath);
      return row;
    }, LONG_TRANSACTION);

    await safeLogAuditEvent({
      tenantId,
      projectId,
      actorId,
      actorType: 'USER',
      action: isRename ? 'FOLDER_RENAME' : 'FOLDER_UPDATE',
      resourceType: 'VAULT_FOLDER',
      resourceId: updated.id,
      metadata: {
        envSlug: slug,
        previousPath: input.path,
        path: updated.path,
        subfoldersRenamed: descendants.length,
      },
    });

    return updated;
  }

  async deleteFolder(
    tenantId: string,
    projectId: string,
    envSlug: string,
    path: string,
    actorId: string,
    mode: 'unlink' | 'purge' = 'unlink',
  ) {
    const slug = envSlug.trim().toLowerCase();
    await this.syncProjectStructure(tenantId, projectId);

    const existing = await prisma.vaultFolder.findUnique({
      where: { projectId_envSlug_path: { projectId, envSlug: slug, path } },
    });
    if (!existing || existing.tenantId !== tenantId) {
      throw new Error('Folder not found');
    }

    const parentPath = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';

    const now = new Date();
    const actorUser = await prisma.user.findUnique({
      where: { id: actorId },
      select: { email: true },
    });

    const summary = await prisma.$transaction(async tx => {
      const descendants = await tx.vaultFolder.findMany({
        where: { tenantId, projectId, envSlug: slug, path: belowFolder(path) },
        select: { id: true, path: true, description: true, metadata: true },
      });

      const affectedSecrets = await tx.secret.findMany({
        where: { tenantId, projectId, environment: slug, isDeleted: false, ...inFolderTree(path) },
        orderBy: [{ folderPath: 'asc' }, { name: 'asc' }],
        select: LOCATION_COLUMNS,
      });

      const secretIds = affectedSecrets.map(({ id }) => id);
      if (mode === 'purge') await moveToRecycleBin(tx, { tenantId, projectId }, secretIds, actorId, now);
      else {
        const moving = affectedSecrets.map(row => ({ ...row, folderPath: parentPath }));
        const { left } = await relocate(tx, { tenantId, projectId }, moving);
        if (left.length > 0) throw new NameConflictError(left.map(({ name }) => name));
      }

      await tx.recycleBinEntry.create({
        data: {
          tenantId,
          projectId,
          entityType: 'VAULT_FOLDER',
          entityId: existing.id,
          title: path,
          subtitle: `${slug} · ${descendants.length} subfolder(s) · ${affectedSecrets.length} credential(s) (${mode === 'purge' ? 'soft-deleted with folder' : 'moved to parent'})`,
          environment: slug,
          folderPath: path,
          deletedById: actorId,
          deletedByEmail: actorUser?.email || null,
          deletedAt: now,
          relatedSecretIds: mode === 'purge' ? secretIds : [],
          snapshot: {
            envSlug: slug,
            path,
            description: existing.description,
            metadata: existing.metadata,
            mode,
            parentPath,
            subfolders: descendants.map(d => ({
              path: d.path,
              description: d.description,
              metadata: d.metadata,
            })),
            affectedSecrets: affectedSecrets.map(s => ({
              id: s.id,
              folderPath: s.folderPath,
            })),
          },
          metadata: {
            envSlug: slug,
            mode,
            subfoldersDeleted: descendants.length,
            secretsAffected: affectedSecrets.length,
          },
        },
      });

      await tx.folderShare.deleteMany({
        where: {
          tenantId,
          projectId,
          environment: slug,
          ...inFolderTree(path),
        },
      });

      await tx.vaultFolder.deleteMany({ where: { tenantId, projectId, envSlug: slug, path: belowFolder(path) } });
      await tx.vaultFolder.delete({ where: { id: existing.id } });

      return {
        subfoldersDeleted: descendants.length,
        secretsAffected: affectedSecrets.length,
      };
    }, LONG_TRANSACTION);

    await safeLogAuditEvent({
      tenantId,
      projectId,
      actorId,
      actorType: 'USER',
      action: 'FOLDER_DELETE',
      resourceType: 'VAULT_FOLDER',
      resourceId: existing.id,
      metadata: {
        envSlug: slug,
        path,
        mode,
        parentFallback: mode === 'unlink' ? parentPath : undefined,
        ...summary,
      },
    });

    return { success: true, ...summary };
  }
}

export const vaultStructureService = new VaultStructureService();
