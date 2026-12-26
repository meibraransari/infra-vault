/**
 * Vault Structure Service — Persistent PostgreSQL management for Project
 * Environments (dev, preview, prod, custom) and Folders (server-9/db, etc.)
 * including metadata, atomic rename cascades, and safe delete.
 */

import prisma from '../lib/prisma';
import { cacheService } from './cache.service';
import { safeLogAuditEvent } from './audit.service';

const DEFAULT_ENV_COLORS: Record<string, string> = {
  dev: '#38bdf8',
  preview: '#f59e0b',
  staging: '#a78bfa',
  prod: '#10b981',
};

const toEnvSlug = (raw: string): string =>
  raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, '-')
    .replace(/^-+|-+$/g, '');

export class VaultStructureService {
  /**
   * Ensure project.environmentDefaults and any implicit environments/folders
   * from existing secrets exist in VaultEnvironment and VaultFolder tables.
   */
  async syncProjectStructure(tenantId: string, projectId: string): Promise<void> {
    const project = await prisma.project.findFirst({
      where: { id: projectId, tenantId },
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
      for (const def of project.environmentDefaults || ['dev', 'preview', 'prod']) {
        addUnique(def);
      }
    }
    for (const s of secrets) {
      addUnique(s.environment);
    }

    let orderIdx = existingEnvs.length * 10;
    const missingEnvRows: Array<{
      tenantId: string;
      projectId: string;
      name: string;
      slug: string;
      color: string;
      isProtected: boolean;
      sortOrder: number;
    }> = [];
    for (const slug of targetEnvs) {
      if (!envBySlug.has(slug)) {
        missingEnvRows.push({
          tenantId,
          projectId,
          name: slug,
          slug,
          color: DEFAULT_ENV_COLORS[slug] || '#2dd4bf',
          isProtected: slug === 'prod',
          sortOrder: orderIdx,
        });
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

    // Sync any implicit folders from Secret rows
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
      const key = `${env}::${p}`;
      if (folderSeen.has(key)) continue;
      folderSeen.add(key);
      folderRows.push({
        tenantId,
        projectId,
        envSlug: env,
        vaultEnvId: envBySlug.get(env) || null,
        path: p,
      });
    }
    if (folderRows.length > 0) {
      await prisma.vaultFolder.createMany({
        data: folderRows,
        skipDuplicates: true,
      });
    }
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
        color: input.color || DEFAULT_ENV_COLORS[slug] || '#2dd4bf',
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

    const updated = await prisma.$transaction(async tx => {
      const envRow = await tx.vaultEnvironment.update({
        where: { id: existing.id },
        data: {
          ...(input.name ? { name: input.name.trim(), slug: nextSlug } : {}),
          ...(input.description !== undefined ? { description: input.description?.trim() || null } : {}),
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
      }

      return envRow;
    });

    await this.syncProjectEnvironmentDefaults(projectId);
    await cacheService.deleteByPrefix(`secrets:${tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${tenantId}:`);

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

    const deletedSecretsCount = await prisma.$transaction(async tx => {
      const secretsToDelete = await tx.secret.findMany({
        where: { tenantId, projectId, environment: slug, isDeleted: false },
        select: { id: true, name: true },
      });

      for (const s of secretsToDelete) {
        await tx.secret.update({
          where: { id: s.id },
          data: {
            isDeleted: true,
            name: `${s.name}__deleted_${Date.now()}`,
          },
        });
      }

      await tx.folderShare.deleteMany({ where: { tenantId, projectId, environment: slug } });
      await tx.vaultFolder.deleteMany({ where: { tenantId, projectId, envSlug: slug } });
      await tx.vaultEnvironment.delete({ where: { id: existing.id } });

      return secretsToDelete.length;
    });

    await this.syncProjectEnvironmentDefaults(projectId);
    await cacheService.deleteByPrefix(`secrets:${tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${tenantId}:`);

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

  private async syncProjectEnvironmentDefaults(projectId: string) {
    const envs = await prisma.vaultEnvironment.findMany({
      where: { projectId },
      orderBy: [{ sortOrder: 'asc' }, { createdAt: 'asc' }],
      select: { slug: true },
    });
    if (envs.length > 0) {
      await prisma.project.update({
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

    return folders.map(f => ({
      id: f.id,
      envSlug: f.envSlug,
      path: f.path,
      description: f.description,
      metadata: f.metadata as Record<string, unknown> | null,
      secretCount: secretMap.get(f.path) || 0,
      shareCount: shareMap.get(f.path) || 0,
      createdAt: f.createdAt,
      updatedAt: f.updatedAt,
    }));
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

    const [secretCount, shareCount] = await Promise.all([
      prisma.secret.count({ where: { tenantId, projectId, environment: slug, folderPath: path, isDeleted: false } }),
      prisma.folderShare.count({ where: { tenantId, projectId, environment: slug, folderPath: path, revokedAt: null } }),
    ]);

    return {
      ...folder,
      secretCount,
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
      envRow = await prisma.vaultEnvironment.create({
        data: {
          tenantId,
          projectId,
          name: slug,
          slug,
          color: DEFAULT_ENV_COLORS[slug] || '#2dd4bf',
          isProtected: slug === 'prod',
          sortOrder: 90,
        },
      });
      await this.syncProjectEnvironmentDefaults(projectId);
    }

    const existing = await prisma.vaultFolder.findUnique({
      where: { projectId_envSlug_path: { projectId, envSlug: slug, path: input.path } },
    });
    if (existing) {
      throw new Error(`Folder "${input.path}" already exists in ${slug}`);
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
      metadata: { envSlug: slug, path: created.path },
    });

    return { ...created, secretCount: 0, shareCount: 0 };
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
    if (targetPath !== input.path) {
      const collision = await prisma.vaultFolder.findUnique({
        where: { projectId_envSlug_path: { projectId, envSlug: slug, path: targetPath } },
      });
      if (collision) {
        throw new Error(`Folder "${targetPath}" already exists in ${slug}`);
      }
    }

    const updated = await prisma.$transaction(async tx => {
      const row = await tx.vaultFolder.update({
        where: { id: existing.id },
        data: {
          path: targetPath,
          ...(input.description !== undefined ? { description: input.description?.trim() || null } : {}),
          ...(input.metadata !== undefined ? { metadata: input.metadata as any } : {}),
        },
      });

      if (targetPath !== input.path) {
        await tx.secret.updateMany({
          where: { tenantId, projectId, environment: slug, folderPath: input.path, isDeleted: false },
          data: { folderPath: targetPath },
        });
        await tx.folderShare.updateMany({
          where: { tenantId, projectId, environment: slug, folderPath: input.path },
          data: { folderPath: targetPath },
        });
      }

      return row;
    });

    await cacheService.deleteByPrefix(`secrets:${tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${tenantId}:`);

    await safeLogAuditEvent({
      tenantId,
      projectId,
      actorId,
      actorType: 'USER',
      action: targetPath !== input.path ? 'FOLDER_RENAME' : 'FOLDER_UPDATE',
      resourceType: 'VAULT_FOLDER',
      resourceId: updated.id,
      metadata: {
        envSlug: slug,
        previousPath: input.path,
        path: updated.path,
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

    await prisma.$transaction(async tx => {
      if (mode === 'purge') {
        const secretsToDelete = await tx.secret.findMany({
          where: { tenantId, projectId, environment: slug, folderPath: path, isDeleted: false },
          select: { id: true, name: true },
        });
        for (const s of secretsToDelete) {
          await tx.secret.update({
            where: { id: s.id },
            data: {
              isDeleted: true,
              name: `${s.name}__deleted_${Date.now()}`,
            },
          });
        }
      } else {
        await tx.secret.updateMany({
          where: { tenantId, projectId, environment: slug, folderPath: path, isDeleted: false },
          data: { folderPath: '' },
        });
      }

      await tx.folderShare.deleteMany({ where: { tenantId, projectId, environment: slug, folderPath: path } });
      await tx.vaultFolder.delete({ where: { id: existing.id } });
    });

    await cacheService.deleteByPrefix(`secrets:${tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${tenantId}:`);

    await safeLogAuditEvent({
      tenantId,
      projectId,
      actorId,
      actorType: 'USER',
      action: 'FOLDER_DELETE',
      resourceType: 'VAULT_FOLDER',
      resourceId: existing.id,
      metadata: { envSlug: slug, path, mode },
    });

    return { success: true };
  }
}

export const vaultStructureService = new VaultStructureService();
