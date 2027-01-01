/**
 * Backup, Disaster Recovery & Master KEK Migration Service
 *
 * Exports encrypted portable `.ivbackup` control-plane snapshots (passphrase-derived AES-256-GCM
 * via scrypt + SHA-256 integrity verification) and supports zero-downtime Master KEK re-wrapping.
 */

import crypto from 'crypto';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { config } from '../config/env';
import {
  encryptionContext,
  EncryptionContext,
  EncryptionService,
  encryptionService,
  isLegacyCiphertext,
  StoredCiphertext,
} from './encryption';
import { safeLogAuditEvent } from './audit.service';
import { prepareRestoredSetting, systemSettingsService } from './system-settings.service';
import { logger } from '../utils/logger';

const BACKUP_FORMAT = 'infra-vault-backup-v1' as const;
const ENC_SETTING_PREFIX = 'enc:';

export interface EncryptedBackupBundle {
  format: typeof BACKUP_FORMAT;
  createdAt: string;
  saltHex: string;
  ivHex: string;
  authTagHex: string;
  integrityHash: string;
  ciphertextHex: string;
  counts: {
    organizations: number;
    projects: number;
    environments: number;
    folders: number;
    secrets: number;
    versions: number;
    customRoles: number;
    systemSettings: number;
  };
}

function deriveBackupKey(passphrase: string, salt: Buffer): Buffer {
  return crypto.scryptSync(passphrase, salt, 32, { N: 16384, r: 8, p: 1 });
}

/** A backup with silently missing values is worse than none, so an unreadable record stops the export. */
function decryptForExport(record: StoredCiphertext, context: EncryptionContext, label: string): string {
  const result = encryptionService.decrypt(record, context);
  if (!result.keyValid) {
    throw new Error(`Backup stopped: ${label} cannot be decrypted with the current master key.`);
  }
  return result.decryptedData;
}

const parseStored = (raw: string): StoredCiphertext | null => {
  try {
    return JSON.parse(raw.startsWith(ENC_SETTING_PREFIX) ? raw.slice(ENC_SETTING_PREFIX.length) : raw);
  } catch {
    return null;
  }
};

/** How many stored secrets of each kind are tried at the start: the oldest and the newest ones. */
const KEY_CHECK_SAMPLE = 20;

export class BackupService {
  /**
   * Stops the start when ENCRYPTION_MASTER_KEY belongs to another database, for example after a restore
   * on a new server. Nobody could open a credential, and everything new would get a second key.
   */
  async assertMasterKeyFits(): Promise<void> {
    const sample = async <T>(find: (sort: 'asc' | 'desc') => Promise<T[]>) => (await Promise.all([find('asc'), find('desc')])).flat();
    const secrets = await sample(createdAt =>
      prisma.secret.findMany({
        take: KEY_CHECK_SAMPLE,
        orderBy: { createdAt },
        select: { id: true, tenantId: true, encryptedData: true, encryptedDek: true, algorithm: true, iv: true, authTag: true, dekIv: true, dekAuthTag: true },
      }),
    );
    const people = await sample(createdAt =>
      prisma.user.findMany({
        where: { totpSecretEncrypted: { not: null } },
        take: KEY_CHECK_SAMPLE,
        orderBy: { createdAt },
        select: { id: true, totpSecretEncrypted: true },
      }),
    );
    const isReadable = (record: StoredCiphertext | null, context: EncryptionContext) =>
      record !== null && encryptionService.decrypt(record, context).keyValid;
    const results = [
      ...secrets.map(secret => isReadable(secret, encryptionContext.secret(secret.tenantId, secret.id))),
      ...people.map(({ id, totpSecretEncrypted }) => isReadable(parseStored(totpSecretEncrypted!), encryptionContext.totp(id))),
    ];
    const unreadable = results.filter(readable => !readable).length;
    if (unreadable === 0) return;
    if (unreadable < results.length) {
      logger.error('[Startup] Some stored secrets cannot be read with ENCRYPTION_MASTER_KEY', { checked: results.length, unreadable });
      return;
    }
    throw new Error(
      'ENCRYPTION_MASTER_KEY does not belong to this database: none of the stored secrets can be read with it. Put the right key back into .env. ' +
        'If you changed it on purpose, run the command rotate-key first, see "Rotating" in docs/settings-operations.md.' +
        (config.REQUIRE_BOUND_CIPHERTEXT ? ' The reason can also be REQUIRE_BOUND_CIPHERTEXT=true without the command crypto-upgrade before.' : ''),
    );
  }

  async exportEncryptedSnapshot(
    actorId: string,
    tenantId: string | null,
    passphrase: string,
    options: { onlyTenantId?: string } = {},
  ): Promise<EncryptedBackupBundle> {
    const { onlyTenantId } = options;
    const tenantFilter = onlyTenantId ? { tenantId: onlyTenantId } : {};
    if (!passphrase || passphrase.length < 12) {
      throw new Error('Backup passphrase must be at least 12 characters.');
    }

    const [tenants, settings, customRoles, builtinOverrides] = await Promise.all([
      prisma.tenant.findMany({
        where: onlyTenantId ? { id: onlyTenantId } : {},
        include: {
          projects: {
            where: { isDeleted: false },
            include: {
              vaultEnvironments: true,
              vaultFolders: true,
            },
          },
          secrets: {
            where: { isDeleted: false, OR: [{ projectId: null }, { project: { isDeleted: false } }] },
            include: {
              versions: { orderBy: { version: 'asc' } },
            },
          },
        },
        orderBy: { createdAt: 'asc' },
      }),
      onlyTenantId ? Promise.resolve([]) : prisma.systemSetting.findMany({ orderBy: { sortOrder: 'asc' } }),
      prisma.customRole.findMany({ where: tenantFilter }),
      prisma.builtinRoleOverride.findMany({ where: tenantFilter }),
    ]);

    let envCount = 0;
    let folderCount = 0;
    let projectCount = 0;
    let secretCount = 0;
    let versionCount = 0;

    const exportedTenants = tenants.map(t => {
      projectCount += t.projects.length;
      const projects = t.projects.map(p => {
        envCount += p.vaultEnvironments.length;
        folderCount += p.vaultFolders.length;
        return {
          slug: p.slug,
          name: p.name,
          description: p.description,
          environmentDefaults: p.environmentDefaults,
          metadata: p.metadata,
          vaultEnvironments: p.vaultEnvironments.map(e => ({
            slug: e.slug,
            name: e.name,
            description: e.description,
            icon: e.icon,
            color: e.color,
            isProtected: e.isProtected,
            metadata: e.metadata,
            sortOrder: e.sortOrder,
          })),
          vaultFolders: p.vaultFolders.map(f => ({
            envSlug: f.envSlug,
            path: f.path,
            description: f.description,
            metadata: f.metadata,
          })),
        };
      });

      const projectIdToSlug = new Map(t.projects.map(p => [p.id, p.slug]));
      const secrets = t.secrets.map(s => {
        secretCount += 1;
        const context = encryptionContext.secret(t.id, s.id);
        const versions = s.versions.map(v => {
          versionCount += 1;
          return {
            version: v.version,
            isActive: v.isActive,
            credentialType: v.credentialType,
            changeNote: v.changeNote,
            plaintext: decryptForExport(v, context, `version ${v.version} of credential ${s.name}`),
          };
        });
        return {
          projectSlug: s.projectId ? projectIdToSlug.get(s.projectId) || null : null,
          name: s.name,
          credentialType: s.credentialType,
          folderPath: s.folderPath,
          description: s.description,
          environment: s.environment,
          version: s.version,
          metadata: s.metadata,
          plaintext: decryptForExport(s, context, `credential ${s.name}`),
          versions,
        };
      });

      return {
        slug: t.slug,
        name: t.name,
        description: t.description,
        icon: t.icon,
        imageUrl: t.imageUrl,
        settings: t.settings,
        projects,
        secrets,
        customRoles: customRoles
          .filter(r => r.tenantId === t.id)
          .map(r => ({
            slug: r.slug,
            name: r.name,
            description: r.description,
            baseRole: r.baseRole,
            permissions: r.permissions,
            color: r.color,
          })),
        builtinOverrides: builtinOverrides
          .filter(b => b.tenantId === t.id)
          .map(b => ({
            roleKey: b.roleKey,
            name: b.name,
            description: b.description,
            color: b.color,
            permissions: b.permissions,
          })),
      };
    });

    const exportedSettings = settings.map(st => {
      const isEncrypted = st.isSecret && st.value.startsWith(ENC_SETTING_PREFIX);
      const stored = isEncrypted ? parseStored(st.value) : null;
      if (isEncrypted && !stored) throw new Error(`Backup stopped: setting ${st.key} is damaged.`);
      return {
        key: st.key,
        category: st.category,
        label: st.label,
        description: st.description,
        valueType: st.valueType,
        isSecret: st.isSecret,
        options: st.options,
        sortOrder: st.sortOrder,
        plainValue: stored
          ? decryptForExport(stored, encryptionContext.systemSetting(st.key), `setting ${st.key}`)
          : st.value,
      };
    });

    const payloadJson = JSON.stringify({
      format: BACKUP_FORMAT,
      exportedAt: new Date().toISOString(),
      tenants: exportedTenants,
      systemSettings: exportedSettings,
    });

    const salt = crypto.randomBytes(16);
    const key = deriveBackupKey(passphrase, salt);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    let ciphertextHex = cipher.update(payloadJson, 'utf8', 'hex');
    ciphertextHex += cipher.final('hex');
    const authTagHex = cipher.getAuthTag().toString('hex');
    const integrityHash = crypto.createHash('sha256').update(payloadJson, 'utf8').digest('hex');
    key.fill(0);

    const counts = {
      organizations: exportedTenants.length,
      projects: projectCount,
      environments: envCount,
      folders: folderCount,
      secrets: secretCount,
      versions: versionCount,
      customRoles: customRoles.length,
      systemSettings: exportedSettings.length,
    };

    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'SYSTEM_BACKUP_EXPORT',
      resourceType: 'SYSTEM_BACKUP',
      resourceId: BACKUP_FORMAT,
      metadata: { ...counts, scope: onlyTenantId ? 'organization' : 'installation' },
    });

    return {
      format: BACKUP_FORMAT,
      createdAt: new Date().toISOString(),
      saltHex: salt.toString('hex'),
      ivHex: iv.toString('hex'),
      authTagHex,
      integrityHash,
      ciphertextHex,
      counts,
    };
  }

  async restoreEncryptedSnapshot(
    actorId: string,
    tenantId: string | null,
    passphrase: string,
    bundle: Partial<EncryptedBackupBundle>,
  ) {
    if (!passphrase || passphrase.length < 12) {
      throw new Error('Backup passphrase must be at least 12 characters.');
    }
    if (
      !bundle ||
      bundle.format !== BACKUP_FORMAT ||
      !bundle.saltHex ||
      !bundle.ivHex ||
      !bundle.authTagHex ||
      !bundle.ciphertextHex ||
      !bundle.integrityHash
    ) {
      throw new Error('Invalid or unsupported .ivbackup bundle format.');
    }

    let key: Buffer | null = null;
    let payloadJson: string;
    try {
      key = deriveBackupKey(passphrase, Buffer.from(bundle.saltHex, 'hex'));
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(bundle.ivHex, 'hex'), {
        authTagLength: 16,
      });
      decipher.setAuthTag(Buffer.from(bundle.authTagHex, 'hex'));
      payloadJson = decipher.update(bundle.ciphertextHex, 'hex', 'utf8');
      payloadJson += decipher.final('utf8');
    } catch {
      throw new Error('Failed to decrypt backup: incorrect passphrase or corrupted bundle.');
    } finally {
      if (key) key.fill(0);
    }

    const actualHash = crypto.createHash('sha256').update(payloadJson, 'utf8').digest('hex');
    if (actualHash !== bundle.integrityHash) {
      throw new Error('Backup integrity check failed (SHA-256 mismatch).');
    }

    const parsed = JSON.parse(payloadJson) as {
      tenants?: Array<any>;
      systemSettings?: Array<any>;
    };

    let restoredOrganizations = 0;
    let restoredProjects = 0;
    let restoredSecrets = 0;
    let restoredVersions = 0;
    let restoredSettings = 0;
    let skippedSecrets = 0;

    await prisma.$transaction(async tx => {
      for (const st of parsed.systemSettings || []) {
        const prepared = prepareRestoredSetting(st.key, st.plainValue);
        if (!prepared) continue;
        await tx.systemSetting.upsert({
          where: { key: prepared.key },
          update: { value: prepared.value, updatedBy: actorId },
          create: { ...prepared, updatedBy: actorId },
        });
        restoredSettings += 1;
      }

      for (const t of parsed.tenants || []) {
        let org = await tx.tenant.findUnique({ where: { slug: t.slug } });
        if (!org) {
          org = await tx.tenant.create({
            data: {
              slug: t.slug,
              name: t.name,
              description: t.description ?? null,
              icon: t.icon || '🏢',
              imageUrl: t.imageUrl ?? null,
              settings: t.settings ?? {},
              memberships: {
                create: { userId: actorId, role: 'OWNER' },
              },
            },
          });
          restoredOrganizations += 1;
        }

        for (const r of t.customRoles || []) {
          await tx.customRole.upsert({
            where: { tenantId_slug: { tenantId: org.id, slug: r.slug } },
            update: { name: r.name, description: r.description ?? null, permissions: r.permissions || [], color: r.color || '#2dd4bf' },
            create: {
              tenantId: org.id,
              slug: r.slug,
              name: r.name,
              description: r.description ?? null,
              baseRole: r.baseRole || 'USER',
              permissions: r.permissions || [],
              color: r.color || '#2dd4bf',
            },
          });
        }

        for (const b of t.builtinOverrides || []) {
          await tx.builtinRoleOverride.upsert({
            where: { tenantId_roleKey: { tenantId: org.id, roleKey: b.roleKey } },
            update: { name: b.name ?? null, description: b.description ?? null, color: b.color ?? null, permissions: b.permissions || [] },
            create: {
              tenantId: org.id,
              roleKey: b.roleKey,
              name: b.name ?? null,
              description: b.description ?? null,
              color: b.color ?? null,
              permissions: b.permissions || [],
            },
          });
        }

        const projectSlugToId = new Map<string, string>();
        for (const p of t.projects || []) {
          let proj = await tx.project.findUnique({ where: { tenantId_slug: { tenantId: org.id, slug: p.slug } } });
          if (!proj) {
            proj = await tx.project.create({
              data: {
                tenantId: org.id,
                slug: p.slug,
                name: p.name,
                description: p.description ?? null,
                environmentDefaults: p.environmentDefaults || ['development', 'quality', 'staging', 'production'],
                metadata: p.metadata ?? undefined,
              },
            });
            restoredProjects += 1;
          }
          projectSlugToId.set(proj.slug, proj.id);

          const envSlugToId = new Map<string, string>();
          for (const e of p.vaultEnvironments || []) {
            const vEnv = await tx.vaultEnvironment.upsert({
              where: { projectId_slug: { projectId: proj.id, slug: e.slug } },
              update: {},
              create: {
                tenantId: org.id,
                projectId: proj.id,
                slug: e.slug,
                name: e.name,
                description: e.description ?? null,
                icon: e.icon || '🌿',
                color: e.color || '#2dd4bf',
                isProtected: Boolean(e.isProtected),
                metadata: e.metadata ?? undefined,
                sortOrder: Number(e.sortOrder) || 0,
              },
            });
            envSlugToId.set(vEnv.slug, vEnv.id);
          }

          for (const f of p.vaultFolders || []) {
            await tx.vaultFolder.upsert({
              where: { projectId_envSlug_path: { projectId: proj.id, envSlug: f.envSlug, path: f.path } },
              update: {},
              create: {
                tenantId: org.id,
                projectId: proj.id,
                envSlug: f.envSlug,
                vaultEnvId: envSlugToId.get(f.envSlug) ?? null,
                path: f.path,
                description: f.description ?? null,
                metadata: f.metadata ?? undefined,
              },
            });
          }
        }

        for (const s of t.secrets || []) {
          // Every credential belongs to a project. Very old ones without one go to the first project.
          const projectId = projectSlugToId.get(s.projectSlug) ?? projectSlugToId.values().next().value;
          if (!projectId) {
            skippedSecrets += 1;
            continue;
          }
          const existingSecret = await tx.secret.findUnique({
                where: {
                  tenantId_projectId_environment_folderPath_name: {
                    tenantId: org.id,
                    projectId,
                    environment: s.environment,
                    folderPath: s.folderPath || '',
                    name: s.name,
                  },
                },
                select: { id: true },
              });
          if (existingSecret) continue;

          const secretId = crypto.randomUUID();
          const context = encryptionContext.secret(org.id, secretId);
          const createdSecret = await tx.secret.create({
            data: {
              id: secretId,
              tenantId: org.id,
              projectId,
              name: s.name,
              credentialType: s.credentialType || 'ENV_VAR',
              folderPath: s.folderPath || '',
              description: s.description ?? null,
              environment: s.environment,
              version: Number(s.version) || 1,
              metadata: s.metadata ?? undefined,
              ownerId: actorId,
              ...encryptionService.encrypt(String(s.plaintext ?? ''), context),
            },
          });
          restoredSecrets += 1;

          for (const v of s.versions || []) {
            await tx.secretVersion.create({
              data: {
                secretId: createdSecret.id,
                version: Number(v.version) || 1,
                isActive: Boolean(v.isActive),
                credentialType: v.credentialType || s.credentialType || 'ENV_VAR',
                changeNote: v.changeNote ?? 'Restored from .ivbackup',
                createdByUserId: actorId,
                ...encryptionService.encrypt(String(v.plaintext ?? ''), context),
              },
            });
            restoredVersions += 1;
          }
        }
      }
    }, { maxWait: 10_000, timeout: 110_000 });

    await systemSettingsService.reloadFromDb();

    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'SYSTEM_BACKUP_RESTORE',
      resourceType: 'SYSTEM_BACKUP',
      resourceId: BACKUP_FORMAT,
      metadata: {
        restoredOrganizations,
        restoredProjects,
        restoredSecrets,
        restoredVersions,
        restoredSettings,
        skippedSecrets,
      },
    });

    return {
      restoredOrganizations,
      restoredProjects,
      restoredSecrets,
      restoredVersions,
      restoredSettings,
      skippedSecrets,
    };
  }

  /**
   * Bring every stored ciphertext to the live master key and to the current format, which ties it
   * to its record. Without a previous key only the format is upgraded. Can be repeated at any time:
   * records that are up to date are left alone, unreadable ones are counted and not touched.
   */
  async rewrapMasterKey(actorId: string, tenantId: string | null, previousMasterKeyHex = '') {
    const cleanHex = previousMasterKeyHex.trim();
    if (cleanHex && !/^[a-fA-F0-9]{64}$/.test(cleanHex)) {
      throw new Error('previousMasterKeyHex must be 64 hex characters (256-bit Master KEK).');
    }
    const previous = cleanHex ? new EncryptionService(cleanHex) : null;

    const summary = {
      rewrappedSecrets: 0,
      rewrappedVersions: 0,
      rewrappedSettings: 0,
      rewrappedTotpUsers: 0,
      rewrappedWebhooks: 0,
      skippedAlreadyValid: 0,
      unreadable: 0,
    };

    const convert = (record: StoredCiphertext, context: EncryptionContext) => {
      const live = encryptionService.decrypt(record, context);
      if (live.keyValid && !isLegacyCiphertext(record)) {
        summary.skippedAlreadyValid += 1;
        return null;
      }
      const readable = live.keyValid ? live : previous?.decrypt(record, context);
      if (!readable?.keyValid) {
        summary.unreadable += 1;
        return null;
      }
      return encryptionService.encrypt(readable.decryptedData, context);
    };
    const convertJson = (raw: string, context: EncryptionContext): string | null => {
      const record = parseStored(raw);
      if (!record) {
        summary.unreadable += 1;
        return null;
      }
      const next = convert(record, context);
      return next && JSON.stringify(next);
    };

    // The old ciphertext is part of each condition, so a value that somebody changes meanwhile wins.
    const secrets = await prisma.secret.findMany();
    const owners = new Map(secrets.map(s => [s.id, s.tenantId]));
    for (const s of secrets) {
      const next = convert(s, encryptionContext.secret(s.tenantId, s.id));
      if (!next) continue;
      const { count } = await prisma.secret.updateMany({
        where: { id: s.id, encryptedData: s.encryptedData },
        data: { ...next, updatedAt: s.updatedAt },
      });
      summary.rewrappedSecrets += count;
    }

    for (const v of await prisma.secretVersion.findMany()) {
      const next = convert(v, encryptionContext.secret(owners.get(v.secretId) ?? '', v.secretId));
      if (!next) continue;
      const { count } = await prisma.secretVersion.updateMany({
        where: { id: v.id, encryptedData: v.encryptedData },
        data: next,
      });
      summary.rewrappedVersions += count;
    }

    for (const st of await prisma.systemSetting.findMany({ where: { isSecret: true } })) {
      if (!st.value.startsWith(ENC_SETTING_PREFIX)) continue;
      const next = convertJson(st.value, encryptionContext.systemSetting(st.key));
      if (!next) continue;
      const { count } = await prisma.systemSetting.updateMany({
        where: { key: st.key, value: st.value },
        data: { value: ENC_SETTING_PREFIX + next, updatedAt: st.updatedAt },
      });
      summary.rewrappedSettings += count;
    }

    const users = await prisma.user.findMany({
      where: { totpSecretEncrypted: { not: null } },
      select: { id: true, totpSecretEncrypted: true },
    });
    for (const u of users) {
      const next = convertJson(u.totpSecretEncrypted as string, encryptionContext.totp(u.id));
      if (!next) continue;
      const { count } = await prisma.user.updateMany({
        where: { id: u.id, totpSecretEncrypted: u.totpSecretEncrypted },
        data: { totpSecretEncrypted: next },
      });
      summary.rewrappedTotpUsers += count;
    }

    const webhooks = await prisma.webhookEndpoint.findMany({
      select: { id: true, tenantId: true, signingSecret: true },
    });
    for (const w of webhooks) {
      const context = encryptionContext.webhookSigning(w.tenantId, w.id);
      // Earlier versions stored signing secrets as plain text
      const next = w.signingSecret.startsWith(ENC_SETTING_PREFIX)
        ? convertJson(w.signingSecret, context)
        : JSON.stringify(encryptionService.encrypt(w.signingSecret, context));
      if (!next) continue;
      const { count } = await prisma.webhookEndpoint.updateMany({
        where: { id: w.id, signingSecret: w.signingSecret },
        data: { signingSecret: ENC_SETTING_PREFIX + next },
      });
      summary.rewrappedWebhooks += count;
    }

    // Deleted webhooks keep their signing secret in the recycle bin
    const binned = await prisma.recycleBinEntry.findMany({ where: { entityType: 'WEBHOOK' } });
    for (const entry of binned) {
      const snapshot = (entry.snapshot || {}) as Record<string, unknown>;
      const secret = typeof snapshot.signingSecret === 'string' ? snapshot.signingSecret : '';
      if (!secret) continue;
      const context = encryptionContext.webhookSigning(entry.tenantId, entry.entityId);
      const next = secret.startsWith(ENC_SETTING_PREFIX)
        ? convertJson(secret, context)
        : JSON.stringify(encryptionService.encrypt(secret, context));
      if (!next) continue;
      await prisma.recycleBinEntry.updateMany({
        where: { id: entry.id },
        data: { snapshot: { ...snapshot, signingSecret: ENC_SETTING_PREFIX + next } as Prisma.InputJsonObject },
      });
      summary.rewrappedWebhooks += 1;
    }

    await systemSettingsService.reloadFromDb();
    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: actorId === 'server-cli' ? 'SYSTEM' : 'USER',
      action: 'KEK_REWRAP',
      resourceType: 'SYSTEM_SETTING',
      resourceId: 'ENCRYPTION_MASTER_KEY',
      metadata: summary,
    });

    // Without a key of its own the audit log is signed with one derived from the master key.
    const warnings =
      previous && !config.AUDIT_HMAC_SECRET
        ? [
            'AUDIT_HMAC_SECRET is not set. Audit records written under the previous master key cannot be verified until it is set to the value printed by "npm run admin -- audit-key".',
          ]
        : [];
    return { ...summary, warnings };
  }
}

export const backupService = new BackupService();
