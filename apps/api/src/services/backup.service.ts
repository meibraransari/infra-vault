/**
 * Backup, Disaster Recovery & Master KEK Migration Service
 *
 * Exports encrypted portable `.ivbackup` control-plane snapshots (passphrase-derived AES-256-GCM
 * via scrypt + SHA-256 integrity verification) and supports zero-downtime Master KEK re-wrapping.
 */

import crypto from 'crypto';
import prisma from '../lib/prisma';
import { EncryptionService, encryptionService } from './encryption';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';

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

function decryptSystemSettingRaw(raw: string, isSecret: boolean, encSvc: EncryptionService): { plain: string; ok: boolean } {
  if (!isSecret || !raw || !raw.startsWith(ENC_SETTING_PREFIX)) {
    return { plain: raw, ok: true };
  }
  try {
    const parsed = JSON.parse(raw.slice(ENC_SETTING_PREFIX.length));
    const res = encSvc.decrypt(
      parsed.encryptedData,
      parsed.encryptedDek,
      parsed.iv,
      parsed.authTag,
      parsed.dekIv,
      parsed.dekAuthTag,
    );
    return { plain: res.decryptedData, ok: res.keyValid };
  } catch {
    return { plain: '', ok: false };
  }
}

export class BackupService {
  async exportEncryptedSnapshot(
    actorId: string,
    tenantId: string | null,
    passphrase: string,
  ): Promise<EncryptedBackupBundle> {
    if (!passphrase || passphrase.length < 12) {
      throw new Error('Backup passphrase must be at least 12 characters.');
    }

    const [tenants, settings, customRoles, builtinOverrides] = await Promise.all([
      prisma.tenant.findMany({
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
      prisma.systemSetting.findMany({ orderBy: { sortOrder: 'asc' } }),
      prisma.customRole.findMany(),
      prisma.builtinRoleOverride.findMany(),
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
        const activeDec = encryptionService.decrypt(
          s.encryptedData,
          s.encryptedDek,
          s.iv,
          s.authTag,
          s.dekIv,
          s.dekAuthTag,
        );
        const versions = s.versions.map(v => {
          versionCount += 1;
          const vDec = encryptionService.decrypt(
            v.encryptedData,
            v.encryptedDek,
            v.iv,
            v.authTag,
            v.dekIv,
            v.dekAuthTag,
          );
          return {
            version: v.version,
            isActive: v.isActive,
            credentialType: v.credentialType,
            changeNote: v.changeNote,
            plaintext: vDec.keyValid ? vDec.decryptedData : '',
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
          plaintext: activeDec.keyValid ? activeDec.decryptedData : '',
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
      const dec = decryptSystemSettingRaw(st.value, st.isSecret, encryptionService);
      return {
        key: st.key,
        category: st.category,
        label: st.label,
        description: st.description,
        valueType: st.valueType,
        isSecret: st.isSecret,
        options: st.options,
        sortOrder: st.sortOrder,
        plainValue: dec.ok ? dec.plain : '',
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
      metadata: counts,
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
    let payloadJson = '';
    try {
      key = deriveBackupKey(passphrase, Buffer.from(bundle.saltHex, 'hex'));
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(bundle.ivHex, 'hex'));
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

    await prisma.$transaction(async tx => {
      for (const st of parsed.systemSettings || []) {
        const storedValue = st.isSecret && st.plainValue
          ? ENC_SETTING_PREFIX + JSON.stringify(encryptionService.encrypt(String(st.plainValue)))
          : String(st.plainValue ?? '');
        await tx.systemSetting.upsert({
          where: { key: st.key },
          update: { value: storedValue, updatedBy: actorId },
          create: {
            key: st.key,
            category: st.category || 'general',
            label: st.label || st.key,
            description: st.description || '',
            value: storedValue,
            valueType: st.valueType || 'string',
            isSecret: Boolean(st.isSecret),
            options: Array.isArray(st.options) ? st.options : [],
            sortOrder: Number(st.sortOrder) || 0,
            updatedBy: actorId,
          },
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
          const projectId = s.projectSlug ? projectSlugToId.get(s.projectSlug) ?? null : null;
          const existingSecret = projectId
            ? await tx.secret.findUnique({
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
              })
            : null;
          if (existingSecret) continue;

          const activeEnc = encryptionService.encrypt(String(s.plaintext ?? ''));
          const createdSecret = await tx.secret.create({
            data: {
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
              encryptedData: activeEnc.encryptedData,
              encryptedDek: activeEnc.encryptedDek,
              algorithm: activeEnc.algorithm,
              iv: activeEnc.iv,
              authTag: activeEnc.authTag,
              dekIv: activeEnc.dekIv,
              dekAuthTag: activeEnc.dekAuthTag,
            },
          });
          restoredSecrets += 1;

          for (const v of s.versions || []) {
            const vEnc = encryptionService.encrypt(String(v.plaintext ?? ''));
            await tx.secretVersion.create({
              data: {
                secretId: createdSecret.id,
                version: Number(v.version) || 1,
                isActive: Boolean(v.isActive),
                credentialType: v.credentialType || s.credentialType || 'ENV_VAR',
                changeNote: v.changeNote ?? 'Restored from .ivbackup',
                createdByUserId: actorId,
                encryptedData: vEnc.encryptedData,
                encryptedDek: vEnc.encryptedDek,
                algorithm: vEnc.algorithm,
                iv: vEnc.iv,
                authTag: vEnc.authTag,
                dekIv: vEnc.dekIv,
                dekAuthTag: vEnc.dekAuthTag,
              },
            });
            restoredVersions += 1;
          }
        }
      }
    });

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
      },
    });

    return {
      restoredOrganizations,
      restoredProjects,
      restoredSecrets,
      restoredVersions,
      restoredSettings,
    };
  }

  async rewrapMasterKey(
    actorId: string,
    tenantId: string | null,
    previousMasterKeyHex: string,
  ): Promise<{
    rewrappedSecrets: number;
    rewrappedVersions: number;
    rewrappedSettings: number;
    rewrappedTotpUsers: number;
    skippedAlreadyValid: number;
  }> {
    const cleanHex = previousMasterKeyHex.trim();
    if (!/^[a-fA-F0-9]{64}$/.test(cleanHex)) {
      throw new Error('previousMasterKeyHex must be 64 hex characters (256-bit Master KEK).');
    }

    const oldSvc = new EncryptionService(cleanHex);
    let rewrappedSecrets = 0;
    let rewrappedVersions = 0;
    let rewrappedSettings = 0;
    let rewrappedTotpUsers = 0;
    let skippedAlreadyValid = 0;

    const [secrets, versions, settings, users] = await Promise.all([
      prisma.secret.findMany({
        select: { id: true, encryptedData: true, encryptedDek: true, iv: true, authTag: true, dekIv: true, dekAuthTag: true },
      }),
      prisma.secretVersion.findMany({
        select: { id: true, encryptedData: true, encryptedDek: true, iv: true, authTag: true, dekIv: true, dekAuthTag: true },
      }),
      prisma.systemSetting.findMany({ where: { isSecret: true }, select: { key: true, value: true } }),
      prisma.user.findMany({ where: { totpSecretEncrypted: { not: null } }, select: { id: true, totpSecretEncrypted: true } }),
    ]);

    for (const s of secrets) {
      const liveCheck = encryptionService.decrypt(s.encryptedData, s.encryptedDek, s.iv, s.authTag, s.dekIv, s.dekAuthTag);
      if (liveCheck.keyValid) {
        skippedAlreadyValid += 1;
        continue;
      }
      const oldCheck = oldSvc.decrypt(s.encryptedData, s.encryptedDek, s.iv, s.authTag, s.dekIv, s.dekAuthTag);
      if (oldCheck.keyValid) {
        const nextEnc = encryptionService.encrypt(oldCheck.decryptedData);
        await prisma.secret.update({
          where: { id: s.id },
          data: {
            encryptedData: nextEnc.encryptedData,
            encryptedDek: nextEnc.encryptedDek,
            iv: nextEnc.iv,
            authTag: nextEnc.authTag,
            dekIv: nextEnc.dekIv,
            dekAuthTag: nextEnc.dekAuthTag,
          },
        });
        rewrappedSecrets += 1;
      }
    }

    for (const v of versions) {
      const liveCheck = encryptionService.decrypt(v.encryptedData, v.encryptedDek, v.iv, v.authTag, v.dekIv, v.dekAuthTag);
      if (liveCheck.keyValid) {
        skippedAlreadyValid += 1;
        continue;
      }
      const oldCheck = oldSvc.decrypt(v.encryptedData, v.encryptedDek, v.iv, v.authTag, v.dekIv, v.dekAuthTag);
      if (oldCheck.keyValid) {
        const nextEnc = encryptionService.encrypt(oldCheck.decryptedData);
        await prisma.secretVersion.update({
          where: { id: v.id },
          data: {
            encryptedData: nextEnc.encryptedData,
            encryptedDek: nextEnc.encryptedDek,
            iv: nextEnc.iv,
            authTag: nextEnc.authTag,
            dekIv: nextEnc.dekIv,
            dekAuthTag: nextEnc.dekAuthTag,
          },
        });
        rewrappedVersions += 1;
      }
    }

    for (const st of settings) {
      if (!st.value || !st.value.startsWith(ENC_SETTING_PREFIX)) continue;
      const liveRes = decryptSystemSettingRaw(st.value, true, encryptionService);
      if (liveRes.ok) {
        skippedAlreadyValid += 1;
        continue;
      }
      const oldRes = decryptSystemSettingRaw(st.value, true, oldSvc);
      if (oldRes.ok) {
        const nextEnc = ENC_SETTING_PREFIX + JSON.stringify(encryptionService.encrypt(oldRes.plain));
        await prisma.systemSetting.update({ where: { key: st.key }, data: { value: nextEnc, updatedBy: actorId } });
        rewrappedSettings += 1;
      }
    }

    for (const u of users) {
      if (!u.totpSecretEncrypted) continue;
      try {
        const p = JSON.parse(u.totpSecretEncrypted);
        const liveRes = encryptionService.decrypt(p.encryptedData, p.encryptedDek, p.iv, p.authTag, p.dekIv, p.dekAuthTag);
        if (liveRes.keyValid) {
          skippedAlreadyValid += 1;
          continue;
        }
        const oldRes = oldSvc.decrypt(p.encryptedData, p.encryptedDek, p.iv, p.authTag, p.dekIv, p.dekAuthTag);
        if (oldRes.keyValid) {
          const nextJson = JSON.stringify(encryptionService.encrypt(oldRes.decryptedData));
          await prisma.user.update({ where: { id: u.id }, data: { totpSecretEncrypted: nextJson } });
          rewrappedTotpUsers += 1;
        }
      } catch {
        // Ignore malformed legacy entry
      }
    }

    await systemSettingsService.reloadFromDb();

    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'KEK_REWRAP',
      resourceType: 'SYSTEM_SETTING',
      resourceId: 'ENCRYPTION_MASTER_KEY',
      metadata: {
        rewrappedSecrets,
        rewrappedVersions,
        rewrappedSettings,
        rewrappedTotpUsers,
        skippedAlreadyValid,
      },
    });

    return {
      rewrappedSecrets,
      rewrappedVersions,
      rewrappedSettings,
      rewrappedTotpUsers,
      skippedAlreadyValid,
    };
  }
}

export const backupService = new BackupService();
