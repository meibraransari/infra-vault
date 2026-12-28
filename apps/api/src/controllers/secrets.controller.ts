/**
 * Secrets & Vault Credentials Controller
 *
 * Rules:
 * 1. Memory-Only: Decrypted secrets/credentials exist ONLY in RAM, never logged
 * 2. Strict Scoping: Enforces Organization -> Project -> Environment -> Folder boundaries
 * 3. No Leakage: Ciphertext and plaintext omitted from list endpoints
 * 4. Dual Auth: Supports both JWT (human) and Passport (machine) actors
 * 5. Complete Audit Trail: Records LIST, CREATE, ACCESS_VALUE, UPDATE, ROTATE, DELETE, BULK_IMPORT
 */

import { Request, Response } from 'express';
import { generateKeyPairSync } from 'crypto';
import { SecretService } from '../services/secret-service';
import { MachineIdentityService } from '../services/machine-identity.service';
import { vaultStructureService } from '../services/vault-structure.service';
import { systemSettingsService } from '../services/system-settings.service';
import { cacheService } from '../services/cache.service';
import { ZodSchema } from '../schemas/secret-schema';
import { environmentSchema, folderPathSchema, secretNameSchema, tenantIdSchema, uuidSchema } from '../schemas/common-schema';
import { AuthContext } from '../middlewares/auth';
import { getAuthContext } from '../utils/request';
import { assertProjectAccess } from '../utils/project-access';
import { computeRuntimeBundleEtag, flattenCredentialToEnvVars } from '../utils/runtime-bundle';
import { logger } from '../utils/logger';
import prisma from '../lib/prisma';

const secretService = new SecretService();

function assertMachineScope(
  authCtx: AuthContext,
  environment: string,
  action: 'read' | 'write',
): { allowed: true } | { allowed: false; error: string } {
  if (authCtx.actorType !== 'MACHINE_IDENTITY') return { allowed: true };
  const required = `${environment}:${action}`;
  const scopes = authCtx.scopes || [];
  if (!MachineIdentityService.canAccess(scopes, required)) {
    return { allowed: false, error: `Forbidden: Passport lacks scope '${required}'` };
  }
  return { allowed: true };
}

// ─── Vault Project-Scoped Endpoints (/api/v1/vault/:projectId/...) ─────────

/** GET /api/v1/vault/:projectId/summary */
export async function getVaultSummary(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  if (!projCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER');
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const project = await prisma.project.findUnique({
      where: { id: access.projectId },
      select: { id: true, name: true, slug: true, description: true, environmentDefaults: true },
    });

    const envDetails = await vaultStructureService.listEnvironments(access.tenantId, access.projectId);
    const dbFolders = await prisma.vaultFolder.findMany({
      where: { tenantId: access.tenantId, projectId: access.projectId },
      select: { path: true, envSlug: true },
      orderBy: { path: 'asc' },
    });

    const secrets = await prisma.secret.findMany({
      where: { tenantId: access.tenantId, projectId: access.projectId, isDeleted: false },
      select: { environment: true, folderPath: true, credentialType: true },
    });

    const envSet = new Set<string>(envDetails.map(e => e.slug));
    const folderSet = new Set<string>(dbFolders.map(f => f.path));
    const envCounts: Record<string, number> = {};
    const typeCounts: Record<string, number> = {};

    for (const s of secrets) {
      envSet.add(s.environment);
      if (s.folderPath) folderSet.add(s.folderPath);
      envCounts[s.environment] = (envCounts[s.environment] || 0) + 1;
      typeCounts[s.credentialType] = (typeCounts[s.credentialType] || 0) + 1;
    }

    res.json({
      project,
      environments: Array.from(envSet),
      environmentDetails: envDetails,
      folders: Array.from(folderSet).sort(),
      envCounts,
      typeCounts,
      totalCredentials: secrets.length,
    });
  } catch {
    res.status(500).json({ error: 'Failed to load vault summary' });
  }
}

/** GET /api/v1/vault/:projectId/environments/:environment/secrets */
export async function listVaultCredentials(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  if (!projCheck.success || !envCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or environment' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER');
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const folderPath = typeof req.query.folderPath === 'string' ? req.query.folderPath : undefined;

  const listScopeCheck = assertMachineScope(authCtx, envCheck.data, 'read');
  if (!listScopeCheck.allowed) {
    res.status(403).json({ error: listScopeCheck.error });
    return;
  }

  try {
    const items = await secretService.getSecrets(
      access.tenantId,
      envCheck.data,
      undefined,
      access.projectId,
      folderPath,
    );

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'LIST',
      'BATCH',
      { environment: envCheck.data, projectId: access.projectId, count: items.length },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    res.json({ data: items });
  } catch {
    res.status(500).json({ error: 'Failed to list credentials' });
  }
}

/** POST /api/v1/vault/:projectId/environments/:environment/secrets */
export async function createVaultCredential(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  if (!projCheck.success || !envCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or environment' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'EDITOR', ['manage_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const writeScopeCheck = assertMachineScope(authCtx, envCheck.data, 'write');
  if (!writeScopeCheck.allowed) {
    res.status(403).json({ error: writeScopeCheck.error });
    return;
  }

  try {
    const validated = ZodSchema.secret.create(req.body);
    const created = await secretService.createSecret(access.tenantId, envCheck.data, {
      name: validated.name,
      value: validated.value,
      payload: validated.payload,
      credentialType: validated.credentialType,
      folderPath: validated.folderPath,
      description: validated.description,
      metadata: validated.metadata,
      ownerId: authCtx.actorType === 'USER' ? authCtx.actorId : undefined,
      projectId: access.projectId,
    });

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'CREATE',
      created.name,
      {
        environment: envCheck.data,
        credentialType: created.credentialType,
        folderPath: created.folderPath,
        secretId: created.id,
      },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    await cacheService.deleteByPrefix(`secrets:${access.tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${access.tenantId}:`);

    res.status(201).json({
      secret: {
        id: created.id,
        name: created.name,
        credentialType: created.credentialType,
        folderPath: created.folderPath,
        description: created.description,
        version: created.version,
        environment: created.environment,
        projectId: created.projectId,
        createdAt: created.createdAt,
        updatedAt: created.updatedAt,
        sharedCount: 0,
        isShared: false,
      },
    });
  } catch (err: any) {
    if (err.name === 'ZodError') {
      res.status(400).json({ error: 'Validation failed', details: err.errors });
      return;
    }
    if (err.code === 'P2002') {
      res.status(409).json({ error: 'A credential with this name already exists in this folder and environment' });
      return;
    }
    logger.error('[Vault:Create] Error', { code: err.code || err.name || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** GET /api/v1/vault/:projectId/secrets/:secretId/value */
export async function getVaultCredentialValue(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER', ['read_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const existingMeta = await secretService.getSecretById(access.tenantId, secCheck.data, access.projectId);
    const readScopeCheck = assertMachineScope(authCtx, existingMeta.environment, 'read');
    if (!readScopeCheck.allowed) {
      res.status(403).json({ error: readScopeCheck.error });
      return;
    }

    const detail = await secretService.getDecryptedSecretDetailById(
      access.tenantId,
      secCheck.data,
      access.projectId,
    );

    let resolvedValue = detail.value;
    if (req.query.resolve === 'true' && typeof detail.value === 'string' && !detail.payload) {
      resolvedValue = await secretService.resolveReferences(
        access.tenantId,
        access.projectId,
        detail.environment,
        detail.value,
      );
    }

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'ACCESS_VALUE',
      detail.name,
      {
        secretId: detail.id,
        environment: detail.environment,
        folderPath: detail.folderPath,
        credentialType: detail.credentialType,
      },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.json({ ...detail, value: resolvedValue });
  } catch (err: any) {
    if (err.message === 'Secret not found') {
      res.status(404).json({ error: 'Credential not found' });
      return;
    }
    res.status(500).json({ error: 'Failed to decrypt credential' });
  }
}

/** GET /api/v1/projects/:projectId/environments/:environment/secrets/:secretName/value */
export async function getProjectCredentialValueByName(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  const nameCheck = secretNameSchema.safeParse(req.params.secretName);
  if (!projCheck.success || !envCheck.success || !nameCheck.success) {
    res.status(400).json({ error: 'Invalid projectId, environment, or secretName' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER', ['read_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const readScopeCheck = assertMachineScope(authCtx, envCheck.data, 'read');
  if (!readScopeCheck.allowed) {
    res.status(403).json({ error: readScopeCheck.error });
    return;
  }

  const folderPath = typeof req.query.folderPath === 'string' ? req.query.folderPath : undefined;

  try {
    const meta = await secretService.getSecret(
      access.tenantId,
      envCheck.data,
      nameCheck.data,
      access.projectId,
      folderPath,
    );

    const detail = await secretService.getDecryptedSecretDetailById(
      access.tenantId,
      meta.id,
      access.projectId,
    );

    let resolvedValue = detail.value;
    if (req.query.resolve === 'true' && typeof detail.value === 'string' && !detail.payload) {
      resolvedValue = await secretService.resolveReferences(
        access.tenantId,
        access.projectId,
        detail.environment,
        detail.value,
      );
    }

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'ACCESS_VALUE',
      detail.name,
      {
        accessedVia: authCtx.actorType === 'MACHINE_IDENTITY' ? 'CLI/Passport API' : 'Project API',
        secretId: detail.id,
        environment: detail.environment,
        folderPath: detail.folderPath,
        credentialType: detail.credentialType,
      },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.json({ ...detail, value: resolvedValue });
  } catch (err: any) {
    if (err.message === 'Secret not found') {
      res.status(404).json({ error: 'Credential not found' });
      return;
    }
    res.status(500).json({ error: 'Failed to decrypt credential' });
  }
}

/** PUT /api/v1/vault/:projectId/secrets/:secretId */
export async function updateVaultCredential(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'EDITOR', ['manage_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const existingMeta = await secretService.getSecretById(access.tenantId, secCheck.data, access.projectId);
    const writeScopeCheck = assertMachineScope(authCtx, existingMeta.environment, 'write');
    if (!writeScopeCheck.allowed) {
      res.status(403).json({ error: writeScopeCheck.error });
      return;
    }

    const validated = ZodSchema.secret.update(req.body);
    const updated = await secretService.updateSecretById(
      access.tenantId,
      secCheck.data,
      validated,
      access.projectId,
      authCtx.actorId,
    );

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'UPDATE',
      updated.name,
      {
        secretId: updated.id,
        environment: updated.environment,
        folderPath: updated.folderPath,
        newVersion: updated.version,
      },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    await cacheService.deleteByPrefix(`secrets:${access.tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${access.tenantId}:`);

    res.json({ secret: updated });
  } catch (err: any) {
    if (err.name === 'ZodError') {
      res.status(400).json({ error: 'Validation failed', details: err.errors });
      return;
    }
    if (err.message === 'Secret not found') {
      res.status(404).json({ error: 'Credential not found' });
      return;
    }
    if (err.code === 'P2002') {
      res.status(409).json({ error: 'Target folder already has a credential with that name' });
      return;
    }
    res.status(500).json({ error: 'Failed to update credential' });
  }
}

/** DELETE /api/v1/vault/:projectId/secrets/:secretId */
export async function deleteVaultCredential(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'ADMIN', ['delete_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const existing = await secretService.getSecretById(access.tenantId, secCheck.data, access.projectId);
    const deleteScopeCheck = assertMachineScope(authCtx, existing.environment, 'write');
    if (!deleteScopeCheck.allowed) {
      res.status(403).json({ error: deleteScopeCheck.error });
      return;
    }
    await secretService.softDeleteSecretById(access.tenantId, secCheck.data, access.projectId, authCtx.actorId);

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'DELETE',
      existing.name,
      { secretId: existing.id, environment: existing.environment, folderPath: existing.folderPath },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    await cacheService.deleteByPrefix(`secrets:${access.tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${access.tenantId}:`);

    res.json({ success: true });
  } catch (err: any) {
    if (err.message === 'Secret not found') {
      res.status(404).json({ error: 'Credential not found' });
      return;
    }
    res.status(500).json({ error: 'Failed to delete credential' });
  }
}

/** GET /api/v1/vault/:projectId/secrets/:secretId/versions */
export async function listVaultSecretVersions(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER');
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const versions = await secretService.listSecretVersions(access.tenantId, secCheck.data, access.projectId);
    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'SECRET_VERSION_LIST',
      secCheck.data,
      { count: versions.length },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );
    res.json({ data: versions });
  } catch (err: any) {
    if (err.message === 'Secret not found') {
      res.status(404).json({ error: 'Credential not found' });
      return;
    }
    res.status(500).json({ error: 'Failed to list versions' });
  }
}

/** GET /api/v1/vault/:projectId/secrets/:secretId/versions/:version/value */
export async function getVaultSecretVersionValue(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  const versionNum = Number(req.params.version);
  if (!projCheck.success || !secCheck.success || !Number.isInteger(versionNum) || versionNum < 1) {
    res.status(400).json({ error: 'Invalid projectId, secretId, or version' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER', ['read_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const detail = await secretService.getDecryptedSecretVersion(
      access.tenantId,
      secCheck.data,
      versionNum,
      access.projectId,
    );

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'ACCESS_VALUE',
      detail.name,
      {
        secretId: detail.id,
        environment: detail.environment,
        folderPath: detail.folderPath,
        version: detail.version,
      },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.json(detail);
  } catch (err: any) {
    if (err.message === 'Secret not found' || err.message === 'Target version not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to decrypt version' });
  }
}

/** POST /api/v1/vault/:projectId/secrets/:secretId/versions/:version/activate */
export async function activateVaultSecretVersion(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  const versionNum = Number(req.params.version);
  if (!projCheck.success || !secCheck.success || !Number.isInteger(versionNum) || versionNum < 1) {
    res.status(400).json({ error: 'Invalid projectId, secretId, or version' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'EDITOR', ['rotate_secrets', 'manage_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const updated = await secretService.activateSecretVersion(
      access.tenantId,
      secCheck.data,
      versionNum,
      access.projectId,
      authCtx.actorId,
    );

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'VERSION_ACTIVATE',
      updated.name,
      {
        secretId: updated.id,
        activatedVersion: updated.activatedVersion,
        previousVersion: updated.previousVersion,
      },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    await cacheService.deleteByPrefix(`secrets:${access.tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${access.tenantId}:`);

    res.json({ secret: updated });
  } catch (err: any) {
    if (err.message === 'Secret not found' || err.message === 'Target version not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to activate credential version' });
  }
}

/** POST /api/v1/vault/:projectId/secrets/:secretId/versions/:version/rollback */
export async function rollbackVaultSecretVersion(req: Request, res: Response): Promise<void> {
  return activateVaultSecretVersion(req, res);
}

/** GET /api/v1/vault/:projectId/diff */
export async function getVaultDiffMatrix(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  if (!projCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER');
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const envsParam = typeof req.query.envs === 'string'
    ? req.query.envs.split(',').map(s => s.trim()).filter(Boolean)
    : undefined;

  try {
    const diff = await secretService.getDiffMatrix(access.tenantId, access.projectId, envsParam);
    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'VAULT_DIFF',
      access.projectId,
      { environments: envsParam || diff.environments || [] },
      authCtx.actorType,
      'PROJECT',
      access.projectId,
    );
    res.json(diff);
  } catch {
    res.status(500).json({ error: 'Failed to compute environment diff' });
  }
}

/** POST /api/v1/vault/tools/generate-ssh */
export async function generateSshKeypairTool(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  try {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    if (authCtx.tenantId) {
      await secretService.logAudit(
        authCtx.tenantId,
        authCtx.actorId,
        'SSH_KEYGEN',
        'ED25519',
        { algorithm: 'ED25519' },
        authCtx.actorType,
        'SECRET',
      );
    }
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.json({ algorithm: 'ED25519', publicKey, privateKey });
  } catch {
    res.status(500).json({ error: 'Failed to generate SSH keypair' });
  }
}

/** POST /api/v1/vault/:projectId/environments/:environment/import */
export async function bulkImportEnv(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  if (!projCheck.success || !envCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or environment' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'EDITOR', ['manage_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const bulkScopeCheck = assertMachineScope(authCtx, envCheck.data, 'write');
  if (!bulkScopeCheck.allowed) {
    res.status(403).json({ error: bulkScopeCheck.error });
    return;
  }

  const entries = Array.isArray(req.body?.entries) ? req.body.entries : [];
  const folderPath = typeof req.body?.folderPath === 'string' ? req.body.folderPath : '';
  if (entries.length === 0 || entries.length > 100) {
    res.status(400).json({ error: 'Provide between 1 and 100 entries' });
    return;
  }

  let createdCount = 0;
  let skippedCount = 0;
  const errors: string[] = [];

  for (const item of entries) {
    try {
      const validated = ZodSchema.secret.create({
        name: item.name,
        value: item.value,
        credentialType: item.credentialType || 'ENV_VAR',
        folderPath,
        metadata: item.metadata || {},
      });
      await secretService.createSecret(access.tenantId, envCheck.data, {
        name: validated.name,
        value: validated.value,
        credentialType: validated.credentialType,
        folderPath: validated.folderPath,
        metadata: validated.metadata,
        ownerId: authCtx.actorType === 'USER' ? authCtx.actorId : undefined,
        projectId: access.projectId,
      });
      createdCount++;
    } catch (err: any) {
      skippedCount++;
      if (err?.code !== 'P2002') {
        errors.push(`${item?.name || 'unknown'}: ${err?.message || 'invalid'}`);
      }
    }
  }

  await secretService.logAudit(
    access.tenantId,
    authCtx.actorId,
    'BULK_IMPORT',
    envCheck.data,
    { environment: envCheck.data, folderPath, createdCount, skippedCount },
    authCtx.actorType,
    'SECRET',
    access.projectId,
  );

  res.status(201).json({ createdCount, skippedCount, errors });
}

// ─── Legacy /api/v1/secrets/:tenantId/envs/:environment/... Endpoints ───────

/** POST /:tenantId/envs/:environment/secrets */
export async function createSecret(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, environment } = req.params;
    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    const envCheck = environmentSchema.safeParse(environment);
    if (!tenantCheck.success || !envCheck.success) {
      res.status(400).json({ error: 'Invalid tenantId or environment' });
      return;
    }

    const validatedData = ZodSchema.secret.create(req.body);
    const authCtx = getAuthContext(req);

    const secret = await secretService.createSecret(tenantCheck.data, envCheck.data, {
      name: validatedData.name,
      value: validatedData.value,
      payload: validatedData.payload,
      credentialType: validatedData.credentialType,
      folderPath: validatedData.folderPath,
      description: validatedData.description,
      metadata: validatedData.metadata,
      ownerId: authCtx.actorType === 'USER' ? authCtx.actorId : undefined,
    });

    await secretService.logAudit(
      tenantCheck.data,
      authCtx.actorId,
      'CREATE',
      secret.name,
      { environment: envCheck.data, secretName: secret.name },
      authCtx.actorType,
      'SECRET',
      secret.projectId,
    );
    await cacheService.deleteByPrefix(`secrets:${tenantCheck.data}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${tenantCheck.data}:`);

    logger.audit('Secret created', { tenantId, environment, name: secret.name });

    res.status(201).json({
      secret: {
        id: secret.id,
        name: secret.name,
        credentialType: secret.credentialType,
        folderPath: secret.folderPath,
        version: secret.version,
        environment,
        createdAt: secret.createdAt,
      },
    });
  } catch (err: any) {
    if (err.name === 'ZodError') {
      res.status(400).json({ error: 'Validation failed', details: err.errors });
      return;
    }
    if (err.code === 'P2002') {
      res.status(409).json({ error: 'Secret name already exists in this environment' });
      return;
    }
    logger.error('[Secrets:Create] Error', { code: err.code || err.name || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** GET /:tenantId/envs/:environment/secrets */
export async function listSecrets(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, environment } = req.params;
    const authCtx = getAuthContext(req);
    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    const envCheck = environmentSchema.safeParse(environment);
    if (!tenantCheck.success || !envCheck.success) {
      res.status(400).json({ error: 'Invalid tenantId or environment' });
      return;
    }

    const cacheKey = `secrets:${tenantCheck.data}:${envCheck.data}:list`;
    const cached = await cacheService.getJSON<{ data: Array<Record<string, unknown>> }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }

    const secrets = await secretService.getSecrets(tenantCheck.data, envCheck.data);

    await secretService.logAudit(
      tenantCheck.data,
      authCtx.actorId,
      'LIST',
      'BATCH',
      { environment: envCheck.data, count: secrets.length },
      authCtx.actorType,
    );

    const payload = { data: secrets };
    await cacheService.setJSON(cacheKey, payload, 30);

    res.json(payload);
  } catch (err: any) {
    logger.error('[Secrets:List] Error', { code: err.code || err.name || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** GET /:tenantId/envs/:environment/secrets/:secretName/value */
export async function getSecretValue(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, environment, secretName } = req.params;
    const authCtx = getAuthContext(req);
    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    const envCheck = environmentSchema.safeParse(environment);
    const nameCheck = secretNameSchema.safeParse(secretName);
    if (!tenantCheck.success || !envCheck.success || !nameCheck.success) {
      res.status(400).json({ error: 'Invalid path parameters' });
      return;
    }

    const plaintextValue = await secretService.getDecryptedSecret(
      tenantCheck.data,
      envCheck.data,
      nameCheck.data,
    );

    await secretService.logAudit(
      tenantCheck.data,
      authCtx.actorId,
      'ACCESS_VALUE',
      nameCheck.data,
      { accessedVia: authCtx.actorType === 'MACHINE_IDENTITY' ? 'CLI/Passport' : 'API', environment: envCheck.data },
      authCtx.actorType,
    );

    logger.audit('Secret value accessed', { tenantId, environment, secretName, actor: authCtx.actorType });

    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.json({ value: plaintextValue });
  } catch (err: any) {
    if (err.message === 'Secret not found' || err.message === 'Secret has been deleted') {
      res.status(404).json({ error: 'Secret not found' });
      return;
    }
    logger.error('[Secrets:GetValue] Secure retrieval failed');
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** PUT /:tenantId/envs/:environment/secrets/:secretName/rotate */
export async function rotateSecret(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, environment, secretName } = req.params;
    const { newValue } = req.body || {};
    const authCtx = getAuthContext(req);
    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    const envCheck = environmentSchema.safeParse(environment);
    const nameCheck = secretNameSchema.safeParse(secretName);
    if (!tenantCheck.success || !envCheck.success || !nameCheck.success) {
      res.status(400).json({ error: 'Invalid path parameters' });
      return;
    }

    const result = newValue
      ? await secretService.rotateSecretWithValue(tenantCheck.data, envCheck.data, nameCheck.data, newValue)
      : await secretService.rotateSecret(tenantCheck.data, envCheck.data, nameCheck.data);

    await secretService.logAudit(
      tenantCheck.data,
      authCtx.actorId,
      'ROTATE',
      nameCheck.data,
      { environment: envCheck.data, newVersion: result.version },
      authCtx.actorType,
    );
    await cacheService.deleteByPrefix(`secrets:${tenantCheck.data}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${tenantCheck.data}:`);

    logger.audit('Secret rotated', { tenantId, environment, secretName, version: result.version });

    res.json(result);
  } catch (err: any) {
    if (err.message === 'Secret not found') {
      res.status(404).json({ error: 'Secret not found' });
      return;
    }
    logger.error('[Secrets:Rotate] Error', { code: err.code || err.name || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** DELETE /:tenantId/envs/:environment/secrets/:secretName */
export async function deleteSecret(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, environment, secretName } = req.params;
    const authCtx = getAuthContext(req);
    const tenantCheck = tenantIdSchema.safeParse(tenantId);
    const envCheck = environmentSchema.safeParse(environment);
    const nameCheck = secretNameSchema.safeParse(secretName);
    if (!tenantCheck.success || !envCheck.success || !nameCheck.success) {
      res.status(400).json({ error: 'Invalid path parameters' });
      return;
    }

    await secretService.logAudit(
      tenantCheck.data,
      authCtx.actorId,
      'DELETE',
      nameCheck.data,
      { environment: envCheck.data, reason: 'User initiated deletion' },
      authCtx.actorType,
    );

    await secretService.softDeleteSecret(tenantCheck.data, envCheck.data, nameCheck.data, undefined, undefined, authCtx.actorId);
    await cacheService.deleteByPrefix(`secrets:${tenantCheck.data}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${tenantCheck.data}:`);

    logger.audit('Secret deleted', { tenantId, environment, secretName });

    res.json({ success: true, message: 'Secret soft-deleted' });
  } catch (err: any) {
    if (err.message === 'Secret not found') {
      res.status(404).json({ error: 'Secret not found' });
      return;
    }
    logger.error('[Secrets:Delete] Error', { code: err.code || err.name || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

// ─── Vault Trash & Restore Bin (/api/v1/vault/:projectId/trash) ─────────────

/** GET /api/v1/vault/:projectId/trash */
export async function listVaultTrash(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  if (!projCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'EDITOR');
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const data = await secretService.listDeletedSecrets(access.tenantId, access.projectId);
    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'VAULT_TRASH_LIST',
      access.projectId,
      { count: data.length },
      authCtx.actorType,
      'PROJECT',
      access.projectId,
    );
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list deleted credentials' });
  }
}

/** POST /api/v1/vault/:projectId/secrets/:secretId/restore */
export async function restoreVaultCredential(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'EDITOR', ['manage_secrets', 'delete_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const restored = await secretService.restoreDeletedSecret(
      access.tenantId,
      secCheck.data,
      access.projectId,
    );

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'SECRET_RESTORE',
      restored.name,
      {
        secretId: restored.id,
        environment: restored.environment,
        folderPath: restored.folderPath,
        renamedDueToConflict: restored.renamedDueToConflict,
      },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    await cacheService.deleteByPrefix(`secrets:${access.tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${access.tenantId}:`);

    res.json({ secret: restored });
  } catch (err: any) {
    if (err.message === 'Deleted credential not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to restore credential' });
  }
}

/** DELETE /api/v1/vault/:projectId/secrets/:secretId/purge */
export async function purgeVaultCredential(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const secCheck = uuidSchema.safeParse(req.params.secretId);
  if (!projCheck.success || !secCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or secretId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'ADMIN', ['delete_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const purged = await secretService.purgeDeletedSecret(
      access.tenantId,
      secCheck.data,
      access.projectId,
    );

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'SECRET_PURGE',
      purged.originalName,
      {
        secretId: purged.id,
        environment: purged.environment,
        folderPath: purged.folderPath,
      },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    res.json({ success: true, purged });
  } catch (err: any) {
    if (err.message === 'Deleted credential not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to permanently delete credential' });
  }
}

/** POST /api/v1/projects/:projectId/environments/:environment/runtime-bundle */
export async function getProjectRuntimeBundle(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  if (!projCheck.success || !envCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or environment' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER', ['read_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const readScopeCheck = assertMachineScope(authCtx, envCheck.data, 'read');
  if (!readScopeCheck.allowed) {
    res.status(403).json({ error: readScopeCheck.error });
    return;
  }

  const rawFolder = typeof req.body?.folderPath === 'string'
    ? req.body.folderPath
    : typeof req.query?.folderPath === 'string'
      ? req.query.folderPath
      : undefined;
  const folderPath = rawFolder ? rawFolder.replace(/^\/+|\/+$/g, '').replace(/\/+/g, '/') : undefined;
  const shouldResolve = req.body?.resolve !== false && req.query?.resolve !== 'false';

  try {
    const secretsMeta = await prisma.secret.findMany({
      where: {
        tenantId: access.tenantId,
        projectId: access.projectId,
        environment: envCheck.data,
        isDeleted: false,
        ...(folderPath
          ? {
              OR: [
                { folderPath },
                { folderPath: { startsWith: `${folderPath}/` } },
              ],
            }
          : {}),
      },
      orderBy: { name: 'asc' },
      select: { id: true, name: true, version: true, folderPath: true, updatedAt: true },
    });

    const etag = computeRuntimeBundleEtag(secretsMeta, { folderPath, shouldResolve });
    const rawIfNoneMatch =
      (typeof req.headers['if-none-match'] === 'string' ? req.headers['if-none-match'] : '') ||
      (typeof req.body?.etag === 'string' ? req.body.etag : '') ||
      (typeof req.query?.etag === 'string' ? req.query.etag : '');
    const cleanClientEtag = rawIfNoneMatch.trim().replace(/^W\//, '').replace(/^"|"$/g, '');

    res.setHeader('ETag', `"${etag}"`);
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('Pragma', 'no-cache');

    if (cleanClientEtag && cleanClientEtag === etag) {
      res.status(304).end();
      return;
    }

    const variables: Record<string, string> = {};
    const credentials: Array<{
      id: string;
      name: string;
      credentialType: string;
      folderPath: string;
      version: number;
      value: string;
      payload: Record<string, unknown> | null;
    }> = [];

    for (const meta of secretsMeta) {
      const detail = await secretService.getDecryptedSecretDetailById(
        access.tenantId,
        meta.id,
        access.projectId,
      );

      let resolvedValue = detail.value;
      if (shouldResolve && typeof detail.value === 'string' && !detail.payload) {
        resolvedValue = await secretService.resolveReferences(
          access.tenantId,
          access.projectId,
          detail.environment,
          detail.value,
        );
      }

      credentials.push({
        id: detail.id,
        name: detail.name,
        credentialType: detail.credentialType,
        folderPath: detail.folderPath,
        version: detail.version,
        value: resolvedValue,
        payload: detail.payload,
      });

      flattenCredentialToEnvVars(
        {
          name: detail.name,
          credentialType: detail.credentialType,
          value: resolvedValue,
          payload: detail.payload,
        },
        variables,
      );
    }

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'RUNTIME_BUNDLE_FETCH',
      envCheck.data,
      {
        environment: envCheck.data,
        folderPath: folderPath || null,
        credentialCount: credentials.length,
        variableCount: Object.keys(variables).length,
        etag,
      },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    res.json({
      projectId: access.projectId,
      environment: envCheck.data,
      folderPath: folderPath || null,
      etag,
      count: credentials.length,
      variables,
      credentials,
    });
  } catch (err: any) {
    logger.error('[Vault:RuntimeBundle] Failed', { code: err?.code || 'unknown' });
    res.status(500).json({ error: 'Failed to assemble runtime secret bundle' });
  }
}

/** POST /api/v1/vault/:projectId/secrets/bulk-move */
export async function bulkMoveVaultCredentials(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  if (!projCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'EDITOR', ['manage_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const rawIds = Array.isArray(req.body?.secretIds) ? req.body.secretIds : [];
  const secretIds: string[] = [];
  for (const id of rawIds) {
    const check = uuidSchema.safeParse(id);
    if (check.success && !secretIds.includes(check.data)) {
      secretIds.push(check.data);
    }
  }
  if (secretIds.length === 0 || secretIds.length > 200) {
    res.status(400).json({ error: 'Provide 1 to 200 valid secretIds' });
    return;
  }

  const folderCheck = folderPathSchema.safeParse(typeof req.body?.folderPath === 'string' ? req.body.folderPath : '');
  if (!folderCheck.success) {
    res.status(400).json({ error: 'Invalid target folderPath' });
    return;
  }
  const targetFolder = folderCheck.data;

  try {
    const targets = await prisma.secret.findMany({
      where: {
        id: { in: secretIds },
        tenantId: access.tenantId,
        projectId: access.projectId,
        isDeleted: false,
      },
      select: { id: true, name: true, environment: true, folderPath: true },
    });

    if (targets.length === 0) {
      res.status(404).json({ error: 'No matching credentials found' });
      return;
    }

    // Ensure folder metadata exists if targetFolder is non-empty
    if (targetFolder) {
      const uniqueEnvs = Array.from(new Set(targets.map(t => t.environment)));
      for (const envSlug of uniqueEnvs) {
        await prisma.vaultFolder.upsert({
          where: { projectId_envSlug_path: { projectId: access.projectId, envSlug, path: targetFolder } },
          create: {
            tenantId: access.tenantId,
            projectId: access.projectId,
            envSlug,
            path: targetFolder,
          },
          update: {},
        });
      }
    }

    let movedCount = 0;
    const skipped: string[] = [];
    for (const s of targets) {
      if (s.folderPath === targetFolder) continue;
      const collision = await prisma.secret.findFirst({
        where: {
          tenantId: access.tenantId,
          projectId: access.projectId,
          environment: s.environment,
          folderPath: targetFolder,
          name: s.name,
          isDeleted: false,
          id: { not: s.id },
        },
        select: { id: true },
      });
      if (collision) {
        skipped.push(s.name);
        continue;
      }
      await prisma.secret.update({
        where: { id: s.id },
        data: { folderPath: targetFolder },
      });
      movedCount += 1;
    }

    await cacheService.deleteByPrefix(`secrets:${access.tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${access.tenantId}:`);

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'BULK_MOVE',
      access.projectId,
      { targetFolder, movedCount, skipped },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    res.json({ success: true, movedCount, skipped, targetFolder });
  } catch {
    res.status(500).json({ error: 'Failed to move credentials' });
  }
}

/** POST /api/v1/vault/:projectId/secrets/bulk-delete */
export async function bulkDeleteVaultCredentials(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  if (!projCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'ADMIN', ['delete_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const rawIds = Array.isArray(req.body?.secretIds) ? req.body.secretIds : [];
  const secretIds: string[] = [];
  for (const id of rawIds) {
    const check = uuidSchema.safeParse(id);
    if (check.success && !secretIds.includes(check.data)) {
      secretIds.push(check.data);
    }
  }
  if (secretIds.length === 0 || secretIds.length > 200) {
    res.status(400).json({ error: 'Provide 1 to 200 valid secretIds' });
    return;
  }

  try {
    const targets = await prisma.secret.findMany({
      where: {
        id: { in: secretIds },
        tenantId: access.tenantId,
        projectId: access.projectId,
        isDeleted: false,
      },
      select: { id: true, name: true },
    });

    if (targets.length === 0) {
      res.status(404).json({ error: 'No matching active credentials found' });
      return;
    }

    const now = new Date();
    const ts = Date.now();
    await prisma.$transaction(async tx => {
      for (let i = 0; i < targets.length; i += 1) {
        const t = targets[i];
        await tx.secret.update({
          where: { id: t.id },
          data: {
            isDeleted: true,
            deletedAt: now,
            deletedById: authCtx.actorId,
            name: `${t.name}__deleted_${ts}${i}`,
          },
        });
      }
    });
    const del = { count: targets.length };

    await cacheService.deleteByPrefix(`secrets:${access.tenantId}:`);
    await cacheService.deleteByPrefix(`tenant-secrets:${access.tenantId}:`);

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'BULK_DELETE',
      access.projectId,
      { deletedCount: del.count, secretNames: targets.map(t => t.name).slice(0, 25) },
      authCtx.actorType,
      'SECRET',
      access.projectId,
    );

    res.json({ success: true, deletedCount: del.count });
  } catch {
    res.status(500).json({ error: 'Failed to delete credentials' });
  }
}

/** GET /api/v1/vault/:projectId/inventory — Metadata-only secret inventory report (JSON or CSV, zero plaintext) */
export async function exportVaultInventory(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  if (!projCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER');
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const rawEnv = typeof req.query.environment === 'string' && req.query.environment.trim()
    ? req.query.environment.trim()
    : undefined;
  if (rawEnv) {
    const envCheck = environmentSchema.safeParse(rawEnv);
    if (!envCheck.success) {
      res.status(400).json({ error: 'Invalid environment filter' });
      return;
    }
    const sc = assertMachineScope(authCtx, envCheck.data, 'read');
    if (!sc.allowed) {
      res.status(403).json({ error: sc.error });
      return;
    }
  }

  const format = typeof req.query.format === 'string' && req.query.format.trim().toLowerCase() === 'csv'
    ? 'csv'
    : 'json';

  try {
    const now = Date.now();
    const defaultRot = systemSettingsService.getNumber('DEFAULT_ROTATION_DAYS', 90);
    const [project, rows] = await Promise.all([
      prisma.project.findUnique({ where: { id: access.projectId }, select: { id: true, name: true, slug: true } }),
      prisma.secret.findMany({
        where: {
          tenantId: access.tenantId,
          projectId: access.projectId,
          isDeleted: false,
          ...(rawEnv ? { environment: rawEnv } : {}),
        },
        orderBy: [{ environment: 'asc' }, { folderPath: 'asc' }, { name: 'asc' }],
        select: {
          id: true,
          name: true,
          credentialType: true,
          environment: true,
          folderPath: true,
          version: true,
          metadata: true,
          createdAt: true,
          updatedAt: true,
          _count: {
            select: {
              shares: { where: { revokedAt: null, expiresAt: { gt: new Date() } } },
            },
          },
        },
      }),
    ]);

    const filteredRows = authCtx.actorType === 'MACHINE_IDENTITY'
      ? rows.filter(r => assertMachineScope(authCtx, r.environment, 'read').allowed)
      : rows;

    const inventory = filteredRows.map(r => {
      const meta = (r.metadata as Record<string, unknown> | null) || null;
      const metaRot = Number(meta?.rotationDays);
      const rotDays = Number.isFinite(metaRot) && metaRot > 0 ? metaRot : defaultRot;
      let rotationStatus = 'OK';
      let daysRemaining: number | null = null;
      if (Number.isFinite(rotDays) && rotDays > 0) {
        const ageDays = Math.floor((now - r.updatedAt.getTime()) / (1000 * 60 * 60 * 24));
        daysRemaining = Math.ceil(rotDays - ageDays);
        if (daysRemaining <= 0) rotationStatus = 'OVERDUE';
        else if (daysRemaining <= 14) rotationStatus = 'DUE_SOON';
      }

      return {
        id: r.id,
        name: r.name,
        credentialType: r.credentialType,
        environment: r.environment,
        folderPath: r.folderPath || '',
        version: r.version,
        activeSharesCount: r._count.shares,
        rotationDays: Number.isFinite(rotDays) && rotDays > 0 ? rotDays : null,
        daysUntilRotation: daysRemaining,
        rotationStatus,
        createdAt: r.createdAt.toISOString(),
        updatedAt: r.updatedAt.toISOString(),
      };
    });

    await secretService.logAudit(
      access.tenantId,
      authCtx.actorId,
      'VAULT_INVENTORY_EXPORT',
      access.projectId,
      {
        projectName: project?.name || access.projectId,
        environment: rawEnv || 'ALL',
        format,
        count: inventory.length,
      },
      authCtx.actorType,
      'PROJECT',
      access.projectId,
    );

    if (format === 'csv') {
      const esc = (v: unknown) => {
        const s = v === null || v === undefined ? '' : String(v);
        return `"${s.replace(/"/g, '""')}"`;
      };
      const header = [
        'id',
        'name',
        'credentialType',
        'environment',
        'folderPath',
        'version',
        'activeSharesCount',
        'rotationDays',
        'daysUntilRotation',
        'rotationStatus',
        'createdAt',
        'updatedAt',
      ].join(',');
      const lines = inventory.map(item =>
        [
          esc(item.id),
          esc(item.name),
          esc(item.credentialType),
          esc(item.environment),
          esc(item.folderPath),
          item.version,
          item.activeSharesCount,
          item.rotationDays ?? '',
          item.daysUntilRotation ?? '',
          esc(item.rotationStatus),
          esc(item.createdAt),
          esc(item.updatedAt),
        ].join(','),
      );
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="vault-inventory-${project?.slug || access.projectId}.csv"`,
      );
      res.send([header, ...lines].join('\n'));
      return;
    }

    res.json({
      exportedAt: new Date().toISOString(),
      project: project || { id: access.projectId },
      environment: rawEnv || 'ALL',
      count: inventory.length,
      data: inventory,
    });
  } catch {
    res.status(500).json({ error: 'Failed to export vault inventory' });
  }
}
