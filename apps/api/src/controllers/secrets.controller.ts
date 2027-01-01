/**
 * Secrets & Vault Credentials Controller
 *
 * Rules:
 * 1. Memory-Only: Decrypted secrets/credentials exist ONLY in RAM, never logged
 * 2. Strict Scoping: Enforces Organization -> Project -> Environment -> Folder boundaries
 * 3. No Leakage: Ciphertext and plaintext omitted from list endpoints
 * 4. Dual Auth: Supports both JWT (human) and Passport (machine) actors. A passport works only in
 *    its own project and only in the environments its scopes name
 * 5. Complete Audit Trail: Records LIST, CREATE, ACCESS_VALUE, UPDATE, ROTATE, DELETE, BULK_IMPORT
 */

import { Request, Response } from 'express';
import { generateKeyPairSync } from 'crypto';
import { LOCATION_COLUMNS } from '../services/credential-moves';
import { StoredSecret, withMainValue } from '../services/secret-content';
import { ReferencedCredential, secretService } from '../services/secret-service';
import { MachineAction } from '../services/machine-identity.service';
import { logAuditEvents, safeLogAuditEvent } from '../services/audit.service';
import { vaultStructureService } from '../services/vault-structure.service';
import { systemSettingsService } from '../services/system-settings.service';
import { ZodSchema } from '../schemas/secret-schema';
import { environmentSchema, folderPathSchema, secretNameSchema, tenantIdSchema, uuidSchema } from '../schemas/common-schema';
import { RequestError } from '../utils/client-error';
import { getAuthContext, isActiveTenant } from '../utils/request';
import {
  assertProjectAccess,
  coversEnvironment,
  isEnvironmentAllowed,
  listAccessibleProjectIds,
  ProjectAccessLevel,
} from '../utils/project-access';
import { auditScopeDenial, openCredential, openEnvironment, openProject, ProjectScope, refuse, refuseAccess } from './project-scope';
import { computeRuntimeBundleEtag, flattenCredentialToEnvVars } from '../utils/runtime-bundle';
import { csvDocument } from '../utils/csv';
import { inFolderTree, normalizeFolderPath } from '../utils/folder-path';
import { logger } from '../utils/logger';
import { createQueue } from '../utils/queue';
import { sendList } from '../utils/send-list';
import prisma from '../lib/prisma';

function audit(
  scope: ProjectScope,
  action: string,
  resourceId: string,
  metadata: Record<string, unknown>,
  resourceType = 'SECRET',
) {
  return secretService.logAudit(
    scope.tenantId,
    scope.authCtx.actorId,
    action,
    resourceId,
    metadata,
    scope.authCtx.actorType,
    resourceType,
    scope.projectId,
  );
}

function noStore(res: Response): void {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('Pragma', 'no-cache');
}

const queryText = (value: unknown): string | undefined => (typeof value === 'string' ? value : undefined);

// ─── Vault Project-Scoped Endpoints (/api/v1/vault/:projectId/...) ─────────

/** GET /api/v1/vault/:projectId/summary */
export async function getVaultSummary(req: Request, res: Response): Promise<void> {
  const scope = await openProject(req, res, 'VIEWER', [], { action: 'read', environments: 'covered-only' });
  if (!scope) return;
  const isVisible = (environment: string) =>
    coversEnvironment(scope.authCtx, environment, 'read') && isEnvironmentAllowed(scope.allowedEnvironments, environment);

  try {
    const project = await prisma.project.findUnique({
      where: { id: scope.projectId },
      select: { id: true, name: true, slug: true, description: true, environmentDefaults: true },
    });

    const envDetails = (await vaultStructureService.listEnvironments(scope.tenantId, scope.projectId)).filter(e =>
      isVisible(e.slug),
    );
    const dbFolders = await prisma.vaultFolder.findMany({
      where: { tenantId: scope.tenantId, projectId: scope.projectId },
      select: { path: true, envSlug: true },
      orderBy: { path: 'asc' },
    });

    const secrets = (
      await prisma.secret.findMany({
        where: { tenantId: scope.tenantId, projectId: scope.projectId, isDeleted: false },
        select: { environment: true, folderPath: true, credentialType: true },
      })
    ).filter(s => isVisible(s.environment));

    const envSet = new Set<string>(envDetails.map(e => e.slug));
    const folderSet = new Set<string>(dbFolders.filter(f => isVisible(f.envSlug)).map(f => f.path));
    const envCounts: Record<string, number> = {};
    const typeCounts: Record<string, number> = {};

    for (const s of secrets) {
      envSet.add(s.environment);
      if (s.folderPath) folderSet.add(s.folderPath);
      envCounts[s.environment] = (envCounts[s.environment] || 0) + 1;
      typeCounts[s.credentialType] = (typeCounts[s.credentialType] || 0) + 1;
    }

    res.json({
      project: project && { ...project, environmentDefaults: project.environmentDefaults.filter(isVisible) },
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
  const scope = await openEnvironment(req, res, 'VIEWER', [], 'read');
  if (!scope) return;

  try {
    const { count, batches } = await secretService.listSecrets(scope.tenantId, {
      reach: [{ projectId: scope.projectId, environments: null }], // openEnvironment() has checked this one
      environment: scope.environment,
      folderPath: queryText(req.query.folderPath),
    });
    await audit(scope, 'LIST', 'BATCH', {
      environment: scope.environment,
      projectId: scope.projectId,
      count,
    });
    await sendList(res, 'data', batches);
  } catch {
    res.status(500).json({ error: 'Failed to list credentials' });
  }
}

/** POST /api/v1/vault/:projectId/environments/:environment/secrets */
export async function createVaultCredential(req: Request, res: Response): Promise<void> {
  const scope = await openEnvironment(req, res, 'EDITOR', ['manage_secrets'], 'write');
  if (!scope) return;

  try {
    const validated = ZodSchema.secret.create(req.body);
    const created = await secretService.createSecret(scope.tenantId, scope.environment, {
      ...validated,
      ownerId: scope.authCtx.actorType === 'USER' ? scope.authCtx.actorId : undefined,
      projectId: scope.projectId,
    });

    await audit(scope, 'CREATE', created.name, {
      environment: scope.environment,
      credentialType: created.credentialType,
      folderPath: created.folderPath,
      secretId: created.id,
    });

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
      res.status(400).json({ error: 'Validation failed', details: err.issues });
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

/** Decrypts one approved credential, records the access and sends it. */
async function sendCredentialValue(
  req: Request,
  res: Response,
  scope: ProjectScope & { secretId: string },
  auditMetadata: Record<string, unknown> = {},
): Promise<void> {
  const detail = await secretService.getDecryptedSecretDetailById(scope.tenantId, scope.secretId, scope.projectId);

  const { value, used } =
    req.query.resolve === 'true' && !detail.payload
      ? await secretService.resolveReferences(scope.tenantId, scope.projectId, detail.environment, detail.value)
      : { value: detail.value, used: [] };

  // The values of referenced credentials are given out too. One alert names all of them.
  const referenced = used.filter(({ id }) => id !== detail.id);
  const accessTo = (credential: ReferencedCredential, metadata: Record<string, unknown>) => ({
    tenantId: scope.tenantId,
    projectId: scope.projectId,
    actorId: scope.authCtx.actorId,
    actorType: scope.authCtx.actorType,
    action: 'ACCESS_VALUE',
    resourceType: 'SECRET',
    resourceId: credential.name,
    metadata: {
      ...metadata,
      secretId: credential.id,
      environment: credential.environment,
      folderPath: credential.folderPath,
      credentialType: credential.credentialType,
    },
  });
  await logAuditEvents([
    accessTo(detail, {
      ...auditMetadata,
      ...(referenced.length > 0 ? { referenced: referenced.map(({ name }) => name) } : {}),
    }),
    ...referenced.map(credential => ({
      ...accessTo(credential, { via: 'REFERENCE', referencedBy: detail.id }),
      silent: true,
    })),
  ]);

  noStore(res);
  res.json({ ...detail, value });
}

/** GET /api/v1/vault/:projectId/secrets/:secretId/value */
export async function getVaultCredentialValue(req: Request, res: Response): Promise<void> {
  const scope = await openCredential(req, res, 'VIEWER', ['read_secrets'], 'read');
  if (!scope) return;

  try {
    await sendCredentialValue(req, res, scope);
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
  const nameCheck = secretNameSchema.safeParse(req.params.secretName);
  if (!nameCheck.success) {
    res.status(400).json({ error: 'Invalid projectId, environment, or secretName' });
    return;
  }
  const scope = await openEnvironment(req, res, 'VIEWER', ['read_secrets'], 'read');
  if (!scope) return;

  try {
    const matches = await secretService.findByName(scope.tenantId, scope.environment, nameCheck.data, {
      projectId: scope.projectId,
      folderPath: queryText(req.query.folderPath),
    });
    if (matches.length === 0) {
      res.status(404).json({ error: 'Credential not found' });
      return;
    }
    if (matches.length > 1) {
      res.status(409).json({
        error: 'Several folders contain a credential with this name. Add folderPath to say which one you need.',
        code: 'AMBIGUOUS_SECRET',
      });
      return;
    }
    await sendCredentialValue(
      req,
      res,
      { ...scope, secretId: matches[0].id },
      { accessedVia: scope.authCtx.actorType === 'MACHINE_IDENTITY' ? 'CLI/Passport API' : 'Project API' },
    );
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
  const scope = await openCredential(req, res, 'EDITOR', ['manage_secrets'], 'write');
  if (!scope) return;

  try {
    const validated = ZodSchema.secret.update(req.body);
    // Moving a credential also writes to the environment it goes to.
    if (validated.environment && !coversEnvironment(scope.authCtx, validated.environment, 'write')) {
      await auditScopeDenial(scope, { action: 'write', environments: [validated.environment] });
      refuse(res, {
        status: 403,
        error: `Forbidden: Passport lacks scope '${validated.environment}:write'`,
        code: 'PASSPORT_SCOPE',
      });
      return;
    }
    if (validated.environment && !isEnvironmentAllowed(scope.allowedEnvironments, validated.environment)) {
      const denial = {
        status: 403,
        error: `Forbidden: Your project role is restricted to environment(s): ${(scope.allowedEnvironments || []).join(', ')}`,
        code: 'ENV_SCOPE_DENIED',
      };
      await refuseAccess(req, res, scope.authCtx, scope.projectId, denial, {
        level: 'EDITOR',
        permissions: ['manage_secrets'],
        environments: [validated.environment],
      });
      return;
    }
    // Moving a credential to where the passport may read would disclose it.
    if (validated.environment && scope.authCtx.actorType !== 'USER') {
      const { environment } = await secretService.getSecretById(scope.tenantId, scope.secretId, scope.projectId);
      if (environment !== validated.environment && !coversEnvironment(scope.authCtx, environment, 'read')) {
        await auditScopeDenial(scope, { action: 'read', environments: [environment] });
        refuse(res, {
          status: 403,
          error: `Forbidden: Moving a credential needs the scope '${environment}:read'`,
          code: 'PASSPORT_SCOPE',
        });
        return;
      }
    }

    const updated = await secretService.updateSecretById(
      scope.tenantId,
      scope.secretId,
      validated,
      scope.projectId,
      scope.authCtx.actorId,
    );

    await audit(scope, 'UPDATE', updated.name, {
      secretId: updated.id,
      environment: updated.environment,
      folderPath: updated.folderPath,
      newVersion: updated.version,
    });

    res.json({ secret: updated });
  } catch (err: any) {
    if (err.name === 'ZodError') {
      res.status(400).json({ error: 'Validation failed', details: err.issues });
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
    if (err instanceof RequestError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to update credential' });
  }
}

/** DELETE /api/v1/vault/:projectId/secrets/:secretId */
export async function deleteVaultCredential(req: Request, res: Response): Promise<void> {
  const scope = await openCredential(req, res, 'ADMIN', ['delete_secrets'], 'write');
  if (!scope) return;

  try {
    const existing = await secretService.getSecretById(scope.tenantId, scope.secretId, scope.projectId);
    await secretService.softDeleteSecrets(scope.tenantId, scope.projectId, [existing.id], scope.authCtx.actorId);

    await audit(scope, 'DELETE', existing.name, {
      secretId: existing.id,
      environment: existing.environment,
      folderPath: existing.folderPath,
    });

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
  const scope = await openCredential(req, res, 'VIEWER', [], 'read');
  if (!scope) return;

  try {
    const versions = await secretService.listSecretVersions(scope.tenantId, scope.secretId, scope.projectId);
    await audit(scope, 'SECRET_VERSION_LIST', scope.secretId, { count: versions.length });
    res.json({ data: versions });
  } catch (err: any) {
    if (err.message === 'Secret not found') {
      res.status(404).json({ error: 'Credential not found' });
      return;
    }
    res.status(500).json({ error: 'Failed to list versions' });
  }
}

function parseVersion(req: Request, res: Response): number | null {
  const version = Number(req.params.version);
  if (Number.isInteger(version) && version >= 1 && version <= 2_147_483_647) return version;
  return refuse(res, { status: 400, error: 'Invalid projectId, secretId, or version' });
}

/** GET /api/v1/vault/:projectId/secrets/:secretId/versions/:version/value */
export async function getVaultSecretVersionValue(req: Request, res: Response): Promise<void> {
  const version = parseVersion(req, res);
  if (version === null) return;
  const scope = await openCredential(req, res, 'VIEWER', ['read_secrets'], 'read');
  if (!scope) return;

  try {
    const detail = await secretService.getDecryptedSecretVersion(
      scope.tenantId,
      scope.secretId,
      version,
      scope.projectId,
    );

    await audit(scope, 'ACCESS_VALUE', detail.name, {
      secretId: detail.id,
      environment: detail.environment,
      folderPath: detail.folderPath,
      version: detail.version,
    });

    noStore(res);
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
  const version = parseVersion(req, res);
  if (version === null) return;
  const scope = await openCredential(req, res, 'EDITOR', ['rotate_secrets', 'manage_secrets'], 'write');
  if (!scope) return;

  try {
    const updated = await secretService.activateSecretVersion(
      scope.tenantId,
      scope.secretId,
      version,
      scope.projectId,
      scope.authCtx.actorId,
    );

    await audit(scope, 'VERSION_ACTIVATE', updated.name, {
      secretId: updated.id,
      activatedVersion: updated.activatedVersion,
      previousVersion: updated.previousVersion,
    });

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
  const scope = await openProject(req, res, 'VIEWER', [], { action: 'read', environments: 'covered-only' });
  if (!scope) return;

  const requestedEnvs = (queryText(req.query.envs) || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  if (requestedEnvs.length > 50 || requestedEnvs.some(env => !environmentSchema.safeParse(env).success)) {
    res.status(400).json({ error: 'Invalid envs filter' });
    return;
  }

  try {
    const diff = await secretService.getDiffMatrix(
      scope.tenantId,
      scope.projectId,
      requestedEnvs,
      environment =>
        coversEnvironment(scope.authCtx, environment, 'read') &&
        isEnvironmentAllowed(scope.allowedEnvironments, environment),
    );
    await audit(scope, 'VAULT_DIFF', scope.projectId, { environments: diff.environments }, 'PROJECT');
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
    noStore(res);
    res.json({ algorithm: 'ED25519', publicKey, privateKey });
  } catch {
    res.status(500).json({ error: 'Failed to generate SSH keypair' });
  }
}

/** POST /api/v1/vault/:projectId/environments/:environment/import */
export async function bulkImportEnv(req: Request, res: Response): Promise<void> {
  const scope = await openEnvironment(req, res, 'EDITOR', ['manage_secrets'], 'write');
  if (!scope) return;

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
        name: item?.name,
        value: item?.value,
        credentialType: item?.credentialType || 'ENV_VAR',
        folderPath,
        metadata: item?.metadata || {},
      });
      await secretService.createSecret(scope.tenantId, scope.environment, {
        ...validated,
        ownerId: scope.authCtx.actorType === 'USER' ? scope.authCtx.actorId : undefined,
        projectId: scope.projectId,
      });
      createdCount++;
    } catch (err: any) {
      skippedCount++;
      if (err?.code === 'P2002') continue;
      const label = typeof item?.name === 'string' && item.name ? item.name.slice(0, 128) : 'unknown';
      if (err?.name === 'ZodError') {
        errors.push(`${label}: ${err.issues[0]?.message || 'invalid'}`);
      } else {
        logger.error('[Vault:Import] Entry failed', { code: err?.code || err?.name || 'unknown' });
        errors.push(`${label}: could not be saved`);
      }
    }
  }

  await audit(scope, 'BULK_IMPORT', scope.environment, {
    environment: scope.environment,
    folderPath,
    createdCount,
    skippedCount,
  });

  res.status(201).json({ createdCount, skippedCount, errors });
}

// ─── Name-based endpoints ───────────────────────────────────────────────────
//
// /api/v1/secrets/:tenantId/envs/:environment/... names a credential without its project, and so do
// two aliases below /api/v1/projects. They open exactly what the project API opens for the same
// caller, and only when the name leaves no doubt about which credential is meant.

const AMBIGUOUS =
  'Several credentials have this name. Add projectId or folderPath to the query to say which one you need.';

type NamedSecret = ProjectScope & { secretId: string; environment: string; name: string };

async function openNamedSecret(
  req: Request,
  res: Response,
  level: ProjectAccessLevel,
  permissions: string[],
  machineAction?: MachineAction,
): Promise<NamedSecret | null> {
  const authCtx = getAuthContext(req);
  const scopeCheck = uuidSchema.safeParse(req.params.tenantId ?? req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  const nameCheck = secretNameSchema.safeParse(req.params.secretName);
  const projectFilter = uuidSchema.optional().safeParse(req.query.projectId || undefined);
  if (!scopeCheck.success || !envCheck.success || !nameCheck.success || !projectFilter.success) {
    return refuse(res, { status: 400, error: 'Invalid path parameters' });
  }

  const { tenantId } = authCtx;
  if (!tenantId) return refuse(res, { status: 403, error: 'Forbidden: No organization context' });

  let projectId = projectFilter.data;
  if (!isActiveTenant(authCtx, scopeCheck.data)) {
    if (req.params.tenantId) return refuse(res, { status: 403, error: 'Forbidden: Cross-tenant access denied' });
    // The aliases below /projects take a project id as well.
    projectId = scopeCheck.data;
  }

  const machine = machineAction && { action: machineAction, environments: [envCheck.data] };
  let projectIds: string[];
  if (authCtx.actorType !== 'USER' || projectId) {
    const target = projectId || authCtx.projectId;
    if (!target) {
      return refuse(res, {
        status: 403,
        error: 'Forbidden: This passport is not assigned to a project yet',
        code: 'PASSPORT_UNBOUND',
      });
    }
    const environments = [envCheck.data];
    const access = await assertProjectAccess(authCtx, target, level, permissions, machine, environments);
    if (!access.allowed) return refuseAccess(req, res, authCtx, target, access, { level, permissions, environments });
    projectIds = [access.projectId];
  } else {
    projectIds = await listAccessibleProjectIds(authCtx, level, permissions, {
      action: machineAction || 'read',
      environments: [envCheck.data],
    });
  }

  const matches = (
    await secretService.findByName(tenantId, envCheck.data, nameCheck.data, {
      folderPath: queryText(req.query.folderPath),
    })
  ).filter(secret => secret.projectId && projectIds.includes(secret.projectId));

  if (matches.length === 0) return refuse(res, { status: 404, error: 'Secret not found' });
  if (matches.length > 1) return refuse(res, { status: 409, error: AMBIGUOUS, code: 'AMBIGUOUS_SECRET' });
  const [secret] = matches;
  return {
    authCtx,
    tenantId,
    projectId: secret.projectId!,
    secretId: secret.id,
    environment: envCheck.data,
    name: secret.name,
  };
}

/** POST /:tenantId/envs/:environment/secrets — in the given project, or in the organization's default one */
export async function createSecret(req: Request, res: Response): Promise<void> {
  try {
    const authCtx = getAuthContext(req);
    const tenantCheck = tenantIdSchema.safeParse(req.params.tenantId);
    const envCheck = environmentSchema.safeParse(req.params.environment);
    const projectCheck = uuidSchema.optional().safeParse(req.body?.projectId || undefined);
    if (!tenantCheck.success || !envCheck.success || !projectCheck.success) {
      res.status(400).json({ error: 'Invalid tenantId, environment or projectId' });
      return;
    }
    if (!isActiveTenant(authCtx, tenantCheck.data)) {
      res.status(403).json({ error: 'Forbidden: Cross-tenant access denied' });
      return;
    }

    const validated = ZodSchema.secret.create(req.body);
    const projectId = projectCheck.data || (await secretService.resolveDefaultProjectId(tenantCheck.data));
    const environments = [envCheck.data];
    const access = await assertProjectAccess(authCtx, projectId, 'EDITOR', ['manage_secrets'], { action: 'write', environments });
    if (!access.allowed) {
      await refuseAccess(req, res, authCtx, projectId, access, { level: 'EDITOR', permissions: ['manage_secrets'], environments });
      return;
    }

    const secret = await secretService.createSecret(access.tenantId, envCheck.data, {
      ...validated,
      ownerId: authCtx.actorType === 'USER' ? authCtx.actorId : undefined,
      projectId: access.projectId,
    });

    await audit({ authCtx, tenantId: access.tenantId, projectId: access.projectId }, 'CREATE', secret.name, {
      environment: envCheck.data,
      secretName: secret.name,
    });

    res.status(201).json({
      secret: {
        id: secret.id,
        name: secret.name,
        credentialType: secret.credentialType,
        folderPath: secret.folderPath,
        version: secret.version,
        environment: secret.environment,
        createdAt: secret.createdAt,
      },
    });
  } catch (err: any) {
    if (err.name === 'ZodError') {
      res.status(400).json({ error: 'Validation failed', details: err.issues });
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

/** GET /:tenantId/envs/:environment/secrets — metadata from every project the caller can open */
export async function listSecrets(req: Request, res: Response): Promise<void> {
  try {
    const authCtx = getAuthContext(req);
    const tenantCheck = tenantIdSchema.safeParse(req.params.tenantId);
    const envCheck = environmentSchema.safeParse(req.params.environment);
    if (!tenantCheck.success || !envCheck.success) {
      res.status(400).json({ error: 'Invalid tenantId or environment' });
      return;
    }
    if (!isActiveTenant(authCtx, tenantCheck.data)) {
      res.status(403).json({ error: 'Forbidden: Cross-tenant access denied' });
      return;
    }

    const projectIds = await listAccessibleProjectIds(authCtx, 'VIEWER', [], {
      action: 'read',
      environments: [envCheck.data],
    });
    if (authCtx.actorType !== 'USER' && projectIds.length === 0) {
      res.status(403).json({
        error: `Forbidden: Passport lacks scope '${envCheck.data}:read' or is not assigned to a project`,
        code: 'PASSPORT_SCOPE',
      });
      return;
    }

    const { count, batches } = await secretService.listSecrets(tenantCheck.data, {
      reach: projectIds.map(projectId => ({ projectId, environments: null })), // only projects that open this environment
      environment: envCheck.data,
    });
    await secretService.logAudit(
      tenantCheck.data,
      authCtx.actorId,
      'LIST',
      'BATCH',
      { environment: envCheck.data, count },
      authCtx.actorType,
    );

    await sendList(res, 'data', batches);
  } catch (err: any) {
    logger.error('[Secrets:List] Error', { code: err.code || err.name || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** GET /:tenantId/envs/:environment/secrets/:secretName/value */
export async function getSecretValue(req: Request, res: Response): Promise<void> {
  try {
    const secret = await openNamedSecret(req, res, 'VIEWER', ['read_secrets'], 'read');
    if (!secret) return;

    const detail = await secretService.getDecryptedSecretDetailById(secret.tenantId, secret.secretId, secret.projectId);
    await audit(secret, 'ACCESS_VALUE', secret.name, {
      accessedVia: secret.authCtx.actorType === 'MACHINE_IDENTITY' ? 'CLI/Passport' : 'API',
      environment: secret.environment,
      secretId: secret.secretId,
    });

    noStore(res);
    res.json({ value: detail.value });
  } catch (err: any) {
    if (err.message === 'Secret not found') {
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
    const newValue = req.body?.newValue || undefined;
    if (newValue !== undefined && (typeof newValue !== 'string' || newValue.length > 16384)) {
      res.status(400).json({ error: 'newValue must be text of at most 16384 characters' });
      return;
    }
    const secret = await openNamedSecret(req, res, 'EDITOR', ['rotate_secrets', 'manage_secrets']);
    if (!secret) return;

    const result = await secretService.rotateSecretById(secret.tenantId, secret.secretId, secret.projectId, {
      newValue,
      actorId: secret.authCtx.actorId,
    });

    await audit(secret, 'ROTATE', secret.name, {
      environment: secret.environment,
      secretId: secret.secretId,
      newVersion: result.version,
    });

    res.json(result);
  } catch (err: any) {
    if (err.message === 'Secret not found') {
      res.status(404).json({ error: 'Secret not found' });
      return;
    }
    if (err instanceof RequestError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    logger.error('[Secrets:Rotate] Error', { code: err.code || err.name || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

/** DELETE /:tenantId/envs/:environment/secrets/:secretName */
export async function deleteSecret(req: Request, res: Response): Promise<void> {
  try {
    const secret = await openNamedSecret(req, res, 'ADMIN', ['delete_secrets']);
    if (!secret) return;

    await secretService.softDeleteSecrets(secret.tenantId, secret.projectId, [secret.secretId], secret.authCtx.actorId);
    await audit(secret, 'DELETE', secret.name, {
      environment: secret.environment,
      secretId: secret.secretId,
      reason: 'User initiated deletion',
    });

    res.json({ success: true, message: 'Secret soft-deleted' });
  } catch (err: any) {
    logger.error('[Secrets:Delete] Error', { code: err.code || err.name || 'unknown' });
    res.status(500).json({ error: 'Internal Server Error' });
  }
}

// ─── Vault Trash & Restore Bin (/api/v1/vault/:projectId/trash) ─────────────

/** GET /api/v1/vault/:projectId/trash */
export async function listVaultTrash(req: Request, res: Response): Promise<void> {
  const scope = await openProject(req, res, 'EDITOR');
  if (!scope) return;

  try {
    const raw = await secretService.listDeletedSecrets(scope.tenantId, scope.projectId);
    const data = raw.filter(s => isEnvironmentAllowed(scope.allowedEnvironments, s.environment));
    await audit(scope, 'VAULT_TRASH_LIST', scope.projectId, { count: data.length }, 'PROJECT');
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list deleted credentials' });
  }
}

/** POST /api/v1/vault/:projectId/secrets/:secretId/restore */
export async function restoreVaultCredential(req: Request, res: Response): Promise<void> {
  const scope = await openCredential(req, res, 'EDITOR', ['manage_secrets', 'delete_secrets']);
  if (!scope) return;

  try {
    const restored = await secretService.restoreDeletedSecret(scope.tenantId, scope.secretId, scope.projectId);

    await audit(scope, 'SECRET_RESTORE', restored.name, {
      secretId: restored.id,
      environment: restored.environment,
      folderPath: restored.folderPath,
      renamedDueToConflict: restored.renamedDueToConflict,
    });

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
  const scope = await openCredential(req, res, 'ADMIN', ['delete_secrets']);
  if (!scope) return;

  try {
    const purged = await secretService.purgeDeletedSecret(scope.tenantId, scope.secretId, scope.projectId);

    await audit(scope, 'SECRET_PURGE', purged.originalName, {
      secretId: purged.id,
      environment: purged.environment,
      folderPath: purged.folderPath,
    });

    res.json({ success: true, purged });
  } catch (err: any) {
    if (err.message === 'Deleted credential not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to permanently delete credential' });
  }
}

/** Of the answer, in which every field is up to four times. */
const MAX_BUNDLE_LENGTH = 32 * 1024 * 1024;
const MAX_REFERENCED_NAMES = 500;
/** While it is made, a bundle takes several times as much memory. */
const inBundleTurn = createQueue(2);

/** All of these credentials with the variables that programs get from them, or null if that would be too much. */
async function openBundle(
  { tenantId, projectId, environment }: ProjectScope & { environment: string },
  secretIds: string[],
  shouldResolve: boolean,
) {
  const variables: Record<string, string> = {};
  const credentials: Array<Record<'id' | 'name' | 'credentialType' | 'folderPath', string> & StoredSecret & { version: number }> = [];
  /** Credentials of other folders whose values came in through a reference. */
  const referenced = new Map<string, string>();
  const chosen = new Set(secretIds);
  let length = 0;

  for await (const { id, row, secret } of secretService.openMany(tenantId, secretIds)) {
    if (!secret) throw new Error('Decryption failed: invalid key or tampered data');
    const { value: stored, payload } = withMainValue(secret);
    const { value, used } =
      shouldResolve && !payload
        ? await secretService.resolveReferences(tenantId, projectId, environment, stored)
        : { value: stored, used: [] };
    for (const source of used) if (!chosen.has(source.id)) referenced.set(source.id, source.name);

    const { name, credentialType, folderPath, version } = row;
    const credential = { id, name, credentialType, folderPath, version, value, payload };
    const own: Record<string, string> = {};
    flattenCredentialToEnvVars(credential, own);
    // Besides its text, each variable takes about 100 bytes
    length += JSON.stringify([credential, own]).length + 100 * Object.keys(own).length;
    if (length > MAX_BUNDLE_LENGTH) return null;
    credentials.push(credential);
    Object.assign(variables, own);
  }
  return { variables, credentials, referenced: [...referenced.values()] };
}

/** POST /api/v1/projects/:projectId/environments/:environment/runtime-bundle */
export async function getProjectRuntimeBundle(req: Request, res: Response): Promise<void> {
  const scope = await openEnvironment(req, res, 'VIEWER', ['read_secrets'], 'read');
  if (!scope) return;

  const rawFolder = queryText(req.body?.folderPath) ?? queryText(req.query?.folderPath);
  const folderPath = rawFolder ? normalizeFolderPath(rawFolder) : undefined;
  const shouldResolve = req.body?.resolve !== false && req.query?.resolve !== 'false';

  try {
    const secretsMeta = await prisma.secret.findMany({
      where: {
        tenantId: scope.tenantId,
        projectId: scope.projectId,
        environment: scope.environment,
        isDeleted: false,
        ...(folderPath ? inFolderTree(folderPath) : {}),
      },
      // If two of them give the same variable, it is always the same one that programs get
      orderBy: [{ name: 'asc' }, { folderPath: 'asc' }],
      select: { id: true, name: true, version: true, folderPath: true, updatedAt: true },
    });

    const etag = computeRuntimeBundleEtag(secretsMeta, { folderPath, shouldResolve });
    const clientEtag = (
      queryText(req.headers['if-none-match']) || queryText(req.body?.etag) || queryText(req.query?.etag) || ''
    )
      .trim()
      .replace(/^W\//, '')
      .replace(/^"|"$/g, '');

    res.setHeader('ETag', `"${etag}"`);
    noStore(res);

    if (clientEtag && clientEtag === etag) {
      res.status(304).end();
      return;
    }

    await inBundleTurn(async () => {
      if (res.destroyed) return; // nobody is waiting for the result any more
      const bundle = await openBundle(scope, secretsMeta.map(({ id }) => id), shouldResolve);
      if (!bundle) {
        res.removeHeader('ETag');
        res.status(422).json({
          error: 'These credentials are too large to be loaded at once. Load one folder at a time',
          code: 'BUNDLE_TOO_LARGE',
        });
        return;
      }

      const { variables, credentials, referenced } = bundle;
      await audit(scope, 'RUNTIME_BUNDLE_FETCH', scope.environment, {
        environment: scope.environment,
        folderPath: folderPath || null,
        credentialCount: credentials.length,
        variableCount: Object.keys(variables).length,
        ...(referenced.length > 0
          ? { referencedCount: referenced.length, referenced: referenced.slice(0, MAX_REFERENCED_NAMES) }
          : {}),
        etag,
      });

      res.json({
        projectId: scope.projectId,
        environment: scope.environment,
        folderPath: folderPath || null,
        etag,
        count: credentials.length,
        variables,
        credentials,
      });
    });
  } catch (err: any) {
    logger.error('[Vault:RuntimeBundle] Failed', { code: err?.code || 'unknown' });
    res.status(500).json({ error: 'Failed to assemble runtime secret bundle' });
  }
}

// ─── Bulk operations ────────────────────────────────────────────────────────

/** As many as one import can add, so that somebody can select and move or delete all of them. */
const MAX_BATCH = 5_000;
/** In answers and audit entries. */
const MAX_LISTED_NAMES = 25;

/** Every credential of the batch, or null after refusing it: one that is out of reach stops all of them. */
async function openBatch(req: Request, res: Response, scope: ProjectScope) {
  const parsed = uuidSchema.array().min(1).max(MAX_BATCH).safeParse(req.body?.secretIds);
  if (!parsed.success) return refuse(res, { status: 400, error: `Select 1 to ${MAX_BATCH} credentials` });
  const ids = Array.from(new Set(parsed.data));

  const targets = await prisma.secret.findMany({
    where: { id: { in: ids }, tenantId: scope.tenantId, projectId: scope.projectId, isDeleted: false },
    orderBy: [{ environment: 'asc' }, { folderPath: 'asc' }, { name: 'asc' }],
    select: LOCATION_COLUMNS,
  });
  const covered = targets.filter(
    t => coversEnvironment(scope.authCtx, t.environment, 'write') && isEnvironmentAllowed(scope.allowedEnvironments, t.environment),
  );
  if (covered.length === ids.length) return targets;

  if (covered.length < targets.length) {
    const isPerson = scope.authCtx.actorType === 'USER';
    const beyond = new Set(targets.filter(target => !covered.includes(target)).map(({ environment }) => environment));
    await safeLogAuditEvent({
      tenantId: scope.tenantId,
      projectId: scope.projectId,
      actorId: scope.authCtx.actorId,
      actorType: scope.authCtx.actorType,
      action: isPerson ? 'RBAC_DENIED' : 'PASSPORT_ACCESS_DENIED',
      resourceType: 'PROJECT',
      resourceId: scope.projectId,
      metadata: {
        code: isPerson ? 'ENV_SCOPE_DENIED' : 'PASSPORT_SCOPE',
        action: 'write',
        requested: ids.length,
        covered: covered.length,
        environments: [...beyond],
      },
    });
  }
  return refuse(res, {
    status: 404,
    error: 'Some of the selected credentials were not found. Nothing was changed.',
  });
}

/** POST /api/v1/vault/:projectId/secrets/bulk-move */
export async function bulkMoveVaultCredentials(req: Request, res: Response): Promise<void> {
  const scope = await openProject(req, res, 'EDITOR', ['manage_secrets'], {
    action: 'write',
    environments: 'covered-only',
  });
  if (!scope) return;

  const folderCheck = folderPathSchema.safeParse(queryText(req.body?.folderPath) ?? '');
  if (!folderCheck.success) {
    res.status(400).json({ error: 'Invalid target folderPath' });
    return;
  }
  const targetFolder = folderCheck.data;

  try {
    const targets = await openBatch(req, res, scope);
    if (!targets) return;

    const { movedCount, skipped } = await secretService.moveSecrets(
      scope.tenantId,
      scope.projectId,
      targets,
      targetFolder,
    );
    await audit(scope, 'BULK_MOVE', scope.projectId, {
      targetFolder,
      movedCount,
      skippedCount: skipped.length,
      skipped: skipped.slice(0, MAX_LISTED_NAMES),
    });

    res.json({ success: true, movedCount, skipped, targetFolder });
  } catch {
    res.status(500).json({ error: 'Failed to move credentials' });
  }
}

/** POST /api/v1/vault/:projectId/secrets/bulk-delete */
export async function bulkDeleteVaultCredentials(req: Request, res: Response): Promise<void> {
  const scope = await openProject(req, res, 'ADMIN', ['delete_secrets'], {
    action: 'write',
    environments: 'covered-only',
  });
  if (!scope) return;

  try {
    const targets = await openBatch(req, res, scope);
    if (!targets) return;

    const { tenantId, projectId, authCtx } = scope;
    const { actorId, actorType } = authCtx;
    await secretService.softDeleteSecrets(tenantId, projectId, targets.map(target => target.id), actorId);
    const deletedCount = targets.length;
    const event = { tenantId, projectId, actorId, actorType, resourceType: 'SECRET' };
    await logAuditEvents([
      {
        ...event,
        action: 'BULK_DELETE',
        resourceId: projectId,
        metadata: { deletedCount, secretNames: targets.map(target => target.name).slice(0, MAX_LISTED_NAMES) },
      },
      ...targets.map(({ id, name, environment, folderPath }) => ({
        ...event,
        action: 'DELETE',
        resourceId: name,
        metadata: { secretId: id, environment, folderPath, via: 'BULK_DELETE' },
        silent: true,
      })),
    ]);

    res.json({ success: true, deletedCount });
  } catch {
    res.status(500).json({ error: 'Failed to delete credentials' });
  }
}

/** GET /api/v1/vault/:projectId/inventory — Metadata-only secret inventory report (JSON or CSV, zero plaintext) */
export async function exportVaultInventory(req: Request, res: Response): Promise<void> {
  const environment = queryText(req.query.environment)?.trim() || undefined;
  if (environment && !environmentSchema.safeParse(environment).success) {
    res.status(400).json({ error: 'Invalid environment filter' });
    return;
  }
  const scope = await openProject(req, res, 'VIEWER', [], {
    action: 'read',
    environments: environment ? [environment] : 'covered-only',
  });
  if (!scope) return;

  const format = queryText(req.query.format)?.trim().toLowerCase() === 'csv' ? 'csv' : 'json';

  try {
    const now = new Date();
    const defaultRot = systemSettingsService.getNumber('DEFAULT_ROTATION_DAYS');
    const [project, rotationDays, shareCounts, rows] = await Promise.all([
      prisma.project.findUnique({ where: { id: scope.projectId }, select: { id: true, name: true, slug: true } }),
      secretService.findRotationDays(scope.tenantId),
      secretService.countShares(scope.tenantId),
      prisma.secret.findMany({
        where: {
          tenantId: scope.tenantId,
          projectId: scope.projectId,
          isDeleted: false,
          ...(environment ? { environment } : {}),
        },
        orderBy: [{ environment: 'asc' }, { folderPath: 'asc' }, { name: 'asc' }],
        select: {
          id: true,
          name: true,
          credentialType: true,
          environment: true,
          folderPath: true,
          version: true,
          createdAt: true,
          updatedAt: true,
        },
      }),
    ]);

    const inventory = rows
      .filter(
        r => coversEnvironment(scope.authCtx, r.environment, 'read') && isEnvironmentAllowed(scope.allowedEnvironments, r.environment),
      )
      .map(r => {
        const rotDays = rotationDays.get(r.id) ?? defaultRot;
        let rotationStatus = 'OK';
        let daysRemaining: number | null = null;
        if (Number.isFinite(rotDays) && rotDays > 0) {
          const ageDays = Math.floor((now.getTime() - r.updatedAt.getTime()) / (1000 * 60 * 60 * 24));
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
          activeSharesCount: shareCounts.get(r.id) ?? 0,
          rotationDays: Number.isFinite(rotDays) && rotDays > 0 ? rotDays : null,
          daysUntilRotation: daysRemaining,
          rotationStatus,
          createdAt: r.createdAt.toISOString(),
          updatedAt: r.updatedAt.toISOString(),
        };
      });

    await audit(
      scope,
      'VAULT_INVENTORY_EXPORT',
      scope.projectId,
      {
        projectName: project?.name || scope.projectId,
        environment: environment || 'ALL',
        format,
        count: inventory.length,
      },
      'PROJECT',
    );

    if (format === 'csv') {
      const columns = [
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
      ] as const;
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="vault-inventory-${project?.slug || scope.projectId}.csv"`,
      );
      res.send(csvDocument([...columns], inventory.map(item => columns.map(column => item[column]))));
      return;
    }

    res.json({
      exportedAt: now.toISOString(),
      project: project || { id: scope.projectId },
      environment: environment || 'ALL',
      count: inventory.length,
      data: inventory,
    });
  } catch {
    res.status(500).json({ error: 'Failed to export vault inventory' });
  }
}
