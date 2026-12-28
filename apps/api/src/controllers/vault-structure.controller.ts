import { Request, Response } from 'express';
import { getAuthContext } from '../utils/request';
import { assertProjectAccess } from '../utils/project-access';
import { vaultStructureService } from '../services/vault-structure.service';
import {
  createVaultEnvironmentSchema,
  createVaultFolderSchema,
  environmentSchema,
  folderPathSchema,
  updateVaultEnvironmentSchema,
  updateVaultFolderSchema,
  uuidSchema,
} from '../schemas/common-schema';

// ─── Environments ──────────────────────────────────────────────────────────

/** GET /api/v1/vault/:projectId/environments */
export async function listVaultEnvironments(req: Request, res: Response): Promise<void> {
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
    const data = await vaultStructureService.listEnvironments(access.tenantId, access.projectId);
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list environments' });
  }
}

/** GET /api/v1/vault/:projectId/environments/:environment/details */
export async function getVaultEnvironmentDetails(req: Request, res: Response): Promise<void> {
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

  try {
    const environment = await vaultStructureService.getEnvironmentDetails(access.tenantId, access.projectId, envCheck.data);
    res.json({ environment });
  } catch (err: any) {
    if (err.message === 'Environment not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to load environment details' });
  }
}

/** POST /api/v1/vault/:projectId/environments */
export async function createVaultEnvironment(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  if (!projCheck.success) {
    res.status(400).json({ error: 'Invalid projectId' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'ADMIN', ['manage_projects', 'manage_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const parsed = createVaultEnvironmentSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid environment payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const environment = await vaultStructureService.createEnvironment(
      access.tenantId,
      access.projectId,
      authCtx.actorId,
      parsed.data,
    );
    res.status(201).json({ environment });
  } catch (err: any) {
    if (err.message.includes('already exists')) {
      res.status(409).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to create environment' });
  }
}

/** PATCH /api/v1/vault/:projectId/environments/:environment */
export async function updateVaultEnvironment(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  if (!projCheck.success || !envCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or environment' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'ADMIN', ['manage_projects', 'manage_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const parsed = updateVaultEnvironmentSchema.safeParse(req.body);
  if (!parsed.success || Object.keys(parsed.data).length === 0) {
    res.status(400).json({ error: 'Invalid environment update payload', details: parsed.error?.flatten() });
    return;
  }

  try {
    const environment = await vaultStructureService.updateEnvironment(
      access.tenantId,
      access.projectId,
      envCheck.data,
      authCtx.actorId,
      parsed.data,
    );
    res.json({ environment });
  } catch (err: any) {
    if (err.message === 'Environment not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    if (err.message.includes('already exists')) {
      res.status(409).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to update environment' });
  }
}

/** DELETE /api/v1/vault/:projectId/environments/:environment */
export async function deleteVaultEnvironment(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  if (!projCheck.success || !envCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or environment' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'ADMIN', ['manage_projects', 'delete_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const force = req.query.force === 'true';
    const result = await vaultStructureService.deleteEnvironment(
      access.tenantId,
      access.projectId,
      envCheck.data,
      authCtx.actorId,
      force,
    );
    res.json(result);
  } catch (err: any) {
    if (err.message === 'Environment not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    if (err.message.includes('protected') || err.message.includes('at least one')) {
      res.status(400).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to delete environment' });
  }
}

// ─── Folders ───────────────────────────────────────────────────────────────

/** GET /api/v1/vault/:projectId/environments/:environment/folders */
export async function listVaultFolders(req: Request, res: Response): Promise<void> {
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

  try {
    const data = await vaultStructureService.listFolders(access.tenantId, access.projectId, envCheck.data);
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list folders' });
  }
}

/** GET /api/v1/vault/:projectId/environments/:environment/folders/details?path=... */
export async function getVaultFolderDetails(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  const pathCheck = folderPathSchema.safeParse(req.query.path || '');
  if (!projCheck.success || !envCheck.success || !pathCheck.success || !pathCheck.data) {
    res.status(400).json({ error: 'Invalid projectId, environment, or folder path' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'VIEWER');
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const folder = await vaultStructureService.getFolderDetails(
      access.tenantId,
      access.projectId,
      envCheck.data,
      pathCheck.data,
    );
    res.json({ folder });
  } catch (err: any) {
    if (err.message === 'Folder not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to load folder details' });
  }
}

/** POST /api/v1/vault/:projectId/environments/:environment/folders */
export async function createVaultFolder(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  if (!projCheck.success || !envCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or environment' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'EDITOR', ['manage_projects', 'manage_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const parsed = createVaultFolderSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid folder payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const folder = await vaultStructureService.createFolder(
      access.tenantId,
      access.projectId,
      envCheck.data,
      authCtx.actorId,
      parsed.data,
    );
    res.status(201).json({ folder });
  } catch (err: any) {
    if (err.message.includes('already exists')) {
      res.status(409).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to create folder' });
  }
}

/** PATCH /api/v1/vault/:projectId/environments/:environment/folders */
export async function updateVaultFolder(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  if (!projCheck.success || !envCheck.success) {
    res.status(400).json({ error: 'Invalid projectId or environment' });
    return;
  }

  const access = await assertProjectAccess(authCtx, projCheck.data, 'EDITOR', ['manage_projects', 'manage_secrets']);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  const parsed = updateVaultFolderSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid folder update payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const folder = await vaultStructureService.updateFolder(
      access.tenantId,
      access.projectId,
      envCheck.data,
      authCtx.actorId,
      parsed.data,
    );
    res.json({ folder });
  } catch (err: any) {
    if (err.message === 'Folder not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    if (err.message.includes('already exists')) {
      res.status(409).json({ error: err.message });
      return;
    }
    if (err.message.includes('inside itself')) {
      res.status(400).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to update folder' });
  }
}

/** DELETE /api/v1/vault/:projectId/environments/:environment/folders?path=...&mode=unlink|purge */
export async function deleteVaultFolder(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const projCheck = uuidSchema.safeParse(req.params.projectId);
  const envCheck = environmentSchema.safeParse(req.params.environment);
  const pathCheck = folderPathSchema.safeParse(req.query.path || req.body?.path || '');
  if (!projCheck.success || !envCheck.success || !pathCheck.success || !pathCheck.data) {
    res.status(400).json({ error: 'Invalid projectId, environment, or folder path' });
    return;
  }

  const mode = req.query.mode === 'purge' ? 'purge' : 'unlink';
  const requiredLevel = mode === 'purge' ? 'ADMIN' : 'EDITOR';
  const reqPerms = mode === 'purge' ? ['manage_projects', 'delete_secrets'] : ['manage_projects', 'manage_secrets'];

  const access = await assertProjectAccess(authCtx, projCheck.data, requiredLevel, reqPerms);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }

  try {
    const result = await vaultStructureService.deleteFolder(
      access.tenantId,
      access.projectId,
      envCheck.data,
      pathCheck.data,
      authCtx.actorId,
      mode,
    );
    res.json(result);
  } catch (err: any) {
    if (err.message === 'Folder not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to delete folder' });
  }
}
