import { Request, Response } from 'express';
import { coversEnvironment, isEnvironmentAllowed } from '../utils/project-access';
import { NameConflictError, vaultStructureService } from '../services/vault-structure.service';
import {
  createVaultEnvironmentSchema,
  createVaultFolderSchema,
  folderPathSchema,
  updateVaultEnvironmentSchema,
  updateVaultFolderSchema,
} from '../schemas/common-schema';
import { openEnvironment, openProject, refuseAccess } from './project-scope';

// A passport may look at the environments it covers. Changing the structure is reserved to people
// with the matching project role, so those functions state no machine requirement.

// ─── Environments ──────────────────────────────────────────────────────────

/** GET /api/v1/vault/:projectId/environments */
export async function listVaultEnvironments(req: Request, res: Response): Promise<void> {
  const access = await openProject(req, res, 'VIEWER', [], { action: 'read', environments: 'covered-only' });
  if (!access) return;

  try {
    const data = await vaultStructureService.listEnvironments(access.tenantId, access.projectId);
    res.json({
      data: data.filter(
        environment =>
          coversEnvironment(access.authCtx, environment.slug, 'read') &&
          isEnvironmentAllowed(access.allowedEnvironments, environment.slug),
      ),
    });
  } catch {
    res.status(500).json({ error: 'Failed to list environments' });
  }
}

/** GET /api/v1/vault/:projectId/environments/:environment/details */
export async function getVaultEnvironmentDetails(req: Request, res: Response): Promise<void> {
  const access = await openEnvironment(req, res, 'VIEWER', [], 'read');
  if (!access) return;

  try {
    const environment = await vaultStructureService.getEnvironmentDetails(access.tenantId, access.projectId, access.environment);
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
  const access = await openProject(req, res, 'ADMIN', ['manage_projects', 'manage_secrets']);
  if (!access) return;
  if (access.allowedEnvironments && access.allowedEnvironments.length > 0) {
    const denial = {
      status: 403,
      error: `Forbidden: Your project role is restricted to [${access.allowedEnvironments.join(', ')}]; creating new environments requires All Environments access`,
      code: 'ENV_SCOPE_DENIED',
    };
    await refuseAccess(req, res, access.authCtx, access.projectId, denial, {
      level: 'ADMIN',
      permissions: ['manage_projects', 'manage_secrets'],
    });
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
      access.authCtx.actorId,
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
  const access = await openEnvironment(req, res, 'ADMIN', ['manage_projects', 'manage_secrets']);
  if (!access) return;

  const parsed = updateVaultEnvironmentSchema.safeParse(req.body);
  if (!parsed.success || Object.keys(parsed.data).length === 0) {
    res.status(400).json({ error: 'Invalid environment update payload', details: parsed.error?.flatten() });
    return;
  }

  try {
    const environment = await vaultStructureService.updateEnvironment(
      access.tenantId,
      access.projectId,
      access.environment,
      access.authCtx.actorId,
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
  const access = await openEnvironment(req, res, 'ADMIN', ['manage_projects', 'delete_secrets']);
  if (!access) return;

  try {
    const force = req.query.force === 'true';
    const result = await vaultStructureService.deleteEnvironment(
      access.tenantId,
      access.projectId,
      access.environment,
      access.authCtx.actorId,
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
  const access = await openEnvironment(req, res, 'VIEWER', [], 'read');
  if (!access) return;

  try {
    const data = await vaultStructureService.listFolders(access.tenantId, access.projectId, access.environment);
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to list folders' });
  }
}

/** GET /api/v1/vault/:projectId/environments/:environment/folders/details?path=... */
export async function getVaultFolderDetails(req: Request, res: Response): Promise<void> {
  const pathCheck = folderPathSchema.safeParse(req.query.path || '');
  if (!pathCheck.success || !pathCheck.data) {
    res.status(400).json({ error: 'Invalid projectId, environment, or folder path' });
    return;
  }
  const access = await openEnvironment(req, res, 'VIEWER', [], 'read');
  if (!access) return;

  try {
    const folder = await vaultStructureService.getFolderDetails(
      access.tenantId,
      access.projectId,
      access.environment,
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
  const access = await openEnvironment(req, res, 'EDITOR', ['manage_projects', 'manage_secrets']);
  if (!access) return;

  const parsed = createVaultFolderSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid folder payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const folder = await vaultStructureService.createFolder(
      access.tenantId,
      access.projectId,
      access.environment,
      access.authCtx.actorId,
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
  const access = await openEnvironment(req, res, 'EDITOR', ['manage_projects', 'manage_secrets']);
  if (!access) return;

  const parsed = updateVaultFolderSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid folder update payload', details: parsed.error.flatten() });
    return;
  }

  try {
    const folder = await vaultStructureService.updateFolder(
      access.tenantId,
      access.projectId,
      access.environment,
      access.authCtx.actorId,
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
  const pathCheck = folderPathSchema.safeParse(req.query.path || req.body?.path || '');
  if (!pathCheck.success || !pathCheck.data) {
    res.status(400).json({ error: 'Invalid projectId, environment, or folder path' });
    return;
  }

  const mode = req.query.mode === 'purge' ? 'purge' : 'unlink';
  const requiredLevel = mode === 'purge' ? 'ADMIN' : 'EDITOR';
  const reqPerms = mode === 'purge' ? ['manage_projects', 'delete_secrets'] : ['manage_projects', 'manage_secrets'];

  const access = await openEnvironment(req, res, requiredLevel, reqPerms);
  if (!access) return;

  try {
    const result = await vaultStructureService.deleteFolder(
      access.tenantId,
      access.projectId,
      access.environment,
      pathCheck.data,
      access.authCtx.actorId,
      mode,
    );
    res.json(result);
  } catch (err: any) {
    if (err.message === 'Folder not found') {
      res.status(404).json({ error: err.message });
      return;
    }
    if (err instanceof NameConflictError) {
      res.status(409).json({ error: err.message, code: 'NAME_CONFLICT' });
      return;
    }
    res.status(500).json({ error: 'Failed to delete folder' });
  }
}
