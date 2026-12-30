import type { Request, Response } from 'express';
import { ScimError, scimService } from '../services/scim.service';
import { sendScimError } from '../middlewares/scim-auth';

const SCIM_CONTENT_TYPE = 'application/scim+json';

function handleScimError(res: Response, err: unknown): void {
  if (err instanceof ScimError) {
    sendScimError(res, err.status, err.message, err.scimType);
    return;
  }
  const msg = err instanceof Error ? err.message : 'SCIM request failed';
  sendScimError(res, 400, msg);
}

export async function scimServiceProviderConfig(_req: Request, res: Response): Promise<void> {
  res.type(SCIM_CONTENT_TYPE).json(scimService.getServiceProviderConfig());
}

export async function scimResourceTypes(_req: Request, res: Response): Promise<void> {
  res.type(SCIM_CONTENT_TYPE).json(scimService.getResourceTypes());
}

export async function scimSchemas(_req: Request, res: Response): Promise<void> {
  res.type(SCIM_CONTENT_TYPE).json(scimService.getSchemas());
}

export async function scimListUsers(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    const filter = typeof req.query.filter === 'string' ? req.query.filter : undefined;
    const startIndex = req.query.startIndex ? Number(req.query.startIndex) : undefined;
    const count = req.query.count ? Number(req.query.count) : undefined;
    const out = await scimService.listUsers(ctx.tenantId, { filter, startIndex, count });
    res.type(SCIM_CONTENT_TYPE).json(out);
  } catch (err) {
    handleScimError(res, err);
  }
}

export async function scimGetUser(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    const user = await scimService.getUser(ctx.tenantId, req.params.id);
    res.type(SCIM_CONTENT_TYPE).json(user);
  } catch (err) {
    handleScimError(res, err);
  }
}

export async function scimCreateUser(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    const { user } = await scimService.createUser(ctx.tenantId, ctx.tokenId, (req.body || {}) as Record<string, unknown>);
    res.status(201).type(SCIM_CONTENT_TYPE).json(user);
  } catch (err) {
    handleScimError(res, err);
  }
}

export async function scimReplaceUser(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    const user = await scimService.replaceUser(ctx.tenantId, ctx.tokenId, req.params.id, (req.body || {}) as Record<string, unknown>);
    res.type(SCIM_CONTENT_TYPE).json(user);
  } catch (err) {
    handleScimError(res, err);
  }
}

export async function scimPatchUser(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    const user = await scimService.patchUser(ctx.tenantId, ctx.tokenId, req.params.id, (req.body || {}) as Record<string, unknown>);
    res.type(SCIM_CONTENT_TYPE).json(user);
  } catch (err) {
    handleScimError(res, err);
  }
}

export async function scimDeleteUser(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    await scimService.deleteUser(ctx.tenantId, ctx.tokenId, req.params.id);
    res.status(204).send();
  } catch (err) {
    handleScimError(res, err);
  }
}

export async function scimListGroups(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    const result = await scimService.listGroups(ctx.tenantId);
    res.type(SCIM_CONTENT_TYPE).json(result);
  } catch (err) {
    handleScimError(res, err);
  }
}

function extractMemberIds(membersRaw: unknown): string[] {
  if (!Array.isArray(membersRaw)) return [];
  return membersRaw
    .map(m => (m && typeof m === 'object' ? (m as Record<string, unknown>).value : m))
    .filter(v => typeof v === 'string' && v.trim())
    .map(v => String(v).trim());
}

export async function scimCreateGroup(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    const body = (req.body || {}) as Record<string, unknown>;
    const displayName = typeof body.displayName === 'string' ? body.displayName : '';
    const group = await scimService.syncGroupMembership(
      ctx.tenantId,
      ctx.tokenId,
      displayName,
      extractMemberIds(body.members),
      'replace',
    );
    res.status(201).type(SCIM_CONTENT_TYPE).json(group);
  } catch (err) {
    handleScimError(res, err);
  }
}

export async function scimReplaceGroup(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    const body = (req.body || {}) as Record<string, unknown>;
    const displayName = typeof body.displayName === 'string' && body.displayName.trim() ? body.displayName : req.params.id;
    const group = await scimService.syncGroupMembership(
      ctx.tenantId,
      ctx.tokenId,
      displayName,
      extractMemberIds(body.members),
      'replace',
    );
    res.type(SCIM_CONTENT_TYPE).json(group);
  } catch (err) {
    handleScimError(res, err);
  }
}

export async function scimPatchGroup(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    const body = (req.body || {}) as Record<string, unknown>;
    const ops = Array.isArray(body.Operations) ? (body.Operations as Array<Record<string, unknown>>) : [];
    let lastGroup = null;
    for (const op of ops) {
      const action = String(op.op || 'replace').toLowerCase();
      const path = typeof op.path === 'string' ? op.path.toLowerCase() : '';
      if (path && !path.startsWith('members')) continue;
      const ids = extractMemberIds(op.value);
      const mode = action === 'add' ? 'add' : action === 'remove' ? 'remove' : 'replace';
      lastGroup = await scimService.syncGroupMembership(ctx.tenantId, ctx.tokenId, req.params.id, ids, mode);
    }
    if (!lastGroup) {
      lastGroup = await scimService.syncGroupMembership(ctx.tenantId, ctx.tokenId, req.params.id, [], 'add');
    }
    res.type(SCIM_CONTENT_TYPE).json(lastGroup);
  } catch (err) {
    handleScimError(res, err);
  }
}

export async function scimDeleteGroup(req: Request, res: Response): Promise<void> {
  try {
    const ctx = req.scimContext!;
    await scimService.syncGroupMembership(ctx.tenantId, ctx.tokenId, req.params.id, [], 'replace');
    res.status(204).send();
  } catch (err) {
    handleScimError(res, err);
  }
}
