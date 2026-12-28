import { Request, Response } from 'express';
import { getAuthContext } from '../utils/request';
import { recycleBinService, type RecycleBinItemKind } from '../services/recycle-bin.service';
import { uuidSchema } from '../schemas/common-schema';

const VALID_ITEM_KINDS = new Set<RecycleBinItemKind>([
  'SECRET',
  'PROJECT',
  'VAULT_ENVIRONMENT',
  'VAULT_FOLDER',
  'CUSTOM_ROLE',
  'WEBHOOK',
  'ORG_MEMBER',
]);

/** GET /api/v1/recycle-bin */
export async function listRecycleBin(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden: No active organization context' });
    return;
  }

  const rawType = typeof req.query.type === 'string' ? req.query.type.trim().toUpperCase() : 'ALL';
  if (rawType !== 'ALL' && !VALID_ITEM_KINDS.has(rawType as RecycleBinItemKind)) {
    res.status(400).json({ error: 'Invalid recycle bin type filter' });
    return;
  }

  const rawProjectId = typeof req.query.projectId === 'string' && req.query.projectId.trim()
    ? req.query.projectId.trim()
    : undefined;
  if (rawProjectId && !uuidSchema.safeParse(rawProjectId).success) {
    res.status(400).json({ error: 'Invalid projectId filter' });
    return;
  }

  const search = typeof req.query.search === 'string' ? req.query.search : undefined;

  try {
    const result = await recycleBinService.listItems(authCtx, authCtx.tenantId, {
      type: rawType as RecycleBinItemKind | 'ALL',
      projectId: rawProjectId,
      search,
    });
    res.json(result);
  } catch (err: any) {
    if (err?.message?.startsWith('Forbidden')) {
      res.status(403).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to load Recycle Bin items' });
  }
}

/** POST /api/v1/recycle-bin/:itemKind/:id/restore */
export async function restoreRecycleBinItem(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden: No active organization context' });
    return;
  }

  const itemKind = String(req.params.itemKind || '').trim().toUpperCase() as RecycleBinItemKind;
  if (!VALID_ITEM_KINDS.has(itemKind)) {
    res.status(400).json({ error: 'Invalid itemKind' });
    return;
  }

  const idCheck = uuidSchema.safeParse(req.params.id);
  if (!idCheck.success) {
    res.status(400).json({ error: 'Invalid item ID' });
    return;
  }

  try {
    const result = await recycleBinService.restoreItem(authCtx, authCtx.tenantId, itemKind, idCheck.data);
    res.json(result);
  } catch (err: any) {
    if (err?.message?.startsWith('Forbidden')) {
      res.status(403).json({ error: err.message });
      return;
    }
    if (err?.message?.includes('not found') || err?.message?.includes('missing')) {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(400).json({ error: err?.message || 'Failed to restore item from Recycle Bin' });
  }
}

/** DELETE /api/v1/recycle-bin/:itemKind/:id/purge */
export async function purgeRecycleBinItem(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden: No active organization context' });
    return;
  }

  const itemKind = String(req.params.itemKind || '').trim().toUpperCase() as RecycleBinItemKind;
  if (!VALID_ITEM_KINDS.has(itemKind)) {
    res.status(400).json({ error: 'Invalid itemKind' });
    return;
  }

  const idCheck = uuidSchema.safeParse(req.params.id);
  if (!idCheck.success) {
    res.status(400).json({ error: 'Invalid item ID' });
    return;
  }

  try {
    const result = await recycleBinService.purgeItem(authCtx, authCtx.tenantId, itemKind, idCheck.data);
    res.json(result);
  } catch (err: any) {
    if (err?.message?.startsWith('Forbidden')) {
      res.status(403).json({ error: err.message });
      return;
    }
    if (err?.message?.includes('not found')) {
      res.status(404).json({ error: err.message });
      return;
    }
    res.status(400).json({ error: err?.message || 'Failed to permanently delete item' });
  }
}

/** POST /api/v1/recycle-bin/empty */
export async function emptyRecycleBinEndpoint(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden: No active organization context' });
    return;
  }

  const confirmText = typeof req.body?.confirmText === 'string' ? req.body.confirmText.trim().toUpperCase() : '';
  if (confirmText !== 'EMPTY RECYCLE BIN') {
    res.status(400).json({ error: 'Type EMPTY RECYCLE BIN to confirm permanent purge.' });
    return;
  }

  const rawType = typeof req.body?.type === 'string' ? req.body.type.trim().toUpperCase() : 'ALL';
  if (rawType !== 'ALL' && !VALID_ITEM_KINDS.has(rawType as RecycleBinItemKind)) {
    res.status(400).json({ error: 'Invalid itemKind filter' });
    return;
  }

  try {
    const result = await recycleBinService.emptyRecycleBin(
      authCtx,
      authCtx.tenantId,
      rawType as RecycleBinItemKind | 'ALL',
    );
    res.json(result);
  } catch (err: any) {
    if (err?.message?.startsWith('Forbidden')) {
      res.status(403).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Failed to empty Recycle Bin' });
  }
}
