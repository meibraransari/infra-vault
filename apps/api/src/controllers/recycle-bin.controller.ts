import { Request, Response } from 'express';
import { getAuthContext } from '../utils/request';
import { sendFailure } from '../utils/client-error';
import { recycleBinService, type RecycleBinItemKind, type RecycleBinTarget } from '../services/recycle-bin.service';
import { uuidSchema } from '../schemas/common-schema';

/** As many credentials as one request can delete. Other items are handled one by one, so fewer of them. */
const MAX_TARGETS = 5_000;
const MAX_OTHER_TARGETS = 100;
const BULK_HINT = `Select 1 to ${MAX_TARGETS} items, at most ${MAX_OTHER_TARGETS} of them other than credentials`;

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
    sendFailure(res, err, 'Failed to restore item from Recycle Bin');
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
    sendFailure(res, err, 'Failed to permanently delete item');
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

function parseBulkTargets(rawItems: unknown): RecycleBinTarget[] | null {
  if (!Array.isArray(rawItems) || rawItems.length === 0 || rawItems.length > MAX_TARGETS) {
    return null;
  }
  const seen = new Set<string>();
  const targets: RecycleBinTarget[] = [];
  for (const item of rawItems) {
    if (!item || typeof item !== 'object') return null;
    const kind = String((item as any).itemKind || '').trim().toUpperCase() as RecycleBinItemKind;
    const idCheck = uuidSchema.safeParse((item as any).id);
    if (!VALID_ITEM_KINDS.has(kind) || !idCheck.success) return null;
    const key = `${kind}:${idCheck.data}`;
    if (!seen.has(key)) {
      seen.add(key);
      targets.push({ itemKind: kind, id: idCheck.data });
    }
  }
  return targets.filter(target => target.itemKind !== 'SECRET').length > MAX_OTHER_TARGETS ? null : targets;
}

/** POST /api/v1/recycle-bin/bulk-restore */
export async function bulkRestoreRecycleBinEndpoint(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden: No active organization context' });
    return;
  }

  const targets = parseBulkTargets(req.body?.items);
  if (!targets) {
    res.status(400).json({ error: BULK_HINT });
    return;
  }

  try {
    const result = await recycleBinService.bulkRestoreItems(authCtx, authCtx.tenantId, targets);
    res.json(result);
  } catch (err: any) {
    sendFailure(res, err, 'Batch restore failed');
  }
}

/** POST /api/v1/recycle-bin/bulk-purge */
export async function bulkPurgeRecycleBinEndpoint(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (!authCtx.tenantId) {
    res.status(403).json({ error: 'Forbidden: No active organization context' });
    return;
  }

  const targets = parseBulkTargets(req.body?.items);
  if (!targets) {
    res.status(400).json({ error: BULK_HINT });
    return;
  }

  try {
    const result = await recycleBinService.bulkPurgeItems(authCtx, authCtx.tenantId, targets);
    res.json(result);
  } catch (err: any) {
    sendFailure(res, err, 'Batch permanent purge failed');
  }
}
