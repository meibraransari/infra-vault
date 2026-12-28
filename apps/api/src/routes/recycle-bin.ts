import { Router } from 'express';
import { authenticate } from '../middlewares/auth';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import {
  bulkPurgeRecycleBinEndpoint,
  bulkRestoreRecycleBinEndpoint,
  emptyRecycleBinEndpoint,
  listRecycleBin,
  purgeRecycleBinItem,
  restoreRecycleBinItem,
} from '../controllers/recycle-bin.controller';

const router = Router();

/**
 * @openapi
 * /api/v1/recycle-bin:
 *   get:
 *     tags: [Recycle Bin]
 *     summary: List all deleted items in the active organization Recycle Bin (RBAC-filtered)
 *     responses:
 *       200: { description: Unified Recycle Bin list with category counts }
 */
router.get('/', authenticate, rateLimitMiddleware(60, '60s') as any, listRecycleBin as any);

router.post(
  '/bulk-restore',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(20, '60s') as any,
  bulkRestoreRecycleBinEndpoint as any,
);

router.post(
  '/bulk-purge',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(20, '60s') as any,
  bulkPurgeRecycleBinEndpoint as any,
);

router.post(
  '/:itemKind/:id/restore',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  restoreRecycleBinItem as any,
);

router.delete(
  '/:itemKind/:id/purge',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  purgeRecycleBinItem as any,
);

router.post(
  '/empty',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(5, '60s') as any,
  emptyRecycleBinEndpoint as any,
);

export default router;
