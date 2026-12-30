import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { requireUser } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import { longTimeLimit } from '../middlewares/time-limit';
import {
  bulkPurgeRecycleBinEndpoint,
  bulkRestoreRecycleBinEndpoint,
  emptyRecycleBinEndpoint,
  listRecycleBin,
  purgeRecycleBinItem,
  restoreRecycleBinItem,
} from '../controllers/recycle-bin.controller';

const router = asyncRouter();

/**
 * @openapi
 * /api/v1/recycle-bin:
 *   get:
 *     tags: [Recycle Bin]
 *     summary: List all deleted items in the active organization Recycle Bin (RBAC-filtered)
 *     responses:
 *       200: { description: Unified Recycle Bin list with category counts }
 */
router.get('/', authenticate, requireUser, rateLimitMiddleware(60, '60s') as any, listRecycleBin as any);

router.post(
  '/bulk-restore',
  authenticate,
  requireUser,
  requireWritableControlPlane as any,
  rateLimitMiddleware(20, '60s') as any,
  longTimeLimit,
  bulkRestoreRecycleBinEndpoint as any,
);

router.post(
  '/bulk-purge',
  authenticate,
  requireUser,
  requireWritableControlPlane as any,
  rateLimitMiddleware(20, '60s') as any,
  longTimeLimit,
  bulkPurgeRecycleBinEndpoint as any,
);

router.post(
  '/:itemKind/:id/restore',
  authenticate,
  requireUser,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  longTimeLimit,
  restoreRecycleBinItem as any,
);

router.delete(
  '/:itemKind/:id/purge',
  authenticate,
  requireUser,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  longTimeLimit,
  purgeRecycleBinItem as any,
);

router.post(
  '/empty',
  authenticate,
  requireUser,
  requireWritableControlPlane as any,
  rateLimitMiddleware(5, '60s') as any,
  longTimeLimit,
  emptyRecycleBinEndpoint as any,
);

export default router;
