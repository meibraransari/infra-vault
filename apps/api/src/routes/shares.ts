import { Router } from 'express';
import { authenticate } from '../middlewares/auth';
import { rbacMiddleware } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import {
  getFolderShareSecretValue,
  getReceivedShareValue,
  listGrantedExternalLinks,
  listGrantedFolderShares,
  listGrantedShares,
  listReceivedFolderShares,
  listReceivedShares,
  revokeCredentialShare,
  revokeExternalLink,
  revokeFolderShare,
  updateCredentialShare,
  updateReceivedShareValue,
} from '../controllers/shares.controller';

const router = Router();

// Recipient micro-share endpoints (NO organization/project membership required)
/**
 * @openapi
 * /api/v1/shares/received:
 *   get:
 *     tags: [Sharing]
 *     summary: List time-bound micro-level credentials shared with caller
 *     responses:
 *       200: { description: Shared credentials }
 */
router.get('/received', authenticate, listReceivedShares as any);
router.get(
  '/received/:shareId/value',
  authenticate,
  rateLimitMiddleware(60, '60s') as any,
  getReceivedShareValue as any,
);
router.put(
  '/received/:shareId/value',
  authenticate,
  rateLimitMiddleware(30, '60s') as any,
  updateReceivedShareValue as any,
);

/**
 * @openapi
 * /api/v1/shares/folders/received:
 *   get:
 *     tags: [Sharing]
 *     summary: List folder-level micro-shares received by caller
 *     responses:
 *       200: { description: Shared folders }
 */
router.get('/folders/received', authenticate, listReceivedFolderShares as any);
router.get(
  '/folders/received/:folderShareId/secrets/:secretId/value',
  authenticate,
  rateLimitMiddleware(60, '60s') as any,
  getFolderShareSecretValue as any,
);

// Admin share management within active organization
router.get('/granted', authenticate, rbacMiddleware('admin', 'share_secrets') as any, listGrantedShares as any);
router.patch('/:shareId', authenticate, rbacMiddleware('admin', 'share_secrets') as any, updateCredentialShare as any);
router.get('/folders/granted', authenticate, rbacMiddleware('admin', 'share_secrets') as any, listGrantedFolderShares as any);
router.get('/external/granted', authenticate, rbacMiddleware('admin', 'share_secrets') as any, listGrantedExternalLinks as any);
router.delete('/folders/:folderShareId', authenticate, rbacMiddleware('admin', 'share_secrets') as any, revokeFolderShare as any);
router.delete('/external/:linkId', authenticate, rbacMiddleware('admin', 'share_secrets') as any, revokeExternalLink as any);
router.delete('/:shareId', authenticate, rbacMiddleware('admin', 'share_secrets') as any, revokeCredentialShare as any);

export default router;
