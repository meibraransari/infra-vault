import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { rbacMiddleware, requireUser } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import {
  createScopeShare,
  getFolderShareSecretValue,
  getReceivedShareValue,
  getScopeShareSecretValue,
  listGrantedExternalLinks,
  listGrantedFolderShares,
  listGrantedScopeShares,
  listGrantedShares,
  listReceivedFolderShares,
  listReceivedScopeShares,
  listReceivedShares,
  listShareRecipients,
  revokeAllSharesForUser,
  revokeCredentialShare,
  revokeExternalLink,
  revokeFolderShare,
  revokeScopeShare,
  updateCredentialShare,
  updateFolderShare,
  updateFolderShareSecretValue,
  updateReceivedShareValue,
  updateScopeShare,
  updateScopeShareSecretValue,
} from '../controllers/shares.controller';

const router = asyncRouter();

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
router.get('/received', authenticate, requireUser, listReceivedShares as any);
router.get(
  '/received/:shareId/value',
  authenticate,
  requireUser,
  rateLimitMiddleware(60, '60s') as any,
  getReceivedShareValue as any,
);
router.put(
  '/received/:shareId/value',
  authenticate,
  requireUser,
  requireWritableControlPlane as any,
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
router.get('/folders/received', authenticate, requireUser, listReceivedFolderShares as any);
router.get(
  '/folders/received/:folderShareId/secrets/:secretId/value',
  authenticate,
  requireUser,
  rateLimitMiddleware(60, '60s') as any,
  getFolderShareSecretValue as any,
);
router.put(
  '/folders/received/:folderShareId/secrets/:secretId/value',
  authenticate,
  requireUser,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  updateFolderShareSecretValue as any,
);

// Tenant / Project / Environment scope micro-shares (NO permanent org/project membership required)
router.get('/scopes/received', authenticate, requireUser, listReceivedScopeShares as any);
router.get(
  '/scopes/received/:scopeShareId/secrets/:secretId/value',
  authenticate,
  requireUser,
  rateLimitMiddleware(60, '60s') as any,
  getScopeShareSecretValue as any,
);
router.put(
  '/scopes/received/:scopeShareId/secrets/:secretId/value',
  authenticate,
  requireUser,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  updateScopeShareSecretValue as any,
);

// Admin / Project-Admin share recipient directory search (supports keyword filtering & audit logging)
router.get('/recipients', authenticate, requireUser, rateLimitMiddleware(60, '60s') as any, listShareRecipients as any);

// Admin share management within active organization
router.get('/granted', authenticate, rbacMiddleware('admin', 'share_secrets') as any, listGrantedShares as any);
router.get('/folders/granted', authenticate, rbacMiddleware('admin', 'share_secrets') as any, listGrantedFolderShares as any);
router.patch('/folders/:folderShareId', authenticate, requireUser, requireWritableControlPlane as any, rbacMiddleware('admin', 'share_secrets') as any, updateFolderShare as any);
router.post('/scopes', authenticate, requireUser, requireWritableControlPlane as any, rbacMiddleware('admin', 'share_secrets') as any, createScopeShare as any);
router.post('/revoke-user', authenticate, rbacMiddleware('admin', 'share_secrets') as any, revokeAllSharesForUser as any);
router.get('/scopes/granted', authenticate, rbacMiddleware('admin', 'share_secrets') as any, listGrantedScopeShares as any);
router.patch('/scopes/:scopeShareId', authenticate, requireUser, requireWritableControlPlane as any, rbacMiddleware('admin', 'share_secrets') as any, updateScopeShare as any);
router.delete('/scopes/:scopeShareId', authenticate, rbacMiddleware('admin', 'share_secrets') as any, revokeScopeShare as any);
router.get('/external/granted', authenticate, rbacMiddleware('admin', 'share_secrets') as any, listGrantedExternalLinks as any);
router.delete('/folders/:folderShareId', authenticate, rbacMiddleware('admin', 'share_secrets') as any, revokeFolderShare as any);
router.delete('/external/:linkId', authenticate, rbacMiddleware('admin', 'share_secrets') as any, revokeExternalLink as any);
router.patch('/:shareId', authenticate, requireUser, requireWritableControlPlane as any, rbacMiddleware('admin', 'share_secrets') as any, updateCredentialShare as any);
router.delete('/:shareId', authenticate, rbacMiddleware('admin', 'share_secrets') as any, revokeCredentialShare as any);

export default router;
