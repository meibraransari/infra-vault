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

// Giving shares and taking them back: with the permission in the organization, or as ADMIN of a
// project. The controllers keep everybody to the projects in which they may share.
const mayShare = rbacMiddleware('admin', 'share_secrets', { orAsProjectAdmin: true }) as any;
const writable = requireWritableControlPlane as any;

router.get('/recipients', authenticate, mayShare, rateLimitMiddleware(60, '60s') as any, listShareRecipients as any);
router.post('/scopes', authenticate, mayShare, writable, rateLimitMiddleware(30, '60s') as any, createScopeShare as any);

router.get('/granted', authenticate, mayShare, listGrantedShares as any);
router.get('/folders/granted', authenticate, mayShare, listGrantedFolderShares as any);
router.get('/scopes/granted', authenticate, mayShare, listGrantedScopeShares as any);
router.get('/external/granted', authenticate, mayShare, listGrantedExternalLinks as any);

router.patch('/folders/:folderShareId', authenticate, mayShare, writable, updateFolderShare as any);
router.patch('/scopes/:scopeShareId', authenticate, mayShare, writable, updateScopeShare as any);
router.patch('/:shareId', authenticate, mayShare, writable, updateCredentialShare as any);

// Taking access away stays possible while the vault is frozen
router.post('/revoke-user', authenticate, mayShare, revokeAllSharesForUser as any);
router.delete('/folders/:folderShareId', authenticate, mayShare, revokeFolderShare as any);
router.delete('/scopes/:scopeShareId', authenticate, mayShare, revokeScopeShare as any);
router.delete('/external/:linkId', authenticate, mayShare, revokeExternalLink as any);
router.delete('/:shareId', authenticate, mayShare, revokeCredentialShare as any);

export default router;
