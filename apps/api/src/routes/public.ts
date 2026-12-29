import { asyncRouter } from '../utils/async-route';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { acknowledgePublicShareClose, getPublicShareMeta, revealPublicShare } from '../controllers/shares.controller';

const router = asyncRouter();

/**
 * @openapi
 * /api/v1/public/share/{token}:
 *   get:
 *     tags: [Sharing]
 *     summary: Get burn-after-reading external share metadata
 *     security: []
 *     parameters:
 *       - in: path
 *         name: token
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       200: { description: Share link metadata }
 */
router.get('/share/:token', rateLimitMiddleware(60, '60s') as any, getPublicShareMeta as any);

/**
 * @openapi
 * /api/v1/public/share/{token}/reveal:
 *   post:
 *     tags: [Sharing]
 *     summary: Reveal (and consume one view of) a burn-after-reading external share
 *     security: []
 *     parameters:
 *       - in: path
 *         name: token
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       200: { description: Decrypted shared credential }
 */
router.post('/share/:token/reveal', rateLimitMiddleware(15, '60s') as any, revealPublicShare as any);

/**
 * @openapi
 * /api/v1/public/share/{token}/acknowledge-close:
 *   post:
 *     tags: [Sharing]
 *     summary: Acknowledge copying an external share credential and close session
 *     security: []
 *     parameters:
 *       - in: path
 *         name: token
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       200: { description: Receipt with remaining/pending view count and audit acknowledgment }
 */
router.post('/share/:token/acknowledge-close', rateLimitMiddleware(30, '60s') as any, acknowledgePublicShareClose as any);

export default router;
