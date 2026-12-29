import express from 'express';
import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { requireFreshAuth, requirePlatformAdmin, requireUser } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import {
  approveSettingException,
  cleanAllDataEndpoint,
  exportBackupEndpoint,
  getPublicSystemSettings,
  getSystemInfo,
  listSystemSettings,
  loadDemoDataEndpoint,
  restoreBackupEndpoint,
  revealSystemSetting,
  revokeGlobalSessionsEndpoint,
  rewrapMasterKeyEndpoint,
  runMaintenanceNowEndpoint,
  testSystemSmtp,
  updateSystemSettings,
} from '../controllers/system-settings.controller';

const router = asyncRouter();

/**
 * @openapi
 * /api/v1/system-settings/public:
 *   get:
 *     tags: [System Settings]
 *     summary: Get non-sensitive runtime configuration (Swagger state, app name, clipboard TTL)
 *     security: []
 *     responses:
 *       200: { description: Public system configuration }
 */
router.get('/public', getPublicSystemSettings as any);

/**
 * @openapi
 * /api/v1/system-settings/info:
 *   get:
 *     tags: [System Settings]
 *     summary: Get live service health, PostgreSQL/Redis versions & latency, and control plane diagnostics
 *     responses:
 *       200: { description: System health and version telemetry }
 */
router.get('/info', authenticate, requirePlatformAdmin, getSystemInfo as any);

/**
 * @openapi
 * /api/v1/system-settings:
 *   get:
 *     tags: [System Settings]
 *     summary: List all system settings stored in PostgreSQL system_setting table
 *     responses:
 *       200: { description: Settings list with masked secrets }
 *   put:
 *     tags: [System Settings]
 *     summary: Update system settings in system_setting table and hot-reload in memory
 *     responses:
 *       200: { description: Updated settings list }
 */
router.get('/', authenticate, requirePlatformAdmin, listSystemSettings as any);
router.put(
  '/',
  authenticate,
  requirePlatformAdmin,
  requireFreshAuth,
  rateLimitMiddleware(30, '60s') as any,
  updateSystemSettings as any,
);

/**
 * @openapi
 * /api/v1/system-settings/{key}/reveal:
 *   post:
 *     tags: [System Settings]
 *     summary: Reveal an AES-256-GCM encrypted system secret setting
 *     parameters:
 *       - in: path
 *         name: key
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       200: { description: Decrypted setting value }
 */
router.post(
  '/:key/reveal',
  authenticate,
  requirePlatformAdmin,
  requireFreshAuth,
  rateLimitMiddleware(20, '60s') as any,
  revealSystemSetting as any,
);

/**
 * @openapi
 * /api/v1/system-settings/test-smtp:
 *   post:
 *     tags: [System Settings]
 *     summary: Verify live SMTP connection settings
 *     responses:
 *       200: { description: SMTP verification result }
 */
router.post('/test-smtp', authenticate, requirePlatformAdmin, testSystemSmtp as any);

/**
 * @openapi
 * /api/v1/system-settings/demo-data:
 *   post:
 *     tags: [System Settings]
 *     summary: Populate multi-organization demo dataset (Superadmin / OWNER only)
 *     responses:
 *       201: { description: Demo organizations, projects, credentials, shares, JIT & passports created }
 *       403: { description: Superadmin OWNER role required }
 */
router.post(
  '/demo-data',
  authenticate,
  requirePlatformAdmin,
  requireFreshAuth,
  rateLimitMiddleware(5, '60s') as any,
  loadDemoDataEndpoint as any,
);

/**
 * @openapi
 * /api/v1/system-settings/danger/clean-all-data:
 *   post:
 *     tags: [System Settings]
 *     summary: Clean all data across organizations, projects, vaults, shares, and audit logs (Superadmin / OWNER + 2-step confirmation)
 *     responses:
 *       200: { description: All vault/org data wiped cleanly }
 *       400: { description: Missing 2-step confirmation payload }
 *       403: { description: Superadmin OWNER role required }
 */
router.post(
  '/danger/clean-all-data',
  authenticate,
  requirePlatformAdmin,
  requireFreshAuth,
  rateLimitMiddleware(5, '60s') as any,
  cleanAllDataEndpoint as any,
);

router.post(
  '/backup/export',
  authenticate,
  requireUser,
  requireFreshAuth,
  rateLimitMiddleware(5, '60s') as any,
  exportBackupEndpoint as any,
);

router.post(
  '/backup/restore',
  authenticate,
  requirePlatformAdmin,
  requireFreshAuth,
  rateLimitMiddleware(5, '60s') as any,
  // Snapshots are larger than the limit for ordinary requests, and are only read after the checks above
  express.json({ limit: '64mb' }),
  restoreBackupEndpoint as any,
);

router.post(
  '/kek/rewrap',
  authenticate,
  requirePlatformAdmin,
  requireFreshAuth,
  rateLimitMiddleware(5, '60s') as any,
  rewrapMasterKeyEndpoint as any,
);

/**
 * @openapi
 * /api/v1/system-settings/sessions/revoke-all-global:
 *   post:
 *     tags: [System Settings]
 *     summary: Emergency global session kill-switch across all operators (Superadmin OWNER + typed confirmation)
 *     responses:
 *       200: { description: All active sessions globally terminated and token epochs bumped }
 *       400: { description: Missing typed confirmation phrase }
 *       403: { description: Superadmin OWNER role required }
 */
router.post(
  '/sessions/revoke-all-global',
  authenticate,
  requirePlatformAdmin,
  requireFreshAuth,
  rateLimitMiddleware(5, '60s') as any,
  revokeGlobalSessionsEndpoint as any,
);

/**
 * @openapi
 * /api/v1/system-settings/maintenance/run:
 *   post:
 *     tags: [System Settings]
 *     summary: Run Vault Trash auto-purge and Audit Log retention pruning immediately (Superadmin OWNER only)
 *     responses:
 *       200: { description: Purged trash and pruned audit counts }
 *       403: { description: Superadmin OWNER role required }
 */
router.post(
  '/maintenance/run',
  authenticate,
  requirePlatformAdmin,
  rateLimitMiddleware(5, '60s') as any,
  runMaintenanceNowEndpoint as any,
);

/**
 * @openapi
 * /api/v1/system-settings/{key}/approve-exception:
 *   post:
 *     tags: [System Settings]
 *     summary: Confirm that a setting may keep deviating from the security baseline for another 90 days
 *     parameters:
 *       - in: path
 *         name: key
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       200: { description: Exception approved }
 *       404: { description: The setting does not deviate from the baseline }
 */
router.post(
  '/:key/approve-exception',
  authenticate,
  requirePlatformAdmin,
  requireFreshAuth,
  rateLimitMiddleware(30, '60s') as any,
  approveSettingException as any,
);

export default router;
