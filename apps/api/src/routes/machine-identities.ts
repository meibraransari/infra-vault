/**
 * Machine Identity Routes — Passport Management
 *
 * Endpoints for people with the manage_identities permission. A passport cannot manage passports.
 * The raw token is created and shown ONCE — never stored or shown again.
 */

import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { rbacMiddleware } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import {
  createPassport,
  listPassports,
  getPassport,
  updatePassport,
  revokePassport,
} from '../controllers/machine-identity.controller';

const router = asyncRouter();

/**
 * @openapi
 * /api/v1/identities/{tenantId}/passports:
 *   post:
 *     tags: [Machine Identities]
 *     summary: Create a Machine Identity Passport
 *     description: >
 *       Generates a new Machine Identity and returns the raw Passport token.
 *       IMPORTANT: The token is shown ONCE. Save it immediately.
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema:
 *           type: string
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [name, projectId, scopes]
 *             properties:
 *               name:
 *                 type: string
 *                 example: "Acme Prod Payment Service"
 *               projectId:
 *                 type: string
 *                 format: uuid
 *                 description: The only project this passport can work in.
 *               scopes:
 *                 type: array
 *                 items:
 *                   type: string
 *                 example: ["prod:read", "dev:read"]
 *               expiresAt:
 *                 type: string
 *                 format: date-time
 *                 description: Optional expiry, at most one year ahead. Defaults to 30 days.
 *               allowedIps:
 *                 type: array
 *                 items:
 *                   type: string
 *                 example: ["10.20.0.0/16"]
 *                 description: IP addresses or CIDR ranges the passport may be used from. Required while REQUIRE_PASSPORT_IP_ALLOWLIST is on.
 *     responses:
 *       201:
 *         description: Passport created. Token shown once.
 *       400:
 *         description: Invalid input
 *       401:
 *         description: Unauthorized
 *       403:
 *         description: Forbidden — manage_identities is required, and nobody can grant more access than they have in the project
 */
router.post(
  '/:tenantId/passports',
  authenticate,
  requireWritableControlPlane,
  rbacMiddleware('admin', 'manage_identities'),
  rateLimitMiddleware(5, '60s'),
  createPassport,
);

/**
 * @openapi
 * /api/v1/identities/{tenantId}/passports:
 *   get:
 *     tags: [Machine Identities]
 *     summary: List all Machine Identities
 *     description: Returns metadata of all Machine Identities for the tenant. Never returns tokens.
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema:
 *           type: string
 *     responses:
 *       200:
 *         description: List of identities
 */
router.get(
  '/:tenantId/passports',
  authenticate,
  rbacMiddleware('admin', 'manage_identities'),
  listPassports,
);

/**
 * @openapi
 * /api/v1/identities/{tenantId}/passports/{identityId}:
 *   get:
 *     tags: [Machine Identities]
 *     summary: Get Machine Identity details
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema:
 *           type: string
 *       - in: path
 *         name: identityId
 *         required: true
 *         schema:
 *           type: string
 *     responses:
 *       200:
 *         description: Identity metadata
 *       404:
 *         description: Not found
 */
router.get(
  '/:tenantId/passports/:identityId',
  authenticate,
  rbacMiddleware('admin', 'manage_identities'),
  getPassport,
);

/**
 * @openapi
 * /api/v1/identities/{tenantId}/passports/{identityId}:
 *   patch:
 *     tags: [Machine Identities]
 *     summary: Change the name, project, scopes or IP allowlist of a Machine Identity
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema:
 *           type: string
 *       - in: path
 *         name: identityId
 *         required: true
 *         schema:
 *           type: string
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               name:
 *                 type: string
 *               projectId:
 *                 type: string
 *                 format: uuid
 *               scopes:
 *                 type: array
 *                 items:
 *                   type: string
 *               allowedIps:
 *                 type: array
 *                 items:
 *                   type: string
 *     responses:
 *       200:
 *         description: Updated identity metadata
 *       403:
 *         description: Forbidden — nobody can grant more access than they have in the project
 *       404:
 *         description: Not found
 */
router.patch(
  '/:tenantId/passports/:identityId',
  authenticate,
  requireWritableControlPlane,
  rbacMiddleware('admin', 'manage_identities'),
  updatePassport,
);

/**
 * @openapi
 * /api/v1/identities/{tenantId}/passports/{identityId}:
 *   delete:
 *     tags: [Machine Identities]
 *     summary: Revoke a Machine Identity (instant kill switch)
 *     description: >
 *       Immediately revokes the Machine Identity. Any subsequent requests
 *       using this token will be rejected.
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema:
 *           type: string
 *       - in: path
 *         name: identityId
 *         required: true
 *         schema:
 *           type: string
 *     responses:
 *       200:
 *         description: Identity revoked
 *       401:
 *         description: Unauthorized
 */
router.delete(
  '/:tenantId/passports/:identityId',
  authenticate,
  rbacMiddleware('admin', 'manage_identities'),
  revokePassport,
);

export default router;
