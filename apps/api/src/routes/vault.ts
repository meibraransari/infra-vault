import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { requireUser } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import { longTimeLimit } from '../middlewares/time-limit';
import {
  activateVaultSecretVersion,
  bulkDeleteVaultCredentials,
  bulkImportEnv,
  bulkMoveVaultCredentials,
  createVaultCredential,
  deleteVaultCredential,
  exportVaultInventory,
  generateSshKeypairTool,
  getVaultCredentialValue,
  getVaultDiffMatrix,
  getVaultSecretVersionValue,
  getVaultSummary,
  listVaultCredentials,
  listVaultSecretVersions,
  listVaultTrash,
  purgeVaultCredential,
  restoreVaultCredential,
  rollbackVaultSecretVersion,
  updateVaultCredential,
} from '../controllers/secrets.controller';
import {
  createCredentialShare,
  createExternalLink,
  createFolderShare,
  listCredentialShares,
  listExternalLinks,
} from '../controllers/shares.controller';
import {
  createVaultEnvironment,
  createVaultFolder,
  deleteVaultEnvironment,
  deleteVaultFolder,
  getVaultEnvironmentDetails,
  getVaultFolderDetails,
  listVaultEnvironments,
  listVaultFolders,
  updateVaultEnvironment,
  updateVaultFolder,
} from '../controllers/vault-structure.controller';

const router = asyncRouter();

/**
 * @openapi
 * /api/v1/vault/tools/generate-ssh:
 *   post:
 *     tags: [Vault]
 *     summary: Generate an Ed25519 SSH keypair in RAM
 *     responses:
 *       200: { description: Ephemeral Ed25519 public/private keypair }
 */
router.post('/tools/generate-ssh', authenticate, requireUser, rateLimitMiddleware(30, '60s') as any, generateSshKeypairTool as any);

/**
 * @openapi
 * /api/v1/vault/{projectId}/summary:
 *   get:
 *     tags: [Vault]
 *     summary: Get project vault environments, folders, and credential counts
 *     parameters:
 *       - in: path
 *         name: projectId
 *         required: true
 *         schema: { type: string, format: uuid }
 *     responses:
 *       200: { description: Vault summary }
 */
router.get('/:projectId/summary', authenticate, getVaultSummary as any);

/**
 * @openapi
 * /api/v1/vault/{projectId}/diff:
 *   get:
 *     tags: [Vault]
 *     summary: Compare credential matrix across environments
 *     parameters:
 *       - in: path
 *         name: projectId
 *         required: true
 *         schema: { type: string, format: uuid }
 *       - in: query
 *         name: envs
 *         schema: { type: string, example: "dev,preview,prod" }
 *     responses:
 *       200: { description: Environment diff matrix }
 */
router.get('/:projectId/diff', authenticate, getVaultDiffMatrix as any);
router.get('/:projectId/inventory', authenticate, exportVaultInventory as any);
router.get('/:projectId/trash', authenticate, listVaultTrash as any);
router.post('/:projectId/secrets/bulk-move', authenticate, requireWritableControlPlane as any, rateLimitMiddleware(20, '60s') as any, longTimeLimit, bulkMoveVaultCredentials as any);
router.post('/:projectId/secrets/bulk-delete', authenticate, requireWritableControlPlane as any, rateLimitMiddleware(20, '60s') as any, longTimeLimit, bulkDeleteVaultCredentials as any);
router.post('/:projectId/secrets/:secretId/restore', authenticate, requireWritableControlPlane as any, restoreVaultCredential as any);
router.delete('/:projectId/secrets/:secretId/purge', authenticate, requireWritableControlPlane as any, purgeVaultCredential as any);

// ─── Environment Manager ───────────────────────────────────────────────────

/**
 * @openapi
 * /api/v1/vault/{projectId}/environments:
 *   get:
 *     tags: [Vault]
 *     summary: List environments with metadata and counts
 *     parameters:
 *       - in: path
 *         name: projectId
 *         required: true
 *         schema: { type: string, format: uuid }
 *     responses:
 *       200: { description: Environment list }
 *   post:
 *     tags: [Vault]
 *     summary: Create a new environment with optional protection and metadata
 *     parameters:
 *       - in: path
 *         name: projectId
 *         required: true
 *         schema: { type: string, format: uuid }
 *     responses:
 *       201: { description: Created environment }
 */
router.get('/:projectId/environments', authenticate, listVaultEnvironments as any);
router.post('/:projectId/environments', authenticate, requireWritableControlPlane as any, createVaultEnvironment as any);
router.get('/:projectId/environments/:environment/details', authenticate, getVaultEnvironmentDetails as any);
router.patch('/:projectId/environments/:environment', authenticate, requireWritableControlPlane as any, longTimeLimit, updateVaultEnvironment as any);
router.delete('/:projectId/environments/:environment', authenticate, requireWritableControlPlane as any, longTimeLimit, deleteVaultEnvironment as any);

// ─── Folder Manager ────────────────────────────────────────────────────────
router.get('/:projectId/environments/:environment/folders', authenticate, listVaultFolders as any);
router.get('/:projectId/environments/:environment/folders/details', authenticate, getVaultFolderDetails as any);
router.post('/:projectId/environments/:environment/folders', authenticate, requireWritableControlPlane as any, createVaultFolder as any);
router.patch('/:projectId/environments/:environment/folders', authenticate, requireWritableControlPlane as any, longTimeLimit, updateVaultFolder as any);
router.delete('/:projectId/environments/:environment/folders', authenticate, requireWritableControlPlane as any, longTimeLimit, deleteVaultFolder as any);

/**
 * @openapi
 * /api/v1/vault/{projectId}/environments/{environment}/secrets:
 *   get:
 *     tags: [Vault]
 *     summary: List credentials in a project environment
 *     parameters:
 *       - in: path
 *         name: projectId
 *         required: true
 *         schema: { type: string, format: uuid }
 *       - in: path
 *         name: environment
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       200: { description: Credential metadata list }
 */
router.get(
  '/:projectId/environments/:environment/secrets',
  authenticate,
  rateLimitMiddleware(120, '60s') as any,
  listVaultCredentials as any,
);

/**
 * @openapi
 * /api/v1/vault/{projectId}/environments/{environment}/secrets:
 *   post:
 *     tags: [Vault]
 *     summary: Create an encrypted credential in a project environment
 *     parameters:
 *       - in: path
 *         name: projectId
 *         required: true
 *         schema: { type: string, format: uuid }
 *       - in: path
 *         name: environment
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       201: { description: Created credential metadata }
 */
router.post(
  '/:projectId/environments/:environment/secrets',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  createVaultCredential as any,
);

router.post(
  '/:projectId/environments/:environment/import',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(20, '60s') as any,
  bulkImportEnv as any,
);

/**
 * @openapi
 * /api/v1/vault/{projectId}/secrets/{secretId}/value:
 *   get:
 *     tags: [Vault]
 *     summary: Decrypt a project credential value (optionally resolving ${KEY} references)
 *     parameters:
 *       - in: path
 *         name: projectId
 *         required: true
 *         schema: { type: string, format: uuid }
 *       - in: path
 *         name: secretId
 *         required: true
 *         schema: { type: string, format: uuid }
 *       - in: query
 *         name: resolve
 *         schema: { type: string, enum: ["true", "false"] }
 *     responses:
 *       200: { description: Decrypted credential }
 */
router.get(
  '/:projectId/secrets/:secretId/value',
  authenticate,
  rateLimitMiddleware(60, '60s') as any,
  getVaultCredentialValue as any,
);

router.put(
  '/:projectId/secrets/:secretId',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  updateVaultCredential as any,
);

router.delete(
  '/:projectId/secrets/:secretId',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  deleteVaultCredential as any,
);

/**
 * @openapi
 * /api/v1/vault/{projectId}/secrets/{secretId}/versions:
 *   get:
 *     tags: [Vault]
 *     summary: List version snapshots of a credential
 *     parameters:
 *       - in: path
 *         name: projectId
 *         required: true
 *         schema: { type: string, format: uuid }
 *       - in: path
 *         name: secretId
 *         required: true
 *         schema: { type: string, format: uuid }
 *     responses:
 *       200: { description: Version history }
 */
router.get(
  '/:projectId/secrets/:secretId/versions',
  authenticate,
  listVaultSecretVersions as any,
);

/**
 * @openapi
 * /api/v1/vault/{projectId}/secrets/{secretId}/versions/{version}/rollback:
 *   post:
 *     tags: [Vault]
 *     summary: Roll back a credential to a prior version
 *     parameters:
 *       - in: path
 *         name: projectId
 *         required: true
 *         schema: { type: string, format: uuid }
 *       - in: path
 *         name: secretId
 *         required: true
 *         schema: { type: string, format: uuid }
 *       - in: path
 *         name: version
 *         required: true
 *         schema: { type: integer }
 *     responses:
 *       200: { description: Rolled-back credential metadata }
 */
router.get(
  '/:projectId/secrets/:secretId/versions/:version/value',
  authenticate,
  rateLimitMiddleware(60, '60s') as any,
  getVaultSecretVersionValue as any,
);

router.post(
  '/:projectId/secrets/:secretId/versions/:version/activate',
  authenticate,
  requireWritableControlPlane as any,
  activateVaultSecretVersion as any,
);

router.post(
  '/:projectId/secrets/:secretId/versions/:version/rollback',
  authenticate,
  requireWritableControlPlane as any,
  rollbackVaultSecretVersion as any,
);

router.get(
  '/:projectId/secrets/:secretId/shares',
  authenticate,
  listCredentialShares as any,
);

router.post(
  '/:projectId/secrets/:secretId/shares',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(30, '60s') as any,
  createCredentialShare as any,
);

router.get(
  '/:projectId/secrets/:secretId/external-links',
  authenticate,
  listExternalLinks as any,
);

router.post(
  '/:projectId/secrets/:secretId/external-links',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(20, '60s') as any,
  createExternalLink as any,
);

router.post(
  '/:projectId/folders/shares',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(20, '60s') as any,
  createFolderShare as any,
);

export default router;
