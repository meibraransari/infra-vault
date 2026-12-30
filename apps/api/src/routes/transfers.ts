import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { fileTransfer } from '../middlewares/file-transfer';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireFreshAuth, requireUser } from '../middlewares/rbac';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import {
  downloadCredentialExport,
  downloadTemplate,
  importCredentials,
  previewCredentialExport,
  previewCredentialImport,
} from '../controllers/transfers.controller';

const router = asyncRouter();

const signedIn: any[] = [authenticate, requireUser];
const mayTransfer: any[] = [...signedIn, requireWritableControlPlane, requireFreshAuth];

/**
 * @openapi
 * /api/v1/transfers/template:
 *   get:
 *     tags: [Transfers]
 *     summary: Download a template to fill in and import
 *     description: Contains one example per credential type. Examples are ignored by the import.
 *     parameters:
 *       - in: query
 *         name: format
 *         schema: { type: string, enum: [csv, json], default: csv }
 *       - in: query
 *         name: types
 *         description: Credential types separated by commas, or ALL
 *         schema: { type: string, default: "ENV_VAR,PASSWORD,API_KEY,SSH_KEY,POSTGRES" }
 *     responses:
 *       200: { description: Template file }
 */
router.get('/template', authenticate, requireUser, rateLimitMiddleware(60, '60s') as any, downloadTemplate as any);

/**
 * @openapi
 * /api/v1/transfers/export/preview:
 *   post:
 *     tags: [Transfers]
 *     summary: Show what an export would contain, without any values
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [scope]
 *             properties:
 *               scope: { $ref: '#/components/schemas/ExportScope' }
 *     responses:
 *       200: { description: Number of credentials per project, environment and type, and the allowed formats }
 *       403: { description: The credentials may not be exported }
 */
router.post(
  '/export/preview',
  authenticate,
  requireUser,
  rateLimitMiddleware(60, '60s') as any,
  previewCredentialExport as any,
);

/**
 * @openapi
 * /api/v1/transfers/export:
 *   post:
 *     tags: [Transfers]
 *     summary: Export credentials to a file
 *     description: >
 *       Needs project access without an end date, the permission export_secrets (or the project role ADMIN) and a
 *       sign-in within the last 10 minutes. Readable formats are only available if CREDENTIAL_EXPORT_MODE is
 *       ALLOW_PLAINTEXT. Every exported credential is recorded in the audit log before the file is sent.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [scope, format]
 *             properties:
 *               scope: { $ref: '#/components/schemas/ExportScope' }
 *               format: { type: string, enum: [encrypted, json, csv, env] }
 *               passphrase: { type: string, minLength: 12, description: Required for the format encrypted }
 *               reason: { type: string, minLength: 5, description: Required for readable formats }
 *     responses:
 *       200: { description: The file }
 *       403: { description: "Not allowed, or the sign-in has to be confirmed (REAUTH_REQUIRED)" }
 *       422: { description: Nothing to export, or too much for one file }
 *       423: { description: The vault is in read-only mode }
 */
router.post(
  '/export',
  ...mayTransfer,
  rateLimitMiddleware(20, '300s') as any,
  fileTransfer(downloadCredentialExport, { checks: mayTransfer }) as any,
);

/**
 * @openapi
 * /api/v1/transfers/import/preview:
 *   post:
 *     tags: [Transfers]
 *     summary: Check a file and show what importing it would do
 *     description: Changes nothing and never returns values. The answer contains the planDigest that the import needs.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema: { $ref: '#/components/schemas/ImportRequest' }
 *     responses:
 *       200: { description: The result for every row, new projects and environments, and notes }
 *       413: { description: The file is larger than 7 MB }
 *       422: { description: The file cannot be read }
 */
router.post(
  '/import/preview',
  ...signedIn,
  rateLimitMiddleware(30, '60s') as any,
  fileTransfer(previewCredentialImport, { checks: signedIn, readsFile: true }) as any,
);

/**
 * @openapi
 * /api/v1/transfers/import:
 *   post:
 *     tags: [Transfers]
 *     summary: Import a file that was checked before
 *     description: >
 *       Everything is imported or nothing. Needs the right to create credentials in every project of the file and
 *       a sign-in within the last 10 minutes.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             allOf:
 *               - $ref: '#/components/schemas/ImportRequest'
 *               - type: object
 *                 required: [planDigest]
 *                 properties:
 *                   planDigest: { type: string, description: From the answer of /import/preview }
 *                   createProjects: { type: boolean, default: false }
 *                   createEnvironments: { type: boolean, default: false }
 *                   changeProtected: { type: boolean, default: false }
 *     responses:
 *       201: { description: Number of created and updated credentials }
 *       403: { description: "Not allowed, or the sign-in has to be confirmed (REAUTH_REQUIRED)" }
 *       409: { description: The vault has changed since the check, or something still has to be confirmed }
 *       422: { description: Some rows cannot be imported }
 *       423: { description: The vault is in read-only mode }
 */
router.post(
  '/import',
  ...mayTransfer,
  rateLimitMiddleware(30, '300s') as any,
  fileTransfer(importCredentials, { checks: mayTransfer, readsFile: true }) as any,
);

export default router;
