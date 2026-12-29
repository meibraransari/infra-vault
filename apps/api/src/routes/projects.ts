import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { rbacMiddleware, requireUser } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import { listProjectAudit } from '../controllers/audit.controller';
import { createProject, listProjects, updateProject } from '../controllers/projects.controller';
import { getTenantSettings, listTenantSecrets, updateTenantSettings } from '../controllers/organizations.controller';
import {
  createVaultCredential,
  deleteSecret,
  getProjectCredentialValueByName,
  getProjectRuntimeBundle,
  listVaultCredentials,
  rotateSecret,
} from '../controllers/secrets.controller';
import {
  createPassport,
  getPassport,
  listPassports,
  revokePassport,
} from '../controllers/machine-identity.controller';

const router = asyncRouter();

function mapProjectToTenantParam(req: any, _res: any, next: any) {
  req.params.tenantId = req.params.projectId;
  next();
}

router.get(
  '/',
  authenticate,
  requireUser,
  listProjects as any,
);

router.post(
  '/',
  authenticate,
  requireUser,
  rateLimitMiddleware(20, '300s') as any,
  createProject as any,
);

router.patch(
  '/:projectId',
  authenticate,
  mapProjectToTenantParam as any,
  rbacMiddleware('admin', 'manage_tenant') as any,
  updateProject as any,
);

router.get(
  '/:projectId/secrets',
  authenticate,
  mapProjectToTenantParam as any,
  rbacMiddleware('viewer') as any,
  listTenantSecrets as any,
);

router.put(
  '/:projectId/settings',
  authenticate,
  mapProjectToTenantParam as any,
  rbacMiddleware('admin', 'manage_tenant') as any,
  updateTenantSettings as any,
);

router.get(
  '/:projectId/settings',
  authenticate,
  mapProjectToTenantParam as any,
  rbacMiddleware('viewer') as any,
  getTenantSettings as any,
);

router.get(
  '/:projectId/environments/:environment/secrets',
  authenticate,
  rateLimitMiddleware(120, '60s') as any,
  listVaultCredentials as any,
);

router.post(
  '/:projectId/environments/:environment/secrets',
  authenticate,
  requireWritableControlPlane as any,
  rateLimitMiddleware(10, '60s') as any,
  createVaultCredential as any,
);

router.get(
  '/:projectId/environments/:environment/secrets/:secretName/value',
  authenticate,
  rateLimitMiddleware(60, '60s') as any,
  getProjectCredentialValueByName as any,
);

router.post(
  '/:projectId/environments/:environment/runtime-bundle',
  authenticate,
  rateLimitMiddleware(30, '60s') as any,
  getProjectRuntimeBundle as any,
);

router.put(
  '/:projectId/environments/:environment/secrets/:secretName/rotate',
  authenticate,
  requireWritableControlPlane as any,
  mapProjectToTenantParam as any,
  rbacMiddleware('admin', 'rotate_secrets') as any,
  rateLimitMiddleware(30, '60s') as any,
  rotateSecret as any,
);

router.delete(
  '/:projectId/environments/:environment/secrets/:secretName',
  authenticate,
  requireWritableControlPlane as any,
  mapProjectToTenantParam as any,
  rbacMiddleware('admin', 'delete_secrets') as any,
  rateLimitMiddleware(30, '60s') as any,
  deleteSecret as any,
);

router.get(
  '/:projectId/identities',
  authenticate,
  mapProjectToTenantParam as any,
  rbacMiddleware('admin', 'manage_identities') as any,
  listPassports as any,
);

router.post(
  '/:projectId/identities',
  authenticate,
  requireWritableControlPlane as any,
  mapProjectToTenantParam as any,
  rbacMiddleware('admin', 'manage_identities') as any,
  rateLimitMiddleware(5, '60s') as any,
  createPassport as any,
);

router.get(
  '/:projectId/identities/:identityId',
  authenticate,
  mapProjectToTenantParam as any,
  rbacMiddleware('admin', 'manage_identities') as any,
  getPassport as any,
);

router.delete(
  '/:projectId/identities/:identityId',
  authenticate,
  mapProjectToTenantParam as any,
  rbacMiddleware('admin', 'manage_identities') as any,
  revokePassport as any,
);

router.get(
  '/:projectId/audit',
  authenticate,
  mapProjectToTenantParam as any,
  rbacMiddleware('admin', 'read_audit') as any,
  listProjectAudit as any,
);

export default router;
