import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { rbacMiddleware, requirePlatformAdmin, requireUser } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import {
  createFederatedPolicy,
  createRoleMapping,
  createScimToken,
  deleteFederatedPolicy,
  deleteRoleMapping,
  getFederationPresets,
  listFederatedPolicies,
  listRoleMappings,
  listScimTokens,
  revokeScimToken,
  simulateRoleMapping,
  testLdapConnection,
  testOidcDiscovery,
  updateFederatedPolicy,
  updateRoleMapping,
} from '../controllers/federation.controller';

const router = asyncRouter();

router.get('/presets', authenticate, requireUser, getFederationPresets);

// Platform-wide IdP Diagnostics (Platform Admin only)
router.post('/oidc/test', authenticate, requirePlatformAdmin, rateLimitMiddleware(15, '60s') as any, testOidcDiscovery);
router.post('/ldap/test', authenticate, requirePlatformAdmin, rateLimitMiddleware(15, '60s') as any, testLdapConnection);

// Organization Role Mapping Rules (OIDC / LDAP / SCIM claim-to-role)
router.get(
  '/:tenantId/role-mappings',
  authenticate,
  rbacMiddleware('admin', 'manage_roles') as any,
  listRoleMappings,
);
router.post(
  '/:tenantId/role-mappings',
  authenticate,
  requireWritableControlPlane as any,
  rbacMiddleware('admin', 'manage_roles') as any,
  rateLimitMiddleware(30, '60s') as any,
  createRoleMapping,
);
router.patch(
  '/:tenantId/role-mappings/:ruleId',
  authenticate,
  requireWritableControlPlane as any,
  rbacMiddleware('admin', 'manage_roles') as any,
  updateRoleMapping,
);
router.delete(
  '/:tenantId/role-mappings/:ruleId',
  authenticate,
  requireWritableControlPlane as any,
  rbacMiddleware('admin', 'manage_roles') as any,
  deleteRoleMapping,
);
router.post(
  '/:tenantId/role-mappings/simulate',
  authenticate,
  rbacMiddleware('admin', 'manage_roles') as any,
  simulateRoleMapping,
);

// Organization SCIM 2.0 Bearer Tokens
router.get(
  '/:tenantId/scim-tokens',
  authenticate,
  rbacMiddleware('admin', 'manage_identities') as any,
  listScimTokens,
);
router.post(
  '/:tenantId/scim-tokens',
  authenticate,
  requireWritableControlPlane as any,
  rbacMiddleware('admin', 'manage_identities') as any,
  rateLimitMiddleware(10, '60s') as any,
  createScimToken,
);
router.delete(
  '/:tenantId/scim-tokens/:tokenId',
  authenticate,
  requireWritableControlPlane as any,
  rbacMiddleware('admin', 'manage_identities') as any,
  revokeScimToken,
);

// Federated Workload Credential Policies (GitHub Actions / GitLab CI / Kubernetes OIDC Exchange)
router.get(
  '/:tenantId/policies',
  authenticate,
  rbacMiddleware('admin', 'manage_identities') as any,
  listFederatedPolicies,
);
router.post(
  '/:tenantId/policies',
  authenticate,
  requireWritableControlPlane as any,
  rbacMiddleware('admin', 'manage_identities') as any,
  rateLimitMiddleware(20, '60s') as any,
  createFederatedPolicy,
);
router.patch(
  '/:tenantId/policies/:policyId',
  authenticate,
  requireWritableControlPlane as any,
  rbacMiddleware('admin', 'manage_identities') as any,
  updateFederatedPolicy,
);
router.delete(
  '/:tenantId/policies/:policyId',
  authenticate,
  requireWritableControlPlane as any,
  rbacMiddleware('admin', 'manage_identities') as any,
  deleteFederatedPolicy,
);

export default router;
