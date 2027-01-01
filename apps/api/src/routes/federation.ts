import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { rbacMiddleware, requireFreshAuth, requirePlatformAdmin, requireUser } from '../middlewares/rbac';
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
const writable = requireWritableControlPlane as any;
// Both decide who gets into the organization without anybody looking, so the person has to be there
const freshAuth = requireFreshAuth as any;
const limit = (max: number, bucket?: string) => rateLimitMiddleware(max, '60s', bucket) as any;

router.get('/presets', authenticate, requireUser, getFederationPresets);

// Tests of the connection to the identity provider and the directory of this installation
router.post('/oidc/test', authenticate, requirePlatformAdmin, limit(15), testOidcDiscovery);
router.post('/ldap/test', authenticate, requirePlatformAdmin, limit(15), testLdapConnection);

// Rules that turn groups and claims into roles
const rules = [authenticate, rbacMiddleware('admin', 'manage_roles') as any];
router.get('/:tenantId/role-mappings', ...rules, listRoleMappings);
router.post('/:tenantId/role-mappings', ...rules, writable, freshAuth, limit(30), createRoleMapping);
router.post('/:tenantId/role-mappings/simulate', ...rules, limit(30), simulateRoleMapping);
router.patch('/:tenantId/role-mappings/:ruleId', ...rules, writable, freshAuth, limit(30, 'role-mapping'), updateRoleMapping);
router.delete('/:tenantId/role-mappings/:ruleId', ...rules, writable, freshAuth, limit(30, 'role-mapping'), deleteRoleMapping);

// Tokens for the provisioning of members by a directory
const identities = [authenticate, rbacMiddleware('admin', 'manage_identities') as any];
router.get('/:tenantId/scim-tokens', ...identities, listScimTokens);
router.post('/:tenantId/scim-tokens', ...identities, writable, freshAuth, limit(10), createScimToken);
router.delete('/:tenantId/scim-tokens/:tokenId', ...identities, writable, limit(30, 'scim-token'), revokeScimToken);

// Short-lived access for workloads that have a signed token (GitHub Actions, GitLab CI, Kubernetes)
router.get('/:tenantId/policies', ...identities, listFederatedPolicies);
router.post('/:tenantId/policies', ...identities, writable, limit(20), createFederatedPolicy);
router.patch('/:tenantId/policies/:policyId', ...identities, writable, limit(30, 'federated-policy'), updateFederatedPolicy);
router.delete('/:tenantId/policies/:policyId', ...identities, writable, limit(30, 'federated-policy'), deleteFederatedPolicy);

export default router;
