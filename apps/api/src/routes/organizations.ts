import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { rbacMiddleware, requireAnyPermission, requireUser } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import { longTimeLimit } from '../middlewares/time-limit';
import {
  addOrgMember,
  createOrganization,
  deleteOrganization,
  getOrganizationAnalytics,
  getOrganizationDetails,
  getTenantSettings,
  kickOrgSession,
  kickOrgUserAllSessions,
  listOrgMemberCandidates,
  listOrgMembers,
  listOrgSessions,
  listOrganizations,
  listTenantSecrets,
  removeOrgMember,
  resetOrgMemberPassword,
  updateOrgMemberPermissions,
  updateOrgMemberRole,
  updateOrganization,
  updateTenantSettings,
} from '../controllers/organizations.controller';
import {
  createOrgProject,
  deleteOrgProject,
  getOrgProjectDetails,
  listOrgProjects,
  listProjectMembers,
  removeProjectMember,
  updateOrgProject,
  updateProjectMemberRole,
  upsertProjectMember,
} from '../controllers/projects.controller';
import { exportOrgAudit, listProjectAudit, verifyOrgAuditChain } from '../controllers/audit.controller';
import {
  createCustomRole,
  deleteCustomRole,
  listOrgRoles,
  resetBuiltinRole,
  updateBuiltinRole,
  updateCustomRole,
} from '../controllers/roles.controller';
import {
  createAccessRequest,
  listAccessRequests,
  reviewAccessRequest,
} from '../controllers/access-requests.controller';
import {
  createWebhook,
  deleteWebhook,
  listWebhooks,
  pingWebhook,
  previewWebhookPayload,
  triggerSecurityDigest,
  updateWebhook,
} from '../controllers/webhooks.controller';

const router = asyncRouter();

// ─── Organization Endpoints (/api/v1/organizations/...) ───────────────────
/**
 * @openapi
 * /api/v1/organizations:
 *   get:
 *     tags: [Organizations]
 *     summary: List organizations the caller belongs to
 *     responses:
 *       200: { description: List of organizations }
 *   post:
 *     tags: [Organizations]
 *     summary: Create a new organization
 *     responses:
 *       201: { description: Created organization }
 */
router.get('/organizations', authenticate, requireUser, listOrganizations as any);
router.post('/organizations', authenticate, requireUser, rateLimitMiddleware(20, '300s') as any, createOrganization as any);
router.get('/organizations/:tenantId', authenticate, rbacMiddleware('viewer') as any, getOrganizationDetails as any);
router.get('/organizations/:tenantId/analytics', authenticate, rbacMiddleware('viewer') as any, getOrganizationAnalytics as any);
router.patch('/organizations/:tenantId', authenticate, requireWritableControlPlane as any, rbacMiddleware('admin', 'manage_tenant') as any, updateOrganization as any);
router.delete('/organizations/:tenantId', authenticate, requireWritableControlPlane as any, rbacMiddleware('owner') as any, longTimeLimit, deleteOrganization as any);

router.get(
  '/organizations/:tenantId/members',
  authenticate,
  requireAnyPermission(['invite_users', 'manage_roles', 'manage_projects', 'manage_tenant']) as any,
  listOrgMembers as any,
);
router.get(
  '/organizations/:tenantId/member-candidates',
  authenticate,
  rbacMiddleware('admin', 'invite_users') as any,
  listOrgMemberCandidates as any,
);
router.post('/organizations/:tenantId/members', authenticate, rbacMiddleware('admin', 'invite_users') as any, addOrgMember as any);
router.patch('/organizations/:tenantId/members/:userId', authenticate, rbacMiddleware('admin', 'invite_users') as any, updateOrgMemberRole as any);
router.put(
  '/organizations/:tenantId/members/:userId/permissions',
  authenticate,
  requireWritableControlPlane as any,
  rbacMiddleware('admin', 'invite_users') as any,
  updateOrgMemberPermissions as any,
);
router.post('/organizations/:tenantId/members/:userId/reset-password', authenticate, rbacMiddleware('admin', 'invite_users') as any, resetOrgMemberPassword as any);
router.delete('/organizations/:tenantId/members/:userId', authenticate, rbacMiddleware('admin', 'invite_users') as any, removeOrgMember as any);

// Active Session Manager (Role-Hierarchy Kickout & IP Visibility)
router.get(
  '/organizations/:tenantId/sessions',
  authenticate,
  requireAnyPermission(['invite_users', 'manage_tenant']) as any,
  listOrgSessions as any,
);
router.delete('/organizations/:tenantId/sessions/:sessionId', authenticate, rbacMiddleware('admin', 'invite_users') as any, kickOrgSession as any);
router.post('/organizations/:tenantId/sessions/user/:userId/kick-all', authenticate, rbacMiddleware('admin', 'invite_users') as any, kickOrgUserAllSessions as any);

// Custom Role Manager
router.get(
  '/organizations/:tenantId/roles',
  authenticate,
  requireAnyPermission(['manage_roles', 'invite_users', 'manage_tenant', 'manage_identities']) as any,
  listOrgRoles as any,
);
router.post('/organizations/:tenantId/roles', authenticate, rbacMiddleware('admin', 'manage_roles') as any, createCustomRole as any);
router.patch('/organizations/:tenantId/roles/:roleId', authenticate, rbacMiddleware('admin', 'manage_roles') as any, updateCustomRole as any);
router.delete('/organizations/:tenantId/roles/:roleId', authenticate, rbacMiddleware('admin', 'manage_roles') as any, deleteCustomRole as any);
router.patch('/organizations/:tenantId/builtin-roles/:roleKey', authenticate, rbacMiddleware('admin', 'manage_roles') as any, updateBuiltinRole as any);
router.delete('/organizations/:tenantId/builtin-roles/:roleKey', authenticate, rbacMiddleware('admin', 'manage_roles') as any, resetBuiltinRole as any);

/**
 * @openapi
 * /api/v1/organizations/{tenantId}/projects:
 *   get:
 *     tags: [Projects]
 *     summary: List projects within an organization
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema: { type: string, format: uuid }
 *     responses:
 *       200: { description: List of projects }
 *   post:
 *     tags: [Projects]
 *     summary: Create a project inside an organization
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema: { type: string, format: uuid }
 *     responses:
 *       201: { description: Created project }
 */
router.get('/organizations/:tenantId/projects', authenticate, rbacMiddleware('viewer') as any, listOrgProjects as any);
router.post('/organizations/:tenantId/projects', authenticate, rbacMiddleware('admin', 'manage_projects') as any, createOrgProject as any);
router.get('/organizations/:tenantId/projects/:projectId', authenticate, rbacMiddleware('viewer') as any, getOrgProjectDetails as any);
router.patch('/organizations/:tenantId/projects/:projectId', authenticate, rbacMiddleware('admin', 'manage_projects') as any, updateOrgProject as any);
router.delete('/organizations/:tenantId/projects/:projectId', authenticate, rbacMiddleware('admin', 'manage_projects') as any, deleteOrgProject as any);

router.get(
  '/organizations/:tenantId/projects/:projectId/members',
  authenticate,
  requireAnyPermission(['manage_projects', 'invite_users', 'manage_tenant'], { orAsProjectAdmin: true }) as any,
  listProjectMembers as any,
);
router.post('/organizations/:tenantId/projects/:projectId/members', authenticate, rbacMiddleware('admin', 'manage_projects') as any, upsertProjectMember as any);
router.patch('/organizations/:tenantId/projects/:projectId/members/:userId', authenticate, rbacMiddleware('admin', 'manage_projects') as any, updateProjectMemberRole as any);
router.delete('/organizations/:tenantId/projects/:projectId/members/:userId', authenticate, rbacMiddleware('admin', 'manage_projects') as any, removeProjectMember as any);

/**
 * @openapi
 * /api/v1/organizations/{tenantId}/audit:
 *   get:
 *     tags: [Audit]
 *     summary: Query tamper-evident audit logs
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema: { type: string, format: uuid }
 *     responses:
 *       200: { description: Audit entries }
 */
router.get('/organizations/:tenantId/audit', authenticate, rbacMiddleware('auditor', 'read_audit') as any, listProjectAudit as any);

/**
 * @openapi
 * /api/v1/organizations/{tenantId}/audit/verify:
 *   get:
 *     tags: [Audit]
 *     summary: Verify HMAC chain integrity across audit entries
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema: { type: string, format: uuid }
 *     responses:
 *       200: { description: Verification summary }
 */
router.get('/organizations/:tenantId/audit/verify', authenticate, rbacMiddleware('auditor', 'verify_audit') as any, verifyOrgAuditChain as any);

/**
 * @openapi
 * /api/v1/organizations/{tenantId}/audit/export:
 *   get:
 *     tags: [Audit]
 *     summary: Export audit logs in CSV or JSON format
 *     parameters:
 *       - in: path
 *         name: tenantId
 *         required: true
 *         schema: { type: string, format: uuid }
 *       - in: query
 *         name: format
 *         schema: { type: string, enum: ["csv", "json"] }
 *       - in: query
 *         name: limit
 *         description: The newest entries up to this number. The header X-Left-Out says how many older ones are not in the file
 *         schema: { type: integer, default: 100000, maximum: 100000 }
 *     description: "Takes the filters of the list as well: scope, projectId, action, actorType, resourceType, from and to."
 *     responses:
 *       200: { description: Exported audit stream }
 *       403: { description: "The right to export is missing here or, with scope=all, in another organization whose log the caller may read" }
 */
router.get(
  '/organizations/:tenantId/audit/export',
  authenticate,
  rbacMiddleware('auditor', 'verify_audit') as any,
  rateLimitMiddleware(10, '60s') as any,
  exportOrgAudit as any,
);
router.get('/organizations/:tenantId/settings', authenticate, rbacMiddleware('viewer') as any, getTenantSettings as any);
router.put('/organizations/:tenantId/settings', authenticate, rbacMiddleware('admin', 'manage_tenant') as any, updateTenantSettings as any);

// JIT Access Requests
router.get('/organizations/:tenantId/access-requests', authenticate, rbacMiddleware('viewer') as any, listAccessRequests as any);
router.post('/organizations/:tenantId/projects/:projectId/access-requests', authenticate, requireWritableControlPlane as any, rbacMiddleware('viewer') as any, createAccessRequest as any);
router.post('/organizations/:tenantId/access-requests/:requestId/review', authenticate, requireWritableControlPlane as any, rbacMiddleware('admin', 'invite_users') as any, reviewAccessRequest as any);

// Webhooks / Alert Channels
router.get('/organizations/:tenantId/webhooks', authenticate, rbacMiddleware('admin', 'manage_webhooks') as any, listWebhooks as any);
router.post('/organizations/:tenantId/webhooks', authenticate, rbacMiddleware('admin', 'manage_webhooks') as any, createWebhook as any);
router.patch('/organizations/:tenantId/webhooks/:webhookId', authenticate, rbacMiddleware('admin', 'manage_webhooks') as any, updateWebhook as any);
router.delete('/organizations/:tenantId/webhooks/:webhookId', authenticate, rbacMiddleware('admin', 'manage_webhooks') as any, deleteWebhook as any);
router.post('/organizations/:tenantId/webhooks/:webhookId/ping', authenticate, rbacMiddleware('admin', 'manage_webhooks') as any, pingWebhook as any);
router.post('/organizations/:tenantId/webhooks/digest', authenticate, rbacMiddleware('admin', 'manage_webhooks') as any, triggerSecurityDigest as any);
router.post('/organizations/:tenantId/webhooks/preview', authenticate, rbacMiddleware('admin', 'manage_webhooks') as any, previewWebhookPayload as any);

// ─── Legacy Tenant Routes (/api/v1/:tenantId/...) ─────────────────────────
router.put('/:tenantId/settings', authenticate, rbacMiddleware('admin', 'manage_tenant') as any, updateTenantSettings as any);
router.get('/:tenantId/settings', authenticate, rbacMiddleware('viewer') as any, getTenantSettings as any);
router.get('/:tenantId/secrets', authenticate, rbacMiddleware('viewer') as any, listTenantSecrets as any);

export default router;
