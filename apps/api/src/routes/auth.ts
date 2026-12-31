/**
 * Auth Routes — Thin route definitions + Swagger docs
 *
 * Business logic lives in controllers/auth.controller.ts
 */

import { asyncRouter } from '../utils/async-route';
import { authenticate } from '../middlewares/auth';
import { rbacMiddleware, requireFreshAuth, requireUser } from '../middlewares/rbac';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireCsrfHeader } from '../middlewares/transport';
import {
  cancelTotpSetup,
  changePassword,
  completeForcedTotpEnrollment,
  createSwaggerSession,
  disableTotp,
  enableTotp,
  getMySessions,
  getSetupStatus,
  reauthenticate,
  recordActivity,
  register,
  sendOtp,
  login,
  logout,
  passportLogin,
  refreshToken,
  getMe,
  getProfile,
  updateProfile,
  regenerateRecoveryCodes,
  revokeAllSessions,
  setupTotp,
  switchTenant,
  inviteUser,
  oidcLogin,
  oidcCallback,
  oidcExchange,
  ldapLogin,
  federatedLogin,
} from '../controllers/auth.controller';

const router = asyncRouter();

// A signed-in person. Machine identities have no account, so nothing here is for them.
const signedIn = [authenticate, requireUser] as any[];

/**
 * @openapi
 * /api/v1/auth/setup-status:
 *   get:
 *     tags: [Authentication]
 *     summary: Check whether initial organization administrator setup is complete
 *     security: []
 *     responses:
 *       200: { description: Setup status flag }
 */
router.get('/setup-status', getSetupStatus);

/**
 * @openapi
 * /api/v1/auth/register:
 *   post:
 *     tags: [Authentication]
 *     summary: Create the first administrator
 *     description: >
 *       Works once per installation and needs the one-time token printed by `npm run setup:token` on the
 *       server. Creates the administrator, an organization and a project, and returns backup recovery
 *       codes (shown ONCE).
 *     security: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             $ref: '#/components/schemas/RegisterRequest'
 *     responses:
 *       201:
 *         description: User registered successfully. Save recovery codes immediately.
 *       400:
 *         description: Invalid input, or a wrong, used or expired setup token
 *       403:
 *         description: Initial setup is already complete
 */
router.post('/register', rateLimitMiddleware(5, '300s') as any, register);

/**
 * @openapi
 * /api/v1/auth/otp/send:
 *   post:
 *     tags: [Authentication]
 *     summary: Send OTP to email
 *     security: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             $ref: '#/components/schemas/OTPRequest'
 *     responses:
 *       200:
 *         description: OTP sent (or message returned to prevent enumeration)
 */
router.post('/otp/send', rateLimitMiddleware(5, '300s') as any, sendOtp);

/**
 * @openapi
 * /api/v1/auth/login:
 *   post:
 *     tags: [Authentication]
 *     summary: Sign in with password, emailed code or recovery code
 *     description: >
 *       Accounts with an authenticator app also need `totpCode`; the API answers `requiresTotp` when it
 *       is missing. Returns a short-lived access token and the organizations of the user. The refresh
 *       token is set as an HttpOnly cookie and is not part of the response.
 *     security: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             $ref: '#/components/schemas/LoginRequest'
 *     responses:
 *       200:
 *         description: Login successful, returns the access token and tenant list
 *       400:
 *         description: Invalid credentials or OTP
 */
router.post('/login', rateLimitMiddleware(10, '300s') as any, login);
router.post('/totp/enroll-complete', rateLimitMiddleware(15, '300s') as any, completeForcedTotpEnrollment);

/**
 * @openapi
 * /api/v1/auth/passport-login:
 *   post:
 *     tags: [Authentication]
 *     summary: Machine Passport API Login
 *     description: >
 *       Exchanges a Machine Identity Passport (`bv_...` in JSON `token` or `X-Passport-Token` header)
 *       for a short-lived `Bearer` JWT scoped to the passport's organization and environment permissions.
 *     security: []
 *     requestBody:
 *       required: false
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               token:
 *                 type: string
 *                 example: "bv_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
 *               expiresIn:
 *                 type: string
 *                 enum: ["15m", "1h", "4h", "12h", "24h"]
 *                 default: "1h"
 *     responses:
 *       200:
 *         description: Machine API login successful — returns Bearer JWT and active scopes
 *       401:
 *         description: Invalid, revoked, or expired passport
 */
router.post('/passport-login', rateLimitMiddleware(20, '60s') as any, passportLogin);

/**
 * @openapi
 * /api/v1/auth/oidc/login:
 *   get:
 *     tags: [Authentication]
 *     summary: Start OIDC SSO Authorization Code + PKCE flow
 *     security: []
 *     responses:
 *       302: { description: Redirect to external OpenID Connect identity provider }
 */
router.get('/oidc/login', rateLimitMiddleware(30, '60s') as any, oidcLogin);
router.get('/oidc/callback', rateLimitMiddleware(30, '60s') as any, oidcCallback);
router.post('/oidc/exchange', rateLimitMiddleware(30, '60s') as any, oidcExchange);

/**
 * @openapi
 * /api/v1/auth/ldap/login:
 *   post:
 *     tags: [Authentication]
 *     summary: Authenticate against enterprise LDAP / Active Directory
 *     security: []
 *     responses:
 *       200: { description: Authenticated session tokens }
 */
router.post('/ldap/login', rateLimitMiddleware(15, '300s') as any, ldapLogin);

/**
 * @openapi
 * /api/v1/auth/federated-login:
 *   post:
 *     tags: [Authentication]
 *     summary: Exchange external OIDC workload JWT (GitHub Actions / GitLab / K8s) for scoped Vault Bearer token
 *     security: []
 *     responses:
 *       200: { description: Scoped Vault Bearer JWT }
 */
router.post('/federated-login', rateLimitMiddleware(60, '60s') as any, federatedLogin);

/**
 * @openapi
 * /api/v1/auth/refresh:
 *   post:
 *     tags: [Authentication]
 *     summary: Exchange the session cookie for a new access token
 *     description: >
 *       Uses the `iv_refresh_token` cookie set at sign-in and replaces it. Each cookie value works once.
 *       Requires the header `X-InfraVault-CSRF: 1`.
 *     security: []
 *     parameters:
 *       - in: header
 *         name: X-InfraVault-CSRF
 *         required: true
 *         schema: { type: string, enum: ['1'] }
 *     responses:
 *       200:
 *         description: New access token
 *       401:
 *         description: The session has ended
 *       409:
 *         description: Another request renewed the session at the same time; try again
 */
router.post('/refresh', requireCsrfHeader, rateLimitMiddleware(120, '300s') as any, refreshToken);

/**
 * @openapi
 * /api/v1/auth/me:
 *   get:
 *     tags: [Authentication]
 *     summary: Get current user info
 *     responses:
 *       200:
 *         description: Current user details + active tenant context
 *       401:
 *         description: Unauthorized
 */
router.get('/me', ...signedIn, getMe);

/**
 * @openapi
 * /api/v1/auth/profile:
 *   get:
 *     tags: [Authentication]
 *     summary: Get authenticated user's profile and avatar settings
 *     responses:
 *       200: { description: User profile details }
 *   patch:
 *     tags: [Authentication]
 *     summary: Update user display name, job title, department, timezone, bio, and avatar
 *     responses:
 *       200: { description: Updated profile }
 */
router.get('/profile', ...signedIn, getProfile);
router.patch('/profile', ...signedIn, rateLimitMiddleware(20, '60s') as any, updateProfile);
router.post('/change-password', ...signedIn, rateLimitMiddleware(10, '300s') as any, changePassword);

/**
 * @openapi
 * /api/v1/auth/reauthenticate:
 *   post:
 *     tags: [Authentication]
 *     summary: Confirm your identity again
 *     description: >
 *       Actions for the whole installation and changes to the ways of signing in answer
 *       `REAUTH_REQUIRED` unless the session proved its password (and authenticator code, if enabled)
 *       within the last 10 minutes.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [password]
 *             properties:
 *               password: { type: string }
 *               totpCode: { type: string, example: "123456" }
 *     responses:
 *       200: { description: Identity confirmed }
 *       400: { description: Wrong password or code }
 */
router.post('/reauthenticate', ...signedIn, rateLimitMiddleware(10, '300s') as any, reauthenticate);
router.post('/activity', ...signedIn, recordActivity);
router.post(
  '/recovery-codes/regenerate',
  ...signedIn,
  requireFreshAuth as any,
  rateLimitMiddleware(5, '300s') as any,
  regenerateRecoveryCodes,
);
router.post('/totp/setup', ...signedIn, requireFreshAuth as any, rateLimitMiddleware(10, '300s') as any, setupTotp);
router.delete('/totp/setup', ...signedIn, cancelTotpSetup);
router.post('/totp/enable', ...signedIn, rateLimitMiddleware(15, '300s') as any, enableTotp);
router.post('/totp/disable', ...signedIn, rateLimitMiddleware(10, '300s') as any, disableTotp);
router.get('/my-sessions', ...signedIn, getMySessions);
router.post('/sessions/revoke-all', ...signedIn, rateLimitMiddleware(10, '300s') as any, revokeAllSessions);

/**
 * @openapi
 * /api/v1/auth/switch-tenant:
 *   post:
 *     tags: [Authentication]
 *     summary: Switch active tenant context
 *     description: >
 *       Issues a new access token scoped to a different tenant the user belongs to.
 *       Requires the user to be an active member of the target tenant.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [tenantId]
 *             properties:
 *               tenantId:
 *                 type: string
 *                 format: uuid
 *     responses:
 *       200:
 *         description: New access token scoped to the target tenant
 *       403:
 *         description: Not a member of the target tenant
 */
router.post('/switch-tenant', ...signedIn, rateLimitMiddleware(30, '300s') as any, switchTenant);

/**
 * @openapi
 * /api/v1/auth/invite:
 *   post:
 *     tags: [Authentication]
 *     summary: Invite a user to your tenant
 *     description: >
 *       Requires the `invite_users` permission. Nobody can assign a role above their own; only an
 *       OWNER can add another OWNER.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [email]
 *             properties:
 *               email:
 *                 type: string
 *                 format: email
 *               role:
 *                 type: string
 *                 enum: [USER, AUDITOR, ADMIN, OWNER]
 *                 default: USER
 *               customRoleId:
 *                 type: string
 *                 format: uuid
 *     responses:
 *       200:
 *         description: User added to tenant
 *       400:
 *         description: User not found or already a member
 *       403:
 *         description: The role is above what the caller may assign
 */
router.post('/invite', authenticate, rbacMiddleware('admin', 'invite_users') as any, rateLimitMiddleware(20, '300s') as any, inviteUser);
router.post('/swagger-session', ...signedIn, rateLimitMiddleware(30, '60s') as any, createSwaggerSession);
router.post('/logout', requireCsrfHeader, logout);

export default router;
