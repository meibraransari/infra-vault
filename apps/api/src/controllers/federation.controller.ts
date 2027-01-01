/**
 * Administration of identities from outside: role mapping rules, SCIM tokens and federated workload
 * credentials. Each of them hands out access again and again without anybody looking, so whoever
 * sets one up needs all of that access themselves.
 */

import type { Request, Response } from 'express';
import { z } from 'zod';
import type { AuthContext } from '../middlewares/auth';
import { auditDenial } from '../middlewares/rbac';
import type { PolicyDecision } from '../services/access-policy';
import { FEDERATED_PRESETS, federationService } from '../services/federation.service';
import { ldapService } from '../services/ldap.service';
import { oidcService } from '../services/oidc.service';
import {
  allowsAutoJoin,
  mayHandOutRoles,
  mayUseScimRules,
  RoleMappingInput,
  roleMappingService,
  scimTokensAllowRule,
} from '../services/role-mapping.service';
import { scimService } from '../services/scim.service';
import { RequestError, sendFailure } from '../utils/client-error';
import { assertCanDelegateScopes } from '../utils/project-access';
import { getAuthContext } from '../utils/request';
import { ExternalAuthError } from '../utils/safe-http';

const uuidSchema = z.string().uuid();

// ─── Requests ────────────────────────────────────────────────────────────────
// The defaults are only for new entries. In an update they would silently reset what is not sent,
// and for example switch a disabled rule on again.

const roleMappingFields = {
  sourceType: z.enum(['ANY', 'OIDC', 'LDAP', 'SCIM']),
  claimName: z.string().trim().min(1).max(100),
  matchType: z.enum(['EXACT', 'PREFIX', 'CONTAINS', 'REGEX']),
  claimValue: z.string().trim().min(1).max(200),
  targetRole: z.enum(['USER', 'AUDITOR', 'ADMIN', 'OWNER']),
  targetCustomRoleId: uuidSchema.nullable().optional(),
  targetProjectId: uuidSchema.nullable().optional(),
  targetProjectRole: z.enum(['VIEWER', 'EDITOR', 'ADMIN']).nullable().optional(),
  priority: z.coerce.number().int().min(1).max(10000),
  isActive: z.boolean(),
  description: z.string().trim().max(300).optional(),
};
const roleMappingUpdateSchema = z.object(roleMappingFields).partial();
const roleMappingCreateSchema = z.object({
  ...roleMappingFields,
  sourceType: roleMappingFields.sourceType.default('ANY'),
  claimName: roleMappingFields.claimName.default('groups'),
  matchType: roleMappingFields.matchType.default('EXACT'),
  targetRole: roleMappingFields.targetRole.default('USER'),
  priority: roleMappingFields.priority.default(100),
  isActive: roleMappingFields.isActive.default(true),
});

const simulateMappingSchema = z.object({
  sourceType: z.enum(['ANY', 'OIDC', 'LDAP', 'SCIM']).default('OIDC'),
  claims: z.record(z.string(), z.unknown()).default({}),
  groups: z.array(z.string().max(200)).max(200).default([]),
});

const scimTokenCreateSchema = z.object({
  name: z.string().trim().min(1).max(100),
  allowedIps: z.union([z.string().max(4000), z.array(z.string().max(64)).max(200)]).optional(),
  expiresInDays: z.coerce.number().int().min(1).max(3650).optional(),
});

const scopePatternSchema = z
  .string()
  .trim()
  .max(80)
  .regex(/^(\*|[a-zA-Z0-9][\w-]*):(read|write|\*)$/, 'Scope must look like "production:read" or "staging:*"');

const federatedPolicyFields = {
  name: z.string().trim().min(1).max(100),
  description: z.string().trim().max(300).optional(),
  providerPreset: z.enum(['GITHUB_ACTIONS', 'GITLAB_CI', 'KUBERNETES', 'CUSTOM_OIDC']),
  issuerUrl: z.string().trim().url().max(500),
  jwksUri: z.string().trim().url().max(500).nullable().optional().or(z.literal('')),
  audience: z.string().trim().min(1).max(200),
  subjectPattern: z.string().trim().min(1).max(300),
  claimConditions: z.record(z.string(), z.string().max(300)).nullable().optional(),
  scopes: z.array(scopePatternSchema).min(1).max(50),
  allowedIps: z.union([z.string().max(4000), z.array(z.string().max(64)).max(200)]).optional(),
  maxTokenTtl: z.string().trim().regex(/^\d+\s*[smhd]?$/i, 'Invalid TTL format (e.g. 15m, 1h)'),
  isActive: z.boolean(),
};
const federatedPolicyUpdateSchema = z.object(federatedPolicyFields).partial();
const federatedPolicyCreateSchema = z.object({
  ...federatedPolicyFields,
  projectId: uuidSchema,
  providerPreset: federatedPolicyFields.providerPreset.default('GITHUB_ACTIONS'),
  audience: federatedPolicyFields.audience.default('infra-vault'),
  maxTokenTtl: federatedPolicyFields.maxTokenTtl.default('15m'),
  isActive: federatedPolicyFields.isActive.default(true),
});

class InvalidRequest extends Error {
  constructor(
    message: string,
    readonly details: unknown,
  ) {
    super(message);
  }
}

function parse<T>(schema: z.ZodType<T>, input: unknown, message: string): T {
  const parsed = schema.safeParse(input);
  if (!parsed.success) throw new InvalidRequest(message, parsed.error.flatten());
  return parsed.data;
}

function readId(req: Request, name: 'tenantId' | 'ruleId' | 'tokenId' | 'policyId'): string {
  const parsed = uuidSchema.safeParse(req.params[name]);
  if (!parsed.success) throw new RequestError(`Invalid ${name}`);
  return parsed.data;
}

/** Answers with the result, or with the reason why there is none, as far as it is meant for the caller. */
async function answer(res: Response, run: () => Promise<unknown>, status = 200): Promise<void> {
  try {
    res.status(status).json(await run());
  } catch (err) {
    if (err instanceof InvalidRequest) {
      res.status(400).json({ error: err.message, details: err.details });
    } else if (err instanceof ExternalAuthError) {
      res.status(err.status).json({ error: err.message, ...(err.code ? { code: err.code } : {}) });
    } else {
      sendFailure(res, err, 'The request could not be completed');
    }
  }
}

/** The person who sets up a connection has to see what is wrong with it. */
async function answerTest(res: Response, run: () => Promise<unknown>): Promise<void> {
  await answer(res, () =>
    run().catch((err: unknown) => {
      if (!(err instanceof ExternalAuthError) || !err.detail) throw err;
      throw new ExternalAuthError(err.detail, err.status, err.code);
    }),
  );
}

async function requireAllowed(req: Request, decision: PolicyDecision, attempt: Record<string, unknown>): Promise<void> {
  if (decision.allowed) return;
  const { status, reason } = decision;
  if (status !== 404) await auditDenial(req, getAuthContext(req), { ...attempt, reason });
  throw new RequestError(reason, status);
}

// ─── Presets and connection tests ────────────────────────────────────────────

const OIDC_PRESETS = [
  { id: 'arcane', label: 'Arcane / Authentik / Generic OIDC', scopes: 'openid email profile groups' },
  { id: 'keycloak', label: 'Keycloak Realm', scopes: 'openid email profile roles' },
  { id: 'okta', label: 'Okta Workforce Identity', scopes: 'openid email profile groups' },
  { id: 'entra', label: 'Microsoft Entra ID (Azure AD)', scopes: 'openid email profile' },
  { id: 'google', label: 'Google Workspace OIDC', scopes: 'openid email profile' },
  { id: 'pocketid', label: 'Pocket ID (Passkey OIDC)', scopes: 'openid email profile groups' },
].map(preset => ({ ...preset, groupsClaim: 'groups' }));

export async function getFederationPresets(_req: Request, res: Response): Promise<void> {
  res.json({ federatedPresets: FEDERATED_PRESETS, oidcPresets: OIDC_PRESETS });
}

/** POST /oidc/test */
export async function testOidcDiscovery(req: Request, res: Response): Promise<void> {
  const { issuerUrl, allowInternal } = req.body ?? {};
  await answerTest(res, () =>
    oidcService.testConnection(
      typeof issuerUrl === 'string' ? issuerUrl : undefined,
      typeof allowInternal === 'boolean' ? allowInternal : undefined,
    ),
  );
}

/** POST /ldap/test */
export async function testLdapConnection(req: Request, res: Response): Promise<void> {
  const { username } = req.body ?? {};
  await answerTest(res, () => ldapService.testConnection(typeof username === 'string' ? username : undefined));
}

// ─── Role mapping rules ──────────────────────────────────────────────────────

/** GET /:tenantId/role-mappings */
export async function listRoleMappings(req: Request, res: Response): Promise<void> {
  await answer(res, async () => {
    const tenantId = readId(req, 'tenantId');
    const [rules, autoJoin] = await Promise.all([roleMappingService.listRules(tenantId), allowsAutoJoin(tenantId)]);
    return { rules, autoJoin };
  });
}

/** A rule can be written by those who could give its roles to everybody by hand. */
async function requireMayWriteRule(req: Request, tenantId: string, rule: RoleMappingInput): Promise<void> {
  const { targetRole, targetCustomRoleId, targetProjectId, targetProjectRole, claimValue } = rule;
  const attempt = { attempted: 'role mapping rule', targetRole, targetCustomRoleId, targetProjectId, targetProjectRole, claimValue };
  await requireAllowed(req, await mayHandOutRoles(getAuthContext(req), tenantId, rule), attempt);
  await requireAllowed(req, await scimTokensAllowRule(tenantId, rule), attempt);
}

/** Somebody who may not give the roles of a rule cannot take them from everybody either. */
async function requireMayReplaceRule(req: Request, tenantId: string, ruleId: string): Promise<RoleMappingInput> {
  const existing = await roleMappingService.getRule(tenantId, ruleId);
  if (!existing) throw new RequestError('Role mapping rule not found', 404);
  const decision = await mayHandOutRoles(getAuthContext(req), tenantId, existing);
  // A rule whose project was deleted can be removed by everybody who manages the rules
  if (decision.allowed || decision.status !== 404) {
    await requireAllowed(req, decision, { attempted: 'change of a role mapping rule', ruleId });
  }
  return existing;
}

/** POST /:tenantId/role-mappings */
export async function createRoleMapping(req: Request, res: Response): Promise<void> {
  await answer(
    res,
    async () => {
      const tenantId = readId(req, 'tenantId');
      const input = parse(roleMappingCreateSchema, req.body, 'Invalid role mapping rule');
      await requireMayWriteRule(req, tenantId, input);
      return { rule: await roleMappingService.createRule(tenantId, getAuthContext(req).actorId, input) };
    },
    201,
  );
}

/** PATCH /:tenantId/role-mappings/:ruleId */
export async function updateRoleMapping(req: Request, res: Response): Promise<void> {
  await answer(res, async () => {
    const tenantId = readId(req, 'tenantId');
    const ruleId = readId(req, 'ruleId');
    const patch = parse(roleMappingUpdateSchema, req.body, 'Invalid role mapping patch');
    const existing = await requireMayReplaceRule(req, tenantId, ruleId);
    const next = { ...existing, ...patch };
    if (next.isActive) await requireMayWriteRule(req, tenantId, next);
    return { rule: await roleMappingService.updateRule(tenantId, ruleId, getAuthContext(req).actorId, patch) };
  });
}

/** DELETE /:tenantId/role-mappings/:ruleId */
export async function deleteRoleMapping(req: Request, res: Response): Promise<void> {
  await answer(res, async () => {
    const tenantId = readId(req, 'tenantId');
    const ruleId = readId(req, 'ruleId');
    await requireMayReplaceRule(req, tenantId, ruleId);
    await roleMappingService.deleteRule(tenantId, ruleId, getAuthContext(req).actorId);
    return { success: true };
  });
}

/** POST /:tenantId/role-mappings/simulate */
export async function simulateRoleMapping(req: Request, res: Response): Promise<void> {
  await answer(res, async () => {
    const tenantId = readId(req, 'tenantId');
    const { sourceType, claims, groups } = parse(simulateMappingSchema, req.body, 'Invalid simulation payload');
    return roleMappingService.simulate(tenantId, sourceType, claims, groups);
  });
}

// ─── SCIM tokens ─────────────────────────────────────────────────────────────

/** GET /:tenantId/scim-tokens */
export async function listScimTokens(req: Request, res: Response): Promise<void> {
  await answer(res, async () => ({ tokens: await scimService.listTokens(readId(req, 'tenantId')) }));
}

/** POST /:tenantId/scim-tokens */
export async function createScimToken(req: Request, res: Response): Promise<void> {
  await answer(
    res,
    async () => {
      const tenantId = readId(req, 'tenantId');
      const input = parse(scimTokenCreateSchema, req.body, 'Invalid SCIM token request');
      const authCtx = getAuthContext(req);
      await requireAllowed(req, await mayUseScimRules(authCtx, tenantId), { attempted: 'SCIM token', name: input.name });
      return scimService.createToken(tenantId, authCtx.actorId, input);
    },
    201,
  );
}

/** DELETE /:tenantId/scim-tokens/:tokenId */
export async function revokeScimToken(req: Request, res: Response): Promise<void> {
  await answer(res, async () => {
    const tenantId = readId(req, 'tenantId');
    const token = await scimService.revokeToken(tenantId, readId(req, 'tokenId'), getAuthContext(req).actorId);
    return { success: true, token };
  });
}

// ─── Federated workload credentials ──────────────────────────────────────────

/** The same rule as for machine passports: only access the author has, and has for good. */
async function requireMayDelegate(req: Request, projectId: string, scopes: string[]): Promise<void> {
  const authCtx: AuthContext = getAuthContext(req);
  const access = await assertCanDelegateScopes(authCtx, projectId, scopes);
  const decision: PolicyDecision = !access.allowed
    ? {
        allowed: false,
        status: access.status === 404 ? 404 : 403,
        reason: access.status === 404 ? access.error : `You cannot give a workload access you do not have. ${access.error}`,
      }
    : access.endsAt
      ? {
          allowed: false,
          status: 403,
          reason: 'Your own access to this project is temporary, so it cannot be passed on to a workload for good.',
        }
      : { allowed: true };
  await requireAllowed(req, decision, { attempted: 'federated credential policy', projectId, scopes });
}

/** GET /:tenantId/policies */
export async function listFederatedPolicies(req: Request, res: Response): Promise<void> {
  await answer(res, async () => {
    const tenantId = readId(req, 'tenantId');
    const projectId = parse(uuidSchema.optional(), req.query.projectId, 'Invalid projectId');
    return { policies: await federationService.listPolicies(tenantId, projectId) };
  });
}

/** POST /:tenantId/policies */
export async function createFederatedPolicy(req: Request, res: Response): Promise<void> {
  await answer(
    res,
    async () => {
      const tenantId = readId(req, 'tenantId');
      const input = parse(federatedPolicyCreateSchema, req.body, 'Invalid federated policy payload');
      await requireMayDelegate(req, input.projectId, input.scopes);
      const policy = await federationService.createPolicy(tenantId, getAuthContext(req).actorId, {
        ...input,
        jwksUri: input.jwksUri || null,
      });
      return { policy };
    },
    201,
  );
}

/** PATCH /:tenantId/policies/:policyId */
export async function updateFederatedPolicy(req: Request, res: Response): Promise<void> {
  await answer(res, async () => {
    const tenantId = readId(req, 'tenantId');
    const policyId = readId(req, 'policyId');
    const patch = parse(federatedPolicyUpdateSchema, req.body, 'Invalid update payload');
    const existing = await federationService.getPolicy(tenantId, policyId);
    if (!existing) throw new RequestError('Federated credential policy not found', 404);

    // Switching it off only takes access away, so everybody who manages identities can do that
    const onlySwitchesOff = patch.isActive === false && Object.keys(patch).length === 1;
    if (!onlySwitchesOff) await requireMayDelegate(req, existing.projectId, [...existing.scopes, ...(patch.scopes ?? [])]);
    const policy = await federationService.updatePolicy(tenantId, policyId, getAuthContext(req).actorId, {
      ...patch,
      ...(patch.jwksUri !== undefined ? { jwksUri: patch.jwksUri || null } : {}),
    });
    return { policy };
  });
}

/** DELETE /:tenantId/policies/:policyId */
export async function deleteFederatedPolicy(req: Request, res: Response): Promise<void> {
  await answer(res, async () => {
    const tenantId = readId(req, 'tenantId');
    await federationService.deletePolicy(tenantId, readId(req, 'policyId'), getAuthContext(req).actorId);
    return { success: true };
  });
}
