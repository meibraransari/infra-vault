import type { Request, Response } from 'express';
import { ProjectRole, Role } from '@prisma/client';
import { z } from 'zod';
import { roleMappingService } from '../services/role-mapping.service';
import { scimService } from '../services/scim.service';
import { FEDERATED_PRESETS, FederatedPreset, federationService } from '../services/federation.service';
import { oidcService } from '../services/oidc.service';
import { ldapService } from '../services/ldap.service';
import { getAuthContext } from '../utils/request';
import { assertProjectAccess } from '../utils/project-access';
import { ExternalAuthError } from '../utils/safe-http';

const uuidSchema = z.string().uuid();

const roleMappingCreateSchema = z.object({
  sourceType: z.enum(['ANY', 'OIDC', 'LDAP', 'SCIM']).default('ANY'),
  claimName: z.string().trim().min(1).max(100).default('groups'),
  matchType: z.enum(['EXACT', 'PREFIX', 'CONTAINS', 'REGEX']).default('EXACT'),
  claimValue: z.string().trim().min(1).max(200),
  targetRole: z.enum(['USER', 'AUDITOR', 'ADMIN', 'OWNER']).default('USER'),
  targetCustomRoleId: uuidSchema.nullable().optional(),
  targetProjectId: uuidSchema.nullable().optional(),
  targetProjectRole: z.enum(['VIEWER', 'EDITOR', 'ADMIN']).nullable().optional(),
  priority: z.coerce.number().int().min(1).max(10000).default(100),
  isActive: z.boolean().default(true),
  description: z.string().trim().max(300).optional(),
});

const roleMappingUpdateSchema = roleMappingCreateSchema.partial();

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

const federatedPolicyCreateSchema = z.object({
  projectId: uuidSchema,
  name: z.string().trim().min(1).max(100),
  description: z.string().trim().max(300).optional(),
  providerPreset: z.enum(['GITHUB_ACTIONS', 'GITLAB_CI', 'KUBERNETES', 'CUSTOM_OIDC']).default('GITHUB_ACTIONS'),
  issuerUrl: z.string().trim().url().max(500),
  jwksUri: z.string().trim().url().max(500).nullable().optional().or(z.literal('')),
  audience: z.string().trim().min(1).max(200).default('infra-vault'),
  subjectPattern: z.string().trim().min(1).max(300),
  claimConditions: z.record(z.string(), z.string().max(300)).nullable().optional(),
  scopes: z.array(scopePatternSchema).min(1).max(50),
  allowedIps: z.union([z.string().max(4000), z.array(z.string().max(64)).max(200)]).optional(),
  maxTokenTtl: z.string().trim().regex(/^\d+\s*[smhd]?$/i, 'Invalid TTL format (e.g. 15m, 1h)').default('15m'),
  isActive: z.boolean().default(true),
});

const federatedPolicyUpdateSchema = federatedPolicyCreateSchema.omit({ projectId: true }).partial();

function handleControllerError(res: Response, err: unknown): void {
  if (err instanceof ExternalAuthError) {
    res.status(err.status).json({ error: err.message, ...(err.code ? { code: err.code } : {}) });
    return;
  }
  const msg = err instanceof Error ? err.message : 'Request failed';
  const status = msg.toLowerCase().includes('not found') ? 404 : 400;
  res.status(status).json({ error: msg });
}

async function assertFederatedPolicyDelegation(
  req: Request,
  projectId: string,
  scopes: string[],
): Promise<{ allowed: true } | { allowed: false; status: number; error: string }> {
  const authCtx = getAuthContext(req);
  const needsWrite = scopes.some(s => s.endsWith(':write') || s.endsWith(':*'));
  const access = await assertProjectAccess(
    authCtx,
    projectId,
    needsWrite ? 'EDITOR' : 'VIEWER',
    needsWrite ? ['manage_secrets'] : ['read_secrets'],
  );
  if (!access.allowed) {
    return { allowed: false, status: access.status, error: access.error };
  }
  if (access.endsAt) {
    return {
      allowed: false,
      status: 403,
      error: 'Temporary JIT project members cannot manage persistent Federated Credential Policies.',
    };
  }
  return { allowed: true };
}

export async function getFederationPresets(_req: Request, res: Response): Promise<void> {
  res.json({
    federatedPresets: FEDERATED_PRESETS,
    oidcPresets: [
      {
        id: 'arcane',
        label: 'Arcane / Authentik / Generic OIDC',
        scopes: 'openid email profile groups',
        groupsClaim: 'groups',
      },
      {
        id: 'keycloak',
        label: 'Keycloak Realm',
        scopes: 'openid email profile roles',
        groupsClaim: 'groups',
      },
      {
        id: 'okta',
        label: 'Okta Workforce Identity',
        scopes: 'openid email profile groups',
        groupsClaim: 'groups',
      },
      {
        id: 'entra',
        label: 'Microsoft Entra ID (Azure AD)',
        scopes: 'openid email profile',
        groupsClaim: 'groups',
      },
      {
        id: 'google',
        label: 'Google Workspace OIDC',
        scopes: 'openid email profile',
        groupsClaim: 'groups',
      },
      {
        id: 'pocketid',
        label: 'Pocket ID (Passkey OIDC)',
        scopes: 'openid email profile groups',
        groupsClaim: 'groups',
      },
    ],
  });
}

// ─── Platform Admin Diagnostics ─────────────────────────────────────────────

export async function testOidcDiscovery(req: Request, res: Response): Promise<void> {
  try {
    const issuerOverride = typeof req.body?.issuerUrl === 'string' ? req.body.issuerUrl : undefined;
    const allowInternalOverride =
      typeof req.body?.allowInternal === 'boolean' ? req.body.allowInternal : undefined;
    const result = await oidcService.testConnection(issuerOverride, allowInternalOverride);
    res.json(result);
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function testLdapConnection(req: Request, res: Response): Promise<void> {
  try {
    const testUsername = typeof req.body?.username === 'string' ? req.body.username.trim() : undefined;
    const result = await ldapService.testConnection(testUsername);
    res.json(result);
  } catch (err) {
    handleControllerError(res, err);
  }
}

// ─── Role Mapping Rules ─────────────────────────────────────────────────────

export async function listRoleMappings(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = req.params.tenantId;
    if (!uuidSchema.safeParse(tenantId).success) {
      res.status(400).json({ error: 'Invalid tenantId' });
      return;
    }
    const rules = await roleMappingService.listRules(tenantId);
    res.json({ rules });
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function createRoleMapping(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = req.params.tenantId;
    if (!uuidSchema.safeParse(tenantId).success) {
      res.status(400).json({ error: 'Invalid tenantId' });
      return;
    }
    const parsed = roleMappingCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid role mapping rule', details: parsed.error.flatten() });
      return;
    }
    const authCtx = getAuthContext(req);
    if (parsed.data.targetRole === 'OWNER' && authCtx.role !== 'OWNER' && !authCtx.isPlatformAdmin) {
      res.status(403).json({ error: 'Only an Organization OWNER or Platform Admin can create OWNER role mapping rules' });
      return;
    }

    const rule = await roleMappingService.createRule(tenantId, authCtx.actorId, {
      ...parsed.data,
      targetRole: parsed.data.targetRole as Role,
      targetProjectRole: (parsed.data.targetProjectRole ?? null) as ProjectRole | null,
    });
    res.status(201).json({ rule });
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function updateRoleMapping(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, ruleId } = req.params;
    if (!uuidSchema.safeParse(tenantId).success || !uuidSchema.safeParse(ruleId).success) {
      res.status(400).json({ error: 'Invalid identifier' });
      return;
    }
    const parsed = roleMappingUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid role mapping patch', details: parsed.error.flatten() });
      return;
    }
    const authCtx = getAuthContext(req);
    if (parsed.data.targetRole === 'OWNER' && authCtx.role !== 'OWNER' && !authCtx.isPlatformAdmin) {
      res.status(403).json({ error: 'Only an Organization OWNER or Platform Admin can assign OWNER target role' });
      return;
    }

    const rule = await roleMappingService.updateRule(tenantId, ruleId, authCtx.actorId, {
      ...parsed.data,
      ...(parsed.data.targetRole ? { targetRole: parsed.data.targetRole as Role } : {}),
      ...(parsed.data.targetProjectRole !== undefined
        ? { targetProjectRole: parsed.data.targetProjectRole as ProjectRole | null }
        : {}),
    });
    res.json({ rule });
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function deleteRoleMapping(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, ruleId } = req.params;
    if (!uuidSchema.safeParse(tenantId).success || !uuidSchema.safeParse(ruleId).success) {
      res.status(400).json({ error: 'Invalid identifier' });
      return;
    }
    const authCtx = getAuthContext(req);
    await roleMappingService.deleteRule(tenantId, ruleId, authCtx.actorId);
    res.json({ success: true });
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function simulateRoleMapping(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = req.params.tenantId;
    if (!uuidSchema.safeParse(tenantId).success) {
      res.status(400).json({ error: 'Invalid tenantId' });
      return;
    }
    const parsed = simulateMappingSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid simulation payload', details: parsed.error.flatten() });
      return;
    }
    const result = await roleMappingService.simulate(
      tenantId,
      parsed.data.sourceType,
      parsed.data.claims,
      parsed.data.groups,
    );
    res.json(result);
  } catch (err) {
    handleControllerError(res, err);
  }
}

// ─── SCIM Token Management ──────────────────────────────────────────────────

export async function listScimTokens(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = req.params.tenantId;
    if (!uuidSchema.safeParse(tenantId).success) {
      res.status(400).json({ error: 'Invalid tenantId' });
      return;
    }
    const tokens = await scimService.listTokens(tenantId);
    res.json({ tokens });
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function createScimToken(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = req.params.tenantId;
    if (!uuidSchema.safeParse(tenantId).success) {
      res.status(400).json({ error: 'Invalid tenantId' });
      return;
    }
    const parsed = scimTokenCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid SCIM token request', details: parsed.error.flatten() });
      return;
    }
    const authCtx = getAuthContext(req);
    const created = await scimService.createToken(tenantId, authCtx.actorId, parsed.data);
    res.status(201).json(created);
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function revokeScimToken(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, tokenId } = req.params;
    if (!uuidSchema.safeParse(tenantId).success || !uuidSchema.safeParse(tokenId).success) {
      res.status(400).json({ error: 'Invalid identifier' });
      return;
    }
    const authCtx = getAuthContext(req);
    const revoked = await scimService.revokeToken(tenantId, tokenId, authCtx.actorId);
    res.json({ success: true, token: revoked });
  } catch (err) {
    handleControllerError(res, err);
  }
}

// ─── Federated Workload Credentials ─────────────────────────────────────────

export async function listFederatedPolicies(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = req.params.tenantId;
    const projectId = typeof req.query.projectId === 'string' ? req.query.projectId : undefined;
    if (!uuidSchema.safeParse(tenantId).success || (projectId && !uuidSchema.safeParse(projectId).success)) {
      res.status(400).json({ error: 'Invalid identifier' });
      return;
    }
    const policies = await federationService.listPolicies(tenantId, projectId);
    res.json({ policies });
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function createFederatedPolicy(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = req.params.tenantId;
    if (!uuidSchema.safeParse(tenantId).success) {
      res.status(400).json({ error: 'Invalid tenantId' });
      return;
    }
    const parsed = federatedPolicyCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid federated policy payload', details: parsed.error.flatten() });
      return;
    }

    const delegation = await assertFederatedPolicyDelegation(req, parsed.data.projectId, parsed.data.scopes);
    if (!delegation.allowed) {
      res.status(delegation.status).json({ error: delegation.error });
      return;
    }

    const authCtx = getAuthContext(req);
    const policy = await federationService.createPolicy(tenantId, authCtx.actorId, {
      ...parsed.data,
      jwksUri: parsed.data.jwksUri || null,
      providerPreset: parsed.data.providerPreset as FederatedPreset,
    });
    res.status(201).json({ policy });
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function updateFederatedPolicy(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, policyId } = req.params;
    if (!uuidSchema.safeParse(tenantId).success || !uuidSchema.safeParse(policyId).success) {
      res.status(400).json({ error: 'Invalid identifier' });
      return;
    }
    const parsed = federatedPolicyUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid update payload', details: parsed.error.flatten() });
      return;
    }

    const existingList = await federationService.listPolicies(tenantId);
    const existing = existingList.find(p => p.id === policyId);
    if (!existing) {
      res.status(404).json({ error: 'Federated credential policy not found' });
      return;
    }

    const effectiveScopes = parsed.data.scopes ?? existing.scopes;
    const delegation = await assertFederatedPolicyDelegation(req, existing.projectId, effectiveScopes);
    if (!delegation.allowed) {
      res.status(delegation.status).json({ error: delegation.error });
      return;
    }

    const authCtx = getAuthContext(req);
    const policy = await federationService.updatePolicy(tenantId, policyId, authCtx.actorId, {
      ...parsed.data,
      ...(parsed.data.jwksUri !== undefined ? { jwksUri: parsed.data.jwksUri || null } : {}),
    });
    res.json({ policy });
  } catch (err) {
    handleControllerError(res, err);
  }
}

export async function deleteFederatedPolicy(req: Request, res: Response): Promise<void> {
  try {
    const { tenantId, policyId } = req.params;
    if (!uuidSchema.safeParse(tenantId).success || !uuidSchema.safeParse(policyId).success) {
      res.status(400).json({ error: 'Invalid identifier' });
      return;
    }
    const existingList = await federationService.listPolicies(tenantId);
    const existing = existingList.find(p => p.id === policyId);
    if (!existing) {
      res.status(404).json({ error: 'Federated credential policy not found' });
      return;
    }
    const delegation = await assertFederatedPolicyDelegation(req, existing.projectId, existing.scopes);
    if (!delegation.allowed) {
      res.status(delegation.status).json({ error: delegation.error });
      return;
    }

    const authCtx = getAuthContext(req);
    await federationService.deletePolicy(tenantId, policyId, authCtx.actorId);
    res.json({ success: true });
  } catch (err) {
    handleControllerError(res, err);
  }
}
