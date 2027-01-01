import jwt from 'jsonwebtoken';
import { FederatedCredentialPolicy, Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';
import { RequestError } from '../utils/client-error';
import { isIpAllowed, parseAllowlistEntries, validateIpOrCidr } from '../utils/ip-allowlist';
import { logger } from '../utils/logger';
import { ExternalAuthError, safeFetchJson, verifyExternalOidcJwt } from '../utils/safe-http';
import { signToken } from '../utils/tokens';

export type FederatedPreset = 'GITHUB_ACTIONS' | 'GITLAB_CI' | 'KUBERNETES' | 'CUSTOM_OIDC';

export const FEDERATED_PRESETS: Record<
  FederatedPreset,
  { label: string; issuerUrl: string; audience: string; subjectHint: string; sampleClaims: Record<string, string> }
> = {
  GITHUB_ACTIONS: {
    label: 'GitHub Actions OIDC',
    issuerUrl: 'https://token.actions.githubusercontent.com',
    audience: 'infra-vault',
    subjectHint: 'repo:acme-org/payments-api:environment:production',
    sampleClaims: { repository_owner: 'acme-org', ref: 'refs/heads/main' },
  },
  GITLAB_CI: {
    label: 'GitLab CI/CD ID Token',
    issuerUrl: 'https://gitlab.com',
    audience: 'infra-vault',
    subjectHint: 'project_path:acme-org/payments-api:ref_type:branch:ref:main',
    sampleClaims: { namespace_path: 'acme-org', ref_protected: 'true' },
  },
  KUBERNETES: {
    label: 'Kubernetes ServiceAccount Token',
    issuerUrl: 'https://kubernetes.default.svc.cluster.local',
    audience: 'infra-vault',
    subjectHint: 'system:serviceaccount:prod-api:vault-sync',
    sampleClaims: {},
  },
  CUSTOM_OIDC: {
    label: 'Custom OIDC Workload Issuer (AWS / GCP / Spire)',
    issuerUrl: '',
    audience: 'infra-vault',
    subjectHint: 'workload:*',
    sampleClaims: {},
  },
};

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Iterative wildcard matcher supporting `*` and `?` in linear O(N*M) time (immune to ReDoS).
 */
export function matchGlob(pattern: string, input: string): boolean {
  const p = pattern.trim();
  const s = input.trim();
  if (!p || !s) return false;

  let pi = 0;
  let si = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (si < s.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === s[si])) {
      pi++;
      si++;
    } else if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = si;
      pi++;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx++;
      si = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') pi++;
  return pi === p.length;
}

export function parseTtlSeconds(raw: string | undefined | null, fallback = 900): number {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return fallback;
  const m = s.match(/^(\d+)\s*([smhd])?$/);
  if (!m) return fallback;
  const n = Number(m[1]);
  const unit = m[2] || 's';
  const mult = unit === 's' ? 1 : unit === 'm' ? 60 : unit === 'h' ? 3600 : 86400;
  return Math.max(60, Math.min(86400, n * mult));
}

function readClaimPath(claims: Record<string, unknown>, path: string): string | undefined {
  let cur: unknown = claims;
  for (const part of path.split('.')) {
    if (!part || FORBIDDEN_KEYS.has(part) || !cur || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  if (typeof cur === 'string' || typeof cur === 'number' || typeof cur === 'boolean') {
    return String(cur);
  }
  return undefined;
}

/** Issuers that sign tokens for everybody who has an account there, not just for one company. */
const SHARED_ISSUERS = new Set([
  'token.actions.githubusercontent.com',
  'gitlab.com',
  'app.terraform.io',
  'agent.buildkite.com',
  'accounts.google.com',
]);
/** Claims that say whose workload it is, for the issuers above. */
const OWNER_CLAIMS = new Set([
  'repository_owner',
  'repository_owner_id',
  'repository',
  'repository_id',
  'namespace_id',
  'namespace_path',
  'project_id',
  'project_path',
  'terraform_organization_id',
  'organization_id',
]);

const hasWildcard = (pattern: string): boolean => /[*?]/.test(pattern);
const isOnlyWildcards = (pattern: string): boolean => /^[*?]+$/.test(pattern);

function checkUrl(raw: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new RequestError(`${label} is not a valid address`);
  }
  const allowsHttp = systemSettingsService.getBoolean('FEDERATION_ALLOW_INTERNAL_JWKS');
  if (url.protocol !== 'https:' && !(allowsHttp && url.protocol === 'http:')) {
    throw new RequestError(`${label} must use https://`);
  }
  if (url.username || url.password) throw new RequestError(`${label} must not contain a user name or password`);
  return url;
}

/** Everybody can get a token from a shared issuer, so the policy has to say whose workloads it means. */
function namesAnOwner(subjectPattern: string, conditions: Record<string, string>): boolean {
  if (!hasWildcard(subjectPattern)) return true;
  // The owner comes right after the type: "repo:<owner>/…", "project_path:<group>/…", "organization:<name>:…"
  if (/^[\w-]+:[^*?:/]+[:/]/.test(subjectPattern)) return true;
  return Object.entries(conditions).some(([claim, expected]) => OWNER_CLAIMS.has(claim) && !hasWildcard(expected));
}

function validatePolicyInputs(input: {
  issuerUrl: string;
  jwksUri?: string | null;
  subjectPattern: string;
  claimConditions?: Record<string, string> | null;
}) {
  const issuer = input.issuerUrl.trim().replace(/\/+$/, '');
  const { hostname } = checkUrl(issuer, 'The issuer URL');
  const cleanJwks = input.jwksUri?.trim() || null;
  if (cleanJwks) checkUrl(cleanJwks, 'The JWKS URI');

  // A condition that would silently not count is worse than none
  const safeConditions: Record<string, string> = {};
  for (const [name, expected] of Object.entries(input.claimConditions ?? {})) {
    const claim = name.trim();
    if (!claim || claim.split('.').some(part => !part || FORBIDDEN_KEYS.has(part)) || !expected.trim()) {
      throw new RequestError(`The claim condition "${name}" needs a claim name and a value`);
    }
    safeConditions[claim] = expected.trim();
  }

  const subPat = input.subjectPattern.trim();
  if (!subPat) throw new RequestError('Subject pattern (`sub`) is required');
  if (isOnlyWildcards(subPat) && Object.values(safeConditions).every(isOnlyWildcards)) {
    throw new RequestError(
      'Subject pattern cannot be a bare wildcard ("*") unless additional Claim Conditions are specified.',
    );
  }
  if (SHARED_ISSUERS.has(hostname.toLowerCase()) && !namesAnOwner(subPat, safeConditions)) {
    throw new RequestError(
      `${hostname} signs tokens for all its customers. Name yours in the subject pattern (for example "repo:your-org/*") or in a claim condition such as repository_owner.`,
    );
  }
  return { issuer, cleanJwks, subPat, safeConditions };
}

/**
 * Why a stored policy could not be saved today, or null. It may be older than a rule, or a setting it
 * relied on has been switched off since.
 */
function findPolicyProblem(
  policy: Pick<FederatedCredentialPolicy, 'issuerUrl' | 'jwksUri' | 'subjectPattern' | 'claimConditions'>,
): string | null {
  try {
    validatePolicyInputs({ ...policy, claimConditions: policy.claimConditions as Record<string, string> | null });
    return null;
  } catch (err) {
    if (err instanceof RequestError) return err.message;
    throw err;
  }
}

function normalizeAllowlist(raw: string[] | string | undefined): string[] {
  return parseAllowlistEntries(raw).map(entry => {
    const check = validateIpOrCidr(entry);
    if (!check.valid || !check.normalized) throw new RequestError(check.error || `Invalid IP/CIDR: ${entry}`);
    return check.normalized;
  });
}

const cleanScopes = (scopes: string[]): string[] => {
  const cleaned = Array.from(new Set(scopes.map(scope => scope.trim()).filter(Boolean)));
  if (cleaned.length === 0) {
    throw new RequestError('At least one vault environment scope (e.g. "production:read") is required');
  }
  return cleaned;
};

/** The name of a policy is unique in its project. */
function translateConflict(err: unknown): never {
  if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') {
    throw new RequestError('This project already has a federated credential policy with that name', 409);
  }
  throw err;
}

/** The parts of a policy that decide who gets in and what they can do, for the audit log. */
const describePolicy = (policy: FederatedCredentialPolicy) => ({
  name: policy.name,
  providerPreset: policy.providerPreset,
  issuerUrl: policy.issuerUrl,
  jwksUri: policy.jwksUri,
  audience: policy.audience,
  subjectPattern: policy.subjectPattern,
  claimConditions: policy.claimConditions,
  scopes: policy.scopes,
  allowedIps: policy.allowedIps,
  maxTokenTtl: policy.maxTokenTtl,
  isActive: policy.isActive,
});

export class FederationService {
  async listPolicies(tenantId: string, projectId?: string) {
    const policies = await prisma.federatedCredentialPolicy.findMany({
      where: {
        tenantId,
        ...(projectId ? { projectId } : {}),
        project: { isDeleted: false },
      },
      include: {
        project: { select: { id: true, name: true, slug: true } },
      },
      orderBy: { createdAt: 'desc' },
    });
    return policies.map(policy => ({ ...policy, problem: findPolicyProblem(policy) }));
  }

  async getPolicy(tenantId: string, policyId: string): Promise<FederatedCredentialPolicy | null> {
    return prisma.federatedCredentialPolicy.findFirst({ where: { id: policyId, tenantId, project: { isDeleted: false } } });
  }

  async createPolicy(
    tenantId: string,
    actorId: string,
    input: {
      projectId: string;
      name: string;
      description?: string;
      providerPreset?: FederatedPreset;
      issuerUrl: string;
      jwksUri?: string | null;
      audience: string;
      subjectPattern: string;
      claimConditions?: Record<string, string> | null;
      scopes: string[];
      allowedIps?: string[] | string;
      maxTokenTtl?: string;
      isActive?: boolean;
    },
  ) {
    const cleanName = input.name.trim();
    if (!cleanName || cleanName.length > 100) throw new RequestError('Policy name must be 1 to 100 characters');

    const project = await prisma.project.findFirst({
      where: { id: input.projectId, tenantId, isDeleted: false },
      select: { id: true, name: true },
    });
    if (!project) throw new RequestError('Target project not found in this organization', 404);

    const { issuer, cleanJwks, subPat, safeConditions } = validatePolicyInputs(input);

    const allowedIps = normalizeAllowlist(input.allowedIps);
    const scopes = cleanScopes(input.scopes);

    const policy = await prisma.federatedCredentialPolicy.create({
      data: {
        tenantId,
        projectId: project.id,
        name: cleanName,
        description: input.description?.trim() || null,
        providerPreset: input.providerPreset || 'GITHUB_ACTIONS',
        issuerUrl: issuer,
        jwksUri: cleanJwks,
        audience: input.audience.trim() || 'infra-vault',
        subjectPattern: subPat,
        claimConditions: Object.keys(safeConditions).length > 0 ? safeConditions : undefined,
        scopes,
        allowedIps,
        maxTokenTtl: input.maxTokenTtl?.trim() || '15m',
        isActive: input.isActive ?? true,
        createdByUserId: actorId,
      },
      include: { project: { select: { id: true, name: true, slug: true } } },
    }).catch(translateConflict);

    await safeLogAuditEvent({
      tenantId,
      projectId: project.id,
      actorId,
      actorType: 'USER',
      action: 'FEDERATED_POLICY_CREATE',
      resourceType: 'FEDERATED_CREDENTIAL_POLICY',
      resourceId: policy.id,
      metadata: describePolicy(policy),
    });

    return policy;
  }

  async updatePolicy(
    tenantId: string,
    policyId: string,
    actorId: string,
    patch: Partial<{
      name: string;
      description: string | null;
      providerPreset: FederatedPreset;
      issuerUrl: string;
      jwksUri: string | null;
      audience: string;
      subjectPattern: string;
      claimConditions: Record<string, string> | null;
      scopes: string[];
      allowedIps: string[] | string;
      maxTokenTtl: string;
      isActive: boolean;
    }>,
  ) {
    const existing = await this.getPolicy(tenantId, policyId);
    if (!existing) throw new RequestError('Federated credential policy not found', 404);

    const nextIssuer = patch.issuerUrl ?? existing.issuerUrl;
    const nextJwks = patch.jwksUri !== undefined ? patch.jwksUri : existing.jwksUri;
    const nextSubject = patch.subjectPattern ?? existing.subjectPattern;
    const nextConditions =
      patch.claimConditions !== undefined
        ? patch.claimConditions
        : (existing.claimConditions as Record<string, string> | null);

    // A policy from before today's rules must be easy to switch off, so that alone is not checked
    const onlySwitchesOff = patch.isActive === false && Object.keys(patch).length === 1;
    const validated = onlySwitchesOff
      ? null
      : validatePolicyInputs({
          issuerUrl: nextIssuer,
          jwksUri: nextJwks,
          subjectPattern: nextSubject,
          claimConditions: nextConditions,
        });

    const allowedIps = patch.allowedIps === undefined ? existing.allowedIps : normalizeAllowlist(patch.allowedIps);

    const updated = await prisma.federatedCredentialPolicy.update({
      where: { id: existing.id },
      data: {
        ...(patch.name !== undefined ? { name: patch.name.trim() } : {}),
        ...(patch.description !== undefined ? { description: patch.description?.trim() || null } : {}),
        ...(patch.providerPreset !== undefined ? { providerPreset: patch.providerPreset } : {}),
        ...(validated
          ? { issuerUrl: validated.issuer, jwksUri: validated.cleanJwks, subjectPattern: validated.subPat }
          : {}),
        ...(patch.audience !== undefined ? { audience: patch.audience.trim() } : {}),
        ...(validated && patch.claimConditions !== undefined
          ? { claimConditions: Object.keys(validated.safeConditions).length > 0 ? validated.safeConditions : Prisma.DbNull }
          : {}),
        ...(patch.scopes !== undefined ? { scopes: cleanScopes(patch.scopes) } : {}),
        allowedIps,
        ...(patch.maxTokenTtl !== undefined ? { maxTokenTtl: patch.maxTokenTtl.trim() } : {}),
        ...(patch.isActive !== undefined ? { isActive: patch.isActive } : {}),
      },
      include: { project: { select: { id: true, name: true, slug: true } } },
    }).catch(translateConflict);
    const before = describePolicy(existing);
    const after = describePolicy(updated);
    const changed = (Object.keys(after) as Array<keyof typeof after>).filter(
      key => JSON.stringify(before[key]) !== JSON.stringify(after[key]),
    );

    await safeLogAuditEvent({
      tenantId,
      projectId: updated.projectId,
      actorId,
      actorType: 'USER',
      action: 'FEDERATED_POLICY_UPDATE',
      resourceType: 'FEDERATED_CREDENTIAL_POLICY',
      resourceId: updated.id,
      metadata: { ...after, previous: Object.fromEntries(changed.map(key => [key, before[key]])) },
    });

    return updated;
  }

  async deletePolicy(tenantId: string, policyId: string, actorId: string): Promise<void> {
    const existing = await this.getPolicy(tenantId, policyId);
    if (!existing) throw new RequestError('Federated credential policy not found', 404);
    await prisma.federatedCredentialPolicy.delete({ where: { id: existing.id } });

    await safeLogAuditEvent({
      tenantId,
      projectId: existing.projectId,
      actorId,
      actorType: 'USER',
      action: 'FEDERATED_POLICY_DELETE',
      resourceType: 'FEDERATED_CREDENTIAL_POLICY',
      resourceId: existing.id,
      metadata: describePolicy(existing),
    });
  }

  /** Exchanges the signed token of a workload for a short-lived access token of its policy. */
  async exchangeWorkloadJwt(input: {
    token: string;
    policyId?: string;
    projectId?: string;
    requestedTtlSeconds?: number;
    ipAddress?: string;
  }) {
    if (!systemSettingsService.getBoolean('FEDERATION_ENABLED')) {
      throw new ExternalAuthError('Federated workload credential exchange is disabled by System Settings.', 503);
    }
    const decoded = jwt.decode(input.token, { complete: true });
    if (!decoded || typeof decoded.payload === 'string') {
      throw new ExternalAuthError('Malformed OIDC workload JWT', 401);
    }

    const policy = await this.findPolicyFor(decoded.payload, input);
    if (!policy) {
      throw new ExternalAuthError('No active federated credential policy matched this token', 401, 'FEDERATED_POLICY_NOT_FOUND');
    }
    // What does not fit is only told to the people who can read the audit log
    const refuse = async (status: 401 | 403, metadata: Record<string, unknown>): Promise<never> => {
      await safeLogAuditEvent({
        tenantId: policy.tenantId,
        projectId: policy.projectId,
        actorId: policy.id,
        actorType: 'MACHINE_IDENTITY',
        action: 'FEDERATED_TOKEN_DENIED',
        resourceType: 'FEDERATED_CREDENTIAL_POLICY',
        resourceId: policy.id,
        ipAddress: input.ipAddress,
        metadata: { policyName: policy.name, ...metadata },
      });
      throw new ExternalAuthError(
        'This token does not meet the federated credential policy. The audit log says why.',
        status,
        'FEDERATED_TOKEN_DENIED',
      );
    };
    // A policy from before today's rules must not keep a door open that nobody could open any more
    const problem = findPolicyProblem(policy);
    if (problem) return refuse(403, { reason: 'policy_not_allowed', problem });
    if (policy.allowedIps.length > 0 && !isIpAllowed(input.ipAddress || '', policy.allowedIps)) {
      return refuse(403, { reason: 'ip_not_allowed' });
    }

    const verified = await this.verifyFor(policy, input.token).catch((err: unknown) => {
      if (!(err instanceof ExternalAuthError)) throw err;
      logger.warn('[Federation] A workload token was refused', { policyId: policy.id, error: err.detail ?? err.message });
      // Which internal address answered, and how, is not for the people who write policies
      const isTokenProblem = err.status === 401;
      return refuse(401, { reason: isTokenProblem ? (err.detail ?? err.message) : 'the issuer could not be reached' });
    });

    const subject = typeof verified.sub === 'string' ? verified.sub : '';
    if (!subject || !matchGlob(policy.subjectPattern, subject)) {
      return refuse(403, { reason: 'subject_pattern_mismatch', sub: subject.slice(0, 300), expected: policy.subjectPattern });
    }
    const conditions = (policy.claimConditions as Record<string, string> | null) || {};
    for (const [claimPath, expected] of Object.entries(conditions)) {
      const actual = readClaimPath(verified as Record<string, unknown>, claimPath);
      if (actual === undefined || !matchGlob(expected, actual)) {
        return refuse(403, { reason: 'claim_condition_mismatch', claimPath, actual: actual?.slice(0, 300) ?? null, expected });
      }
    }

    const maxSeconds = Math.min(
      parseTtlSeconds(systemSettingsService.get('FEDERATION_MAX_TOKEN_TTL'), 3600),
      parseTtlSeconds(policy.maxTokenTtl, 900),
    );
    const requested = input.requestedTtlSeconds;
    const ttlSeconds = requested && requested >= 60 ? Math.min(Math.floor(requested), maxSeconds) : maxSeconds;
    const { token: accessToken, jti } = signToken(
      'machine',
      { sub: policy.id, tenantId: policy.tenantId, federatedPolicyId: policy.id },
      ttlSeconds,
    );

    await prisma.federatedCredentialPolicy.update({
      where: { id: policy.id },
      data: { lastExchangedAt: new Date(), exchangeCount: { increment: 1 } },
    });
    await safeLogAuditEvent({
      tenantId: policy.tenantId,
      projectId: policy.projectId,
      actorId: policy.id,
      actorType: 'MACHINE_IDENTITY',
      action: 'FEDERATED_TOKEN_EXCHANGE',
      resourceType: 'FEDERATED_CREDENTIAL_POLICY',
      resourceId: policy.id,
      ipAddress: input.ipAddress,
      metadata: { policyName: policy.name, subject, scopes: policy.scopes, ttlSeconds, jti },
    });

    return {
      accessToken,
      tokenType: 'Bearer',
      expiresIn: ttlSeconds,
      expiresAt: new Date(Date.now() + ttlSeconds * 1000).toISOString(),
      policyId: policy.id,
      policyName: policy.name,
      tenantId: policy.tenantId,
      projectId: policy.projectId,
      scopes: policy.scopes,
      subject,
    };
  }

  /** The policy the caller names, or the one of the project that fits the token. Nothing is proven yet. */
  private async findPolicyFor(
    unverified: jwt.JwtPayload,
    { policyId, projectId }: { policyId?: string; projectId?: string },
  ): Promise<FederatedCredentialPolicy | null> {
    const usable = { isActive: true, project: { isDeleted: false } };
    if (policyId) return prisma.federatedCredentialPolicy.findFirst({ where: { id: policyId, ...usable } });

    const issuer = typeof unverified.iss === 'string' ? unverified.iss.replace(/\/+$/, '') : '';
    const audiences = [unverified.aud].flat().filter((name): name is string => typeof name === 'string');
    if (!projectId || !issuer || audiences.length === 0) return null;
    const candidates = await prisma.federatedCredentialPolicy.findMany({
      where: { projectId, issuerUrl: issuer, audience: { in: audiences }, ...usable },
    });
    const subject = typeof unverified.sub === 'string' ? unverified.sub : '';
    const fitting = candidates.filter(({ subjectPattern }) => matchGlob(subjectPattern, subject));
    // One that lets nobody in any more must not stand in the way of another one that fits
    return fitting.find(policy => !findPolicyProblem(policy)) ?? fitting[0] ?? candidates[0] ?? null;
  }

  private async verifyFor(policy: FederatedCredentialPolicy, token: string): Promise<jwt.JwtPayload> {
    const allowInternal = systemSettingsService.getBoolean('FEDERATION_ALLOW_INTERNAL_JWKS');
    let { jwksUri } = policy;
    if (!jwksUri) {
      const discovery = await safeFetchJson<{ jwks_uri?: string }>(
        `${policy.issuerUrl}/.well-known/openid-configuration`,
        { allowInternal },
      );
      if (typeof discovery.jwks_uri !== 'string') throw new ExternalAuthError('The issuer names no signing keys', 502);
      jwksUri = discovery.jwks_uri;
    }
    return verifyExternalOidcJwt({ token, jwksUri, issuer: policy.issuerUrl, audience: policy.audience, allowInternal });
  }
}

export const federationService = new FederationService();
