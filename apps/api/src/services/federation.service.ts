import jwt from 'jsonwebtoken';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';
import { isIpAllowed, parseAllowlistEntries, validateIpOrCidr } from '../utils/ip-allowlist';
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

function validatePolicyInputs(input: {
  issuerUrl: string;
  jwksUri?: string | null;
  subjectPattern: string;
  claimConditions?: Record<string, string> | null;
}) {
  const issuer = input.issuerUrl.trim().replace(/\/+$/, '');
  let parsedIssuer: URL;
  try {
    parsedIssuer = new URL(issuer);
  } catch {
    throw new Error('Invalid Federation Issuer URL');
  }
  if (parsedIssuer.protocol !== 'https:' && parsedIssuer.protocol !== 'http:') {
    throw new Error('Issuer URL must use https:// or http://');
  }

  let cleanJwks: string | null = null;
  if (input.jwksUri && input.jwksUri.trim()) {
    cleanJwks = input.jwksUri.trim();
    try {
      const parsedJ = new URL(cleanJwks);
      if (parsedJ.protocol !== 'https:' && parsedJ.protocol !== 'http:') {
        throw new Error('JWKS URI must use https:// or http://');
      }
    } catch {
      throw new Error('Invalid JWKS URI');
    }
  }

  const subPat = input.subjectPattern.trim();
  const hasConditions = input.claimConditions && Object.keys(input.claimConditions).length > 0;
  if (!subPat) {
    throw new Error('Subject pattern (`sub`) is required');
  }
  // Prevent trivial allow-all wildcards with zero secondary claim constraints
  if (/^[*?]+$/.test(subPat) && !hasConditions) {
    throw new Error(
      'Subject pattern cannot be a bare wildcard ("*") unless additional Claim Conditions are specified.',
    );
  }

  const safeConditions: Record<string, string> = {};
  if (input.claimConditions && typeof input.claimConditions === 'object') {
    for (const [k, v] of Object.entries(input.claimConditions)) {
      if (!k.trim() || FORBIDDEN_KEYS.has(k.trim())) continue;
      if (typeof v !== 'string' || !v.trim()) continue;
      safeConditions[k.trim()] = v.trim();
    }
  }

  return { issuer, cleanJwks, subPat, safeConditions };
}

export class FederationService {
  async listPolicies(tenantId: string, projectId?: string) {
    return prisma.federatedCredentialPolicy.findMany({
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
    if (!cleanName || cleanName.length > 100) throw new Error('Policy name must be 1 to 100 characters');

    const project = await prisma.project.findFirst({
      where: { id: input.projectId, tenantId, isDeleted: false },
      select: { id: true, name: true },
    });
    if (!project) throw new Error('Target project not found in this organization');

    const { issuer, cleanJwks, subPat, safeConditions } = validatePolicyInputs(input);

    const rawIps = parseAllowlistEntries(input.allowedIps);
    const allowedIps: string[] = [];
    for (const entry of rawIps) {
      const check = validateIpOrCidr(entry);
      if (!check.valid || !check.normalized) throw new Error(check.error || `Invalid IP/CIDR: ${entry}`);
      allowedIps.push(check.normalized);
    }

    const scopes = Array.from(new Set((input.scopes || []).map(s => s.trim()).filter(Boolean)));
    if (scopes.length === 0) throw new Error('At least one vault environment scope (e.g. "production:read") is required');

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
    });

    await safeLogAuditEvent({
      tenantId,
      projectId: project.id,
      actorId,
      actorType: 'USER',
      action: 'FEDERATED_POLICY_CREATE',
      resourceType: 'FEDERATED_CREDENTIAL_POLICY',
      resourceId: policy.id,
      metadata: {
        name: policy.name,
        providerPreset: policy.providerPreset,
        issuerUrl: policy.issuerUrl,
        audience: policy.audience,
        subjectPattern: policy.subjectPattern,
        scopes: policy.scopes,
        allowedIps: policy.allowedIps,
      },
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
    const existing = await prisma.federatedCredentialPolicy.findFirst({
      where: { id: policyId, tenantId },
    });
    if (!existing) throw new Error('Federated credential policy not found');

    const nextIssuer = patch.issuerUrl ?? existing.issuerUrl;
    const nextJwks = patch.jwksUri !== undefined ? patch.jwksUri : existing.jwksUri;
    const nextSubject = patch.subjectPattern ?? existing.subjectPattern;
    const nextConditions =
      patch.claimConditions !== undefined
        ? patch.claimConditions
        : (existing.claimConditions as Record<string, string> | null);

    const validated = validatePolicyInputs({
      issuerUrl: nextIssuer,
      jwksUri: nextJwks,
      subjectPattern: nextSubject,
      claimConditions: nextConditions,
    });

    let allowedIps = existing.allowedIps;
    if (patch.allowedIps !== undefined) {
      const rawIps = parseAllowlistEntries(patch.allowedIps);
      allowedIps = [];
      for (const entry of rawIps) {
        const check = validateIpOrCidr(entry);
        if (!check.valid || !check.normalized) throw new Error(check.error || `Invalid IP/CIDR: ${entry}`);
        allowedIps.push(check.normalized);
      }
    }

    const updated = await prisma.federatedCredentialPolicy.update({
      where: { id: existing.id },
      data: {
        ...(patch.name !== undefined ? { name: patch.name.trim() } : {}),
        ...(patch.description !== undefined ? { description: patch.description?.trim() || null } : {}),
        issuerUrl: validated.issuer,
        jwksUri: validated.cleanJwks,
        ...(patch.audience !== undefined ? { audience: patch.audience.trim() } : {}),
        subjectPattern: validated.subPat,
        ...(patch.claimConditions !== undefined
          ? { claimConditions: Object.keys(validated.safeConditions).length > 0 ? validated.safeConditions : Prisma.DbNull }
          : {}),
        ...(patch.scopes !== undefined ? { scopes: Array.from(new Set(patch.scopes.map(s => s.trim()).filter(Boolean))) } : {}),
        allowedIps,
        ...(patch.maxTokenTtl !== undefined ? { maxTokenTtl: patch.maxTokenTtl.trim() } : {}),
        ...(patch.isActive !== undefined ? { isActive: patch.isActive } : {}),
      },
      include: { project: { select: { id: true, name: true, slug: true } } },
    });

    await safeLogAuditEvent({
      tenantId,
      projectId: updated.projectId,
      actorId,
      actorType: 'USER',
      action: 'FEDERATED_POLICY_UPDATE',
      resourceType: 'FEDERATED_CREDENTIAL_POLICY',
      resourceId: updated.id,
      metadata: {
        name: updated.name,
        isActive: updated.isActive,
        scopes: updated.scopes,
        subjectPattern: updated.subjectPattern,
      },
    });

    return updated;
  }

  async deletePolicy(tenantId: string, policyId: string, actorId: string): Promise<void> {
    const existing = await prisma.federatedCredentialPolicy.findFirst({ where: { id: policyId, tenantId } });
    if (!existing) throw new Error('Federated credential policy not found');
    await prisma.federatedCredentialPolicy.delete({ where: { id: existing.id } });

    await safeLogAuditEvent({
      tenantId,
      projectId: existing.projectId,
      actorId,
      actorType: 'USER',
      action: 'FEDERATED_POLICY_DELETE',
      resourceType: 'FEDERATED_CREDENTIAL_POLICY',
      resourceId: existing.id,
      metadata: { name: existing.name, issuerUrl: existing.issuerUrl },
    });
  }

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
    if (!decoded || typeof decoded === 'string' || !decoded.payload || typeof decoded.payload === 'string') {
      throw new ExternalAuthError('Malformed OIDC workload JWT', 401);
    }

    const untrustedIss = typeof decoded.payload.iss === 'string' ? decoded.payload.iss.replace(/\/+$/, '') : '';
    const untrustedAud = Array.isArray(decoded.payload.aud)
      ? decoded.payload.aud.map(String)
      : typeof decoded.payload.aud === 'string'
        ? [decoded.payload.aud]
        : [];

    let policy = input.policyId
      ? await prisma.federatedCredentialPolicy.findFirst({
          where: { id: input.policyId, isActive: true, project: { isDeleted: false } },
        })
      : null;

    if (!policy && input.projectId && untrustedIss && untrustedAud.length > 0) {
      const candidates = await prisma.federatedCredentialPolicy.findMany({
        where: {
          projectId: input.projectId,
          issuerUrl: untrustedIss,
          audience: { in: untrustedAud },
          isActive: true,
          project: { isDeleted: false },
        },
      });
      // Prefer candidate whose subjectPattern matches untrusted sub before running cryptographic JWKS verify
      const untrustedSub = typeof decoded.payload.sub === 'string' ? decoded.payload.sub : '';
      policy = candidates.find(c => matchGlob(c.subjectPattern, untrustedSub)) || candidates[0] || null;
    }

    if (!policy) {
      throw new ExternalAuthError('No active federated credential policy matched this token', 401, 'FEDERATED_POLICY_NOT_FOUND');
    }

    if (policy.allowedIps.length > 0 && !isIpAllowed(input.ipAddress || '', policy.allowedIps)) {
      await safeLogAuditEvent({
        tenantId: policy.tenantId,
        projectId: policy.projectId,
        actorId: `federated:${policy.id}`,
        actorType: 'MACHINE',
        action: 'FEDERATED_TOKEN_DENIED',
        resourceType: 'FEDERATED_CREDENTIAL_POLICY',
        resourceId: policy.id,
        ipAddress: input.ipAddress,
        metadata: { reason: 'ip_not_allowed', policyName: policy.name },
      });
      throw new ExternalAuthError('Caller IP is not authorized for this federated credential policy', 403);
    }

    const allowInternal = systemSettingsService.getBoolean('FEDERATION_ALLOW_INTERNAL_JWKS');

    let jwksUri = policy.jwksUri;
    if (!jwksUri) {
      const discovery = await safeFetchJson<{ jwks_uri?: string }>(
        `${policy.issuerUrl.replace(/\/+$/, '')}/.well-known/openid-configuration`,
        { allowInternal },
      );
      if (!discovery?.jwks_uri) {
        throw new ExternalAuthError('Workload OIDC discovery did not return a jwks_uri', 502);
      }
      jwksUri = discovery.jwks_uri;
    }

    let verified: jwt.JwtPayload;
    try {
      verified = await verifyExternalOidcJwt({
        token: input.token,
        jwksUri,
        issuer: policy.issuerUrl,
        audience: policy.audience,
        allowInternal,
      });
    } catch (err) {
      await safeLogAuditEvent({
        tenantId: policy.tenantId,
        projectId: policy.projectId,
        actorId: `federated:${policy.id}`,
        actorType: 'MACHINE',
        action: 'FEDERATED_TOKEN_DENIED',
        resourceType: 'FEDERATED_CREDENTIAL_POLICY',
        resourceId: policy.id,
        ipAddress: input.ipAddress,
        metadata: {
          reason: err instanceof Error ? err.message : 'jwt_verification_failed',
          policyName: policy.name,
        },
      });
      throw err;
    }

    const verifiedSub = typeof verified.sub === 'string' ? verified.sub : '';
    if (!verifiedSub || !matchGlob(policy.subjectPattern, verifiedSub)) {
      await safeLogAuditEvent({
        tenantId: policy.tenantId,
        projectId: policy.projectId,
        actorId: `federated:${policy.id}`,
        actorType: 'MACHINE',
        action: 'FEDERATED_TOKEN_DENIED',
        resourceType: 'FEDERATED_CREDENTIAL_POLICY',
        resourceId: policy.id,
        ipAddress: input.ipAddress,
        metadata: { reason: 'subject_pattern_mismatch', sub: verifiedSub, expected: policy.subjectPattern },
      });
      throw new ExternalAuthError(
        `Token subject "${verifiedSub || 'missing'}" does not match policy pattern "${policy.subjectPattern}"`,
        403,
      );
    }

    const conditions = (policy.claimConditions as Record<string, string> | null) || {};
    for (const [claimPath, expectedPattern] of Object.entries(conditions)) {
      const actual = readClaimPath(verified as Record<string, unknown>, claimPath);
      if (actual === undefined || !matchGlob(expectedPattern, actual)) {
        await safeLogAuditEvent({
          tenantId: policy.tenantId,
          projectId: policy.projectId,
          actorId: `federated:${policy.id}`,
          actorType: 'MACHINE',
          action: 'FEDERATED_TOKEN_DENIED',
          resourceType: 'FEDERATED_CREDENTIAL_POLICY',
          resourceId: policy.id,
          ipAddress: input.ipAddress,
          metadata: { reason: 'claim_condition_mismatch', claimPath, actual: actual ?? null, expected: expectedPattern },
        });
        throw new ExternalAuthError(`Workload claim "${claimPath}" failed policy verification`, 403);
      }
    }

    const globalMaxSeconds = parseTtlSeconds(systemSettingsService.get('FEDERATION_MAX_TOKEN_TTL'), 3600);
    const policyMaxSeconds = parseTtlSeconds(policy.maxTokenTtl, 900);
    const maxAllowed = Math.min(globalMaxSeconds, policyMaxSeconds);
    const ttlSeconds =
      typeof input.requestedTtlSeconds === 'number' && input.requestedTtlSeconds >= 60
        ? Math.min(Math.floor(input.requestedTtlSeconds), maxAllowed)
        : maxAllowed;

    const { token: accessToken, jti } = signToken(
      'machine',
      {
        sub: policy.id,
        tenantId: policy.tenantId,
        federatedPolicyId: policy.id,
      },
      ttlSeconds,
    );

    await prisma.federatedCredentialPolicy.update({
      where: { id: policy.id },
      data: { lastExchangedAt: new Date(), exchangeCount: { increment: 1 } },
    });

    await safeLogAuditEvent({
      tenantId: policy.tenantId,
      projectId: policy.projectId,
      actorId: `federated:${policy.id}`,
      actorType: 'MACHINE',
      action: 'FEDERATED_TOKEN_EXCHANGE',
      resourceType: 'FEDERATED_CREDENTIAL_POLICY',
      resourceId: policy.id,
      ipAddress: input.ipAddress,
      metadata: {
        policyName: policy.name,
        subject: verifiedSub,
        scopes: policy.scopes,
        ttlSeconds,
        jti,
      },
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
      subject: verifiedSub,
    };
  }
}

export const federationService = new FederationService();
