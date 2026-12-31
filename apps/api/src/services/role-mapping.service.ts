import { Role, ProjectRole } from '@prisma/client';
import prisma from '../lib/prisma';
import { safeLogAuditEvent } from './audit.service';

export type MappingSourceType = 'ANY' | 'OIDC' | 'LDAP' | 'SCIM';
export type MappingMatchType = 'EXACT' | 'PREFIX' | 'CONTAINS' | 'REGEX';

const ROLE_RANK: Record<Role, number> = {
  USER: 1,
  AUDITOR: 2,
  ADMIN: 3,
  OWNER: 4,
  SERVICE: 0,
};

const PROJECT_ROLE_RANK: Record<ProjectRole, number> = {
  VIEWER: 1,
  EDITOR: 2,
  ADMIN: 3,
};

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** Reject nested quantifiers / catastrophic backtracking patterns before building a RegExp. */
export function validateSafeRegexPattern(pattern: string): { ok: true } | { ok: false; error: string } {
  if (!pattern || pattern.length > 120) {
    return { ok: false, error: 'Regex pattern must be 1 to 120 characters' };
  }
  if (/(\+|\*|\{[^}]*\})\s*(\+|\*|\?|\{)/.test(pattern) || /\([^)]*(\+|\*)[^)]*\)\s*(\+|\*|\{)/.test(pattern)) {
    return { ok: false, error: 'Regex contains nested quantifiers that could cause ReDoS' };
  }
  try {
    new RegExp(pattern, 'i');
    return { ok: true };
  } catch {
    return { ok: false, error: 'Invalid regular expression syntax' };
  }
}

export function extractClaimValues(
  claims: Record<string, unknown>,
  claimPath: string,
  groups: string[],
): string[] {
  const path = claimPath.trim();
  if (!path) return groups;

  if (path === 'groups' || path === 'memberOf') {
    const raw = claims[path];
    const fromClaim = Array.isArray(raw)
      ? raw.map(v => String(v))
      : typeof raw === 'string'
        ? raw.split(/[,\s]+/).filter(Boolean)
        : [];
    return Array.from(new Set([...groups, ...fromClaim]));
  }

  let cursor: unknown = claims;
  for (const part of path.split('.')) {
    if (!part || FORBIDDEN_KEYS.has(part) || !cursor || typeof cursor !== 'object') {
      cursor = undefined;
      break;
    }
    if (!Object.prototype.hasOwnProperty.call(cursor, part)) {
      cursor = undefined;
      break;
    }
    cursor = (cursor as Record<string, unknown>)[part];
  }

  if (Array.isArray(cursor)) return cursor.map(v => String(v));
  if (typeof cursor === 'string' || typeof cursor === 'number' || typeof cursor === 'boolean') {
    return [String(cursor)];
  }
  return [];
}

function matchesValue(candidate: string, pattern: string, matchType: string): boolean {
  const cand = candidate.trim();
  const pat = pattern.trim();
  if (!cand || !pat) return false;

  switch (matchType) {
    case 'PREFIX':
      return cand.toLowerCase().startsWith(pat.toLowerCase());
    case 'CONTAINS':
      return cand.toLowerCase().includes(pat.toLowerCase());
    case 'REGEX': {
      const check = validateSafeRegexPattern(pat);
      if (!check.ok) return false;
      return new RegExp(pat, 'i').test(cand);
    }
    case 'EXACT':
    default:
      return cand.toLowerCase() === pat.toLowerCase();
  }
}

export interface MappingSimulationResult {
  matchedRules: Array<{
    id: string;
    claimName: string;
    matchType: string;
    claimValue: string;
    targetRole: Role;
    targetCustomRoleId: string | null;
    targetProjectId: string | null;
    targetProjectRole: ProjectRole | null;
  }>;
  resolvedOrgRole: Role;
  resolvedCustomRoleId: string | null;
  resolvedProjects: Array<{ projectId: string; role: ProjectRole }>;
}

export class RoleMappingService {
  async listRules(tenantId: string) {
    return prisma.roleMappingRule.findMany({
      where: { tenantId },
      orderBy: [{ priority: 'asc' }, { createdAt: 'asc' }],
      include: {
        targetCustomRole: { select: { id: true, name: true, baseRole: true, color: true } },
        targetProject: { select: { id: true, name: true, slug: true } },
      },
    });
  }

  async createRule(
    tenantId: string,
    actorId: string,
    input: {
      sourceType: MappingSourceType;
      claimName: string;
      matchType: MappingMatchType;
      claimValue: string;
      targetRole: Role;
      targetCustomRoleId?: string | null;
      targetProjectId?: string | null;
      targetProjectRole?: ProjectRole | null;
      priority?: number;
      isActive?: boolean;
      description?: string | null;
    },
  ) {
    if (input.matchType === 'REGEX') {
      const check = validateSafeRegexPattern(input.claimValue);
      if (!check.ok) throw new Error(check.error);
    }
    if (input.targetCustomRoleId) {
      const cr = await prisma.customRole.findFirst({
        where: { id: input.targetCustomRoleId, tenantId },
        select: { id: true },
      });
      if (!cr) throw new Error('Target custom role not found in this organization');
    }
    if (input.targetProjectId) {
      const proj = await prisma.project.findFirst({
        where: { id: input.targetProjectId, tenantId, isDeleted: false },
        select: { id: true },
      });
      if (!proj) throw new Error('Target project not found in this organization');
    }

    const rule = await prisma.roleMappingRule.create({
      data: {
        tenantId,
        sourceType: input.sourceType,
        claimName: input.claimName.trim(),
        matchType: input.matchType,
        claimValue: input.claimValue.trim(),
        targetRole: input.targetRole,
        targetCustomRoleId: input.targetCustomRoleId || null,
        targetProjectId: input.targetProjectId || null,
        targetProjectRole: input.targetProjectId ? input.targetProjectRole || 'VIEWER' : null,
        priority: input.priority ?? 100,
        isActive: input.isActive ?? true,
        description: input.description?.trim() || null,
      },
      include: {
        targetCustomRole: { select: { id: true, name: true, baseRole: true, color: true } },
        targetProject: { select: { id: true, name: true, slug: true } },
      },
    });

    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'ROLE_MAPPING_CREATE',
      resourceType: 'ROLE_MAPPING',
      resourceId: rule.id,
      metadata: {
        sourceType: rule.sourceType,
        claimName: rule.claimName,
        matchType: rule.matchType,
        claimValue: rule.claimValue,
        targetRole: rule.targetRole,
        targetCustomRoleId: rule.targetCustomRoleId,
        targetProjectId: rule.targetProjectId,
      },
    });

    return rule;
  }

  async deleteRule(tenantId: string, ruleId: string, actorId: string): Promise<void> {
    const existing = await prisma.roleMappingRule.findFirst({ where: { id: ruleId, tenantId } });
    if (!existing) throw new Error('Role mapping rule not found');
    await prisma.roleMappingRule.delete({ where: { id: existing.id } });
    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'ROLE_MAPPING_DELETE',
      resourceType: 'ROLE_MAPPING',
      resourceId: existing.id,
      metadata: { claimName: existing.claimName, claimValue: existing.claimValue, targetRole: existing.targetRole },
    });
  }

  async updateRule(
    tenantId: string,
    ruleId: string,
    actorId: string,
    patch: Partial<{
      sourceType: MappingSourceType;
      claimName: string;
      matchType: MappingMatchType;
      claimValue: string;
      targetRole: Role;
      targetCustomRoleId: string | null;
      targetProjectId: string | null;
      targetProjectRole: ProjectRole | null;
      priority: number;
      isActive: boolean;
      description: string | null;
    }>,
  ) {
    const existing = await prisma.roleMappingRule.findFirst({ where: { id: ruleId, tenantId } });
    if (!existing) throw new Error('Role mapping rule not found');

    const nextMatchType = patch.matchType ?? existing.matchType;
    const nextClaimValue = patch.claimValue ?? existing.claimValue;
    if (nextMatchType === 'REGEX') {
      const check = validateSafeRegexPattern(nextClaimValue);
      if (!check.ok) throw new Error(check.error);
    }
    if (patch.targetCustomRoleId) {
      const cr = await prisma.customRole.findFirst({
        where: { id: patch.targetCustomRoleId, tenantId },
        select: { id: true },
      });
      if (!cr) throw new Error('Target custom role not found in this organization');
    }
    if (patch.targetProjectId) {
      const proj = await prisma.project.findFirst({
        where: { id: patch.targetProjectId, tenantId, isDeleted: false },
        select: { id: true },
      });
      if (!proj) throw new Error('Target project not found in this organization');
    }

    const updated = await prisma.roleMappingRule.update({
      where: { id: existing.id },
      data: {
        ...(patch.sourceType !== undefined ? { sourceType: patch.sourceType } : {}),
        ...(patch.claimName !== undefined ? { claimName: patch.claimName.trim() } : {}),
        ...(patch.matchType !== undefined ? { matchType: patch.matchType } : {}),
        ...(patch.claimValue !== undefined ? { claimValue: patch.claimValue.trim() } : {}),
        ...(patch.targetRole !== undefined ? { targetRole: patch.targetRole } : {}),
        ...(patch.targetCustomRoleId !== undefined ? { targetCustomRoleId: patch.targetCustomRoleId } : {}),
        ...(patch.targetProjectId !== undefined ? { targetProjectId: patch.targetProjectId } : {}),
        ...(patch.targetProjectRole !== undefined ? { targetProjectRole: patch.targetProjectRole } : {}),
        ...(patch.priority !== undefined ? { priority: patch.priority } : {}),
        ...(patch.isActive !== undefined ? { isActive: patch.isActive } : {}),
        ...(patch.description !== undefined ? { description: patch.description?.trim() || null } : {}),
      },
      include: {
        targetCustomRole: { select: { id: true, name: true, baseRole: true, color: true } },
        targetProject: { select: { id: true, name: true, slug: true } },
      },
    });

    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'ROLE_MAPPING_UPDATE',
      resourceType: 'ROLE_MAPPING',
      resourceId: updated.id,
      metadata: { targetRole: updated.targetRole, claimValue: updated.claimValue, isActive: updated.isActive },
    });

    return updated;
  }

  async simulate(
    tenantId: string,
    sourceType: MappingSourceType,
    claims: Record<string, unknown>,
    groups: string[],
  ): Promise<MappingSimulationResult> {
    const rules = await prisma.roleMappingRule.findMany({
      where: {
        tenantId,
        isActive: true,
        OR: [{ sourceType: 'ANY' }, { sourceType }],
      },
      orderBy: [{ priority: 'asc' }, { createdAt: 'asc' }],
    });

    const matchedRules: MappingSimulationResult['matchedRules'] = [];
    let resolvedOrgRole: Role = 'USER';
    let resolvedCustomRoleId: string | null = null;
    const projectMap = new Map<string, ProjectRole>();

    for (const rule of rules) {
      const candidates = extractClaimValues(claims, rule.claimName, groups);
      if (!candidates.some(c => matchesValue(c, rule.claimValue, rule.matchType))) continue;

      matchedRules.push({
        id: rule.id,
        claimName: rule.claimName,
        matchType: rule.matchType,
        claimValue: rule.claimValue,
        targetRole: rule.targetRole,
        targetCustomRoleId: rule.targetCustomRoleId,
        targetProjectId: rule.targetProjectId,
        targetProjectRole: rule.targetProjectRole,
      });

      if (ROLE_RANK[rule.targetRole] > ROLE_RANK[resolvedOrgRole]) {
        resolvedOrgRole = rule.targetRole;
        resolvedCustomRoleId = rule.targetCustomRoleId || null;
      } else if (!resolvedCustomRoleId && rule.targetCustomRoleId && ROLE_RANK[rule.targetRole] === ROLE_RANK[resolvedOrgRole]) {
        resolvedCustomRoleId = rule.targetCustomRoleId;
      }

      if (rule.targetProjectId && rule.targetProjectRole) {
        const cur = projectMap.get(rule.targetProjectId);
        if (!cur || PROJECT_ROLE_RANK[rule.targetProjectRole] > PROJECT_ROLE_RANK[cur]) {
          projectMap.set(rule.targetProjectId, rule.targetProjectRole);
        }
      }
    }

    return {
      matchedRules,
      resolvedOrgRole,
      resolvedCustomRoleId,
      resolvedProjects: Array.from(projectMap.entries()).map(([projectId, role]) => ({ projectId, role })),
    };
  }

  /**
   * Apply tenant RoleMappingRules across all organizations configuring rules (or target tenantIds).
   * Ensures a provisioned external user always lands in at least one valid tenant membership.
   */
  async applyMappingsForUser(
    userId: string,
    sourceType: Exclude<MappingSourceType, 'ANY'>,
    claims: Record<string, unknown>,
    groups: string[],
  ): Promise<{ appliedTenants: string[] }> {
    const ruleTenants = await prisma.roleMappingRule.findMany({
      where: { isActive: true, OR: [{ sourceType: 'ANY' }, { sourceType }] },
      select: { tenantId: true },
      distinct: ['tenantId'],
    });
    const existingMemberships = await prisma.userTenant.findMany({
      where: { userId },
      select: { tenantId: true, role: true },
    });

    const candidateTenantIds = new Set<string>([
      ...ruleTenants.map(r => r.tenantId),
      ...existingMemberships.map(m => m.tenantId),
    ]);

    // If the installation has no rules and user has no org yet, bind to the default/primary org cleanly
    if (candidateTenantIds.size === 0) {
      const firstOrg = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' }, select: { id: true } });
      if (firstOrg) candidateTenantIds.add(firstOrg.id);
    }

    const appliedTenants: string[] = [];
    for (const tenantId of candidateTenantIds) {
      const sim = await this.simulate(tenantId, sourceType, claims, groups);
      const existing = existingMemberships.find(m => m.tenantId === tenantId);

      if (sim.matchedRules.length === 0 && !existing) {
        // Attach to default org only when user has zero memberships anywhere
        if (existingMemberships.length === 0 && appliedTenants.length === 0) {
          await prisma.userTenant.upsert({
            where: { userId_tenantId: { userId, tenantId } },
            create: { userId, tenantId, role: 'USER', customRoleId: null },
            update: {},
          });
          appliedTenants.push(tenantId);
        }
        continue;
      }

      if (sim.matchedRules.length > 0) {
        const effectiveRole =
          existing?.role === 'OWNER' && sim.resolvedOrgRole !== 'OWNER' ? 'OWNER' : sim.resolvedOrgRole;
        await prisma.userTenant.upsert({
          where: { userId_tenantId: { userId, tenantId } },
          create: {
            userId,
            tenantId,
            role: effectiveRole,
            customRoleId: sim.resolvedCustomRoleId,
          },
          update: {
            role: effectiveRole,
            customRoleId: sim.resolvedCustomRoleId,
          },
        });
        for (const pm of sim.resolvedProjects) {
          await prisma.projectMember.upsert({
            where: { userId_projectId: { userId, projectId: pm.projectId } },
            create: { userId, projectId: pm.projectId, role: pm.role },
            update: { role: pm.role },
          });
        }
        appliedTenants.push(tenantId);
        await safeLogAuditEvent({
          tenantId,
          actorId: userId,
          actorType: 'SYSTEM',
          action: 'ROLE_MAPPING_APPLIED',
          resourceType: 'USER',
          resourceId: userId,
          metadata: {
            sourceType,
            matchedRuleCount: sim.matchedRules.length,
            resolvedOrgRole: sim.resolvedOrgRole,
            resolvedCustomRoleId: sim.resolvedCustomRoleId,
            resolvedProjects: sim.resolvedProjects,
          },
        });
      }
    }

    return { appliedTenants };
  }
}

export const roleMappingService = new RoleMappingService();
