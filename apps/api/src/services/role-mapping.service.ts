/**
 * Role mapping: which organization and project roles people get because of what their identity
 * provider or directory says about them.
 *
 * - Rules belong to one organization. They never see or change anything in another one.
 * - A role given by hand is only ever raised by a rule. A role that came from a rule follows the
 *   directory: it changes with the groups and ends with them.
 * - Signing in makes somebody a member only in organizations this installation has chosen for it
 *   (SSO_AUTO_JOIN_ORGANIZATIONS). Everybody can create an organization and write rules in it.
 */

import vm from 'vm';
import { Prisma, ProjectRole, Role } from '@prisma/client';
import type { AuthContext } from '../middlewares/auth';
import prisma from '../lib/prisma';
import { RequestError } from '../utils/client-error';
import { logger } from '../utils/logger';
import {
  addTemporaryRole,
  assertCanGrantProjectRole,
  ProjectMembership,
  PROJECT_MEMBERSHIP_FIELDS,
} from '../utils/project-access';
import { canGrantAccess, loadMemberAuthority, OrgAuthority, PolicyDecision, resolveRoleGrant } from './access-policy';
import { safeLogAuditEvent } from './audit.service';
import { isLastOwner, withOwnerLock } from './membership.service';
import { getEffectiveRoleRank } from './session-manager.service';
import { systemSettingsService } from './system-settings.service';

export type MappingSourceType = 'ANY' | 'OIDC' | 'LDAP' | 'SCIM';
export type MappingMatchType = 'EXACT' | 'PREFIX' | 'CONTAINS' | 'REGEX';
export type DirectorySource = Exclude<MappingSourceType, 'ANY'>;

export interface RoleMappingInput {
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
}

const PROJECT_ROLE_RANK: Record<ProjectRole, number> = { VIEWER: 1, EDITOR: 2, ADMIN: 3 };
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

// ─── Patterns ────────────────────────────────────────────────────────────────

const MAX_PATTERN_LENGTH = 120;
const MAX_PATTERN_VALUE_LENGTH = 256;
const MAX_REPEATS = 3;
const MAX_ALTERNATIVES = 6;
const PATTERN_TIMEOUT_MS = 50;
const PATTERN_BUDGET_MS = 500;
const MAX_CLAIM_VALUES = 1_000;
const MAX_RULES = 200;

/**
 * Only patterns whose cost stays small whatever they are compared with. Anything that repeats a
 * group, or looks back at what was found, can take practically forever on the right input.
 */
export function validateSafeRegexPattern(pattern: string): { ok: true } | { ok: false; error: string } {
  if (!pattern || pattern.length > MAX_PATTERN_LENGTH) {
    return { ok: false, error: `Regex pattern must be 1 to ${MAX_PATTERN_LENGTH} characters` };
  }
  try {
    new RegExp(pattern, 'i');
  } catch {
    return { ok: false, error: 'Invalid regular expression syntax' };
  }
  if (/\\[1-9k]/.test(pattern.replace(/\\\\/g, ''))) {
    return { ok: false, error: 'Regex must not refer back to a group (such as \\1)' };
  }
  // What remains are the operators: escaped characters and character classes count as one character
  const structure = pattern.replace(/\\[\s\S]/g, 'x').replace(/\[[^\]]*\]/g, 'x');
  if (/\(\?(?!:)/.test(structure)) {
    return { ok: false, error: 'Regex must not use look-ahead, look-behind or named groups' };
  }
  if (/\)[*+{]/.test(structure)) {
    return { ok: false, error: 'Regex contains nested quantifiers that could cause ReDoS: a group must not be repeated' };
  }
  const count = (expression: RegExp): number => (structure.match(expression) ?? []).length;
  if (count(/[*+{]/g) > MAX_REPEATS) {
    return { ok: false, error: `Regex must not repeat more than ${MAX_REPEATS} parts (*, + or {n,m})` };
  }
  // Every optional part and every group with alternatives can double the ways to match
  const alternatives = count(/\?/g) - count(/\(\?:/g) + (structure.includes('|') ? count(/\(/g) : 0);
  if (alternatives > MAX_ALTERNATIVES) {
    return { ok: false, error: `Regex must not have more than ${MAX_ALTERNATIVES} optional parts or groups with alternatives` };
  }
  return { ok: true };
}

const patternSandbox = vm.createContext(Object.create(null) as vm.Context);
const patternScript = new vm.Script(
  '(() => { const expression = new RegExp(pattern, "i"); return values.some(value => expression.test(value)); })()',
);

/** The time limit is the second line of defense behind the check above, also for rules stored earlier. */
function matchesPattern(pattern: string, candidates: string[], budget: { ms: number }): boolean {
  const values = candidates.filter(value => value.length <= MAX_PATTERN_VALUE_LENGTH);
  if (values.length === 0 || budget.ms <= 0 || !validateSafeRegexPattern(pattern).ok) return false;
  const started = performance.now();
  try {
    Object.assign(patternSandbox, { pattern, values });
    return patternScript.runInContext(patternSandbox, { timeout: PATTERN_TIMEOUT_MS }) === true;
  } catch {
    logger.warn('[RoleMapping] A pattern took too long and counts as not matching', { pattern });
    return false;
  } finally {
    budget.ms -= performance.now() - started;
  }
}

// ─── Evaluation ──────────────────────────────────────────────────────────────

const isScalar = (value: unknown): value is string | number | boolean =>
  typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean';

/**
 * The values of a claim. A list has several, anything else exactly one: a text is never taken apart,
 * or a group called "guests, admins" would count as the group "admins".
 */
export function extractClaimValues(claims: Record<string, unknown>, claimPath: string, groups: string[]): string[] {
  const path = claimPath.trim();
  if (!path) return groups;

  let found: unknown = claims;
  for (const part of path.split('.')) {
    if (!part || FORBIDDEN_KEYS.has(part) || !found || typeof found !== 'object') return [];
    found = Object.prototype.hasOwnProperty.call(found, part) ? (found as Record<string, unknown>)[part] : undefined;
  }
  const values = (Array.isArray(found) ? found.slice(0, MAX_CLAIM_VALUES) : [found]).filter(isScalar).map(String);
  return path === 'groups' || path === 'memberOf' ? Array.from(new Set([...groups, ...values])) : values;
}

function matchesRule(
  rule: { matchType: string; claimValue: string },
  candidates: string[],
  budget: { ms: number },
): boolean {
  const expected = rule.claimValue.trim();
  if (!expected) return false;
  if (rule.matchType === 'REGEX') return matchesPattern(expected, candidates, budget);
  const wanted = expected.toLowerCase();
  return candidates.some(candidate => {
    const value = candidate.trim().toLowerCase();
    if (rule.matchType === 'PREFIX') return value.startsWith(wanted);
    if (rule.matchType === 'CONTAINS') return value.includes(wanted);
    return value === wanted;
  });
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

/** What a directory said about somebody. */
interface Evidence {
  source: MappingSourceType;
  claims: Record<string, unknown>;
  groups: string[];
}

async function evaluateRules(tenantId: string, evidence: Evidence[]): Promise<MappingSimulationResult> {
  const rules = await prisma.roleMappingRule.findMany({
    where: { tenantId, isActive: true, sourceType: { in: ['ANY', ...evidence.map(({ source }) => source)] } },
    orderBy: [{ priority: 'asc' }, { createdAt: 'asc' }],
    include: {
      targetCustomRole: { select: { baseRole: true } },
      targetProject: { select: { isDeleted: true } },
    },
  });
  const budget = { ms: PATTERN_BUDGET_MS };
  const matched = rules.filter(rule =>
    evidence.some(
      ({ source, claims, groups }) =>
        (rule.sourceType === 'ANY' || rule.sourceType === source) &&
        matchesRule(rule, extractClaimValues(claims, rule.claimName, groups), budget),
    ),
  );

  let orgRole: Role = 'USER';
  let customRoleId: string | null = null;
  const projects = new Map<string, ProjectRole>();
  for (const rule of matched) {
    const role = rule.targetCustomRole?.baseRole ?? rule.targetRole;
    const difference = getEffectiveRoleRank(role) - getEffectiveRoleRank(orgRole);
    if (difference > 0) {
      orgRole = role;
      customRoleId = rule.targetCustomRoleId;
    } else if (difference === 0) {
      customRoleId ??= rule.targetCustomRoleId;
    }
    if (rule.targetProjectId && rule.targetProjectRole && !rule.targetProject?.isDeleted) {
      const current = projects.get(rule.targetProjectId);
      if (!current || PROJECT_ROLE_RANK[rule.targetProjectRole] > PROJECT_ROLE_RANK[current]) {
        projects.set(rule.targetProjectId, rule.targetProjectRole);
      }
    }
  }

  return {
    matchedRules: matched.map(rule => ({
      id: rule.id,
      claimName: rule.claimName,
      matchType: rule.matchType,
      claimValue: rule.claimValue,
      targetRole: rule.targetRole,
      targetCustomRoleId: rule.targetCustomRoleId,
      targetProjectId: rule.targetProjectId,
      targetProjectRole: rule.targetProjectRole,
    })),
    resolvedOrgRole: orgRole,
    resolvedCustomRoleId: customRoleId,
    resolvedProjects: Array.from(projects, ([projectId, role]) => ({ projectId, role })),
  };
}

// ─── Who may write a rule ────────────────────────────────────────────────────

const refused = (reason: string, status: 400 | 403 | 404 = 403): PolicyDecision => ({ allowed: false, status, reason });

/** A rule gives its roles to everybody it matches, so its author has to be able to give them by hand. */
export async function mayHandOutRoles(
  actor: AuthContext,
  tenantId: string,
  rule: Pick<RoleMappingInput, 'targetRole' | 'targetCustomRoleId' | 'targetProjectId' | 'targetProjectRole'>,
): Promise<PolicyDecision> {
  const grant = await resolveRoleGrant(tenantId, { role: rule.targetRole, customRoleId: rule.targetCustomRoleId });
  if (!grant) return refused('Target custom role not found in this organization', 404);
  const decision = canGrantAccess(await loadMemberAuthority(actor.actorId, tenantId), grant);
  if (!decision.allowed || !rule.targetProjectId) return decision;

  const project = await assertCanGrantProjectRole(actor, rule.targetProjectId, rule.targetProjectRole ?? 'VIEWER');
  if (project.allowed) return decision;
  return project.status === 404
    ? refused('Target project not found in this organization', 404)
    : refused(project.error);
}

const reachesScim = (rule: { sourceType: string; isActive: boolean }): boolean =>
  rule.isActive && (rule.sourceType === 'SCIM' || rule.sourceType === 'ANY');

/**
 * Whoever knows a SCIM token can put anybody into any group. A rule for SCIM groups is therefore a
 * gift to the people who created the tokens, who need to be entitled to its roles as well.
 */
export async function scimTokensAllowRule(tenantId: string, rule: RoleMappingInput): Promise<PolicyDecision> {
  if (!reachesScim({ sourceType: rule.sourceType, isActive: rule.isActive ?? true })) return { allowed: true };
  const tokens = await prisma.scimToken.findMany({
    where: { tenantId, isActive: true, revokedAt: null, OR: [{ expiresAt: null }, { expiresAt: { gt: new Date() } }] },
    select: { name: true, createdByUserId: true },
  });
  for (const token of tokens) {
    const creator: AuthContext = { actorType: 'USER', actorId: token.createdByUserId ?? '', tenantId };
    const decision = await mayHandOutRoles(creator, tenantId, rule);
    if (!decision.allowed) {
      return refused(
        `The SCIM token "${token.name}" was created by somebody who may not give out these roles, and could use this rule to do it. ` +
          'Replace the token with one of your own first, or limit the rule to OIDC or LDAP.',
      );
    }
  }
  return { allowed: true };
}

/** The other direction: a new token can give away the roles of every rule it reaches. */
export async function mayUseScimRules(actor: AuthContext, tenantId: string): Promise<PolicyDecision> {
  const plainMember = await resolveRoleGrant(tenantId, { role: 'USER' });
  const invites = plainMember
    ? canGrantAccess(await loadMemberAuthority(actor.actorId, tenantId), plainMember)
    : refused('You are not a member of this organization');
  if (!invites.allowed) return invites;

  const rules = await prisma.roleMappingRule.findMany({
    where: { tenantId, isActive: true, sourceType: { in: ['ANY', 'SCIM'] }, NOT: { targetProject: { isDeleted: true } } },
  });
  for (const rule of rules) {
    const decision = await mayHandOutRoles(actor, tenantId, rule);
    if (!decision.allowed) {
      return refused(
        `A SCIM token could be used to give away the roles of the mapping rule for "${rule.claimValue}", which you may not give out yourself: ${decision.reason}`,
      );
    }
  }
  return { allowed: true };
}

// ─── Applying the result ─────────────────────────────────────────────────────

/** Whether a rule may replace a role that somebody gave by hand. It must never take anything away. */
function raisesManualRole(current: OrgAuthority, next: OrgAuthority): boolean {
  // The role everybody starts with
  if (current.role === 'USER' && !current.customRoleId) return true;
  if (!current.customRoleId && !next.customRoleId) {
    return getEffectiveRoleRank(next.role) > getEffectiveRoleRank(current.role);
  }
  return (
    next.permissions.length > current.permissions.length &&
    current.permissions.every(permission => next.permissions.includes(permission))
  );
}

/** SCIM knows only its own groups. It cannot judge what a sign-in with other claims has given. */
const mayTakeAway = (source: DirectorySource, givenBy: string): boolean =>
  givenBy !== 'MANUAL' && (source !== 'SCIM' || givenBy === 'SCIM');

type StoredProjectRole = ProjectMembership & { id: string; projectId: string; source: string };

/** The project membership with the mapped role in it, or null when it stays as it is. */
function withMappedRole(
  row: StoredProjectRole | undefined,
  role: ProjectRole,
  source: DirectorySource,
): Prisma.ProjectMemberUncheckedUpdateInput | null {
  const now = new Date();
  const permanent = { role, jitExpiresAt: null, elevatedRole: null, elevatedUntil: null };
  if (!row || (row.jitExpiresAt && row.jitExpiresAt <= now)) return { ...permanent, allowedEnvironments: [], source };

  if (row.jitExpiresAt) {
    // The temporary role goes on top of the permanent one, if it is worth more
    let next: Omit<ProjectMembership, 'allowedEnvironments'> = permanent;
    for (const [temporary, until] of [
      [row.role, row.jitExpiresAt],
      [row.elevatedRole, row.elevatedUntil],
    ] as const) {
      if (temporary && until && until > now) next = addTemporaryRole({ ...next, allowedEnvironments: [] }, temporary, until);
    }
    // One that is limited to some environments would then open all of them, so it has to run out first
    if (next.elevatedRole && row.allowedEnvironments.length > 0) return null;
    return { ...next, allowedEnvironments: [], source };
  }
  if (row.role === role) return null;
  const isHigher = PROJECT_ROLE_RANK[role] > PROJECT_ROLE_RANK[row.role as ProjectRole];
  return isHigher || mayTakeAway(source, row.source) ? { role, source } : null;
}

interface MemberSync {
  tenantId: string;
  userId: string;
  source: DirectorySource;
  resolved: MappingSimulationResult;
  /** Whether a rule that matches makes the person a member. */
  mayJoin: boolean;
  /** Makes them a member even without a matching rule. */
  joinsAnyway?: boolean;
  /** Who or what caused it, for the audit log. */
  actor: { id: string; type: 'SYSTEM' | 'SCIM' };
}

async function syncOrganizationRole(sync: MemberSync): Promise<{ isMember: boolean; change?: { from: string | null; to: string } }> {
  const { tenantId, userId, source, resolved } = sync;
  const hasRule = resolved.matchedRules.length > 0;
  const membership = await prisma.userTenant.findUnique({
    where: { userId_tenantId: { userId, tenantId } },
    select: {
      id: true,
      role: true,
      customRoleId: true,
      grantedPermissions: true,
      revokedPermissions: true,
      roleSource: true,
      suspendedAt: true,
    },
  });
  if (membership?.suspendedAt) return { isMember: false };
  if (!membership && !(hasRule && sync.mayJoin) && !sync.joinsAnyway) return { isMember: false };

  const next = await resolveRoleGrant(tenantId, { role: resolved.resolvedOrgRole, customRoleId: resolved.resolvedCustomRoleId });
  if (!next) return { isMember: membership !== null };
  const data = { role: next.role as Role, customRoleId: next.customRoleId, roleSource: source };
  const label = (authority: OrgAuthority) => authority.customRoleName ?? authority.role;

  if (!membership) {
    // Two sign-ins at the same moment may both get here
    await prisma.userTenant.upsert({
      where: { userId_tenantId: { userId, tenantId } },
      create: { userId, tenantId, ...data },
      update: {},
    });
    return { isMember: true, change: { from: null, to: label(next) } };
  }

  if (membership.role === data.role && membership.customRoleId === data.customRoleId) return { isMember: true };
  const current = await resolveRoleGrant(tenantId, membership);
  const replaces =
    !current || mayTakeAway(source, membership.roleSource) || (hasRule && raisesManualRole(current, next));
  if (!replaces) return { isMember: true };

  const wasReplaced = await withOwnerLock(tenantId, async tx => {
    if (await isLastOwner(tx, tenantId, userId)) return false;
    await tx.userTenant.update({ where: { id: membership.id }, data });
    return true;
  });
  if (!wasReplaced) {
    logger.warn('[RoleMapping] The last owner of an organization keeps the role although no rule gives it', { tenantId, userId });
    return { isMember: true };
  }
  return { isMember: true, change: { from: current ? label(current) : membership.role, to: label(next) } };
}

async function syncProjectRoles({ tenantId, userId, source, resolved }: MemberSync) {
  const rows: StoredProjectRole[] = await prisma.projectMember.findMany({
    where: { userId, project: { tenantId, isDeleted: false } },
    select: { id: true, projectId: true, source: true, ...PROJECT_MEMBERSHIP_FIELDS },
  });
  const changes: Array<{ projectId: string; from: ProjectRole | null; to: ProjectRole | null }> = [];

  for (const { projectId, role } of resolved.resolvedProjects) {
    const row = rows.find(existing => existing.projectId === projectId);
    const data = withMappedRole(row, role, source);
    if (!data) continue;
    if (row) {
      await prisma.projectMember.update({ where: { id: row.id }, data });
    } else {
      await prisma.projectMember.upsert({
        where: { userId_projectId: { userId, projectId } },
        create: { userId, projectId, role, source },
        update: {},
      });
    }
    changes.push({ projectId, from: (row?.role as ProjectRole | undefined) ?? null, to: role });
  }

  for (const row of rows) {
    const isMapped = resolved.resolvedProjects.some(({ projectId }) => projectId === row.projectId);
    if (isMapped || !mayTakeAway(source, row.source)) continue;
    if (row.elevatedRole && row.elevatedUntil && row.elevatedUntil > new Date()) {
      // Somebody approved the temporary role on its own, so it stays until it ends
      await prisma.projectMember.update({
        where: { id: row.id },
        data: {
          role: row.elevatedRole as ProjectRole,
          jitExpiresAt: row.elevatedUntil,
          elevatedRole: null,
          elevatedUntil: null,
          source: 'MANUAL',
        },
      });
    } else {
      await prisma.projectMember.deleteMany({ where: { id: row.id } });
    }
    changes.push({ projectId: row.projectId, from: row.role as ProjectRole, to: null });
  }
  return changes;
}

async function syncMember(sync: MemberSync): Promise<boolean> {
  const { isMember, change } = await syncOrganizationRole(sync);
  if (!isMember) return false;
  const projects = await syncProjectRoles(sync);
  if (change || projects.length > 0) {
    await safeLogAuditEvent({
      tenantId: sync.tenantId,
      actorId: sync.actor.id,
      actorType: sync.actor.type,
      action: 'ROLE_MAPPING_APPLIED',
      resourceType: 'USER',
      resourceId: sync.userId,
      metadata: {
        sourceType: sync.source,
        matchedRuleCount: sync.resolved.matchedRules.length,
        ...(change ? { organizationRole: change } : {}),
        ...(projects.length > 0 ? { projects } : {}),
      },
    });
  }
  return true;
}

// ─── Who joins where ─────────────────────────────────────────────────────────

/** The organization the installation was set up with. */
async function findPrimaryOrganization(): Promise<string | null> {
  const setup = await prisma.platformSetup.findUnique({ where: { id: 1 }, select: { completedByUserId: true } });
  const first = setup?.completedByUserId
    ? await prisma.user.findUnique({ where: { id: setup.completedByUserId }, select: { homeTenantId: true } })
    : null;
  if (first?.homeTenantId) return first.homeTenantId;
  return (await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' }, select: { id: true } }))?.id ?? null;
}

/** The organizations whose rules may add people. The first one also takes in those without any organization. */
async function listJoinable(): Promise<{ all: boolean; ids: string[] }> {
  const chosen = systemSettingsService
    .get('SSO_AUTO_JOIN_ORGANIZATIONS')
    .split(/[\s,;]+/)
    .filter(Boolean);
  if (chosen.length === 0 || chosen.includes('*')) {
    const primary = await findPrimaryOrganization();
    return { all: chosen.includes('*'), ids: primary ? [primary] : [] };
  }
  const found = await prisma.tenant.findMany({
    where: { OR: [{ id: { in: chosen } }, { slug: { in: chosen } }] },
    select: { id: true, slug: true },
  });
  const inOrder = chosen.flatMap(name => found.filter(({ id, slug }) => name === id || name === slug));
  return { all: false, ids: Array.from(new Set(inOrder.map(({ id }) => id))) };
}

/** Whether the rules of an organization make new members out of people who sign in with SSO or LDAP. */
export async function allowsAutoJoin(tenantId: string): Promise<boolean> {
  const { all, ids } = await listJoinable();
  return all || ids.includes(tenantId);
}

const RULE_VIEW = {
  targetCustomRole: { select: { id: true, name: true, baseRole: true, color: true } },
  targetProject: { select: { id: true, name: true, slug: true } },
} satisfies Prisma.RoleMappingRuleInclude;

/** The parts of a rule that decide who gets what, for the audit log. */
const describeRule = (rule: RoleMappingInput) => ({
  sourceType: rule.sourceType,
  claimName: rule.claimName,
  matchType: rule.matchType,
  claimValue: rule.claimValue,
  targetRole: rule.targetRole,
  targetCustomRoleId: rule.targetCustomRoleId ?? null,
  targetProjectId: rule.targetProjectId ?? null,
  targetProjectRole: rule.targetProjectRole ?? null,
  isActive: rule.isActive ?? true,
});

export class RoleMappingService {
  async listRules(tenantId: string) {
    return prisma.roleMappingRule.findMany({
      where: { tenantId },
      orderBy: [{ priority: 'asc' }, { createdAt: 'asc' }],
      include: RULE_VIEW,
    });
  }

  async getRule(tenantId: string, ruleId: string): Promise<(RoleMappingInput & { id: string }) | null> {
    const rule = await prisma.roleMappingRule.findFirst({ where: { id: ruleId, tenantId } });
    return (
      rule && {
        ...rule,
        sourceType: rule.sourceType as MappingSourceType,
        matchType: rule.matchType as MappingMatchType,
      }
    );
  }

  private async prepare(tenantId: string, input: RoleMappingInput) {
    const claimName = input.claimName.trim();
    const claimValue = input.claimValue.trim();
    if (!claimName || !claimValue) throw new RequestError('Claim name and value are required');
    if (input.matchType === 'REGEX') {
      const check = validateSafeRegexPattern(claimValue);
      if (!check.ok) throw new RequestError(check.error);
    }
    const customRole = input.targetCustomRoleId
      ? await prisma.customRole.findFirst({
          where: { id: input.targetCustomRoleId, tenantId },
          select: { id: true, baseRole: true },
        })
      : null;
    if (input.targetCustomRoleId && !customRole) {
      throw new RequestError('Target custom role not found in this organization', 404);
    }
    if (input.targetProjectId) {
      const where = { id: input.targetProjectId, tenantId, isDeleted: false };
      if (!(await prisma.project.findFirst({ where, select: { id: true } }))) {
        throw new RequestError('Target project not found in this organization', 404);
      }
    }
    return {
      sourceType: input.sourceType,
      claimName,
      matchType: input.matchType,
      claimValue,
      // The same as for members: a custom role brings its own base role
      targetRole: customRole?.baseRole ?? input.targetRole,
      targetCustomRoleId: customRole?.id ?? null,
      targetProjectId: input.targetProjectId || null,
      targetProjectRole: input.targetProjectId ? input.targetProjectRole || 'VIEWER' : null,
      priority: input.priority ?? 100,
      isActive: input.isActive ?? true,
      description: input.description?.trim() || null,
    } satisfies Prisma.RoleMappingRuleUncheckedUpdateInput;
  }

  async createRule(tenantId: string, actorId: string, input: RoleMappingInput) {
    if ((await prisma.roleMappingRule.count({ where: { tenantId } })) >= MAX_RULES) {
      throw new RequestError(`An organization can have at most ${MAX_RULES} role mapping rules`, 409);
    }
    const rule = await prisma.roleMappingRule.create({
      data: { tenantId, ...(await this.prepare(tenantId, input)) },
      include: RULE_VIEW,
    });
    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'ROLE_MAPPING_CREATE',
      resourceType: 'ROLE_MAPPING',
      resourceId: rule.id,
      metadata: describeRule(rule as RoleMappingInput),
    });
    return rule;
  }

  async updateRule(tenantId: string, ruleId: string, actorId: string, patch: Partial<RoleMappingInput>) {
    const existing = await this.getRule(tenantId, ruleId);
    if (!existing) throw new RequestError('Role mapping rule not found', 404);
    // A rule from before today's checks must be easy to switch off, so that alone is not checked
    const onlySwitchesOff = patch.isActive === false && Object.keys(patch).length === 1;
    const updated = await prisma.roleMappingRule.update({
      where: { id: existing.id },
      data: onlySwitchesOff ? { isActive: false } : await this.prepare(tenantId, { ...existing, ...patch }),
      include: RULE_VIEW,
    });
    const before = describeRule(existing);
    const after = describeRule(updated as RoleMappingInput);
    const changed = (Object.keys(after) as Array<keyof typeof after>).filter(key => before[key] !== after[key]);
    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'ROLE_MAPPING_UPDATE',
      resourceType: 'ROLE_MAPPING',
      resourceId: updated.id,
      metadata: { ...after, previous: Object.fromEntries(changed.map(key => [key, before[key]])) },
    });
    return updated;
  }

  async deleteRule(tenantId: string, ruleId: string, actorId: string): Promise<void> {
    const existing = await this.getRule(tenantId, ruleId);
    if (!existing) throw new RequestError('Role mapping rule not found', 404);
    await prisma.roleMappingRule.delete({ where: { id: existing.id } });
    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'ROLE_MAPPING_DELETE',
      resourceType: 'ROLE_MAPPING',
      resourceId: existing.id,
      metadata: describeRule(existing),
    });
  }

  async simulate(
    tenantId: string,
    sourceType: MappingSourceType,
    claims: Record<string, unknown>,
    groups: string[],
  ): Promise<MappingSimulationResult> {
    return evaluateRules(tenantId, [{ source: sourceType, claims, groups }]);
  }

  /** After a sign-in through an identity provider or LDAP: brings all organizations of the person up to date. */
  async applyAtSignIn(
    userId: string,
    source: 'OIDC' | 'LDAP',
    claims: Record<string, unknown>,
    groups: string[],
  ): Promise<void> {
    const [memberships, withRules, joinable] = await Promise.all([
      prisma.userTenant.findMany({
        where: { userId },
        select: { tenantId: true, scimGroups: { select: { group: { select: { displayName: true } } } } },
      }),
      prisma.roleMappingRule.findMany({
        where: { isActive: true, sourceType: { in: ['ANY', source] } },
        select: { tenantId: true },
        distinct: ['tenantId'],
      }),
      listJoinable(),
    ]);
    const mayJoin = (tenantId: string) => joinable.all || joinable.ids.includes(tenantId);
    const candidates = new Set([
      ...memberships.map(({ tenantId }) => tenantId),
      ...withRules.map(({ tenantId }) => tenantId).filter(mayJoin),
    ]);
    const actor = { id: userId, type: 'SYSTEM' as const };

    let isMember = memberships.length > 0;
    for (const tenantId of candidates) {
      const scimGroups = memberships
        .find(membership => membership.tenantId === tenantId)
        ?.scimGroups.map(({ group }) => group.displayName);
      const resolved = await evaluateRules(tenantId, [
        { source, claims, groups },
        ...(scimGroups?.length ? [{ source: 'SCIM' as const, claims: {}, groups: scimGroups }] : []),
      ]);
      isMember = (await syncMember({ tenantId, userId, source, resolved, mayJoin: mayJoin(tenantId), actor })) || isMember;
    }

    // Somebody new whom no rule places anywhere starts as a plain member of the first organization
    const [landing] = joinable.ids;
    if (!isMember && landing) {
      const resolved = await evaluateRules(landing, [{ source, claims, groups }]);
      await syncMember({ tenantId: landing, userId, source, resolved, mayJoin: true, joinsAnyway: true, actor });
    }
  }

  /** After a change through SCIM. Only the organization of the token is looked at. */
  async applyForScim(tenantId: string, userId: string, actorId: string): Promise<void> {
    const membership = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId, tenantId } },
      select: {
        scimExternalId: true,
        user: { select: { email: true } },
        scimGroups: { select: { group: { select: { displayName: true } } } },
      },
    });
    if (!membership) return;
    // Only what the directory itself has said. Names and departments can be changed by the person.
    const { email } = membership.user;
    const groups = membership.scimGroups.map(({ group }) => group.displayName);
    const claims = { userName: email, email, externalId: membership.scimExternalId ?? undefined };
    const resolved = await evaluateRules(tenantId, [{ source: 'SCIM', claims, groups }]);
    await syncMember({ tenantId, userId, source: 'SCIM', resolved, mayJoin: false, actor: { id: actorId, type: 'SCIM' } });
  }
}

export const roleMappingService = new RoleMappingService();
