/**
 * Attacks on the provisioning of members (SCIM 2.0) and on the rules that turn groups into roles.
 *
 * The attacker owns an organization, which everybody who can sign in may have. From there, or as a
 * member with some extra permissions, they try to get at the organization of the victim.
 */

import { randomUUID } from 'crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { signInAs } from '../../src/__tests__/helpers/session';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPerson,
  createSecret,
  createWorld,
  newClient,
  PASSWORD,
  Person,
  prisma,
  request,
  useSettings,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;

let victim: World;
let attacker: World;
let restoreSettings: () => Promise<void>;

beforeAll(async () => {
  await resetDatabase();
  restoreSettings = await useSettings({ SCIM_ENABLED: 'true', SCIM_DEPROVISION_MODE: 'DISABLE' });
});

beforeEach(async () => {
  await clearRateLimits();
  [victim, attacker] = [await createWorld(), await createWorld()];
});

afterAll(async () => {
  await restoreSettings();
  await resetDatabase();
  await prisma.$disconnect();
});

/** A directory that is connected with an organization through a SCIM token. */
async function connectDirectory(world: World, creator: Person = world.owner, options: Record<string, unknown> = {}) {
  const created = await request(app)
    .post(`/api/v1/federation/${world.tenant.id}/scim-tokens`)
    .set({ ...bearer(creator.token), ...newClient() })
    .send({ name: 'directory', ...options });
  expect(created.status, JSON.stringify(created.body)).toBe(201);
  const send = (method: 'get' | 'post' | 'put' | 'patch' | 'delete', path: string, body?: unknown) => {
    const call = request(app)[method](`/api/v1/scim/v2${path}`)
      .set({ ...bearer(created.body.token), ...newClient(), 'Content-Type': 'application/scim+json' });
    return body === undefined ? call : call.send(JSON.stringify(body));
  };
  return {
    tokenId: created.body.record.id as string,
    send,
    async addUser(extra: Record<string, unknown> = {}): Promise<{ id: string; email: string }> {
      const email = `person-${randomUUID()}@corp.test`;
      const answer = await send('post', '/Users', { userName: email, active: true, ...extra });
      expect(answer.status, JSON.stringify(answer.body)).toBe(201);
      return { id: answer.body.id, email };
    },
    async addGroup(displayName: string, memberIds: string[]): Promise<string> {
      const answer = await send('post', '/Groups', { displayName, members: memberIds.map(value => ({ value })) });
      expect(answer.status, JSON.stringify(answer.body)).toBe(201);
      return answer.body.id;
    },
    patch: (path: string, ...Operations: unknown[]) =>
      send('patch', path, { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], Operations }),
  };
}

const addRule = (world: World, rule: Record<string, unknown>, author: Person = world.owner) =>
  request(app)
    .post(`/api/v1/federation/${world.tenant.id}/role-mappings`)
    .set({ ...bearer(author.token), ...newClient() })
    .send({ sourceType: 'SCIM', claimName: 'groups', matchType: 'EXACT', claimValue: 'admins', ...rule });

const membershipOf = (world: World, userId: string) =>
  prisma.userTenant.findUnique({ where: { userId_tenantId: { userId, tenantId: world.tenant.id } } });

const projectRoles = async (world: World, userId: string) =>
  (await prisma.projectMember.findMany({ where: { userId, project: { tenantId: world.tenant.id } } })).map(
    ({ projectId, role }) => ({ projectId, role }),
  );

const auditOf = (world: World, action: string) =>
  prisma.auditLog.findMany({ where: { tenantId: world.tenant.id, action }, orderBy: { createdAt: 'asc' } });

/** A member with the role USER and a few permissions of an administrator. */
const createHelper = (world: World, grantedPermissions: string[]) =>
  createPerson(world.tenant.id, 'USER', {
    memberships: { create: { tenantId: world.tenant.id, role: 'USER', grantedPermissions } },
  });

describe('the directory of one organization', () => {
  it('gives nobody a role in another one, whatever its groups are called', async () => {
    const rule = { targetRole: 'ADMIN', targetProjectId: victim.projectA.id, targetProjectRole: 'ADMIN' };
    expect((await addRule(victim, { ...rule, sourceType: 'ANY' })).status).toBe(201);
    expect((await addRule(victim, rule)).status).toBe(201);
    // The attacker is a plain member of the victim's organization, a friend is not even that
    await prisma.userTenant.create({ data: { userId: attacker.owner.id, tenantId: victim.tenant.id, role: 'USER' } });

    const directory = await connectDirectory(attacker);
    const friend = await directory.addUser();
    await directory.addGroup('admins', [attacker.owner.id, friend.id]);

    expect(await membershipOf(victim, attacker.owner.id)).toMatchObject({ role: 'USER', roleSource: 'MANUAL' });
    expect(await projectRoles(victim, attacker.owner.id)).toEqual([]);
    expect(await membershipOf(victim, friend.id)).toBeNull();
    expect(await auditOf(victim, 'ROLE_MAPPING_APPLIED')).toEqual([]);
  });

  it('neither sees nor changes the people and groups of another one', async () => {
    const [own, foreign] = [await connectDirectory(victim), await connectDirectory(attacker)];
    const person = await own.addUser();
    const groupId = await own.addGroup('ops', [person.id]);

    for (const path of [`/Users/${person.id}`, `/Groups/${groupId}`, '/Groups/ops']) {
      expect((await foreign.send('get', path)).status, path).toBe(404);
      expect((await foreign.send('put', path, { displayName: 'taken', userName: person.email })).status, path).toBe(404);
      expect((await foreign.patch(path, { op: 'replace', path: 'active', value: false })).status, path).toBe(404);
      expect((await foreign.send('delete', path)).status, path).toBe(404);
    }
    expect((await foreign.send('get', '/Groups')).body.totalResults).toBe(0);
    // Members of others cannot be put into an own group either
    const mixed = await foreign.send('post', '/Groups', { displayName: 'mine', members: [{ value: person.id }] });
    expect(mixed.body.members).toEqual([]);

    expect((await own.send('get', `/Users/${person.id}`)).body).toMatchObject({ active: true, groups: [{ display: 'ops' }] });
  });

  it('cannot take over an account that somebody else has created for the same address', async () => {
    const directory = await connectDirectory(attacker);
    const taken = await directory.send('post', '/Users', { userName: victim.viewer.email, displayName: 'taken over' });
    expect(taken.status).toBe(409);
    expect(await membershipOf(attacker, victim.viewer.id)).toBeNull();
    expect((await auditOf(attacker, 'SCIM_PREHIJACK_BLOCKED')).map(({ resourceId }) => resourceId)).toEqual([victim.viewer.id]);

    const operator = await createPerson(victim.tenant.id, 'OWNER', { isPlatformAdmin: true });
    expect((await directory.send('post', '/Users', { userName: operator.email })).status).toBe(403);

    // The provider has confirmed whose account this is, so it can join
    await prisma.user.update({ where: { id: victim.viewer.id }, data: { externalProvider: 'OIDC', externalSubject: randomUUID() } });
    expect((await directory.send('post', '/Users', { userName: victim.viewer.email })).status).toBe(201);
    expect(await membershipOf(attacker, victim.viewer.id)).toMatchObject({ role: 'USER' });
  });

  it('does not decide about the profile, the id or the access of a shared person elsewhere', async () => {
    const [home, other] = [await connectDirectory(victim), await connectDirectory(attacker)];
    const person = await home.addUser({ externalId: 'hr-1', displayName: 'Right Name' });
    await prisma.userTenant.create({ data: { userId: person.id, tenantId: attacker.tenant.id, role: 'USER' } });

    const changed = await other.send('put', `/Users/${person.id}`, {
      userName: 'other@evil.test',
      displayName: 'Wrong Name',
      externalId: 'evil-1',
      active: true,
    });
    expect(changed.status).toBe(200);
    expect((await home.send('get', `/Users/${person.id}`)).body).toMatchObject({
      userName: person.email,
      displayName: 'Right Name',
      externalId: 'hr-1',
    });

    expect((await other.send('delete', `/Users/${person.id}`)).status).toBe(204);
    expect((await membershipOf(attacker, person.id))?.suspendedAt).not.toBeNull();
    expect((await membershipOf(victim, person.id))?.suspendedAt).toBeNull();
    expect((await prisma.user.findUniqueOrThrow({ where: { id: person.id } })).scimActive).toBe(true);
  });

  it('cannot bring back somebody whom their own directory has deactivated', async () => {
    const [home, other] = [await connectDirectory(victim), await connectDirectory(attacker)];
    const person = await home.addUser();
    expect((await home.send('delete', `/Users/${person.id}`)).status).toBe(204);
    await prisma.userTenant.create({
      data: { userId: person.id, tenantId: attacker.tenant.id, role: 'USER', suspendedAt: new Date() },
    });

    const activated = await other.patch(`/Users/${person.id}`, { op: 'replace', path: 'active', value: true });
    expect(activated.body.active).toBe(false);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: person.id } })).scimActive).toBe(false);

    const back = await home.patch(`/Users/${person.id}`, { op: 'replace', path: 'active', value: true });
    expect(back.body.active).toBe(true);
    expect(await auditOf(victim, 'SCIM_USER_REACTIVATE')).toHaveLength(1);
  });
});

describe('leaving a group', () => {
  // Microsoft Entra ID, Okta and others each say it in their own way
  const waysToLeave: Array<[string, (groupId: string, userId: string) => { path: string; operation: unknown } | { method: 'put' | 'delete' }]> = [
    ['remove with a list', (id, userId) => ({ path: `/Groups/${id}`, operation: { op: 'Remove', path: 'members', value: [{ value: userId }] } })],
    ['remove with a filter', (id, userId) => ({ path: `/Groups/${id}`, operation: { op: 'remove', path: `members[value eq "${userId}"]` } })],
    ['remove everybody', id => ({ path: `/Groups/${id}`, operation: { op: 'remove', path: 'members' } })],
    ['replace without a path', id => ({ path: `/Groups/${id}`, operation: { op: 'Replace', value: { members: [] } } })],
    ['rename', id => ({ path: `/Groups/${id}`, operation: { op: 'replace', path: 'displayName', value: 'former admins' } })],
    ['complete update', () => ({ method: 'put' })],
    ['deletion', () => ({ method: 'delete' })],
  ];

  it.each(waysToLeave)('takes the roles of the group away again: %s', async (_name, describeWay) => {
    const rule = { targetRole: 'ADMIN', targetProjectId: victim.projectA.id, targetProjectRole: 'EDITOR' };
    expect((await addRule(victim, rule)).status).toBe(201);
    const directory = await connectDirectory(victim);
    const person = await directory.addUser();
    const groupId = await directory.addGroup('admins', [person.id]);
    expect(await membershipOf(victim, person.id)).toMatchObject({ role: 'ADMIN', roleSource: 'SCIM' });
    expect(await projectRoles(victim, person.id)).toEqual([{ projectId: victim.projectA.id, role: 'EDITOR' }]);

    const way = describeWay(groupId, person.id);
    const answer =
      'path' in way
        ? await directory.patch(way.path, way.operation)
        : await directory.send(way.method, `/Groups/${groupId}`, way.method === 'put' ? { displayName: 'admins', members: [] } : undefined);
    expect(answer.status, JSON.stringify(answer.body)).toBeLessThan(300);

    expect(await membershipOf(victim, person.id)).toMatchObject({ role: 'USER' });
    expect(await projectRoles(victim, person.id)).toEqual([]);
    expect((await auditOf(victim, 'ROLE_MAPPING_APPLIED')).at(-1)?.metadata).toMatchObject({
      organizationRole: { from: 'ADMIN', to: 'USER' },
    });
  });

  it('is refused in a form the server does not understand, instead of being ignored', async () => {
    const directory = await connectDirectory(victim);
    const person = await directory.addUser();
    const groupId = await directory.addGroup('admins', [person.id]);
    const answer = await directory.patch(`/Groups/${groupId}`, { op: 'remove', path: `members[display eq "${person.email}"]` });
    expect(answer.status).toBe(400);
    expect(answer.body).toMatchObject({ scimType: 'invalidPath' });
  });

  it('does not touch a role that somebody gave by hand, and never removes the last owner', async () => {
    expect((await addRule(victim, { targetRole: 'AUDITOR' })).status).toBe(201);
    const directory = await connectDirectory(victim);
    const groupId = await directory.addGroup('admins', [victim.admin.id, victim.owner.id]);
    expect(await membershipOf(victim, victim.admin.id)).toMatchObject({ role: 'ADMIN', roleSource: 'MANUAL' });

    // Even when the directory had given the owner their role, somebody has to stay
    await prisma.userTenant.updateMany({ where: { userId: victim.owner.id }, data: { roleSource: 'SCIM' } });
    expect((await directory.send('delete', `/Groups/${groupId}`)).status).toBe(204);
    expect(await membershipOf(victim, victim.admin.id)).toMatchObject({ role: 'ADMIN' });
    expect(await membershipOf(victim, victim.owner.id)).toMatchObject({ role: 'OWNER' });
  });

  it('ends a rule together with its custom role, instead of falling back to the role below it', async () => {
    const role = await request(app)
      .post(`/api/v1/organizations/${victim.tenant.id}/roles`)
      .set(bearer(victim.owner.token))
      .send({ name: 'Reader', baseRole: 'ADMIN', permissions: ['read_secrets'] });
    expect(role.status, JSON.stringify(role.body)).toBe(201);
    const roleId = role.body.role.id;
    const rule = await addRule(victim, { targetRole: 'USER', targetCustomRoleId: roleId });
    expect(rule.status, JSON.stringify(rule.body)).toBe(201);

    await request(app).delete(`/api/v1/organizations/${victim.tenant.id}/roles/${roleId}`).set(bearer(victim.owner.token)).expect(200);
    expect(await prisma.roleMappingRule.findUniqueOrThrow({ where: { id: rule.body.rule.id } })).toMatchObject({ isActive: false });

    const directory = await connectDirectory(victim);
    const person = await directory.addUser();
    await directory.addGroup('admins', [person.id]);
    expect(await membershipOf(victim, person.id)).toMatchObject({ role: 'USER' });
  });
});

describe('role mapping rules', () => {
  it('give nothing their author could not give by hand', async () => {
    const helper = await createHelper(victim, ['manage_roles']);
    const custom = await prisma.customRole.create({
      data: { tenantId: victim.tenant.id, name: 'Strong', slug: 'strong', baseRole: 'USER', permissions: ['read_secrets', 'manage_secrets'] },
    });
    const attempts = [
      { targetRole: 'ADMIN' },
      { targetRole: 'OWNER' },
      { targetRole: 'USER', targetCustomRoleId: custom.id },
      { targetRole: 'USER', targetProjectId: victim.projectA.id, targetProjectRole: 'ADMIN' },
    ];
    for (const rule of attempts) expect((await addRule(victim, rule, helper)).status, JSON.stringify(rule)).toBe(403);
    expect(await prisma.roleMappingRule.count({ where: { tenantId: victim.tenant.id } })).toBe(0);
    const refusals = (await auditOf(victim, 'RBAC_DENIED')).filter(({ actorId }) => actorId === helper.id);
    expect(refusals).toHaveLength(attempts.length);
    expect(refusals[0].metadata).toMatchObject({ attempted: 'role mapping rule', targetRole: 'ADMIN' });

    // An administrator gives the own role, but not the one above
    expect((await addRule(victim, { targetRole: 'ADMIN' }, victim.admin)).status).toBe(201);
    expect((await addRule(victim, { targetRole: 'OWNER' }, victim.admin)).status).toBe(403);
  });

  it('cannot be turned into something else, or removed, by somebody who could not have written them', async () => {
    const rule = (await addRule(victim, { targetRole: 'ADMIN' })).body.rule;
    const helper = await createHelper(victim, ['manage_roles', 'invite_users']);
    const url = `/api/v1/federation/${victim.tenant.id}/role-mappings/${rule.id}`;
    // Everybody would match it
    expect((await request(app).patch(url).set(bearer(helper.token)).send({ claimValue: '@', matchType: 'CONTAINS' })).status).toBe(403);
    expect((await request(app).delete(url).set(bearer(helper.token))).status).toBe(403);

    const own = (await addRule(victim, { targetRole: 'USER' }, helper)).body.rule;
    const raise = await request(app)
      .patch(`/api/v1/federation/${victim.tenant.id}/role-mappings/${own.id}`)
      .set(bearer(helper.token))
      .send({ targetRole: 'ADMIN' });
    expect(raise.status).toBe(403);
    expect(await prisma.roleMappingRule.findUniqueOrThrow({ where: { id: own.id } })).toMatchObject({ targetRole: 'USER' });
  });

  it('are not switched on again by changing something else, and can be switched off although they are outdated', async () => {
    const rule = (await addRule(victim, { targetRole: 'ADMIN', isActive: false })).body.rule;
    const url = `/api/v1/federation/${victim.tenant.id}/role-mappings/${rule.id}`;
    const renamed = await request(app).patch(url).set(bearer(victim.owner.token)).send({ description: 'later' });
    expect(renamed.body.rule).toMatchObject({ description: 'later', isActive: false, targetRole: 'ADMIN' });

    // From before the check of patterns
    const old = await prisma.roleMappingRule.create({
      data: { tenantId: victim.tenant.id, claimName: 'groups', matchType: 'REGEX', claimValue: '^(a+)+$', targetRole: 'ADMIN' },
    });
    const oldUrl = `/api/v1/federation/${victim.tenant.id}/role-mappings/${old.id}`;
    expect((await request(app).patch(oldUrl).set(bearer(victim.owner.token)).send({ priority: 5 })).status).toBe(400);
    const off = await request(app).patch(oldUrl).set(bearer(victim.owner.token)).send({ isActive: false });
    expect(off.body.rule).toMatchObject({ isActive: false });
    expect((await auditOf(victim, 'ROLE_MAPPING_UPDATE')).at(-1)?.metadata).toMatchObject({ previous: { isActive: true } });
  });

  it('are not written in a session that nobody has confirmed for a while', async () => {
    await prisma.userSession.updateMany({
      where: { userId: victim.owner.id },
      data: { reauthenticatedAt: new Date(Date.now() - 24 * 3600_000) },
    });
    const rule = await addRule(victim, { targetRole: 'ADMIN' });
    expect(rule.status).toBe(403);
    expect(rule.body.code).toBe('REAUTH_REQUIRED');
    const token = await request(app)
      .post(`/api/v1/federation/${victim.tenant.id}/scim-tokens`)
      .set(bearer(victim.owner.token))
      .send({ name: 'directory' });
    expect(token.body.code).toBe('REAUTH_REQUIRED');
  });

  it('do not hold up the server with a pattern, and never take a text apart', async () => {
    for (const claimValue of ['^(a+)+$', '(a|aa)+', '(x*)*y', '(a)\\1', '(?=a)a', 'a*a*a*a*b', '(a|b)(a|b)?(a|b)?(a|b)?(a|b)?']) {
      expect((await addRule(victim, { matchType: 'REGEX', claimValue, targetRole: 'ADMIN' })).status, claimValue).toBe(400);
    }
    // One stored earlier counts as not matching, and does so quickly
    await prisma.roleMappingRule.create({
      data: { tenantId: victim.tenant.id, claimName: 'groups', matchType: 'REGEX', claimValue: '^(a+)+$', targetRole: 'ADMIN' },
    });
    await addRule(victim, { targetRole: 'ADMIN', sourceType: 'ANY' });
    const simulate = (body: Record<string, unknown>) =>
      request(app)
        .post(`/api/v1/federation/${victim.tenant.id}/role-mappings/simulate`)
        .set({ ...bearer(victim.owner.token), ...newClient() })
        .send({ sourceType: 'OIDC', ...body });
    const started = Date.now();
    expect((await simulate({ groups: [`${'a'.repeat(60)}!`] })).body.resolvedOrgRole).toBe('USER');
    expect(Date.now() - started).toBeLessThan(5_000);

    expect((await simulate({ groups: ['guests, admins'] })).body.resolvedOrgRole).toBe('USER');
    expect((await simulate({ claims: { groups: 'guests;admins' } })).body.resolvedOrgRole).toBe('USER');
    expect((await simulate({ claims: { groups: ['guests', 'admins'] } })).body.resolvedOrgRole).toBe('ADMIN');
  });
});

describe('a SCIM token', () => {
  it('is only created by somebody who may give out everything it can reach', async () => {
    const create = (person: Person) =>
      request(app).post(`/api/v1/federation/${victim.tenant.id}/scim-tokens`).set({ ...bearer(person.token), ...newClient() }).send({ name: 'x' });
    const helper = await createHelper(victim, ['manage_identities']);
    expect((await create(helper)).status).toBe(403);
    expect(await auditOf(victim, 'RBAC_DENIED')).not.toHaveLength(0);

    expect((await create(victim.admin)).status).toBe(201);
    await prisma.scimToken.deleteMany({ where: { tenantId: victim.tenant.id } });
    expect((await addRule(victim, { targetRole: 'OWNER' })).status).toBe(201);
    const refused = await create(victim.admin);
    expect(refused.status).toBe(403);
    expect(refused.body.error).toContain('mapping rule for "admins"');
  });

  it('gets no stronger through a rule that is written later', async () => {
    await connectDirectory(victim, victim.admin);
    const rule = await addRule(victim, { targetRole: 'OWNER' });
    expect(rule.status).toBe(403);
    expect(rule.body.error).toContain('SCIM token "directory"');
    // Groups of the identity provider are not in the hands of whoever has the token
    expect((await addRule(victim, { targetRole: 'OWNER', sourceType: 'OIDC' })).status).toBe(201);
  });

  it('of an administrator does not remove an owner, and none removes the last one or a platform administrator', async () => {
    const byAdmin = await connectDirectory(victim, victim.admin);
    const byOwner = await connectDirectory(victim);
    const deactivate = { op: 'replace', path: 'active', value: false };

    expect((await byAdmin.patch(`/Users/${victim.owner.id}`, deactivate)).status).toBe(403);
    expect((await byAdmin.send('delete', `/Users/${victim.owner.id}`)).status).toBe(403);
    expect((await byOwner.patch(`/Users/${victim.owner.id}`, deactivate)).status).toBe(403);
    const operator = await createPerson(victim.tenant.id, 'USER', { isPlatformAdmin: true });
    expect((await byOwner.patch(`/Users/${operator.id}`, deactivate)).status).toBe(403);

    expect(await prisma.userTenant.count({ where: { tenantId: victim.tenant.id, suspendedAt: { not: null } } })).toBe(0);
    expect((await auditOf(victim, 'SCIM_USER_DEPROVISION_REFUSED')).map(({ actorId }) => actorId)).toEqual([
      `scim:${byAdmin.tokenId}`,
      `scim:${byAdmin.tokenId}`,
      `scim:${byOwner.tokenId}`,
      `scim:${byOwner.tokenId}`,
    ]);

    const second = await createPerson(victim.tenant.id, 'OWNER');
    expect((await byAdmin.patch(`/Users/${second.id}`, deactivate)).status).toBe(403);
    expect((await byOwner.patch(`/Users/${second.id}`, deactivate)).status).toBe(200);
  });

  it('leaves a trace when it is used after its end or from somewhere else', async () => {
    const [revoked, expired, elsewhere] = [
      await connectDirectory(victim),
      await connectDirectory(victim),
      await connectDirectory(victim, victim.owner, { allowedIps: ['203.0.113.7'] }),
    ];
    await request(app)
      .delete(`/api/v1/federation/${victim.tenant.id}/scim-tokens/${revoked.tokenId}`)
      .set(bearer(victim.owner.token))
      .expect(200);
    await prisma.scimToken.update({ where: { id: expired.tokenId }, data: { expiresAt: new Date(Date.now() - 1000) } });

    expect((await revoked.send('get', '/Users')).status).toBe(401);
    expect((await expired.send('get', '/Users')).status).toBe(401);
    expect((await elsewhere.send('get', '/Users')).status).toBe(403);
    expect((await auditOf(victim, 'SCIM_TOKEN_REJECTED')).map(({ metadata }) => (metadata as { reason: string }).reason)).toEqual([
      'revoked',
      'expired',
    ]);
    expect(await auditOf(victim, 'SCIM_IP_REJECTED')).toHaveLength(1);
  });

  it('answers searches exactly, without wildcards and without falling over', async () => {
    const directory = await connectDirectory(victim);
    const person = await directory.addUser({ externalId: 'hr-77' });
    const find = async (query: string) => (await directory.send('get', `/Users?${query}`)).body;
    expect(await find(`filter=${encodeURIComponent(`userName eq "${person.email.toUpperCase()}"`)}`)).toMatchObject({ totalResults: 1 });
    expect(await find(`filter=${encodeURIComponent('externalId eq "hr-77"')}`)).toMatchObject({ totalResults: 1 });
    expect(await find(`filter=${encodeURIComponent('userName eq "%"')}`)).toMatchObject({ totalResults: 0 });
    expect(await find('startIndex=abc&count=-5')).toMatchObject({ startIndex: 1, itemsPerPage: 0 });
    expect((await directory.send('get', `/Users?filter=${encodeURIComponent('userName co "a"')}`)).status).toBe(400);

    const groupId = await directory.addGroup('ops', [person.id]);
    expect((await directory.send('get', `/Groups/${groupId}`)).body).toMatchObject({ displayName: 'ops', members: [{ value: person.id }] });
    const light = await directory.send('get', `/Groups?excludedAttributes=members&filter=${encodeURIComponent('displayName eq "ops"')}`);
    expect(light.body.Resources).toHaveLength(1);
    expect(light.body.Resources[0]).not.toHaveProperty('members');
  });
});

describe('somebody the directory has deactivated', () => {
  const futureIso = () => new Date(Date.now() + 3 * 24 * 3600_000).toISOString();

  // Microsoft Entra ID sends the value as a text
  it.each([false, 'False'])('has no access in the organization from this moment on (active: %j)', async value => {
    const secret = await createSecret(victim.tenant.id, victim.projectA.id, 'dev', 'KEY', 'value');
    const person = await createPerson(victim.tenant.id, 'ADMIN');
    await prisma.credentialShare.create({
      data: {
        tenantId: victim.tenant.id,
        projectId: victim.projectA.id,
        secretId: secret.id,
        sharedByUserId: victim.owner.id,
        sharedWithUserId: person.id,
        permission: 'READ',
        expiresAt: new Date(futureIso()),
      },
    });
    await prisma.userTenant.create({ data: { userId: person.id, tenantId: attacker.tenant.id, role: 'USER' } });
    const elsewhere = await signInAs(prisma, person.id, attacker.tenant.id);
    const directory = await connectDirectory(victim);

    const answer = await directory.patch(`/Users/${person.id}`, { op: 'Replace', path: 'active', value });
    expect(answer.body.active).toBe(false);

    expect((await request(app).get(`/api/v1/vault/${victim.projectA.id}/summary`).set(bearer(person.token))).status).toBe(401);
    expect(await prisma.credentialShare.count({ where: { sharedWithUserId: person.id, revokedAt: null } })).toBe(0);
    // The other organization is not affected
    const me = await request(app).get('/api/v1/auth/me').set(bearer(elsewhere));
    expect(me.status).toBe(200);
    expect(JSON.stringify(me.body)).not.toContain(victim.tenant.id);
    const back = await request(app).post('/api/v1/auth/switch-tenant').set(bearer(elsewhere)).send({ tenantId: victim.tenant.id });
    expect(back.status).toBe(403);
    expect((await auditOf(victim, 'SCIM_USER_DEPROVISION')).at(-1)?.metadata).toMatchObject({
      mode: 'DISABLE',
      revokedShares: 1,
      preservedOtherOrgs: true,
    });
  });

  it('cannot sign in with the password, and gets nothing new from others', async () => {
    const directory = await connectDirectory(victim);
    const person = await createPerson(victim.tenant.id, 'USER');
    const secret = await createSecret(victim.tenant.id, victim.projectA.id, 'dev', 'KEY', 'value');
    expect((await directory.send('delete', `/Users/${person.id}`)).status).toBe(204);

    const login = await request(app).post('/api/v1/auth/login').set(newClient()).send({ email: person.email, password: PASSWORD });
    expect(login.status).toBe(403);
    expect(login.body).not.toHaveProperty('accessToken');
    expect((await auditOf(victim, 'LOGIN_BLOCKED_DEPROVISIONED')).map(({ actorId }) => actorId)).toEqual([person.id]);

    const share = await request(app)
      .post(`/api/v1/vault/${victim.projectA.id}/secrets/${secret.id}/shares`)
      .set(bearer(victim.owner.token))
      .send({ email: person.email, permission: 'READ', expiresAt: futureIso() });
    expect(share.status, JSON.stringify(share.body)).toBeGreaterThanOrEqual(400);
    expect(await prisma.credentialShare.count({ where: { sharedWithUserId: person.id } })).toBe(0);
    const recipients = await request(app).get('/api/v1/shares/recipients').set(bearer(victim.owner.token));
    expect(JSON.stringify(recipients.body)).not.toContain(person.email);
  });

  it('comes back with the same access, unless the installation removes members instead', async () => {
    const directory = await connectDirectory(victim);
    const active = (value: boolean) => ({ op: 'replace', path: 'active', value });
    expect((await directory.patch(`/Users/${victim.admin.id}`, active(false))).status).toBe(200);
    // A group change in the meantime gives nothing to somebody without access
    await addRule(victim, { targetRole: 'ADMIN', targetProjectId: victim.projectA.id, targetProjectRole: 'ADMIN' });
    await directory.addGroup('admins', [victim.viewer.id]);
    expect((await directory.patch(`/Users/${victim.admin.id}`, active(true))).body.active).toBe(true);
    expect(await membershipOf(victim, victim.admin.id)).toMatchObject({ role: 'ADMIN', suspendedAt: null });

    const restoreMode = await useSettings({ SCIM_DEPROVISION_MODE: 'REMOVE_FROM_ORG' });
    try {
      expect((await directory.send('delete', `/Users/${victim.admin.id}`)).status).toBe(204);
    } finally {
      await restoreMode();
    }
    expect(await membershipOf(victim, victim.admin.id)).toBeNull();
    expect((await auditOf(victim, 'SCIM_USER_DELETE')).at(-1)?.metadata).toMatchObject({ mode: 'REMOVE_FROM_ORG', previousRole: 'ADMIN' });
    const entry = await prisma.recycleBinEntry.findFirstOrThrow({ where: { tenantId: victim.tenant.id, entityId: victim.admin.id } });
    expect(entry.snapshot).toMatchObject({ role: 'ADMIN' });
  });
});
