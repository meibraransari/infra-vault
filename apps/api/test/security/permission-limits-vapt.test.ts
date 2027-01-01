/**
 * Attacks on the limits of a role from inside the organization: people who are limited to some
 * environments, who lost a permission, or whose access was only temporary try to get more.
 */

import { randomUUID } from 'crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { maintenanceService } from '../../src/services/maintenance.service';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPassport,
  createPerson,
  createSecret,
  createWorld,
  newClient,
  PASSWORD,
  passport,
  Person,
  prisma,
  request,
  useSettings,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;
type Method = 'get' | 'post' | 'put' | 'patch' | 'delete';
type Role = 'VIEWER' | 'EDITOR' | 'ADMIN';

let world: World;

beforeAll(resetDatabase);
beforeEach(async () => {
  await clearRateLimits();
  world = await createWorld();
});
afterAll(async () => {
  await resetDatabase();
  await prisma.$disconnect();
});

const as = (person: Person, method: Method, path: string, body?: object) =>
  request(app)[method](`/api/v1${path}`).set({ ...bearer(person.token), ...newClient() }).send(body);
const organization = () => `/organizations/${world.tenant.id}`;
const vault = () => `/vault/${world.projectA.id}`;
const inDays = (days: number) => new Date(Date.now() + days * 24 * 3600_000);
const auditOf = (action: string, actor?: Person) =>
  prisma.auditLog.findMany({ where: { tenantId: world.tenant.id, action, actorId: actor?.id }, orderBy: { createdAt: 'asc' } });

/** A member with a role in the first project. */
async function createMember(
  role: Role,
  options: { environments?: string[]; granted?: string[]; revoked?: string[]; orgRole?: 'USER' | 'ADMIN' } = {},
): Promise<Person> {
  const { orgRole = 'USER', granted = [], revoked = [], environments = [] } = options;
  const person = await createPerson(world.tenant.id, orgRole, {
    memberships: { create: { tenantId: world.tenant.id, role: orgRole, grantedPermissions: granted, revokedPermissions: revoked } },
  });
  await prisma.projectMember.create({
    data: { userId: person.id, projectId: world.projectA.id, role, allowedEnvironments: environments },
  });
  return person;
}

const secretIn = (environment: string, name = `S_${randomUUID().slice(0, 8)}`, projectId = world.projectA.id) =>
  createSecret(world.tenant.id, projectId, environment, name, `value of ${environment}`);

describe('somebody who is limited to some environments', () => {
  let devAdmin: Person;
  let recipient: Person;
  beforeEach(async () => {
    devAdmin = await createMember('ADMIN', { environments: ['dev'] });
    recipient = await createPerson(world.tenant.id, 'USER');
  });

  /** One share of every kind in an environment, and one of the whole project, given by the owner. */
  async function shareEverything(environment: string) {
    const secret = await secretIn(environment);
    const where = { tenantId: world.tenant.id, projectId: world.projectA.id };
    const share = { ...where, sharedWithUserId: recipient.id, sharedByUserId: world.owner.id, expiresAt: inDays(3) };
    const link = { ...where, secretId: secret.id, createdByUserId: world.owner.id, tokenHash: randomUUID(), expiresAt: inDays(3) };
    return {
      secret,
      items: {
        '/shares': (await prisma.credentialShare.create({ data: { ...share, secretId: secret.id } })).id,
        '/shares/folders': (await prisma.folderShare.create({ data: { ...share, environment, folderPath: 'app' } })).id,
        '/shares/scopes': (await prisma.scopeShare.create({ data: { ...share, scopeLevel: 'ENVIRONMENT', environment } })).id,
        '/shares/external': (await prisma.externalShareLink.create({ data: link })).id,
      },
    };
  }

  it('manages the shares of these environments only', async () => {
    const [dev, prod] = [await shareEverything('dev'), await shareEverything('prod')];
    const wholeProject = await prisma.scopeShare.create({
      data: {
        tenantId: world.tenant.id,
        projectId: world.projectA.id,
        scopeLevel: 'PROJECT',
        sharedWithUserId: recipient.id,
        sharedByUserId: world.owner.id,
        expiresAt: inDays(3),
      },
    });
    for (const [path, id] of Object.entries(prod.items)) {
      const listed = JSON.stringify((await as(devAdmin, 'get', `${path}/granted`)).body);
      expect(listed, path).toContain(dev.items[path as keyof typeof dev.items]);
      expect(listed, path).not.toContain(id);
      expect((await as(devAdmin, 'delete', `${path}/${id}`)).status, path).toBe(404);
      if (path !== '/shares/external') {
        expect((await as(devAdmin, 'patch', `${path}/${id}`, { permission: 'WRITE', expiresAt: inDays(20) })).status, path).toBe(404);
      }
    }
    expect((await as(devAdmin, 'delete', `/shares/scopes/${wholeProject.id}`)).status).toBe(404);

    // The shares of one credential, and new ones
    for (const kind of ['shares', 'external-links']) {
      expect((await as(devAdmin, 'get', `${vault()}/secrets/${prod.secret.id}/${kind}`)).status, kind).toBe(403);
      expect((await as(devAdmin, 'get', `${vault()}/secrets/${dev.secret.id}/${kind}`)).status, kind).toBe(200);
    }
    const link = await as(devAdmin, 'post', `${vault()}/secrets/${prod.secret.id}/external-links`, { expiresAt: inDays(1) });
    expect(link.status).toBe(403);

    // "Take back everything from this person" stops at the limit as well
    expect((await as(devAdmin, 'post', '/shares/revoke-user', { userId: recipient.id })).status).toBe(200);
    expect(await prisma.credentialShare.findUniqueOrThrow({ where: { id: prod.items['/shares'] } })).toMatchObject({ revokedAt: null });
    expect(await prisma.scopeShare.findUniqueOrThrow({ where: { id: wholeProject.id } })).toMatchObject({ revokedAt: null });
    expect((await prisma.credentialShare.findUniqueOrThrow({ where: { id: dev.items['/shares'] } })).revokedAt).not.toBeNull();
    expect((await auditOf('OFFBOARD_SHARES_REVOKED', devAdmin)).at(-1)?.metadata).toMatchObject({
      onlyInEnvironments: { [world.projectA.id]: ['dev'] },
    });
  });

  it('sees no figures, names or contents of the others in lists, overviews and files', async () => {
    await secretIn('dev', 'DEV_KEY');
    // The name of an environment can be stored with other letters
    await secretIn('Prod', 'PROD_KEY');
    await secretIn('prod', 'PROD_KEY_2');

    const list = await as(devAdmin, 'get', `/${world.tenant.id}/secrets`);
    expect(list.status, JSON.stringify(list.body)).toBe(200);
    expect(JSON.stringify(list.body)).toContain('DEV_KEY');
    expect(JSON.stringify(list.body)).not.toContain('PROD_KEY');

    const project = (await as(devAdmin, 'get', `${organization()}/projects`)).body;
    expect(JSON.stringify(project)).toMatch(/"secretCount":1\b/);
    expect(JSON.stringify(project)).not.toMatch(/"secretCount":[23]\b/);
    const figures = (await as(devAdmin, 'get', `${organization()}/analytics`)).body.vault;
    expect(figures.secretsCount).toBe(1);
    expect(figures.byEnvironment.map(({ slug }: { slug: string }) => slug)).toEqual(['dev']);
    expect(figures.byProject).toMatchObject([{ secretCount: 1 }]);
    expect((await as(world.owner, 'get', `${organization()}/analytics`)).body.vault.secretsCount).toBe(3);

    const file = await as(devAdmin, 'post', '/transfers/export', {
      scope: { projectId: world.projectA.id },
      format: 'json',
      reason: 'test',
    });
    expect(file.text ?? '').not.toContain('PROD_KEY');
    const other = await as(devAdmin, 'post', '/transfers/export', {
      scope: { projectId: world.projectA.id, environment: 'prod' },
      format: 'json',
      reason: 'test',
    });
    expect(other.text ?? '').not.toContain('PROD_KEY');
  });

  it('cannot bring people back, reset passwords or create environments beyond the limit', async () => {
    const manager = await createMember('ADMIN', { environments: ['dev'], granted: ['invite_users'] });
    const colleague = await createPerson(world.tenant.id, 'USER', { homeTenantId: world.tenant.id });
    await prisma.projectMember.create({ data: { userId: colleague.id, projectId: world.projectA.id, role: 'VIEWER', allowedEnvironments: ['prod'] } });

    // With a password they had set themselves, they could sign in as this person
    const reset = await as(manager, 'post', `${organization()}/members/${colleague.id}/reset-password`, { password: 'Temporary-Pass-123' });
    expect(reset.status, JSON.stringify(reset.body)).toBe(403);

    expect((await as(world.owner, 'delete', `${organization()}/members/${colleague.id}`)).status).toBe(200);
    const entry = await prisma.recycleBinEntry.findFirstOrThrow({ where: { tenantId: world.tenant.id, entityId: colleague.id } });
    await as(manager, 'post', `/recycle-bin/ORG_MEMBER/${entry.id}/restore`);
    expect(await prisma.projectMember.count({ where: { userId: colleague.id } })).toBe(0);
    await prisma.userTenant.deleteMany({ where: { userId: colleague.id, tenantId: world.tenant.id } });

    // Whoever may do it gives back exactly what there was
    const again = await prisma.recycleBinEntry.findFirst({ where: { tenantId: world.tenant.id, entityId: colleague.id } });
    if (again) {
      expect((await as(world.owner, 'post', `/recycle-bin/ORG_MEMBER/${again.id}/restore`)).status).toBe(200);
      expect(await prisma.projectMember.findFirstOrThrow({ where: { userId: colleague.id } })).toMatchObject({ role: 'VIEWER', allowedEnvironments: ['prod'] });
    }

    expect((await as(devAdmin, 'post', `${vault()}/environments`, { name: 'shadow' })).status).toBe(403);
    expect((await auditOf('RBAC_DENIED', devAdmin)).at(-1)?.metadata).toMatchObject({ code: 'ENV_SCOPE_DENIED' });
  });

  it('keeps the limit when an environment gets another name, and so do machines', async () => {
    const machine = await createPassport(world.tenant.id, world.projectA.id, ['dev:read', 'prod:read']);
    const policy = await prisma.federatedCredentialPolicy.create({
      data: {
        tenantId: world.tenant.id,
        projectId: world.projectA.id,
        name: 'ci',
        issuerUrl: 'https://ci.example.com',
        audience: 'infra-vault',
        subjectPattern: 'job:1',
        scopes: ['dev:*'],
      },
    });
    expect((await as(world.owner, 'get', `${vault()}/environments`)).status).toBe(200);
    const renamed = await as(world.owner, 'patch', `${vault()}/environments/dev`, { name: 'sandbox' });
    expect(renamed.status, JSON.stringify(renamed.body)).toBe(200);

    expect(await prisma.projectMember.findFirstOrThrow({ where: { userId: devAdmin.id } })).toMatchObject({ allowedEnvironments: ['sandbox'] });
    expect(await prisma.machineIdentity.findUniqueOrThrow({ where: { id: machine.identityId } })).toMatchObject({ scopes: ['sandbox:read', 'prod:read'] });
    expect(await prisma.federatedCredentialPolicy.findUniqueOrThrow({ where: { id: policy.id } })).toMatchObject({ scopes: ['sandbox:*'] });
    expect((await auditOf('ENV_RENAME')).at(-1)?.metadata).toMatchObject({ limitsFollowed: { members: 1, passports: 1, workloads: 1 } });

    // Whatever is called "dev" from now on is something else
    expect((await as(world.owner, 'post', `${vault()}/environments`, { name: 'dev' })).status).toBe(201);
    await secretIn('dev', 'NEW_KEY');
    expect((await as(devAdmin, 'get', `${vault()}/environments/dev/secrets`)).status).toBe(403);
  });
});

describe('a permission that was taken away from one person', () => {
  it.each([
    ['manage_secrets', 'post', () => [`${vault()}/environments/dev/secrets`, { name: 'NEW', value: 'x' }]],
    ['delete_secrets', 'delete', async () => [`${vault()}/secrets/${(await secretIn('dev')).id}`]],
    ['share_secrets', 'get', async () => [`${vault()}/secrets/${(await secretIn('dev')).id}/shares`]],
    ['read_secrets', 'get', async () => [`${vault()}/secrets/${(await secretIn('dev')).id}/value`]],
    ['rotate_secrets', 'post', async () => [`${vault()}/secrets/${(await secretIn('dev')).id}/versions/1/rollback`, {}]],
  ] as Array<[string, Method, () => unknown]>)('is gone in every project, whatever the role there: %s', async (permission, method, target) => {
    const [able, unable] = [await createMember('ADMIN'), await createMember('ADMIN', { revoked: [permission] })];
    const administrator = await createMember('ADMIN', { orgRole: 'ADMIN', revoked: [permission] });
    const [path, body] = (await target()) as [string, object?];
    expect((await as(unable, method, path, body)).status, 'member').toBe(403);
    expect((await as(administrator, method, path, body)).status, 'administrator').toBe(403);
    expect((await as(able, method, path, body)).status, 'somebody who has it').not.toBe(403);
    expect(await auditOf('RBAC_DENIED', unable)).not.toHaveLength(0);
  });

  it('includes exporting, and somebody who gains one elsewhere keeps the rights of the project role', async () => {
    await secretIn('dev', 'KEY');
    const unable = await createMember('ADMIN', { revoked: ['export_secrets'] });
    const file = await as(unable, 'post', '/transfers/export', { scope: { projectId: world.projectA.id }, format: 'json', reason: 'test' });
    expect(file.text ?? '').not.toContain('value of dev');

    const helper = await createMember('EDITOR', { granted: ['access_all_projects'] });
    expect((await as(helper, 'post', `${vault()}/environments/dev/secrets`, { name: 'NEW', value: 'x' })).status).toBe(201);
    expect((await as(helper, 'post', `/vault/${world.projectB.id}/environments/dev/secrets`, { name: 'NEW', value: 'x' })).status).toBe(403);
  });

  it('hides the projects it had opened, whatever the role is called', async () => {
    const auditor = await createPerson(world.tenant.id, 'AUDITOR', {
      memberships: { create: { tenantId: world.tenant.id, role: 'AUDITOR', revokedPermissions: ['access_all_projects'] } },
    });
    expect(JSON.stringify((await as(auditor, 'get', '/auth/me')).body)).not.toContain(world.projectA.id);
    expect((await as(auditor, 'get', `${organization()}/projects/${world.projectA.id}`)).status).toBeGreaterThanOrEqual(403);

    // The names and addresses of the members need a permission too
    const viewer = await createMember('VIEWER');
    const details = await as(viewer, 'get', `${organization()}/projects/${world.projectA.id}`);
    expect(details.status).toBe(200);
    expect(JSON.stringify(details.body)).not.toContain(world.owner.email);
    expect(JSON.stringify(details.body)).not.toContain(auditor.email);
  });
});

describe('what the web app offers in a project', () => {
  const PERMISSIONS = [
    'access_all_projects',
    'manage_projects',
    'read_secrets',
    'manage_secrets',
    'rotate_secrets',
    'delete_secrets',
    'share_secrets',
    'export_secrets',
  ];

  /** One request for each offer. They change nothing, so an answer other than 403 means: you may. */
  const requestsFor = async (): Promise<Record<string, [Method, string, object?]>> => {
    const secretId = (await secretIn('dev')).id;
    // Without a confirmation, nothing is shared with somebody of another organization
    const { email } = (await createWorld()).viewer;
    const share = { email, permission: 'READ', expiresAt: new Date(Date.now() + 3_600_000).toISOString() };
    return {
      canReveal: ['get', `${vault()}/secrets/${secretId}/value`],
      canEdit: ['put', `${vault()}/secrets/${secretId}`, {}],
      canRotate: ['post', `${vault()}/secrets/${secretId}/versions/99/rollback`, {}],
      canDelete: ['delete', `${vault()}/secrets/${randomUUID()}`],
      canShare: ['get', `${vault()}/secrets/${secretId}/shares`],
      canExport: ['post', '/transfers/export/preview', { scope: { kind: 'PROJECT', projectId: world.projectA.id } }],
      canManageFolders: ['post', `${vault()}/environments/dev/folders`, {}],
      canManageEnvironments: ['patch', `${vault()}/environments/dev`, {}],
      canDeleteEnvironments: ['delete', `${vault()}/environments/unknown`],
      mayAddEnvironments: ['post', `${vault()}/environments`, {}],
      mayGiveShares: ['post', `${vault()}/secrets/${secretId}/shares`, share],
      mayGiveWriting: ['post', `${vault()}/secrets/${secretId}/shares`, { ...share, permission: 'WRITE' }],
      mayShareWholeProject: ['post', '/shares/scopes', { ...share, scopeLevel: 'PROJECT', projectId: world.projectA.id }],
    };
  };

  /** With what the web app concludes from the flags, for shares in its lib/share-rights.ts. */
  async function loadOffers(person: Person): Promise<Record<string, unknown>> {
    const { organizations } = (await as(person, 'get', '/auth/me')).body;
    const project = organizations[0].projects.find(({ id }: { id: string }) => id === world.projectA.id);
    if (!project) return {};
    const mayGiveShares = project.canShare && project.canReveal;
    const isLimited = project.allowedEnvironments.length > 0;
    return {
      ...project,
      mayAddEnvironments: project.canManageEnvironments && !isLimited,
      mayGiveShares,
      mayGiveWriting: mayGiveShares && project.canEdit,
      mayShareWholeProject: mayGiveShares && !isLimited,
    };
  }

  async function findDifferences(person: Person, requests: Awaited<ReturnType<typeof requestsFor>>): Promise<string[]> {
    const offered = await loadOffers(person);
    const answers = await Promise.all(
      Object.entries(requests).map(async ([action, [method, path, body]]) => {
        const { status } = await as(person, method, path, body);
        return { action, status, isRight: Boolean(offered[action]) === (status !== 403) };
      }),
    );
    return answers.filter(({ isRight }) => !isRight).map(({ action, status }) => `${action}: ${offered[action]}, but ${status}`);
  }

  it('is what the server accepts, whatever was added to a role or taken away from it', async () => {
    const requests = await requestsFor();
    const person = await createMember('VIEWER');
    const membership = { userId: person.id, tenantId: world.tenant.id };
    const changes = [
      { grantedPermissions: [], revokedPermissions: [] },
      ...PERMISSIONS.map(permission => ({ grantedPermissions: [permission], revokedPermissions: [] })),
      ...PERMISSIONS.map(permission => ({ grantedPermissions: [], revokedPermissions: [permission] })),
    ];
    for (const [role, projectRoles] of [
      ['USER', ['VIEWER', 'EDITOR', 'ADMIN']],
      ['ADMIN', ['VIEWER']],
      ['AUDITOR', ['VIEWER']],
    ] as Array<['USER' | 'ADMIN' | 'AUDITOR', Role[]]>) {
      for (const projectRole of projectRoles) {
        await prisma.projectMember.updateMany({ where: { userId: person.id }, data: { role: projectRole } });
        for (const change of changes) {
          await prisma.userTenant.updateMany({ where: membership, data: { role, ...change } });
          expect(await findDifferences(person, requests), JSON.stringify({ role, projectRole, change })).toEqual([]);
        }
      }
    }
  });

  it('is what the server accepts from somebody who is limited to some environments', async () => {
    // The unknown environment is outside of every limit, so this one would say nothing here
    const { canDeleteEnvironments: _unused, ...requests } = await requestsFor();
    const person = await createMember('VIEWER', { environments: ['dev'] });
    for (const role of ['VIEWER', 'EDITOR', 'ADMIN'] as Role[]) {
      await prisma.projectMember.updateMany({ where: { userId: person.id }, data: { role } });
      for (const revokedPermissions of [[], ['read_secrets'], ['manage_secrets']]) {
        await prisma.userTenant.updateMany({ where: { userId: person.id }, data: { revokedPermissions } });
        expect(await findDifferences(person, requests), `${role} without ${revokedPermissions}`).toEqual([]);
      }
    }
  });

  it('is what the server accepts with a custom role, in assigned projects and in all of them', async () => {
    const requests = await requestsFor();
    const person = await createMember('EDITOR');
    const role = await prisma.customRole.create({
      data: { tenantId: world.tenant.id, name: 'Custom', slug: 'custom', baseRole: 'USER', permissions: [] },
    });
    await prisma.userTenant.updateMany({ where: { userId: person.id }, data: { customRoleId: role.id } });
    for (const permission of PERMISSIONS) {
      for (const permissions of [[permission], ['read_secrets', permission], ['access_all_projects', permission]]) {
        await prisma.customRole.update({ where: { id: role.id }, data: { permissions } });
        expect(await findDifferences(person, requests), permissions.join()).toEqual([]);
      }
    }
  });
});

describe('temporary access', () => {
  const ask = async (person: Person, requestedRole: Role, durationHours = 1) =>
    (await as(person, 'post', `${organization()}/projects/${world.projectA.id}/access-requests`, { requestedRole, durationHours, reason: 'incident' })).body.request.id;
  const approve = (person: Person, id: string) => as(person, 'post', `${organization()}/access-requests/${id}/review`, { decision: 'APPROVED' });
  const project = (person: Person) => prisma.projectMember.findUnique({ where: { userId_projectId: { userId: person.id, projectId: world.projectA.id } } });

  it('goes on top of the own role, keeps its limits and ends by itself', async () => {
    const member = await createMember('VIEWER', { environments: ['dev'] });
    const [dev, prod] = [await secretIn('dev'), await secretIn('prod')];
    expect((await approve(world.owner, await ask(member, 'EDITOR'))).status).toBe(200);
    expect(await project(member)).toMatchObject({ role: 'VIEWER', elevatedRole: 'EDITOR', allowedEnvironments: ['dev'], jitExpiresAt: null });
    expect((await as(member, 'put', `${vault()}/secrets/${dev.id}`, { value: 'new' })).status).toBe(200);
    expect((await as(member, 'put', `${vault()}/secrets/${prod.id}`, { value: 'new' })).status).toBe(403);

    await prisma.projectMember.updateMany({ where: { userId: member.id }, data: { elevatedUntil: new Date(Date.now() - 1000) } });
    expect((await as(member, 'put', `${vault()}/secrets/${dev.id}`, { value: 'newer' })).status).toBe(403);
    expect(await project(member)).toMatchObject({ role: 'VIEWER', elevatedRole: null });
    expect((await as(member, 'get', `${vault()}/secrets/${dev.id}/value`)).status).toBe(200);
    expect((await auditOf('JIT_EXPIRE')).at(-1)).toMatchObject({ actorType: 'SYSTEM', metadata: { expiredRole: 'EDITOR', remainingRole: 'VIEWER' } });
  });

  it('is approved by somebody else, who has it and stays', async () => {
    const administrator = await createPerson(world.tenant.id, 'ADMIN');
    const id = await ask(administrator, 'ADMIN');
    expect((await approve(administrator, id)).status).toBe(403);
    expect(await auditOf('JIT_SELF_APPROVAL_DENIED', administrator)).toHaveLength(1);
    expect((await approve(world.owner, id)).status).toBe(200);

    const restore = await useSettings({ ALLOW_SELF_JIT_APPROVAL: 'true' });
    try {
      expect((await approve(world.admin, await ask(world.admin, 'ADMIN'))).status).toBe(200);
    } finally {
      await restore();
    }
  });

  it('is cleaned up and recorded although nobody uses it any more', async () => {
    const guest = await createPerson(world.tenant.id, 'USER');
    expect((await approve(world.owner, await ask(guest, 'VIEWER'))).status).toBe(200);
    await prisma.projectMember.updateMany({ where: { userId: guest.id }, data: { jitExpiresAt: new Date(Date.now() - 1000) } });
    await maintenanceService.runScheduledAccessExpiry();
    expect(await project(guest)).toBeNull();
    expect((await auditOf('JIT_EXPIRE', guest)).at(-1)?.metadata).toMatchObject({ expiredRole: 'VIEWER' });
  });
});

describe('what the organization learns', () => {
  it('about machines that try to use what they do not have', async () => {
    const [writer, revoked, elsewhere] = [
      await createPassport(world.tenant.id, world.projectA.id, ['dev:write']),
      await createPassport(world.tenant.id, world.projectA.id, ['dev:read']),
      await createPassport(world.tenant.id, world.projectA.id, ['dev:read'], ['203.0.113.7']),
    ];
    const secret = await secretIn('dev');
    const use = (token: string, method: Method, path: string, body?: object) =>
      request(app)[method](`/api/v1${path}`).set({ ...passport(token), ...newClient() }).send(body);

    // Into an environment where the passport may not write, from which others could read it
    expect((await use(writer.token, 'put', `${vault()}/secrets/${secret.id}`, { environment: 'prod' })).status).toBe(403);
    expect((await auditOf('PASSPORT_ACCESS_DENIED')).at(-1)).toMatchObject({ actorId: writer.identityId, metadata: { code: 'PASSPORT_SCOPE' } });

    await prisma.machineIdentity.update({ where: { id: revoked.identityId }, data: { isActive: false, revokedAt: new Date() } });
    expect((await use(revoked.token, 'get', `${vault()}/summary`)).status).toBe(401);
    expect((await auditOf('PASSPORT_LOGIN_FAILED')).at(-1)).toMatchObject({ actorId: revoked.identityId });
    expect((await use(elsewhere.token, 'get', `${vault()}/summary`)).status).toBe(403);
    expect((await auditOf('PASSPORT_IP_DENIED')).at(-1)).toMatchObject({ actorId: elsewhere.identityId });
  });

  it('about people, in the metrics as well as in the audit log', async () => {
    const curious = await createPerson(world.tenant.id, 'USER');
    const before = (await as(world.owner, 'get', `${organization()}/analytics`)).body.audit.securityAlerts24h;
    expect((await as(curious, 'get', `${organization()}/audit`)).status).toBe(403);
    expect((await as(curious, 'get', `${vault()}/summary`)).status).toBe(403);
    expect((await as(curious, 'patch', `${organization()}/members/${curious.id}`, { role: 'OWNER' })).status).toBe(403);
    expect((await auditOf('RBAC_DENIED', curious)).length).toBeGreaterThanOrEqual(3);
    const after = (await as(world.owner, 'get', `${organization()}/analytics`)).body.audit.securityAlerts24h;
    expect(after - before).toBeGreaterThanOrEqual(3);
  });

  it('about refusals of functions that do not record them themselves, once each', async () => {
    const [curious, stranger] = [await createPerson(world.tenant.id, 'USER'), await createWorld()];
    const assistant = await createPerson(world.tenant.id, 'USER', {
      memberships: { create: { tenantId: world.tenant.id, role: 'USER', grantedPermissions: ['invite_users'] } },
    });
    const secret = await secretIn('dev');
    const share = await prisma.credentialShare.create({
      data: {
        tenantId: world.tenant.id,
        projectId: world.projectA.id,
        secretId: secret.id,
        sharedByUserId: world.owner.id,
        sharedWithUserId: curious.id,
        expiresAt: inDays(1),
      },
    });
    const ownerSession = await prisma.userSession.findFirstOrThrow({ where: { userId: world.owner.id } });

    const attempts: Array<[Person, Method, string, object?]> = [
      [curious, 'post', '/auth/switch-tenant', { tenantId: stranger.tenant.id }],
      [curious, 'get', `/organizations/${stranger.tenant.id}/projects`],
      [curious, 'put', `/shares/received/${share.id}/value`, { value: 'mine' }],
      [assistant, 'delete', `${organization()}/sessions/${ownerSession.id}`],
    ];
    for (const [person, method, path, body] of attempts) {
      const count = async () => (await auditOf('RBAC_DENIED', person)).length;
      const before = await count();
      const answer = await as(person, method, path, body);
      expect(answer.status, `${path}: ${JSON.stringify(answer.body)}`).toBe(403);
      await expect.poll(count, { message: path }).toBe(before + 1);
      expect((await auditOf('RBAC_DENIED', person)).at(-1), path).toMatchObject({
        resourceId: `/api/v1${path}`.slice(0, 120),
        metadata: { method: method.toUpperCase(), reason: answer.body.error },
      });
    }

    // The answer to a batch is "200, but", so it says so itself
    await prisma.secret.update({ where: { id: secret.id }, data: { isDeleted: true, deletedAt: new Date() } });
    const batch = await as(assistant, 'post', '/recycle-bin/bulk-purge', { items: [{ itemKind: 'SECRET', id: secret.id }] });
    expect(batch.body.failed).toHaveLength(1);
    expect((await auditOf('RBAC_DENIED', assistant)).at(-1)).toMatchObject({
      resourceType: 'RECYCLE_BIN',
      metadata: { attempted: 'permanently delete', refused: 1, items: [`SECRET:${secret.id}`] },
    });

    // Being asked for the password again is no refusal
    await prisma.userSession.updateMany({ where: { userId: world.owner.id }, data: { reauthenticatedAt: null } });
    const confirm = await as(world.owner, 'post', '/transfers/export', { scope: { projectId: world.projectA.id }, format: 'json', reason: 'test' });
    if (confirm.body.code === 'REAUTH_REQUIRED') expect(await auditOf('RBAC_DENIED', world.owner)).toHaveLength(0);
  });

  it('about blocked addresses, before anybody has signed in', async () => {
    const restore = await useSettings({ ENABLE_GLOBAL_IP_RESTRICTION: 'true', GLOBAL_ALLOWED_IPS: '203.0.113.0/24' });
    try {
      expect((await as(world.owner, 'get', `${organization()}/projects`)).status).toBe(403);
    } finally {
      await restore();
    }
    await expect.poll(async () => (await auditOf('GLOBAL_IP_DENIED')).at(-1)?.actorId).toBe(world.owner.id);
  });
});

describe('a password', () => {
  it('cannot be set by the organization for somebody who signs in through a provider', async () => {
    const person = await createPerson(world.tenant.id, 'USER', {
      homeTenantId: world.tenant.id,
      externalProvider: 'OIDC',
      externalSubject: randomUUID(),
      authProviderId: 'https://id.example.com',
    });
    const reset = await as(world.owner, 'post', `${organization()}/members/${person.id}/reset-password`, { password: 'Temporary-Pass-123' });
    expect(reset.status, JSON.stringify(reset.body)).toBe(403);
    const login = await request(app).post('/api/v1/auth/login').set(newClient()).send({ email: person.email, password: 'Temporary-Pass-123' });
    expect(login.body).not.toHaveProperty('accessToken');
    expect(PASSWORD).not.toBe('Temporary-Pass-123');
  });
});
