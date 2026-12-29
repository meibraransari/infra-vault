import { randomUUID } from 'crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { maintenanceService } from '../../src/services/maintenance.service';
import { getRedisClient } from '../../src/config/redis';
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
  passport,
  PASSWORD,
  type Person,
  prisma,
  request,
  useSettings,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;
let world: World;
let other: World;

beforeAll(async () => {
  await resetDatabase();
  world = await createWorld();
  other = await createWorld();
});
beforeEach(clearRateLimits);
afterAll(async () => {
  await resetDatabase();
  await prisma.$disconnect();
});

const inAWeek = () => new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();
const org = () => `/api/v1/organizations/${world.tenant.id}`;

async function personWith(permissions: string[], extra: Record<string, unknown> = {}): Promise<Person> {
  const role = await prisma.customRole.create({
    data: { tenantId: world.tenant.id, name: randomUUID(), slug: randomUUID(), baseRole: 'ADMIN', permissions },
  });
  const person = await createPerson(world.tenant.id, 'ADMIN', extra);
  await prisma.userTenant.updateMany({ where: { userId: person.id }, data: { customRoleId: role.id } });
  return person;
}

describe('Accounts created by somebody else', () => {
  it('get no membership and no share before they are confirmed', async () => {
    const outsider = await createPerson(other.tenant.id, 'USER', { homeTenantId: other.tenant.id });
    const secret = await createSecret(world.tenant.id, world.projectA.id, 'dev', 'OUTSIDE', 'value');
    const vault = `/api/v1/vault/${world.projectA.id}`;
    const share = { email: outsider.email, permission: 'READ', expiresAt: inAWeek() };
    const calls: Array<[string, object]> = [
      [`${vault}/secrets/${secret.id}/shares`, share],
      [`${vault}/folders/shares`, { ...share, environment: 'dev', folderPath: 'app' }],
      ['/api/v1/shares/scopes', { ...share, scopeLevel: 'PROJECT', projectId: world.projectA.id }],
      [`${org()}/projects/${world.projectA.id}/members`, { email: outsider.email, role: 'VIEWER' }],
      [`${org()}/members`, { email: outsider.email, role: 'USER' }],
      ['/api/v1/auth/invite', { email: outsider.email, role: 'USER' }],
    ];
    for (const [path, body] of calls) {
      const res = await request(app).post(path).set(bearer(world.owner.token)).send(body);
      expect([path, res.status, res.body.code]).toEqual([path, 409, 'EXISTING_ACCOUNT']);
    }
    expect(await prisma.userTenant.count({ where: { userId: outsider.id } })).toBe(1);
    expect(await prisma.credentialShare.count({ where: { sharedWithUserId: outsider.id } })).toBe(0);

    for (const [path, body] of [calls[0], calls[4]]) {
      const res = await request(app).post(path).set(bearer(world.owner.token)).send({ ...body, confirmExistingAccount: true });
      expect([path, res.status]).toEqual([path, 201]);
    }
  });

  it('need no confirmation when they are members', async () => {
    const res = await request(app)
      .post('/api/v1/shares/scopes')
      .set(bearer(world.owner.token))
      .send({ scopeLevel: 'PROJECT', projectId: world.projectA.id, email: world.viewer.email, expiresAt: inAWeek() });
    expect(res.status).toBe(201);
  });
});

describe('Nobody gives or takes over access they do not have', () => {
  it('protects a member with more permissions from one of the same rank', async () => {
    const inviter = await personWith(['invite_users']);
    const target = await createPerson(world.tenant.id, 'ADMIN', { homeTenantId: world.tenant.id });
    const reset = await request(app)
      .post(`${org()}/members/${target.id}/reset-password`)
      .set(bearer(inviter.token))
      .send({ password: 'Another-Horse-Battery-77' });
    expect(reset.status).toBe(403);
    const removal = await request(app).delete(`${org()}/members/${target.id}`).set(bearer(inviter.token));
    expect(removal.status).toBe(403);
    // A full administrator still manages other administrators and auditors
    const auditor = await createPerson(world.tenant.id, 'AUDITOR');
    for (const id of [target.id, auditor.id]) {
      expect((await request(app).delete(`${org()}/members/${id}`).set(bearer(world.admin.token))).status).toBe(200);
    }
  });

  it('does not reset the password of a user who can open more than the inviter', async () => {
    const inviter = await personWith(['invite_users']);
    const make = () => createPerson(world.tenant.id, 'USER', { homeTenantId: world.tenant.id });
    const [plain, member, recipient] = [await make(), await make(), await make()];
    await prisma.projectMember.create({ data: { userId: member.id, projectId: world.projectA.id, role: 'VIEWER' } });
    await prisma.scopeShare.create({
      data: {
        tenantId: world.tenant.id,
        scopeLevel: 'PROJECT',
        projectId: world.projectA.id,
        sharedWithUserId: recipient.id,
        sharedByUserId: world.owner.id,
        expiresAt: new Date(inAWeek()),
      },
    });
    for (const [person, by, status] of [
      [member, inviter, 403],
      [recipient, inviter, 403],
      [plain, inviter, 200],
      [member, world.admin, 200],
      [recipient, world.admin, 200],
    ] as Array<[Person, Person, number]>) {
      const res = await request(app)
        .post(`${org()}/members/${person.id}/reset-password`)
        .set({ ...bearer(by.token), ...newClient() })
        .send({ password: 'Another-Horse-Battery-77' });
      expect(res.status).toBe(status);
    }
  });

  it('approves temporary access only up to the access of the reviewer', async () => {
    const inviter = await personWith(['invite_users']);
    const requester = await createPerson(world.tenant.id, 'USER');
    const pending = await prisma.accessRequest.create({
      data: {
        tenantId: world.tenant.id,
        projectId: world.projectA.id,
        requesterUserId: requester.id,
        requestedRole: 'ADMIN',
        durationHours: 1,
        reason: 'deployment',
      },
    });
    const review = (by: Person) =>
      request(app).post(`${org()}/access-requests/${pending.id}/review`).set(bearer(by.token)).send({ decision: 'APPROVED' });
    expect((await review(inviter)).status).toBe(403);
    expect(await prisma.projectMember.count({ where: { userId: requester.id } })).toBe(0);
    expect((await review(world.admin)).status).toBe(200);
    expect(await prisma.projectMember.count({ where: { userId: requester.id, role: 'ADMIN' } })).toBe(1);
  });

  it('assigns project roles only up to the access of the project manager', async () => {
    const manager = await personWith(['manage_projects']);
    const target = await createPerson(world.tenant.id, 'USER');
    const members = `${org()}/projects/${world.projectA.id}/members`;
    const add = (by: Person) => request(app).post(members).set(bearer(by.token)).send({ email: target.email, role: 'VIEWER' });
    expect((await add(manager)).status).toBe(403);
    expect((await add(world.admin)).status).toBe(201);
    const change = (by: Person) => request(app).patch(`${members}/${target.id}`).set(bearer(by.token)).send({ role: 'ADMIN' });
    expect((await change(manager)).status).toBe(403);
    expect((await change(world.admin)).status).toBe(200);
  });

  it('shares and extends shares only up to the access of the sharer', async () => {
    const sharer = await personWith(['share_secrets', 'access_all_projects']);
    const target = await createPerson(world.tenant.id, 'USER');
    for (const scope of [{ scopeLevel: 'TENANT' }, { scopeLevel: 'PROJECT', projectId: world.projectA.id }]) {
      const body = { ...scope, email: target.email, permission: 'READ', expiresAt: inAWeek() };
      expect((await request(app).post('/api/v1/shares/scopes').set(bearer(sharer.token)).send(body)).status).toBe(403);
    }
    for (const projectId of [null, world.projectA.id]) {
      const expired = await prisma.scopeShare.create({
        data: {
          tenantId: world.tenant.id,
          scopeLevel: projectId ? 'PROJECT' : 'TENANT',
          projectId,
          sharedWithUserId: target.id,
          sharedByUserId: world.owner.id,
          expiresAt: new Date(Date.now() - 1000),
        },
      });
      const extend = (by: Person) =>
        request(app).patch(`/api/v1/shares/scopes/${expired.id}`).set(bearer(by.token)).send({ expiresAt: inAWeek() });
      expect((await extend(sharer)).status).toBe(403);
      expect((await extend(world.admin)).status).toBe(200);
    }
  });

  it('keeps a project role from adding what a custom role leaves out of the recycle bin', async () => {
    const reader = await personWith(['read_secrets']);
    await prisma.projectMember.create({ data: { userId: reader.id, projectId: world.projectA.id, role: 'ADMIN' } });
    const secret = await createSecret(world.tenant.id, world.projectA.id, 'dev', 'BINNED', 'value');
    await prisma.secret.update({ where: { id: secret.id }, data: { isDeleted: true, deletedAt: new Date() } });
    const item = `/api/v1/recycle-bin/SECRET/${secret.id}`;
    expect((await request(app).post(`${item}/restore`).set(bearer(reader.token)).send({})).status).toBe(403);
    expect((await request(app).delete(`${item}/purge`).set(bearer(reader.token))).status).toBe(403);
    expect((await prisma.secret.findUniqueOrThrow({ where: { id: secret.id } })).isDeleted).toBe(true);
  });

  it('keeps an administrator with fewer permissions from purging a former administrator', async () => {
    const inviter = await personWith(['invite_users']);
    const former = await createPerson(world.tenant.id, 'ADMIN');
    expect((await request(app).delete(`${org()}/members/${former.id}`).set(bearer(world.owner.token))).status).toBe(200);
    const entry = await prisma.recycleBinEntry.findFirstOrThrow({ where: { entityId: former.id } });
    const purge = (by: Person) => request(app).delete(`/api/v1/recycle-bin/ORG_MEMBER/${entry.id}/purge`).set(bearer(by.token));
    expect((await purge(inviter)).status).toBe(403);
    expect((await request(app).post('/api/v1/recycle-bin/empty').set(bearer(inviter.token)).send({ confirmText: 'EMPTY RECYCLE BIN' })).status).toBe(200);
    expect(await prisma.user.count({ where: { id: former.id } })).toBe(1);
    expect((await purge(world.owner)).status).toBe(200);
  });
});

describe('Smaller ways around a limit', () => {
  it('does not move a credential to an environment a write-only passport can read', async () => {
    const secret = await createSecret(world.tenant.id, world.projectA.id, 'prod', 'MOVED', 'value');
    const move = async (scopes: string[]) => {
      const machine = await createPassport(world.tenant.id, world.projectA.id, scopes);
      return request(app)
        .put(`/api/v1/vault/${world.projectA.id}/secrets/${secret.id}`)
        .set(passport(machine.token))
        .send({ environment: 'dev' });
    };
    expect((await move(['prod:write', 'dev:write', 'dev:read'])).status).toBe(403);
    expect((await prisma.secret.findUniqueOrThrow({ where: { id: secret.id } })).environment).toBe('prod');
    expect((await move(['prod:write', 'prod:read', 'dev:write'])).status).toBe(200);
  });

  it('counts every spelling of an address in the same bucket and keeps share tokens out of it', async () => {
    const client = newClient();
    const remaining: number[] = [];
    for (const path of ['/api/v1/public/share/tok-one', '/api/v1/PUBLIC/share/tok-two/', '/API/v1/public/SHARE/tok-three']) {
      const res = await request(app).get(path).set(client);
      remaining.push(Number(res.headers['x-ratelimit-remaining']));
    }
    expect(remaining).toEqual([remaining[0], remaining[0] - 1, remaining[0] - 2]);
    const keys = (await (await getRedisClient())!.keys('*')).join('\n');
    expect(keys).not.toMatch(/tok-(one|two|three)/i);
  });

  it('locks the authenticator removal after repeated wrong attempts', async () => {
    const restore = await useSettings({ MAX_FAILED_LOGIN_ATTEMPTS: '3', REQUIRE_TOTP_2FA: 'false' });
    try {
      const person = await createPerson(world.tenant.id, 'USER', { totpEnabled: true, totpSecretEncrypted: 'unused' });
      const messages: string[] = [];
      for (let i = 0; i < 5; i += 1) {
        const res = await request(app)
          .post('/api/v1/auth/totp/disable')
          .set({ ...bearer(person.token), ...newClient() })
          .send({ password: i < 4 ? 'wrong-password' : PASSWORD, code: '000000' });
        messages.push(String(res.body.error || res.body.message));
      }
      expect(messages[0]).toMatch(/Verification failed/);
      expect(messages.slice(3).every(message => /Too many failed attempts/.test(message))).toBe(true);
    } finally {
      await restore();
    }
  });

  it('never deletes a platform administrator with an old recycle bin entry', async () => {
    const admin = await createPerson(world.tenant.id, 'USER', { isPlatformAdmin: true });
    await prisma.userTenant.deleteMany({ where: { userId: admin.id } });
    const entry = await prisma.recycleBinEntry.create({
      data: {
        tenantId: world.tenant.id,
        entityType: 'ORG_MEMBER',
        entityId: admin.id,
        title: admin.email,
        snapshot: {},
        deletedById: world.owner.id,
        deletedAt: new Date('2020-01-01'),
      },
    });
    await maintenanceService.runScheduledTrashPurge();
    expect(await prisma.recycleBinEntry.count({ where: { id: entry.id } })).toBe(0);
    expect(await prisma.user.count({ where: { id: admin.id } })).toBe(1);
  });
});
