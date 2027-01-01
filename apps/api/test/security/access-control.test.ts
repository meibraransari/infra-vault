import { randomUUID } from 'crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { signInAs } from '../../src/__tests__/helpers/session';
import { config } from '../../src/config/env';
import { encryptionService } from '../../src/services/encryption';
import { systemSettingsService } from '../../src/services/system-settings.service';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPassport,
  createPerson,
  createSecret,
  createWorld,
  listRoutes,
  newClient,
  passport,
  prisma,
  request,
  type Route,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;
let first: World;
let second: World;

beforeAll(async () => {
  await resetDatabase();
  first = await createWorld();
  second = await createWorld();
});
beforeEach(clearRateLimits);
afterAll(async () => {
  await resetDatabase();
  await prisma.$disconnect();
});

const routes = listRoutes();
const label = (route: Route) => `${route.method.toUpperCase()} ${route.path}`;

function fill(route: Route, world: World, secretId: string): string {
  const values: Record<string, string> = {
    // Older routes call the organization or the project ":tenantId"; the organization is the wider target
    tenantId: world.tenant.id,
    projectId: world.projectA.id,
    environment: 'dev',
    secretName: 'SHARED_NAME',
    secretId,
    userId: world.viewer.id,
    roleKey: 'USER',
    key: 'REQUIRE_TOTP_2FA',
    version: '1',
  };
  const path = route.path.replace(/:(\w+)/g, (_match, name: string) => values[name] || randomUUID());
  return path.includes('/folders') ? `${path}?path=app&folderPath=app` : path;
}

const send = (route: Route, path: string, headers: Record<string, string>) =>
  request(app)[route.method](path).set(headers).send(route.method === 'get' ? undefined : {});

describe('IV-002: only listed routes are open to machines or without signing in', () => {
  const OPEN_TO_EVERYBODY = [
    'GET /api/v1/health',
    'GET /api/v1/auth/setup-status',
    'POST /api/v1/auth/register',
    'POST /api/v1/auth/otp/send',
    'POST /api/v1/auth/login',
    'POST /api/v1/auth/totp/enroll-complete',
    'POST /api/v1/auth/passport-login',
    'GET /api/v1/auth/oidc/login',
    'GET /api/v1/auth/oidc/callback',
    'POST /api/v1/auth/oidc/exchange',
    'POST /api/v1/auth/ldap/login',
    'POST /api/v1/auth/federated-login',
    'POST /api/v1/auth/refresh',
    'POST /api/v1/auth/logout',
    'GET /api/v1/system-settings/public',
    'GET /api/v1/public/share/:token',
    'POST /api/v1/public/share/:token/reveal',
    'POST /api/v1/public/share/:token/acknowledge-close',
  ];
  const OPEN_TO_MACHINES = [
    'GET /api/v1/projects/:projectId/environments/:environment/secrets',
    'POST /api/v1/projects/:projectId/environments/:environment/secrets',
    'GET /api/v1/projects/:projectId/environments/:environment/secrets/:secretName/value',
    'POST /api/v1/projects/:projectId/environments/:environment/runtime-bundle',
    'GET /api/v1/secrets/:tenantId/envs/:environment/secrets',
    'GET /api/v1/secrets/:tenantId/envs/:environment/secrets/:secretName/value',
  ];

  it('finds the routes of the running application', () => {
    expect(routes.length).toBeGreaterThan(120);
    for (const known of OPEN_TO_EVERYBODY) expect(routes.map(label)).toContain(known);
  });

  it('asks everybody else to sign in', async () => {
    const secret = await createSecret(first.tenant.id, first.projectA.id, 'dev', 'SHARED_NAME', 'first-value');
    const open: string[] = [];
    for (const route of routes.filter(r => !OPEN_TO_EVERYBODY.includes(label(r)))) {
      const res = await send(route, fill(route, first, secret.id), {});
      if (res.status !== 401) open.push(`${label(route)} -> ${res.status}`);
    }
    expect(open).toEqual([]);
  });

  it('refuses a restricted passport everywhere else, and changes nothing', async () => {
    const secret = await prisma.secret.findFirstOrThrow({ where: { projectId: first.projectA.id } });
    const machine = await createPassport(first.tenant.id, first.projectB.id, ['dev:read']);
    const state = () =>
      Promise.all([
        prisma.secret.findMany({ orderBy: { id: 'asc' } }),
        prisma.systemSetting.findMany({ orderBy: { key: 'asc' } }),
        prisma.userTenant.findMany({ orderBy: { id: 'asc' } }),
        prisma.project.findMany({ orderBy: { id: 'asc' } }),
        prisma.machineIdentity.findMany({ orderBy: { id: 'asc' }, select: { id: true, name: true, scopes: true, isActive: true } }),
        prisma.webhookEndpoint.count(),
        prisma.credentialShare.count(),
        prisma.scopeShare.count(),
        prisma.accessRequest.count(),
      ]);
    const before = await state();
    const allowed: string[] = [];
    for (const route of routes.filter(r => !OPEN_TO_EVERYBODY.includes(label(r)))) {
      const res = await send(route, fill(route, first, secret.id), passport(machine.token));
      const refused = [401, 403, 404].includes(res.status);
      if (!refused && !OPEN_TO_MACHINES.includes(label(route))) allowed.push(`${label(route)} -> ${res.status}`);
      // The secret is in a project this passport is not bound to
      expect(JSON.stringify(res.body)).not.toMatch(/first-value|SHARED_NAME/);
    }
    expect(allowed.join('\n')).toBe('');
    expect(await state()).toEqual(before);
  });

  it('refuses the passport\'s short-lived token in the same places', async () => {
    const machine = await createPassport(first.tenant.id, first.projectB.id, ['*:*']);
    const login = await request(app).post('/api/v1/auth/passport-login').send({ token: machine.token });
    expect(login.status).toBe(200);
    for (const path of ['/api/v1/system-settings', `/api/v1/organizations/${first.tenant.id}/members`, '/api/v1/auth/me']) {
      const res = await request(app).get(path).set(bearer(login.body.accessToken));
      expect([path, res.status]).toEqual([path, 403]);
    }
  });
});

describe('no refusal goes unnoticed', () => {
  it.each([
    ['a member without rights', async () => bearer(first.viewer.token)],
    ['the owner of another organization', async () => bearer(second.owner.token)],
    ['a machine', async () => passport((await createPassport(first.tenant.id, first.projectB.id, ['dev:read'])).token)],
  ])('whatever function %s tries', async (_who, signIn) => {
    const headers = await signIn();
    const secret = await prisma.secret.findFirstOrThrow({ where: { projectId: first.projectA.id } });
    const refused = new Map<string, string>();
    // The own account is left out, because signing out would end the test
    for (const route of routes.filter(r => !r.path.startsWith('/api/v1/auth/'))) {
      const res = await send(route, fill(route, first, secret.id), { ...headers, ...newClient() });
      if (res.status === 403) refused.set(res.headers['x-request-id'], label(route));
    }
    expect(refused.size).toBeGreaterThan(60);

    const unrecorded = async () => {
      const entries = await prisma.auditLog.findMany({ select: { metadata: true } });
      const recorded = new Set(entries.map(({ metadata }) => (metadata as { requestId?: string }).requestId));
      return [...refused].filter(([requestId]) => !recorded.has(requestId)).map(([, route]) => route);
    };
    // One organization's entries are written one after the other, so the last ones can take a moment
    await expect.poll(unrecorded, { timeout: 20_000 }).toEqual([]);
  }, 60_000);
});

describe('IV-001 and IV-021: an organization owner is not a platform administrator', () => {
  const BACKUP = '/api/v1/system-settings/backup/export';
  const platformRoutes = routes.filter(
    r => r.path.startsWith('/api/v1/system-settings') && !r.path.endsWith('/public') && r.path !== BACKUP,
  );

  it('refuses owners on every platform route', async () => {
    expect(platformRoutes.length).toBeGreaterThan(10);
    for (const route of platformRoutes) {
      const res = await send(route, fill(route, first, randomUUID()), bearer(first.owner.token));
      expect([label(route), res.status]).toEqual([label(route), 403]);
    }
  });

  it('exports only the organization an owner is signed in to', async () => {
    const res = await request(app).post(BACKUP).set(bearer(first.owner.token)).send({ passphrase: 'a long backup passphrase' });
    expect([res.status, res.body.error]).toEqual([200, undefined]);
    expect(res.body.counts ?? res.body.bundle?.counts).toMatchObject({ organizations: 1 });
    const refused = await request(app)
      .post(BACKUP)
      .set(bearer(first.viewer.token))
      .send({ passphrase: 'a long backup passphrase' });
    expect(refused.status).toBe(403);
  });

  it('lets a platform administrator in, and needs a recent sign-in for changes', async () => {
    const operator = await createPerson(first.tenant.id, 'USER', { isPlatformAdmin: true });
    expect((await request(app).get('/api/v1/system-settings/info').set(bearer(operator.token))).status).toBe(200);

    await prisma.userSession.updateMany({
      where: { userId: operator.id },
      data: { reauthenticatedAt: new Date(Date.now() - 11 * 60_000) },
    });
    const change = await request(app)
      .put('/api/v1/system-settings')
      .set(bearer(operator.token))
      .send({ settings: { MIN_PASSWORD_LENGTH: '14' } });
    expect([change.status, change.body.code]).toEqual([403, 'REAUTH_REQUIRED']);
  });

  it('says so when a setting does not exist, and saves none of the others either', async () => {
    const operator = await createPerson(first.tenant.id, 'USER', { isPlatformAdmin: true });
    const change = await request(app)
      .put('/api/v1/system-settings')
      .set(bearer(operator.token))
      .send({ settings: { MIN_PASSWORD_LENGTH: '17', REQUIRE_TOTP: 'true' } });
    expect([change.status, change.body.error]).toEqual([400, 'Unknown setting: REQUIRE_TOTP']);
    expect(systemSettingsService.get('MIN_PASSWORD_LENGTH')).not.toBe('17');
  });
});

describe('IV-003: a name alone never selects a secret of somebody else', () => {
  it('does not decrypt before access is approved, and reveals nothing about other tenants', async () => {
    await createSecret(second.tenant.id, second.projectA.id, 'dev', 'SHARED_NAME', 'second-value');
    const stranger = await createPassport(second.tenant.id, second.projectB.id, ['dev:read']);
    const url = (projectId: string) => `/api/v1/projects/${projectId}/environments/dev/secrets/SHARED_NAME/value`;
    let decryptions = 0;
    const original = encryptionService.decrypt.bind(encryptionService);
    encryptionService.decrypt = (...args) => {
      decryptions += 1;
      return original(...args);
    };
    try {
      for (const headers of [bearer(first.owner.token), bearer(second.viewer.token), passport(stranger.token)]) {
        const res = await request(app).get(url(second.projectA.id)).set(headers);
        expect(res.status).toBeGreaterThanOrEqual(400);
        expect(JSON.stringify(res.body)).not.toMatch(/second-value|SHARED_NAME/);
      }
      expect(decryptions).toBe(0);
      const own = await request(app).get(url(first.projectA.id)).set(bearer(first.owner.token));
      expect([own.status, own.body.value]).toEqual([200, 'first-value']);
    } finally {
      encryptionService.decrypt = original;
    }
  });

  it('asks which one is meant when an older address matches several projects', async () => {
    await createSecret(first.tenant.id, first.projectB.id, 'dev', 'SHARED_NAME', 'other-project-value');
    const res = await request(app)
      .get(`/api/v1/secrets/${first.tenant.id}/envs/dev/secrets/SHARED_NAME/value`)
      .set(bearer(first.owner.token));
    expect([res.status, res.body.code]).toEqual([409, 'AMBIGUOUS_SECRET']);
    expect(JSON.stringify(res.body)).not.toMatch(/-value/);
  });
});

describe('IV-005: a passport works in one project, environment and action', () => {
  const list = (projectId: string, env: string) => `/api/v1/projects/${projectId}/environments/${env}/secrets`;

  it('reads its own scope only', async () => {
    await createSecret(first.tenant.id, first.projectA.id, 'prod', 'PROD_ONLY', 'prod-value');
    const machine = await createPassport(first.tenant.id, first.projectA.id, ['dev:read']);
    const bundle = (projectId: string, env: string) =>
      request(app).post(`/api/v1/projects/${projectId}/environments/${env}/runtime-bundle`).set(passport(machine.token)).send({});
    const own = await bundle(first.projectA.id, 'dev');
    expect([own.status, own.body.variables]).toEqual([200, expect.objectContaining({ SHARED_NAME: 'first-value' })]);
    for (const [projectId, env] of [
      [first.projectA.id, 'prod'],
      [first.projectB.id, 'dev'],
      [second.projectA.id, 'dev'],
    ]) {
      const res = await bundle(projectId, env);
      expect(res.status).toBeGreaterThanOrEqual(403);
      expect(res.body.variables).toBeUndefined();
    }
  });

  it('cannot write with a read scope', async () => {
    const machine = await createPassport(first.tenant.id, first.projectA.id, ['dev:read']);
    const body = { name: 'NEW_SECRET', value: 'x' };
    const refused = await request(app).post(list(first.projectA.id, 'dev')).set(passport(machine.token)).send(body);
    expect(refused.status).toBe(403);
    expect(await prisma.secret.count({ where: { name: 'NEW_SECRET' } })).toBe(0);
  });

  it('stops working when it is not bound to a project, revoked, or used from another address', async () => {
    const unbound = await createPassport(first.tenant.id, first.projectA.id, ['*:read']);
    await prisma.machineIdentity.update({ where: { id: unbound.identityId }, data: { projectId: null } });
    const revoked = await createPassport(first.tenant.id, first.projectA.id, ['*:read']);
    await prisma.machineIdentity.update({ where: { id: revoked.identityId }, data: { revokedAt: new Date(), isActive: false } });
    const elsewhere = await createPassport(first.tenant.id, first.projectA.id, ['*:read'], ['10.99.0.0/16']);
    for (const machine of [unbound, revoked, elsewhere]) {
      const res = await request(app).get(list(first.projectA.id, 'dev')).set(passport(machine.token));
      expect(res.status).toBeGreaterThanOrEqual(401);
      expect(res.status).toBeLessThan(500);
    }
  });

  it('rejects a batch as a whole when one entry is out of reach', async () => {
    const member = await createPerson(first.tenant.id, 'USER');
    await prisma.projectMember.create({ data: { projectId: first.projectA.id, userId: member.id, role: 'EDITOR' } });
    const own = await createSecret(first.tenant.id, first.projectA.id, 'dev', 'BATCH_OWN', 'v');
    const foreign = await createSecret(first.tenant.id, first.projectB.id, 'dev', 'BATCH_FOREIGN', 'v');
    for (const action of ['bulk-move', 'bulk-delete']) {
      const res = await request(app)
        .post(`/api/v1/vault/${first.projectA.id}/secrets/${action}`)
        .set(bearer(member.token))
        .send({ secretIds: [own.id, foreign.id], targetEnvironment: 'prod', targetFolderPath: '' });
      expect(res.status).toBeGreaterThanOrEqual(400);
    }
    const after = await prisma.secret.findMany({ where: { id: { in: [own.id, foreign.id] } } });
    expect(after.map(s => [s.environment, s.isDeleted])).toEqual([['dev', false], ['dev', false]]);
  });
});

describe('IV-012: nobody can hand out more access than they have', () => {
  const invite = (path: string, token: string, body: Record<string, unknown>) =>
    request(app).post(path).set(bearer(token)).send(body);
  const entries = (world: World) => ['/api/v1/auth/invite', `/api/v1/organizations/${world.tenant.id}/members`];

  it('keeps administrators from inviting owners, at both entry points', async () => {
    for (const path of entries(first)) {
      const email = `invited-${randomUUID()}@infravault.test`;
      const res = await invite(path, first.admin.token, { email, role: 'OWNER' });
      expect([path, res.status]).toEqual([path, 403]);
      expect(await prisma.user.count({ where: { email } })).toBe(0);
    }
  });

  it('applies the same rule to custom roles', async () => {
    const powerful = await prisma.customRole.create({
      data: { tenantId: first.tenant.id, name: 'Powerful', slug: 'powerful', baseRole: 'ADMIN', permissions: ['manage_tenant', 'manage_roles', 'invite_users'] },
    });
    const inviterRole = await prisma.customRole.create({
      data: { tenantId: first.tenant.id, name: 'Inviter', slug: 'inviter', baseRole: 'ADMIN', permissions: ['invite_users'] },
    });
    const inviter = await createPerson(first.tenant.id, 'ADMIN');
    await prisma.userTenant.updateMany({ where: { userId: inviter.id }, data: { customRoleId: inviterRole.id } });
    for (const path of entries(first)) {
      const email = `invited-${randomUUID()}@infravault.test`;
      const res = await invite(path, inviter.token, { email, role: 'ADMIN', customRoleId: powerful.id });
      expect([path, res.status]).toEqual([path, 403]);
      expect(await prisma.user.count({ where: { email } })).toBe(0);
    }
  });

  it('does not let an organization take over an account that belongs to another one', async () => {
    const founder = await createPerson(second.tenant.id, 'USER');
    const own = await prisma.tenant.create({ data: { name: 'Own', slug: `own-${randomUUID()}`, settings: {} } });
    await prisma.userTenant.createMany({
      data: [
        { userId: founder.id, tenantId: own.id, role: 'OWNER' },
        { userId: first.owner.id, tenantId: own.id, role: 'USER' },
      ],
    });
    const token = await signInAs(prisma, founder.id, own.id);
    const before = await prisma.user.findUniqueOrThrow({ where: { id: first.owner.id } });
    const res = await request(app)
      .post(`/api/v1/organizations/${own.id}/members/${first.owner.id}/reset-password`)
      .set(bearer(token))
      .send({ password: 'Taken-Over-Password-1' });
    expect(res.status).toBe(403);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: first.owner.id } })).password).toBe(before.password);
  });
});

describe('Recycle bin: restoring is not a way to more access', () => {
  it('refuses an administrator who restores a role or an owner above their own level', async () => {
    const inviterRole = await prisma.customRole.create({
      data: { tenantId: first.tenant.id, name: 'Restorer', slug: 'restorer', baseRole: 'ADMIN', permissions: ['invite_users', 'manage_roles'] },
    });
    const limited = await createPerson(first.tenant.id, 'ADMIN');
    await prisma.userTenant.updateMany({ where: { userId: limited.id }, data: { customRoleId: inviterRole.id } });
    const entry = (entityType: string, entityId: string, snapshot: object) =>
      prisma.recycleBinEntry.create({
        data: { tenantId: first.tenant.id, entityType, entityId, title: 'restored', snapshot, deletedById: first.owner.id },
      });
    const role = await entry('CUSTOM_ROLE', randomUUID(), {
      name: 'Stronger',
      slug: 'stronger',
      baseRole: 'ADMIN',
      permissions: ['manage_system_settings', 'manage_roles', 'delete_secrets'],
    });
    const formerOwner = await createPerson(first.tenant.id, 'OWNER');
    await prisma.userTenant.deleteMany({ where: { userId: formerOwner.id } });
    const member = await entry('ORG_MEMBER', formerOwner.id, { userId: formerOwner.id, role: 'OWNER', email: formerOwner.email });

    for (const [kind, id] of [['CUSTOM_ROLE', role.id], ['ORG_MEMBER', member.id]]) {
      const res = await request(app)
        .post(`/api/v1/recycle-bin/${kind}/${id}/restore`)
        .set(bearer(limited.token))
        .send({});
      expect([kind, res.status]).toEqual([kind, 403]);
    }
    expect(await prisma.customRole.count({ where: { tenantId: first.tenant.id, slug: 'stronger' } })).toBe(0);
    expect(await prisma.userTenant.count({ where: { userId: formerOwner.id } })).toBe(0);
  });
});

describe('IV-009: credentials travel only over HTTPS', () => {
  afterEach(() => {
    config.REQUIRE_HTTPS = false;
  });

  it('refuses plain HTTP, except for calls without credentials', async () => {
    config.REQUIRE_HTTPS = true;
    for (const route of routes) {
      const method = route.method.toLowerCase() as 'get';
      const res = await request(app)[method](route.path.replace(/:\w+/g, 'x')).set(newClient());
      const open = ['/api/v1/health', '/api/v1/system-settings/public'].includes(route.path);
      expect([route.path, res.status === 403 && res.body.code === 'HTTPS_REQUIRED']).toEqual([route.path, !open]);
    }
    expect((await request(app).get('/health')).status).toBe(200);
  });
});
