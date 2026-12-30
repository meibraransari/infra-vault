import { randomUUID } from 'crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it, onTestFinished } from 'vitest';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPassport,
  createPerson,
  createSecret,
  createWorld,
  passport,
  type Person,
  prisma,
  request,
  useSettings,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;
type Role = 'VIEWER' | 'EDITOR' | 'ADMIN';
type Method = 'get' | 'post' | 'patch' | 'delete';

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

const inAWeek = () => new Date(Date.now() + 7 * 24 * 3600 * 1000);
const minutesFromNow = (minutes: number) => new Date(Date.now() + minutes * 60_000);
const send = (headers: Record<string, string>, method: Method, path: string, body?: object) =>
  request(app)[method](path).set(headers).send(body);
const as = (person: Person, method: Method, path: string, body?: object) => send(bearer(person.token), method, path, body);

const join = (person: Person, projectId: string, role: Role, jitExpiresAt?: Date) =>
  prisma.projectMember.create({ data: { userId: person.id, projectId, role, jitExpiresAt } });

/** An ordinary member of the organization with a role in the first project. */
async function member(role: Role, jitExpiresAt?: Date): Promise<Person> {
  const person = await createPerson(world.tenant.id, 'USER');
  await join(person, world.projectA.id, role, jitExpiresAt);
  return person;
}

async function personWith(permissions: string[]): Promise<Person> {
  const role = await prisma.customRole.create({
    data: { tenantId: world.tenant.id, name: randomUUID(), slug: randomUUID(), baseRole: 'ADMIN', permissions },
  });
  const person = await createPerson(world.tenant.id, 'ADMIN');
  await prisma.userTenant.updateMany({ where: { userId: person.id }, data: { customRoleId: role.id } });
  return person;
}

/** Everything that can be shared, with the addresses at which the shares are managed. */
const KINDS = {
  credential: { table: 'credentialShare', list: '/api/v1/shares/granted', item: '/api/v1/shares' },
  folder: { table: 'folderShare', list: '/api/v1/shares/folders/granted', item: '/api/v1/shares/folders' },
  scope: { table: 'scopeShare', list: '/api/v1/shares/scopes/granted', item: '/api/v1/shares/scopes' },
  link: { table: 'externalShareLink', list: '/api/v1/shares/external/granted', item: '/api/v1/shares/external' },
} as const;
type Kind = keyof typeof KINDS;
const ALL_KINDS = Object.keys(KINDS) as Kind[];

const stored = (kind: Kind, id: string) =>
  (prisma[KINDS[kind].table] as unknown as typeof prisma.credentialShare).findUniqueOrThrow({ where: { id } });

/** One share of every kind in a project, given by the owner of the organization. */
async function shareEverything(place: World, projectId: string, recipient: Person): Promise<Record<Kind, string>> {
  const secret = await createSecret(place.tenant.id, projectId, 'dev', `S_${randomUUID().slice(0, 8)}`, 'value', 'app');
  const where = { tenantId: place.tenant.id, projectId };
  const share = { ...where, sharedWithUserId: recipient.id, sharedByUserId: place.owner.id, expiresAt: inAWeek() };
  return {
    credential: (await prisma.credentialShare.create({ data: { ...share, secretId: secret.id } })).id,
    folder: (await prisma.folderShare.create({ data: { ...share, environment: 'dev', folderPath: randomUUID() } })).id,
    scope: (await prisma.scopeShare.create({ data: { ...share, scopeLevel: 'PROJECT' } })).id,
    link: (
      await prisma.externalShareLink.create({
        data: { ...where, secretId: secret.id, createdByUserId: place.owner.id, tokenHash: randomUUID(), expiresAt: inAWeek() },
      })
    ).id,
  };
}

const shareOrganization = (recipient: Person, place = world) =>
  prisma.scopeShare.create({
    data: {
      tenantId: place.tenant.id,
      scopeLevel: 'TENANT',
      sharedWithUserId: recipient.id,
      sharedByUserId: place.owner.id,
      expiresAt: inAWeek(),
    },
  });

const newRecipient = () => createPerson(world.tenant.id, 'USER');
const auditOf = (person: Person, action: string) =>
  prisma.auditLog.findMany({ where: { actorId: person.id, action }, orderBy: { createdAt: 'asc' } });

describe('A project administrator', () => {
  it('gives, sees, changes and takes back every kind of share in the project', async () => {
    onTestFinished(await useSettings({ ALLOW_EXTERNAL_SHARE_LINKS: 'true' }));
    const [lead, recipient] = [await member('ADMIN'), await newRecipient()];
    const secret = await createSecret(world.tenant.id, world.projectA.id, 'dev', 'SHARED', 'the-value', 'app');
    const vault = `/api/v1/vault/${world.projectA.id}`;
    const share = { email: recipient.email, permission: 'READ', expiresAt: inAWeek().toISOString() };
    const scope = { ...share, projectId: world.projectA.id };
    const given: Array<[Kind, string, object, string]> = [
      ['credential', `${vault}/secrets/${secret.id}/shares`, share, 'SHARE'],
      ['folder', `${vault}/folders/shares`, { ...share, environment: 'dev', folderPath: 'app' }, 'FOLDER_SHARE'],
      ['scope', '/api/v1/shares/scopes', { ...scope, scopeLevel: 'PROJECT' }, 'SCOPE_SHARE'],
      ['scope', '/api/v1/shares/scopes', { ...scope, scopeLevel: 'ENVIRONMENT', environment: 'dev' }, 'SCOPE_SHARE'],
      ['link', `${vault}/secrets/${secret.id}/external-links`, { expiresAt: share.expiresAt, pin: '482915' }, 'EXTERNAL_LINK'],
    ];
    for (const [kind, path, body, event] of given) {
      const created = await as(lead, 'post', path, body);
      expect([path, created.status]).toEqual([path, 201]);
      const { id } = created.body.share ?? created.body.link;
      const listed = await as(lead, 'get', KINDS[kind].list);
      expect([kind, listed.status]).toEqual([kind, 200]);
      expect(listed.body.data.map((entry: { id: string }) => entry.id)).toContain(id);

      const item = `${KINDS[kind].item}/${id}`;
      if (kind !== 'link') {
        const changed = await as(lead, 'patch', item, { permission: 'WRITE', note: 'for the release' });
        expect([kind, changed.status]).toEqual([kind, 200]);
        expect(await stored(kind, id)).toMatchObject({ permission: 'WRITE', note: 'for the release' });
        expect((await auditOf(lead, `${event}_UPDATE`)).at(-1)).toMatchObject({ resourceId: id, projectId: world.projectA.id });
      }
      expect([kind, (await as(lead, 'delete', item)).status]).toEqual([kind, 200]);
      expect((await stored(kind, id)).revokedAt).not.toBeNull();
      if (kind !== 'link') expect((await stored(kind, id)).revokedBy).toBe(lead.id);
      expect((await auditOf(lead, `${event}_REVOKE`)).at(-1)).toMatchObject({ resourceId: id, projectId: world.projectA.id });
    }
    expect(await auditOf(lead, 'RBAC_DENIED')).toEqual([]);
  });

  it('really ends the access of the recipient', async () => {
    const [lead, recipient] = [await member('ADMIN'), await newRecipient()];
    const { credential } = await shareEverything(world, world.projectA.id, recipient);
    const open = () => as(recipient, 'get', `/api/v1/shares/received/${credential}/value`);
    expect((await open()).body.value).toBe('value');
    expect((await as(lead, 'delete', `/api/v1/shares/${credential}`)).status).toBe(200);
    const refused = await open();
    expect(refused.status).toBeGreaterThanOrEqual(400);
    expect(refused.body.value).toBeUndefined();
  });

  it('does not find shares of other projects, of the whole organization or of other organizations', async () => {
    const [lead, recipient] = [await member('ADMIN'), await newRecipient()];
    const own = await shareEverything(world, world.projectA.id, recipient);
    const foreign: Array<[Kind, string]> = [
      ...Object.entries(await shareEverything(world, world.projectB.id, recipient)),
      ...Object.entries(await shareEverything(other, other.projectA.id, recipient)),
      ['scope', (await shareOrganization(recipient)).id],
    ] as Array<[Kind, string]>;

    for (const [kind, id] of foreign) {
      const before = await stored(kind, id);
      const item = `${KINDS[kind].item}/${id}`;
      const missing = `${KINDS[kind].item}/${randomUUID()}`;
      const change = { permission: 'WRITE', expiresAt: minutesFromNow(60).toISOString(), note: 'mine now' };
      for (const [method, body] of (kind === 'link' ? [['delete']] : [['delete'], ['patch', change]]) as Array<[Method, object?]>) {
        const answer = await as(lead, method, item, body);
        expect([kind, method, answer.status]).toEqual([kind, method, 404]);
        // The same words as for a share that does not exist
        expect(answer.body).toEqual((await as(lead, method, missing, body)).body);
      }
      expect(await stored(kind, id)).toEqual(before);
    }

    for (const kind of ALL_KINDS) {
      const ids = async (query = '') =>
        (await as(lead, 'get', `${KINDS[kind].list}${query}`)).body.data.map((entry: { id: string }) => entry.id);
      const listed = await ids();
      expect(listed).toContain(own[kind]);
      expect(foreign.filter(([, id]) => listed.includes(id))).toEqual([]);
      expect(await ids(`?projectId=${world.projectB.id}`)).toEqual([]);
      expect(await ids(`?projectId=${world.projectA.id}`)).toEqual(listed);
    }
  });

  it('cannot share another project or the whole organization, and every attempt is recorded', async () => {
    const [lead, recipient] = [await member('ADMIN'), await newRecipient()];
    await join(lead, world.projectB.id, 'EDITOR');
    const share = { email: recipient.email, permission: 'READ', expiresAt: inAWeek().toISOString() };
    for (const scope of [
      { scopeLevel: 'TENANT' },
      { scopeLevel: 'TENANT', projectId: world.projectA.id },
      { scopeLevel: 'PROJECT', projectId: world.projectB.id },
      { scopeLevel: 'ENVIRONMENT', projectId: world.projectB.id, environment: 'dev' },
    ]) {
      const refused = await as(lead, 'post', '/api/v1/shares/scopes', { ...share, ...scope });
      expect([scope.scopeLevel, refused.status]).toEqual([scope.scopeLevel, 403]);
    }
    const elsewhere = { scopeLevel: 'PROJECT', projectId: other.projectA.id };
    expect((await as(lead, 'post', '/api/v1/shares/scopes', { ...share, ...elsewhere })).status).toBe(404);
    // Without a project there is nothing to check the rights for
    for (const scope of [{ scopeLevel: 'PROJECT' }, { scopeLevel: 'ENVIRONMENT', environment: 'dev' }]) {
      expect((await as(lead, 'post', '/api/v1/shares/scopes', { ...share, ...scope })).status).toBe(400);
    }
    const secret = await createSecret(world.tenant.id, world.projectB.id, 'dev', 'OUT_OF_REACH', 'value', 'app');
    const vault = `/api/v1/vault/${world.projectB.id}`;
    for (const [path, body] of [
      [`${vault}/secrets/${secret.id}/shares`, share],
      [`${vault}/folders/shares`, { ...share, environment: 'dev', folderPath: 'app' }],
      [`${vault}/secrets/${secret.id}/external-links`, { expiresAt: share.expiresAt, pin: '482915' }],
    ] as Array<[string, object]>) {
      expect([path, (await as(lead, 'post', path, body)).status]).toEqual([path, 403]);
    }
    const given = { where: { sharedByUserId: lead.id } };
    const created = await Promise.all([
      prisma.credentialShare.count(given),
      prisma.folderShare.count(given),
      prisma.scopeShare.count(given),
      prisma.externalShareLink.count({ where: { createdByUserId: lead.id } }),
    ]);
    expect(created).toEqual([0, 0, 0, 0]);

    const denied = (await auditOf(lead, 'RBAC_DENIED')).map(entry => (entry.metadata as { projectId?: string }).projectId);
    const [b, foreign] = [world.projectB.id, other.projectA.id];
    expect(denied).toEqual([undefined, undefined, b, b, foreign, b, b, b]);
  });

  it('takes back everything a person received in the project, and the audit log says how far that went', async () => {
    const [lead, recipient] = [await member('ADMIN'), await newRecipient()];
    const own = await shareEverything(world, world.projectA.id, recipient);
    const beside = await shareEverything(world, world.projectB.id, recipient);
    const everywhere = await shareOrganization(recipient);
    const revoke = (by: Person, reason = 'left the team') =>
      as(by, 'post', '/api/v1/shares/revoke-user', { userId: recipient.id, reason });

    const some = await revoke(lead);
    expect([some.status, some.body]).toEqual([200, expect.objectContaining({ totalRevoked: 3, credentialShares: 1, folderShares: 1, scopeShares: 1 })]);
    for (const kind of ['credential', 'folder', 'scope'] as Kind[]) {
      expect((await stored(kind, own[kind])).revokedBy).toBe(lead.id);
      expect((await stored(kind, beside[kind])).revokedAt).toBeNull();
    }
    expect((await stored('scope', everywhere.id)).revokedAt).toBeNull();
    const [entry] = await auditOf(lead, 'OFFBOARD_SHARES_REVOKED');
    expect(entry.metadata).toMatchObject({ reason: 'left the team', totalRevoked: 3, onlyInProjects: [world.projectA.id] });

    expect((await revoke(world.admin, 'x'.repeat(5000))).body.totalRevoked).toBe(4);
    const all = (await auditOf(world.admin, 'OFFBOARD_SHARES_REVOKED')).at(-1);
    expect(all?.metadata).toMatchObject({ totalRevoked: 4, reason: 'x'.repeat(300) });
    expect(all?.metadata).not.toHaveProperty('onlyInProjects');
  });

  it('can take access back while the vault is frozen, but not give any', async () => {
    const [lead, recipient] = [await member('ADMIN'), await newRecipient()];
    const own = await shareEverything(world, world.projectA.id, recipient);
    onTestFinished(await useSettings({ VAULT_READ_ONLY_MODE: 'true' }));
    const project = { scopeLevel: 'PROJECT', projectId: world.projectA.id };
    const share = { ...project, email: recipient.email, expiresAt: inAWeek().toISOString() };
    expect((await as(lead, 'post', '/api/v1/shares/scopes', share)).status).toBe(423);
    for (const kind of ALL_KINDS) {
      const item = `${KINDS[kind].item}/${own[kind]}`;
      expect([kind, (await as(lead, 'get', KINDS[kind].list)).status]).toEqual([kind, 200]);
      if (kind !== 'link') expect([kind, (await as(lead, 'patch', item, { permission: 'WRITE' })).status]).toEqual([kind, 423]);
      expect([kind, (await as(lead, 'delete', item)).status]).toEqual([kind, 200]);
    }
  });

  it('keeps these rights exactly as long as the role', async () => {
    const recipient = await newRecipient();
    const [lead, temporary, expired] = [
      await member('ADMIN'),
      await member('ADMIN', minutesFromNow(30)),
      await member('ADMIN', minutesFromNow(-1)),
    ];
    const revokeNew = async (by: Person) => {
      const { credential } = await shareEverything(world, world.projectA.id, recipient);
      const { status } = await as(by, 'delete', `/api/v1/shares/${credential}`);
      await prisma.credentialShare.deleteMany({ where: { id: credential } });
      await prisma.folderShare.deleteMany({ where: { sharedWithUserId: recipient.id } });
      await prisma.scopeShare.deleteMany({ where: { sharedWithUserId: recipient.id } });
      return status;
    };
    expect(await revokeNew(lead)).toBe(200);
    expect(await revokeNew(temporary)).toBe(200);
    expect(await revokeNew(expired)).toBe(403);

    await prisma.projectMember.updateMany({ where: { userId: lead.id }, data: { role: 'EDITOR' } });
    expect(await revokeNew(lead)).toBe(403);
    await prisma.projectMember.deleteMany({ where: { userId: temporary.id } });
    expect(await revokeNew(temporary)).toBe(403);
  });

  it('cannot use a share to keep access for the time after the role', async () => {
    const lead = await member('ADMIN');
    for (const person of [lead, world.admin]) {
      const own = await shareEverything(world, world.projectA.id, person);
      for (const kind of ['credential', 'folder', 'scope'] as const) {
        const before = await stored(kind, own[kind]);
        const item = `${KINDS[kind].item}/${own[kind]}`;
        for (const change of [{ permission: 'WRITE' }, { expiresAt: new Date(Date.now() + 20 * 24 * 3600 * 1000).toISOString() }]) {
          expect([kind, (await as(person, 'patch', item, change)).status]).toEqual([kind, 403]);
        }
        expect(await stored(kind, own[kind])).toEqual(before);
        // Giving it up is always possible
        expect([kind, (await as(person, 'delete', item)).status]).toEqual([kind, 200]);
      }
      expect(await auditOf(person, 'RBAC_DENIED')).toHaveLength(6);
    }
  });

  it('sees figures about the shares of the own projects only', async () => {
    const place = await createWorld();
    const [lead, recipient] = [await createPerson(place.tenant.id, 'USER'), await createPerson(place.tenant.id, 'USER')];
    await join(lead, place.projectA.id, 'ADMIN');
    for (const { id } of [place.projectA, place.projectB]) await shareEverything(place, id, recipient);
    await shareOrganization(recipient, place);

    const figures = async (person: Person, query = '') => {
      const { shares } = (await as(person, 'get', `/api/v1/organizations/${place.tenant.id}/analytics${query}`)).body;
      return [shares.grantedActive, shares.folderSharesActive, shares.scopeSharesActive];
    };
    const onlyA = `?projectId=${place.projectA.id}`;
    expect(await figures(lead)).toEqual([1, 1, 1]);
    expect(await figures(lead, onlyA)).toEqual([1, 1, 1]);
    expect(await figures(place.owner)).toEqual([2, 2, 3]);
    // The share of the whole organization opens this project, too
    expect(await figures(place.owner, onlyA)).toEqual([1, 1, 2]);
  });

  it('has no rights over the shares of a deleted project', async () => {
    const project = await prisma.project.create({
      data: { tenantId: world.tenant.id, name: 'gone', slug: `gone-${randomUUID()}`, environmentDefaults: ['dev'] },
    });
    const lead = await createPerson(world.tenant.id, 'USER');
    await join(lead, project.id, 'ADMIN');
    const { credential } = await shareEverything(world, project.id, await newRecipient());
    expect((await as(lead, 'get', '/api/v1/shares/granted')).body.data).toHaveLength(1);
    await prisma.project.update({ where: { id: project.id }, data: { isDeleted: true } });
    expect((await as(lead, 'get', '/api/v1/shares/granted')).status).toBe(403);
    expect((await as(lead, 'delete', `/api/v1/shares/${credential}`)).status).toBe(403);
  });
});

describe('Everybody else', () => {
  it('is refused every function for managing shares, and the refusal is recorded', async () => {
    const recipient = await newRecipient();
    const ids = await shareEverything(world, world.projectA.id, recipient);
    const change = { permission: 'WRITE', note: 'changed' };
    const share = { email: recipient.email, expiresAt: inAWeek().toISOString() };
    const calls: Array<[Method, string, object?]> = [
      ...ALL_KINDS.map((kind): [Method, string] => ['get', KINDS[kind].list]),
      ...ALL_KINDS.map((kind): [Method, string] => ['delete', `${KINDS[kind].item}/${ids[kind]}`]),
      ...ALL_KINDS.filter(kind => kind !== 'link').map((kind): [Method, string, object] => ['patch', `${KINDS[kind].item}/${ids[kind]}`, change]),
      ['get', '/api/v1/shares/recipients'],
      ['post', '/api/v1/shares/scopes', { ...share, scopeLevel: 'PROJECT', projectId: world.projectA.id }],
      ['post', '/api/v1/shares/scopes', { ...share, scopeLevel: 'TENANT' }],
      ['post', '/api/v1/shares/revoke-user', { userId: recipient.id }],
    ];

    // Sees every project and is even ADMIN of one, but the organization did not give the right to share
    const withoutRight = await personWith(['read_secrets', 'manage_secrets', 'manage_projects', 'access_all_projects']);
    await join(withoutRight, world.projectA.id, 'ADMIN');
    const people: Record<string, Person> = {
      'project VIEWER': await member('VIEWER'),
      'project EDITOR': await member('EDITOR'),
      'without a project': await createPerson(world.tenant.id, 'USER'),
      auditor: await createPerson(world.tenant.id, 'AUDITOR'),
      'custom role without the right': withoutRight,
    };

    const before = await Promise.all(ALL_KINDS.map(kind => stored(kind, ids[kind])));
    for (const [name, person] of Object.entries(people)) {
      await clearRateLimits();
      for (const [method, path, body] of calls) {
        const { status } = await as(person, method, path, body);
        expect([name, method, path, status]).toEqual([name, method, path, 403]);
      }
      expect([name, (await auditOf(person, 'RBAC_DENIED')).length]).toEqual([name, calls.length]);
    }

    const machine = await createPassport(world.tenant.id, world.projectA.id, ['*:*']);
    for (const [method, path, body] of calls) {
      const answer = await send(passport(machine.token), method, path, body);
      expect([method, path, answer.status, answer.body.code]).toEqual([method, path, 403, 'MACHINE_NOT_ALLOWED']);
    }
    for (const [method, path, body] of calls) {
      expect([method, path, (await send({}, method, path, body)).status]).toEqual([method, path, 401]);
    }
    expect(await Promise.all(ALL_KINDS.map(kind => stored(kind, ids[kind])))).toEqual(before);
  });

  it('includes administrators whose organization took the right away from their role', async () => {
    const override = await prisma.builtinRoleOverride.create({
      data: { tenantId: world.tenant.id, roleKey: 'ADMIN', permissions: ['read_secrets', 'manage_secrets', 'manage_projects'] },
    });
    onTestFinished(async () => void (await prisma.builtinRoleOverride.delete({ where: { id: override.id } })));
    const person = await createPerson(world.tenant.id, 'ADMIN');
    await join(person, world.projectA.id, 'ADMIN');
    const { credential } = await shareEverything(world, world.projectA.id, await newRecipient());
    expect((await as(person, 'get', '/api/v1/shares/granted')).status).toBe(403);
    expect((await as(person, 'delete', `/api/v1/shares/${credential}`)).status).toBe(403);
  });
});

describe('People who may share in the organization', () => {
  it('still manage the shares of every project, or with a limited role those of their projects', async () => {
    const recipient = await newRecipient();
    const [inA, inB] = [await shareEverything(world, world.projectA.id, recipient), await shareEverything(world, world.projectB.id, recipient)];
    const everywhere = (await shareOrganization(recipient)).id;
    const limited = await personWith(['read_secrets', 'share_secrets']);
    await join(limited, world.projectA.id, 'VIEWER');
    const unlimited = await personWith(['read_secrets', 'share_secrets', 'access_all_projects']);

    const scopesOf = async (person: Person) =>
      (await as(person, 'get', KINDS.scope.list)).body.data.map((entry: { id: string }) => entry.id);
    for (const person of [world.owner, world.admin, unlimited]) {
      expect(await scopesOf(person)).toEqual(expect.arrayContaining([inA.scope, inB.scope, everywhere]));
    }
    expect(await scopesOf(limited)).toContain(inA.scope);
    expect(await scopesOf(limited)).not.toContain(inB.scope);
    expect(await scopesOf(limited)).not.toContain(everywhere);

    expect((await as(limited, 'delete', `/api/v1/shares/${inB.credential}`)).status).toBe(404);
    expect((await as(limited, 'delete', `/api/v1/shares/${inA.credential}`)).status).toBe(200);
    expect((await as(unlimited, 'delete', `/api/v1/shares/scopes/${everywhere}`)).status).toBe(200);
    expect((await as(world.admin, 'delete', `/api/v1/shares/external/${inB.link}`)).status).toBe(200);
  });

  it('are the same people for whom the web app shows the buttons', async () => {
    const temporary = await member('ADMIN', minutesFromNow(30));
    const [limited, blocked, all] = [
      await personWith(['read_secrets', 'share_secrets']),
      await personWith(['read_secrets', 'manage_projects']),
      await personWith(['read_secrets', 'share_secrets', 'access_all_projects']),
    ];
    for (const person of [limited, blocked]) await join(person, world.projectA.id, 'ADMIN');
    const inBoth = await member('ADMIN');
    await join(inBoth, world.projectB.id, 'ADMIN');
    // Project A, project B, and the whole organization at once
    const people: Array<[string, Person, boolean, boolean, boolean]> = [
      ['owner', world.owner, true, true, true],
      ['administrator', world.admin, true, true, true],
      ['auditor', await createPerson(world.tenant.id, 'AUDITOR'), false, false, false],
      ['project ADMIN', await member('ADMIN'), true, false, false],
      ['project ADMIN in every project', inBoth, true, true, false],
      ['temporary project ADMIN', temporary, true, false, false],
      ['project EDITOR', await member('EDITOR'), false, false, false],
      ['project VIEWER', await member('VIEWER'), false, false, false],
      ['limited custom role', limited, true, false, false],
      ['custom role without the right', blocked, false, false, false],
      ['custom role for all projects', all, true, true, true],
    ];
    const secrets = {
      A: await createSecret(world.tenant.id, world.projectA.id, 'dev', 'BUTTON_A', 'value'),
      B: await createSecret(world.tenant.id, world.projectB.id, 'dev', 'BUTTON_B', 'value'),
    };
    for (const [name, person, inA, inB, everywhere] of people) {
      const [organization] = (await as(person, 'get', '/api/v1/auth/me')).body.organizations;
      const projects: Array<{ id: string; canShare: boolean }> = organization.projects;
      const shown = (id: string) => projects.find(project => project.id === id)?.canShare ?? false;
      expect([name, shown(world.projectA.id), shown(world.projectB.id), organization.canShare]).toEqual([name, inA, inB, everywhere]);
      const created = await as(person, 'post', '/api/v1/shares/scopes', {
        scopeLevel: 'TENANT',
        email: (await newRecipient()).email,
        expiresAt: minutesFromNow(20).toISOString(),
      });
      expect([name, created.status]).toEqual([name, everywhere ? 201 : 403]);
      for (const [projectId, secretId, allowed] of [
        [world.projectA.id, secrets.A.id, inA],
        [world.projectB.id, secrets.B.id, inB],
      ]) {
        const { status } = await as(person, 'get', `/api/v1/vault/${projectId}/secrets/${secretId}/shares`);
        expect([name, status]).toEqual([name, allowed ? 200 : 403]);
      }
    }
  });
});

it('trying out addresses with project shares is limited like with other shares', async () => {
  const lead = await member('ADMIN');
  const attempt = () =>
    as(lead, 'post', '/api/v1/shares/scopes', {
      scopeLevel: 'PROJECT',
      projectId: world.projectA.id,
      email: `${randomUUID()}@nobody.test`,
      expiresAt: inAWeek().toISOString(),
    });
  for (let i = 0; i < 30; i++) expect((await attempt()).status).toBe(404);
  expect((await attempt()).status).toBe(429);
});
