import { randomUUID } from 'crypto';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import database from '../../src/lib/prisma';
import * as audit from '../../src/services/audit.service';
import { secretService } from '../../src/services/secret-service';
import { webhookService } from '../../src/services/webhook.service';
import { FileCredential, readCredentialFile } from '../../src/utils/credential-file';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  createPassport,
  createPerson,
  createProject,
  createSecret,
  createWorld,
  newClient,
  passport,
  Person,
  prisma,
  request,
  useSettings,
} from '../helpers/world';

const PASSPHRASE = 'a long passphrase for exports';
const URL = '/api/v1/transfers/export';

type World = Awaited<ReturnType<typeof createWorld>>;
let world: World;
let foreign: World;
/** Names of the credentials in project A and B, by environment and folder. */
const names = {
  a: ['A_DEV', 'A_PROD', 'A_WEB', 'A_WEB_DB', 'A_SIMILAR'],
  b: ['B_DEV'],
};
const ids: Record<string, string> = {};
const restore: Array<() => Promise<void>> = [];

beforeAll(async () => {
  await resetDatabase();
  world = await createWorld();
  foreign = await createWorld();
  const places: Array<[string, string, string, string]> = [
    [world.projectA.id, 'dev', '', 'A_DEV'],
    [world.projectA.id, 'prod', '', 'A_PROD'],
    [world.projectA.id, 'dev', 'web_app', 'A_WEB'],
    [world.projectA.id, 'dev', 'web_app/db', 'A_WEB_DB'],
    [world.projectA.id, 'dev', 'web-app/db', 'A_SIMILAR'],
    [world.projectB.id, 'dev', '', 'B_DEV'],
  ];
  for (const [projectId, environment, folderPath, name] of places) {
    const { id } = await createSecret(world.tenant.id, projectId, environment, name, `secret-of-${name}`);
    await prisma.secret.update({ where: { id }, data: { folderPath } });
    ids[name] = id;
  }
  ids.FOREIGN = (await createSecret(foreign.tenant.id, foreign.projectA.id, 'dev', 'FOREIGN', 'secret-of-FOREIGN')).id;
  const { id } = await createSecret(world.tenant.id, world.projectA.id, 'dev', 'A_DELETED', 'secret-of-A_DELETED');
  await prisma.secret.update({ where: { id }, data: { isDeleted: true } });
  ids.A_DELETED = id;
});
afterEach(async () => {
  vi.restoreAllMocks();
  while (restore.length > 0) await restore.pop()?.();
});
afterAll(async () => {
  await resetDatabase();
  await prisma.$disconnect();
});

const post = (person: Person, path: string, body: object) =>
  request(app).post(path).set({ ...bearer(person.token), ...newClient() }).send(body);
const takeOut = (person: Person, scope: object, options: object = { format: 'encrypted', passphrase: PASSPHRASE }) =>
  post(person, URL, { scope, ...options });
const allow = async (mode: string) => void restore.push(await useSettings({ CREDENTIAL_EXPORT_MODE: mode }));
const READABLE = { reason: 'Moving to a new server' };

async function read(res: request.Response): Promise<FileCredential[]> {
  expect([res.status, res.body.error]).toEqual([200, undefined]);
  const { rows } = await readCredentialFile((res.body as Buffer).toString('utf8'), PASSPHRASE);
  expect(rows.flatMap(row => row.problems)).toEqual([]);
  return rows.map(row => row.credential);
}
const namesIn = async (res: request.Response) => (await read(res)).map(credential => credential.name).sort();

const inProject = (projectId: string) => ({ kind: 'PROJECT', projectId });
const ORGANIZATION = { kind: 'ORGANIZATION' };
const auditOf = (action: string, actorId?: string) =>
  prisma.auditLog.findMany({ where: { tenantId: world.tenant.id, action, actorId }, orderBy: { sequence: 'asc' } });

async function member(role: string, extra: Record<string, unknown> = {}): Promise<Person> {
  const person = await createPerson(world.tenant.id, 'USER');
  await prisma.projectMember.create({ data: { userId: person.id, projectId: world.projectA.id, role: role as never, ...extra } });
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

describe('who may export credentials', () => {
  it('owners and administrators may export everything in their own organization', async () => {
    for (const person of [world.owner, world.admin]) {
      expect(await namesIn(await takeOut(person, ORGANIZATION))).toEqual([...names.a, ...names.b].sort());
      expect((await takeOut(person, inProject(foreign.projectA.id))).status).toBe(404);
    }
  });

  it('a project administrator may export that project and nothing else', async () => {
    const person = await member('ADMIN');
    expect(await namesIn(await takeOut(person, inProject(world.projectA.id)))).toEqual([...names.a].sort());
    expect(await namesIn(await takeOut(person, ORGANIZATION))).toEqual([...names.a].sort());
    expect((await takeOut(person, inProject(world.projectB.id))).status).toBe(403);
  });

  it.each(['EDITOR', 'VIEWER'])('the project role %s is not enough, and the attempt is recorded', async role => {
    const person = await member(role);
    for (const scope of [
      inProject(world.projectA.id),
      { kind: 'CREDENTIALS', projectId: world.projectA.id, secretIds: [ids.A_DEV] },
      { kind: 'FOLDER', projectId: world.projectA.id, environment: 'dev', folderPath: 'web_app' },
      { kind: 'ENVIRONMENT', projectId: world.projectA.id, environment: 'dev' },
      ORGANIZATION,
    ]) {
      const res = await takeOut(person, scope);
      expect([scope.kind, res.status, res.body.code]).toEqual([scope.kind, 403, 'EXPORT_NOT_ALLOWED']);
      expect((await post(person, `${URL}/preview`, { scope })).status).toBe(403);
    }
    expect(await auditOf('CREDENTIAL_EXPORT_DENIED', person.id)).toHaveLength(5);
    expect(await auditOf('ACCESS_VALUE', person.id)).toHaveLength(0);
  });

  it('the web app is told exactly which projects can be exported', async () => {
    const rights = ['read_secrets', 'export_secrets'];
    const withRole = async (permissions: string[]) => {
      const person = await personWith(permissions);
      await prisma.projectMember.create({ data: { userId: person.id, projectId: world.projectA.id, role: 'VIEWER' } });
      return person;
    };
    const inOneHour = new Date(Date.now() + 3_600_000);
    const people: Record<string, [Person, number]> = {
      owner: [world.owner, 2],
      admin: [world.admin, 2],
      auditor: [await createPerson(world.tenant.id, 'AUDITOR'), 0],
      'project ADMIN': [await member('ADMIN'), 1],
      'project EDITOR': [await member('EDITOR'), 0],
      'temporary project ADMIN': [await member('ADMIN', { jitExpiresAt: inOneHour }), 0],
      'custom role for every project': [await withRole([...rights, 'access_all_projects']), 2],
      'custom role for own projects': [await withRole(rights), 1],
      'custom role without exporting': [await withRole(['read_secrets', 'access_all_projects']), 0],
    };
    for (const [who, [person, expected]] of Object.entries(people)) {
      const res = await request(app).get('/api/v1/organizations').set({ ...bearer(person.token), ...newClient() });
      const projects = res.body.data.find((org: { id: string }) => org.id === world.tenant.id).projects;
      let exportable = 0;
      for (const { id, canExport } of projects as Array<{ id: string; canExport: boolean }>) {
        const preview = await post(person, `${URL}/preview`, { scope: inProject(id) });
        expect([who, id, canExport]).toEqual([who, id, preview.status === 200]);
        if (canExport) exportable += 1;
      }
      expect([who, exportable]).toEqual([who, expected]);
    }

    await allow('DISABLED');
    const res = await request(app).get('/api/v1/organizations').set({ ...bearer(world.owner.token), ...newClient() });
    expect(res.body.data[0].projects.map((project: { canExport: boolean }) => project.canExport)).toEqual([false, false]);
  });

  it('a role needs both the right to read and the right to export', async () => {
    const all = ['access_all_projects', 'read_secrets', 'manage_secrets', 'delete_secrets', 'share_secrets', 'export_secrets'];
    expect((await takeOut(await personWith(all), ORGANIZATION)).status).toBe(200);
    for (const missing of ['read_secrets', 'export_secrets']) {
      const person = await personWith(all.filter(permission => permission !== missing));
      expect([missing, (await takeOut(person, ORGANIZATION)).status]).toEqual([missing, 403]);
      expect([missing, (await takeOut(person, inProject(world.projectA.id))).status]).toEqual([missing, 403]);
    }
    const auditor = await createPerson(world.tenant.id, 'AUDITOR');
    expect((await takeOut(auditor, ORGANIZATION)).status).toBe(403);
  });

  it('temporary access does not include taking a copy that outlives it', async () => {
    const person = await member('ADMIN', { jitExpiresAt: new Date(Date.now() + 3_600_000) });
    const read = await request(app).get(`/api/v1/vault/${world.projectA.id}/environments/dev/secrets`).set(bearer(person.token));
    expect(read.status).toBe(200);
    const res = await takeOut(person, inProject(world.projectA.id));
    expect([res.status, res.body.code]).toEqual([403, 'EXPORT_TEMPORARY_ACCESS']);
    expect((await takeOut(person, ORGANIZATION)).status).toBe(403);
  });

  it('nothing that was only shared can be exported', async () => {
    const person = await createPerson(world.tenant.id, 'USER');
    const share = {
      tenantId: world.tenant.id,
      sharedWithUserId: person.id,
      sharedByUserId: world.owner.id,
      permission: 'WRITE' as const,
      expiresAt: new Date(Date.now() + 3_600_000),
    };
    await prisma.credentialShare.create({ data: { ...share, projectId: world.projectA.id, secretId: ids.A_DEV } });
    await prisma.folderShare.create({ data: { ...share, projectId: world.projectA.id, environment: 'dev', folderPath: 'web_app' } });
    await prisma.scopeShare.create({ data: { ...share, scopeLevel: 'TENANT' } });
    for (const scope of [
      ORGANIZATION,
      inProject(world.projectA.id),
      { kind: 'FOLDER', projectId: world.projectA.id, environment: 'dev', folderPath: 'web_app' },
      { kind: 'CREDENTIALS', projectId: world.projectA.id, secretIds: [ids.A_DEV] },
    ]) {
      expect([scope.kind, (await takeOut(person, scope)).status]).toEqual([scope.kind, 403]);
    }
    // A member who may export gets the project, but not what others shared from another one
    const admin = await member('ADMIN');
    await prisma.scopeShare.create({
      data: { ...share, sharedWithUserId: admin.id, scopeLevel: 'PROJECT', projectId: world.projectB.id },
    });
    expect(await namesIn(await takeOut(admin, ORGANIZATION))).toEqual([...names.a].sort());
  });

  it('programs cannot export', async () => {
    const { token } = await createPassport(world.tenant.id, world.projectA.id, ['*:read', '*:write']);
    const res = await request(app)
      .post(URL)
      .set({ ...passport(token), ...newClient() })
      .send({ scope: inProject(world.projectA.id), format: 'encrypted', passphrase: PASSPHRASE });
    expect(res.status).toBe(403);
  });

  it('needs a recent sign-in, and stops while the vault is frozen', async () => {
    const person = await createPerson(world.tenant.id, 'ADMIN');
    await prisma.userSession.updateMany({
      where: { userId: person.id },
      data: { reauthenticatedAt: new Date(Date.now() - 11 * 60_000) },
    });
    const old = await takeOut(person, ORGANIZATION);
    expect([old.status, old.body.code]).toEqual([403, 'REAUTH_REQUIRED']);

    restore.push(await useSettings({ VAULT_READ_ONLY_MODE: 'true' }));
    expect((await takeOut(world.owner, ORGANIZATION)).status).toBe(423);
  });
});

describe('what an export contains', () => {
  const folder = (folderPath: string, includeSubfolders?: boolean) => ({
    kind: 'FOLDER', projectId: world.projectA.id, environment: 'dev', folderPath, includeSubfolders,
  });

  it('exactly the chosen part, never deleted credentials or a folder with a similar name', async () => {
    const chosen: Array<[object, string[]]> = [
      [{ kind: 'CREDENTIALS', projectId: world.projectA.id, secretIds: [ids.A_DEV, ids.A_WEB_DB, ids.A_DEV] }, ['A_DEV', 'A_WEB_DB']],
      [folder('web_app'), ['A_WEB', 'A_WEB_DB']],
      [folder('web_app', false), ['A_WEB']],
      [folder('', false), ['A_DEV']],
      [folder(''), ['A_DEV', 'A_SIMILAR', 'A_WEB', 'A_WEB_DB']],
      [{ kind: 'ENVIRONMENT', projectId: world.projectA.id, environment: 'PROD' }, ['A_PROD']],
      [inProject(world.projectB.id), ['B_DEV']],
    ];
    for (const [scope, expected] of chosen) {
      expect(await namesIn(await takeOut(world.owner, scope))).toEqual(expected);
      const preview = await post(world.owner, `${URL}/preview`, { scope });
      expect([preview.status, preview.body.total]).toEqual([200, expected.length]);
      expect(JSON.stringify(preview.body)).not.toContain('secret-of');
    }
  });

  it('refuses a selection with a credential from anywhere else', async () => {
    for (const secretId of [ids.B_DEV, ids.FOREIGN, ids.A_DELETED, randomUUID()]) {
      const scope = { kind: 'CREDENTIALS', projectId: world.projectA.id, secretIds: [ids.A_DEV, secretId] };
      const res = await takeOut(world.owner, scope);
      expect(res.status).toBe(404);
      expect(JSON.stringify(res.body)).not.toContain('secret-of');
      expect((await post(world.owner, `${URL}/preview`, { scope })).status).toBe(404);
    }
  });

  it('is unreadable without the passphrase and complete with it', async () => {
    const res = await takeOut(world.owner, inProject(world.projectA.id));
    const text = (res.body as Buffer).toString('utf8');
    for (const word of ['secret-of', 'A_DEV', 'web_app', 'alpha']) expect(text).not.toContain(word);
    expect(await read(res)).toContainEqual({
      project: 'alpha', environment: 'dev', folder: 'web_app/db', name: 'A_WEB_DB', type: 'ENV_VAR', value: 'secret-of-A_WEB_DB',
    });
    expect(res.headers['content-disposition']).toMatch(/^attachment; filename="infra-vault-alpha-\d{8}-[0-9a-f]{8}\.ivexport"$/);
    expect(res.headers['cache-control']).toBe('no-store, no-transform');
  });

  it('accepts no weak passphrase', async () => {
    for (const passphrase of [undefined, 'too short', 'aaaaaaaaaaaaaaaaaaaa']) {
      expect((await takeOut(world.owner, ORGANIZATION, { format: 'encrypted', passphrase })).status).toBe(400);
    }
  });

  it('is only readable when a platform administrator allows it, and with a reason', async () => {
    const scope = { kind: 'ENVIRONMENT', projectId: world.projectA.id, environment: 'prod' };
    for (const format of ['json', 'csv', 'env']) {
      const res = await takeOut(world.owner, scope, { format, ...READABLE });
      expect([format, res.status, res.body.code]).toEqual([format, 403, 'EXPORT_ENCRYPTED_ONLY']);
    }
    await allow('ALLOW_PLAINTEXT');
    for (const format of ['json', 'csv', 'env']) {
      expect((await takeOut(world.owner, scope, { format })).status).toBe(400);
      expect(await namesIn(await takeOut(world.owner, scope, { format, ...READABLE }))).toEqual(['A_PROD']);
    }
    await allow('DISABLED');
    const res = await takeOut(world.owner, scope);
    expect([res.status, res.body.code]).toEqual([403, 'EXPORT_DISABLED']);
    const preview = await post(world.owner, `${URL}/preview`, { scope });
    expect(preview.body.formats.map((entry: { allowed: boolean }) => entry.allowed)).toEqual([false, false, false, false]);
  });

  it('writes a .env file only when every variable has one meaning', async () => {
    await allow('ALLOW_PLAINTEXT');
    const project = await createProject(world.tenant.id, 'services');
    const root = await createSecret(world.tenant.id, project.id, 'dev', 'HOST', 'db.internal');
    await createSecret(world.tenant.id, project.id, 'dev', 'DB_URL', 'postgres://${HOST}/shop # 1');
    const asEnv = { format: 'env', ...READABLE };
    expect(await read(await takeOut(world.owner, inProject(project.id), asEnv))).toEqual([
      { name: 'DB_URL', value: 'postgres://db.internal/shop # 1' },
      { name: 'HOST', value: 'db.internal' },
    ]);

    const twin = await createSecret(world.tenant.id, project.id, 'staging', 'HOST', 'other.internal');
    expect((await takeOut(world.owner, inProject(project.id), asEnv)).body.error).toContain('one environment');
    await prisma.secret.update({ where: { id: root.id }, data: { folderPath: 'a' } });
    await prisma.secret.update({ where: { id: twin.id }, data: { folderPath: 'b', environment: 'dev' } });
    const res = await takeOut(world.owner, inProject(project.id), asEnv);
    expect([res.status, res.body.error]).toEqual([422, expect.stringContaining('the same variable HOST')]);

    // A few short credentials can refer to a long one many times
    await createSecret(world.tenant.id, project.id, 'prod', 'LONG', 'x'.repeat(16_000));
    for (let index = 0; index < 20; index += 1) {
      await createSecret(world.tenant.id, project.id, 'prod', `MANY_${index}`, '${LONG}'.repeat(60));
    }
    const inProd = { kind: 'ENVIRONMENT', projectId: project.id, environment: 'prod' };
    const resolve = vi.spyOn(secretService, 'resolveReferences');
    expect((await takeOut(world.owner, inProd, asEnv)).body.code).toBe('EXPORT_TOO_LARGE');
    expect(resolve.mock.calls.length).toBeLessThan(10);
  });

  it('names every project so that an import finds the same one', async () => {
    const other = await createWorld();
    const [{ slug }] = [other.projectA];
    const unclear = [slug, slug.toUpperCase(), other.projectB.id, 'Twice', 'TWICE', '# comment'];
    const projects = await Promise.all(unclear.map(name => prisma.project.create({ data: { tenantId: other.tenant.id, name, slug: randomUUID() } })));
    await Promise.all([other.projectA, ...projects].map(({ id }, index) => createSecret(other.tenant.id, id, 'dev', `KEY_${index}`, 'x')));
    const file = await read(await takeOut(other.owner, { kind: 'ORGANIZATION' }));
    const labels = new Map(file.map(({ name, project }) => [name, project]));
    expect([0, 1, 2, 3, 4, 5, 6].map(index => labels.get(`KEY_${index}`))).toEqual(['alpha', ...projects.map(project => project.slug)]);

    // The short name of the first "Twice" becomes the name of another project
    await prisma.project.update({ where: { id: projects[5].id }, data: { name: projects[3].slug } });
    const again = await read(await takeOut(other.owner, { kind: 'ORGANIZATION' }));
    expect(again.find(({ name }) => name === 'KEY_4')?.project).toBe(projects[3].id);
  });

  it('also records the credentials whose values come into the file through a reference', async () => {
    await allow('ALLOW_PLAINTEXT');
    const project = await createProject(world.tenant.id, 'references');
    const hidden = await createSecret(world.tenant.id, project.id, 'dev', 'ROOT_PASSWORD', 'secret-of-ROOT');
    const via = await createSecret(world.tenant.id, project.id, 'dev', 'HARMLESS', '${ROOT_PASSWORD}');
    const chosen = await createSecret(world.tenant.id, project.id, 'dev', 'URL', 'https://${HARMLESS}@example.test');
    const person = await member('ADMIN', { projectId: project.id });
    const scope = { kind: 'CREDENTIALS', projectId: project.id, secretIds: [chosen.id] };
    const res = await takeOut(person, scope, { format: 'env', ...READABLE });
    expect(await read(res)).toEqual([{ name: 'URL', value: 'https://secret-of-ROOT@example.test' }]);

    const recorded = (await auditOf('ACCESS_VALUE', person.id)).map(({ metadata }) => (metadata as { secretId: string }).secretId);
    expect(recorded.sort()).toEqual([hidden.id, via.id, chosen.id].sort());
    expect((await auditOf('CREDENTIAL_EXPORT', person.id))[0].metadata).toMatchObject({ credentialCount: 3 });
  });

  it('names the credential that cannot be decrypted instead of leaving it out', async () => {
    const project = await createProject(world.tenant.id, 'damaged');
    await createSecret(world.tenant.id, project.id, 'dev', 'GOOD', 'secret-of-GOOD');
    const bad = await createSecret(world.tenant.id, project.id, 'dev', 'BAD', 'secret-of-BAD');
    await prisma.secret.update({ where: { id: bad.id }, data: { encryptedData: 'AAAA' } });
    const res = await takeOut(world.owner, inProject(project.id));
    expect([res.status, res.body.error]).toEqual([422, expect.stringContaining('"BAD" in damaged / dev')]);
    expect((await takeOut(world.owner, inProject((await createProject(world.tenant.id, 'empty')).id))).body.code).toBe('NOTHING_TO_EXPORT');
  });
});

describe('the audit log of exports', () => {
  it('names every credential that left the vault, without values, in an unbroken chain', async () => {
    const person = await member('ADMIN');
    const alerts = vi.spyOn(webhookService, 'dispatchEvent').mockResolvedValue();
    const res = await takeOut(person, inProject(world.projectA.id), { format: 'encrypted', passphrase: PASSPHRASE, reason: 'Backup' });
    const file = await readCredentialFile((res.body as Buffer).toString('utf8'), PASSPHRASE);

    const [summary] = await auditOf('CREDENTIAL_EXPORT', person.id);
    expect(summary).toMatchObject({
      projectId: world.projectA.id,
      resourceId: file.exportId,
      metadata: { kind: 'PROJECT', format: 'encrypted', reason: 'Backup', credentialCount: 5, projectCount: 1 },
    });
    const single = await auditOf('ACCESS_VALUE', person.id);
    expect(single.map(entry => entry.resourceId).sort()).toEqual([...names.a].sort());
    for (const entry of single) {
      expect(entry.metadata).toMatchObject({ via: 'EXPORT', transferId: file.exportId, secretId: ids[entry.resourceId] });
    }
    expect(JSON.stringify([summary, ...single])).not.toMatch(/secret-of|passphrase/);
    expect(await audit.verifyAuditChain(world.tenant.id)).toMatchObject({ valid: true });
    // One alert for the file, not one for each credential in it
    expect(alerts.mock.calls.map(([, action]) => action)).toEqual(['CREDENTIAL_EXPORT']);
  });

  it('there is no file when the export cannot be recorded', async () => {
    vi.spyOn(database, '$transaction').mockRejectedValue(new Error('database is read-only'));
    const res = await takeOut(world.owner, inProject(world.projectA.id));
    expect([res.status, res.body.error]).toEqual([500, expect.stringContaining('No file was created')]);
  });

  it('is summed up for people who may read it', async () => {
    const fresh = await createWorld();
    await createSecret(fresh.tenant.id, fresh.projectA.id, 'dev', 'ONE', '1');
    await createSecret(fresh.tenant.id, fresh.projectA.id, 'dev', 'TWO', '2');
    await createSecret(fresh.tenant.id, fresh.projectB.id, 'dev', 'THREE', '3');
    await allow('ALLOW_PLAINTEXT');
    await takeOut(fresh.owner, ORGANIZATION);
    await takeOut(fresh.owner, inProject(fresh.projectB.id), { format: 'json', ...READABLE });
    const viewer = fresh.viewer;
    await prisma.projectMember.create({ data: { userId: viewer.id, projectId: fresh.projectA.id, role: 'VIEWER' } });
    await takeOut(viewer, inProject(fresh.projectA.id));

    const figures = async (person: Person, query = '') =>
      (await request(app).get(`/api/v1/organizations/${fresh.tenant.id}/analytics${query}`).set({ ...bearer(person.token), ...newClient() })).body;
    expect((await figures(fresh.owner)).transfers).toEqual({
      days: 30,
      exports: { files: 2, credentials: 4, readableFiles: 1 },
      imports: { files: 0, credentials: 0 },
      refused: 1,
    });
    // An export of the whole organization counts for each project in it
    expect((await figures(fresh.owner, `?projectId=${fresh.projectA.id}`)).transfers).toMatchObject({
      exports: { files: 1, credentials: 2, readableFiles: 0 },
      refused: 1,
    });
    const { audit: log } = await figures(fresh.owner);
    expect(log.byAction).toContainEqual({ action: 'ACCESS_VALUE', count: 4 });
    expect(log.recent14dCount).toBe(log.totalCount);
    expect((await figures(viewer)).transfers).toBeNull();
  });
});
