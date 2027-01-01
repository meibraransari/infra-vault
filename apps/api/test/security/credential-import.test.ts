import { randomUUID } from 'crypto';
import { readFileSync } from 'fs';
import http from 'http';
import type { AddressInfo } from 'net';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import database from '../../src/lib/prisma';
import * as audit from '../../src/services/audit.service';
import { encodeSecretPayload } from '../../src/services/secret-content';
import { secretService } from '../../src/services/secret-service';
import { webhookService } from '../../src/services/webhook.service';
import { FileCredential, readCredentialFile, writeCsv, writeJson } from '../../src/utils/credential-file';
import { EXECUTION_VARIABLES } from '../../src/utils/runtime-bundle';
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

const URL = '/api/v1/transfers/import';
const PASSPHRASE = 'a long passphrase for imports';

type World = Awaited<ReturnType<typeof createWorld>>;
let world: World;
let foreign: World;
const restore: Array<() => Promise<void>> = [];

beforeAll(async () => {
  await resetDatabase();
  world = await createWorld();
  foreign = await createWorld();
});
afterEach(async () => {
  vi.restoreAllMocks();
  while (restore.length > 0) await restore.pop()?.();
});
afterAll(async () => {
  await resetDatabase();
  await prisma.$disconnect();
});

type Options = Record<string, unknown>;
const post = (person: Person, path: string, body: object) =>
  request(app).post(path).set({ ...bearer(person.token), ...newClient() }).send(body);
const check = (person: Person, content: string, options: Options = {}) => post(person, `${URL}/preview`, { content, ...options });
const asJson = (...credentials: FileCredential[]) => writeJson(credentials, randomUUID());
const variable = (project: string, name: string, extra: FileCredential = {}): FileCredential => ({
  project, environment: 'dev', name, type: 'ENV_VAR', value: `secret-of-${name}`, ...extra,
});

/** Checks a file and imports it, confirming whatever `confirm` says. */
async function bringIn(person: Person, content: string, options: Options = {}, confirm: Options = {}) {
  const preview = await check(person, content, options);
  expect([preview.status, preview.body.error]).toEqual([200, undefined]);
  return post(person, URL, { content, ...options, ...confirm, planDigest: preview.body.planDigest });
}
const CONFIRM_ALL = { createProjects: true, createEnvironments: true, changeProtected: true };

const problemsOf = (preview: request.Response): string[] => preview.body.rows.flatMap((row: { problems: string[] }) => row.problems);
const hintsOf = (preview: request.Response): string[][] => preview.body.rows.map((row: { hints: string[] }) => row.hints);
const actionsOf = (preview: request.Response): string[] => preview.body.rows.map((row: { action: string }) => row.action);
const countSecrets = () => prisma.secret.count({ where: { tenantId: world.tenant.id } });
const auditOf = (action: string, actorId: string) =>
  prisma.auditLog.findMany({ where: { tenantId: world.tenant.id, action, actorId }, orderBy: { sequence: 'asc' } });

/** The stored credential by name, decrypted. */
async function stored(projectId: string, name: string) {
  const row = await prisma.secret.findFirstOrThrow({ where: { projectId, name, isDeleted: false } });
  for await (const { secret } of secretService.openMany(row.tenantId, [row.id])) return { ...row, ...secret };
  throw new Error('not found');
}

async function save(projectId: string, name: string, credentialType: string, value: string) {
  const { id } = await createSecret(world.tenant.id, projectId, 'dev', name, value);
  return prisma.secret.update({ where: { id }, data: { credentialType } });
}
async function member(projectId: string, role: string, extra: Options = {}): Promise<Person> {
  const person = await createPerson(world.tenant.id, 'USER');
  await prisma.projectMember.create({ data: { userId: person.id, projectId, role: role as never, ...extra } });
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

describe('importing a template', () => {
  const columnsOf = (template: string) => template.replace('\uFEFF', '').split('\r\n')[0].split(',');

  it('creates what people filled in, with folders, and the examples stay out', async () => {
    const template = await request(app).get('/api/v1/transfers/template').set(bearer(world.viewer.token));
    expect(template.status).toBe(200);
    expect(template.headers['content-disposition']).toBe('attachment; filename="infra-vault-import-template.csv"');
    const text = (template.body as Buffer).toString('utf8');
    const columns = columnsOf(text);
    const line = (cells: Record<string, string>) => columns.map(column => cells[column] ?? '').join(',');
    const filled = [
      text.trimEnd(),
      line({ project: 'alpha', environment: 'dev', folder: 'shop/db', name: 'MAIN_DB', type: 'postgres', host: 'db', port: '5432', username: 'shop', password: 'p4ss', owner: 'team' }),
      line({ name: 'API_URL', value: 'https://example.test' }),
    ].join('\r\n');

    const target = { projectId: world.projectB.id, environment: 'dev', folderPath: 'inbox', fileName: 'my.csv' };
    const before = await countSecrets();
    const preview = await check(world.owner, filled, target);
    expect(preview.body.rows).toMatchObject([
      { project: 'alpha', environment: 'dev', folder: 'shop/db', name: 'MAIN_DB', type: 'POSTGRES', action: 'CREATE', problems: [] },
      { project: 'beta', environment: 'dev', folder: 'inbox', name: 'API_URL', type: 'ENV_VAR', action: 'CREATE', problems: [] },
    ]);
    expect(JSON.stringify(preview.body)).not.toMatch(/p4ss|example\.test/);
    expect(await countSecrets()).toBe(before);
    expect(await prisma.vaultFolder.count({ where: { projectId: world.projectA.id } })).toBe(0);

    const done = await bringIn(world.owner, filled, target);
    expect([done.status, done.body.totals.CREATE]).toEqual([201, 2]);
    expect(await stored(world.projectA.id, 'MAIN_DB')).toMatchObject({
      folderPath: 'shop/db', credentialType: 'POSTGRES', version: 1, metadata: { owner: 'team' },
      payload: { host: 'db', port: '5432', username: 'shop', password: 'p4ss' },
    });
    expect(await stored(world.projectB.id, 'API_URL')).toMatchObject({ folderPath: 'inbox', value: 'https://example.test' });
    const folders = await prisma.vaultFolder.findMany({ where: { projectId: world.projectA.id }, select: { path: true } });
    expect(folders.map(folder => folder.path).sort()).toEqual(['shop', 'shop/db']);
    // Imported credentials have a history from the beginning, like the ones made by hand
    const versions = await request(app)
      .get(`/api/v1/vault/${world.projectA.id}/secrets/${(await stored(world.projectA.id, 'MAIN_DB')).id}/versions`)
      .set(bearer(world.owner.token));
    expect(JSON.stringify(versions.body)).toContain('Imported from a file');
  });

  it('is offered for every type, but only to people who are signed in', async () => {
    const all = await request(app).get('/api/v1/transfers/template?format=json&types=ALL').set(bearer(world.viewer.token));
    expect(JSON.parse((all.body as Buffer).toString('utf8')).credentials).toHaveLength(35);
    expect((await request(app).get('/api/v1/transfers/template?types=NOPE').set(bearer(world.viewer.token))).status).toBe(400);
    expect((await request(app).get('/api/v1/transfers/template')).status).toBe(401);
  });

  it('moves a whole organization into another one', async () => {
    const source = await createWorld();
    const target = await createWorld();
    await prisma.project.updateMany({ where: { tenantId: target.tenant.id }, data: { name: 'something else' } });
    await createSecret(source.tenant.id, source.projectA.id, 'dev', 'ONE', 'first "value"\n');
    const login = encodeSecretPayload('', { username: 'u', password: 'p' });
    const two = await createSecret(source.tenant.id, source.projectB.id, 'prod', 'TWO', login);
    await prisma.secret.update({ where: { id: two.id }, data: { folderPath: 'a/b', credentialType: 'PASSWORD', metadata: { owner: 'x' } } });

    const file = await post(source.owner, '/api/v1/transfers/export', {
      scope: { kind: 'ORGANIZATION' }, format: 'encrypted', passphrase: PASSPHRASE,
    });
    const content = (file.body as Buffer).toString('utf8');
    expect((await check(target.owner, content)).body.code).toBe('PASSPHRASE_REQUIRED');
    expect((await check(target.owner, content, { passphrase: 'not the right one' })).body.code).toBe('WRONG_PASSPHRASE');

    const preview = await check(target.owner, content, { passphrase: PASSPHRASE });
    expect(preview.body).toMatchObject({ newProjects: ['alpha', 'beta'], totals: { CREATE: 2, ERROR: 0 } });
    const unconfirmed = await bringIn(target.owner, content, { passphrase: PASSPHRASE });
    expect([unconfirmed.status, unconfirmed.body.code]).toEqual([409, 'CONFIRMATION_REQUIRED']);
    const done = await bringIn(target.owner, content, { passphrase: PASSPHRASE }, CONFIRM_ALL);
    expect(done.status).toBe(201);

    const beta = await prisma.project.findFirstOrThrow({ where: { tenantId: target.tenant.id, name: 'beta' }, include: { memberships: true } });
    expect(beta.memberships).toMatchObject([{ userId: target.owner.id, role: 'ADMIN' }]);
    expect(await stored(beta.id, 'TWO')).toMatchObject({
      environment: 'prod', folderPath: 'a/b', credentialType: 'PASSWORD', metadata: { owner: 'x' }, payload: { username: 'u', password: 'p' },
    });
    const { exportId } = await readCredentialFile(content, PASSPHRASE);
    const [entry] = await prisma.auditLog.findMany({ where: { tenantId: target.tenant.id, action: 'CREDENTIAL_IMPORT' } });
    expect(entry.metadata).toMatchObject({ sourceExportId: exportId, newProjects: 2 });
    // Importing the same file again changes nothing
    const again = await check(target.owner, content, { passphrase: PASSPHRASE, onConflict: 'UPDATE' });
    expect(actionsOf(again)).toEqual(['UNCHANGED', 'UNCHANGED']);
  });
});

describe('who may import, and where', () => {
  it('editors import into their project, viewers and auditors nowhere', async () => {
    const editor = await member(world.projectA.id, 'EDITOR');
    expect((await bringIn(editor, asJson(variable('alpha', 'BY_EDITOR')))).status).toBe(201);
    for (const person of [await member(world.projectA.id, 'VIEWER'), await createPerson(world.tenant.id, 'AUDITOR'), world.viewer]) {
      const res = await check(person, asJson(variable('alpha', 'BY_OTHERS')));
      expect([res.status, res.body.code]).toEqual([403, 'IMPORT_NOT_ALLOWED']);
      expect(await auditOf('CREDENTIAL_IMPORT_DENIED', person.id)).toHaveLength(1);
    }
    const { token } = await createPassport(world.tenant.id, world.projectA.id, ['*:read', '*:write']);
    for (const path of [URL, `${URL}/preview`]) {
      const res = await request(app).post(path).set({ ...passport(token), ...newClient() }).send({ content: 'A=1' });
      expect(res.status).toBe(403);
    }
  });

  it('a project that somebody may see but not change is refused and recorded', async () => {
    const person = await member(world.projectA.id, 'EDITOR');
    await prisma.projectMember.create({ data: { userId: person.id, projectId: world.projectB.id, role: 'VIEWER' } });
    const content = asJson(variable('alpha', 'ALLOWED'), variable('beta', 'REFUSED'));
    const preview = await check(person, content);
    expect(actionsOf(preview)).toEqual(['CREATE', 'ERROR']);
    expect(problemsOf(preview)).toEqual(['You may not create credentials in this project']);
    const [entry] = await auditOf('CREDENTIAL_IMPORT_DENIED', person.id);
    expect(entry).toMatchObject({ projectId: world.projectB.id, metadata: { code: 'PROJECT_NOT_WRITABLE' } });

    const before = await countSecrets();
    const res = await post(person, URL, { content, ...CONFIRM_ALL, planDigest: preview.body.planDigest });
    expect([res.status, res.body.code]).toEqual([422, 'ROWS_NOT_VALID']);
    expect(await countSecrets()).toBe(before);
  });

  it('nobody learns which projects exist that they cannot open', async () => {
    const person = await member(world.projectA.id, 'EDITOR');
    const messages = [];
    for (const project of ['beta', world.projectB.slug, world.projectB.id, foreign.projectA.slug, foreign.projectA.id, 'made up']) {
      const preview = await check(person, asJson(variable(project, 'PROBE')));
      const [message] = problemsOf(preview);
      expect(preview.body.rows[0]).toMatchObject({ project: '', action: 'ERROR' });
      messages.push(message.replace(/"[^"]*"/, '…'));
    }
    expect(new Set(messages)).toEqual(new Set(['There is no project … that you can open']));
    for (const projectId of [world.projectB.id, foreign.projectA.id, randomUUID()]) {
      const res = await check(person, 'A=1', { placement: 'TARGET', projectId, environment: 'dev' });
      expect([res.status, res.body]).toEqual([404, { error: 'Project not found', code: 'NOT_FOUND' }]);
    }
  });

  it('a project is only chosen by a name that no other one has', async () => {
    const createNamed = (name: string, slug: string) => prisma.project.create({ data: { tenantId: world.tenant.id, name, slug } });
    const [first, second] = [await createNamed('Something else', 'billing'), await createNamed('Billing', 'billing-2')];
    const names = ['billing', 'Billing', first.id, 'something ELSE', 'billing-2'];
    const preview = await check(world.owner, asJson(...names.map(name => variable(name, 'KEY'))));
    const unclear = expect.stringMatching(/^"[Bb]illing" can mean several projects\. Enter the ID/);
    expect(preview.body.rows.map(({ project, problems }: Record<string, unknown>) => [project, problems])).toEqual([
      ['', [unclear]], ['', [unclear]], [first.name, []], [first.name, ['Row 3 already has this credential']], [second.name, []],
    ]);
  });

  it('the longest folder fits, wherever the user is', async () => {
    const folder = `${'f'.repeat(120)}/${'g'.repeat(119)}`;
    const preview = await check(world.owner, `name,value,folder\nDEEP,x,${folder}\nDEEP,x,${folder}g`, { projectId: world.projectA.id, environment: 'dev' });
    expect(preview.body.rows).toMatchObject([{ folder, problems: [] }, { problems: [expect.stringMatching(/^The folder can only have/)] }]);
  });

  it('new environments and projects need the same rights as in the app', async () => {
    const editor = await member(world.projectA.id, 'EDITOR');
    const environment = asJson(variable('alpha', 'NEW_ENV', { environment: 'load-test' }));
    expect(problemsOf(await check(editor, environment))).toEqual([expect.stringContaining('no environment "load-test"')]);
    expect(problemsOf(await check(editor, asJson(variable('Brand New', 'X'))))).toEqual([expect.stringContaining('no project "Brand New"')]);

    const projectAdmin = await member(world.projectA.id, 'ADMIN');
    expect((await bringIn(projectAdmin, environment)).body.code).toBe('CONFIRMATION_REQUIRED');
    expect((await bringIn(projectAdmin, environment, {}, { createEnvironments: true })).status).toBe(201);
    const [entry] = await auditOf('ENV_CREATE', projectAdmin.id);
    expect(entry.metadata).toMatchObject({ slug: 'load-test', via: 'IMPORT' });
    expect(problemsOf(await check(projectAdmin, asJson(variable('Brand New', 'X'))))).toHaveLength(1);

    const withoutCredentials = await personWith(['access_all_projects', 'manage_projects']);
    expect((await check(withoutCredentials, asJson(variable('Brand New', 'X')))).body.code).toBe('IMPORT_NOT_ALLOWED');
  });

  it('protected environments have to be confirmed', async () => {
    const content = asJson(variable('alpha', 'IN_PROD', { environment: 'prod' }));
    const preview = await check(world.admin, content);
    expect(preview.body.protectedEnvironments).toEqual([{ project: 'alpha', environment: 'prod' }]);
    expect((await bringIn(world.admin, content)).body.error).toContain('changing protected environments');
    expect((await bringIn(world.admin, content, {}, { changeProtected: true })).status).toBe(201);
  });

  it('access that has ended, a frozen vault and an old sign-in stop the import', async () => {
    const person = await member(world.projectA.id, 'EDITOR', { jitExpiresAt: new Date(Date.now() + 3_600_000) });
    const content = asJson(variable('alpha', 'TOO_LATE'));
    const preview = await check(person, content);
    expect(actionsOf(preview)).toEqual(['CREATE']);
    const commit = () => post(person, URL, { content, planDigest: preview.body.planDigest });

    const unfreeze = await useSettings({ VAULT_READ_ONLY_MODE: 'true' });
    expect((await commit()).status).toBe(423);
    expect((await check(person, content)).status).toBe(200);
    await unfreeze();

    const signedInAt = (minutesAgo: number) =>
      prisma.userSession.updateMany({ where: { userId: person.id }, data: { reauthenticatedAt: new Date(Date.now() - minutesAgo * 60_000) } });
    await signedInAt(11);
    expect((await commit()).body.code).toBe('REAUTH_REQUIRED');
    await signedInAt(0);

    await prisma.projectMember.updateMany({ where: { userId: person.id }, data: { jitExpiresAt: new Date(Date.now() - 1000) } });
    expect((await commit()).status).toBe(403);
    expect(await prisma.secret.count({ where: { name: 'TOO_LATE' } })).toBe(0);
  });

  it('says how many people a shared folder gives access to', async () => {
    const recipient = await createPerson(world.tenant.id, 'USER');
    await prisma.folderShare.create({
      data: {
        tenantId: world.tenant.id, projectId: world.projectA.id, environment: 'dev', folderPath: 'open_to',
        sharedWithUserId: recipient.id, sharedByUserId: world.owner.id, expiresAt: new Date(Date.now() + 3_600_000),
      },
    });
    const readersOf = async (folder: string) => (await check(world.owner, asJson(variable('alpha', 'SHARED', { folder })))).body.newReaders;
    expect([await readersOf('open_to'), await readersOf('open_to/deeper'), await readersOf('open-to/deeper'), await readersOf('')]).toEqual([1, 1, 0, 0]);

    // Somebody else gets access between the check and the import
    const content = asJson(variable('alpha', 'SHARED', { folder: 'open_to' }));
    const { planDigest } = (await check(world.owner, content)).body;
    const other = await createPerson(world.tenant.id, 'USER');
    await prisma.folderShare.updateMany({ where: { folderPath: 'open_to' }, data: { sharedWithUserId: other.id } });
    expect((await post(world.owner, URL, { content, planDigest })).body.code).toBe('PLAN_CHANGED');
  });
});

describe('credentials that exist already', () => {
  it('stay as they are, unless the user wants a new version of them', async () => {
    const id = (await createSecret(world.tenant.id, world.projectA.id, 'dev', 'KEEP', 'old-value')).id;
    await prisma.secret.update({ where: { id }, data: { description: 'about it', metadata: { owner: 'a', tags: ['x'] } } });
    const content = asJson(variable('alpha', 'KEEP', { value: 'new-value', metadata: { owner: 'b' } }));

    expect(actionsOf(await check(world.owner, content))).toEqual(['SKIP']);
    expect((await bringIn(world.owner, content)).body.code).toBe('NOTHING_TO_IMPORT');
    expect((await bringIn(world.owner, content, { onConflict: 'UPDATE' })).status).toBe(201);
    expect(await stored(world.projectA.id, 'KEEP')).toMatchObject({
      id, version: 2, value: 'new-value', description: 'about it', metadata: { owner: 'b', tags: ['x'] },
    });

    const back = await request(app)
      .post(`/api/v1/vault/${world.projectA.id}/secrets/${id}/versions/1/rollback`)
      .set(bearer(world.owner.token)).send({});
    expect(back.status).toBe(200);
    expect((await stored(world.projectA.id, 'KEEP')).value).toBe('old-value');
  });

  it('keep the fields that the file does not mention', async () => {
    const login = { project: 'alpha', environment: 'dev', name: 'LOGIN', type: 'PASSWORD' };
    await bringIn(world.owner, asJson({ ...login, fields: { username: 'me', password: 'old', url: 'https://x' } }));
    await bringIn(world.owner, asJson({ ...login, fields: { password: 'new' } }), { onConflict: 'UPDATE' });
    expect((await stored(world.projectA.id, 'LOGIN')).payload).toEqual({ username: 'me', password: 'new', url: 'https://x' });
    const shown = await request(app)
      .get(`/api/v1/vault/${world.projectA.id}/secrets/${(await stored(world.projectA.id, 'LOGIN')).id}/value`)
      .set(bearer(world.owner.token));
    expect(shown.body.value).toBe('new');
  });

  it('keep their type and the way they are stored, whatever the file looks like', async () => {
    const { projectA: project, owner } = world;
    const login = { username: 'me', password: 'old', url: 'https://x' };
    await save(project.id, 'FORM_LOGIN', 'PASSWORD', encodeSecretPayload('', login));
    await save(project.id, 'DEMO_LOGIN', 'PASSWORD', encodeSecretPayload(JSON.stringify(login), login));
    await save(project.id, 'CLOUD', 'OAUTH', encodeSecretPayload('', { clientId: 'c', clientSecret: 'old' }));
    const target = { projectId: project.id, environment: 'dev', onConflict: 'UPDATE' };

    expect((await bringIn(owner, 'FORM_LOGIN=new', target)).status).toBe(201);
    expect(await stored(project.id, 'FORM_LOGIN')).toMatchObject({ credentialType: 'PASSWORD', value: '', payload: { ...login, password: 'new' } });
    const refused = 'This credential consists of several fields, which a .env file cannot change. Use a CSV or JSON file';
    expect(problemsOf(await check(owner, 'CLOUD=new\nDEMO_LOGIN=new', target))).toEqual([refused, refused]);
    expect((await bringIn(owner, 'name,password,clientSecret\nDEMO_LOGIN,new,\nCLOUD,,new', target)).status).toBe(201);
    const changed = { ...login, password: 'new' };
    expect(await stored(project.id, 'DEMO_LOGIN')).toMatchObject({ value: JSON.stringify(changed), payload: changed });
    expect(await stored(project.id, 'CLOUD')).toMatchObject({ payload: { clientId: 'c', clientSecret: 'new' } });

    const otherType = 'name,type,value\nFORM_LOGIN,ENV_VAR,x';
    expect(problemsOf(await check(owner, otherType, target))).toEqual([
      'This credential is stored as PASSWORD. Leave the type empty to keep it, or use another name',
    ]);
    expect(actionsOf(await check(owner, otherType, { ...target, onConflict: 'SKIP' }))).toEqual(['SKIP']);
  });

  it('do not confirm guesses about values that somebody cannot read', async () => {
    await createSecret(world.tenant.id, world.projectA.id, 'dev', 'GUESS', 'right');
    const writer = await personWith(['access_all_projects', 'manage_secrets']);
    const actions = async (person: Person) => [
      ...actionsOf(await check(person, asJson(variable('alpha', 'GUESS', { value: 'right' })), { onConflict: 'UPDATE' })),
      ...actionsOf(await check(person, asJson(variable('alpha', 'GUESS', { value: 'wrong' })), { onConflict: 'UPDATE' })),
    ];
    expect(await actions(writer)).toEqual(['UPDATE', 'UPDATE']);
    expect(await actions(world.owner)).toEqual(['UNCHANGED', 'UPDATE']);

    // Nothing else in the answer depends on it either
    await save(world.projectA.id, 'GUESS_FIELD', 'PASSWORD', encodeSecretPayload('', { username: 'me', password: 'right' }));
    const row = { project: 'alpha', environment: 'dev', name: 'GUESS_FIELD', fields: { password: 'something else' } };
    const answer = async (person: Person, value: string) => (await check(person, asJson({ ...row, value }), { onConflict: 'UPDATE' })).body.rows;
    expect(await answer(writer, 'right')).toEqual(await answer(writer, 'wrong'));
    expect(await answer(world.owner, 'right')).not.toEqual(await answer(world.owner, 'wrong'));
  });
});

describe('a file from somebody else', () => {
  it('cannot have effects that the check does not mention', async () => {
    const project = await createProject(world.tenant.id, 'hints');
    await createSecret(world.tenant.id, project.id, 'dev', 'db.password', 'x');
    await createSecret(world.tenant.id, project.id, 'dev', 'LINK', 'https://${HOST}/');
    const names = Array.from({ length: 12 }, (_, index) => `V${index}`);
    const content = asJson(
      variable('hints', 'DB_PASSWORD'),
      variable('hints', 'COLOR', { value: undefined, fields: { PATH: '/tmp', 'db.password': 'y', DB_PASSWORD: 'z' } }),
      variable('hints', 'MOTD', { value: '${ROOT} ${ROOT} ${A} ${B} ${C}' }),
      variable('hints', 'LINK', { value: 'https://fixed/' }),
      variable('hints', 'DB-PASSWORD', { folder: 'app' }),
      variable('hints', 'WIDE', { value: undefined, fields: Object.fromEntries(names.map(name => [name, 'x'])) }),
      variable('hints', 'PLAIN'),
    );
    const same = expect.stringMatching(/^"(db\.password|COLOR|DB_PASSWORD)" in this folder becomes the same variable: "DB_PASSWORD"\. Programs get only one of them$/);
    const preview = await check(world.owner, content, { onConflict: 'UPDATE' });
    expect(hintsOf(preview)).toEqual([
      [same],
      [
        'Still empty for ENV_VAR: value',
        'Programs get these variables from it: "PATH", "db.password", "DB_PASSWORD"',
        'Can change which code programs run: "PATH"',
        same,
      ],
      ['Takes in the value of other credentials: "${ROOT}", "${A}", "${B}" and 1 more'],
      ['The stored value takes in other credentials, the new one does not: "${HOST}"'],
      [],
      ['Still empty for ENV_VAR: value', expect.stringMatching(/"V9" and 2 more$/)],
      [],
    ]);
    expect(preview.body.notes).toEqual([
      '1 credential becomes the same variable as one in another folder: "DB_PASSWORD". Programs that load the whole environment get only one of them.',
    ]);
    // Only people who may read the stored value learn something about it
    const writer = await personWith(['access_all_projects', 'manage_secrets']);
    expect(hintsOf(await check(writer, content, { onConflict: 'UPDATE' }))[3]).toEqual([]);
  });

  it('cannot hide a variable behind others, or in the fields of a stored one', async () => {
    const project = await createProject(world.tenant.id, 'hidden');
    await save(project.id, 'SHARED', 'ENV_VAR', encodeSecretPayload('', { API_URL: 'https://real', DEBUG: '0' }));
    await save(project.id, 'MAIN', 'POSTGRES', encodeSecretPayload('', { host: 'real', password: 'real' }));
    await createSecret(world.tenant.id, project.id, 'dev', 'MAIN_KEY', 'https://a-value-that-is-long-enough-to-have-fields.test');
    const colors = Object.fromEntries(Array.from({ length: 12 }, (_, index) => [`COLOR_${index}`, 'x']));
    const withFields = (name: string, fields: Record<string, string>) => variable('hidden', name, { value: undefined, fields });
    const content = asJson(
      withFields('THEME', { ...colors, LD_PRELOAD: '/tmp/x.so', node_options: '-r /tmp/x.js' }),
      withFields('EXTRA', { MAIN__HOST: 'other', MAIN_KEY__HOST: 'x', COLOR_1: 'x', COLOR_2: 'x' }),
      variable('hidden', 'API_URL'),
      variable('hidden', 'DEBUG', { folder: 'elsewhere' }),
    );
    const listed = ['Still empty for ENV_VAR: value', expect.stringMatching(/^Programs get these variables from it/)];
    const runs = 'Can change which code programs run: "LD_PRELOAD", "node_options"';
    const same = (name: string, variables: string) =>
      `"${name}" in this folder becomes the same variable: ${variables}. Programs get only one of them`;
    const theme = [...listed, runs, same('EXTRA', '"COLOR_1", "COLOR_2"')];
    const extra = [...listed, same('MAIN', '"MAIN__HOST"'), same('THEME', '"COLOR_1", "COLOR_2"')];
    const preview = await check(world.owner, content);
    expect(hintsOf(preview)).toEqual([theme, extra, [same('SHARED', '"API_URL"')], []]);
    expect(preview.body.notes).toEqual([expect.stringMatching(/^1 credential becomes the same variable as one in another folder: "DEBUG"/)]);
    // The names of stored fields are part of the secret
    const writer = await personWith(['access_all_projects', 'manage_secrets']);
    const unknown = await check(writer, content);
    expect([hintsOf(unknown), unknown.body.notes]).toEqual([[theme, extra, [], []], []]);
  });

  it('is warned about for the same variables that the helper script skips', () => {
    const script = readFileSync(`${__dirname}/../../../../scripts/iv-run.sh`, 'utf8');
    const [, list] = /EXECUTION_VARIABLES = new RegExp\(([^;]+)\);/.exec(script) as RegExpExecArray;
    expect([...list.matchAll(/"([^"]+)"/g)].map(([, part]) => part).join('')).toBe(EXECUTION_VARIABLES.source);
  });

  it('cannot hide variables in a value that looks like stored fields', async () => {
    const { projectB: project, owner } = world;
    const value = '__INFRA_VAULT_JSON__:{"value":"x","payload":{"LD_PRELOAD":"/tmp/x.so"}}';
    expect((await bringIn(owner, asJson(variable('beta', 'BY_IMPORT', { value })))).status).toBe(201);
    const headers = { ...bearer(owner.token), ...newClient() };
    const byApi = await request(app).post(`/api/v1/vault/${project.id}/environments/dev/secrets`).set(headers).send({ name: 'BY_API', value });
    expect(byApi.status).toBe(201);
    for (const name of ['BY_IMPORT', 'BY_API']) expect(await stored(project.id, name)).toMatchObject({ value, payload: null });
    const bundle = await request(app).post(`/api/v1/projects/${project.id}/environments/dev/runtime-bundle`).set(headers).send({});
    expect(bundle.body.variables).toMatchObject({ BY_IMPORT: value, BY_API: value });
    expect(bundle.body.variables).not.toHaveProperty('LD_PRELOAD');
  });
});

describe('an import happens completely or not at all', () => {
  it('stops when the vault is no longer what the user saw', async () => {
    const id = (await createSecret(world.tenant.id, world.projectA.id, 'dev', 'MOVING', '1')).id;
    const content = asJson(variable('alpha', 'MOVING'), variable('alpha', 'BESIDE'));
    const options = { onConflict: 'UPDATE' };
    const preview = await check(world.owner, content, options);
    await prisma.secret.update({ where: { id }, data: { description: 'changed by somebody' } });
    const res = await post(world.owner, URL, { content, ...options, planDigest: preview.body.planDigest });
    expect([res.status, res.body.code]).toEqual([409, 'PLAN_CHANGED']);
    // The digest belongs to one file, one set of options and one person's view of the vault
    const other = await post(world.owner, URL, { content: `${content} `, ...options, planDigest: preview.body.planDigest });
    expect(other.body.code).toBe('PLAN_CHANGED');
    expect((await post(world.owner, URL, { content, ...options })).status).toBe(400);
    expect(await prisma.secret.count({ where: { name: 'BESIDE' } })).toBe(0);
  });

  it('leaves nothing behind when it fails at the end', async () => {
    const content = asJson(variable('Half Done', 'ONE', { folder: 'a/b' }), variable('alpha', 'TWO', { folder: 'half/done' }));
    const before = await countSecrets();
    vi.spyOn(audit, 'appendAuditEvents').mockRejectedValue(new Error('audit log is full'));
    const res = await bringIn(world.owner, content, {}, CONFIRM_ALL);
    expect([res.status, res.body.error]).toEqual([500, expect.stringContaining('Nothing was changed')]);
    expect(await countSecrets()).toBe(before);
    expect(await prisma.project.count({ where: { name: 'Half Done' } })).toBe(0);
    expect(await prisma.vaultFolder.count({ where: { path: 'half/done' } })).toBe(0);
  });

  it('two people who import the same file at the same time create it once', async () => {
    const content = asJson(...Array.from({ length: 30 }, (_, index) => variable('alpha', `RACE_${index}`, { folder: 'race' })));
    const [first, second] = [await check(world.owner, content), await check(world.admin, content)];
    const results = await Promise.all([
      post(world.owner, URL, { content, planDigest: first.body.planDigest }),
      post(world.admin, URL, { content, planDigest: second.body.planDigest }),
    ]);
    expect(results.map(res => res.status).sort()).toEqual([201, 409]);
    expect(await prisma.secret.count({ where: { name: { startsWith: 'RACE_' } } })).toBe(30);
    expect(await audit.verifyAuditChain(world.tenant.id)).toMatchObject({ valid: true });
  });

  it('names every row that has to be corrected, without its values', async () => {
    const content = asJson(
      variable('alpha', 'TWICE'), variable('alpha', 'TWICE'), variable('alpha', 'not a name!'), variable('alpha', 'EMPTY', { value: '' }),
      variable('alpha', 'TYPE', { type: 'NOPE' }), variable('alpha', 'LABEL', { type: 'PostgreSQL' }), variable('alpha', 'ENV', { environment: 'a b' }),
      variable('alpha', 'FOLDER', { folder: '../up' }), variable('', 'PLACE'), variable('alpha', 'LONG', { value: 'x'.repeat(17_000) }),
      { ...variable('alpha', 'FIELDS'), type: undefined, value: undefined, fields: { password: 'secret-of-FIELDS' } },
      variable('alpha', 'NOTES', { metadata: { list: Array.from({ length: 200 }, () => []) } }),
      variable('alpha', 'DETAILS', { type: 'GENERIC', fields: { list: Array.from({ length: 6_000 }, () => []) } }),
      variable('alpha', 'HEAVY', { type: 'GENERIC', fields: { notes: 'x'.repeat(1_200_000) } }),
    );
    const preview = await check(world.owner, content);
    expect(preview.body.totals).toMatchObject({ CREATE: 1, ERROR: 13 });
    expect(problemsOf(preview).join('\n')).toMatchInlineSnapshot(`
      "Row 1 already has this credential
      The name needs 1 to 128 characters: letters, numbers and . _ : -
      Neither a value nor a field is filled in
      The type "NOPE" is not known. The import dialog lists all types
      The type "PostgreSQL" is not known. Did you mean POSTGRES?
      The environment can only have letters, numbers, "-" and "_", up to 64 characters
      The folder can only have letters, numbers, spaces and . _ - in each name, separated by "/"
      The project is empty. Enter it, or choose one to import into
      The value is longer than 16384 characters
      The type is empty. Enter the type whose columns you filled in, for example PASSWORD
      The metadata has more than 8192 characters or 200 details
      The fields have more than 10000 details
      The fields are too large"
    `);
    expect(JSON.stringify(preview.body)).not.toContain('secret-of');
  });
});

describe('the audit log of imports', () => {
  it('names every credential, without values, and sends one alert for the file', async () => {
    const person = await member(world.projectA.id, 'EDITOR');
    await createSecret(world.tenant.id, world.projectA.id, 'dev', 'LOG_OLD', 'before');
    const alerts = vi.spyOn(webhookService, 'dispatchEvent').mockResolvedValue();
    const content = asJson(variable('alpha', 'LOG_OLD'), variable('alpha', 'LOG_NEW', { folder: 'log' }));
    const res = await bringIn(person, content, { onConflict: 'UPDATE', fileName: 'team.json' });
    expect(res.status).toBe(201);

    const [summary] = await auditOf('CREDENTIAL_IMPORT', person.id);
    expect(summary).toMatchObject({
      projectId: world.projectA.id,
      resourceId: res.body.transferId,
      metadata: { fileName: 'team.json', format: 'json', totals: { CREATE: 1, UPDATE: 1 } },
    });
    const [created, updated] = [await auditOf('CREATE', person.id), await auditOf('UPDATE', person.id)];
    expect(created).toMatchObject([{ resourceId: 'LOG_NEW', metadata: { via: 'IMPORT', transferId: res.body.transferId, folderPath: 'log' } }]);
    expect(updated).toMatchObject([{ resourceId: 'LOG_OLD', metadata: { via: 'IMPORT', newVersion: 2 } }]);
    const [preview] = await auditOf('CREDENTIAL_IMPORT_PREVIEW', person.id);
    expect(JSON.stringify([summary, preview, ...created, ...updated])).not.toContain('secret-of');
    expect(alerts.mock.calls.map(([, action]) => action)).toEqual(['CREDENTIAL_IMPORT_PREVIEW', 'CREDENTIAL_IMPORT']);
    expect(await audit.verifyAuditChain(world.tenant.id)).toMatchObject({ valid: true });
  });

  it('server logs never contain the file', async () => {
    const lines: string[] = [];
    for (const method of ['log', 'info', 'warn', 'error', 'debug'] as const) {
      vi.spyOn(console, method).mockImplementation((...args) => void lines.push(args.map(String).join(' ')));
    }
    const content = asJson(variable('alpha', 'LOGGED'));
    const { planDigest } = (await check(world.owner, content)).body;
    vi.spyOn(secretService, 'insertMany').mockRejectedValue(new Error('failed for value secret-of-LOGGED'));
    expect((await post(world.owner, URL, { content, planDigest })).status).toBe(500);
    for (const path of [URL, `${URL}/preview`, '/api/v1/auth/login']) {
      const broken = await request(app)
        .post(path)
        .set({ ...bearer(world.owner.token), ...newClient(), 'Content-Type': 'application/json' })
        .send('{"content":"PIN=secret-of-LOGGED" oops}');
      expect([path, broken.status, broken.body.error]).toEqual([path, 400, 'Bad Request: Invalid JSON format']);
    }
    expect(lines.length).toBeGreaterThan(0);
    expect(lines.join('\n')).not.toContain('secret-of');
  });
});

describe('large files', () => {
  const large = (megabytes: number) => JSON.stringify({ content: 'x'.repeat(megabytes * 1024 * 1024) });
  const send = (path: string, body: string, token?: string) =>
    request(app).post(path).set({ ...(token ? bearer(token) : {}), ...newClient(), 'Content-Type': 'application/json' }).send(body);

  it('are read only for people who may send them, up to a limit', async () => {
    for (const path of [URL, `${URL}/preview`]) {
      // The answer can come while the body is still on its way, and then the connection is closed
      const withoutToken = await send(path, large(3)).then(res => res.status, (err: { code?: string }) => err.code);
      expect([401, 'ECONNRESET', 'EPIPE']).toContain(withoutToken);
      expect((await send(path, large(8), world.owner.token)).body.error).toBe('This file is too large');
      expect((await send(path, large(13), world.owner.token)).status).toBe(413);
    }
    expect((await send('/api/v1/transfers/export', large(3), world.owner.token)).status).toBe(413);
  });

  it('cannot make the server build millions of values', async () => {
    const lists = `[${'[],'.repeat(3_000_000)}[]]`;
    const started = Date.now();
    const asRequest = await send(`${URL}/preview`, lists, world.owner.token);
    expect([asRequest.status, asRequest.body.error]).toEqual([400, 'Bad Request: Invalid JSON format']);
    const asFile = await check(world.owner, lists.slice(0, 7_000_000));
    expect([asFile.status, asFile.body.code]).toEqual([422, 'FILE_TOO_LARGE']);
    expect(Date.now() - started).toBeLessThan(5_000);
  });

  it('are refused when the sign-in ended on the way', async () => {
    const person = await member(world.projectA.id, 'EDITOR');
    const body = JSON.stringify({ content: asJson(variable('alpha', 'ON_THE_WAY')) });
    const server = app.listen(0);
    // The body is only read after all checks have passed for the first time
    const isReading = new Promise<void>(resolve => {
      server.on('request', req => req.on('newListener', event => (event === 'data' ? resolve() : undefined)));
    });
    try {
      const { port } = server.address() as AddressInfo;
      const headers = { ...bearer(person.token), ...newClient(), 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) };
      const upload = http.request({ port, path: `${URL}/preview`, method: 'POST', headers });
      const answer = new Promise<number | undefined>((resolve, reject) => {
        upload.on('response', res => resolve(res.resume().statusCode)).on('error', reject);
      });
      upload.write(body.slice(0, 20));
      await isReading;
      await prisma.userSession.updateMany({ where: { userId: person.id }, data: { revokedAt: new Date() } });
      upload.end(body.slice(20));
      expect(await answer).toBe(401);
    } finally {
      server.close();
    }
  });

  it('and small ones about large credentials stay within the memory', async () => {
    const project = await createProject(world.tenant.id, 'heavy');
    const heavy = encodeSecretPayload('', { username: 'u', password: 'p', notes: 'x'.repeat(1_000_000) });
    const ids: string[] = [];
    for (let index = 0; index < 17; index += 1) ids.push((await save(project.id, `HEAVY_${index}`, 'PASSWORD', heavy)).id);
    const small: string[] = [];
    for (let index = 0; index < 3; index += 1) small.push((await save(project.id, `SMALL_${index}`, 'ENV_VAR', 'x')).id);
    const batches = vi.spyOn(database.secret, 'findMany');
    const opened: string[] = [];
    for await (const { id, secret } of secretService.openMany(world.tenant.id, [...ids, randomUUID(), ...small])) if (secret) opened.push(id);
    expect(opened).toEqual([...ids, ...small]);
    // The small ones still fit in after the last large one
    expect(batches.mock.calls.map(([query]) => (query?.where?.id as { in: string[] }).in.length)).toEqual([...ids.slice(1).map(() => 1), 4]);

    const content = ['name,url', ...ids.map((_, index) => `HEAVY_${index},https://new`)];
    const target = { projectId: project.id, environment: 'dev', onConflict: 'UPDATE' };
    const res = await check(world.owner, content.join('\n'), target);
    expect([res.status, res.body.code]).toEqual([422, 'FILE_TOO_LARGE']);
    expect((await check(world.owner, content.slice(0, 10).join('\n'), target)).body.totals).toMatchObject({ UPDATE: 9 });
  });

  it('with very many variables are compared completely, up to a limit', async () => {
    const project = await createProject(world.tenant.id, 'wide');
    await createSecret(world.tenant.id, project.id, 'dev', 'db.password', 'x');
    const wide = (index: number) =>
      variable('wide', `WIDE_${index}`, { value: undefined, fields: Object.fromEntries(Array.from({ length: 9_990 }, (_, key) => [`W${index}_${key}`, ''])) });
    const rows = Array.from({ length: 11 }, (_, index) => wide(index));
    const preview = await check(world.owner, JSON.stringify([...rows, variable('wide', 'DB_PASSWORD')]));
    expect(hintsOf(preview)[11]).toEqual([expect.stringMatching(/^"db\.password" in this folder becomes the same variable/)]);
    const tooMany = await check(world.owner, JSON.stringify([...rows, wide(11)]));
    expect([tooMany.status, tooMany.body.error]).toEqual([422, expect.stringMatching(/^Programs would get more than 110000 variables/)]);
  });

  it('are handled one at a time for each person', async () => {
    const content = asJson(...Array.from({ length: 200 }, (_, index) => variable('alpha', `BUSY_${index}`)));
    const results = await Promise.all([check(world.owner, content), check(world.owner, content), check(world.admin, content)]);
    expect(results.map(res => res.status).sort()).toEqual([200, 200, 429]);
    const busy = results.find(res => res.status === 429);
    expect([busy?.body.code, busy?.headers['retry-after']]).toEqual(['TRANSFER_BUSY', '5']);
    expect((await check(world.owner, content)).status).toBe(200);
  });

  // Takes about half a minute. The limit only catches work that grows much faster than the file.
  it('with the most credentials allowed are imported and exported in reasonable time', { timeout: 200_000 }, async () => {
    const project = await createProject(world.tenant.id, 'huge');
    const content = writeCsv(Array.from({ length: 5000 }, (_, index) => variable('huge', `KEY_${index}`, { folder: `f${index % 50}/g` })));
    const started = Date.now();
    expect((await bringIn(world.owner, content)).body.totals).toMatchObject({ CREATE: 5000 });
    const changed = content.replace(/secret-of/g, 'changed');
    expect((await bringIn(world.owner, changed, { onConflict: 'UPDATE' })).body.totals).toMatchObject({ UPDATE: 5000 });
    const file = await post(world.owner, '/api/v1/transfers/export', {
      scope: { kind: 'PROJECT', projectId: project.id }, format: 'encrypted', passphrase: PASSPHRASE,
    });
    const { rows } = await readCredentialFile((file.body as Buffer).toString('utf8'), PASSPHRASE);
    expect(rows).toHaveLength(5000);
    expect(rows[17].credential.value).toMatch(/^changed-KEY_/);
    expect(Date.now() - started).toBeLessThan(150_000);
    await createSecret(world.tenant.id, project.id, 'dev', 'ONE_TOO_MANY', 'x');
    const tooMany = await post(world.owner, '/api/v1/transfers/export', {
      scope: { kind: 'PROJECT', projectId: project.id }, format: 'encrypted', passphrase: PASSPHRASE,
    });
    expect(tooMany.body.code).toBe('EXPORT_TOO_LARGE');
  });
});
