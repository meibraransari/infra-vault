import { randomBytes, randomUUID } from 'crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { config } from '../../src/config/env';
import database from '../../src/lib/prisma';
import { logAuditEvent, logAuditEvents, pruneAuditChain, verifyAuditChain } from '../../src/services/audit.service';
import { backupService } from '../../src/services/backup.service';
import {
  encryptionContext,
  EncryptionService,
  encryptionService,
  isLegacyCiphertext,
} from '../../src/services/encryption';
import { encodeSecretPayload } from '../../src/services/secret-content';
import { MAX_PIN_ATTEMPTS, shareService } from '../../src/services/share.service';
import { SYSTEM_SETTING_DEFINITIONS, systemSettingsService } from '../../src/services/system-settings.service';
import type { ResolvedAddress, WebhookRequest } from '../../src/services/webhook-transport';
import { WebhookService } from '../../src/services/webhook.service';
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
  prisma,
  request,
  useSettings,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;
let world: World;

beforeAll(async () => {
  await resetDatabase();
  await systemSettingsService.init();
  world = await createWorld();
});
beforeEach(clearRateLimits);
afterEach(() => {
  vi.restoreAllMocks();
  config.REQUIRE_BOUND_CIPHERTEXT = false;
});
afterAll(async () => {
  await resetDatabase();
  await prisma.$disconnect();
});

describe('IV-014 and IV-015: audit chain', () => {
  const event = (tenantId: string, n: number) => ({
    tenantId,
    actorId: 'tester',
    actorType: 'USER' as const,
    action: 'TEST_EVENT',
    resourceType: 'TEST',
    resourceId: String(n),
    ipAddress: '192.0.2.10',
    metadata: { n, nested: { b: 1, a: [1, 2] } },
  });
  const newTenant = async () =>
    (await prisma.tenant.create({ data: { name: 'Audit', slug: `audit-${randomUUID()}`, settings: {} } })).id;

  it('keeps one continuous sequence under simultaneous writes', async () => {
    const tenantId = await newTenant();
    await Promise.all(Array.from({ length: 60 }, (_, n) => logAuditEvent(event(tenantId, n))));
    const rows = await prisma.auditLog.findMany({ where: { tenantId }, orderBy: { sequence: 'asc' } });
    expect(rows.map(r => r.sequence)).toEqual(Array.from({ length: 60 }, (_, i) => i + 1));
    expect(new Set(rows.map(r => r.resourceId)).size).toBe(60);
    expect(await verifyAuditChain(tenantId)).toMatchObject({ valid: true, totalChecked: 60 });
  });

  it('notices a change of any field, a removed record and a removed end', async () => {
    const tenantId = await newTenant();
    for (let n = 0; n < 4; n++) await logAuditEvent(event(tenantId, n));
    const [, second, , last] = await prisma.auditLog.findMany({ where: { tenantId }, orderBy: { sequence: 'asc' } });
    const changes: Array<Record<string, unknown>> = [
      { actorId: 'x' },
      { actorType: 'SYSTEM' },
      { action: 'X' },
      { resourceType: 'X' },
      { resourceId: 'x' },
      { ipAddress: '192.0.2.99' },
      { createdAt: new Date(second.createdAt.getTime() + 1) },
      { metadata: { n: 1 } },
      { projectRef: 'x' },
    ];
    for (const change of changes) {
      await prisma.auditLog.update({ where: { id: second.id }, data: change });
      expect([change, (await verifyAuditChain(tenantId)).valid]).toEqual([change, false]);
      const original = Object.fromEntries(Object.keys(change).map(k => [k, second[k as keyof typeof second]]));
      await prisma.auditLog.update({ where: { id: second.id }, data: original });
    }
    expect((await verifyAuditChain(tenantId)).valid).toBe(true);
    await prisma.auditLog.delete({ where: { id: last.id } });
    expect((await verifyAuditChain(tenantId)).valid).toBe(false);
  });

  it('stays verifiable after old records were removed by retention', async () => {
    const tenantId = await newTenant();
    for (let n = 0; n < 5; n++) await logAuditEvent(event(tenantId, n));
    expect(await pruneAuditChain(tenantId, new Date(Date.now() + 1000))).toBe(4);
    await logAuditEvent(event(tenantId, 5));
    expect(await verifyAuditChain(tenantId)).toMatchObject({ valid: true, totalChecked: 2, prunedThroughSequence: 4 });
  });

  it('can be saved as a file with exactly the entries that the page shows', async () => {
    const { tenant, projectA, owner } = await createWorld();
    const records = Array.from({ length: 2300 }, (_, n) => ({ ...event(tenant.id, n), projectId: n % 2 ? projectA.id : null }));
    records.slice(2000).forEach(record => { record.action = 'OTHER_EVENT'; });
    await logAuditEvents(records);
    const get = (path: string, query: Record<string, string>) =>
      request(app)
        .get(`/api/v1/organizations/${tenant.id}/audit${path}?${new URLSearchParams(query)}`)
        .set({ ...bearer(owner.token), ...newClient() });
    const idsOf = (entries: Array<{ id: string }>) => entries.map(entry => entry.id);

    const filters = { action: 'test_event', actorType: 'USER' };
    const [page, file] = [await get('', { ...filters, limit: '500' }), await get('/export', { ...filters, format: 'json' })];
    expect(file.headers['content-disposition']).toMatch(/^attachment; filename="infra-vault-audit-.*\.json"$/);
    expect(file.body).toMatchObject({ count: 2000, leftOut: 0 });
    expect(new Set(idsOf(file.body.entries)).size).toBe(2000);
    expect(idsOf(file.body.entries).slice(0, 500)).toEqual(idsOf(page.body.data));

    const inProject = await get('/export', { ...filters, projectId: projectA.id, format: 'csv' });
    expect(inProject.text.split('\n')).toHaveLength(1 + 1000);
    expect((await get('/export', { from: '2100-01-01T00:00:00Z' })).body).toMatchObject({ count: 0, leftOut: 0, entries: [] });
    expect((await get('/export', { projectId: 'x' })).status).toBe(400);

    const newest = await get('/export', { ...filters, limit: '1200' });
    expect(idsOf(newest.body.entries)).toEqual(idsOf(file.body.entries).slice(0, 1200));
    expect([newest.body.leftOut, newest.headers['x-left-out']]).toEqual([800, '800']);
    const [recorded] = await prisma.auditLog.findMany({ where: { tenantId: tenant.id, action: 'AUDIT_EXPORT' }, orderBy: { sequence: 'desc' } });
    expect(recorded.metadata).toMatchObject({ format: 'json', count: 1200, leftOut: 800, action: 'TEST_EVENT' });
    expect((await get('', { page: '99999999999999999999' })).body.data).toEqual([]);

    // A part of the log must not look like all of it
    const findMany = database.auditLog.findMany.bind(database.auditLog);
    vi.spyOn(database.auditLog, 'findMany')
      .mockImplementationOnce(((args: never) => findMany(args)) as never)
      .mockRejectedValueOnce(new Error('connection lost'));
    await expect(get('/export', filters)).rejects.toThrow(/aborted|hang up/);
  });

  it('is only exported from organizations in which the role allows it', async () => {
    const [home, other] = [await createWorld(), await createWorld()];
    const person = await createPerson(home.tenant.id, 'AUDITOR');
    const inOther = { tenantId: other.tenant.id, role: 'AUDITOR' as const };
    const { id } = await prisma.customRole.create({
      data: { tenantId: other.tenant.id, name: 'Reader', slug: 'reader', baseRole: 'AUDITOR', permissions: ['read_audit'] },
    });
    await prisma.userTenant.create({ data: { ...inOther, userId: person.id, customRoleId: id } });
    await logAuditEvent(event(other.tenant.id, 1));
    const get = (path: string) =>
      request(app).get(`/api/v1/organizations/${home.tenant.id}/audit${path}`).set({ ...bearer(person.token), ...newClient() });

    expect((await get('?scope=all&action=TEST_EVENT')).body.data).toHaveLength(1);
    const refused = await get('/export?scope=all');
    expect([refused.status, refused.body.error]).toEqual([403, expect.stringContaining(`Your role in "${other.tenant.name}"`)]);
    expect(await prisma.auditLog.count({ where: { actorId: person.id, action: 'RBAC_DENIED' } })).toBe(1);
    expect((await get('/export?scope=org&action=TEST_EVENT')).body.count).toBe(0);
    await prisma.customRole.update({ where: { id }, data: { permissions: ['read_audit', 'verify_audit'] } });
    expect((await get('/export?scope=all&action=TEST_EVENT')).body.count).toBe(1);
  });

  it('says which fields older records do not cover', async () => {
    const report = await verifyAuditChain(await newTenant());
    expect(report.formats.legacy).toMatchObject({ coverage: 'limited', fieldsNotCovered: ['actorType', 'createdAt', 'ipAddress'] });
    expect(report.formats.current.coverage).toBe('full');
  });
});

describe('IV-016: ciphertext belongs to one record', () => {
  it('cannot be used in another record, tenant or purpose', () => {
    const [tenantId, id] = [randomUUID(), randomUUID()];
    const sealed = encryptionService.encrypt('value', encryptionContext.secret(tenantId, id));
    expect(encryptionService.decrypt(sealed, encryptionContext.secret(tenantId, id)).decryptedData).toBe('value');
    for (const context of [
      encryptionContext.secret(tenantId, randomUUID()),
      encryptionContext.secret(randomUUID(), id),
      encryptionContext.webhookSigning(tenantId, id),
      encryptionContext.totp(id),
    ]) {
      expect(encryptionService.decrypt(sealed, context)).toEqual({ decryptedData: '', keyValid: false });
    }
    const downgraded = { ...sealed, algorithm: 'AES-256-GCM' };
    expect(encryptionService.decrypt(downgraded, encryptionContext.secret(tenantId, id)).keyValid).toBe(false);
  });

  it('is refused by the API after being copied over another secret', async () => {
    const source = await createSecret(world.tenant.id, world.projectA.id, 'dev', 'COPIED_FROM', 'copied-value');
    const target = await createSecret(world.tenant.id, world.projectA.id, 'dev', 'COPIED_TO', 'target-value');
    const { encryptedData, encryptedDek, iv, authTag, dekIv, dekAuthTag } = source;
    await prisma.secret.update({ where: { id: target.id }, data: { encryptedData, encryptedDek, iv, authTag, dekIv, dekAuthTag } });
    const res = await request(app)
      .get(`/api/v1/projects/${world.projectA.id}/environments/dev/secrets/COPIED_TO/value`)
      .set(bearer(world.owner.token));
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(JSON.stringify(res.body)).not.toContain('copied-value');
  });

  it('upgrades records in the old format, also from a previous master key', async () => {
    const crypto = await import('crypto');
    const seal = (key: Buffer, data: Buffer) => {
      const iv = randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const out = Buffer.concat([cipher.update(data), cipher.final()]);
      return { data: out.toString('hex'), iv: iv.toString('hex'), tag: cipher.getAuthTag().toString('hex') };
    };
    const legacy = (masterKey: string, value: string) => {
      const dek = randomBytes(32);
      const data = seal(dek, Buffer.from(value));
      const wrapped = seal(Buffer.from(masterKey, 'hex'), dek);
      return {
        encryptedData: data.data, iv: data.iv, authTag: data.tag,
        encryptedDek: wrapped.data, dekIv: wrapped.iv, dekAuthTag: wrapped.tag,
        algorithm: 'AES-256-GCM',
      };
    };
    const previousKey = randomBytes(32).toString('hex');
    const values: Array<[string, string]> = [['OLD_FORMAT', config.ENCRYPTION_MASTER_KEY], ['OLD_KEY', previousKey]];
    const ids: string[] = [];
    for (const [name, key] of values) {
      const row = await createSecret(world.tenant.id, world.projectB.id, 'dev', name, 'unused');
      const sealed = legacy(key, `${name}-value`);
      await prisma.secret.update({ where: { id: row.id }, data: sealed });
      ids.push(row.id);
      expect(new EncryptionService(key).decrypt(sealed, encryptionContext.secret(world.tenant.id, row.id)).decryptedData).toBe(`${name}-value`);
    }
    config.REQUIRE_BOUND_CIPHERTEXT = true;
    const strict = await prisma.secret.findUniqueOrThrow({ where: { id: ids[0] } });
    expect(encryptionService.decrypt(strict, encryptionContext.secret(world.tenant.id, ids[0])).keyValid).toBe(false);
    config.REQUIRE_BOUND_CIPHERTEXT = false;

    const summary = await backupService.rewrapMasterKey('test', null, previousKey);
    expect(summary.rewrappedSecrets).toBe(2);
    config.REQUIRE_BOUND_CIPHERTEXT = true;
    for (const [i, [name]] of values.entries()) {
      const row = await prisma.secret.findUniqueOrThrow({ where: { id: ids[i] } });
      expect(isLegacyCiphertext(row)).toBe(false);
      expect(encryptionService.decrypt(row, encryptionContext.secret(world.tenant.id, row.id)).decryptedData).toBe(`${name}-value`);
    }
  });

  it('restores a backup on other data with readable values', async () => {
    const passphrase = 'a long backup passphrase';
    const other = await createWorld();
    await createSecret(other.tenant.id, other.projectA.id, 'prod', 'BACKED_UP', 'backup-value');
    const bundle = await backupService.exportEncryptedSnapshot(other.owner.id, other.tenant.id, passphrase, { onlyTenantId: other.tenant.id });
    expect(JSON.stringify(bundle)).not.toMatch(/backup-value|BACKED_UP/);
    await prisma.secret.deleteMany({ where: { tenantId: other.tenant.id } });
    const restored = await backupService.restoreEncryptedSnapshot(other.owner.id, other.tenant.id, passphrase, bundle);
    expect(restored.restoredSecrets).toBe(1);
    const res = await request(app)
      .get(`/api/v1/projects/${other.projectA.id}/environments/prod/secrets/BACKED_UP/value`)
      .set(bearer(other.owner.token));
    expect(res.body.value).toBe('backup-value');
  });
});

describe('Changes of a credential with several fields', () => {
  const FIELDS = { host: 'db.internal', port: 5432, username: 'app', password: 'old-password', tls: { ca: 'pem' } };
  const CONNECTION = 'postgres://app:old-password@db.internal/shop';
  const as = (person: { token: string }) => ({ ...bearer(person.token), ...newClient() });

  async function createDatabaseLogin(extra: Record<string, unknown> = {}) {
    const name = `DB_${randomUUID().slice(0, 8).toUpperCase()}`;
    const res = await request(app)
      .post(`/api/v1/vault/${world.projectA.id}/environments/dev/secrets`)
      .set(as(world.owner))
      .send({ name, credentialType: 'POSTGRES', payload: FIELDS, ...extra });
    expect([res.status, res.body.error]).toEqual([201, undefined]);
    return { name, id: (await prisma.secret.findFirstOrThrow({ where: { name } })).id };
  }
  const read = async (id: string) => {
    const res = await request(app).get(`/api/v1/vault/${world.projectA.id}/secrets/${id}/value`).set(as(world.owner));
    return { value: res.body.value, payload: res.body.payload };
  };
  const change = (id: string, body: object) =>
    request(app).put(`/api/v1/vault/${world.projectA.id}/secrets/${id}`).set(as(world.owner)).send(body);

  it('keeps every field that a new value or a rotation does not mention', async () => {
    const { id, name } = await createDatabaseLogin();
    const rotate = (person: { token: string }, projectId = world.projectA.id) =>
      request(app)
        .put(`/api/v1/projects/${projectId}/environments/dev/secrets/${name}/rotate`)
        .set(as(person))
        .send({ newValue: 'new-password' });
    const rotated = await rotate(world.owner);
    expect([rotated.status, rotated.body.error]).toEqual([200, undefined]);
    expect(await read(id)).toEqual({ value: 'new-password', payload: { ...FIELDS, password: 'new-password' } });

    // The address takes the id of the project, so it has to check the rights in that project
    expect((await rotate(world.viewer)).status).toBe(403);
    expect((await rotate((await createWorld()).owner)).status).toBe(404);
    await prisma.projectMember.create({ data: { projectId: world.projectA.id, userId: world.viewer.id, role: 'EDITOR', allowedEnvironments: ['prod'] } });
    expect((await rotate(world.viewer)).body.code).toBe('ENV_SCOPE_DENIED');
    await prisma.projectMember.update({
      where: { userId_projectId: { userId: world.viewer.id, projectId: world.projectA.id } },
      data: { allowedEnvironments: ['dev'] },
    });
    expect((await rotate(world.viewer)).status).toBe(200);
    const machine = await createPassport(world.tenant.id, world.projectA.id, ['*:*']);
    const byMachine = await request(app)
      .put(`/api/v1/projects/${world.projectA.id}/environments/dev/secrets/${name}/rotate`)
      .set({ ...passport(machine.token), ...newClient() })
      .send({ newValue: 'x' });
    expect([byMachine.status, byMachine.body.code]).toEqual([403, 'MACHINE_NOT_ALLOWED']);
    expect((await request(app).delete(`/api/v1/projects/${world.projectA.id}/environments/dev/secrets/${name}`).set(as(world.viewer))).status).toBe(403);
    await prisma.projectMember.deleteMany({ where: { userId: world.viewer.id } });

    expect((await change(id, { value: 'third-password' })).status).toBe(200);
    expect(await read(id)).toEqual({ value: 'third-password', payload: { ...FIELDS, password: 'third-password' } });
    expect((await change(id, { description: 'only a text' })).status).toBe(200);
    expect((await read(id)).payload).toEqual({ ...FIELDS, password: 'third-password' });

    // Another type has other fields
    expect((await change(id, { credentialType: 'ENV_VAR', value: 'plain' })).status).toBe(200);
    expect(await read(id)).toEqual({ value: 'plain', payload: null });
  });

  it('keeps a value of its own next to the fields, but no copy that would be out of date', async () => {
    const own = await createDatabaseLogin({ value: CONNECTION });
    expect((await change(own.id, { payload: { ...FIELDS, password: 'new' } })).status).toBe(200);
    expect(await read(own.id)).toEqual({ value: CONNECTION, payload: { ...FIELDS, password: 'new' } });
    expect((await change(own.id, { value: 'postgres://new' })).status).toBe(200);
    expect(await read(own.id)).toEqual({ value: 'postgres://new', payload: { ...FIELDS, password: 'new' } });

    const changed = { ...FIELDS, password: 'new' };
    for (const [copy, updated] of [[FIELDS.password, 'new'], [JSON.stringify(FIELDS), JSON.stringify(changed)]]) {
      const { id } = await createDatabaseLogin({ value: copy });
      expect((await change(id, { payload: changed })).status).toBe(200);
      expect(await read(id)).toEqual({ value: updated, payload: changed });
    }
  });

  it('refuses a new value that belongs to no field, instead of leaving the old secret in place', async () => {
    const payload = { clientId: 'id', clientSecret: 'old' };
    const { id, name } = await createDatabaseLogin({ credentialType: 'OAUTH', payload });
    const rotated = await request(app)
      .put(`/api/v1/projects/${world.projectA.id}/environments/dev/secrets/${name}/rotate`)
      .set(as(world.owner))
      .send({ newValue: 'new' });
    expect([rotated.status, rotated.body.error]).toEqual([400, expect.stringContaining('several fields')]);
    expect((await change(id, { value: 'new' })).status).toBe(400);
    expect((await change(id, { payload: {} })).status).toBe(400);
    expect((await read(id)).payload).toEqual(payload);
    // Fields replace a text completely, so programs do not go on getting the old one. The history keeps it
    const text = await createDatabaseLogin({ credentialType: 'GENERIC', value: 'as text', payload: undefined });
    expect((await change(text.id, { payload: { notes: 'n' } })).status).toBe(200);
    expect(await read(text.id)).toEqual({ value: '{"notes":"n"}', payload: { notes: 'n' } });
    const restored = await request(app)
      .post(`/api/v1/vault/${world.projectA.id}/secrets/${text.id}/versions/1/rollback`)
      .set(as(world.owner))
      .send({});
    expect(restored.status).toBe(200);
    expect(await read(text.id)).toEqual({ value: 'as text', payload: null });
  });

  it('is saved the same way by somebody it is shared with, one change after the other', async () => {
    const { id } = await createDatabaseLogin();
    const { viewer: guest } = await createWorld();
    const share = await prisma.credentialShare.create({
      data: {
        tenantId: world.tenant.id,
        projectId: world.projectA.id,
        secretId: id,
        sharedByUserId: world.owner.id,
        sharedWithUserId: guest.id,
        permission: 'WRITE',
        expiresAt: new Date(Date.now() + 3_600_000),
      },
    });
    const answers = await Promise.all(
      ['one', 'two', 'three'].map(value =>
        request(app).put(`/api/v1/shares/received/${share.id}/value`).set(as(guest)).send({ value }),
      ),
    );
    expect(answers.map(({ status }) => status)).toEqual([200, 200, 200]);
    // No description or other details that were not shared
    expect(Object.keys(answers[0].body.credential).sort()).toEqual(['credentialType', 'id', 'name', 'updatedAt', 'version']);
    const { value, payload } = await read(id);
    expect(payload).toEqual({ ...FIELDS, password: value });
    const versions = await prisma.secretVersion.findMany({ where: { secretId: id }, orderBy: { version: 'asc' } });
    expect(versions.map(({ version }) => version)).toEqual([1, 2, 3, 4]);
    expect(versions.filter(({ isActive }) => isActive).map(({ version }) => version)).toEqual([4]);
  });
});

describe('The master key', () => {
  it('stops the start when it belongs to another database, but not because of a single broken record', async () => {
    await resetDatabase();
    await backupService.assertMasterKeyFits();
    const { tenant, projectA } = await createWorld();
    const otherKey = new EncryptionService(randomBytes(32).toString('hex'));
    const foreign = await createSecret(tenant.id, projectA.id, 'dev', 'FOREIGN', 'x');
    await prisma.secret.update({ where: { id: foreign.id }, data: otherKey.encrypt('x', encryptionContext.secret(tenant.id, foreign.id)) });
    await prisma.user.updateMany({ data: { totpSecretEncrypted: null } });
    await expect(backupService.assertMasterKeyFits()).rejects.toThrow('does not belong to this database');

    await createSecret(tenant.id, projectA.id, 'dev', 'READABLE', 'y');
    await backupService.assertMasterKeyFits();
    world = await createWorld();
  });
});

describe('References between credentials', () => {
  it('leave a trace for every credential whose value was given out', async () => {
    const { projectA: project, owner } = await createWorld();
    const { tenantId } = project;
    const add = (name: string, value: string) => createSecret(tenantId, project.id, 'dev', name, value);
    const root = await add('ROOT_PASSWORD', 'value-of-root');
    const middle = await add('MIDDLE', '${ROOT_PASSWORD}/${MIDDLE}');
    const url = await add('URL', 'https://${MIDDLE}@db?${UNKNOWN}');
    await prisma.secret.updateMany({ where: { id: { in: [root.id, middle.id] } }, data: { folderPath: 'infra' } });
    await prisma.secret.update({ where: { id: url.id }, data: { folderPath: 'app' } });
    const headers = { ...bearer(owner.token), ...newClient() };
    const resolved = 'https://value-of-root/${MIDDLE}@db?${UNKNOWN}';

    const single = await request(app).get(`/api/v1/vault/${project.id}/secrets/${url.id}/value?resolve=true`).set(headers);
    expect([single.status, single.body.value]).toEqual([200, resolved]);
    const reads = await prisma.auditLog.findMany({ where: { tenantId, action: 'ACCESS_VALUE' }, orderBy: { sequence: 'asc' } });
    expect(reads.map(({ resourceId, metadata }) => ({ resourceId, ...(metadata as object) }))).toMatchObject([
      { resourceId: 'URL', secretId: url.id, folderPath: 'app', referenced: ['MIDDLE', 'ROOT_PASSWORD'] },
      { resourceId: 'MIDDLE', secretId: middle.id, folderPath: 'infra', via: 'REFERENCE', referencedBy: url.id },
      { resourceId: 'ROOT_PASSWORD', secretId: root.id, folderPath: 'infra', via: 'REFERENCE', referencedBy: url.id },
    ]);

    const bundle = await request(app)
      .post(`/api/v1/projects/${project.id}/environments/dev/runtime-bundle`)
      .set(headers)
      .send({ folderPath: 'app' });
    expect(bundle.body.variables).toEqual({ URL: resolved });
    const loaded = await prisma.auditLog.findFirstOrThrow({ where: { tenantId, action: 'RUNTIME_BUNDLE_FETCH' } });
    expect(loaded.metadata).toMatchObject({
      folderPath: 'app', credentialCount: 1, referencedCount: 2, referenced: ['MIDDLE', 'ROOT_PASSWORD'],
    });
    expect(JSON.stringify([reads, loaded])).not.toContain('value-of-root');
  });

  it('cannot make the bundle for a program endlessly large', async () => {
    const { projectA: project, owner } = await createWorld();
    await createSecret(project.tenantId, project.id, 'dev', 'LONG', 'x'.repeat(16_000));
    for (let index = 0; index < 22; index += 1) {
      await createSecret(project.tenantId, project.id, 'dev', `MANY_${index}`, '${LONG}'.repeat(60));
    }
    const load = (body: object) =>
      request(app).post(`/api/v1/projects/${project.id}/environments/dev/runtime-bundle`).set({ ...bearer(owner.token), ...newClient() }).send(body);
    const all = await load({});
    expect([all.status, all.body.code]).toEqual([422, 'BUNDLE_TOO_LARGE']);
    // Not the one that means "nothing has changed" to a program
    expect(all.headers.etag).toMatch(/^W\//);
    await prisma.secret.updateMany({ where: { projectId: project.id, name: { in: ['MANY_1', 'MANY_2'] } }, data: { folderPath: 'app' } });
    expect((await load({ folderPath: 'app' })).body.variables.MANY_1).toHaveLength(960_000);
    expect((await load({ resolve: false })).body.count).toBe(23);

    // Small fields, but each becomes a variable with the long name of the credential
    const fields = Object.fromEntries(Array.from({ length: 9_900 }, (_, index) => [`f${index}`, '1']));
    for (let index = 0; index < 14; index += 1) {
      await createSecret(project.tenantId, project.id, 'dev', `${'N'.repeat(120)}_${index}`, encodeSecretPayload('', fields), 'names');
    }
    await prisma.secret.updateMany({ where: { projectId: project.id, folderPath: 'names' }, data: { credentialType: 'GENERIC' } });
    expect((await load({ folderPath: 'names' })).body.code).toBe('BUNDLE_TOO_LARGE');
  });

  it('always gives programs the same one of two credentials with the same name', async () => {
    const { projectA: project, owner } = await createWorld();
    for (const folder of ['b', 'c', 'a']) await createSecret(project.tenantId, project.id, 'dev', 'SAME', `from-${folder}`, folder);
    const { body } = await request(app)
      .post(`/api/v1/projects/${project.id}/environments/dev/runtime-bundle`).set({ ...bearer(owner.token), ...newClient() }).send({});
    expect(body.variables).toEqual({ SAME: 'from-c' });
    expect(body.credentials.map(({ folderPath }: { folderPath: string }) => folderPath)).toEqual(['a', 'b', 'c']);
  });
});

describe('IV-011: webhooks cannot reach internal systems', () => {
  function fakeNetwork(answers: Record<string, string[][]>) {
    const sent: WebhookRequest[] = [];
    return {
      sent,
      resolve: async (hostname: string): Promise<ResolvedAddress[]> => {
        const queue = answers[hostname];
        const addresses = queue.length > 1 ? queue.shift()! : queue[0];
        return addresses.map(address => ({ address, family: address.includes(':') ? 6 : 4 }));
      },
      send: async (req: WebhookRequest) => {
        sent.push(req);
        return { status: 200 };
      },
    };
  }
  const input = (url: string) => ({ name: 'hook', url, events: ['*'] });

  it('refuses private, metadata and mixed answers when saving', async () => {
    for (const addresses of [
      ['127.0.0.1'], ['10.0.0.5'], ['169.254.169.254'], ['::1'], ['::ffff:10.0.0.1'], ['fd00:ec2::254'],
      ['64:ff9b::a00:1'], ['93.184.216.34', '192.168.1.1'],
    ]) {
      const network = fakeNetwork({ 'hooks.example.com': [addresses] });
      await expect(new WebhookService(network).createWebhook(world.tenant.id, input('https://hooks.example.com/x'))).rejects.toThrow(/Disallowed/);
    }
    const network = fakeNetwork({ 'hooks.example.com': [['93.184.216.34']] });
    for (const url of ['http://hooks.example.com/x', 'https://user:pw@hooks.example.com/', 'https://localhost/', 'https://2130706433/', 'https://[::1]/']) {
      await expect(new WebhookService(network).createWebhook(world.tenant.id, input(url))).rejects.toThrow();
    }
  });

  it('checks again for every delivery and connects to the address it checked', async () => {
    const network = fakeNetwork({ 'rebind.example.com': [['93.184.216.34'], ['93.184.216.34'], ['127.0.0.1']] });
    const service = new WebhookService(network);
    const hook = await service.createWebhook(world.tenant.id, input('https://rebind.example.com/secret-path-1234'));
    expect(hook.url).not.toContain('secret-path');

    expect((await service.sendTestPing(world.tenant.id, hook.id)).ok).toBe(true);
    expect(network.sent.map(r => r.address.address)).toEqual(['93.184.216.34']);

    expect((await service.sendTestPing(world.tenant.id, hook.id)).ok).toBe(false); // the name now points inside
    await service.dispatchEvent(world.tenant.id, 'SECRET_READ', {});
    expect(network.sent).toHaveLength(1);
    await service.deleteWebhook(world.tenant.id, hook.id);
  });
});

describe('IV-010: share links stay out of the logs', () => {
  let restore: () => Promise<void>;
  beforeAll(async () => {
    restore = await useSettings({ ALLOW_EXTERNAL_SHARE_LINKS: 'true', LOG_LEVEL: 'DEBUG', ENABLE_CONSOLE_LOG: 'true' });
  });
  afterAll(() => restore());

  const createLink = async (pin: string) => {
    const secret = await createSecret(world.tenant.id, world.projectA.id, 'dev', `SHARED_${randomUUID().slice(0, 8)}`, 'shared-value');
    return shareService.createExternalShareLink({
      tenantId: world.tenant.id,
      projectId: world.projectA.id,
      secretId: secret.id,
      createdByUserId: world.owner.id,
      expiresAt: new Date(Date.now() + 3600_000),
      maxViews: 1,
      pin,
    });
  };

  it('logs neither token, PIN nor value, but a request id', async () => {
    const lines: string[] = [];
    for (const method of ['log', 'info', 'warn', 'error', 'debug'] as const) {
      vi.spyOn(console, method).mockImplementation((...args) => void lines.push(args.map(String).join(' ')));
    }
    const link = await createLink('pin-marker-77');
    const url = `/api/v1/public/share/${link.token}`;
    const meta = await request(app).get(url).set(newClient());
    await request(app).post(`${url}/reveal?token=${link.token}`).set(newClient()).send({ pin: 'wrong-marker' });
    await request(app).get(`/api/v1/public/share/%65xt_${link.token.slice(4)}`).set(newClient());
    await request(app).get(`/no/such/page/${link.token}`).set(newClient());
    const revealed = await request(app).post(`${url}/reveal`).set(newClient()).send({ pin: 'pin-marker-77' });
    expect(JSON.stringify(revealed.body)).toContain('shared-value');
    await new Promise(resolve => setTimeout(resolve, 50));
    const log = lines.join('\n');
    expect(log).toContain(meta.headers['x-request-id']);
    for (const marker of [link.token, link.token.slice(4), 'pin-marker-77', 'wrong-marker', 'shared-value']) {
      expect(log).not.toContain(marker);
    }
    expect(await prisma.auditLog.count({ where: { metadata: { string_contains: link.token } } })).toBe(0);
  });

  it('says nothing about the secret before the PIN, and locks after wrong ones', async () => {
    const link = await createLink('2468');
    const url = `/api/v1/public/share/${link.token}`;
    const meta = await request(app).get(url).set(newClient());
    expect(JSON.stringify(meta.body)).not.toMatch(/SHARED_/);
    for (let i = 0; i < MAX_PIN_ATTEMPTS; i++) {
      expect((await request(app).post(`${url}/reveal`).set(newClient()).send({ pin: '0000' })).status).toBeGreaterThanOrEqual(400);
    }
    const late = await request(app).post(`${url}/reveal`).set(newClient()).send({ pin: '2468' });
    expect(late.status).toBeGreaterThanOrEqual(400);
    expect(JSON.stringify(late.body)).not.toContain('shared-value');
  });

  it('gives a single-view link to one of several simultaneous readers', async () => {
    const link = await createLink('2468');
    const results = await Promise.all(
      Array.from({ length: 6 }, () =>
        request(app).post(`/api/v1/public/share/${link.token}/reveal`).set(newClient()).send({ pin: '2468' }),
      ),
    );
    expect(results.filter(r => JSON.stringify(r.body).includes('shared-value'))).toHaveLength(1);
  });
});

describe('IV-020: security baseline', () => {
  const baseline = SYSTEM_SETTING_DEFINITIONS.filter(d => d.baseline);

  it('is what a new installation starts with, also after a restart', async () => {
    await prisma.systemSetting.deleteMany();
    await systemSettingsService.init();
    await systemSettingsService.init();
    expect(baseline.length).toBeGreaterThan(5);
    for (const def of baseline) expect([def.key, def.baseline!.isMet(systemSettingsService.get(def.key))]).toEqual([def.key, true]);
    expect(await systemSettingsService.listBaselineExceptions()).toEqual([]);
  });

  it('lists every exception with owner, approval and review date', async () => {
    const operator = await prisma.user.update({ where: { id: world.owner.id }, data: { isPlatformAdmin: true } });
    const save = await request(app)
      .put('/api/v1/system-settings')
      .set(bearer(world.owner.token))
      .send({ settings: { REQUIRE_EXTERNAL_SHARE_PIN: 'false' } });
    expect(save.status).toBe(200);
    await systemSettingsService.init(); // restart
    const [exception, ...others] = await systemSettingsService.listBaselineExceptions();
    expect(others).toEqual([]);
    expect(exception).toMatchObject({ key: 'REQUIRE_EXTERNAL_SHARE_PIN', current: 'false', owner: operator.email, needsReview: false });
    expect(exception.reviewBy!.getTime()).toBeGreaterThan(Date.now() + 80 * 86_400_000);

    await prisma.systemSetting.update({
      where: { key: exception.key },
      data: { updatedAt: new Date(Date.now() - 100 * 86_400_000) },
    });
    expect((await systemSettingsService.listBaselineExceptions())[0].needsReview).toBe(true);
    await request(app).post(`/api/v1/system-settings/${exception.key}/approve-exception`).set(bearer(world.owner.token)).send({}).expect(200);
    expect((await systemSettingsService.listBaselineExceptions())[0].needsReview).toBe(false);
    await prisma.systemSetting.deleteMany();
    await systemSettingsService.init();
  });
});
