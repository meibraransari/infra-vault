import { gzipSync } from 'zlib';
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import request from 'supertest';
import app from '../../src/app';
import { isTrustedProxyIp, validateTrustedProxyList } from '../../src/utils/ip-allowlist';
import { logger } from '../../src/utils/logger';
import { prisma, createTenantWithUsers, resetDatabase } from '../helpers/seed';
import { requireTestEnv } from '../helpers/test-env';
import { bearer, createPassport, createWorld, newClient, useSettings } from '../helpers/world';

describe('Security: input hardening', () => {
  beforeAll(() => requireTestEnv());

  beforeEach(async () => {
    await resetDatabase();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it('rejects secret names with injection characters', async () => {
    const { tenant, adminToken } = await createTenantWithUsers();
    const res = await request(app)
      .post(`/api/v1/secrets/${tenant.id}/envs/prod/secrets`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ name: "test' OR '1'='1", value: 'x' });

    expect(res.status).toBe(400);
  });

  it('rejects oversized secret values', async () => {
    const { tenant, adminToken } = await createTenantWithUsers();
    const huge = 'a'.repeat(20000);
    const res = await request(app)
      .post(`/api/v1/secrets/${tenant.id}/envs/prod/secrets`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ name: 'HUGE', value: huge });

    expect(res.status).toBe(400);
  });

  it('answers requests it cannot read as mistakes of the client, without quoting them', async () => {
    const log = [vi.spyOn(logger, 'warn'), vi.spyOn(logger, 'error')];
    const send = (headers: Record<string, string>, body: string) =>
      request(app).post('/api/v1/auth/login').set({ 'Content-Type': 'application/json', ...headers }).send(body);
    const answers = [
      await send({}, '{"password":"hunter2-in-a-broken-body'),
      await send({ 'Content-Encoding': 'made-up' }, '{}'),
      await send({ 'Content-Type': 'application/json; charset=made-up' }, '{}'),
      await send({ 'Content-Encoding': 'gzip' }, 'hunter2, but not compressed'),
      await send({ 'Content-Type': 'application/x-www-form-urlencoded' }, 'hunter2=1&'.repeat(1500)),
      await request(app).get('/api/v1/public/share/hunter2%FF'),
    ];
    expect(answers.map(res => res.status)).toEqual([400, 415, 415, 415, 413, 400]);
    for (const { text } of answers) expect(text).not.toMatch(/hunter2|made-up|Internal/);

    const [warnings, errors] = log.map(spy => spy.mock.calls);
    expect(errors).toEqual([]);
    expect(warnings.length).toBeGreaterThanOrEqual(answers.length);
    expect(JSON.stringify(warnings)).not.toMatch(/hunter2|made-up/i);
  });

  it('refuses requests that would be many times as large in the memory, before anybody signs in', async () => {
    const send = (body: string | Buffer, headers: Record<string, string> = {}) =>
      request(app)
        .post('/api/v1/auth/login')
        .set({ ...newClient(), 'Content-Type': 'application/json', ...headers })
        .serialize(bytes => bytes) // without this, a Buffer would be sent as a JSON object
        .send(body);
    const lists = `[${'{},'.repeat(300_000)}{}]`;
    const answers = [
      await send(lists),
      await send(`{"email":${lists}`),
      await send(gzipSync('{"email":"a@example.test"}'), { 'Content-Encoding': 'gzip' }),
      // Would look like a text without any values to a check that expects UTF-8
      await send(Buffer.from(lists.slice(0, 400_000), 'utf16le'), { 'Content-Type': 'application/json; charset=utf-16le' }),
    ];
    expect(answers.map(res => res.status)).toEqual([413, 413, 415, 415]);
  });

  it('answers unknown addresses without naming the framework or quoting them', async () => {
    for (const path of ['/api/v1/no-such/thing/<b>', '/no-such-page', '/api/v2/health']) {
      const res = await request(app).get(encodeURI(path));
      expect([path, res.status, res.body]).toEqual([path, 404, { error: 'Not found' }]);
    }
  });

  it('reads nothing from addresses that are not allowed', async () => {
    const restore = await useSettings({ ENABLE_GLOBAL_IP_RESTRICTION: 'true', GLOBAL_ALLOWED_IPS: '203.0.113.0/24' });
    try {
      const broken = request(app).post('/api/v1/auth/login').set({ ...newClient(), 'Content-Type': 'application/json' }).send('{"a"');
      expect((await broken).body.code).toBe('IP_RESTRICTED');
    } finally {
      await restore();
    }
  });

  it('limits the details of a credential, because lists have those of all credentials in the memory', async () => {
    const world = await createWorld();
    const headers = { ...bearer(world.owner.token), ...newClient() };
    const url = `/api/v1/vault/${world.projectA.id}`;
    const create = (extra: object) => request(app).post(`${url}/environments/dev/secrets`).set(headers).send({ name: 'KEY', value: 'x', ...extra });
    const list = (length: number) => ({ list: Array.from({ length }, () => []) });
    const refusals = [await create({ metadata: list(200) }), await create({ payload: list(6_000) })];
    expect(refusals.map(res => [res.status, res.body.details?.[0]?.message])).toEqual([
      [400, 'Metadata is too large'],
      [400, 'Payload has too many details'],
    ]);
    const { secret } = (await create({ metadata: { tags: Array(150).fill('tag') }, payload: list(4_000) })).body;
    const change = await request(app).put(`${url}/secrets/${secret.id}`).set(headers).send({ metadata: list(200) });
    expect(change.status).toBe(400);
  });

  it('refuses text that the database cannot store, but keeps every character of a secret', async () => {
    const errors = vi.spyOn(logger, 'error');
    const world = await createWorld();
    const headers = { ...bearer(world.owner.token), ...newClient() };
    const url = `/api/v1/vault/${world.projectA.id}/environments/dev/secrets`;
    const create = (extra: object) => request(app).post(url).set(headers).send({ name: 'KEY', value: 'x', ...extra });
    const nested = JSON.parse(`${'{"a":'.repeat(150)}1${'}'.repeat(150)}`);
    for (const extra of [
      { description: 'a\0b' },
      { description: 'a\ud800b' },
      { value: 'a\ud800b' },
      { metadata: { 'a\0b': 1 } },
      { metadata: { list: ['a\udc00'] } },
      { metadata: nested },
    ]) {
      const res = await create(extra);
      expect([extra, res.status, res.body.error]).toEqual([extra, 400, expect.stringMatching(/^Bad Request: The request has characters/)]);
    }
    for (const address of [`${url}?folderPath=a%00b`, `/api/v1/shares/recipients?q=%00`, '/api/v1/public/share/%00']) {
      expect((await request(app).get(address).set(headers)).status).toBe(400);
    }

    const secret = { value: 'a\0b', payload: { password: 'c\0d', note: '🔐' } };
    const created = await create(secret);
    expect(created.status).toBe(201);
    const { id } = await prisma.secret.findFirstOrThrow({ where: { name: 'KEY' } });
    const read = await request(app).get(`/api/v1/vault/${world.projectA.id}/secrets/${id}/value`).set(headers);
    expect(read.body).toMatchObject(secret);
    expect(errors).not.toHaveBeenCalled();
  });

  it('treats names that every JavaScript object has like any other text', async () => {
    const world = await createWorld();
    const headers = { ...bearer(world.owner.token), ...newClient() };
    const environments = `/api/v1/vault/${world.projectA.id}/environments`;
    const created = await request(app).post(`${environments}/constructor/secrets`).set(headers).send({ name: 'KEY', value: 'x' });
    expect(created.status).toBe(201);
    expect((await request(app).patch(`${environments}/dev`).set(headers).send({ description: 'still works' })).status).toBe(200);
    const all = await prisma.vaultEnvironment.findMany({ where: { projectId: world.projectA.id }, orderBy: { slug: 'asc' } });
    expect(all.map(({ slug, name, icon }) => [slug, name, icon])).toContainEqual(['constructor', 'constructor', '🌿']);

    const { token } = await createPassport(world.tenant.id, world.projectA.id, ['dev:read']);
    const login = await request(app).post('/api/v1/auth/passport-login').set(newClient()).send({ token, expiresIn: 'constructor' });
    expect([login.status, login.body.expiresIn]).toEqual([200, '1h']);
    expect(validateTrustedProxyList('loopback, constructor').valid).toBe(false);
    expect(isTrustedProxyIp('192.0.2.1', 'constructor')).toBe(false);
  });

  it('rejects too-large JSON bodies (413)', async () => {
    const { tenant, adminToken } = await createTenantWithUsers();
    const bigMetadata: Record<string, string> = {};
    for (let i = 0; i < 10000; i++) bigMetadata[`k${i}`] = 'x'.repeat(50);

    const res = await request(app)
      .post(`/api/v1/secrets/${tenant.id}/envs/prod/secrets`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ name: 'META', value: 'x', metadata: bigMetadata });

    expect([400, 413]).toContain(res.status);
  });
});

