import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import request from 'supertest';
import app from '../../src/app';
import { MAX_BODY } from '../../src/middlewares/body-memory';
import { prisma, createTenantWithUsers, resetDatabase } from '../helpers/seed';
import { requireTestEnv } from '../helpers/test-env';
import { clearRateLimits, newClient } from '../helpers/world';

describe('Security: rate limiting / DoS resistance', () => {
  beforeAll(() => requireTestEnv());

  beforeEach(async () => {
    await resetDatabase();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it('rate limits secret value fetch attempts (simulated DDoS)', async () => {
    const { tenant, adminToken } = await createTenantWithUsers();

    const created = await request(app)
      .post(`/api/v1/secrets/${tenant.id}/envs/prod/secrets`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ name: 'API_KEY', value: 'abc' });
    expect(created.status).toBe(201);

    // Burst requests: expect at least one 429 due to limit (60/60s)
    const burst = await Promise.all(
      Array.from({ length: 80 }).map(() =>
        request(app)
          .get(`/api/v1/secrets/${tenant.id}/envs/prod/secrets/API_KEY/value`)
          .set('Authorization', `Bearer ${adminToken}`),
      ),
    );

    expect(burst.some((r) => r.status === 429)).toBe(true);
  });

  it('counts all addresses of an IPv6 network together', async () => {
    await clearRateLimits();
    const signIn = (address: string) =>
      request(app).post('/api/v1/auth/login').set('X-Forwarded-For', address).send({ email: 'nobody@example.com', password: 'wrong' });
    const statuses = [];
    for (let i = 1; i <= 30; i++) statuses.push((await signIn(`2001:db8:1:2::${i.toString(16)}`)).status);
    expect(statuses).toContain(429);
    expect((await signIn('2001:db8:1:3::1')).status).not.toBe(429);
  });

  it('does not let unfinished bodies fill the memory', async () => {
    const server = app.listen(0);
    const { port } = server.address() as AddressInfo;
    const open: http.ClientRequest[] = [];
    // Announces a body and sends only the beginning
    const begin = (client: Record<string, string>, headers: Record<string, string | number>, path = '/api/v1/auth/login') =>
      new Promise<number | 'waiting' | undefined>(resolve => {
        const req = http.request({ port, method: 'POST', path, headers: { ...client, ...headers } });
        req.on('response', res => resolve(res.resume().statusCode)).on('error', () => undefined);
        req.write('{');
        open.push(req);
        setTimeout(() => resolve('waiting'), 700);
      });
    const json = { 'Content-Type': 'application/json' };
    const attacker = newClient();
    try {
      const announced = await Promise.all(Array.from({ length: 12 }, () => begin(attacker, { ...json, 'Content-Length': MAX_BODY })));
      const chunked = await Promise.all(Array.from({ length: 12 }, () => begin(attacker, { ...json, 'Transfer-Encoding': 'chunked' })));
      expect([announced, chunked].map(all => all.filter(answer => answer === 'waiting').length)).toEqual([12, 4]);
      expect(chunked.filter(answer => answer === 429)).toHaveLength(8);
      // Not a way around it: the routes for large files read nothing before they know who is asking
      const form = { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': MAX_BODY };
      expect(await begin(attacker, form)).toBe(429);
      expect(await begin(attacker, form, '/api/v1/transfers/import')).toBe(401);

      // Everybody else, and small requests of the same client, go on as usual
      expect(await begin(newClient(), { ...json, 'Content-Length': MAX_BODY })).toBe('waiting');
      expect((await request(server).post('/api/v1/auth/login').set(attacker).send({})).status).toBe(400);

      open.forEach(req => req.destroy());
      await expect.poll(() => begin(attacker, { ...json, 'Content-Length': MAX_BODY })).toBe('waiting');
    } finally {
      open.forEach(req => req.destroy());
      await new Promise(resolve => server.close(resolve));
    }
  });
});

