import { randomUUID } from 'crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { config, findKeyProblems } from '../../src/config/env';
import * as redis from '../../src/config/redis';
import appDatabase from '../../src/lib/prisma';
import {
  createSetupToken,
  listPlatformAdmins,
  resetAuthenticator,
  revokePlatformAdmin,
} from '../../src/services/platform-admin.service';
import { maintenanceService } from '../../src/services/maintenance.service';
import { AuthService, EmailService } from '../../src/services/user-auth';
import { generateTotpCode } from '../../src/utils/totp';
import { signToken, verifyToken } from '../../src/utils/tokens';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPerson,
  createWorld,
  CSRF,
  newClient,
  PASSWORD,
  prisma,
  request,
  useSettings,
  type Person,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;
let world: World;
let restoreSettings: () => Promise<void>;

beforeAll(async () => {
  await resetDatabase();
  restoreSettings = await useSettings({
    REQUIRE_TOTP_2FA: 'false',
    SESSION_IDLE_TIMEOUT_MINUTES: '30',
    SESSION_ABSOLUTE_TIMEOUT_HOURS: '12',
    ACCESS_TOKEN_TTL_MINUTES: '15',
  });
  world = await createWorld();
});
beforeEach(clearRateLimits);
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});
afterAll(async () => {
  await restoreSettings();
  await resetDatabase();
  await prisma.$disconnect();
});

const login = (person: Pick<Person, 'email'>, extra: Record<string, string> = {}) =>
  request(app).post('/api/v1/auth/login').set(newClient()).send({ email: person.email, password: PASSWORD, ...extra });

const refreshCookie = (res: { headers: Record<string, unknown> }) =>
  ((res.headers['set-cookie'] as string[] | undefined) || []).find(c => c.startsWith('iv_refresh_token='));
const cookiePair = (res: { headers: Record<string, unknown> }) => refreshCookie(res)!.split(';')[0];

const refresh = (cookie: string, body: object = {}) =>
  request(app).post('/api/v1/auth/refresh').set({ ...CSRF, Cookie: cookie }).send(body);
const me = (token: string, headers: Record<string, string> = {}) =>
  request(app).get('/api/v1/auth/me').set({ ...bearer(token), ...headers });

describe('IV-008: the refresh token stays out of reach of scripts', () => {
  it('is an HttpOnly, SameSite=Strict cookie and never part of an answer', async () => {
    const person = await createPerson(world.tenant.id, 'USER');
    const signedIn = await login(person);
    expect(signedIn.status).toBe(200);
    const refreshed = await refresh(cookiePair(signedIn));
    for (const res of [signedIn, refreshed]) {
      expect(res.body.accessToken).toBeTruthy();
      expect(refreshCookie(res)).toMatch(/HttpOnly/i);
      expect(refreshCookie(res)).toMatch(/SameSite=Strict/i);
      expect(refreshCookie(res)).toMatch(/Path=\/api\/v1\/auth(;|$)/i);
      const value = decodeURIComponent(cookiePair(res).split('=')[1]);
      expect(JSON.stringify(res.body)).not.toContain(value);
      expect(res.body).not.toHaveProperty('refreshToken');
    }
  });

  it('needs the CSRF header', async () => {
    const signedIn = await login(await createPerson(world.tenant.id, 'USER'));
    const res = await request(app).post('/api/v1/auth/refresh').set('Cookie', cookiePair(signedIn)).send({});
    expect([res.status, res.body.code]).toEqual([403, 'CSRF_HEADER_REQUIRED']);
  });

  it('stops working after signing out, together with the access token', async () => {
    const signedIn = await login(await createPerson(world.tenant.id, 'USER'));
    const cookie = cookiePair(signedIn);
    await request(app).post('/api/v1/auth/logout').set({ ...CSRF, Cookie: cookie }).send({}).expect(200);
    expect((await refresh(cookie)).status).toBe(401);
    expect((await me(signedIn.body.accessToken)).status).toBe(401);
  });

  it('keeps the organization of the browser tab that asks', async () => {
    const person = await createPerson(world.tenant.id, 'USER');
    const other = await prisma.tenant.create({ data: { name: 'Other', slug: `other-${randomUUID()}`, settings: {} } });
    const foreign = await prisma.tenant.create({ data: { name: 'Foreign', slug: `foreign-${randomUUID()}`, settings: {} } });
    await prisma.userTenant.create({ data: { userId: person.id, tenantId: other.id, role: 'USER' } });
    const signedIn = await login(person);
    const chosen = await refresh(cookiePair(signedIn), { tenantId: other.id });
    expect(verifyToken('access', chosen.body.accessToken)?.tenantId).toBe(other.id);
    const refused = await refresh(cookiePair(chosen), { tenantId: foreign.id });
    expect(verifyToken('access', refused.body.accessToken)?.tenantId).not.toBe(foreign.id);
  });
});

describe('IV-013: a refresh token works once', () => {
  it.each([true, false])('lets exactly one of several simultaneous renewals succeed (cache available: %s)', async cache => {
    const signedIn = await login(await createPerson(world.tenant.id, 'USER'));
    if (!cache) vi.spyOn(redis, 'getRedisClient').mockResolvedValue(null);
    // Open the connections of the app first; this test is about the renewals, not about a cold pool
    await vi.waitFor(() =>
      Promise.all(Array.from({ length: 8 }, () => appDatabase.$queryRaw`SELECT 1 FROM pg_sleep(0.05)`)),
    );
    const cookie = cookiePair(signedIn);
    const results = await Promise.all(Array.from({ length: 8 }, () => refresh(cookie)));
    const statuses = results.map(r => r.status).sort();
    expect(statuses).toEqual([200, ...Array(7).fill(409)]);
  });

  it('ends the session when an old token comes back later, and only that one', async () => {
    const person = await createPerson(world.tenant.id, 'USER');
    const signedIn = await login(person);
    const old = cookiePair(signedIn);
    const next = await refresh(old);
    await prisma.userSession.updateMany({ data: { refreshedAt: new Date(Date.now() - 5 * 60_000) } });
    expect((await refresh(old)).status).toBe(401);
    expect((await refresh(cookiePair(next))).status).toBe(401);
    expect((await me(person.token)).status).toBe(200);
  });
});

const MINUTE = 60_000;

describe('IV-018: the server ends idle and old sessions', () => {
  it('counts activity, not background requests', async () => {
    const signedIn = await login(await createPerson(world.tenant.id, 'USER'));
    const start = Date.now();
    vi.useFakeTimers({ toFake: ['Date'], now: start });
    let cookie = cookiePair(signedIn);
    let token = signedIn.body.accessToken as string;

    // Renewals and background requests go on while nobody uses the app
    for (const minute of [10, 20, 29]) {
      vi.setSystemTime(start + minute * MINUTE);
      const renewed = await refresh(cookie);
      expect([minute, renewed.status]).toEqual([minute, 200]);
      cookie = cookiePair(renewed);
      token = renewed.body.accessToken;
      expect((await me(token, { 'X-InfraVault-Background': '1' })).status).toBe(200);
    }
    vi.setSystemTime(start + 30 * MINUTE + 1000);
    expect((await me(token, { 'X-InfraVault-Background': '1' })).status).toBe(401);
    expect((await refresh(cookie)).status).toBe(401);
  });

  it('keeps a session in use, in any tab, until its absolute end', async () => {
    const signedIn = await login(await createPerson(world.tenant.id, 'USER'));
    const start = Date.now();
    vi.useFakeTimers({ toFake: ['Date'], now: start });
    let cookie = cookiePair(signedIn);
    const end = 12 * 60;
    for (let minute = 25; minute < end; minute += 25) {
      vi.setSystemTime(start + minute * MINUTE);
      const renewed = await refresh(cookie);
      expect([minute, renewed.status]).toEqual([minute, 200]);
      cookie = cookiePair(renewed);
      const activity = await request(app).post('/api/v1/auth/activity').set(bearer(renewed.body.accessToken)).send({});
      expect([minute, activity.status]).toEqual([minute, 200]);
    }
    vi.setSystemTime(start + end * MINUTE + 5000);
    expect((await refresh(cookie)).status).toBe(401);
  });
});

describe('What is kept about attempts and sessions', () => {
  it('locks an account without the cache too, however many other names are tried', async () => {
    vi.spyOn(redis, 'getRedisClient').mockResolvedValue(null);
    const service = new AuthService();
    const target = 'owner@infravault.test';
    const tryUntilLocked = async (name: string) => {
      while (!(await service.recordFailedLogin(name)).lockedNow);
    };
    await tryUntilLocked(target);
    for (let index = 0; index < 10_050; index++) await service.recordFailedLogin(`invented-${index}@infravault.test`);
    expect(await service.getLockoutRemainingSeconds(target)).toBeGreaterThan(0);
  });

  it('is deleted 90 days after a session ended', async () => {
    const person = await createPerson(world.tenant.id, 'USER');
    const daysAgo = (days: number) => new Date(Date.now() - days * 24 * 60 * MINUTE);
    const inOneDay = daysAgo(-1);
    const sessions = {
      'expired long ago': { expiresAt: daysAgo(91) },
      'expired lately': { expiresAt: daysAgo(89) },
      'signed out long ago': { expiresAt: inOneDay, revokedAt: daysAgo(91) },
      'signed out lately': { expiresAt: inOneDay, revokedAt: daysAgo(1) },
    };
    for (const [userAgent, times] of Object.entries(sessions)) {
      await prisma.userSession.create({ data: { userId: person.id, tenantId: world.tenant.id, jti: randomUUID(), userAgent, ...times } });
    }
    expect(await maintenanceService.runScheduledSessionCleanup()).toBe(2);
    const left = await prisma.userSession.findMany({ where: { userId: person.id, userAgent: { in: Object.keys(sessions) } } });
    expect(left.map(session => session.userAgent).sort()).toEqual(['expired lately', 'signed out lately']);
    expect((await me(person.token)).status).toBe(200);
  });
});

describe('IV-004 and IV-007: authenticator setup', () => {
  it('gives an enrollment token that completes one enrollment and nothing else', async () => {
    const restore = await useSettings({ REQUIRE_TOTP_2FA: 'true' });
    try {
      const person = await createPerson(world.tenant.id, 'USER');
      const first = await login(person);
      expect(first.body.accessToken).toBeUndefined();
      expect(refreshCookie(first)).toBeUndefined();
      const setup = first.body.totpSetup ?? first.body;
      const enrollToken = setup.enrollToken as string;
      expect(enrollToken).toBeTruthy();
      for (const path of ['/api/v1/auth/me', '/api/v1/organizations', '/api/v1/shares/received']) {
        expect((await request(app).get(path).set(bearer(enrollToken))).status).toBe(401);
      }
      const complete = () =>
        request(app).post('/api/v1/auth/totp/enroll-complete').send({ enrollToken, code: generateTotpCode(setup.secret) });
      const done = await complete();
      expect(done.status).toBe(200);
      expect(done.body.accessToken).toBeTruthy();
      expect((await complete()).status).toBeGreaterThanOrEqual(400);
    } finally {
      await restore();
    }
  });

  it('keeps the old authenticator until the new one is verified, then tells the user', async () => {
    const mail = vi.spyOn(EmailService.prototype, 'send');
    const person = await createPerson(world.tenant.id, 'USER');
    const setup = () => request(app).post('/api/v1/auth/totp/setup').set(bearer(person.token)).send({});
    const enable = (code: string) => request(app).post('/api/v1/auth/totp/enable').set(bearer(person.token)).send({ code });
    const now = Date.now();
    vi.useFakeTimers({ toFake: ['Date'], now });

    const original = (await setup()).body.secret as string;
    const enabled = await enable(generateTotpCode(original, now));
    expect(enabled.status).toBe(200);
    person.token = enabled.body.accessToken;

    const replacement = (await setup()).body.secret as string;
    vi.setSystemTime(now + 60_000);
    expect((await login(person, { totpCode: generateTotpCode(replacement, Date.now()) })).body.accessToken).toBeUndefined();
    expect((await enable('000000')).status).toBeGreaterThanOrEqual(400);
    expect((await login(person, { totpCode: generateTotpCode(original, Date.now()) })).body.accessToken).toBeTruthy();

    vi.setSystemTime(now + 120_000);
    mail.mockClear();
    expect((await enable(generateTotpCode(replacement, Date.now()))).status).toBe(200);
    expect(mail).toHaveBeenCalledTimes(1);
    vi.setSystemTime(now + 180_000);
    expect((await login(person, { totpCode: generateTotpCode(original, Date.now()) })).body.accessToken).toBeUndefined();
    const code = generateTotpCode(replacement, Date.now());
    expect((await login(person, { totpCode: code })).body.accessToken).toBeTruthy();
    expect((await login(person, { totpCode: code })).body.accessToken).toBeUndefined(); // each code works once
  });

  it('needs a recent sign-in to change it, and both factors to remove it', async () => {
    const person = await createPerson(world.tenant.id, 'USER');
    await prisma.userSession.updateMany({
      where: { userId: person.id },
      data: { reauthenticatedAt: new Date(Date.now() - 11 * 60_000) },
    });
    const setup = await request(app).post('/api/v1/auth/totp/setup').set(bearer(person.token)).send({});
    expect([setup.status, setup.body.code]).toEqual([403, 'REAUTH_REQUIRED']);
    const disable = await request(app).post('/api/v1/auth/totp/disable').set(bearer(person.token)).send({ code: '123456' });
    expect(disable.status).toBe(400);
  });

  it('can be reset on the server, which ends all sessions', async () => {
    const person = await createPerson(world.tenant.id, 'USER', { totpEnabled: true, totpSecretEncrypted: 'lost' });
    await resetAuthenticator(person.email);
    expect((await me(person.token)).status).toBe(401);
    expect((await login(person)).body.accessToken).toBeTruthy();
  });
});

describe('IV-006: the first administrator needs a token from the server', () => {
  const register = (setupToken: string, email = `first-${randomUUID()}@infravault.test`) =>
    request(app).post('/api/v1/auth/register').set(newClient()).send({ email, password: PASSWORD, setupToken });

  beforeAll(async () => {
    await resetDatabase();
    await prisma.platformSetup.updateMany({ data: { completedAt: null, completedByUserId: null } });
  });

  it('refuses missing, wrong and expired tokens', async () => {
    const { token } = await createSetupToken();
    expect((await request(app).post('/api/v1/auth/register').send({ email: 'a@infravault.test', password: PASSWORD })).status).toBe(400);
    expect((await register('wrong-token-000000000000000000')).status).toBeGreaterThanOrEqual(400);
    await prisma.platformSetup.updateMany({ data: { setupTokenExpires: new Date(Date.now() - 1000) } });
    expect((await register(token)).status).toBeGreaterThanOrEqual(400);
    expect(await prisma.user.count()).toBe(0);
  });

  it('creates exactly one owner under simultaneous attempts, and stays closed', async () => {
    await clearRateLimits();
    const { token } = await createSetupToken();
    const results = await Promise.all(Array.from({ length: 5 }, () => register(token)));
    expect(results.filter(r => r.status < 300)).toHaveLength(1);
    expect([await prisma.user.count(), await prisma.tenant.count()]).toEqual([1, 1]);
    expect(await listPlatformAdmins()).toHaveLength(1);
    await expect(createSetupToken()).rejects.toThrow(/already complete/);

    // Even without any account left, a finished setup does not open again by itself
    const [email] = await listPlatformAdmins();
    await expect(revokePlatformAdmin(email)).rejects.toThrow(/last platform administrator/);
    await resetDatabase();
    await expect(createSetupToken()).rejects.toThrow(/already complete/);
  });
});

describe('IV-023: signing keys', () => {
  const random = (seed: string) => Buffer.from(seed.repeat(8)).toString('base64url').slice(0, 48);
  const good = {
    JWT_SECRET: 'k3J9vQx7Lm2Zp8Rt5Yw1Bn6Hc4Fd0Gs3Ua',
    JWT_REFRESH_SECRET: 'Z8r2Tn5Wq1Xe7Cv4Bm9Kj3Hg6Fd0Sa2Po',
    ENCRYPTION_MASTER_KEY: '0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff1',
  };

  it('names each problem without its value', () => {
    expect(findKeyProblems(good)).toEqual([]);
    const cases: Array<[Record<string, string>, RegExp]> = [
      [{ JWT_SECRET: '' }, /JWT_SECRET is missing/],
      [{ JWT_SECRET: 'short-Key-99' }, /JWT_SECRET is too short/],
      [{ JWT_SECRET: 'CHANGE_ME_TO_A_SECURE_RANDOM_STRING' }, /placeholder/],
      [{ JWT_SECRET: 'abcdefghijkl'.repeat(4) }, /too predictable/],
      [{ JWT_REFRESH_SECRET: good.JWT_SECRET }, /must not share the same value/],
      [{ ENCRYPTION_MASTER_KEY: 'xyz' }, /64 hex/],
    ];
    for (const [change, expected] of cases) {
      const problems = findKeyProblems({ ...good, ...change }).join('\n');
      expect(problems).toMatch(expected);
      const value = Object.values(change)[0];
      if (value) expect(problems).not.toContain(value);
    }
  });

  it('accepts the previous key only while it is configured', () => {
    const live = { JWT_SECRET: config.JWT_SECRET, JWT_SECRET_PREVIOUS: config.JWT_SECRET_PREVIOUS };
    try {
      config.JWT_SECRET = random('old');
      const { token } = signToken('machine', { sub: 'm', tenantId: 't' }, 60);
      Object.assign(config, { JWT_SECRET: random('new'), JWT_SECRET_PREVIOUS: random('old') });
      expect(verifyToken('machine', token)?.sub).toBe('m');
      config.JWT_SECRET_PREVIOUS = '';
      expect(verifyToken('machine', token)).toBeNull();
    } finally {
      Object.assign(config, live);
    }
  });

  it('does not accept one kind of token as another', () => {
    const { token } = signToken('totp_enroll', { sub: 'user' }, 60);
    for (const kind of ['access', 'refresh', 'machine', 'docs'] as const) expect(verifyToken(kind, token)).toBeNull();
  });
});
