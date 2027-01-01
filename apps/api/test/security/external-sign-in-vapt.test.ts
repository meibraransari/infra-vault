/**
 * Attacks on signing in through an identity provider (OpenID Connect) and through the company
 * directory (LDAP): getting into the account of somebody else, into an organization that never asked
 * for it, or around the authenticator.
 */

import { randomBytes, randomUUID } from 'crypto';
import dns, { LookupAddress } from 'dns';
import net from 'net';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { encryptionContext, encryptionService } from '../../src/services/encryption';
import { activateUser, allowPasswordLogin, unlinkIdentity } from '../../src/services/platform-admin.service';
import { systemSettingsService } from '../../src/services/system-settings.service';
import { generateTotpCode, generateTotpSecret } from '../../src/utils/totp';
import { DIRECTORY_SERVICE, DirectoryEntry, IdentityProvider, startDirectory, startIdentityProvider } from '../helpers/identity';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPerson,
  createWorld,
  newClient,
  PASSWORD,
  Person,
  prisma,
  request,
  useSettings,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;

let home: World;
let attacker: World;
let provider: IdentityProvider;
let directory: Awaited<ReturnType<typeof startDirectory>>;
const undo: Array<() => Promise<void>> = [];

/** Until the end of the test. */
const settings = async (values: Record<string, string>) => void undo.push(await useSettings(values));

beforeAll(async () => {
  await resetDatabase();
  provider = await startIdentityProvider();
  directory = await startDirectory([]);
});

beforeEach(async () => {
  await clearRateLimits();
  [home, attacker] = [await createWorld(), await createWorld()];
  provider.state.userinfo = null;
  provider.state.announcedIssuer = null;
  directory.state.entries = [{ dn: 'dc=corp,dc=test', attributes: { objectClass: 'domain' } }];
  directory.state.binds = [];
  await settings({
    REQUIRE_TOTP_2FA: 'false',
    OIDC_ENABLED: 'true',
    OIDC_ISSUER_URL: provider.issuer,
    OIDC_CLIENT_ID: 'vault',
    OIDC_ALLOW_INTERNAL_ISSUER: 'true',
    LDAP_ENABLED: 'true',
    LDAP_SERVER_URL: directory.url,
    LDAP_STARTTLS: 'false',
    LDAP_BIND_DN: DIRECTORY_SERVICE.dn,
    LDAP_BIND_PASSWORD: DIRECTORY_SERVICE.password,
    LDAP_BASE_DN: 'dc=corp,dc=test',
    SSO_AUTO_JOIN_ORGANIZATIONS: home.tenant.slug,
  });
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const restore of undo.splice(0).reverse()) await restore();
});

afterAll(async () => {
  await Promise.all([provider.stop(), directory.stop()]);
  await resetDatabase();
  await prisma.$disconnect();
});

const auditOf = async (action: string, tenantId: string | null = null) =>
  prisma.auditLog.findMany({ where: { action, tenantId }, orderBy: { createdAt: 'asc' } });
const lastAudit = async (action: string, tenantId: string | null = null) => (await auditOf(action, tenantId)).at(-1);
const membershipsOf = async (userId: string) =>
  (await prisma.userTenant.findMany({ where: { userId }, orderBy: { createdAt: 'asc' } })).map(({ tenantId, role }) => ({ tenantId, role }));

/** Returns the function that reads the current code from the phone. */
async function enrollAuthenticator(userId: string): Promise<() => Promise<string>> {
  const secret = generateTotpSecret();
  const stored = JSON.stringify(encryptionService.encrypt(secret, encryptionContext.totp(userId)));
  await prisma.user.update({ where: { id: userId }, data: { totpEnabled: true, totpSecretEncrypted: stored } });
  return async () => {
    // Every code works once, and a test does not wait for the next one
    await prisma.user.update({ where: { id: userId }, data: { totpLastUsedStep: null } });
    return generateTotpCode(secret, Date.now());
  };
}

// ─── A browser that signs in at the provider ─────────────────────────────────

function readCookie(response: request.Response, name: string): string {
  const lines = [response.headers['set-cookie'] ?? []].flat() as string[];
  return lines.find(line => line.startsWith(`${name}=`))?.split(';')[0] ?? '';
}

async function startSso(query = '') {
  const client = newClient();
  const start = await request(app).get(`/api/v1/auth/oidc/login${query}`).set(client);
  expect(start.status).toBe(302);
  const { searchParams } = new URL(start.headers.location);
  const read = (name: string) => searchParams.get(name) ?? '';
  return { client, state: read('state'), nonce: read('nonce'), challenge: read('code_challenge'), cookie: readCookie(start, 'iv_oidc_state'), searchParams };
}

type Attempt = Awaited<ReturnType<typeof startSso>>;

/** The provider sends the browser back. What it answers can be tampered with. */
async function finishSso(attempt: Attempt, idToken: string, query: Record<string, string> = {}) {
  const code = provider.issueCode(idToken, attempt.challenge);
  const back = await request(app)
    .get('/api/v1/auth/oidc/callback')
    .query({ code, state: attempt.state, ...query })
    .set({ ...attempt.client, Cookie: attempt.cookie });
  expect(back.status).toBe(302);
  const { searchParams, pathname } = new URL(back.headers.location);
  return {
    pathname,
    location: back.headers.location,
    error: searchParams.get('sso_error'),
    redirect: searchParams.get('redirect'),
    ssoCode: searchParams.get('sso_code') ?? '',
    cookie: readCookie(back, 'iv_oidc_ticket'),
  };
}

const exchange = (ssoCode: string, cookie: string, totpCode?: string) =>
  request(app)
    .post('/api/v1/auth/oidc/exchange')
    .set({ ...newClient(), Cookie: cookie })
    .send({ ssoCode, totpCode });

/** Somebody with an account at the provider. */
const identity = (email = `sso-${randomUUID()}@corp.test`) => ({ sub: randomUUID(), email, email_verified: true });

async function ssoSignIn(claims: Record<string, unknown>, totpCode?: string) {
  const attempt = await startSso();
  const back = await finishSso(attempt, provider.sign({ aud: 'vault', nonce: attempt.nonce, ...claims }));
  if (back.error) return { status: 0, body: {} as Record<string, never>, error: back.error, cookie: '' };
  const { status, body } = await exchange(back.ssoCode, back.cookie, totpCode);
  return { status, body, error: null, cookie: back.cookie };
}

describe('single sign-on', () => {
  it('gives a new person an account of their own, and only in the organization the installation has chosen', async () => {
    // Everybody can create an organization, and this rule matches everybody
    await prisma.roleMappingRule.create({
      data: {
        tenantId: attacker.tenant.id,
        sourceType: 'OIDC',
        claimName: 'email',
        matchType: 'CONTAINS',
        claimValue: '@',
        targetRole: 'USER',
      },
    });
    const person = identity();
    const first = await ssoSignIn(person);
    expect(first.status, JSON.stringify(first)).toBe(200);
    expect(first.body.accessToken).toBeTruthy();
    const { id } = first.body.user;
    expect(await membershipsOf(id)).toEqual([{ tenantId: home.tenant.id, role: 'USER' }]);

    // The same person comes back, now with another address
    const second = await ssoSignIn({ ...person, email: `new-${person.email}` });
    expect(second.body.user.id).toBe(id);
    expect(await auditOf('OIDC_USER_PROVISIONED')).toHaveLength(1);
    expect((await lastAudit('LOGIN', home.tenant.id))?.metadata).toMatchObject({ method: 'OIDC' });

    // Nobody can guess a password for the account
    for (const password of ['!external', '', ' ']) {
      const login = await request(app).post('/api/v1/auth/login').set(newClient()).send({ email: person.email, password });
      expect(login.body).not.toHaveProperty('accessToken');
    }

    await settings({ SSO_AUTO_JOIN_ORGANIZATIONS: '*' });
    await ssoSignIn(person);
    expect((await membershipsOf(id)).map(({ tenantId }) => tenantId)).toContain(attacker.tenant.id);
  });

  it('does not open an account that has only the address in common', async () => {
    const answer = await ssoSignIn(identity(home.owner.email));
    expect(answer.body.code).toBe('account_exists');
    expect(answer.status).toBe(403);
    expect(await lastAudit('OIDC_PREHIJACK_BLOCKED', home.tenant.id)).toMatchObject({ actorId: home.owner.id });
    expect(await prisma.user.findUniqueOrThrow({ where: { id: home.owner.id } })).toMatchObject({ externalSubject: null });
  });

  it('locks out whoever prepared an account for the address of somebody else', async () => {
    await settings({ OIDC_AUTO_MERGE_EXISTING: 'true' });
    // Created by the attacker, who knows the password and has recovery codes and an open session
    const prepared = await createPerson(attacker.tenant.id, 'USER', { recoveryCodes: ['hash'] });
    const answer = await ssoSignIn(identity(prepared.email));
    expect(answer.status, JSON.stringify(answer)).toBe(200);
    expect(answer.body.user.id).toBe(prepared.id);

    const login = await request(app).post('/api/v1/auth/login').set(newClient()).send({ email: prepared.email, password: PASSWORD });
    expect(login.status).toBe(400);
    expect((await request(app).get('/api/v1/auth/me').set(bearer(prepared.token))).status).toBe(401);
    expect(await prisma.user.findUniqueOrThrow({ where: { id: prepared.id } })).toMatchObject({ recoveryCodes: [], totpPendingSecretEncrypted: null });
    expect((await lastAudit('OIDC_ACCOUNT_LINKED', attacker.tenant.id))?.metadata).toMatchObject({ passwordRemoved: true, endedSessions: 1 });

    // Somebody else gets the address later on
    const successor = await ssoSignIn(identity(prepared.email));
    expect(successor.body.code).toBe('account_exists');
  });

  it('connects an account only after its authenticator, which an administrator of the platform has to have', async () => {
    await settings({ OIDC_AUTO_MERGE_EXISTING: 'true', OIDC_SKIP_LOCAL_TOTP: 'true' });
    const operator = await createPerson(home.tenant.id, 'OWNER', { isPlatformAdmin: true });
    const person = identity(operator.email);
    expect((await ssoSignIn(person)).body.code).toBe('link_needs_authenticator');

    const code = await enrollAuthenticator(operator.id);
    const asked = await ssoSignIn(person);
    expect(asked.status).toBe(400);
    expect(asked.body.requiresTotp).toBe(true);
    expect(await prisma.user.findUniqueOrThrow({ where: { id: operator.id } })).toMatchObject({ externalSubject: null });

    expect((await exchange(asked.body.ssoCode, asked.cookie, await code())).status).toBe(200);
    // A platform administrator keeps the password, for the day the provider does not work
    const login = await request(app)
      .post('/api/v1/auth/login')
      .set(newClient())
      .send({ email: operator.email, password: PASSWORD, totpCode: await code() });
    expect(login.status).toBe(200);
  });

  it('knows people by the provider and its id for them, not by one of the two', async () => {
    const person = identity();
    const { id } = (await ssoSignIn(person)).body.user;
    await settings({ OIDC_ISSUER_URL: `${provider.issuer}/other` });
    const namesake = await ssoSignIn({ ...identity(), sub: person.sub, iss: `${provider.issuer}/other` });
    expect(namesake.status, JSON.stringify(namesake)).toBe(200);
    expect(namesake.body.user.id).not.toBe(id);
  });

  it('still opens an account that version 2.1.0 connected', async () => {
    const person = identity();
    const connected = { externalProvider: 'OIDC', authProviderId: provider.issuer, externalSubject: person.sub };
    const account = await createPerson(home.tenant.id, 'USER', { email: person.email, ...connected });
    const signedIn = await ssoSignIn(person);
    expect(signedIn.status, JSON.stringify(signedIn)).toBe(200);
    expect(signedIn.body.user.id).toBe(account.id);
  });

  it('trusts an address only when the provider vouches for exactly this one', async () => {
    const own = identity();
    for (const claims of [
      { sub: own.sub, email: home.owner.email, email_verified: false },
      { sub: own.sub, email: home.owner.email, email_verified: 'false' },
      { sub: own.sub, email: home.owner.email },
      { sub: own.sub, email_verified: true, preferred_username: home.owner.email },
    ]) {
      expect((await ssoSignIn(claims)).error, JSON.stringify(claims)).toBe('unverified_email');
    }
    expect((await auditOf('OIDC_UNVERIFIED_EMAIL_BLOCKED')).length).toBeGreaterThanOrEqual(4);

    // What the provider says about somebody else does not count
    provider.state.userinfo = { sub: 'somebody else', email: home.owner.email, email_verified: true };
    expect((await ssoSignIn({ sub: own.sub })).error).toBe('unverified_email');
    provider.state.userinfo = { ...own, groups: ['x'] };
    expect((await ssoSignIn({ sub: own.sub })).status).toBe(200);

    await settings({ OIDC_ALLOWED_DOMAINS: 'example.com' });
    expect((await ssoSignIn(own)).error).toBe('not_allowed');
  });

  it('cannot be finished in another browser than the one that started it', async () => {
    const person = identity();
    const sign = (attempt: Attempt) => provider.sign({ aud: 'vault', nonce: attempt.nonce, ...person });

    // The attacker sends the victim a link that signs them in to the attacker's account
    const [mine, theirs] = [await startSso(), await startSso()];
    expect((await finishSso({ ...mine, cookie: '' }, sign(mine))).error).toBe('state_invalid');
    const another = await startSso();
    expect((await finishSso({ ...another, cookie: theirs.cookie }, sign(another))).error).toBe('state_invalid');

    // Every answer works once
    const honest = await startSso();
    const back = await finishSso(honest, sign(honest));
    expect((await finishSso(honest, sign(honest))).error).toBe('state_invalid');

    // The code in the address is worth nothing without the cookie, and is used up by trying
    expect((await exchange(back.ssoCode, '')).status).toBe(401);
    expect((await exchange(back.ssoCode, back.cookie)).status).toBe(401);
    expect((await auditOf('OIDC_LOGIN_FAILED')).length).toBeGreaterThanOrEqual(5);
  });

  it('accepts only tokens that were made for this sign-in', async () => {
    const person = identity();
    const tokens: Array<[string, (nonce: string) => string]> = [
      ['of another sign-in', () => provider.sign({ aud: 'vault', nonce: 'other', ...person })],
      ['without a nonce', () => provider.sign({ aud: 'vault', ...person })],
      ['for another application', nonce => provider.sign({ aud: 'wiki', nonce, ...person })],
      ['given to another application', nonce => provider.sign({ aud: ['vault', 'wiki'], azp: 'wiki', nonce, ...person })],
      ['of another provider', nonce => provider.sign({ aud: 'vault', iss: 'https://evil.test', nonce, ...person })],
      ['that has expired', nonce => provider.sign({ aud: 'vault', nonce, ...person }, { lifetime: -120 })],
      ['that never expires', nonce => provider.sign({ aud: 'vault', nonce, ...person }, { lifetime: null })],
      ['about nobody', nonce => provider.sign({ aud: 'vault', nonce, ...person, sub: ' ' })],
      ['signed by somebody else', nonce => `${provider.sign({ aud: 'vault', nonce, ...person }).split('.').slice(0, 2).join('.')}.${randomBytes(256).toString('base64url')}`],
    ];
    for (const [description, make] of tokens) {
      const attempt = await startSso();
      expect((await finishSso(attempt, make(attempt.nonce))).error, description).toBe('provider_error');
    }
    expect(await prisma.user.count({ where: { email: person.email } })).toBe(0);
  });

  it('believes a discovery document only about the provider it belongs to', async () => {
    await settings({ OIDC_ISSUER_URL: `${provider.issuer}/impostor` });
    provider.state.announcedIssuer = 'https://login.example.com';
    const start = await request(app).get('/api/v1/auth/oidc/login').set(newClient());
    expect(new URL(start.headers.location).searchParams.get('sso_error')).toBe('provider_error');
    expect(start.headers.location).not.toContain('login.example.com');
  });

  it('shows no text of a stranger on the login page and leads to no other site', async () => {
    const attempt = await startSso();
    const refused = await finishSso(attempt, '', { code: '', error: 'Call +1 555 0100 <b>now</b>', error_description: 'Your account is locked' });
    expect(new URL(refused.location).search).toBe('?sso_error=provider_error');

    for (const target of ['//evil.test', '/.//evil.test', '/\\evil.test', '/%09/evil.test\t', 'https://evil.test', '/a/..//evil.test']) {
      const other = await startSso(`?redirect=${encodeURIComponent(target)}`);
      const back = await finishSso(other, provider.sign({ aud: 'vault', nonce: other.nonce, ...identity() }));
      expect(new URL(back.redirect ?? '', 'https://vault.test').host, target).toBe('vault.test');
      expect(back.redirect, target).not.toContain('//');
    }
    const fine = await startSso(`?redirect=${encodeURIComponent('/shares?tab=received')}`);
    expect((await finishSso(fine, provider.sign({ aud: 'vault', nonce: fine.nonce, ...identity() }))).redirect).toBe('/shares?tab=received');
  });

  it('asks for the authenticator, counts wrong codes and gives a new code for every attempt', async () => {
    const person = identity();
    const { id } = (await ssoSignIn(person)).body.user;
    const code = await enrollAuthenticator(id);

    let answer = await ssoSignIn(person);
    expect(answer.body).toMatchObject({ requiresTotp: true });
    expect(answer.body).not.toHaveProperty('accessToken');
    const { cookie } = answer;
    const used = answer.body.ssoCode;
    for (let attempt = 0; attempt < 5 && answer.body.requiresTotp; attempt++) {
      const next = await exchange(answer.body.ssoCode, cookie, '000000');
      expect(next.body).not.toHaveProperty('accessToken');
      answer = { ...answer, status: next.status, body: next.body };
    }
    expect(answer.body.ssoCode).toBeUndefined();
    expect((await exchange(used, cookie, await code())).status).toBe(401);
    const failures = await prisma.auditLog.count({ where: { tenantId: home.tenant.id, actorId: id, action: { in: ['LOGIN_FAILED', 'LOGIN_LOCKED'] } } });
    expect(failures).toBeGreaterThanOrEqual(5);
  });

  it('does not get around the rule that everybody needs an authenticator', async () => {
    await settings({ REQUIRE_TOTP_2FA: 'true' });
    const answer = await ssoSignIn(identity());
    expect(answer.status).toBe(400);
    expect(answer.body).toMatchObject({ requiresTotpSetup: true });
    expect(answer.body).not.toHaveProperty('accessToken');

    const { secret, enrollToken } = answer.body.totpSetup;
    const enroll = (code: string) =>
      request(app).post('/api/v1/auth/totp/enroll-complete').set(newClient()).send({ enrollToken, code });
    expect((await enroll('000000')).body).not.toHaveProperty('accessToken');
    expect((await enroll(generateTotpCode(secret, Date.now()))).body.accessToken).toBeTruthy();
  });

  it('follows the groups of the provider at every sign-in, but not over a decision made by hand', async () => {
    await prisma.roleMappingRule.create({
      data: { tenantId: home.tenant.id, sourceType: 'OIDC', claimName: 'groups', matchType: 'EXACT', claimValue: 'vault-admins', targetRole: 'ADMIN' },
    });
    const person = identity();
    const { id } = (await ssoSignIn({ ...person, groups: ['vault-admins'] })).body.user;
    expect(await membershipsOf(id)).toEqual([{ tenantId: home.tenant.id, role: 'ADMIN' }]);
    await ssoSignIn({ ...person, groups: ['others'] });
    expect(await membershipsOf(id)).toEqual([{ tenantId: home.tenant.id, role: 'USER' }]);

    const changed = await request(app)
      .patch(`/api/v1/organizations/${home.tenant.id}/members/${id}`)
      .set(bearer(home.owner.token))
      .send({ role: 'AUDITOR' });
    expect(changed.status, JSON.stringify(changed.body)).toBe(200);
    await ssoSignIn({ ...person, groups: [] });
    expect(await membershipsOf(id)).toEqual([{ tenantId: home.tenant.id, role: 'AUDITOR' }]);
  });

  it('is refused for an account that was deactivated', async () => {
    const person = identity();
    const { id, email } = (await ssoSignIn(person)).body.user;
    await prisma.user.update({ where: { id }, data: { scimActive: false } });
    const answer = await ssoSignIn(person);
    expect(answer.status).toBe(403);
    expect(answer.body).not.toHaveProperty('accessToken');
    expect(await lastAudit('LOGIN_BLOCKED_DEPROVISIONED', home.tenant.id)).toMatchObject({ actorId: id });

    await activateUser(email);
    expect((await ssoSignIn(person)).status).toBe(200);
    expect(await lastAudit('USER_REACTIVATED')).toMatchObject({ actorType: 'SYSTEM', resourceId: id });
  });

  it('does not reach into the internal network, and explains a problem only to platform administrators', async () => {
    await settings({ OIDC_ALLOW_INTERNAL_ISSUER: 'false', OIDC_ISSUER_URL: `${provider.issuer}/internal` });
    const before = provider.state.requests.length;
    const start = await request(app).get('/api/v1/auth/oidc/login').set(newClient());
    expect(new URL(start.headers.location).searchParams.get('sso_error')).toBe('provider_error');
    expect(provider.state.requests.length).toBe(before);

    const test = (token: string) => request(app).post('/api/v1/federation/oidc/test').set({ ...bearer(token), ...newClient() }).send({});
    expect((await test(home.owner.token)).status).toBe(403);
    const operator = await createPerson(home.tenant.id, 'OWNER', { isPlatformAdmin: true });
    expect((await test(operator.token)).body.error).toContain('this server itself');
  });
});

// ─── The company directory ───────────────────────────────────────────────────

const ldapLogin = (username: string, password: string, totpCode?: string) =>
  request(app).post('/api/v1/auth/ldap/login').set(newClient()).send({ username, password, totpCode });

function addEntry(name: string, extra: Partial<DirectoryEntry> & { attributes?: DirectoryEntry['attributes'] } = {}): DirectoryEntry & { password: string } {
  const entry = {
    dn: `cn=${name},ou=people,dc=corp,dc=test`,
    password: `${name}-password-1`,
    ...extra,
    attributes: {
      objectClass: 'user',
      cn: name,
      uid: name,
      mail: `${name}@corp.test`,
      displayName: `Person ${name}`,
      objectGUID: randomBytes(16),
      ...extra.attributes,
    },
  };
  directory.state.entries.push(entry);
  return entry;
}

const uniqueName = () => `p${randomBytes(5).toString('hex')}`;

describe('the company directory', () => {
  it('knows people by the id that never changes, whatever happens to their name and address', async () => {
    const name = uniqueName();
    const entry = addEntry(name);
    const first = await ldapLogin(name, entry.password);
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    const { id } = first.body.user;
    expect(await membershipsOf(id)).toEqual([{ tenantId: home.tenant.id, role: 'USER' }]);

    // They change their address to the one of an owner, which many directories allow everybody
    entry.attributes.mail = home.owner.email;
    entry.dn = `cn=${name}-married,ou=people,dc=corp,dc=test`;
    expect((await ldapLogin(name, entry.password)).body.user.id).toBe(id);

    // The next person with the same name in the directory is not the same person
    directory.state.entries.pop();
    const successor = addEntry(name, { attributes: { mail: `${name}-2@corp.test` } });
    const other = await ldapLogin(name, successor.password);
    expect(other.status, JSON.stringify(other.body)).toBe(200);
    expect(other.body.user.id).not.toBe(id);
  });

  it('still opens an account that version 2.1.0 connected, by the id or the name of the entry', async () => {
    const entryUUID = randomUUID();
    for (const extra of [{}, { attributes: { entryUUID } }]) {
      const name = uniqueName();
      const entry = addEntry(name, extra);
      const account = await createPerson(home.tenant.id, 'USER', {
        email: `${name}@corp.test`,
        externalProvider: 'LDAP',
        authProviderId: directory.url,
        externalSubject: 'attributes' in extra ? entryUUID : entry.dn,
      });
      const signedIn = await ldapLogin(name, entry.password);
      expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
      expect(signedIn.body.user.id).toBe(account.id);
    }
  });

  it('does not open an account with the same address, unless the installation has decided so', async () => {
    const name = uniqueName();
    const entry = addEntry(name, { attributes: { mail: home.owner.email } });
    const refused = await ldapLogin(name, entry.password);
    expect(refused.status).toBe(403);
    expect(refused.body.code).toBe('account_exists');
    expect(await lastAudit('LDAP_PREHIJACK_BLOCKED', home.tenant.id)).toMatchObject({ actorId: home.owner.id });

    await settings({ LDAP_AUTO_MERGE_EXISTING: 'true' });
    expect((await ldapLogin(name, entry.password)).body.user.id).toBe(home.owner.id);
    expect((await request(app).get('/api/v1/auth/me').set(bearer(home.owner.token))).status).toBe(401);
  });

  it('compares a name only as a text', async () => {
    const [name, other] = [uniqueName(), uniqueName()];
    const entry = addEntry(name);
    addEntry(other);
    for (const typed of ['*', `${name.slice(0, 5)}*`, `*)(uid=${name}`, `${name})(objectClass=*`, `x)(|(uid=*))(uid=x`, `${name}\\2a`, '\\2a']) {
      const answer = await ldapLogin(typed, entry.password);
      expect(answer.status, typed).toBe(401);
    }
    expect(directory.state.binds).not.toContain(entry.dn);

    // A name that fits two entries is nobody's name
    addEntry(uniqueName(), { attributes: { mail: entry.attributes.mail as string } });
    expect((await ldapLogin(entry.attributes.mail as string, entry.password)).status).toBe(401);
  });

  it('is never asked about an empty password, which every directory accepts', async () => {
    addEntry('empty');
    expect((await ldapLogin('empty', '')).status).toBe(400);
    expect(directory.state.binds).toEqual([]);
  });

  it('blocks guessing, tells the organization about it and leaves the local password alone', async () => {
    const name = uniqueName();
    const entry = addEntry(name);
    const { id } = (await ldapLogin(name, entry.password)).body.user;
    entry.attributes.uid = [name, home.viewer.email];

    const limit = systemSettingsService.getNumber('MAX_FAILED_LOGIN_ATTEMPTS');
    for (let attempt = 1; attempt < limit; attempt++) expect((await ldapLogin(home.viewer.email, 'wrong')).status).toBe(401);
    expect((await ldapLogin(home.viewer.email, 'wrong')).status).toBe(429);
    const locked = await ldapLogin(home.viewer.email.toUpperCase(), entry.password);
    expect(locked.status).toBe(429);
    expect(locked.body.code).toBe('LOGIN_LOCKED');
    expect(await lastAudit('LOGIN_LOCKED', home.tenant.id)).toMatchObject({ actorId: home.viewer.id, metadata: { method: 'LDAP' } });
    expect(await auditOf('LDAP_LOGIN_FAILED', home.tenant.id)).toHaveLength(limit - 1);

    // Otherwise a stranger could keep somebody out of both
    const login = await request(app).post('/api/v1/auth/login').set(newClient()).send({ email: home.viewer.email, password: PASSWORD });
    expect(login.status).toBe(200);
    expect((await ldapLogin(name, entry.password)).body.user.id).toBe(id);
  });

  it('keeps out people it has disabled, and those without an address', async () => {
    const [disabled, nameless] = [uniqueName(), uniqueName()];
    const first = addEntry(disabled, { attributes: { userAccountControl: '514' } });
    expect((await ldapLogin(disabled, first.password)).status).toBe(403);
    const second = addEntry(nameless, { attributes: { mail: [] } });
    expect((await ldapLogin(nameless, second.password)).status).toBe(403);
    expect(await prisma.user.count({ where: { externalProvider: 'LDAP', displayName: { in: [`Person ${disabled}`, `Person ${nameless}`] } } })).toBe(0);
  });

  it('gets no password over a connection that is not as protected as it should be', async () => {
    const entry = addEntry(uniqueName());
    await settings({ LDAP_STARTTLS: 'true' });
    const answer = await ldapLogin(entry.attributes.uid as string, entry.password);
    expect(answer.status).toBe(503);
    expect(answer.body.code).toBe('LDAP_UNAVAILABLE');
    expect(JSON.stringify(answer.body)).not.toMatch(/StartTLS|127\.0\.0\.1/);
    expect(directory.state.binds).toEqual([]);
  });

  it('is never looked for at the metadata address of a cloud provider, whatever leads there', async () => {
    const operator = await createPerson(home.tenant.id, 'OWNER', { isPlatformAdmin: true });
    const test = () => request(app).post('/api/v1/federation/ldap/test').set({ ...bearer(operator.token), ...newClient() }).send({});
    const connections = vi.spyOn(net.Socket.prototype, 'connect');
    for (const url of ['ldap://169.254.169.254', 'ldaps://169.254.169.254', 'ldap://[::ffff:169.254.169.254]:389', 'ldap://[fd00:ec2::254]']) {
      await settings({ LDAP_SERVER_URL: url });
      expect([url, (await test()).body.error]).toEqual([url, expect.stringContaining('cloud metadata')]);
    }
    const ports = connections.mock.calls.flat(2).map(option => (option as { port?: number } | null)?.port);
    expect(ports.filter(port => port === 389 || port === 636)).toEqual([]);

    // A name that leads there, alone or together with the address of a real directory
    const { port } = new URL(directory.url);
    const names: Record<string, LookupAddress[]> = {
      'trap.corp.test': [{ address: '169.254.169.254', family: 4 }],
      'mixed.corp.test': [{ address: '169.254.169.254', family: 4 }, { address: '127.0.0.1', family: 4 }],
    };
    const { lookup } = dns;
    vi.spyOn(dns, 'lookup').mockImplementation(((name: string, options: object, done: (err: Error | null, found: LookupAddress[]) => void) =>
      names[name] ? done(null, names[name]) : lookup(name, options, done as never)) as never);
    await settings({ LDAP_SERVER_URL: `ldap://trap.corp.test:${port}` });
    expect((await test()).body.error).toContain('cloud metadata');
    await settings({ LDAP_SERVER_URL: `ldap://mixed.corp.test:${port}` });
    expect((await test()).body).toMatchObject({ ok: true });
  });

  it('asks for the authenticator after the password, and confirms an identity with the current password', async () => {
    const name = uniqueName();
    const entry = addEntry(name);
    const session = (await ldapLogin(name, entry.password)).body;
    const confirm = (body: Record<string, string>) =>
      request(app).post('/api/v1/auth/reauthenticate').set({ ...bearer(session.accessToken), ...newClient() }).send(body);
    expect((await confirm({ password: 'wrong' })).status).toBe(400);
    expect((await confirm({ password: '!external' })).status).toBe(400);
    expect((await confirm({ password: entry.password })).status).toBe(200);

    const code = await enrollAuthenticator(session.user.id);
    const asked = await ldapLogin(name, entry.password);
    expect(asked.status).toBe(400);
    expect(asked.body).toMatchObject({ requiresTotp: true });
    expect((await ldapLogin(name, entry.password, '000000')).body).not.toHaveProperty('accessToken');
    const done = await ldapLogin(name, entry.password, await code());
    expect(done.status, JSON.stringify(done.body)).toBe(200);
    expect((await lastAudit('LOGIN', home.tenant.id))?.metadata).toMatchObject({ method: 'LDAP_TOTP' });
  });
});

describe('an installation without passwords', () => {
  const save = (operator: Person, values: Record<string, unknown>) =>
    request(app).put('/api/v1/system-settings').set({ ...bearer(operator.token), ...newClient() }).send({ settings: values });

  it('can only be set up by somebody who gets in without one, and has a way back on the server', async () => {
    const ssoOnly = { ALLOW_PASSWORD_LOGIN: 'false', ALLOW_OTP_LOGIN: 'false' };
    // So that the end of the test puts both back
    await settings({ ALLOW_PASSWORD_LOGIN: 'true', ALLOW_OTP_LOGIN: 'true' });
    const operator = await createPerson(home.tenant.id, 'OWNER', { isPlatformAdmin: true });
    const refused = await save(operator, ssoOnly);
    expect(refused.status).toBe(400);
    expect(JSON.stringify(refused.body)).toContain('not connected with the identity provider');

    // Connected with a provider that is no longer the one in use
    const connect = (authProviderId: string) =>
      prisma.user.update({ where: { id: operator.id }, data: { externalProvider: 'OIDC', externalSubject: randomUUID(), authProviderId } });
    await connect('https://old.example.com');
    expect((await save(operator, ssoOnly)).status).toBe(400);
    await connect(provider.issuer);
    const saved = await save(operator, ssoOnly);
    expect(saved.status, JSON.stringify(saved.body)).toBe(200);

    const login = () => request(app).post('/api/v1/auth/login').set(newClient()).send({ email: home.owner.email, password: PASSWORD });
    expect((await login()).body).not.toHaveProperty('accessToken');
    // Neither the provider can be switched off now, nor its address changed by accident
    expect((await save(operator, { OIDC_ENABLED: 'false', LDAP_ENABLED: 'false' })).status).toBe(400);

    await allowPasswordLogin();
    await systemSettingsService.reloadFromDb();
    expect((await login()).status).toBe(200);
    expect(await lastAudit('SYSTEM_SETTINGS_UPDATE')).toMatchObject({ actorType: 'SYSTEM' });
  });

  it('lets nobody remove an authenticator with the code alone', async () => {
    const person = identity();
    const { user, accessToken } = (await ssoSignIn(person)).body;
    const code = await enrollAuthenticator(user.id);
    const me = await request(app).get('/api/v1/auth/me').set(bearer(accessToken));
    expect(me.body.identityProofs).toEqual(['provider', 'authenticator']);

    const disable = async (body: Record<string, unknown> = {}) =>
      request(app).post('/api/v1/auth/totp/disable').set({ ...bearer(accessToken), ...newClient() }).send({ code: await code(), ...body });
    await prisma.userSession.updateMany({ where: { userId: user.id }, data: { reauthenticatedAt: null } });
    const refused = await disable();
    expect(refused.status).toBe(403);
    expect(refused.body.code).toBe('REAUTH_REQUIRED');
    // There is no password, so none can be the right one
    expect((await disable({ password: '!external' })).status).toBe(403);
    expect(await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).toMatchObject({ totpEnabled: true });
  });

  it('connects an account with a new identity only after somebody on the server has removed the old one', async () => {
    const person = identity();
    const { user, accessToken } = (await ssoSignIn(person)).body;
    const renewed = { ...identity(person.email) };
    expect((await ssoSignIn(renewed)).body.code).toBe('account_exists');

    await unlinkIdentity(person.email);
    expect((await request(app).get('/api/v1/auth/me').set(bearer(accessToken))).status).toBe(401);
    expect((await ssoSignIn(renewed)).body.user.id).toBe(user.id);
    expect((await lastAudit('IDENTITY_UNLINKED'))?.metadata).toMatchObject({ provider: 'OIDC', subject: person.sub });
  });
});
