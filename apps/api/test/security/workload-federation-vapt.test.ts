/**
 * Attacks on short-lived access for workloads (GitHub Actions, GitLab CI, Kubernetes): policies that
 * let in everybody or give more than their author has, tokens that were made for something else, and
 * access that outlives the policy it came from.
 */

import { randomUUID } from 'crypto';
import { Prisma } from '@prisma/client';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { IdentityProvider, startIdentityProvider } from '../helpers/identity';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPerson,
  createSecret,
  createWorld,
  newClient,
  Person,
  prisma,
  request,
  useSettings,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;

let world: World;
let provider: IdentityProvider;
const undo: Array<() => Promise<void>> = [];
const settings = async (values: Record<string, string>) => void undo.push(await useSettings(values));

beforeAll(async () => {
  await resetDatabase();
  provider = await startIdentityProvider();
});

beforeEach(async () => {
  await clearRateLimits();
  world = await createWorld();
  await settings({
    FEDERATION_ENABLED: 'true',
    FEDERATION_ALLOW_INTERNAL_JWKS: 'true',
    FEDERATION_MAX_TOKEN_TTL: '1h',
    REQUIRE_PASSPORT_IP_ALLOWLIST: 'false',
  });
});

afterEach(async () => {
  for (const restore of undo.splice(0).reverse()) await restore();
});

afterAll(async () => {
  await provider.stop();
  await resetDatabase();
  await prisma.$disconnect();
});

const SUBJECT = 'repo:acme/payments:environment:prod';

const policiesOf = () => `/api/v1/federation/${world.tenant.id}/policies`;
const addPolicy = (extra: Record<string, unknown> = {}, author: Person = world.owner) =>
  request(app)
    .post(policiesOf())
    .set({ ...bearer(author.token), ...newClient() })
    .send({
      projectId: world.projectA.id,
      name: `policy ${randomUUID().slice(0, 8)}`,
      providerPreset: 'CUSTOM_OIDC',
      issuerUrl: provider.issuer,
      subjectPattern: 'repo:acme/*',
      scopes: ['prod:read'],
      ...extra,
    });

async function createPolicy(extra: Record<string, unknown> = {}): Promise<{ id: string; name: string }> {
  const answer = await addPolicy(extra);
  expect(answer.status, JSON.stringify(answer.body)).toBe(201);
  return answer.body.policy;
}

const change = (policyId: string, patch: Record<string, unknown>, author: Person = world.owner) =>
  request(app).patch(`${policiesOf()}/${policyId}`).set({ ...bearer(author.token), ...newClient() }).send(patch);

const exchange = (policyId: string, token: string, extra: Record<string, unknown> = {}) =>
  request(app).post('/api/v1/auth/federated-login').set(newClient()).send({ policyId, token, ...extra });

const workloadToken = (claims: Record<string, unknown> = {}, options?: { lifetime?: number | null }) =>
  provider.sign({ aud: 'infra-vault', sub: SUBJECT, ...claims }, options);

const readValue = (token: string, environment: string, name: string, projectId = world.projectA.id) =>
  request(app).get(`/api/v1/projects/${projectId}/environments/${environment}/secrets/${name}/value`).set({ ...bearer(token), ...newClient() });

const auditOf = (action: string) =>
  prisma.auditLog.findMany({ where: { tenantId: world.tenant.id, action }, orderBy: { createdAt: 'asc' } });

/** A member with an own role in the first project and the right to manage machine identities. */
async function createOperator(project: { role: 'VIEWER' | 'EDITOR' | 'ADMIN'; allowedEnvironments?: string[]; jitExpiresAt?: Date }) {
  const person = await createPerson(world.tenant.id, 'USER', {
    memberships: { create: { tenantId: world.tenant.id, role: 'USER', grantedPermissions: ['manage_identities'] } },
  });
  await prisma.projectMember.create({ data: { userId: person.id, projectId: world.projectA.id, ...project } });
  return person;
}

describe('a policy', () => {
  it('names an owner when its issuer signs tokens for everybody', async () => {
    const github = { issuerUrl: 'https://token.actions.githubusercontent.com' };
    for (const tooWide of [
      { subjectPattern: 'repo:*' },
      { subjectPattern: 'repo:acme*' },
      { subjectPattern: 'repo:*/payments:ref:refs/heads/main' },
      { subjectPattern: '*', claimConditions: { ref: 'refs/heads/main' } },
      { subjectPattern: '*', claimConditions: { repository_owner: '*' } },
      { subjectPattern: 'repo:acm?/*' },
    ]) {
      expect((await addPolicy({ ...github, ...tooWide })).status, JSON.stringify(tooWide)).toBe(400);
    }
    expect((await addPolicy({ ...github, subjectPattern: 'repo:acme/*' })).status).toBe(201);
    expect((await addPolicy({ ...github, subjectPattern: '*', claimConditions: { repository_owner: 'acme' } })).status).toBe(201);

    // A condition that would silently not count is refused as well
    for (const claimConditions of [{ '': 'x' }, { ref: ' ' }, { 'constructor.name': 'Object' }]) {
      expect((await addPolicy({ claimConditions })).status, JSON.stringify(claimConditions)).toBe(400);
    }
  });

  it('from before this rule lets nobody in any more, and the list says why', async () => {
    const github = 'https://token.actions.githubusercontent.com';
    const policy = await createPolicy({ issuerUrl: github, jwksUri: `${provider.issuer}/jwks` });
    const fromGithub = (sub: string) => workloadToken({ iss: github, sub });
    const problemOf = async (id: string) => {
      const list = await request(app).get(policiesOf()).set({ ...bearer(world.owner.token), ...newClient() });
      expect(list.status).toBe(200);
      return list.body.policies.find((entry: { id: string }) => entry.id === id).problem;
    };
    expect((await exchange(policy.id, fromGithub(SUBJECT))).status).toBe(200);
    expect(await problemOf(policy.id)).toBeNull();

    // Earlier versions stored such patterns
    for (const old of [{ subjectPattern: 'repo:*' }, { subjectPattern: '*', claimConditions: { ref: '*' } }]) {
      await prisma.federatedCredentialPolicy.update({ where: { id: policy.id }, data: old });
      for (const sub of ['repo:stranger/tools:ref:refs/heads/main', SUBJECT]) {
        const answer = await exchange(policy.id, workloadToken({ iss: github, sub, ref: 'refs/heads/main' }));
        expect(answer.status, JSON.stringify(old)).toBe(403);
        expect(answer.body.code).toBe('FEDERATED_TOKEN_DENIED');
        expect(JSON.stringify(answer.body)).not.toContain(old.subjectPattern);
      }
      expect(await problemOf(policy.id)).toMatch(/wildcard|signs tokens for all/);
    }
    const denied = await auditOf('FEDERATED_TOKEN_DENIED');
    expect(denied).toHaveLength(4);
    for (const entry of denied) expect(entry.metadata).toMatchObject({ reason: 'policy_not_allowed' });

    // Somebody who names only the project gets the policy that replaces it
    const byProject = () =>
      request(app)
        .post('/api/v1/auth/federated-login')
        .set(newClient())
        .send({ projectId: world.projectA.id, token: fromGithub(SUBJECT) });
    await prisma.federatedCredentialPolicy.update({
      where: { id: policy.id },
      data: { subjectPattern: 'repo:*', claimConditions: Prisma.DbNull },
    });
    expect((await byProject()).status).toBe(403);
    await createPolicy({ issuerUrl: github, jwksUri: `${provider.issuer}/jwks` });
    expect((await byProject()).status).toBe(200);

    // It can still be switched off, but not on again
    expect((await change(policy.id, { isActive: false })).status).toBe(200);
    expect((await change(policy.id, { isActive: true })).status).toBe(400);
  });

  it('and a machine passport give no more than their author has', async () => {
    const limited = await createOperator({ role: 'ADMIN', allowedEnvironments: ['dev'] });
    const reader = await createOperator({ role: 'VIEWER' });
    const temporary = await createOperator({ role: 'ADMIN', jitExpiresAt: new Date(Date.now() + 3600_000) });
    const attempts: Array<[Person, string[], number]> = [
      [limited, ['prod:read'], 403],
      [limited, ['PROD:read'], 403],
      [limited, ['*:read'], 403],
      [limited, ['dev:read', 'prod:*'], 403],
      [limited, ['dev:*'], 201],
      [reader, ['dev:write'], 403],
      [reader, ['dev:*'], 403],
      [reader, ['dev:read'], 201],
      [temporary, ['dev:read'], 403],
    ];
    for (const [author, scopes, expected] of attempts) {
      expect((await addPolicy({ scopes }, author)).status, `policy ${scopes}`).toBe(expected);
      const passport = await request(app)
        .post(`/api/v1/identities/${world.tenant.id}/passports`)
        .set({ ...bearer(author.token), ...newClient() })
        .send({ projectId: world.projectA.id, name: 'machine', scopes });
      expect(passport.status, `passport ${scopes}: ${JSON.stringify(passport.body)}`).toBe(expected);
    }
    const refusals = await auditOf('RBAC_DENIED');
    expect(refusals.filter(({ metadata }) => (metadata as { attempted?: string }).attempted === 'federated credential policy')).toHaveLength(7);
    expect(await auditOf('PASSPORT_GRANT_DENIED')).toHaveLength(7);
  });

  it('that is stronger than somebody can only be switched off by them', async () => {
    const { id } = await createPolicy();
    const limited = await createOperator({ role: 'ADMIN', allowedEnvironments: ['dev'] });
    expect((await change(id, { subjectPattern: 'repo:evil/*' }, limited)).status).toBe(403);
    expect((await change(id, { isActive: false }, limited)).status).toBe(200);
    expect((await change(id, { isActive: true }, limited)).status).toBe(403);
  });

  it('stays as it is when something else about it changes', async () => {
    const { id } = await createPolicy({ isActive: false, maxTokenTtl: '5m', audience: 'own-audience' });
    const renamed = await change(id, { name: 'renamed' });
    expect(renamed.body.policy).toMatchObject({ name: 'renamed', isActive: false, maxTokenTtl: '5m', audience: 'own-audience', providerPreset: 'CUSTOM_OIDC' });
    expect((await auditOf('FEDERATED_POLICY_UPDATE')).at(-1)?.metadata).toMatchObject({ previous: { name: expect.any(String) } });

    // From before the rule about shared issuers
    const old = await prisma.federatedCredentialPolicy.update({
      where: { id },
      data: { isActive: true, issuerUrl: 'https://token.actions.githubusercontent.com', subjectPattern: 'repo:*' },
    });
    expect((await change(old.id, { name: 'again' })).status).toBe(400);
    expect((await change(old.id, { isActive: false })).body.policy).toMatchObject({ isActive: false });
  });
});

describe('a workload token', () => {
  it('has to be made for this policy, and what is wrong with it is only told to the organization', async () => {
    const { id } = await createPolicy({ claimConditions: { repository_owner: 'acme', 'runner.type': 'self*' } });
    const good = { repository_owner: 'acme', runner: { type: 'self-hosted' } };
    const bad: Array<[string, string]> = [
      ['of another issuer', workloadToken({ ...good, iss: 'https://evil.test' })],
      ['for another audience', workloadToken({ ...good, aud: 'other' })],
      ['that has expired', workloadToken(good, { lifetime: -120 })],
      ['that never expires', workloadToken(good, { lifetime: null })],
      ['of another subject', workloadToken({ ...good, sub: 'repo:acme-evil/payments' })],
      ['without a subject', workloadToken({ ...good, sub: undefined })],
      ['with another owner', workloadToken({ ...good, repository_owner: 'acme2' })],
      ['without the claim', workloadToken({ repository_owner: 'acme' })],
      ['with a changed content', workloadToken(good).replace(/\.[^.]+\./, `.${Buffer.from(JSON.stringify({ iss: provider.issuer, aud: 'infra-vault', sub: SUBJECT, ...good, exp: 9e9 })).toString('base64url')}.`)],
    ];
    const messages = new Set<string>();
    for (const [description, token] of bad) {
      const answer = await exchange(id, token);
      expect([401, 403], description).toContain(answer.status);
      expect(answer.body, description).not.toHaveProperty('accessToken');
      messages.add(answer.body.error);
    }
    expect([...messages]).toEqual(['This token does not meet the federated credential policy. The audit log says why.']);
    const refusals = await auditOf('FEDERATED_TOKEN_DENIED');
    expect(refusals).toHaveLength(bad.length);
    expect(refusals.every(({ actorType }) => actorType === 'MACHINE_IDENTITY')).toBe(true);
    expect(refusals.map(({ metadata }) => (metadata as { reason: string }).reason)).toContain('claim_condition_mismatch');

    expect((await exchange(id, workloadToken(good))).status).toBe(200);
  });

  it('says nothing about which policies and projects exist', async () => {
    const token = workloadToken();
    const answers = [
      await exchange(randomUUID(), token),
      await request(app).post('/api/v1/auth/federated-login').set(newClient()).send({ projectId: world.projectB.id, token }),
      await request(app).post('/api/v1/auth/federated-login').set(newClient()).send({ projectId: randomUUID(), token }),
    ];
    expect(new Set(answers.map(({ status, body }) => JSON.stringify([status, body]))).size).toBe(1);
    expect(answers[0].status).toBe(401);
  });

  it('opens only the environments of the policy, and nothing that is meant for people', async () => {
    await createSecret(world.tenant.id, world.projectA.id, 'prod', 'KEY', 'prod value');
    await createSecret(world.tenant.id, world.projectA.id, 'dev', 'KEY', 'dev value');
    await createSecret(world.tenant.id, world.projectB.id, 'prod', 'KEY', 'other value');
    const { id, name } = await createPolicy();
    const { accessToken } = (await exchange(id, workloadToken())).body;

    expect((await readValue(accessToken, 'prod', 'KEY')).body.value).toBe('prod value');
    expect((await readValue(accessToken, 'dev', 'KEY')).status).toBe(403);
    expect((await readValue(accessToken, 'prod', 'KEY', world.projectB.id)).status).toBe(403);
    for (const path of ['members', 'roles', 'audit', 'webhooks', 'sessions', 'analytics', 'settings']) {
      const answer = await request(app).get(`/api/v1/organizations/${world.tenant.id}/${path}`).set({ ...bearer(accessToken), ...newClient() });
      expect(answer.status, path).toBeGreaterThanOrEqual(400);
    }
    expect((await addPolicy({}, { ...world.owner, token: accessToken })).status).toBe(403);
    expect((await request(app).get('/api/v1/shares/granted').set(bearer(accessToken))).status).toBe(403);

    expect((await auditOf('ACCESS_VALUE')).at(-1)).toMatchObject({ actorId: id, actorType: 'MACHINE_IDENTITY' });
    // Everything a workload did is found under the same id, and by the name people know
    const list = await request(app).get(`/api/v1/organizations/${world.tenant.id}/audit?actorType=MACHINE_IDENTITY`).set(bearer(world.owner.token));
    const own = list.body.data as Array<{ action: string; actorId: string; actorName: string }>;
    expect(new Set(own.map(({ actorId }) => actorId))).toEqual(new Set([id]));
    expect(new Set(own.map(({ actorName }) => actorName))).toEqual(new Set([`Workload: ${name}`]));
    expect(own.map(({ action }) => action)).toEqual(expect.arrayContaining(['FEDERATED_TOKEN_EXCHANGE', 'ACCESS_VALUE', 'PASSPORT_ACCESS_DENIED']));

    const metrics = await request(app).get(`/api/v1/organizations/${world.tenant.id}/analytics`).set(bearer(world.owner.token));
    expect(metrics.body.audit.machineAuth24h).toBeGreaterThanOrEqual(2);
    expect(metrics.body.audit.securityAlerts24h).toBeGreaterThanOrEqual(1);
  });

  it('is worth nothing any more as soon as its policy, project or the whole function is gone', async () => {
    await createSecret(world.tenant.id, world.projectA.id, 'prod', 'KEY', 'value');
    const start = async () => {
      const { id } = await createPolicy();
      const { accessToken } = (await exchange(id, workloadToken())).body;
      expect((await readValue(accessToken, 'prod', 'KEY')).status).toBe(200);
      return { id, accessToken: accessToken as string };
    };

    const first = await start();
    const switchBack = await useSettings({ FEDERATION_ENABLED: 'false' });
    expect((await readValue(first.accessToken, 'prod', 'KEY')).status).toBe(401);
    expect((await exchange(first.id, workloadToken())).status).toBe(503);
    await switchBack();
    expect((await change(first.id, { scopes: ['dev:read'] })).status).toBe(200);
    expect((await readValue(first.accessToken, 'prod', 'KEY')).status).toBe(403);
    expect((await change(first.id, { allowedIps: ['203.0.113.9'] })).status).toBe(200);
    expect((await readValue(first.accessToken, 'dev', 'KEY')).body.code).toBe('PASSPORT_IP_RESTRICTED');

    const second = await start();
    await request(app).delete(`${policiesOf()}/${second.id}`).set(bearer(world.owner.token)).expect(200);
    expect((await readValue(second.accessToken, 'prod', 'KEY')).status).toBe(401);

    const third = await start();
    await prisma.project.update({ where: { id: world.projectA.id }, data: { isDeleted: true } });
    expect((await readValue(third.accessToken, 'prod', 'KEY')).status).toBe(401);
    expect((await exchange(third.id, workloadToken())).status).toBe(401);
  });

  it('lasts no longer than the policy and the installation allow', async () => {
    const { id } = await createPolicy({ maxTokenTtl: '4h' });
    expect((await exchange(id, workloadToken(), { ttlSeconds: 86_400 })).body.expiresIn).toBe(3600);
    await change(id, { maxTokenTtl: '10m' });
    expect((await exchange(id, workloadToken(), { ttlSeconds: 86_400 })).body.expiresIn).toBe(600);
    expect((await exchange(id, workloadToken(), { ttlSeconds: 120 })).body.expiresIn).toBe(120);
  });

  it('does not make the server ask addresses of the internal network', async () => {
    const internal = provider.issuer.replace('http:', 'https:');
    await settings({ FEDERATION_ALLOW_INTERNAL_JWKS: 'false' });
    expect((await addPolicy({ jwksUri: `${provider.issuer}/jwks` })).status).toBe(400);
    const targets = [`${internal}/jwks`, 'https://169.254.169.254/latest/meta-data', 'https://[::ffff:127.0.0.1]/jwks'];
    for (const jwksUri of targets) {
      const { id } = await createPolicy({ issuerUrl: internal, jwksUri });
      const before = provider.state.requests.length;
      const answer = await exchange(id, workloadToken({ iss: internal }));
      expect(answer.status, jwksUri).toBe(401);
      expect(JSON.stringify(answer.body), jwksUri).not.toMatch(/127\.0\.0\.1|169\.254|private|reserved/);
      expect(provider.state.requests.length).toBe(before);
    }
    // Not even the organization learns what answers there
    expect((await auditOf('FEDERATED_TOKEN_DENIED')).map(({ metadata }) => (metadata as { reason: string }).reason)).toEqual(
      targets.map(() => 'the issuer could not be reached'),
    );
  });
});
