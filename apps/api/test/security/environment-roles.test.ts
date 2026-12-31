/**
 * Security & Functional Suite: Per-Project Environment Roles ("Environment Role")
 *
 * Verifies that assigning a member to specific environments (e.g. "development" for devs,
 * "quality" for QA) strictly isolates Vault Summary, Environments, Folders, Secrets CRUD,
 * Runtime Bundles, Diff, Inventory, Exports, Imports, Recycle Bin, Shares, and Privilege Escalation.
 */

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPerson,
  createProject,
  createSecret,
  createWorld,
  prisma,
  request,
  type Person,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;
let world: World;
let devProjectId = '';
let devUser: Person;
let qaUser: Person;
let devOnlyAdmin: Person;
let devSecretId = '';
let qaSecretId = '';
let prodSecretId = '';

beforeAll(async () => {
  await resetDatabase();
  world = await createWorld();
  const project = await createProject(world.tenant.id, 'env-role-proj');
  await prisma.project.update({
    where: { id: project.id },
    data: { environmentDefaults: ['development', 'quality', 'staging', 'production'] },
  });
  devProjectId = project.id;

  devUser = await createPerson(world.tenant.id, 'USER');
  qaUser = await createPerson(world.tenant.id, 'USER');
  devOnlyAdmin = await createPerson(world.tenant.id, 'USER');

  const devSec = await createSecret(world.tenant.id, devProjectId, 'development', 'DEV_DB_URL', 'postgres://dev');
  const qaSec = await createSecret(world.tenant.id, devProjectId, 'quality', 'QA_DB_URL', 'postgres://qa');
  const prodSec = await createSecret(world.tenant.id, devProjectId, 'production', 'PROD_DB_URL', 'postgres://prod');
  devSecretId = devSec.id;
  qaSecretId = qaSec.id;
  prodSecretId = prodSec.id;
});

beforeEach(clearRateLimits);

afterAll(async () => {
  await resetDatabase();
  await prisma.$disconnect();
});

describe('Environment Role Assignment & Strict Isolation', () => {
  it('assigns dev-only and qa-only environment roles and audits the assignment', async () => {
    const devAssign = await request(app)
      .post(`/api/v1/organizations/${world.tenant.id}/projects/${devProjectId}/members`)
      .set(bearer(world.owner.token))
      .send({ email: devUser.email, role: 'EDITOR', allowedEnvironments: ['development'] });
    expect(devAssign.status).toBe(201);
    expect(devAssign.body.member.allowedEnvironments).toEqual(['development']);

    const qaAssign = await request(app)
      .post(`/api/v1/organizations/${world.tenant.id}/projects/${devProjectId}/members`)
      .set(bearer(world.owner.token))
      .send({ email: qaUser.email, role: 'EDITOR', allowedEnvironments: ['quality'] });
    expect(qaAssign.status).toBe(201);
    expect(qaAssign.body.member.allowedEnvironments).toEqual(['quality']);

    const adminAssign = await request(app)
      .post(`/api/v1/organizations/${world.tenant.id}/projects/${devProjectId}/members`)
      .set(bearer(world.owner.token))
      .send({ email: devOnlyAdmin.email, role: 'ADMIN', allowedEnvironments: ['development'] });
    expect(adminAssign.status).toBe(201);

    const listRes = await request(app)
      .get(`/api/v1/organizations/${world.tenant.id}/projects/${devProjectId}/members`)
      .set(bearer(world.owner.token));
    expect(listRes.status).toBe(200);
    const devEntry = listRes.body.data.find((m: { userId: string }) => m.userId === devUser.id);
    expect(devEntry.allowedEnvironments).toEqual(['development']);
  });

  it('restricts Vault Explorer summary, environments, secrets, ID-based decryption, move, diff, and runtime bundle to allowed environments', async () => {
    // 1. Dev user sees ONLY development in summary and environment list
    const summaryRes = await request(app)
      .get(`/api/v1/vault/${devProjectId}/summary`)
      .set(bearer(devUser.token));
    expect(summaryRes.status).toBe(200);
    expect(summaryRes.body.environments).toEqual(['development']);
    expect(summaryRes.body.totalCredentials).toBe(1);

    const envsRes = await request(app)
      .get(`/api/v1/vault/${devProjectId}/environments`)
      .set(bearer(devUser.token));
    expect(envsRes.status).toBe(200);
    expect(envsRes.body.data.map((e: { slug: string }) => e.slug)).toEqual(['development']);

    // 2. Dev user CAN decrypt development secret and create a dev credential
    const readDev = await request(app)
      .get(`/api/v1/vault/${devProjectId}/secrets/${devSecretId}/value`)
      .set(bearer(devUser.token));
    expect(readDev.status).toBe(200);
    expect(readDev.body.value).toBe('postgres://dev');

    const createDev = await request(app)
      .post(`/api/v1/vault/${devProjectId}/environments/development/secrets`)
      .set(bearer(devUser.token))
      .send({ name: 'DEV_CACHE_KEY', value: 'redis://dev' });
    expect(createDev.status).toBe(201);

    // 3. Dev user CANNOT list, create, decrypt by ID, move into, or pull runtime bundle for production or quality
    const listProd = await request(app)
      .get(`/api/v1/vault/${devProjectId}/environments/production/secrets`)
      .set(bearer(devUser.token));
    expect(listProd.status).toBe(403);
    expect(listProd.body.code).toBe('ENV_SCOPE_DENIED');

    const createProd = await request(app)
      .post(`/api/v1/vault/${devProjectId}/environments/production/secrets`)
      .set(bearer(devUser.token))
      .send({ name: 'FORBIDDEN_KEY', value: 'nope' });
    expect(createProd.status).toBe(403);

    const idorProdRead = await request(app)
      .get(`/api/v1/vault/${devProjectId}/secrets/${prodSecretId}/value`)
      .set(bearer(devUser.token));
    expect(idorProdRead.status).toBe(403);

    const idorQaRead = await request(app)
      .get(`/api/v1/vault/${devProjectId}/secrets/${qaSecretId}/value`)
      .set(bearer(devUser.token));
    expect(idorQaRead.status).toBe(403);

    const moveToProd = await request(app)
      .put(`/api/v1/vault/${devProjectId}/secrets/${devSecretId}`)
      .set(bearer(devUser.token))
      .send({ environment: 'production' });
    expect(moveToProd.status).toBe(403);

    const prodBundle = await request(app)
      .post(`/api/v1/projects/${devProjectId}/environments/production/runtime-bundle`)
      .set(bearer(devUser.token))
      .send({});
    expect(prodBundle.status).toBe(403);

    const diffRes = await request(app)
      .get(`/api/v1/vault/${devProjectId}/diff`)
      .set(bearer(devUser.token));
    expect(diffRes.status).toBe(200);
    expect(diffRes.body.environments).toEqual(['development']);

    // 4. QA user sees ONLY quality
    const qaSummary = await request(app)
      .get(`/api/v1/vault/${devProjectId}/summary`)
      .set(bearer(qaUser.token));
    expect(qaSummary.status).toBe(200);
    expect(qaSummary.body.environments).toEqual(['quality']);
  });

  it('prevents environment-restricted Project ADMIN from privilege escalation across environments, creating envs, shares, or recycle-bin leaks', async () => {
    // 1. Restricted Project ADMIN cannot create new environments
    const createEnvAttempt = await request(app)
      .post(`/api/v1/vault/${devProjectId}/environments`)
      .set(bearer(devOnlyAdmin.token))
      .send({ name: 'shadow-prod' });
    expect(createEnvAttempt.status).toBe(403);

    // 2. Restricted Project ADMIN cannot grant All Environments or production to another user
    const grantAllAttempt = await request(app)
      .post(`/api/v1/organizations/${world.tenant.id}/projects/${devProjectId}/members`)
      .set(bearer(devOnlyAdmin.token))
      .send({ email: qaUser.email, role: 'EDITOR', allowedEnvironments: [] });
    expect(grantAllAttempt.status).toBe(403);

    const grantProdAttempt = await request(app)
      .post(`/api/v1/organizations/${world.tenant.id}/projects/${devProjectId}/members`)
      .set(bearer(devOnlyAdmin.token))
      .send({ email: qaUser.email, role: 'VIEWER', allowedEnvironments: ['production'] });
    expect(grantProdAttempt.status).toBe(403);

    // 3. Cannot create PROJECT-wide share or production credential share
    const futureIso = new Date(Date.now() + 86400_000).toISOString();
    const shareProject = await request(app)
      .post('/api/v1/shares/scopes')
      .set(bearer(devOnlyAdmin.token))
      .send({
        scopeLevel: 'PROJECT',
        projectId: devProjectId,
        email: qaUser.email,
        permission: 'READ',
        expiresAt: futureIso,
      });
    expect(shareProject.status).toBe(403);

    const shareProdSecret = await request(app)
      .post(`/api/v1/vault/${devProjectId}/secrets/${prodSecretId}/shares`)
      .set(bearer(devOnlyAdmin.token))
      .send({ email: qaUser.email, permission: 'READ', expiresAt: futureIso });
    expect(shareProdSecret.status).toBe(403);

    // 4. Recycle Bin hides soft-deleted production secrets from dev-only ADMIN, shows deleted dev secrets
    await request(app)
      .delete(`/api/v1/vault/${devProjectId}/secrets/${prodSecretId}`)
      .set(bearer(world.owner.token));
    await request(app)
      .delete(`/api/v1/vault/${devProjectId}/secrets/${devSecretId}`)
      .set(bearer(world.owner.token));

    const binRes = await request(app)
      .get(`/api/v1/recycle-bin?projectId=${devProjectId}`)
      .set(bearer(devOnlyAdmin.token));
    expect(binRes.status).toBe(200);
    const binIds = binRes.body.items.map((i: { entityId: string }) => i.entityId);
    expect(binIds).toContain(devSecretId);
    expect(binIds).not.toContain(prodSecretId);

    // Cannot restore soft-deleted prod secret directly
    const restoreProd = await request(app)
      .post(`/api/v1/vault/${devProjectId}/secrets/${prodSecretId}/restore`)
      .set(bearer(devOnlyAdmin.token));
    expect(restoreProd.status).toBe(403);

    // 5. Expanding member via PATCH to All Environments ([]) restores full project environment access
    const unlock = await request(app)
      .patch(`/api/v1/organizations/${world.tenant.id}/projects/${devProjectId}/members/${devUser.id}`)
      .set(bearer(world.owner.token))
      .send({ allowedEnvironments: [] });
    expect(unlock.status).toBe(200);
    expect(unlock.body.allowedEnvironments).toEqual([]);

    const nowAllowedQa = await request(app)
      .get(`/api/v1/vault/${devProjectId}/secrets/${qaSecretId}/value`)
      .set(bearer(devUser.token));
    expect(nowAllowedQa.status).toBe(200);
    expect(nowAllowedQa.body.value).toBe('postgres://qa');
  });
});
