/**
 * VAPT & Functional Security Suite: High-Level User, Role & Per-User GUI Permission Management
 *
 * Verifies:
 * 1. Least-privilege API access control for USER (viewer) and AUDITOR roles across admin/ops endpoints & analytics.
 * 2. Per-user granular permission overrides (grantedPermissions / revokedPermissions) live enforcement on JWT requests.
 * 3. Non-escalation, self-modification blocks, OWNER protection, Recycle Bin preservation, and audit trail recording.
 */

import { randomUUID } from 'crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPassport,
  createPerson,
  createProject,
  createSecret,
  createWorld,
  newClient,
  passport,
  prisma,
  request,
  type Person,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;
let world: World;
let other: World;
let secretId = '';

beforeAll(async () => {
  await resetDatabase();
  world = await createWorld();
  other = await createWorld();
  const sec = await createSecret(world.tenant.id, world.projectA.id, 'dev', 'DB_PASSWORD', 'super-secret-value');
  secretId = sec.id;
});

beforeEach(clearRateLimits);

afterAll(async () => {
  await resetDatabase();
  await prisma.$disconnect();
});

const org = (tid = world.tenant.id) => `/api/v1/organizations/${tid}`;

describe('IV-RBAC-01: Plain USER (viewer) & AUDITOR are denied non-assigned control-plane endpoints', () => {
  it('blocks plain USER from org member directory, roles, sessions, audit, webhooks, federation, passports, settings & empty recycle-bin', async () => {
    const plainUser = await createPerson(world.tenant.id, 'USER');

    const deniedGets = [
      `${org()}/members`,
      `${org()}/roles`,
      `${org()}/sessions`,
      `${org()}/audit`,
      `${org()}/audit/verify`,
      `${org()}/webhooks`,
      `/api/v1/federation/${world.tenant.id}/role-mappings`,
      `/api/v1/federation/${world.tenant.id}/scim-tokens`,
      `/api/v1/federation/${world.tenant.id}/policies`,
      `/api/v1/identities/${world.tenant.id}/passports`,
      `/api/v1/system-settings`,
      `/api/v1/system-settings/info`,
      `/api/v1/recycle-bin`,
    ];

    for (const path of deniedGets) {
      const res = await request(app).get(path).set(bearer(plainUser.token));
      expect([path, res.status]).toEqual([path, 403]);
    }

    const putSettings = await request(app)
      .put(`${org()}/settings`)
      .set(bearer(plainUser.token))
      .send({ secretGuardrails: { requireOwnerMetadata: false } });
    expect(putSettings.status).toBe(403);
  });

  it('withholds org-wide member, session, role, passport, webhook & audit counts from USER analytics', async () => {
    const plainUser = await createPerson(world.tenant.id, 'USER');
    const res = await request(app).get(`${org()}/analytics`).set(bearer(plainUser.token));
    expect(res.status).toBe(200);
    expect(res.body.visibility.audit).toBe(false);
    expect(res.body.access.membersCount).toBe(0);
    expect(res.body.access.activeSessionsCount).toBe(0);
    expect(res.body.access.customRolesCount).toBe(0);
    expect(res.body.access.passportsTotal).toBe(0);
    expect(res.body.alerts.webhooksTotal).toBe(0);
    expect(res.body.audit.totalCount).toBe(0);
  });
});

describe('IV-RBAC-02: Per-user micro-permission grants & revocations apply immediately', () => {
  it('grants read_audit & manage_webhooks to a specific USER without unlocking other USER accounts', async () => {
    const targetUser = await createPerson(world.tenant.id, 'USER');
    const peerUser = await createPerson(world.tenant.id, 'USER');

    const updateRes = await request(app)
      .put(`${org()}/members/${targetUser.id}/permissions`)
      .set(bearer(world.owner.token))
      .send({
        grantedPermissions: ['read_audit', 'manage_webhooks'],
        revokedPermissions: [],
      });
    expect(updateRes.status).toBe(200);
    expect(updateRes.body.grantedPermissions).toEqual(['read_audit', 'manage_webhooks']);
    expect(updateRes.body.effectivePermissions).toEqual(
      expect.arrayContaining(['read_secrets', 'read_audit', 'manage_webhooks']),
    );

    // Live /auth/me reflects exact computed effective permissions immediately (no re-login required)
    const meRes = await request(app).get('/api/v1/auth/me').set(bearer(targetUser.token));
    expect(meRes.status).toBe(200);
    expect(meRes.body.user.permissions).toEqual(
      expect.arrayContaining(['read_secrets', 'read_audit', 'manage_webhooks']),
    );

    // Target user can now read audit logs & webhooks, while still blocked from roles & member invites
    expect((await request(app).get(`${org()}/audit`).set(bearer(targetUser.token))).status).toBe(200);
    expect((await request(app).get(`${org()}/webhooks`).set(bearer(targetUser.token))).status).toBe(200);
    expect((await request(app).post(`${org()}/roles`).set(bearer(targetUser.token)).send({ name: 'Sneaky', baseRole: 'USER', permissions: ['read_secrets'] })).status).toBe(403);

    // Peer USER remains unaffected
    expect((await request(app).get(`${org()}/audit`).set(bearer(peerUser.token))).status).toBe(403);
    expect((await request(app).get(`${org()}/webhooks`).set(bearer(peerUser.token))).status).toBe(403);

    // Audit log records MEMBER_PERMISSIONS_UPDATE
    const auditEvent = await prisma.auditLog.findFirst({
      where: { tenantId: world.tenant.id, action: 'MEMBER_PERMISSIONS_UPDATE', resourceId: targetUser.id },
      orderBy: { createdAt: 'desc' },
    });
    expect(auditEvent).not.toBeNull();
  });

  it('revokes read_secrets or delete_secrets from an individual user or ADMIN cleanly', async () => {
    const projectViewer = await createPerson(world.tenant.id, 'USER');
    await prisma.projectMember.create({
      data: { projectId: world.projectA.id, userId: projectViewer.id, role: 'VIEWER' },
    });

    // Before revocation: viewer can decrypt secret in Project A
    const beforeRead = await request(app)
      .get(`/api/v1/vault/${world.projectA.id}/secrets/${secretId}/value`)
      .set(bearer(projectViewer.token));
    expect(beforeRead.status).toBe(200);

    // Revoke read_secrets specifically for this user
    const revokeRes = await request(app)
      .put(`${org()}/members/${projectViewer.id}/permissions`)
      .set(bearer(world.owner.token))
      .send({ grantedPermissions: [], revokedPermissions: ['read_secrets'] });
    expect(revokeRes.status).toBe(200);
    expect(revokeRes.body.effectivePermissions).toEqual([]);

    // Immediately denied on decrypt without needing re-login
    const afterRead = await request(app)
      .get(`/api/v1/vault/${world.projectA.id}/secrets/${secretId}/value`)
      .set(bearer(projectViewer.token));
    expect(afterRead.status).toBe(403);

    // Revoke manage_secrets + delete_secrets from an individual ADMIN without changing org ADMIN role
    const scopedAdmin = await createPerson(world.tenant.id, 'ADMIN');
    const revokeAdminRes = await request(app)
      .put(`${org()}/members/${scopedAdmin.id}/permissions`)
      .set(bearer(world.owner.token))
      .send({ grantedPermissions: [], revokedPermissions: ['manage_secrets', 'delete_secrets'] });
    expect(revokeAdminRes.status).toBe(200);
    expect(revokeAdminRes.body.effectivePermissions).not.toContain('manage_secrets');
    expect(revokeAdminRes.body.effectivePermissions).not.toContain('delete_secrets');

    const createAttempt = await request(app)
      .post(`/api/v1/vault/${world.projectA.id}/environments/dev/secrets`)
      .set(bearer(scopedAdmin.token))
      .send({ name: 'SHOULD_FAIL', value: 'x' });
    expect(createAttempt.status).toBe(403);

    const deleteAttempt = await request(app)
      .delete(`/api/v1/vault/${world.projectA.id}/secrets/${secretId}`)
      .set(bearer(scopedAdmin.token));
    expect(deleteAttempt.status).toBe(403);
  });

  it('preserves per-user permission overrides across Recycle Bin member removal and restoration', async () => {
    const member = await createPerson(world.tenant.id, 'USER');
    await request(app)
      .put(`${org()}/members/${member.id}/permissions`)
      .set(bearer(world.owner.token))
      .send({ grantedPermissions: ['read_audit'], revokedPermissions: [] })
      .expect(200);

    await request(app).delete(`${org()}/members/${member.id}`).set(bearer(world.owner.token)).expect(200);

    const binEntry = await prisma.recycleBinEntry.findFirstOrThrow({
      where: { tenantId: world.tenant.id, entityType: 'ORG_MEMBER', entityId: member.id },
      orderBy: { deletedAt: 'desc' },
    });

    await request(app)
      .post(`/api/v1/recycle-bin/ORG_MEMBER/${binEntry.id}/restore`)
      .set(bearer(world.owner.token))
      .send({})
      .expect(200);

    const restoredRow = await prisma.userTenant.findUniqueOrThrow({
      where: { userId_tenantId: { userId: member.id, tenantId: world.tenant.id } },
    });
    expect(restoredRow.grantedPermissions).toEqual(['read_audit']);
  });
});

describe('IV-RBAC-03: VAPT Anti-Escalation, Self-Tampering & Cross-Tenant Guards', () => {
  async function personWith(permissions: string[]): Promise<Person> {
    const role = await prisma.customRole.create({
      data: { tenantId: world.tenant.id, name: randomUUID(), slug: randomUUID(), baseRole: 'ADMIN', permissions },
    });
    const person = await createPerson(world.tenant.id, 'ADMIN');
    await prisma.userTenant.updateMany({ where: { userId: person.id }, data: { customRoleId: role.id } });
    return person;
  }

  it('blocks self-modification, unknown permission keys, OWNER overrides, and machine passports', async () => {
    // 1. Self modification blocked
    const selfRes = await request(app)
      .put(`${org()}/members/${world.admin.id}/permissions`)
      .set(bearer(world.admin.token))
      .send({ grantedPermissions: ['manage_system_settings'], revokedPermissions: [] });
    expect(selfRes.status).toBe(400);

    // 2. Unknown permission key rejected
    const badKey = await request(app)
      .put(`${org()}/members/${world.viewer.id}/permissions`)
      .set(bearer(world.owner.token))
      .send({ grantedPermissions: ['super_root_bypass'], revokedPermissions: [] });
    expect(badKey.status).toBe(400);

    // 3. Unrestricted OWNER cannot be overridden
    const ownerRes = await request(app)
      .put(`${org()}/members/${world.owner.id}/permissions`)
      .set(bearer(world.owner.token))
      .send({ grantedPermissions: [], revokedPermissions: ['delete_secrets'] });
    expect(ownerRes.status).toBe(400);

    // 4. Non-OWNER (ADMIN) cannot touch an OWNER
    const adminOnOwner = await request(app)
      .put(`${org()}/members/${world.owner.id}/permissions`)
      .set(bearer(world.admin.token))
      .send({ grantedPermissions: [], revokedPermissions: ['delete_secrets'] });
    expect(adminOnOwner.status).toBe(403);

    // 5. Machine passport cannot modify member permissions
    const machine = await createPassport(world.tenant.id, world.projectA.id, ['*:*']);
    const machineAttempt = await request(app)
      .put(`${org()}/members/${world.viewer.id}/permissions`)
      .set(passport(machine.token))
      .send({ grantedPermissions: ['read_audit'], revokedPermissions: [] });
    expect(machineAttempt.status).toBe(403);
  });

  it('prevents an inviter from granting permissions they do not hold or managing elevated USERs', async () => {
    const limitedInviter = await personWith(['invite_users', 'read_secrets']);
    const victim = await createPerson(world.tenant.id, 'USER');

    // Inviter tries to grant read_audit & manage_roles which inviter lacks
    const escalateRes = await request(app)
      .put(`${org()}/members/${victim.id}/permissions`)
      .set({ ...bearer(limitedInviter.token), ...newClient() })
      .send({ grantedPermissions: ['read_audit', 'manage_roles'], revokedPermissions: [] });
    expect(escalateRes.status).toBe(403);

    // Owner gives victim manage_roles via per-user override; limitedInviter must NOT be able to manage/reset victim
    await request(app)
      .put(`${org()}/members/${victim.id}/permissions`)
      .set(bearer(world.owner.token))
      .send({ grantedPermissions: ['manage_roles'], revokedPermissions: [] })
      .expect(200);

    const resetAttempt = await request(app)
      .post(`${org()}/members/${victim.id}/reset-password`)
      .set({ ...bearer(limitedInviter.token), ...newClient() })
      .send({ password: 'Attempt-Reset-Password-12' });
    expect(resetAttempt.status).toBe(403);

    // Cross-tenant attempt blocked cleanly
    const crossTenant = await request(app)
      .put(`${org(other.tenant.id)}/members/${other.viewer.id}/permissions`)
      .set(bearer(world.owner.token))
      .send({ grantedPermissions: ['read_audit'], revokedPermissions: [] });
    expect(crossTenant.status).toBe(403);
  });

  it('returns organizations and projects sorted ascending A-to-Z across auth/me, orgs, projects & analytics', async () => {
    const sortOwner = await createPerson(world.tenant.id, 'OWNER');
    await request(app)
      .post('/api/v1/organizations')
      .set({ ...bearer(sortOwner.token), ...newClient() })
      .send({ name: 'Zebra Cloud', defaultProjectName: 'Wisebric' })
      .expect(201);
    const alphaOrgRes = await request(app)
      .post('/api/v1/organizations')
      .set({ ...bearer(sortOwner.token), ...newClient() })
      .send({ name: 'Alpha Org', defaultProjectName: 'Lapso' })
      .expect(201);
    const alphaOrgId = alphaOrgRes.body.organization.id as string;

    await createProject(alphaOrgId, 'Autosense');
    await createProject(alphaOrgId, 'Telluridehub');
    await createProject(alphaOrgId, 'EAMS');

    const [meRes, orgsRes, projRes, analyticsRes] = await Promise.all([
      request(app).get('/api/v1/auth/me').set(bearer(sortOwner.token)),
      request(app).get('/api/v1/organizations').set(bearer(sortOwner.token)),
      request(app).post('/api/v1/auth/switch-tenant').set({ ...bearer(sortOwner.token), ...newClient() }).send({ tenantId: alphaOrgId }),
      Promise.resolve(null),
    ]);
    expect(meRes.status).toBe(200);
    expect(orgsRes.status).toBe(200);
    expect(projRes.status).toBe(200);
    void analyticsRes;

    const meOrgNames = (meRes.body.organizations as Array<{ name: string }>).map(o => o.name);
    expect(meOrgNames).toEqual([...meOrgNames].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true })));
    const listOrgNames = (orgsRes.body.data as Array<{ name: string }>).map(o => o.name);
    expect(listOrgNames).toEqual(meOrgNames);

    const switchedToken = projRes.body.accessToken as string;
    const [alphaProjectsRes, alphaAnalyticsRes] = await Promise.all([
      request(app).get(`/api/v1/organizations/${alphaOrgId}/projects`).set(bearer(switchedToken)),
      request(app).get(`/api/v1/organizations/${alphaOrgId}/analytics`).set(bearer(switchedToken)),
    ]);
    expect(alphaProjectsRes.status).toBe(200);
    expect((alphaProjectsRes.body.data as Array<{ name: string }>).map(p => p.name)).toEqual([
      'Autosense',
      'EAMS',
      'Lapso',
      'Telluridehub',
    ]);
    expect((alphaAnalyticsRes.body.vault.byProject as Array<{ name: string }>).map(p => p.name)).toEqual([
      'Autosense',
      'EAMS',
      'Lapso',
      'Telluridehub',
    ]);
  });

  it('lists member-candidates strictly from caller-managed organizations without cross-tenant leaks', async () => {
    const multiOrgOwner = await createPerson(world.tenant.id, 'OWNER');
    const orgARes = await request(app)
      .post('/api/v1/organizations')
      .set({ ...bearer(multiOrgOwner.token), ...newClient() })
      .send({ name: 'Org Alpha Managed', defaultProjectName: 'ProjA' })
      .expect(201);
    const orgBRes = await request(app)
      .post('/api/v1/organizations')
      .set({ ...bearer(multiOrgOwner.token), ...newClient() })
      .send({ name: 'Org Beta Managed', defaultProjectName: 'ProjB' })
      .expect(201);

    const orgAId = orgARes.body.organization.id as string;
    const orgBId = orgBRes.body.organization.id as string;

    const swB = await request(app)
      .post('/api/v1/auth/switch-tenant')
      .set({ ...bearer(multiOrgOwner.token), ...newClient() })
      .send({ tenantId: orgBId })
      .expect(200);

    await prisma.userTenant.deleteMany({ where: { userId: multiOrgOwner.id, tenantId: world.tenant.id } });

    const devCandidate = await createPerson(orgAId, 'USER', { displayName: 'Alice Candidate' });
    const strangerInOtherOrg = await createPerson(other.tenant.id, 'USER', { displayName: 'Stranger User' });

    const candRes = await request(app)
      .get(`/api/v1/organizations/${orgBId}/member-candidates`)
      .set(bearer(swB.body.accessToken));
    expect(candRes.status).toBe(200);
    const emails = (candRes.body.data as Array<{ email: string }>).map(u => u.email);
    expect(emails).toContain(devCandidate.email);
    expect(emails).not.toContain(strangerInOtherOrg.email);
    expect(emails).not.toContain(multiOrgOwner.email);

    // Non-inviter USER in orgB gets 403
    const orgBViewer = await createPerson(orgBId, 'USER');
    const denied = await request(app)
      .get(`/api/v1/organizations/${orgBId}/member-candidates`)
      .set(bearer(orgBViewer.token));
    expect(denied.status).toBe(403);
  });
});
