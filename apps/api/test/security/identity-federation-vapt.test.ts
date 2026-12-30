/**
 * Adversarial VAPT / Bug-Bounty Security Test Suite for Enterprise Identity Federation:
 * - OIDC SSO (alg:none/HS256 confusion, Open Redirect, Login CSRF, State Replay, Pre-Hijacking)
 * - LDAP / Active Directory (RFC 4515 filter injection escaping, empty-password anonymous bind block)
 * - SCIM 2.0 (Cross-Tenant BOLA, Platform Admin protection, Mass Assignment, Session/Share Revocation on Deprovision)
 * - Role Mapping Rules (ReDoS protection, Prototype Pollution paths, OWNER privilege escalation block)
 * - Federated Workload Credentials (Live JWKS RS256 verification, subject glob / claimCondition / aud enforcement, immediate policy disablement)
 */

import crypto from 'crypto';
import http from 'http';
import jwt from 'jsonwebtoken';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { escapeLdapFilterValue } from '../../src/services/ldap.service';
import { sanitizePostLoginRedirect } from '../../src/services/oidc.service';
import { extractClaimValues, validateSafeRegexPattern } from '../../src/services/role-mapping.service';
import { verifyExternalOidcJwt } from '../../src/utils/safe-http';
import { matchGlob } from '../../src/services/federation.service';
import { resetDatabase } from '../helpers/seed';
import {
  app,
  bearer,
  clearRateLimits,
  createPerson,
  createSecret,
  createWorld,
  PASSWORD,
  prisma,
  request,
  useSettings,
} from '../helpers/world';

type World = Awaited<ReturnType<typeof createWorld>>;
let orgA: World;
let orgB: World;
let platformAdminToken = '';
let jwksServer: http.Server;
let jwksBaseUrl = '';
let rsaPrivateKey: crypto.KeyObject;
let rsaPublicJwk: crypto.JsonWebKey;

beforeAll(async () => {
  await resetDatabase();
  orgA = await createWorld();
  orgB = await createWorld();

  const superAdmin = await createPerson(orgA.tenant.id, 'OWNER', { isPlatformAdmin: true });
  platformAdminToken = superAdmin.token;

  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  rsaPrivateKey = pair.privateKey;
  rsaPublicJwk = pair.publicKey.export({ format: 'jwk' });

  jwksServer = http.createServer((req, res) => {
    if (req.url === '/.well-known/openid-configuration') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          issuer: jwksBaseUrl,
          jwks_uri: `${jwksBaseUrl}/.well-known/jwks.json`,
        }),
      );
      return;
    }
    if (req.url === '/.well-known/jwks.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          keys: [{ ...rsaPublicJwk, kid: 'ci-rsa-1', use: 'sig', alg: 'RS256' }],
        }),
      );
      return;
    }
    res.writeHead(404).end();
  });

  await new Promise<void>(resolve => {
    jwksServer.listen(0, '127.0.0.1', () => {
      const addr = jwksServer.address();
      if (addr && typeof addr === 'object') {
        jwksBaseUrl = `http://127.0.0.1:${addr.port}`;
      }
      resolve();
    });
  });
});

beforeEach(clearRateLimits);

afterAll(async () => {
  if (jwksServer?.listening) {
    await new Promise<void>(resolve => jwksServer.close(() => resolve()));
  }
  await resetDatabase();
  await prisma.$disconnect();
});

describe('VAPT 1: OIDC Cryptographic & Redirect Hardening', () => {
  it('blocks alg:none and HS256 symmetric key-confusion JWTs even if JWKS is valid', async () => {
    const forgedNone = [
      Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT', kid: 'ci-rsa-1' })).toString('base64url'),
      Buffer.from(JSON.stringify({ iss: jwksBaseUrl, aud: 'infra-vault', sub: 'admin', exp: Math.floor(Date.now() / 1000) + 300 })).toString('base64url'),
      '',
    ].join('.');

    await expect(
      verifyExternalOidcJwt({
        token: forgedNone,
        jwksUri: `${jwksBaseUrl}/.well-known/jwks.json`,
        issuer: jwksBaseUrl,
        audience: 'infra-vault',
        allowInternal: true,
      }),
    ).rejects.toThrow(/insecure JWT signing algorithm/i);

    const forgedHs256 = jwt.sign(
      { iss: jwksBaseUrl, aud: 'infra-vault', sub: 'admin' },
      JSON.stringify(rsaPublicJwk),
      { algorithm: 'HS256', header: { alg: 'HS256', kid: 'ci-rsa-1' }, expiresIn: 300 },
    );

    await expect(
      verifyExternalOidcJwt({
        token: forgedHs256,
        jwksUri: `${jwksBaseUrl}/.well-known/jwks.json`,
        issuer: jwksBaseUrl,
        audience: 'infra-vault',
        allowInternal: true,
      }),
    ).rejects.toThrow(/insecure JWT signing algorithm/i);
  });

  it('rejects JWT presenting an unknown kid instead of falling back to arbitrary keys', async () => {
    const wrongKidToken = jwt.sign(
      { iss: jwksBaseUrl, aud: 'infra-vault', sub: 'repo:acme/app:main' },
      rsaPrivateKey,
      { algorithm: 'RS256', keyid: 'attacker-forged-kid', expiresIn: 120 },
    );

    await expect(
      verifyExternalOidcJwt({
        token: wrongKidToken,
        jwksUri: `${jwksBaseUrl}/.well-known/jwks.json`,
        issuer: jwksBaseUrl,
        audience: 'infra-vault',
        allowInternal: true,
      }),
    ).rejects.toThrow(/No matching signing key/i);
  });

  it('sanitizes Open Redirect targets in post-SSO redirect URLs', () => {
    expect(sanitizePostLoginRedirect('https://evil.example/phish')).toBe('/dashboard');
    expect(sanitizePostLoginRedirect('//evil.example/phish')).toBe('/dashboard');
    expect(sanitizePostLoginRedirect('/\\evil.example')).toBe('/dashboard');
    expect(sanitizePostLoginRedirect('javascript:alert(1)')).toBe('/dashboard');
    expect(sanitizePostLoginRedirect('/vault?env=prod')).toBe('/vault?env=prod');
  });

  it('blocks OIDC Login CSRF / state replay when cookie binding or state is missing', async () => {
    const restore = await useSettings({
      OIDC_ENABLED: 'true',
      OIDC_ISSUER_URL: jwksBaseUrl,
      OIDC_CLIENT_ID: 'infra-vault-test',
      OIDC_ALLOW_INTERNAL_ISSUER: 'true',
    });
    try {
      // State replay or forged state without valid Redis/cookie pair must redirect to error, never issue sso_code
      const res = await request(app).get('/api/v1/auth/oidc/callback?code=fake-code&state=forged-state');
      expect(res.status).toBe(302);
      expect(res.headers.location).toContain('/login?sso_error=');
      expect(res.headers.location).not.toContain('sso_code=');
    } finally {
      await restore();
    }
  });
});

describe('VAPT 2: LDAP RFC 4515 Filter Injection & Anonymous Bind Protection', () => {
  it('escapes LDAP filter injection metacharacters cleanly', () => {
    const escaped = escapeLdapFilterValue('admin)(|(objectClass=*))\0\\');
    expect(escaped).toBe('admin\\29\\28|\\28objectClass=\\2a\\29\\29\\00\\5c');
    expect(escaped).not.toContain('*');
    expect(escaped).not.toContain('(');
    expect(escaped).not.toContain(')');
  });

  it('rejects empty password or disabled LDAP login cleanly', async () => {
    const res = await request(app)
      .post('/api/v1/auth/ldap/login')
      .send({ username: 'alice', password: '' });
    expect(res.status).toBe(400);

    const disabled = await request(app)
      .post('/api/v1/auth/ldap/login')
      .send({ username: 'alice', password: 'SecretPassword123' });
    expect(disabled.status).toBe(403);
  });
});

describe('VAPT 3: Role Mapping ReDoS, Prototype Pollution & Privilege Escalation', () => {
  it('rejects ReDoS catastrophic backtracking regex and neutralizes prototype pollution paths', () => {
    expect(validateSafeRegexPattern('(a+)+$').ok).toBe(false);
    expect(validateSafeRegexPattern('^[a-z]+$').ok).toBe(true);

    const extracted = extractClaimValues({ email: 'a@b.com', department: 'SecOps' }, '__proto__.polluted', []);
    expect(extracted).toEqual([]);
    const ctorExtracted = extractClaimValues({}, 'constructor.prototype.role', []);
    expect(ctorExtracted).toEqual([]);
  });

  it('blocks non-OWNER ADMIN from creating OWNER RoleMappingRule while OWNER succeeds + simulates cleanly', async () => {
    const adminAttempt = await request(app)
      .post(`/api/v1/federation/${orgA.tenant.id}/role-mappings`)
      .set(bearer(orgA.admin.token))
      .send({
        sourceType: 'OIDC',
        claimName: 'groups',
        matchType: 'EXACT',
        claimValue: 'evil-group',
        targetRole: 'OWNER',
      });
    expect(adminAttempt.status).toBe(403);

    const ownerCreate = await request(app)
      .post(`/api/v1/federation/${orgA.tenant.id}/role-mappings`)
      .set(bearer(orgA.owner.token))
      .send({
        sourceType: 'OIDC',
        claimName: 'groups',
        matchType: 'EXACT',
        claimValue: 'platform-sec',
        targetRole: 'ADMIN',
        targetProjectId: orgA.projectA.id,
        targetProjectRole: 'ADMIN',
      });
    expect(ownerCreate.status).toBe(201);

    const sim = await request(app)
      .post(`/api/v1/federation/${orgA.tenant.id}/role-mappings/simulate`)
      .set(bearer(orgA.admin.token))
      .send({ sourceType: 'OIDC', claims: { email: 'test@org.io' }, groups: ['platform-sec'] });
    expect(sim.status).toBe(200);
    expect(sim.body.resolvedOrgRole).toBe('ADMIN');
    expect(sim.body.resolvedProjects).toEqual([{ projectId: orgA.projectA.id, role: 'ADMIN' }]);
  });
});

describe('VAPT 4: SCIM 2.0 Tenant BOLA, Mass Assignment & Immediate Deprovisioning', () => {
  it('isolates SCIM directories strictly by tenant and revokes sessions on active=false', async () => {
    const restore = await useSettings({ SCIM_ENABLED: 'true', SCIM_DEPROVISION_MODE: 'SUSPEND' });
    try {

    const tokA = await request(app)
      .post(`/api/v1/federation/${orgA.tenant.id}/scim-tokens`)
      .set(bearer(orgA.admin.token))
      .send({ name: 'Okta Org A' });
    expect(tokA.status).toBe(201);
    const scimA = tokA.body.token as string;
    expect(scimA.startsWith('scim_')).toBe(true);

    const tokB = await request(app)
      .post(`/api/v1/federation/${orgB.tenant.id}/scim-tokens`)
      .set(bearer(orgB.admin.token))
      .send({ name: 'Okta Org B' });
    expect(tokB.status).toBe(201);
    const scimB = tokB.body.token as string;

    // Provision a new SCIM user into Org A using official application/scim+json content-type
    const createUser = await request(app)
      .post('/api/v1/scim/v2/Users')
      .set(bearer(scimA))
      .set('Content-Type', 'application/scim+json')
      .send({
        userName: 'scim.worker@orga.example',
        displayName: 'SCIM Worker',
        active: true,
        externalId: 'okta-001',
      });
    expect(createUser.status).toBe(201);
    const scimUserId = createUser.body.id as string;

    // Tenant B SCIM token MUST NOT read, patch, or delete Tenant A's user (Zero BOLA)
    const crossRead = await request(app).get(`/api/v1/scim/v2/Users/${scimUserId}`).set(bearer(scimB));
    expect(crossRead.status).toBe(404);
    const crossPatch = await request(app)
      .patch(`/api/v1/scim/v2/Users/${scimUserId}`)
      .set(bearer(scimB))
      .send({ Operations: [{ op: 'replace', path: 'active', value: false }] });
    expect(crossPatch.status).toBe(404);

    // Mass-assignment attempt via SCIM PATCH cannot elevate user to Platform Admin
    await request(app)
      .patch(`/api/v1/scim/v2/Users/${scimUserId}`)
      .set(bearer(scimA))
      .send({ Operations: [{ op: 'replace', value: { isPlatformAdmin: true, displayName: 'SCIM Worker Updated' } }] });
    const dbUserAfterPatch = await prisma.user.findUniqueOrThrow({ where: { id: scimUserId } });
    expect(dbUserAfterPatch.isPlatformAdmin).toBe(false);
    expect(dbUserAfterPatch.displayName).toBe('SCIM Worker Updated');

    // Tenant SCIM cannot hijack/create existing Platform Admin account
    const superAdminRow = await prisma.user.findFirstOrThrow({ where: { isPlatformAdmin: true } });
    const hijackAdmin = await request(app)
      .post('/api/v1/scim/v2/Users')
      .set(bearer(scimB))
      .send({ userName: superAdminRow.email, displayName: 'Hijacked', active: true });
    expect(hijackAdmin.status).toBe(403);

    // Deprovisioning an active local user via SCIM revokes their active sessions and blocks password sign-in
    const seededSession = await prisma.userSession.create({
      data: {
        id: crypto.randomUUID(),
        jti: crypto.randomUUID(),
        userId: orgA.viewer.id,
        tenantId: orgA.tenant.id,
        refreshJti: crypto.randomUUID(),
        authMethod: 'PASSWORD',
        expiresAt: new Date(Date.now() + 3600_000),
      },
    });

    const deprov = await request(app)
      .patch(`/api/v1/scim/v2/Users/${orgA.viewer.id}`)
      .set(bearer(scimA))
      .send({ Operations: [{ op: 'replace', path: 'active', value: false }] });
    expect(deprov.status).toBe(200);
    expect(deprov.body.active).toBe(false);

    const revokedSess = await prisma.userSession.findUniqueOrThrow({ where: { id: seededSession.id } });
    expect(revokedSess.revokedAt).not.toBeNull();

    const blockedLogin = await request(app)
      .post('/api/v1/auth/login')
      .send({ email: orgA.viewer.email, password: PASSWORD });
    expect(blockedLogin.status).toBe(403);
    expect(String(blockedLogin.body.error || '')).toMatch(/SCIM|deactivated/i);
    } finally {
      await restore();
    }
  });
});

describe('VAPT 5: Federated Workload Credentials (OIDC Token Exchange)', () => {
  it('verifies RSA JWKS signature + subject glob + claimConditions, enforces scopes, and stops immediately on policy disable', async () => {
    const restore = await useSettings({
      FEDERATION_ENABLED: 'true',
      FEDERATION_ALLOW_INTERNAL_JWKS: 'true',
      FEDERATION_MAX_TOKEN_TTL: '15m',
    });
    try {

    expect(matchGlob('repo:acme/*:prod', 'repo:acme/pay:prod')).toBe(true);
    expect(matchGlob('repo:acme/*:prod', 'repo:evil/pay:prod')).toBe(false);

    // Seed prod & dev secrets inside orgA.projectA
    await createSecret(orgA.tenant.id, orgA.projectA.id, 'prod', 'PROD_API_KEY', 'super-secret-prod');
    await createSecret(orgA.tenant.id, orgA.projectA.id, 'dev', 'DEV_API_KEY', 'super-secret-dev');

    // Bare "*" subject without claimConditions is rejected
    const wildcardReject = await request(app)
      .post(`/api/v1/federation/${orgA.tenant.id}/policies`)
      .set(bearer(orgA.admin.token))
      .send({
        projectId: orgA.projectA.id,
        name: 'unsafe-wildcard',
        providerPreset: 'CUSTOM_OIDC',
        issuerUrl: jwksBaseUrl,
        audience: 'infra-vault',
        subjectPattern: '*',
        scopes: ['prod:read'],
      });
    expect(wildcardReject.status).toBe(400);

    // Create strict policy for orgA.projectA
    const created = await request(app)
      .post(`/api/v1/federation/${orgA.tenant.id}/policies`)
      .set(bearer(orgA.admin.token))
      .send({
        projectId: orgA.projectA.id,
        name: 'github-prod-sync',
        providerPreset: 'GITHUB_ACTIONS',
        issuerUrl: jwksBaseUrl,
        jwksUri: `${jwksBaseUrl}/.well-known/jwks.json`,
        audience: 'infra-vault',
        subjectPattern: 'repo:acme-org/payments-api:environment:production',
        claimConditions: { repository_owner: 'acme-org' },
        scopes: ['prod:read'],
        maxTokenTtl: '15m',
      });
    expect(created.status).toBe(201);
    const policyId = created.body.policy.id as string;

    // 1. Mismatched subject -> 403
    const badSubJwt = jwt.sign(
      {
        iss: jwksBaseUrl,
        aud: 'infra-vault',
        sub: 'repo:attacker-org/evil:environment:production',
        repository_owner: 'acme-org',
      },
      rsaPrivateKey,
      { algorithm: 'RS256', keyid: 'ci-rsa-1', expiresIn: 120 },
    );
    const badSubRes = await request(app)
      .post('/api/v1/auth/federated-login')
      .send({ policyId, token: badSubJwt });
    expect(badSubRes.status).toBe(403);

    // 2. Valid signed RS256 OIDC token -> exchanges for scoped Vault JWT
    const goodJwt = jwt.sign(
      {
        iss: jwksBaseUrl,
        aud: 'infra-vault',
        sub: 'repo:acme-org/payments-api:environment:production',
        repository_owner: 'acme-org',
      },
      rsaPrivateKey,
      { algorithm: 'RS256', keyid: 'ci-rsa-1', expiresIn: 120 },
    );
    const exchangeRes = await request(app)
      .post('/api/v1/auth/federated-login')
      .send({ policyId, token: goodJwt });
    expect(exchangeRes.status).toBe(200);
    const vaultJwt = exchangeRes.body.accessToken as string;
    expect(vaultJwt).toBeTruthy();

    // Allowed scope works (`prod:read`), forbidden scope blocked (`dev:read`)
    const readProd = await request(app)
      .get(`/api/v1/projects/${orgA.projectA.id}/environments/prod/secrets/PROD_API_KEY/value`)
      .set(bearer(vaultJwt));
    expect(readProd.status).toBe(200);
    expect(readProd.body.value).toBe('super-secret-prod');

    const readDev = await request(app)
      .get(`/api/v1/projects/${orgA.projectA.id}/environments/dev/secrets/DEV_API_KEY/value`)
      .set(bearer(vaultJwt));
    expect(readDev.status).toBe(403);

    // Disabling policy immediately revokes already-minted ephemeral Vault JWT on next request
    const disableRes = await request(app)
      .patch(`/api/v1/federation/${orgA.tenant.id}/policies/${policyId}`)
      .set(bearer(orgA.admin.token))
      .send({ isActive: false });
    expect(disableRes.status).toBe(200);

    const afterDisable = await request(app)
      .get(`/api/v1/projects/${orgA.projectA.id}/environments/prod/secrets/PROD_API_KEY/value`)
      .set(bearer(vaultJwt));
    expect(afterDisable.status).toBe(401);
    } finally {
      await restore();
    }
  });
});
