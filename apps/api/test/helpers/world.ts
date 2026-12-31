import bcrypt from 'bcryptjs';
import { randomUUID } from 'crypto';
import request from 'supertest';
import app from '../../src/app';
import { getRedisClient } from '../../src/config/redis';
import { signInAs } from '../../src/__tests__/helpers/session';
import { encryptionContext, encryptionService } from '../../src/services/encryption';
import { machineIdentityService } from '../../src/services/machine-identity.service';
import { systemSettingsService } from '../../src/services/system-settings.service';
import { prisma } from './seed';

export { app, prisma, request };

export const PASSWORD = 'Correct-Horse-Battery-42';
let passwordHash: string | undefined;

type Role = 'OWNER' | 'ADMIN' | 'USER' | 'AUDITOR';

export interface Person {
  id: string;
  email: string;
  token: string;
}

export async function createPerson(tenantId: string, role: Role, extra: Record<string, unknown> = {}): Promise<Person> {
  passwordHash ??= await bcrypt.hash(PASSWORD, 4);
  const user = await prisma.user.create({
    data: {
      email: `${role.toLowerCase()}-${randomUUID()}@infravault.test`,
      password: passwordHash,
      recoveryCodes: [],
      memberships: { create: { tenantId, role } },
      ...extra,
    },
  });
  return { id: user.id, email: user.email, token: await signInAs(prisma, user.id, tenantId) };
}

export async function createProject(tenantId: string, name: string) {
  return prisma.project.create({
    data: { tenantId, name, slug: `${name}-${randomUUID().slice(0, 8)}`, environmentDefaults: ['dev', 'prod'] },
  });
}

export async function createSecret(
  tenantId: string,
  projectId: string,
  environment: string,
  name: string,
  value: string,
  folderPath = '',
) {
  const id = randomUUID();
  return prisma.secret.create({
    data: {
      id,
      tenantId,
      projectId,
      environment,
      folderPath,
      name,
      ...encryptionService.encrypt(value, encryptionContext.secret(tenantId, id)),
    },
  });
}

/** An organization with two projects and one person per role. */
export async function createWorld() {
  const tenant = await prisma.tenant.create({
    data: { name: `World ${randomUUID().slice(0, 8)}`, slug: `world-${randomUUID()}`, settings: {} },
  });
  const [projectA, projectB] = [await createProject(tenant.id, 'alpha'), await createProject(tenant.id, 'beta')];
  const [owner, admin, viewer] = [
    await createPerson(tenant.id, 'OWNER'),
    await createPerson(tenant.id, 'ADMIN'),
    await createPerson(tenant.id, 'USER'),
  ];
  return { tenant, projectA, projectB, owner, admin, viewer };
}

export async function createPassport(tenantId: string, projectId: string, scopes: string[], allowedIps: string[] = []) {
  return machineIdentityService.createPassport({ tenantId, projectId, name: 'test passport', scopes, allowedIps });
}

export const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });
export const passport = (token: string) => ({ 'X-Passport-Token': token });
/** A client address of its own, so that rate limits per address do not add up over a test file. */
export const newClient = () => ({ 'X-Forwarded-For': `198.18.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}` });
export const CSRF = { 'X-InfraVault-CSRF': '1' };

/** Change settings for one test file. Returns the function that puts the previous state back. */
export async function useSettings(values: Record<string, string>): Promise<() => Promise<void>> {
  const keys = Object.keys(values);
  await systemSettingsService.init();
  const before = await prisma.systemSetting.findMany({ where: { key: { in: keys } } });
  for (const [key, value] of Object.entries(values)) {
    await prisma.systemSetting.update({ where: { key }, data: { value } });
  }
  await systemSettingsService.reloadFromDb();
  return async () => {
    for (const row of before) {
      await prisma.systemSetting.update({
        where: { key: row.key },
        data: { value: row.value, updatedBy: row.updatedBy, updatedAt: row.updatedAt },
      });
    }
    await systemSettingsService.reloadFromDb();
  };
}

export async function clearRateLimits(): Promise<void> {
  const redis = await getRedisClient();
  const keys = redis ? await redis.keys('infravault:ratelimit:*') : [];
  if (redis && keys.length > 0) await redis.del(keys);
}

export interface Route {
  method: 'get' | 'post' | 'put' | 'patch' | 'delete';
  path: string;
}

interface Layer {
  route?: { path: string; methods: Record<string, boolean> };
  handle?: { stack?: Layer[] };
  regexp?: RegExp;
}

/** Every API route, read from the running router, so a new one is covered without touching a list. */
export function listRoutes(): Route[] {
  const walk = (stack: Layer[], prefix: string): Route[] =>
    stack.flatMap(layer => {
      if (layer.route) {
        const { path, methods } = layer.route;
        return Object.keys(methods).map(method => ({
          method: method as Route['method'],
          path: `${prefix}${path === '/' ? '' : path}`,
        }));
      }
      if (!layer.handle?.stack) return [];
      const mount = (layer.regexp?.source || '')
        .replace('^', '')
        .replace('\\/?(?=\\/|$)', '')
        .replace(/\\\//g, '/');
      return walk(layer.handle.stack, prefix + mount);
    });
  return walk((app as unknown as { _router: { stack: Layer[] } })._router.stack, '').filter(r => r.path.startsWith('/api/'));
}
