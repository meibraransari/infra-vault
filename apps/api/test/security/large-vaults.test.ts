import { randomUUID } from 'crypto';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import database from '../../src/lib/prisma';
import { verifyAuditChain } from '../../src/services/audit.service';
import { maintenanceService } from '../../src/services/maintenance.service';
import { secretService } from '../../src/services/secret-service';
import { systemSettingsService } from '../../src/services/system-settings.service';
import { logger } from '../../src/utils/logger';
import { app, bearer, clearRateLimits, createPerson, createProject, createSecret, createWorld, newClient, Person, prisma, request } from '../helpers/world';

/** A single import can add 5,000 credentials. Everything else has to be able to work with that many. */
type World = Awaited<ReturnType<typeof createWorld>>;
type Method = 'get' | 'post' | 'patch' | 'delete';

let world: World;
let project: { id: string };

beforeAll(async () => {
  world = await createWorld();
});
afterEach(() => vi.restoreAllMocks());

const call = async (method: Method, path: string, body?: object, person: Person = world.owner) => {
  await clearRateLimits();
  return request(app)[method](path).set({ ...bearer(person.token), ...newClient() }).send(body);
};
/** For the recycle bin. */
const secretItems = (ids: string[]) => ids.map(id => ({ itemKind: 'SECRET', id }));
const vault = (path: string) => `/api/v1/vault/${project.id}${path}`;
const folders = (environment = 'dev') => vault(`/environments/${environment}/folders`);

/** Without values that could be decrypted. */
async function fill(name: string, count: number, columns: (index: number) => object = () => ({})) {
  project = await createProject(world.tenant.id, name);
  const secret = (index: number) => ({
    id: randomUUID(), tenantId: world.tenant.id, projectId: project.id, environment: 'dev', folderPath: `app/part${index % 3}`,
    name: `KEY_${String(index).padStart(4, '0')}`, encryptedData: 'x', encryptedDek: 'x', iv: 'x', authTag: 'x', ...columns(index),
  });
  await prisma.secret.createMany({ data: Array.from({ length: count }, (_, index) => secret(index)) });
}

const restore = async (itemKind: string) => {
  const entry = await prisma.recycleBinEntry.findFirstOrThrow({ where: { projectId: project.id, entityType: itemKind } });
  return call('post', `/api/v1/recycle-bin/${itemKind}/${entry.id}/restore`);
};
/** Where the credentials are that are not in the recycle bin. */
const places = async () => {
  const rows = await prisma.secret.findMany({ where: { projectId: project.id, isDeleted: false }, orderBy: { id: 'asc' } });
  return rows.map(({ environment, folderPath, name }) => `${environment}/${folderPath}/${name}`).sort();
};
const statuses = async (steps: Array<() => Promise<request.Response>>) => {
  const result: number[] = [];
  for (const step of steps) result.push((await step()).status);
  return result;
};

describe('thousands of credentials', () => {
  it('can be moved, deleted and restored together', { timeout: 60_000 }, async () => {
    await fill('undo', 5_000);
    const before = await places();
    expect(await statuses([
      () => call('get', folders()),
      () => call('patch', folders(), { path: 'app', newPath: 'web/old' }),
      () => call('patch', folders(), { path: 'web/old', newPath: 'app' }),
      () => call('delete', `${folders()}?path=app&mode=purge`),
      () => restore('VAULT_FOLDER'),
      () => call('delete', `${folders()}?path=app&mode=unlink`),
      () => restore('VAULT_FOLDER'),
      () => call('delete', vault('/environments/dev')),
      () => restore('VAULT_ENVIRONMENT'),
    ])).toEqual(Array(9).fill(200));
    expect(await places()).toEqual(before);

    const secretIds = (await prisma.secret.findMany({ where: { projectId: project.id }, select: { id: true } })).map(({ id }) => id);
    expect((await call('post', vault('/secrets/bulk-move'), { secretIds, folderPath: 'all' })).body).toMatchObject({ movedCount: 5_000, skipped: [] });
    const deleteAll = async () => expect((await call('post', vault('/secrets/bulk-delete'), { secretIds })).body.deletedCount).toBe(5_000);
    await deleteAll();
    const restored = await call('post', '/api/v1/recycle-bin/bulk-restore', { items: secretItems(secretIds) });
    expect(restored.body).toEqual({ success: true, restoredCount: 5_000, failed: [] });
    expect((await places()).filter(place => /^dev\/all\/KEY_\d{4}$/.test(place))).toHaveLength(5_000);

    await deleteAll();
    const purged = await call('post', '/api/v1/recycle-bin/bulk-purge', { items: secretItems(secretIds.slice(0, 2_000)) });
    expect(purged.body).toEqual({ success: true, purgedCount: 2_000, failed: [] });
    const emptied = await call('post', '/api/v1/recycle-bin/empty', { confirmText: 'EMPTY RECYCLE BIN' });
    expect(emptied.body.purgedSecrets).toBe(3_000);
    expect(await prisma.secret.count({ where: { projectId: project.id } })).toBe(0);

    // The audit log names each of them, and the chain is still whole
    for (const [action, times] of [['DELETE', 2], ['SECRET_RESTORE', 1], ['SECRET_PURGE', 1]] as const) {
      const entries = await prisma.auditLog.findMany({ where: { projectId: project.id, action }, select: { metadata: true } });
      const named = new Set(entries.map(({ metadata }) => (metadata as { secretId: string }).secretId));
      expect([action, entries.length]).toEqual([action, times * 5_000]);
      expect(named).toEqual(new Set(secretIds));
    }
    expect((await verifyAuditChain(world.tenant.id)).valid).toBe(true);
  });

  it('can also be more than a database statement has parameters', async () => {
    await fill('most', 3);
    await call('get', folders());
    const before = await places();
    // As if there had been 33,000 more, which are gone by now
    const others = Array.from({ length: 33_000 }, () => randomUUID());
    const enlarge = async () => {
      const entry = await prisma.recycleBinEntry.findFirstOrThrow({ where: { projectId: project.id } });
      const snapshot = entry.snapshot as { affectedSecrets?: object[] };
      const affectedSecrets = [...others.map(id => ({ id, folderPath: 'app' })), ...(snapshot.affectedSecrets ?? [])];
      const relatedSecretIds = entry.relatedSecretIds.length > 0 ? [...others, ...entry.relatedSecretIds] : [];
      await prisma.recycleBinEntry.update({ where: { id: entry.id }, data: { relatedSecretIds, snapshot: { ...snapshot, affectedSecrets } } });
    };
    for (const [path, itemKind] of [
      [`${folders()}?path=app&mode=unlink`, 'VAULT_FOLDER'],
      [`${folders()}?path=app&mode=purge`, 'VAULT_FOLDER'],
      [vault('/environments/dev'), 'VAULT_ENVIRONMENT'],
    ]) {
      expect((await call('delete', path)).status).toBe(200);
      expect(await places()).not.toEqual(before);
      await enlarge();
      expect((await restore(itemKind)).status).toBe(200);
      expect(await places()).toEqual(before);
    }

    expect((await call('delete', vault('/environments/dev'))).status).toBe(200);
    await enlarge();
    await prisma.recycleBinEntry.updateMany({ where: { projectId: project.id }, data: { deletedAt: new Date(0) } });
    await maintenanceService.runScheduledTrashPurge();
    expect(await prisma.secret.count({ where: { projectId: project.id } })).toBe(0);
    expect(await prisma.recycleBinEntry.count({ where: { projectId: project.id } })).toBe(0);
  });

  it('come as one complete list, but only a part of them is in the memory at a time', async () => {
    await fill('listed', 1_200, index => ({ folderPath: `f${index % 2}`, metadata: { owner: `team ${index}`, notes: 'x'.repeat(1_000) } }));
    await prisma.secret.updateMany({ where: { projectId: project.id, name: 'KEY_0007' }, data: { environment: 'prod' } });
    const { id: secretId } = await prisma.secret.findFirstOrThrow({ where: { projectId: project.id, name: 'KEY_0002' } });
    const share = { secretId, tenantId: world.tenant.id, projectId: project.id, sharedByUserId: world.owner.id };
    const [soon, before] = [new Date(Date.now() + 3_600_000), new Date(Date.now() - 1_000)];
    await prisma.credentialShare.create({ data: { ...share, sharedWithUserId: world.viewer.id, expiresAt: soon } });
    await prisma.credentialShare.create({ data: { ...share, sharedWithUserId: world.admin.id, expiresAt: before } });
    await prisma.credentialShare.create({ data: { ...share, sharedWithUserId: world.owner.id, expiresAt: soon, revokedAt: before } });
    const batches = vi.spyOn(database.secret, 'findMany');
    const list = await call('get', vault('/environments/dev/secrets'));
    const names = Array.from({ length: 1_200 }, (_, index) => index).filter(index => index !== 7);
    const inOrder = [0, 1].flatMap(folder => names.filter(index => index % 2 === folder));
    expect(list.body.data.map(({ metadata }: { metadata: { owner: string } }) => metadata.owner)).toEqual(inOrder.map(index => `team ${index}`));
    expect(list.body.data[0]).toMatchObject({ name: 'KEY_0000', environment: 'dev', sharedCount: 0, isShared: false });
    expect(list.body.data[1]).toMatchObject({ name: 'KEY_0002', sharedCount: 1, isShared: true });
    const inventory = await call('get', vault('/inventory?environment=dev'));
    expect(inventory.body.data.slice(0, 2).map((item: { activeSharesCount: number }) => item.activeSharesCount)).toEqual([0, 1]);
    expect(JSON.stringify(list.body)).not.toMatch(/encrypted|_count/);
    expect(batches.mock.calls.filter(([query]) => query?.select?.metadata).length).toBe(3);

    expect((await call('get', `${vault('/environments/dev/secrets')}?folderPath=f1`)).body.data).toHaveLength(599);
    expect((await call('get', vault('/environments/other/secrets'))).body).toEqual({ data: [] });
    const everywhere = await call('get', `/api/v1/${world.tenant.id}/secrets`);
    expect(everywhere.body.secrets.filter((row: { projectId: string }) => row.projectId === project.id)).toHaveLength(1_200);
  });

  it('never look complete when the list breaks off', async () => {
    await fill('broken', 1_200);
    const list = () => call('get', vault('/environments/dev/secrets'));
    vi.spyOn(database.secret, 'findMany').mockRejectedValueOnce(new Error('connection lost'));
    expect((await list()).status).toBe(500);
    const [first] = await prisma.secret.findMany({ where: { projectId: project.id, name: 'KEY_0000' } });
    vi.spyOn(database.secret, 'findMany').mockResolvedValueOnce([{ ...first, _count: { shares: 0 } }] as never)
      .mockRejectedValueOnce(new Error('connection lost'));
    const warnings = vi.spyOn(logger, 'warn');
    await expect(list()).rejects.toThrow(/aborted|hang up/);
    await vi.waitFor(() => expect(warnings).toHaveBeenCalledWith('[HTTP]', expect.objectContaining({ brokenOff: true })));
  });

  it('count for rotation without reading all of their metadata', async () => {
    const rotationDays = [5, '15', 90, 'soon', null, { nested: 1 }, undefined];
    await fill('rotation', rotationDays.length, index => ({ folderPath: '', metadata: { rotationDays: rotationDays[index] } }));
    await prisma.$executeRaw`UPDATE "Secret" SET "updatedAt" = now() - interval '10 days' WHERE "project_id" = ${project.id}`;
    const standard = systemSettingsService.getNumber('DEFAULT_ROTATION_DAYS');
    const inventory = await call('get', vault('/inventory'));
    const items = inventory.body.data as Array<Record<string, unknown>>;
    expect(items.map(item => item.rotationDays)).toEqual([5, 15, 90, standard, standard, standard, standard]);
    expect(items.slice(0, 3).map(item => item.rotationStatus)).toEqual(['OVERDUE', 'DUE_SOON', 'OK']);
    const analytics = await call('get', `/api/v1/organizations/${world.tenant.id}/analytics?projectId=${project.id}`);
    expect(JSON.stringify(analytics.body)).toMatch(/"rotationOverdueCount":1,"rotationDueSoonCount":1[,}]/);
    const digest = await maintenanceService.sendOrganizationSecurityDigest(world.tenant.id);
    expect(digest).toMatchObject({ overdueSecretsCount: 1, dueSoonSecretsCount: 1, overdueNames: [`dev/${String(items[0].name)}`] });
  });
});

describe('names that are taken by now', () => {
  const add = (name: string, folderPath: string) => createSecret(world.tenant.id, project.id, 'dev', name, 'x', folderPath);

  it('get an ending when a folder comes back', async () => {
    await fill('again', 0);
    for (const name of ['USED', 'FREE']) await add(name, 'app/db');
    await call('get', folders());
    expect((await call('delete', `${folders()}?path=app&mode=purge`)).status).toBe(200);
    await add('USED', 'app/db');
    expect((await restore('VAULT_FOLDER')).status).toBe(200);
    expect(await places()).toEqual(['dev/app/db/FREE', 'dev/app/db/USED', expect.stringMatching(/^dev\/app\/db\/USED_restored_/)]);
  });

  it('stay where they are when a deleted folder gets its content back', async () => {
    await fill('unlinked', 0);
    for (const [name, folder] of [['USED', 'app/db'], ['FREE', 'app/db'], ['OTHER', 'app']]) await add(name, folder);
    await call('get', folders());
    expect((await call('delete', `${folders()}?path=app&mode=unlink`)).status).toBe(200);
    expect(await places()).toEqual(['dev//FREE', 'dev//OTHER', 'dev//USED']);
    await add('USED', 'app/db');
    expect((await restore('VAULT_FOLDER')).status).toBe(200);
    expect(await places()).toEqual(['dev//USED', 'dev/app/OTHER', 'dev/app/db/FREE', 'dev/app/db/USED']);
  });

  it('stop the deletion of a folder whose content would be there twice', async () => {
    await fill('twice', 0);
    for (const [name, folder] of [['KEY', ''], ['KEY', 'app/a'], ['KEY', 'app/b'], ['OTHER', 'app'], ['TWIN', 'app/a'], ['TWIN', 'app/b']]) await add(name, folder);
    await call('get', folders());
    const before = await places();
    const refused = await call('delete', `${folders()}?path=app&mode=unlink`);
    expect(refused.status).toBe(409);
    expect(refused.body).toMatchObject({ code: 'NAME_CONFLICT', error: expect.stringMatching(/but "KEY", "TWIN" would be there twice\. Rename or move/) });
    expect(await places()).toEqual(before);
    expect(await prisma.recycleBinEntry.count({ where: { projectId: project.id } })).toBe(0);
  });

  it('are numbered when several with the same name come back together', async () => {
    await fill('numbered', 0);
    const ids: string[] = [];
    for (let time = 0; time < 4; time += 1) {
      ids.push((await add('SAME', 'app')).id);
      await secretService.softDeleteSecrets(world.tenant.id, project.id, ids.slice(-1), world.owner.id);
    }
    const restored = await call('post', '/api/v1/recycle-bin/bulk-restore', { items: secretItems(ids) });
    expect(restored.body).toMatchObject({ restoredCount: 4, failed: [] });
    const names = (await places()).map(place => place.replace(/_restored_[a-z0-9]+/, '_restored'));
    expect(names).toEqual(['dev/app/SAME', 'dev/app/SAME_restored', 'dev/app/SAME_restored_2', 'dev/app/SAME_restored_3']);
  });

  it('are skipped and reported when several credentials are moved', async () => {
    await fill('moved', 0);
    const selected: string[] = [];
    for (const [name, folder] of [['SAME', 'b'], ['USED', 'a'], ['SAME', 'a'], ['FREE', 'target']]) selected.push((await add(name, folder)).id);
    await add('USED', 'target');
    const moved = await call('post', vault('/secrets/bulk-move'), { secretIds: selected, folderPath: 'target' });
    expect(moved.body).toMatchObject({ movedCount: 1, skipped: ['USED', 'SAME'] });
    // Of two with the same name, the one from the first folder in the alphabet moves
    expect(await places()).toEqual(['dev/a/USED', 'dev/b/SAME', 'dev/target/FREE', 'dev/target/SAME', 'dev/target/USED']);
    const [entry] = await prisma.auditLog.findMany({ where: { projectId: project.id, action: 'BULK_MOVE' } });
    expect(entry.metadata).toMatchObject({ targetFolder: 'target', movedCount: 1, skippedCount: 2, skipped: ['USED', 'SAME'] });
  });
});

describe('several items of the recycle bin', () => {
  const deleted = async (projectId: string, name: string, folderPath = '') => {
    const { id } = await createSecret(world.tenant.id, projectId, 'dev', name, 'x', folderPath);
    await secretService.softDeleteSecrets(world.tenant.id, projectId, [id], world.owner.id);
    return id;
  };

  it('are only restored and purged where the person may do that', async () => {
    await fill('bin', 0);
    const other = await createProject(world.tenant.id, 'bin-other');
    const person = await createPerson(world.tenant.id, 'USER');
    await prisma.projectMember.create({ data: { projectId: project.id, userId: person.id, role: 'EDITOR' } });
    await prisma.projectMember.create({ data: { projectId: other.id, userId: person.id, role: 'VIEWER' } });
    const foreign = await createWorld();
    const [own, viewed, outside] = [await deleted(project.id, 'OWN'), await deleted(other.id, 'VIEWED'), await deleted(world.projectA.id, 'OUTSIDE')];
    const elsewhere = await createSecret(foreign.tenant.id, foreign.projectA.id, 'dev', 'ELSEWHERE', 'x');
    await secretService.softDeleteSecrets(foreign.tenant.id, foreign.projectA.id, [elsewhere.id], foreign.owner.id);
    const items = secretItems([own, viewed, outside, elsewhere.id, randomUUID()]);
    const reasons = (body: { failed: Array<{ id: string; error: string }> }) => items.map(({ id }) => body.failed.find(item => item.id === id)?.error);
    const isDeleted = async () => {
      const rows = await prisma.secret.findMany({ where: { id: { in: items.map(({ id }) => id) } }, select: { id: true, isDeleted: true } });
      return items.map(({ id }) => rows.find(row => row.id === id)?.isDeleted);
    };

    const purged = await call('post', '/api/v1/recycle-bin/bulk-purge', { items }, person);
    const mayNotPurge = 'Forbidden: Missing permission to permanently delete this credential';
    expect(purged.body.purgedCount).toBe(0);
    expect(reasons(purged.body)).toEqual([mayNotPurge, mayNotPurge, mayNotPurge, 'Deleted item not found', 'Deleted item not found']);
    expect(await isDeleted()).toEqual([true, true, true, true, undefined]);

    const restored = await call('post', '/api/v1/recycle-bin/bulk-restore', { items }, person);
    const mayNotRestore = 'Forbidden: Missing permission to restore this credential';
    expect(restored.body.restoredCount).toBe(1);
    expect(reasons(restored.body)).toEqual([undefined, mayNotRestore, mayNotRestore, 'Deleted item not found', 'Deleted item not found']);
    expect(await isDeleted()).toEqual([false, true, true, true, undefined]);
  });

  it('never fail with the details of an error on the server', async () => {
    await fill('bin-error', 0);
    const items = secretItems([await deleted(project.id, 'FAILS')]);
    const error = Object.assign(new Error('Invalid `prisma.$executeRaw()` invocation in /app/dist/services'), { code: 'P2010' });
    vi.spyOn(secretService, 'restoreDeletedSecrets').mockRejectedValue(error);
    const restored = await call('post', '/api/v1/recycle-bin/bulk-restore', { items });
    expect(restored.body).toEqual({ success: false, restoredCount: 0, failed: [{ ...items[0], error: 'Could not restore this item' }] });
  });

  it('are not accepted in unlimited numbers', async () => {
    const attempts = [
      secretItems(Array.from({ length: 5_001 }, () => randomUUID())),
      Array.from({ length: 101 }, () => ({ itemKind: 'VAULT_FOLDER', id: randomUUID() })),
      [], [{ itemKind: 'SECRET', id: 'no-id' }],
    ];
    for (const action of ['bulk-restore', 'bulk-purge']) {
      for (const items of attempts) expect((await call('post', `/api/v1/recycle-bin/${action}`, { items })).status).toBe(400);
    }
  });

  it('bring their folder and environment back if these are gone by now', async () => {
    await fill('bin-places', 0);
    const [first, second] = [await deleted(project.id, 'FIRST', 'app/db/main'), await deleted(project.id, 'SECOND', 'app/web')];
    await call('get', folders());
    await prisma.vaultFolder.deleteMany({ where: { projectId: project.id } });
    await prisma.vaultEnvironment.deleteMany({ where: { projectId: project.id, slug: 'dev' } });
    expect((await call('post', vault(`/secrets/${first}/restore`))).body.secret).toMatchObject({
      id: first, name: 'FIRST', originalName: 'FIRST', environment: 'dev', folderPath: 'app/db/main', renamedDueToConflict: false,
    });
    await createSecret(world.tenant.id, project.id, 'dev', 'SECOND', 'x', 'app/web');
    const again = await call('post', `/api/v1/recycle-bin/SECRET/${second}/restore`);
    expect(again.body.restored).toMatchObject({ originalName: 'SECOND', name: expect.stringMatching(/^SECOND_restored_/), renamedDueToConflict: true });
    const rows = await prisma.vaultFolder.findMany({ where: { projectId: project.id }, orderBy: { path: 'asc' }, include: { vaultEnv: true } });
    expect(rows.map(row => [row.envSlug, row.path, row.vaultEnv?.slug])).toEqual(['app', 'app/db', 'app/db/main', 'app/web'].map(path => ['dev', path, 'dev']));
    expect((await call('post', vault(`/secrets/${first}/restore`))).status).toBe(404);
  });
});

it('a renamed folder takes its subfolders and shares with it', async () => {
  await fill('shared', 6);
  await call('get', folders());
  const share = { tenantId: world.tenant.id, projectId: project.id, environment: 'dev', sharedByUserId: world.owner.id, expiresAt: new Date(Date.now() + 3_600_000) };
  for (const folderPath of ['app', 'app/part1']) await prisma.folderShare.create({ data: { ...share, folderPath, sharedWithUserId: world.viewer.id } });
  expect((await call('patch', folders(), { path: 'app', newPath: 'web/new' })).status).toBe(200);
  const paths = async (table: 'vaultFolder' | 'folderShare', column: 'path' | 'folderPath') =>
    ((await (prisma[table] as typeof prisma.vaultFolder).findMany({ where: { projectId: project.id } })) as Array<Record<string, unknown>>).map(row => row[column]).sort();
  expect(await paths('vaultFolder', 'path')).toEqual(['web', 'web/new', 'web/new/part0', 'web/new/part1', 'web/new/part2']);
  expect(await paths('folderShare', 'folderPath')).toEqual(['web/new', 'web/new/part1']);
});
