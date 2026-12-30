import { beforeAll, describe, expect, it } from 'vitest';
import { app, bearer, createProject, createSecret, createWorld, newClient, Person, prisma, request } from '../helpers/world';

/**
 * Folder names may contain "_", which in SQL patterns stands for any character. The subfolders of
 * "web-app" therefore look like those of "web_app", unless the pattern is escaped.
 */
describe('a folder never includes the subfolders of a folder with a similar name', () => {
  let world: Awaited<ReturnType<typeof createWorld>>;
  let project: { id: string };
  let own: { id: string };
  let similar: { id: string };

  const as = (person: Person) => ({ ...bearer(person.token), ...newClient() });
  const folders = () => `/api/v1/vault/${project.id}/environments/dev/folders`;
  const placeOf = (id: string) =>
    prisma.secret.findUniqueOrThrow({ where: { id }, select: { folderPath: true, isDeleted: true } });

  beforeAll(async () => {
    world = await createWorld();
  });

  async function fill(name: string) {
    project = await createProject(world.tenant.id, name);
    own = await createSecret(world.tenant.id, project.id, 'dev', 'OWN_KEY', 'own-value');
    similar = await createSecret(world.tenant.id, project.id, 'dev', 'SIMILAR_KEY', 'similar-value');
    await prisma.secret.update({ where: { id: own.id }, data: { folderPath: 'web_app/db' } });
    await prisma.secret.update({ where: { id: similar.id }, data: { folderPath: 'web-app/db' } });
    await request(app).get(folders()).set(as(world.owner)).expect(200);
  }

  it('when it is shared', async () => {
    await fill('shared');
    const shared = await request(app)
      .post(`/api/v1/vault/${project.id}/folders/shares`)
      .set(as(world.owner))
      .send({
        environment: 'dev',
        folderPath: 'web_app',
        email: world.viewer.email,
        permission: 'WRITE',
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      });
    expect(shared.status).toBe(201);

    const received = await request(app).get('/api/v1/shares/folders/received').set(as(world.viewer)).expect(200);
    const [share] = received.body.data ?? received.body.shares;
    expect(share.credentials.map((credential: { name: string }) => credential.name)).toEqual(['OWN_KEY']);

    const valueOf = (secretId: string) => `/api/v1/shares/folders/received/${share.folderShareId}/secrets/${secretId}/value`;
    expect((await request(app).get(valueOf(own.id)).set(as(world.viewer))).body.value).toBe('own-value');
    const refused = await request(app).get(valueOf(similar.id)).set(as(world.viewer));
    expect(refused.status).toBe(404);
    expect(JSON.stringify(refused.body)).not.toContain('similar-value');
    expect((await request(app).put(valueOf(similar.id)).set(as(world.viewer)).send({ value: 'x' })).status).toBe(404);
  });

  it('when a program loads it', async () => {
    await fill('loaded');
    const bundle = await request(app)
      .post(`/api/v1/projects/${project.id}/environments/dev/runtime-bundle`)
      .set(as(world.owner))
      .send({ folderPath: 'web_app' });
    expect(bundle.status).toBe(200);
    expect(JSON.stringify(bundle.body)).toContain('own-value');
    expect(JSON.stringify(bundle.body)).not.toContain('similar-value');
  });

  it('when it is renamed', async () => {
    await fill('renamed');
    const renamed = await request(app).patch(folders()).set(as(world.owner)).send({ path: 'web_app', newPath: 'moved' });
    expect(renamed.status).toBe(200);
    expect((await placeOf(own.id)).folderPath).toBe('moved/db');
    expect((await placeOf(similar.id)).folderPath).toBe('web-app/db');
  });

  it('when it is deleted', async () => {
    await fill('deleted');
    await prisma.folderShare.create({
      data: {
        tenantId: world.tenant.id,
        projectId: project.id,
        environment: 'dev',
        folderPath: 'web-app/db',
        sharedWithUserId: world.viewer.id,
        sharedByUserId: world.owner.id,
        expiresAt: new Date(Date.now() + 3_600_000),
      },
    });
    const details = await request(app).get(`${folders()}/details?path=web_app`).set(as(world.owner)).expect(200);
    expect(details.body.folder).toMatchObject({ totalSecretCount: 1, subfolderCount: 1 });

    const deleted = await request(app).delete(`${folders()}?path=web_app&mode=purge`).set(as(world.owner));
    expect(deleted.status).toBe(200);
    expect((await placeOf(own.id)).isDeleted).toBe(true);
    expect(await placeOf(similar.id)).toEqual({ folderPath: 'web-app/db', isDeleted: false });
    expect(await prisma.folderShare.count({ where: { projectId: project.id } })).toBe(1);
    const left = await prisma.vaultFolder.findMany({ where: { projectId: project.id }, select: { path: true }, orderBy: { path: 'asc' } });
    expect(left.map(folder => folder.path)).toEqual(['web-app', 'web-app/db']);
  });
});
