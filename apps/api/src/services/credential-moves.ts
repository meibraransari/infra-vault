/**
 * Changes to all credentials of a folder or an environment. An import can add thousands of them, so
 * the number of statements is always the same: one for each would take longer than a transaction may.
 */

import { Prisma } from '@prisma/client';

type Transaction = Prisma.TransactionClient;
type Project = { tenantId: string; projectId: string };
type Environment = Project & { environment: string };

/** By default, a transaction would end after 5 seconds. */
export const LONG_TRANSACTION = { maxWait: 10_000, timeout: 30_000 };

export const LOCATION_COLUMNS = { id: true, environment: true, folderPath: true, name: true } as const;
export type Located = Prisma.SecretGetPayload<{ select: typeof LOCATION_COLUMNS }>;

/** Without the ending that a credential gets in the recycle bin. */
export const originalName = (name: string): string => name.replace(/__deleted_\d+$/, '');

const placeKey = ({ environment, folderPath, name }: Omit<Located, 'id'>): string => [environment, folderPath, name].join('\n');

/** The IDs are a single parameter: PostgreSQL does not accept more than 32,767. */
const findByIds = (tx: Transaction, { tenantId, projectId }: Project, ids: string[], { isDeleted }: { isDeleted: boolean }) =>
  tx.$queryRaw<Array<Located & { credentialType: string; version: number }>>`
    SELECT "id", "environment", "folder_path" AS "folderPath", "name", "credential_type" AS "credentialType", "version"
    FROM "Secret"
    WHERE "id" = ANY(${ids}::text[]) AND "tenant_id" = ${tenantId} AND "project_id" = ${projectId} AND "isDeleted" = ${isDeleted}
    ORDER BY "environment", "folder_path", "name"`;

/**
 * Puts credentials at new places, deleted ones as well. If a place is taken, the credential gets the
 * `ending`, or without one is `left` where it is.
 */
export async function relocate<T extends Located>(
  tx: Transaction,
  { tenantId, projectId }: Project,
  credentials: T[],
  ending = '',
): Promise<{ moved: T[]; left: T[] }> {
  const existing = await tx.secret.findMany({
    where: { tenantId, projectId, isDeleted: false, environment: { in: [...new Set(credentials.map(row => row.environment))] } },
    select: { environment: true, folderPath: true, name: true },
  });
  const taken = new Set(existing.map(placeKey));
  const renamed = new Map<string, number>();
  const moved: T[] = [];
  const left: T[] = [];
  for (const credential of credentials) {
    const place = placeKey(credential);
    if (!taken.has(place)) {
      taken.add(place);
      moved.push(credential);
    } else if (!ending) left.push(credential);
    else {
      // Several deleted ones can have had the same place, one after the other
      const count = (renamed.get(place) ?? 0) + 1;
      renamed.set(place, count);
      const placed = { ...credential, name: `${credential.name}${ending}${count > 1 ? `_${count}` : ''}` };
      taken.add(placeKey(placed));
      moved.push(placed);
    }
  }

  // Only by ID: right after an import, the database would underestimate every other condition
  await tx.$executeRaw`
    UPDATE "Secret" SET "environment" = "new"."environment", "folder_path" = "new"."folder", "name" = "new"."name",
      "isDeleted" = false, "deletedAt" = NULL, "deleted_by_id" = NULL, "updatedAt" = ${new Date()}
    FROM unnest(
      ${moved.map(row => row.id)}::text[], ${moved.map(row => row.environment)}::text[],
      ${moved.map(row => row.folderPath)}::text[], ${moved.map(row => row.name)}::text[]
    ) AS "new"("id", "environment", "folder", "name")
    WHERE "Secret"."id" = "new"."id"`;
  return { moved, left };
}

/** Puts credentials back into the folders that they were in, except where the name is taken by now. */
export async function returnToFolders(
  tx: Transaction,
  { tenantId, projectId, environment }: Environment,
  former: Array<{ id: string; folderPath: string }>,
): Promise<void> {
  const folderOf = new Map(former.map(({ id, folderPath }) => [id, folderPath]));
  const credentials = await findByIds(tx, { tenantId, projectId }, [...folderOf.keys()], { isDeleted: false });
  const moving = credentials
    .filter(row => row.environment === environment)
    .map(row => ({ ...row, folderPath: folderOf.get(row.id) ?? row.folderPath }));
  await relocate(tx, { tenantId, projectId }, moving);
}

/** Their names get an ending, so that new credentials can have the same ones. Returns how many it were. */
export function moveToRecycleBin(
  tx: Transaction,
  { tenantId, projectId }: Project,
  secretIds: string[],
  actorId: string | undefined,
  now: Date,
): Promise<number> {
  return tx.$executeRaw`
    UPDATE "Secret" SET "isDeleted" = true, "deletedAt" = ${now}, "deleted_by_id" = ${actorId ?? null}, "updatedAt" = ${now},
      "name" = "name" || ${`__deleted_${now.getTime()}`}::text
    WHERE "id" = ANY(${secretIds}::text[]) AND "tenant_id" = ${tenantId} AND "project_id" = ${projectId} AND NOT "isDeleted"`;
}

/** Deletes credentials for good, with their versions and shares. */
export const purgeFromRecycleBin = (tx: Transaction, tenantId: string, secretIds: string[]): Promise<number> =>
  tx.$executeRaw`
    DELETE FROM "Secret" WHERE "id" = ANY(${secretIds}::text[]) AND "tenant_id" = ${tenantId} AND "isDeleted"`;

/** Back to where they were, or into another environment. Names that are taken by now get an ending. */
export async function restoreFromRecycleBin(
  tx: Transaction,
  { tenantId, projectId, environment }: Project & { environment?: string },
  secretIds: string[],
) {
  const deleted = await findByIds(tx, { tenantId, projectId }, secretIds, { isDeleted: true });
  const former = deleted.map(row => {
    const name = originalName(row.name);
    return { ...row, environment: environment ?? row.environment, name, originalName: name };
  });
  const { moved } = await relocate(tx, { tenantId, projectId }, former, `_restored_${Date.now().toString(36)}`);
  return moved.map(row => ({ ...row, renamedDueToConflict: row.name !== row.originalName }));
}

/** Gives a new path to everything in a folder: subfolders, credentials and shares. */
export async function moveFolderContent(
  tx: Transaction,
  { tenantId, projectId, environment }: Environment,
  from: string,
  to: string,
): Promise<void> {
  const now = new Date();
  const newPath = (path: Prisma.Sql) => Prisma.sql`${to}::text || substr(${path}, length(${from}::text) + 1)`;
  const isInside = (path: Prisma.Sql) => Prisma.sql`(${path} = ${from} OR starts_with(${path}, ${`${from}/`}))`;
  const folderPath = Prisma.sql`"folder_path"`;
  const path = Prisma.sql`"path"`;

  await tx.$executeRaw`
    UPDATE "vault_folder" SET "path" = ${newPath(path)}, "updated_at" = ${now}
    WHERE "tenant_id" = ${tenantId} AND "project_id" = ${projectId} AND "env_slug" = ${environment} AND ${isInside(path)}`;
  await tx.$executeRaw`
    UPDATE "Secret" SET "folder_path" = ${newPath(folderPath)}, "updatedAt" = ${now}
    WHERE "tenant_id" = ${tenantId} AND "project_id" = ${projectId} AND "environment" = ${environment}
      AND NOT "isDeleted" AND ${isInside(folderPath)}`;
  await tx.$executeRaw`
    UPDATE "FolderShare" SET "folder_path" = ${newPath(folderPath)}, "updatedAt" = ${now}
    WHERE "tenant_id" = ${tenantId} AND "project_id" = ${projectId} AND "environment" = ${environment}
      AND ${isInside(folderPath)}`;
}
