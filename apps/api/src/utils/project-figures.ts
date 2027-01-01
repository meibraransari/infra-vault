/**
 * How much is in each project, as far as somebody can see it. People who are limited to some
 * environments get figures about these only: the size of the others is none of their business.
 */

import prisma from '../lib/prisma';
import { isEnvironmentAllowed, ProjectReach } from './project-access';

export interface ProjectFigures {
  secrets: number;
  environments: number;
  folders: number;
  /** Shares that were not revoked. */
  credentialShares: number;
  folderShares: number;
  scopeShares: number;
  externalLinks: number;
}

type Group = { projectId: string | null; environment: string | null; count: number };

/** Of a project that is empty, or was created a moment ago. */
export const NO_FIGURES: ProjectFigures = {
  secrets: 0,
  environments: 0,
  folders: 0,
  credentialShares: 0,
  folderShares: 0,
  scopeShares: 0,
  externalLinks: 0,
};

async function countGroups(ids: string[]): Promise<Record<keyof ProjectFigures, Group[]>> {
  const projectId = { in: ids };
  const isActive = { projectId, revokedAt: null };
  const [secrets, environments, folders, credentialShares, folderShares, scopeShares, externalLinks] = await Promise.all([
    prisma.secret.groupBy({ by: ['projectId', 'environment'], where: { projectId, isDeleted: false }, _count: { id: true } }),
    prisma.vaultEnvironment.findMany({ where: { projectId }, select: { projectId: true, slug: true } }),
    prisma.vaultFolder.groupBy({ by: ['projectId', 'envSlug'], where: { projectId }, _count: { id: true } }),
    prisma.$queryRaw<Group[]>`
      SELECT "share"."project_id" AS "projectId", "secret"."environment", count(*)::int AS "count"
      FROM "CredentialShare" AS "share" JOIN "Secret" AS "secret" ON "secret"."id" = "share"."secret_id"
      WHERE "share"."project_id" = ANY(${ids}::text[]) AND "share"."revokedAt" IS NULL GROUP BY 1, 2`,
    prisma.folderShare.groupBy({ by: ['projectId', 'environment'], where: isActive, _count: { id: true } }),
    prisma.scopeShare.groupBy({ by: ['projectId', 'environment'], where: isActive, _count: { id: true } }),
    prisma.$queryRaw<Group[]>`
      SELECT "link"."project_id" AS "projectId", "secret"."environment", count(*)::int AS "count"
      FROM "ExternalShareLink" AS "link" JOIN "Secret" AS "secret" ON "secret"."id" = "link"."secret_id"
      WHERE "link"."project_id" = ANY(${ids}::text[]) AND "link"."revokedAt" IS NULL GROUP BY 1, 2`,
  ]);
  const toGroup = (row: { projectId: string | null; environment: string | null; _count: { id: number } }): Group => ({
    projectId: row.projectId,
    environment: row.environment,
    count: row._count.id,
  });
  return {
    secrets: secrets.map(toGroup),
    environments: environments.map(({ projectId: id, slug }) => ({ projectId: id, environment: slug, count: 1 })),
    folders: folders.map(({ envSlug, ...row }) => toGroup({ ...row, environment: envSlug })),
    credentialShares,
    folderShares: folderShares.map(toGroup),
    scopeShares: scopeShares.map(toGroup),
    externalLinks,
  };
}

/** The figures of every project in the reach. */
export async function countProjectContents(reach: ProjectReach[]): Promise<Map<string, ProjectFigures>> {
  const figures = new Map(reach.map(({ projectId }): [string, ProjectFigures] => [projectId, { ...NO_FIGURES }]));
  if (reach.length === 0) return figures;

  const limits = new Map(reach.map(({ projectId, environments }) => [projectId, environments]));
  const groups = await countGroups([...figures.keys()]);
  for (const kind of Object.keys(NO_FIGURES) as Array<keyof ProjectFigures>) {
    for (const { projectId, environment, count } of groups[kind]) {
      const project = projectId === null ? undefined : figures.get(projectId);
      // Something without an environment is about the whole project
      if (project && isEnvironmentAllowed(limits.get(projectId as string), environment ?? '')) project[kind] += count;
    }
  }
  return figures;
}
