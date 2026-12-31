import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';

const DAYS = 30;

export interface TransferMetrics {
  days: number;
  exports: { files: number; credentials: number; readableFiles: number };
  imports: { files: number; credentials: number };
  refused: number;
}

/**
 * What left and entered the vault as files, from the audit trail. Counted by credential, because an
 * export of the whole organization also belongs to the figures of every project in it.
 *
 * @param projectIds null stands for the whole organization
 */
export async function summarizeTransfers(tenantId: string, projectIds: string[] | null): Promise<TransferMetrics> {
  const since = new Date(Date.now() - DAYS * 24 * 3600 * 1000);
  const [groups, refused] = await Promise.all([
    prisma.$queryRaw<Array<{ via: string; credentials: number; files: number; readableFiles: number }>>`
      SELECT
        "metadata"->>'via' AS "via",
        COUNT(*)::int AS "credentials",
        COUNT(DISTINCT "metadata"->>'transferId')::int AS "files",
        COUNT(DISTINCT "metadata"->>'transferId') FILTER (WHERE "metadata"->>'format' <> 'encrypted')::int AS "readableFiles"
      FROM "AuditLog"
      WHERE "tenant_id" = ${tenantId}
        AND "action" IN ('ACCESS_VALUE', 'CREATE', 'UPDATE')
        AND "createdAt" >= ${since}
        AND "metadata"->>'transferId' IS NOT NULL
        ${projectIds ? Prisma.sql`AND "project_id" = ANY(${projectIds}::text[])` : Prisma.empty}
      GROUP BY 1`,
    prisma.auditLog.count({
      where: {
        tenantId,
        action: { in: ['CREDENTIAL_EXPORT_DENIED', 'CREDENTIAL_IMPORT_DENIED'] },
        createdAt: { gte: since },
        ...(projectIds ? { projectId: { in: projectIds } } : {}),
      },
    }),
  ]);

  const figuresOf = (via: string) => groups.find(group => group.via === via) ?? { credentials: 0, files: 0, readableFiles: 0 };
  const exported = figuresOf('EXPORT');
  const imported = figuresOf('IMPORT');
  return {
    days: DAYS,
    exports: { files: exported.files, credentials: exported.credentials, readableFiles: exported.readableFiles },
    imports: { files: imported.files, credentials: imported.credentials },
    refused,
  };
}
