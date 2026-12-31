/**
 * Takes credentials out of the vault as a file.
 *
 * A file can be copied and outlives every later change of rights. Therefore:
 * 1. It needs the right to export and project access without an end date. Shares and temporary
 *    access never include it (see utils/project-access).
 * 2. Files are encrypted with a passphrase. Readable ones only exist if a platform administrator
 *    allows them, and need a reason.
 * 3. The audit trail names every exported credential before the file leaves. If that cannot be
 *    recorded, there is no file.
 */

import { randomUUID } from 'crypto';
import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { AuthContext } from '../middlewares/auth';
import { ExportRequest, ExportScope } from '../schemas/transfer-schema';
import {
  FILE_EXTENSIONS,
  FileCredential,
  MAX_CREDENTIALS_PER_FILE,
  MAX_DOCUMENT_BYTES,
  sealDocument,
  TRANSFER_FORMATS,
  TransferError,
  TransferFormat,
  writeCsv,
  writeEnv,
  writeJson,
} from '../utils/credential-file';
import { inFolderTree } from '../utils/folder-path';
import { assertExportAccess, assertProjectAccess, isEnvironmentAllowed, listExportableProjectIds, listVisibleProjects } from '../utils/project-access';
import { flattenCredentialToEnvVars } from '../utils/runtime-bundle';
import { logAuditEvents, safeLogAuditEvent } from './audit.service';
import { secretService, withMainValue } from './secret-service';
import { systemSettingsService } from './system-settings.service';

type Project = { id: string; name: string; slug: string };

// ─── What a scope covers ────────────────────────────────────────────────────

function scopeFilter(scope: ExportScope): Prisma.SecretWhereInput {
  switch (scope.kind) {
    case 'CREDENTIALS':
      return { id: { in: scope.secretIds } };
    case 'FOLDER': {
      const { environment, folderPath } = scope;
      if (!scope.includeSubfolders) return { environment, folderPath };
      return { environment, ...(folderPath ? inFolderTree(folderPath) : {}) };
    }
    case 'ENVIRONMENT':
      return { environment: scope.environment };
    case 'PROJECT':
    case 'ORGANIZATION':
      return {};
  }
}

/** Refuses a scope the user may not export. An organization shrinks to the projects they may. */
async function openScope(authCtx: AuthContext, scope: ExportScope) {
  const tenantId = authCtx.tenantId;
  if (!tenantId) throw new TransferError('Forbidden: No organization context', 'EXPORT_NOT_ALLOWED', 403);

  let projectIds: string[];
  let envAllowFilter: Prisma.SecretWhereInput = {};
  if (scope.kind === 'ORGANIZATION') {
    projectIds = await listExportableProjectIds(authCtx);
    if (projectIds.length === 0) {
      throw new TransferError('There is no project whose credentials you may export', 'EXPORT_NOT_ALLOWED', 403);
    }
    const members = await prisma.projectMember.findMany({
      where: { userId: authCtx.actorId, projectId: { in: projectIds } },
      select: { projectId: true, allowedEnvironments: true },
    });
    const restricted = members.filter(m => m.allowedEnvironments && m.allowedEnvironments.length > 0);
    if (restricted.length > 0) {
      const byProj = new Map(restricted.map(m => [m.projectId, m.allowedEnvironments.map(e => e.toLowerCase())]));
      envAllowFilter = {
        OR: projectIds.map(pid => {
          const envs = byProj.get(pid);
          return envs ? { projectId: pid, environment: { in: envs } } : { projectId: pid };
        }),
      };
    }
  } else {
    const access = await assertExportAccess(authCtx, scope.projectId);
    if (!access.allowed) throw new TransferError(access.error, access.code || 'EXPORT_NOT_ALLOWED', access.status);
    if ((scope.kind === 'ENVIRONMENT' || scope.kind === 'FOLDER') && !isEnvironmentAllowed(access.allowedEnvironments, scope.environment)) {
      throw new TransferError(
        `Your project access is restricted to environment(s): ${(access.allowedEnvironments || []).join(', ')}`,
        'ENV_SCOPE_DENIED',
        403,
      );
    }
    if (access.allowedEnvironments && access.allowedEnvironments.length > 0) {
      envAllowFilter = { environment: { in: access.allowedEnvironments } };
    }
    projectIds = [scope.projectId];
  }

  const visible = await prisma.project.findMany({
    where: { tenantId, id: { in: (await listVisibleProjects(authCtx)).ids } },
    orderBy: { name: 'asc' },
    select: { id: true, name: true, slug: true },
  });
  return {
    tenantId,
    projects: visible.filter(project => projectIds.includes(project.id)),
    /** Projects the user sees but may not export. */
    leftOut: scope.kind === 'ORGANIZATION' ? visible.filter(project => !projectIds.includes(project.id)) : [],
    labels: labelProjects(visible),
    where: { ...scopeFilter(scope), ...envAllowFilter, tenantId, projectId: { in: projectIds }, isDeleted: false },
  };
}

/** The name is easier to read, but an import has to find the project again. */
function labelProjects(projects: Project[]): Map<string, string> {
  const uses = new Map<string, number>();
  for (const { id, slug, name } of projects) {
    // The import looks for ids and slugs as well
    for (const label of new Set([id, slug, name.toLowerCase()])) uses.set(label, (uses.get(label) ?? 0) + 1);
  }
  // In a CSV file, a first cell with "#" at the beginning marks a comment
  const isUsable = (label: string) => uses.get(label.toLowerCase()) === 1 && !label.startsWith('#');
  return new Map(projects.map(({ id, name, slug }) => [id, [name, slug].find(isUsable) ?? id]));
}

const missingCredentials = () =>
  new TransferError('Some of the selected credentials no longer exist. Reload the page and select them again.', 'NOT_FOUND', 404);

// ─── Formats ────────────────────────────────────────────────────────────────

type ExportMode = 'ENCRYPTED_ONLY' | 'ALLOW_PLAINTEXT' | 'DISABLED';

/** Why a format cannot be used, or null. */
function findFormatProblem(format: TransferFormat): TransferError | null {
  const mode = systemSettingsService.get('CREDENTIAL_EXPORT_MODE') as ExportMode;
  if (mode === 'DISABLED') {
    return new TransferError('Exporting credentials is switched off for this installation', 'EXPORT_DISABLED', 403);
  }
  if (format !== 'encrypted' && mode !== 'ALLOW_PLAINTEXT') {
    return new TransferError(
      'Only encrypted files are allowed. A platform administrator can change this in the settings',
      'EXPORT_ENCRYPTED_ONLY',
      403,
    );
  }
  return null;
}

const ENV_NEEDS_ONE_PLACE = 'A .env file holds one environment of one project';

export async function previewExport(authCtx: AuthContext, scope: ExportScope) {
  const { projects, leftOut, where } = await openScope(authCtx, scope);
  const groups = await prisma.secret.groupBy({
    by: ['projectId', 'environment', 'credentialType'],
    where,
    _count: { id: true },
  });

  const total = groups.reduce((sum, group) => sum + group._count.id, 0);
  if (scope.kind === 'CREDENTIALS' && total < scope.secretIds.length) throw missingCredentials();
  const countBy = (key: 'projectId' | 'environment' | 'credentialType') => {
    const counts = new Map<string, number>();
    for (const group of groups) counts.set(group[key] || '', (counts.get(group[key] || '') ?? 0) + group._count.id);
    return counts;
  };
  const byProject = countBy('projectId');
  const byEnvironment = countBy('environment');

  return {
    total,
    limit: MAX_CREDENTIALS_PER_FILE,
    projects: projects.map(({ id, name }) => ({ id, name, count: byProject.get(id) ?? 0 })),
    environments: [...byEnvironment].map(([name, count]) => ({ name, count })),
    types: [...countBy('credentialType')].map(([type, count]) => ({ type, count })),
    leftOut: leftOut.map(({ name }) => name),
    formats: TRANSFER_FORMATS.map(format => {
      const isSpread = format === 'env' && (byProject.size > 1 || byEnvironment.size > 1);
      const problem = findFormatProblem(format)?.message ?? (isSpread ? ENV_NEEDS_ONE_PLACE : null);
      return { format, allowed: !problem, reason: problem };
    }),
  };
}

// ─── The file ───────────────────────────────────────────────────────────────

type OpenCredential = FileCredential & {
  id: string;
  projectId: string;
  name: string;
  environment: string;
  folder: string;
  type: string;
};

async function openCredentials(
  tenantId: string,
  secretIds: string[],
  labels: Map<string, string>,
): Promise<OpenCredential[]> {
  const credentials: OpenCredential[] = [];
  let size = 0;
  for await (const { id, row, secret } of secretService.openMany(tenantId, secretIds)) {
    const project = labels.get(row.projectId as string);
    if (!secret) {
      const place = [project, row.environment, row.folderPath].filter(Boolean).join(' / ');
      throw new TransferError(
        `"${row.name}" in ${place} cannot be decrypted, so nothing was exported.`,
        'EXPORT_NOT_POSSIBLE',
      );
    }
    const metadata = (row.metadata ?? {}) as Record<string, unknown>;
    const credential = {
      project,
      environment: row.environment,
      folder: row.folderPath,
      name: row.name,
      type: row.credentialType,
      ...(row.description ? { description: row.description } : {}),
      ...(Object.keys(metadata).length > 0 ? { metadata } : {}),
      ...(secret.value ? { value: secret.value } : {}),
      ...(secret.payload ? { fields: secret.payload } : {}),
    };
    // As long as writeJson() makes it: the spaces in front of nested details can be most of the file
    size += JSON.stringify([[credential]], null, 2).length;
    if (size > MAX_DOCUMENT_BYTES) throw tooLarge();
    credentials.push({ id, projectId: row.projectId as string, ...credential });
  }
  return credentials;
}

const tooLarge = () =>
  new TransferError(
    `One file holds up to ${MAX_CREDENTIALS_PER_FILE} credentials and ${MAX_DOCUMENT_BYTES / 1024 / 1024} MB. Export a smaller part, for example one project at a time.`,
    'EXPORT_TOO_LARGE',
  );

/** What the audit log needs to know about a credential in the file. */
type ExportedCredential = Pick<OpenCredential, 'id' | 'projectId' | 'name' | 'environment' | 'folder' | 'type'>;

/**
 * The same variables that programs get from the runtime bundle, references already replaced.
 * `referenced` are the credentials behind these references that were not chosen themselves.
 */
async function writeEnvFile(
  tenantId: string,
  credentials: OpenCredential[],
): Promise<{ document: string; referenced: ExportedCredential[] }> {
  const [{ projectId, environment, project }] = credentials;
  if (credentials.some(other => other.projectId !== projectId || other.environment !== environment)) {
    throw new TransferError(ENV_NEEDS_ONE_PLACE, 'EXPORT_NOT_POSSIBLE');
  }

  const variables: Record<string, string> = Object.create(null);
  let size = 0;
  const sources = new Map<string, OpenCredential>();
  const chosen = new Set(credentials.map(({ id }) => id));
  const referenced = new Map<string, ExportedCredential>();
  for (const credential of credentials) {
    const { value: raw, payload } = withMainValue({ value: credential.value ?? '', payload: credential.fields ?? null });
    const { value, used } = payload
      ? { value: raw, used: [] }
      : await secretService.resolveReferences(tenantId, projectId, environment, raw);
    for (const { id, name, folderPath, credentialType } of used) {
      if (!chosen.has(id)) referenced.set(id, { id, projectId, name, environment, folder: folderPath, type: credentialType });
    }
    const own: Record<string, string> = {};
    flattenCredentialToEnvVars({ name: credential.name, credentialType: credential.type, value, payload }, own);
    for (const [name, text] of Object.entries(own)) {
      const other = sources.get(name);
      if (other) {
        const placeOf = ({ folder, name: ownName }: OpenCredential) => `"${folder ? `${folder}/` : ''}${ownName}"`;
        throw new TransferError(
          `${placeOf(other)} and ${placeOf(credential)} would become the same variable ${name}. Export one folder at a time.`,
          'EXPORT_NOT_POSSIBLE',
        );
      }
      sources.set(name, credential);
      variables[name] = text;
      // References can make a few short credentials very long
      size += name.length + text.length;
      if (size > MAX_DOCUMENT_BYTES) throw tooLarge();
    }
  }
  return {
    document: writeEnv(variables, `${project} / ${environment}, exported from Infra Vault. Keep this file secret.`),
    referenced: [...referenced.values()],
  };
}

function nameFile(scope: ExportScope, projects: Project[], transferId: string, format: TransferFormat): string {
  const place = [
    scope.kind === 'ORGANIZATION' ? 'organization' : projects[0].name,
    'environment' in scope ? scope.environment : '',
    'folderPath' in scope ? scope.folderPath : '',
  ];
  const readable = place
    .join('-')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
  const day = new Date().toISOString().slice(0, 10).replace(/-/g, '');
  return `${['infra-vault', readable, day, transferId.slice(0, 8)].filter(Boolean).join('-')}.${FILE_EXTENSIONS[format]}`;
}

const describeScope = (scope: ExportScope) => ({
  kind: scope.kind,
  ...('environment' in scope ? { environment: scope.environment } : {}),
  ...('folderPath' in scope ? { folderPath: scope.folderPath, includeSubfolders: scope.includeSubfolders } : {}),
});

export async function exportCredentials(
  authCtx: AuthContext,
  { scope, format, passphrase, reason }: ExportRequest,
): Promise<{ fileName: string; content: string }> {
  const { tenantId, projects, labels, where } = await openScope(authCtx, scope);
  const formatProblem = findFormatProblem(format);
  if (formatProblem) throw formatProblem;

  const selected = await prisma.secret.findMany({
    where,
    orderBy: [{ project: { name: 'asc' } }, { projectId: 'asc' }, { environment: 'asc' }, { folderPath: 'asc' }, { name: 'asc' }],
    take: MAX_CREDENTIALS_PER_FILE + 1,
    select: { id: true },
  });
  if (scope.kind === 'CREDENTIALS' && selected.length < scope.secretIds.length) throw missingCredentials();
  if (selected.length === 0) throw new TransferError('There are no credentials here to export.', 'NOTHING_TO_EXPORT');
  if (selected.length > MAX_CREDENTIALS_PER_FILE) throw tooLarge();

  const transferId = randomUUID();
  const credentials = await openCredentials(tenantId, selected.map(({ id }) => id), labels);
  const forFile = credentials.map(({ id: _id, projectId: _projectId, ...credential }) => credential);
  let document: string;
  let exported: ExportedCredential[] = credentials;
  if (format === 'env') {
    const file = await writeEnvFile(tenantId, credentials);
    document = file.document;
    exported = [...credentials, ...file.referenced];
  } else document = format === 'csv' ? writeCsv(forFile) : writeJson(forFile, transferId);
  if (Buffer.byteLength(document) > MAX_DOCUMENT_BYTES) throw tooLarge();
  const content = format === 'encrypted' ? await sealDocument(document, passphrase as string, transferId) : document;

  const actor = { tenantId, actorId: authCtx.actorId, actorType: authCtx.actorType };
  await logAuditEvents([
    {
      ...actor,
      projectId: 'projectId' in scope ? scope.projectId : null,
      action: 'CREDENTIAL_EXPORT',
      resourceType: 'CREDENTIAL_TRANSFER',
      resourceId: transferId,
      metadata: {
        ...describeScope(scope),
        format,
        reason: reason || null,
        credentialCount: exported.length,
        projectCount: new Set(exported.map(credential => credential.projectId)).size,
      },
    },
    ...exported.map(credential => ({
      ...actor,
      projectId: credential.projectId,
      action: 'ACCESS_VALUE',
      resourceType: 'SECRET',
      resourceId: credential.name,
      metadata: {
        via: 'EXPORT',
        transferId,
        format,
        secretId: credential.id,
        environment: credential.environment,
        folderPath: credential.folder,
        credentialType: credential.type,
      },
      silent: true,
    })),
  ]);

  return { fileName: nameFile(scope, projects, transferId, format), content };
}

/** Only for refusals with status 403: the project then exists, which the audit log needs. */
export async function recordRefusedExport(authCtx: AuthContext, { scope, format }: ExportRequest, code: string) {
  const projectId = 'projectId' in scope ? scope.projectId : null;
  await safeLogAuditEvent({
    tenantId: authCtx.tenantId,
    projectId,
    actorId: authCtx.actorId,
    actorType: authCtx.actorType,
    action: 'CREDENTIAL_EXPORT_DENIED',
    resourceType: 'CREDENTIAL_TRANSFER',
    resourceId: projectId ?? 'ORGANIZATION',
    metadata: { ...describeScope(scope), format, code },
  });
}
