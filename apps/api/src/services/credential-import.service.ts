/**
 * Brings credentials from a file into the vault.
 *
 * 1. planImport() decides for every row what would happen, without writing anything. It never
 *    returns values, and says "unchanged" only to people who may read the credential: for others
 *    that would confirm a guess.
 * 2. commitImport() makes the same plan again. If it differs from what the user saw, or one row
 *    cannot be imported, nothing happens.
 * 3. Creating a credential, environment or project needs the same rights as everywhere else.
 *    Projects the user cannot see are treated like ones that do not exist.
 * 4. Everything is one transaction, together with its audit entries.
 */

import { createHash, randomUUID } from 'crypto';
import { isDeepStrictEqual } from 'util';
import { Prisma } from '@prisma/client';
import { fieldNames, requiredFields } from '../config/credential-fields';
import prisma from '../lib/prisma';
import { AuthContext } from '../middlewares/auth';
import { holdsPermission } from '../middlewares/rbac';
import { createProjectSchema, environmentSchema, folderPathSchema, uuidSchema } from '../schemas/common-schema';
import {
  CREDENTIAL_TYPES,
  CredentialType,
  MAX_DETAILS,
  MAX_METADATA_DETAILS,
  MAX_METADATA_LENGTH,
  MAX_VALUE_LENGTH,
  SecretSchema,
} from '../schemas/secret-schema';
import { ImportPreviewRequest, ImportRequest } from '../schemas/transfer-schema';
import { CredentialFile, FileCredential, readCredentialFile, shorten, TransferError } from '../utils/credential-file';
import { parentFolders } from '../utils/folder-path';
import { isEnvironmentAllowed, listProjectReach, listVisibleProjects, ProjectReach } from '../utils/project-access';
import { EXECUTION_VARIABLES, flattenCredentialToEnvVars, sanitizeEnvVarKey } from '../utils/runtime-bundle';
import { appendAuditEvents, AuditEventInput, safeLogAuditEvent } from './audit.service';
import { findRepeated, isFilled, mergeSecret, newSecret, readSecret, sizeOf, sizeOfFields } from './credential-merge';
import { encodeSecretPayload, StoredSecret } from './secret-content';
import { CredentialChange, findReferences, NewCredential, secretService } from './secret-service';
import { vaultStructureService } from './vault-structure.service';

const MAX_NEW_PROJECTS = 50;
const MAX_NEW_ENVIRONMENTS = 12;
const MAX_FOLDERS = 5_000;
/** A little more than a request can have, because lengths are rounded up. */
const MAX_FIELDS_LENGTH = 1_100_000;
/** Of all changed credentials together, before and after. They are in memory until they are saved. */
const MAX_CHANGED_LENGTH = 32 * 1024 * 1024;
/** As many as the largest file has if 20 fields of each credential are filled in. */
const MAX_VARIABLES = 110_000;
/** Stored credentials that these are compared with: ones with such a name, and ones that have to be decrypted for it. */
const MAX_SAME_NAMES = 20_000;
const MAX_DECRYPTED = 5_000;
const MAX_DECRYPTED_LENGTH = 32 * 1024 * 1024;
const TRANSACTION_LIMITS = { maxWait: 10_000, timeout: 90_000 };

type ImportAction = 'CREATE' | 'UPDATE' | 'UNCHANGED' | 'SKIP' | 'ERROR';

interface TargetProject {
  /** Null for a project that the import would create. */
  id: string | null;
  name: string;
}

interface PlannedRow {
  position: number;
  project: TargetProject | null;
  environment: string;
  folder: string;
  name: string;
  type: string;
  action: ImportAction;
  problems: string[];
  hints: string[];
  file: FileCredential;
  existing?: { id: string; updatedAt: Date };
  content?: Omit<CredentialChange, 'id' | 'plannedFor'>;
}

type Place = { project: TargetProject; environment: string };

const environmentKey = ({ project, environment }: Place): string => `${project.id ?? project.name}\n${environment}`;

interface ImportPlan {
  tenantId: string;
  file: CredentialFile;
  rows: PlannedRow[];
  newProjects: TargetProject[];
  newEnvironments: Place[];
  protectedEnvironments: Place[];
  /** Visible projects in which the user may not create credentials. */
  refusedProjectIds: string[];
  /** Other people who can read the new credentials at once, because the place they go to is shared. */
  newReaderIds: string[];
  /** The rows that change something. */
  written: PlannedRow[];
  /** Projects whose credentials the user may read, and the environments in them. */
  readable: Reach;
  digest: string;
}

// ─── Where credentials go ───────────────────────────────────────────────────

/** Null as the environments of a project means all of them. */
type Reach = Map<string, ProjectReach['environments']>;

const toReach = (projects: ProjectReach[]): Reach =>
  new Map(projects.map(({ projectId, environments }) => [projectId, environments]));

const reaches = (reach: Reach, projectId: string, environment: string): boolean =>
  reach.has(projectId) && isEnvironmentAllowed(reach.get(projectId), environment);

/** Everything about the organization's projects that this user's import depends on. */
async function loadDirectory(authCtx: AuthContext, tenantId: string) {
  const [visible, writable, structured, readable] = await Promise.all([
    listVisibleProjects(authCtx),
    listProjectReach(authCtx, 'EDITOR', ['manage_secrets']),
    listProjectReach(authCtx, 'ADMIN', ['manage_projects', 'manage_secrets']),
    listProjectReach(authCtx, 'VIEWER', ['read_secrets']),
  ]);
  const [projects, environments] = await Promise.all([
    prisma.project.findMany({
      where: { tenantId, id: { in: visible.ids } },
      select: { id: true, name: true, slug: true },
    }),
    vaultStructureService.describeEnvironments(tenantId, writable.map(({ projectId }) => projectId)),
  ]);
  return {
    projects,
    environments,
    writable: toReach(writable),
    /** Projects in which the user may create environments. That takes access to all of them. */
    structured: new Set(structured.filter(({ environments }) => environments === null).map(({ projectId }) => projectId)),
    readable: toReach(readable),
    mayCreateProjects: holdsPermission(authCtx, 'manage_projects') && holdsPermission(authCtx, 'manage_secrets'),
  };
}

type Directory = Awaited<ReturnType<typeof loadDirectory>>;

/** Finds projects by id, slug or name. Several results mean that nobody can tell which one is meant. */
function findProjects({ projects }: Directory, text: string): TargetProject[] {
  const wanted = text.toLowerCase();
  const byId = projects.filter(project => project.id === wanted);
  if (byId.length > 0) return byId;
  const found = projects.filter(project => project.slug === wanted || project.name.toLowerCase() === wanted);
  const exact = found.filter(project => project.name === text);
  // Upper and lower case only tell names apart: a slug has no upper case
  return exact.length === 1 && found.every(project => project.name.toLowerCase() === wanted) ? exact : found;
}

function planPlaces(file: CredentialFile, request: ImportPreviewRequest, directory: Directory) {
  if (request.projectId && !directory.projects.some(project => project.id === request.projectId)) {
    throw new TransferError('Project not found', 'NOT_FOUND', 404);
  }
  const newProjects = new Map<string, TargetProject>();
  const newEnvironments = new Map<string, Place>();
  const refusedProjectIds = new Set<string>();
  const found = new Map<string, TargetProject[]>();

  const placeProject = (text: string | undefined, problems: string[]): TargetProject | null => {
    if (!text) {
      problems.push('The project is empty. Enter it, or choose one to import into');
      return null;
    }
    const matches = found.get(text) ?? findProjects(directory, text);
    found.set(text, matches);
    if (matches.length > 1) {
      problems.push(`${shorten(text)} can mean several projects. Enter the ID from the details of the right one instead`);
      return null;
    }
    const [project] = matches;
    if (project) {
      if (directory.writable.has(project.id as string)) return project;
      refusedProjectIds.add(project.id as string);
      problems.push('You may not create credentials in this project');
      return project;
    }

    // An id only means something in the installation it comes from
    const name = createProjectSchema.shape.name.safeParse(text);
    if (!directory.mayCreateProjects || !name.success || uuidSchema.safeParse(text).success) {
      problems.push(`There is no project ${shorten(text)} that you can open`);
      return null;
    }
    const key = name.data.toLowerCase();
    const created = newProjects.get(key) ?? { id: null, name: name.data };
    newProjects.set(key, created);
    return created;
  };

  const rows = file.rows.map(({ position, credential, problems: fileProblems, hints }): PlannedRow => {
    const problems = [...fileProblems];
    const inTarget = request.placement === 'TARGET';
    const project = placeProject((inTarget ? undefined : credential.project) ?? request.projectId, problems);

    const environmentText = (inTarget ? undefined : credential.environment) ?? request.environment;
    const environment = environmentSchema.safeParse(environmentText ?? '');
    if (!environmentText) problems.push('The environment is empty. Enter it, or choose one to import into');
    else if (!environment.success) {
      problems.push('The environment can only have letters, numbers, "-" and "_", up to 64 characters');
    }
    const slug = environment.success ? environment.data.toLowerCase() : '';

    // A row without any place goes exactly where the user is. One that names a project or
    // environment, but no folder, belongs to the top level there.
    const isPlaced = !inTarget && (credential.project || credential.environment || credential.folder);
    const folder = folderPathSchema.safeParse([isPlaced ? '' : request.folderPath, credential.folder].filter(Boolean).join('/'));
    if (!folder.success) {
      problems.push('The folder can only have letters, numbers, spaces and . _ - in each name, separated by "/"');
    }

    if (project && slug && !(project.id && !directory.writable.has(project.id))) {
      if (project.id && !reaches(directory.writable, project.id, slug)) {
        const own = directory.writable.get(project.id) ?? [];
        problems.push(`Your environment access in this project is restricted to [${own.join(', ')}]`);
      } else {
        const isKnown = project.id !== null && directory.environments.get(project.id)?.has(slug);
        if (!isKnown && project.id && !directory.structured.has(project.id)) {
          problems.push(`This project has no environment ${shorten(slug)}, and you may not create one there`);
        } else if (!isKnown) {
          newEnvironments.set(environmentKey({ project, environment: slug }), { project, environment: slug });
        }
      }
    }

    return {
      position,
      project,
      environment: slug,
      folder: folder.success ? folder.data : '',
      name: credential.name ?? '',
      type: '',
      action: 'ERROR',
      problems,
      hints: [...hints],
      file: credential,
    };
  });

  if (newProjects.size > MAX_NEW_PROJECTS) {
    throw new TransferError(
      `This file names ${newProjects.size} projects that do not exist. Up to ${MAX_NEW_PROJECTS} can be created at once. Check the "project" column.`,
      'TOO_MANY_PROJECTS',
    );
  }
  const newPerProject = new Map<TargetProject, number>();
  for (const { project } of newEnvironments.values()) newPerProject.set(project, (newPerProject.get(project) ?? 0) + 1);
  if (Math.max(0, ...newPerProject.values()) > MAX_NEW_ENVIRONMENTS) {
    throw new TransferError(
      `This file names more than ${MAX_NEW_ENVIRONMENTS} new environments for one project. Check the "environment" column.`,
      'TOO_MANY_ENVIRONMENTS',
    );
  }
  return {
    rows,
    newProjects: [...newProjects.values()],
    newEnvironments: [...newEnvironments.values()],
    refusedProjectIds: [...refusedProjectIds],
  };
}

const placeKey = (row: Pick<PlannedRow, 'project' | 'environment' | 'folder' | 'name'>): string =>
  [row.project?.id ?? row.project?.name.toLowerCase(), row.environment, row.folder, row.name].join('\n');

function findRepeatedRows(rows: PlannedRow[]): void {
  const firstRows = new Map<string, number>();
  for (const row of rows) {
    if (!row.project || !row.name) continue;
    const first = firstRows.get(placeKey(row));
    if (first === undefined) firstRows.set(placeKey(row), row.position);
    else row.problems.push(`Row ${first} already has this credential`);
  }
}

// ─── What is in them ────────────────────────────────────────────────────────

function readType(row: PlannedRow, existingType: string | undefined): CredentialType | null {
  const text = row.file.type;
  if (!text) {
    if (existingType) return existingType as CredentialType;
    if (!row.file.fields) return 'ENV_VAR';
    row.problems.push('The type is empty. Enter the type whose columns you filled in, for example PASSWORD');
    return null;
  }
  const type = text.toUpperCase().replace(/[\s-]+/g, '_') as CredentialType;
  if (CREDENTIAL_TYPES.includes(type)) return type;
  // People write "PostgreSQL" for POSTGRES, or "SSH" for SSH_KEY
  const similar = CREDENTIAL_TYPES.filter(known => type.length > 2 && (known.includes(type) || type.includes(known)));
  const advice = similar.length > 0 ? `Did you mean ${similar.slice(0, 3).join(' or ')}?` : 'The import dialog lists all types';
  row.problems.push(`The type ${shorten(text)} is not known. ${advice}`);
  return null;
}

const FIELD_RULES = {
  name: 'The name needs 1 to 128 characters: letters, numbers and . _ : -',
  value: `The value is longer than ${MAX_VALUE_LENGTH} characters`,
  payload: `The fields have more than ${MAX_DETAILS} details`,
  description: 'The description is longer than 500 characters',
  metadata: `The metadata has more than ${MAX_METADATA_LENGTH} characters or ${MAX_METADATA_DETAILS} details`,
} as const;

/** Notes in the row what is not allowed. The value of an update can be a text of all fields, so only the one from the file counts. */
function validateContent(row: PlannedRow, inFile: StoredSecret): void {
  const content = { ...row.content, name: row.name, value: inFile.value };
  for (const [key, rule] of Object.entries(FIELD_RULES) as Array<[keyof typeof FIELD_RULES, string]>) {
    if (!SecretSchema.shape[key].safeParse(content[key]).success) row.problems.push(rule);
  }
  if (row.action === 'CREATE' && !inFile.value && !inFile.payload) row.problems.push('Neither a value nor a field is filled in');
  if (sizeOfFields(content.payload ?? null) > MAX_FIELDS_LENGTH) row.problems.push('The fields are too large');
}

const listNames = (names: string[], limit: number): string =>
  `${names.slice(0, limit).map(shorten).join(', ')}${names.length > limit ? ` and ${names.length - limit} more` : ''}`;

/**
 * What is allowed, but may not be what the user expects, above all in a file from somebody else.
 * `stored` is only given if the user may read the credential.
 */
function addHints(row: PlannedRow, type: CredentialType, inFile: StoredSecret, stored?: StoredSecret): void {
  const { value = '', payload = null } = row.content ?? {};
  const own = fieldNames(type);
  const names = Object.keys(inFile.payload ?? {});

  if (row.action === 'CREATE') {
    const missing = requiredFields(type).filter(name => !isFilled(inFile.payload?.[name]) && !(name === 'value' && inFile.value));
    if (missing.length > 0) row.hints.push(`Still empty for ${type}: ${missing.join(', ')}`);
  }
  // For an update this depends on what is stored
  const isKnown = row.action === 'CREATE' || Boolean(stored);
  const isShown = own.includes('value') || (payload ? findRepeated({ value, payload }) !== null : row.action === 'UPDATE');
  if (isKnown && inFile.value && value && !isShown) {
    row.hints.push(`${type} has no "value". Its form shows the fields ${own.join(', ')}`);
  }

  if (type === 'ENV_VAR') {
    if (names.length > 0) row.hints.push(`Programs get these variables from it: ${listNames(names, 10)}`);
  } else {
    const foreign = names.filter(name => !own.includes(name));
    if (foreign.length > 0) row.hints.push(`The form for ${type} does not show: ${listNames(foreign, 5)}`);
  }

  // Only a credential without fields can take in others
  if (payload || !inFile.value) return;
  const references = (text: string) => findReferences(text).map(name => `\${${name}}`);
  const [now, before] = [references(value), stored && !stored.payload ? references(stored.value) : []];
  if (now.length > 0) row.hints.push(`Takes in the value of other credentials: ${listNames(now, 3)}`);
  else if (before.length > 0) row.hints.push(`The stored value takes in other credentials, the new one does not: ${listNames(before, 3)}`);
}

/**
 * Finds stored credentials by a list with thousands of entries. The database does not know how long
 * such a list is, and could go through all of it for each credential: minutes instead of milliseconds.
 */
async function matchList<Row>(query: Prisma.Sql): Promise<Row[]> {
  const [, rows] = await prisma.$transaction([
    prisma.$executeRaw`SET LOCAL enable_nestloop = off`,
    prisma.$queryRaw<Row[]>(query),
  ]);
  return rows;
}

type ExistingCredential = { id: string; type: string; updatedAt: Date };

/** The credentials that are already where these rows go. */
async function findExisting(tenantId: string, rows: PlannedRow[]): Promise<Map<string, ExistingCredential>> {
  const found = await matchList<ExistingCredential & Record<'projectId' | 'environment' | 'folder' | 'name', string>>(Prisma.sql`
    SELECT "id", "project_id" AS "projectId", "environment", "folder_path" AS "folder", "name", "credential_type" AS "type", "updatedAt"
    FROM "Secret"
    WHERE "tenant_id" = ${tenantId} AND "isDeleted" = false AND ("project_id", "environment", "folder_path", "name") IN (
      SELECT * FROM unnest(
        ${rows.map(row => row.project?.id as string)}::text[], ${rows.map(row => row.environment)}::text[],
        ${rows.map(row => row.folder)}::text[], ${rows.map(row => row.name)}::text[]
      )
    )`);
  return new Map(found.map(({ projectId, ...secret }) => [placeKey({ ...secret, project: { id: projectId, name: '' } }), secret]));
}

const toContent = ({ value, payload }: StoredSecret) => ({ value, payload: payload ?? undefined });

async function planContents(
  tenantId: string,
  { format }: CredentialFile,
  rows: PlannedRow[],
  request: ImportPreviewRequest,
  directory: Directory,
): Promise<void> {
  const existing = await findExisting(tenantId, rows.filter(row => row.problems.length === 0 && row.project?.id));

  const changes = new Map<string, { row: PlannedRow; type: CredentialType }>();
  for (const row of rows) {
    const before = row.problems.length === 0 ? existing.get(placeKey(row)) : undefined;
    const type = readType(row, before?.type);
    row.type = type ?? '';
    if (!type) continue;

    if (before && request.onConflict === 'SKIP') {
      row.action = 'SKIP';
      continue;
    }
    if (before && type !== before.type) {
      // Its fields mean something else, so nothing would be left of the stored ones
      row.problems.push(`This credential is stored as ${before.type}. Leave the type empty to keep it, or use another name`);
      continue;
    }
    if (before) {
      row.existing = { id: before.id, updatedAt: before.updatedAt };
      changes.set(before.id, { row, type });
      continue;
    }
    const { description, metadata = {} } = row.file;
    const inFile = readSecret(type, row.file);
    row.action = 'CREATE';
    row.content = {
      credentialType: type,
      description,
      metadata: metadata as Prisma.InputJsonObject,
      ...toContent(newSecret(type, inFile)),
    };
    validateContent(row, inFile);
    addHints(row, type, inFile);
  }

  // Only what the file contains is changed, so the stored secret is needed to complete it
  let changedLength = 0;
  for await (const { id, row: before, secret } of secretService.openMany(tenantId, [...changes.keys()])) {
    const { row, type } = changes.get(id) as NonNullable<ReturnType<typeof changes.get>>;
    changes.delete(id);
    if (!secret) {
      row.problems.push('The stored credential cannot be decrypted. Nothing about it can be changed');
      continue;
    }
    const inFile = readSecret(type, row.file);
    const mayRead = reaches(directory.readable, before.projectId as string, before.environment);
    const merged = mergeSecret(type, secret, inFile, { isForPrograms: format === 'env', mayRead });
    if (merged.problem !== undefined) {
      row.problems.push(merged.problem);
      continue;
    }

    const oldMetadata = (before.metadata ?? {}) as Prisma.InputJsonObject;
    const content = {
      credentialType: type,
      description: row.file.description ?? before.description ?? undefined,
      metadata: { ...oldMetadata, ...row.file.metadata } as Prisma.InputJsonObject,
      ...toContent(merged.secret),
    };
    const hasSecret = Boolean(inFile.value || inFile.payload);
    const isUnchanged =
      (!hasSecret || (mayRead && isDeepStrictEqual(merged.secret, secret))) &&
      content.description === (before.description ?? undefined) &&
      isDeepStrictEqual(content.metadata, oldMetadata);
    if (isUnchanged) {
      row.action = 'UNCHANGED';
      continue;
    }
    row.action = 'UPDATE';
    row.content = content;
    validateContent(row, inFile);
    addHints(row, type, inFile, mayRead ? secret : undefined);
    if (row.problems.length > 0) {
      row.content = undefined; // can be thousands of large ones
      continue;
    }
    changedLength += sizeOf(secret) + sizeOf(merged.secret) + JSON.stringify(content.metadata).length;
    if (changedLength > MAX_CHANGED_LENGTH) {
      throw new TransferError(
        'The credentials that this file would change are too large to do it at once. Split it into several files.',
        'FILE_TOO_LARGE',
      );
    }
  }
  for (const { row } of changes.values()) row.problems.push('This credential was deleted a moment ago. Check the file again');
}

// ─── What programs get ──────────────────────────────────────────────────────

/** The variables that a row adds. What is stored can be a secret, so for an update only fields from the file are named. */
function variablesOf({ name, type, action, file, content }: PlannedRow): string[] {
  const isNew = action === 'CREATE';
  const payload = (isNew ? content?.payload : readSecret(type as CredentialType, file).payload) ?? null;
  if (!isNew && (type !== 'ENV_VAR' || !payload)) return [];
  const variables: Record<string, string> = Object.create(null);
  flattenCredentialToEnvVars({ name, credentialType: type, value: '', payload }, variables);
  return Object.keys(variables);
}

/** The field "password" of "DB" becomes the variable DB__PASSWORD. */
const isFieldVariable = (variable: string): boolean => variable.includes('__');
const baseOf = (variable: string): string => variable.split('__')[0];

/** Names of credentials by folder. Two of each folder are enough to find a different one for every row. */
type NamesByFolder = Map<string, string[]>;

function addName(folders: NamesByFolder, folder: string, name: string): void {
  const names = folders.get(folder) ?? [];
  if (names.length < 2 && !names.includes(name)) names.push(name);
  folders.set(folder, names);
}

/** Of a stored variable that has fields. Ciphertext is hexadecimal, and as long as the text. */
const SHORTEST_FIELDS = 2 * encodeSecretPayload('', { A: '' }).length;

/**
 * Programs that load a folder or an environment get one set of variables. If two credentials become
 * the same one, one of them silently takes the place of the other. Adds hints to the rows, and
 * returns notes about the whole file.
 */
async function describeVariables({ tenantId, written, readable }: ImportPlan): Promise<string[]> {
  const keyOf = (place: Place, variable: string) => `${environmentKey(place)}\n${variable}`;
  const placeOf = (projectId: string, environment: string): Place => ({ project: { id: projectId, name: '' }, environment });

  const added = new Map<PlannedRow, string[]>();
  /** For each variable of the file, where it comes from. Of the stored credentials only what matters for its rows. */
  const sources = new Map<string, { names: NamesByFolder; isInOtherFolders: boolean }>();
  let count = 0;
  for (const row of written) {
    const variables = variablesOf(row);
    const risky = [sanitizeEnvVarKey(row.name), ...variables].filter(name => EXECUTION_VARIABLES.test(name.toUpperCase()));
    if (risky.length > 0) row.hints.push(`Can change which code programs run: ${listNames([...new Set(risky)], 10)}`);

    count += variables.length;
    if (count > MAX_VARIABLES) {
      throw new TransferError(
        `Programs would get more than ${MAX_VARIABLES} variables from this file. Split it into several files.`,
        'FILE_TOO_LARGE',
      );
    }
    added.set(row, variables);
    for (const variable of variables) {
      const key = keyOf(row as Place, variable);
      const source = sources.get(key) ?? { names: new Map(), isInOtherFolders: false };
      addName(source.names, row.folder, row.name);
      sources.set(key, source);
    }
  }
  if (count === 0) return [];

  const projectIds = [...new Set(written.flatMap(row => row.project?.id ?? []))];
  const environments = [...new Set(written.map(row => row.environment))];
  const bases = new Set([...added.values()].flat().map(baseOf));
  // The same rule as in sanitizeEnvVarKey()
  const sameNames = await matchList<Record<'projectId' | 'environment' | 'folder' | 'name' | 'type' | 'base', string>>(Prisma.sql`
    SELECT * FROM (
      SELECT "project_id" AS "projectId", "environment", "folder_path" AS "folder", "name", "credential_type" AS "type",
        trim(both '_' from regexp_replace(upper("name"), '[^A-Z0-9]+', '_', 'g')) AS "base"
      FROM "Secret"
      WHERE "tenant_id" = ${tenantId} AND "project_id" = ANY(${projectIds}) AND "environment" = ANY(${environments})
        AND "isDeleted" = false
    ) AS "stored"
    WHERE "base" IN (SELECT unnest(${[...bases]}::text[]))
    LIMIT ${MAX_SAME_NAMES + 1}`);
  /** Stored credentials by the variable with their name, and if they have fields, also by how the variables of these begin. */
  const stored = new Map<string, NamesByFolder>();
  for (const { projectId, environment, folder, name, type, base } of sameNames) {
    for (const variable of type === 'ENV_VAR' ? [base] : [base, `${base}__`]) {
      const key = keyOf(placeOf(projectId, environment), variable);
      const folders = stored.get(key) ?? new Map();
      addName(folders, folder, name);
      stored.set(key, folders);
    }
  }

  // The fields of a stored variable have names of their own, which are part of the secret
  const used = new Map(written.map((row): [string, Place] => [environmentKey(row as Place), row as Place]));
  const readablePlaces = [...used.values()].flatMap(({ project: { id }, environment }) =>
    id && reaches(readable, id, environment) ? [{ id, environment }] : [],
  );
  const withFields = await prisma.$queryRaw<Array<{ id: string; size: number }>>`
    SELECT "id", length("encryptedData") AS "size" FROM "Secret"
    WHERE "tenant_id" = ${tenantId} AND ("project_id", "environment") IN (
        SELECT * FROM unnest(
          ${readablePlaces.map(({ id }) => id)}::text[], ${readablePlaces.map(({ environment }) => environment)}::text[]
        )
      )
      AND "isDeleted" = false AND "credential_type" = 'ENV_VAR' AND length("encryptedData") >= ${SHORTEST_FIELDS}
    ORDER BY "id" LIMIT ${MAX_DECRYPTED + 1}`;
  let length = 0;
  const toDecrypt = withFields.slice(0, MAX_DECRYPTED).filter(({ size }) => (length += size) <= MAX_DECRYPTED_LENGTH);
  for await (const { row, secret } of secretService.openMany(tenantId, toDecrypt.map(({ id }) => id))) {
    for (const variable of Object.keys(secret?.payload ?? {})) {
      const source = sources.get(keyOf(placeOf(row.projectId as string, row.environment), variable));
      if (source?.names.has(row.folderPath)) addName(source.names, row.folderPath, row.name);
      else if (source) source.isInOtherFolders = true;
    }
  }

  let spread = 0;
  const examples = new Set<string>();
  for (const [row, variables] of added) {
    /** By the other credential in the same folder. */
    const same = new Map<string, string[]>();
    let elsewhere = '';
    for (const variable of variables) {
      const { names, isInOtherFolders } = sources.get(keyOf(row as Place, variable)) as NonNullable<ReturnType<typeof sources.get>>;
      const folders = stored.get(keyOf(row as Place, isFieldVariable(variable) ? `${baseOf(variable)}__` : variable)) ?? new Map();
      const other = [...(names.get(row.folder) ?? []), ...(folders.get(row.folder) ?? [])].find(name => name !== row.name);
      if (other) {
        if (!same.has(other)) same.set(other, []);
        same.get(other)?.push(variable);
      } else if (isInOtherFolders || names.size > 1 || folders.size > Number(folders.has(row.folder))) elsewhere ||= variable;
    }
    for (const [name, shared] of [...same].slice(0, 3)) {
      row.hints.push(`${shorten(name)} in this folder becomes the same variable: ${listNames(shared, 3)}. Programs get only one of them`);
    }
    if (same.size > 3) row.hints.push(`${same.size - 3} more credentials in this folder become the same variables`);
    if (elsewhere) {
      spread += 1;
      examples.add(elsewhere);
    }
  }

  const notes: string[] = [];
  if (spread > 0) {
    notes.push(
      `${spread} ${spread === 1 ? 'credential becomes' : 'credentials become'} the same variable as one in another folder: ${listNames([...examples], 3)}. Programs that load the whole environment get only one of them.`,
    );
  }
  if (sameNames.length > MAX_SAME_NAMES || toDecrypt.length < withFields.length) {
    notes.push('There are too many credentials to compare all variables with them. Some may become the same variable.');
  }
  return notes;
}

// ─── The plan ───────────────────────────────────────────────────────────────

export async function planImport(authCtx: AuthContext, request: ImportPreviewRequest): Promise<ImportPlan> {
  const { tenantId } = authCtx;
  if (!tenantId) throw new TransferError('Forbidden: No organization context', 'IMPORT_NOT_ALLOWED', 403);
  const directory = await loadDirectory(authCtx, tenantId);
  if (directory.writable.size === 0 && !directory.mayCreateProjects) {
    throw new TransferError('There is no project in which you may create credentials', 'IMPORT_NOT_ALLOWED', 403);
  }

  const file = await readCredentialFile(request.content, request.passphrase);
  const { rows, ...places } = planPlaces(file, request, directory);
  findRepeatedRows(rows);
  await planContents(tenantId, file, rows, request, directory);
  for (const row of rows) if (row.problems.length > 0) row.action = 'ERROR';

  const written = rows.filter(row => row.action === 'CREATE' || row.action === 'UPDATE');
  const folders = new Set(
    written.flatMap(({ project, environment, folder }) =>
      folder ? [...parentFolders(folder), folder].map(path => [project?.id ?? project?.name, environment, path].join('\n')) : [],
    ),
  );
  if (folders.size > MAX_FOLDERS) {
    throw new TransferError(`This file needs more than ${MAX_FOLDERS} folders. Check the "folder" column.`, 'TOO_MANY_FOLDERS');
  }

  const used = new Map(
    written
      .map(row => ({ project: row.project as TargetProject, environment: row.environment }))
      .map((place): [string, Place] => [environmentKey(place), place]),
  );
  const protectedEnvironments = [...used.values()].filter(
    ({ project, environment }) => project.id !== null && directory.environments.get(project.id)?.get(environment),
  );

  const newReaderIds = await findNewReaders(tenantId, written, authCtx.actorId);
  const digest = createHash('sha256')
    .update(
      JSON.stringify([
        request.content,
        rows.map(row => [row.action, placeKey(row), row.type, row.existing?.id, row.existing?.updatedAt, row.problems]),
        protectedEnvironments.map(environmentKey),
        places.newEnvironments.map(environmentKey),
        newReaderIds,
      ]),
    )
    .digest('hex');

  return {
    tenantId,
    file,
    rows,
    // Rows that are skipped or refused do not need a new place
    newProjects: places.newProjects.filter(project => written.some(row => row.project === project)),
    newEnvironments: places.newEnvironments.filter(place => used.has(environmentKey(place))),
    protectedEnvironments,
    refusedProjectIds: places.refusedProjectIds,
    newReaderIds,
    written,
    readable: directory.readable,
    digest,
  };
}

/** What the organization asks for in its settings, but does not enforce. */
async function describeGuardrails({ tenantId, written }: ImportPlan): Promise<string[]> {
  const tenant = await prisma.tenant.findUnique({ where: { id: tenantId }, select: { settings: true } });
  const guardrails = ((tenant?.settings ?? {}) as { secretGuardrails?: Record<string, unknown> }).secretGuardrails ?? {};
  const checks = [
    ['requireOwnerMetadata', 'owner'],
    ['requireRotationDaysMetadata', 'rotationDays'],
    ['requireClassificationMetadata', 'classification'],
  ] as const;
  return checks.flatMap(([rule, detail]) => {
    const count = guardrails[rule] ? written.filter(row => !isFilled(row.content?.metadata[detail])).length : 0;
    return count > 0 ? [`Your organization asks for "${detail}". It is empty for ${count} of the credentials.`] : [];
  });
}

async function findNewReaders(tenantId: string, written: PlannedRow[], actorId: string): Promise<string[]> {
  const places = new Map(
    written.filter(row => row.action === 'CREATE').map(row => [placeKey({ ...row, name: '' }), row]),
  );
  if (places.size === 0) return [];
  const isActive = { tenantId, revokedAt: null, expiresAt: { gt: new Date() }, sharedWithUserId: { not: actorId } };
  const [folderShares, scopeShares] = await Promise.all([
    prisma.folderShare.findMany({
      where: isActive,
      select: { projectId: true, environment: true, folderPath: true, sharedWithUserId: true },
    }),
    prisma.scopeShare.findMany({
      where: isActive,
      select: { scopeLevel: true, projectId: true, environment: true, sharedWithUserId: true },
    }),
  ]);

  const readers = new Set<string>();
  for (const { project, environment, folder } of places.values()) {
    for (const share of folderShares) {
      const covers =
        share.projectId === project?.id &&
        share.environment === environment &&
        Boolean(share.folderPath) &&
        `${folder}/`.startsWith(`${share.folderPath}/`);
      if (covers) readers.add(share.sharedWithUserId);
    }
    for (const share of scopeShares) {
      const covers =
        share.scopeLevel === 'TENANT' ||
        (share.projectId !== null &&
          share.projectId === project?.id &&
          (share.scopeLevel === 'PROJECT' || share.environment === environment));
      if (covers) readers.add(share.sharedWithUserId);
    }
  }
  return [...readers].sort();
}

const countActions = (rows: PlannedRow[]): Record<ImportAction, number> => {
  const totals = { CREATE: 0, UPDATE: 0, UNCHANGED: 0, SKIP: 0, ERROR: 0 };
  for (const row of rows) totals[row.action] += 1;
  return totals;
};

const describePlaces = (places: Place[]) =>
  places.map(({ project, environment }) => ({ project: project.name, environment }));

export async function previewImport(authCtx: AuthContext, request: ImportPreviewRequest) {
  const plan = await planImport(authCtx, request);
  const totals = countActions(plan.rows);
  const notes = [...plan.file.notes, ...(await describeVariables(plan)), ...(await describeGuardrails(plan))];
  const preview = {
    format: plan.file.format,
    totals,
    newProjects: plan.newProjects.map(project => project.name),
    newEnvironments: describePlaces(plan.newEnvironments),
    protectedEnvironments: describePlaces(plan.protectedEnvironments),
    newReaders: plan.newReaderIds.length,
    notes,
    rows: plan.rows.map(({ position, project, environment, folder, name, type, action, problems, hints }) => ({
      position,
      project: project?.name ?? '',
      environment,
      folder,
      name,
      type,
      action,
      problems,
      hints,
    })),
    planDigest: plan.digest,
  };

  await safeLogAuditEvent({
    tenantId: plan.tenantId,
    projectId: singleProjectId(plan.rows),
    actorId: authCtx.actorId,
    actorType: authCtx.actorType,
    action: 'CREDENTIAL_IMPORT_PREVIEW',
    resourceType: 'CREDENTIAL_TRANSFER',
    resourceId: 'PREVIEW',
    metadata: { ...describeRequest(plan, request), totals },
  });
  if (plan.refusedProjectIds.length > 0) await recordRefusedImport(authCtx, 'PROJECT_NOT_WRITABLE', plan.refusedProjectIds);
  return preview;
}

// ─── Carrying it out ────────────────────────────────────────────────────────

function singleProjectId(rows: PlannedRow[]): string | null {
  const ids = new Set(rows.map(row => row.project?.id ?? null));
  return ids.size === 1 ? [...ids][0] : null;
}

const describeRequest = ({ file }: ImportPlan, request: ImportPreviewRequest) => ({
  fileName: request.fileName || null,
  format: file.format,
  sourceExportId: file.exportId ?? null,
  placement: request.placement,
  onConflict: request.onConflict,
});

const planChanged = () =>
  new TransferError(
    'The vault or your access has changed since the file was checked. Nothing was imported. Check the file again.',
    'PLAN_CHANGED',
    409,
  );

function assertConfirmed(plan: ImportPlan, request: ImportRequest): void {
  if (plan.digest !== request.planDigest) throw planChanged();
  const totals = countActions(plan.rows);
  if (totals.ERROR > 0) throw new TransferError('Some rows cannot be imported, so nothing was changed.', 'ROWS_NOT_VALID');
  if (totals.CREATE + totals.UPDATE === 0) {
    throw new TransferError('There is nothing to import: all of these credentials exist already.', 'NOTHING_TO_IMPORT');
  }
  const open = [
    plan.newProjects.length > 0 && !request.createProjects && 'creating the new projects',
    plan.newEnvironments.length > 0 && !request.createEnvironments && 'creating the new environments',
    plan.protectedEnvironments.length > 0 && !request.changeProtected && 'changing protected environments',
  ].filter(Boolean);
  if (open.length > 0) {
    throw new TransferError(`Confirm ${open.join(' and ')} first.`, 'CONFIRMATION_REQUIRED', 409);
  }
}

export async function commitImport(authCtx: AuthContext, request: ImportRequest) {
  const plan = await planImport(authCtx, request);
  assertConfirmed(plan, request);

  const { tenantId, written } = plan;
  const { actorId, actorType } = authCtx;
  const transferId = randomUUID();
  const existingIds = [...new Set(written.map(row => row.project?.id).filter((id): id is string => Boolean(id)))].sort();
  for (const projectId of existingIds) await vaultStructureService.syncProjectStructure(tenantId, projectId);

  const event = (projectId: string | null, action: string, resourceType: string, resourceId: string, metadata: object) =>
    ({ tenantId, projectId, actorId, actorType, action, resourceType, resourceId, metadata: { ...metadata, via: 'IMPORT', transferId } }) as AuditEventInput;
  const note = { actorId, changeNote: 'Imported from a file' };
  const totals = countActions(plan.rows);

  const sendAlerts = await prisma
    .$transaction(async tx => {
      // Until this is done nobody can delete the projects, and other imports into them wait
      const locked = await tx.$queryRaw<unknown[]>`
        SELECT "id" FROM "Project" WHERE "id" = ANY(${existingIds}::text[]) AND "is_deleted" = false
        ORDER BY "id" FOR NO KEY UPDATE`;
      if (locked.length < existingIds.length) throw planChanged();
      const events: AuditEventInput[] = [];

      const idOf = new Map<TargetProject, string>();
      for (const { project } of written) if (project?.id) idOf.set(project, project.id);
      for (const project of plan.newProjects) {
        const environments = plan.newEnvironments.filter(place => place.project === project).map(place => place.environment);
        const created = await vaultStructureService.createProject(tx, tenantId, actorId, {
          name: project.name,
          environmentDefaults: environments,
        });
        idOf.set(project, created.id);
        const details = { name: created.name, slug: created.slug, environments };
        events.push(event(created.id, 'PROJECT_CREATE', 'PROJECT', created.id, details));
      }
      const projectIdOf = (row: PlannedRow) => idOf.get(row.project as TargetProject) as string;

      for (const projectId of new Set(idOf.values())) {
        const places = written.filter(row => projectIdOf(row) === projectId);
        const created = await vaultStructureService.ensurePlaces(
          tx,
          tenantId,
          projectId,
          places.map(({ environment, folder }) => ({ environment, folderPath: folder })),
        );
        // The environments of a new project are part of its own entry
        for (const { id, slug, isProtected } of existingIds.includes(projectId) ? created : []) {
          events.push(event(projectId, 'ENV_CREATE', 'VAULT_ENVIRONMENT', id, { slug, name: slug, isProtected }));
        }
      }

      const contentOf = (row: PlannedRow) => row.content as NonNullable<PlannedRow['content']>;
      const created = written.filter(row => row.action === 'CREATE');
      const newIds = await secretService.insertMany(
        tx,
        tenantId,
        created.map((row): NewCredential => ({
          ...contentOf(row),
          projectId: projectIdOf(row),
          environment: row.environment,
          folderPath: row.folder,
          name: row.name,
        })),
        note,
      );
      created.forEach((row, index) => {
        const { credentialType } = contentOf(row);
        const details = { secretId: newIds[index], environment: row.environment, folderPath: row.folder, credentialType };
        events.push({ ...event(projectIdOf(row), 'CREATE', 'SECRET', row.name, details), silent: true });
      });

      const updated = written.filter(row => row.action === 'UPDATE');
      const versions = await secretService.updateMany(
        tx,
        tenantId,
        updated.map((row): CredentialChange => ({
          ...contentOf(row),
          id: row.existing?.id as string,
          plannedFor: row.existing?.updatedAt as Date,
        })),
        note,
      );
      if (!versions) throw planChanged();
      for (const row of updated) {
        const secretId = row.existing?.id as string;
        const details = { secretId, environment: row.environment, folderPath: row.folder, newVersion: versions.get(secretId) };
        events.push({ ...event(projectIdOf(row), 'UPDATE', 'SECRET', row.name, details), silent: true });
      }

      const summary = {
        ...describeRequest(plan, request),
        totals,
        newProjects: plan.newProjects.length,
        newEnvironments: describePlaces(plan.newEnvironments).slice(0, 50),
        changedProtected: describePlaces(plan.protectedEnvironments).slice(0, 50),
      };
      const projectIds = new Set(written.map(projectIdOf));
      const onlyProjectId = projectIds.size === 1 ? [...projectIds][0] : null;
      return appendAuditEvents(tx, [event(onlyProjectId, 'CREDENTIAL_IMPORT', 'CREDENTIAL_TRANSFER', transferId, summary), ...events]);
    }, TRANSACTION_LIMITS)
    .catch((err: unknown) => {
      const { code, meta } = err as { code?: string; meta?: { code?: string } };
      // Somebody created one of these credentials, or changed the same ones, at the same moment
      if (code === 'P2002' || code === 'P2034' || meta?.code === '40P01') throw planChanged();
      if (code === 'P2028') {
        throw new TransferError('The import took too long, so nothing was changed. Split the file into smaller ones.', 'IMPORT_TOO_SLOW', 503);
      }
      throw err;
    });
  sendAlerts();

  return { transferId, totals, newProjects: plan.newProjects.length, newEnvironments: plan.newEnvironments.length };
}

export async function recordRefusedImport(authCtx: AuthContext, code: string, projectIds: string[] = []) {
  await safeLogAuditEvent({
    tenantId: authCtx.tenantId,
    projectId: projectIds.length === 1 ? projectIds[0] : null,
    actorId: authCtx.actorId,
    actorType: authCtx.actorType,
    action: 'CREDENTIAL_IMPORT_DENIED',
    resourceType: 'CREDENTIAL_TRANSFER',
    resourceId: 'IMPORT',
    metadata: { code, ...(projectIds.length > 0 ? { projectIds: projectIds.slice(0, 50) } : {}) },
  });
}
