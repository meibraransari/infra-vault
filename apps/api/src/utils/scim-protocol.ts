/**
 * The parts of SCIM 2.0 this server understands (RFC 7643 and RFC 7644): resources, filters and
 * PATCH operations. What a change means for an account is decided in scim.service.ts.
 */

import type { Response } from 'express';

export const ENTERPRISE_USER = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
export const USER_SCHEMAS = ['urn:ietf:params:scim:schemas:core:2.0:User', ENTERPRISE_USER];
export const GROUP_SCHEMAS = ['urn:ietf:params:scim:schemas:core:2.0:Group'];
export const LIST_SCHEMAS = ['urn:ietf:params:scim:api:messages:2.0:ListResponse'];
export const SCIM_CONTENT_TYPE = 'application/scim+json';

const MAX_PAGE_SIZE = 200;
const MAX_FILTER_LENGTH = 300;
const MAX_ID_LENGTH = 200;
const MAX_GROUP_NAME_LENGTH = 200;
const MAX_TEXT_LENGTH = 120;

/** A refusal in the words of the protocol. The message is meant for the directory's log. */
export class ScimError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly scimType?: string,
  ) {
    super(message);
  }
}

export function sendScimError(res: Response, status: number, detail: string, scimType?: string): void {
  res.status(status).type(SCIM_CONTENT_TYPE).json({
    schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
    status: String(status),
    ...(scimType ? { scimType } : {}),
    detail,
  });
}

export interface ScimUserResource {
  schemas: string[];
  id: string;
  externalId?: string;
  userName: string;
  displayName: string;
  name: { formatted: string; givenName: string; familyName?: string };
  title?: string;
  active: boolean;
  emails: Array<{ value: string; type: string; primary: boolean }>;
  groups: Array<{ value: string; display: string }>;
  [ENTERPRISE_USER]?: { department: string };
  meta: { resourceType: 'User'; created: string; lastModified: string; location: string };
}

export interface ScimGroupResource {
  schemas: string[];
  id: string;
  externalId?: string;
  displayName: string;
  members?: Array<{ value: string; display: string }>;
  meta: { resourceType: 'Group'; created: string; lastModified: string; location: string };
}

export type ScimBody = Record<string, unknown>;

const isObject = (value: unknown): value is ScimBody =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

/** Attribute names are case-insensitive. */
function readAttribute(body: ScimBody, name: string): unknown {
  const key = Object.keys(body).find(candidate => candidate.toLowerCase() === name.toLowerCase());
  return key === undefined ? undefined : body[key];
}

const cut = (value: string, length = MAX_TEXT_LENGTH): string => value.trim().slice(0, length);

/** Some directories send booleans as text, such as "False". */
function readBoolean(value: unknown): boolean {
  if (typeof value === 'boolean') return value;
  const text = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (text !== 'true' && text !== 'false') throw new ScimError(400, '"active" must be true or false', 'invalidValue');
  return text === 'true';
}

// ─── Users ───────────────────────────────────────────────────────────────────

/** What a request wants to change. Undefined leaves the attribute as it is. */
export interface UserChanges {
  active?: boolean;
  externalId?: string | null;
  displayName?: string;
  jobTitle?: string | null;
  department?: string | null;
}

/** Only one name is stored, so its parts are read from it. */
export function splitName(displayName: string): { givenName: string; familyName: string } {
  const [givenName = '', ...others] = displayName.trim().split(/\s+/);
  return { givenName, familyName: others.join(' ') };
}

const CORE_PREFIX = /^urn:ietf:params:scim:schemas:core:2\.0:(user|group):/;
const DEPARTMENT = `${ENTERPRISE_USER}:department`.toLowerCase();

type Attributes = Map<string, unknown>;

/** A nested attribute can be written as an object or as a path such as "name.givenName". */
function setAttribute(attributes: Attributes, name: string, value: unknown): void {
  const key = name.trim().toLowerCase().replace(CORE_PREFIX, '');
  const separator = key === 'name' ? '.' : key === ENTERPRISE_USER.toLowerCase() ? ':' : null;
  if (!separator) {
    attributes.set(key, value);
  } else if (isObject(value)) {
    for (const [part, inner] of Object.entries(value)) attributes.set(`${key}${separator}${part.toLowerCase()}`, inner);
  }
}

function toUserChanges(attributes: Attributes, currentName: string): UserChanges {
  const changes: UserChanges = {};
  const text = (key: string): string | undefined => {
    const value = attributes.get(key);
    return typeof value === 'string' ? value.trim() : undefined;
  };
  // Null and an empty text both remove the attribute
  const optional = (key: string, length?: number): string | null | undefined =>
    !attributes.has(key) ? undefined : cut(text(key) ?? '', length) || null;

  if (attributes.has('active')) changes.active = readBoolean(attributes.get('active'));
  changes.externalId = optional('externalid', MAX_ID_LENGTH);
  changes.jobTitle = optional('title');
  changes.department = optional(DEPARTMENT);

  const given = text('name.givenname');
  const family = text('name.familyname');
  const current = splitName(currentName);
  const fromParts =
    given === undefined && family === undefined ? '' : `${given ?? current.givenName} ${family ?? current.familyName}`;
  changes.displayName = cut(text('displayname') || text('name.formatted') || fromParts) || undefined;
  return changes;
}

/** The attributes of a complete user, for POST and PUT. */
export function readUserChanges(body: ScimBody, currentName = ''): UserChanges {
  const attributes: Attributes = new Map();
  for (const [name, value] of Object.entries(body)) setAttribute(attributes, name, value);
  return toUserChanges(attributes, currentName);
}

/** The attributes a PATCH request changes. Those that are not kept here are ignored. */
export function readUserPatch(body: ScimBody, currentName: string): UserChanges {
  const attributes: Attributes = new Map();
  for (const { action, path, value } of readOperations(body)) {
    const next = action === 'remove' ? null : value;
    if (path) {
      setAttribute(attributes, path, next);
    } else if (isObject(value)) {
      for (const [name, inner] of Object.entries(value)) setAttribute(attributes, name, action === 'remove' ? null : inner);
    }
  }
  return toUserChanges(attributes, currentName);
}

/** The work address a new user is created with. */
export function readUserEmail(body: ScimBody): unknown {
  const emails = readAttribute(body, 'emails');
  const addresses = (Array.isArray(emails) ? emails : []).filter(isObject);
  const chosen = addresses.find(address => readAttribute(address, 'primary') === true) ?? addresses[0];
  return (chosen && readAttribute(chosen, 'value')) ?? readAttribute(body, 'userName');
}

// ─── Groups ──────────────────────────────────────────────────────────────────

export type ScimAction = 'add' | 'replace' | 'remove';

export interface GroupChanges {
  displayName?: string;
  externalId?: string | null;
  /** In the order they were sent. */
  members: Array<{ action: ScimAction; userIds: string[] | 'everybody' }>;
}

function readMemberIds(value: unknown): string[] {
  const ids = (Array.isArray(value) ? value : [value])
    .map(member => (isObject(member) ? readAttribute(member, 'value') : member))
    .filter((id): id is string => typeof id === 'string' && id.trim() !== '')
    .map(id => id.trim());
  return Array.from(new Set(ids));
}

function setGroupAttribute(changes: GroupChanges, action: ScimAction, name: string, value: unknown): void {
  const key = name.trim().replace(/^urn:ietf:params:scim:schemas:core:2\.0:group:/i, '');
  switch (key.toLowerCase()) {
    case 'displayname':
      changes.displayName = readGroupName(value);
      return;
    case 'externalid':
      changes.externalId = typeof value === 'string' && action !== 'remove' ? cut(value, MAX_ID_LENGTH) || null : null;
      return;
    case 'members': {
      const removesAll = action === 'remove' && (value === undefined || value === null);
      changes.members.push({ action, userIds: removesAll ? 'everybody' : readMemberIds(value) });
      return;
    }
  }
  const [, single] = /^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$/i.exec(key) ?? [];
  if (single) {
    changes.members.push({ action, userIds: [single.trim()] });
  } else if (/^members\b/i.test(key)) {
    // Ignoring it could leave somebody in a group they were removed from
    throw new ScimError(400, `Unsupported path "${cut(name)}". Use members or members[value eq "<id>"].`, 'invalidPath');
  }
}

function readGroupName(value: unknown): string {
  const name = typeof value === 'string' ? value.trim() : '';
  if (!name || name.length > MAX_GROUP_NAME_LENGTH) {
    throw new ScimError(400, `Group displayName must be 1 to ${MAX_GROUP_NAME_LENGTH} characters`, 'invalidValue');
  }
  return name;
}

/** A complete group, for POST and PUT. A PUT without members empties it. */
export function readGroup(body: ScimBody, currentName?: string): GroupChanges {
  const externalId = readAttribute(body, 'externalId');
  return {
    displayName: readGroupName(readAttribute(body, 'displayName') ?? currentName),
    ...(typeof externalId === 'string' ? { externalId: cut(externalId, MAX_ID_LENGTH) || null } : {}),
    members: [{ action: 'replace', userIds: readMemberIds(readAttribute(body, 'members') ?? []) }],
  };
}

export function readGroupPatch(body: ScimBody): GroupChanges {
  const changes: GroupChanges = { members: [] };
  for (const { action, path, value } of readOperations(body)) {
    if (path) setGroupAttribute(changes, action, path, value);
    else if (isObject(value)) {
      for (const [name, inner] of Object.entries(value)) setGroupAttribute(changes, action, name, inner);
    }
  }
  return changes;
}

// ─── Requests ────────────────────────────────────────────────────────────────

function readOperations(body: ScimBody): Array<{ action: ScimAction; path: string; value: unknown }> {
  const operations = readAttribute(body, 'Operations');
  if (!Array.isArray(operations)) throw new ScimError(400, 'A PATCH request needs a list of Operations', 'invalidSyntax');
  return operations.map(operation => {
    const action = isObject(operation) ? String(readAttribute(operation, 'op') ?? '').toLowerCase() : '';
    if (!isObject(operation) || (action !== 'add' && action !== 'replace' && action !== 'remove')) {
      throw new ScimError(400, 'Each operation must be "add", "replace" or "remove"', 'invalidSyntax');
    }
    const path = readAttribute(operation, 'path');
    return { action, path: typeof path === 'string' ? path.trim() : '', value: readAttribute(operation, 'value') };
  });
}

/** Understands `attribute eq "value"`, which is what directories use to look somebody up. */
export function readFilter<T extends string>(
  raw: unknown,
  attributes: readonly T[],
): { attribute: T; value: string } | null {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const [, name, quoted] = /^([\w.]+)\s+eq\s+("(?:[^"\\]|\\.)*")$/i.exec(raw.trim().slice(0, MAX_FILTER_LENGTH + 1)) ?? [];
  const attribute = attributes.find(candidate => candidate.toLowerCase() === name?.toLowerCase());
  let value: unknown;
  try {
    value = JSON.parse(quoted ?? '');
  } catch {
    // refused below
  }
  if (!attribute || typeof value !== 'string' || raw.trim().length > MAX_FILTER_LENGTH) {
    const supported = attributes.map(candidate => `${candidate} eq "..."`).join(', ');
    throw new ScimError(400, `Unsupported SCIM filter. Supported: ${supported}`, 'invalidFilter');
  }
  return { attribute, value: value.trim() };
}

/** The first result has the number 1. */
export function readPaging(query: { startIndex?: unknown; count?: unknown }): { startIndex: number; count: number } {
  const number = (raw: unknown, fallback: number): number => {
    const parsed = typeof raw === 'string' ? Number.parseInt(raw, 10) : NaN;
    return Number.isSafeInteger(parsed) ? parsed : fallback;
  };
  return {
    startIndex: Math.max(1, Math.min(number(query.startIndex, 1), 1_000_000)),
    count: Math.max(0, Math.min(number(query.count, 50), MAX_PAGE_SIZE)),
  };
}
