/**
 * The files credentials are imported from and exported to: CSV for spreadsheets, JSON, .env and the
 * encrypted .ivexport, which is the JSON document protected with a passphrase.
 *
 * Nothing here knows the database. Files contain secrets, so no message repeats the content of a
 * cell, and none of it may be logged.
 */

import { createCipheriv, createDecipheriv, randomBytes, scrypt } from 'crypto';
import { fieldNames, sampleFields } from '../config/credential-fields';
import { CREDENTIAL_TYPES, CredentialType, MAX_DETAILS, MAX_VALUE_LENGTH } from '../schemas/secret-schema';
import { CsvSyntaxError, parseCsv } from './csv';
import { countValues, findClosingQuote, MAX_NESTING } from './json';

export const TRANSFER_FORMATS = ['encrypted', 'json', 'csv', 'env'] as const;
export type TransferFormat = (typeof TRANSFER_FORMATS)[number];

export const FILE_EXTENSIONS: Record<TransferFormat, string> = {
  encrypted: 'ivexport',
  json: 'json',
  csv: 'csv',
  env: 'env',
};

export const MAX_CREDENTIALS_PER_FILE = 5_000;
/** Largest export before encryption. Encryption and base64 make it about a third longer. */
export const MAX_DOCUMENT_BYTES = 5 * 1024 * 1024;
/** Largest file that can be imported, so every export can be imported again. */
export const MAX_FILE_LENGTH = 7 * 1024 * 1024;
/** More than fit into MAX_DOCUMENT_BYTES the way exports are written. */
const MAX_JSON_VALUES = 1_000_000;

/** One credential the way a file describes it. What the file leaves empty is undefined. */
export interface FileCredential {
  project?: string;
  environment?: string;
  folder?: string;
  name?: string;
  type?: string;
  description?: string;
  metadata?: Record<string, unknown>;
  value?: string;
  fields?: Record<string, unknown>;
}

export interface FileRow {
  /** Row of the spreadsheet, line of the .env file or entry of the JSON list, counted from 1. */
  position: number;
  credential: FileCredential;
  problems: string[];
  hints: string[];
}

export interface CredentialFile {
  format: TransferFormat;
  rows: FileRow[];
  /** What the user should know about the file as a whole. */
  notes: string[];
  /** The export this file comes from. Only encrypted files prove it. */
  exportId?: string;
}

/** Why an import or export is not possible. The message is meant for the user. */
export class TransferError extends Error {
  constructor(
    message: string,
    readonly code = 'FILE_NOT_READABLE',
    readonly status = 422,
  ) {
    super(message);
  }
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const RESERVED_NAMES = new Set(['__proto__', 'constructor', 'prototype']);

/** Only the encrypted secret can hold a NUL character. */
const SECRET_KEYS = ['value', 'fields', 'otherFields'];

/** Notes in the row why details from a file cannot be used, or what they lose. Returns whether they can be used. */
function acceptDetails(row: FileRow, key: string, details: unknown): boolean {
  let isRounded = false;

  const visit = (value: unknown, nesting: number): string | null => {
    if (typeof value === 'string') {
      const isStorable = !/\p{Cs}/u.test(value) && (SECRET_KEYS.includes(key) || !value.includes('\0'));
      return isStorable ? null : 'has characters that cannot be stored';
    }
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) return 'has a number that is too large. Put it in quotation marks';
      isRounded ||= Number.isInteger(value) && !Number.isSafeInteger(value);
    }
    if (typeof value !== 'object' || value === null) return null;
    if (nesting >= MAX_NESTING) return 'is nested too deeply';
    for (const [name, detail] of Object.entries(value)) {
      if (RESERVED_NAMES.has(name)) return `uses the reserved name "${name}"`;
      const problem = visit(name, nesting) ?? visit(detail, nesting + 1);
      if (problem) return problem;
    }
    return null;
  };

  const problem = visit(details, 0);
  if (problem) row.problems.push(`"${key}" ${problem}`);
  else if (isRounded) row.hints.push(`"${key}" has a number with so many digits that the last ones are lost. Put it in quotation marks`);
  return !problem;
}

// ─── Encrypted files ────────────────────────────────────────────────────────

const SEALED_FORMAT = 'infra-vault-export';
const KDF = { name: 'scrypt', N: 65_536, r: 8, p: 2 } as const;
const CIPHER = 'aes-256-gcm';

export const MIN_PASSPHRASE_LENGTH = 12;
export const MAX_PASSPHRASE_LENGTH = 256;

function deriveKey(passphrase: string, salt: Buffer): Promise<Buffer> {
  const { N, r, p } = KDF;
  // The same characters can be encoded in several ways, depending on the keyboard and system
  const password = passphrase.normalize('NFKC');
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 32, { N, r, p, maxmem: 256 * N * r }, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

/** Everything outside the ciphertext, authenticated together with it. */
const sealedHeader = (exportId: string, createdAt: string, salt: string) => ({
  format: SEALED_FORMAT,
  version: 1,
  exportId,
  createdAt,
  kdf: { ...KDF, salt },
});

export async function sealDocument(document: string, passphrase: string, exportId: string): Promise<string> {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const header = sealedHeader(exportId, new Date().toISOString(), salt.toString('base64'));
  const key = await deriveKey(passphrase, salt);
  try {
    const cipher = createCipheriv(CIPHER, key, iv, { authTagLength: 16 });
    cipher.setAAD(Buffer.from(JSON.stringify(header), 'utf8'));
    const data = Buffer.concat([cipher.update(document, 'utf8'), cipher.final()]);
    return JSON.stringify(
      {
        ...header,
        cipher: { name: CIPHER, iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64') },
        data: data.toString('base64'),
      },
      null,
      2,
    );
  } finally {
    key.fill(0);
  }
}

async function openSealedDocument(sealed: Record<string, unknown>, passphrase: string | undefined): Promise<string> {
  const { exportId, createdAt, kdf, cipher, data } = sealed;
  if (sealed.version !== 1) {
    throw new TransferError('This file was made by a newer version of Infra Vault.');
  }
  const text = (value: unknown): value is string => typeof value === 'string';
  if (!text(exportId) || !text(createdAt) || !text(data) || !isObject(kdf) || !isObject(cipher)) {
    throw new TransferError('This export file is incomplete.');
  }
  // Costs from a file are never used: they could make the server work for hours
  const isKnownKdf = kdf.name === KDF.name && kdf.N === KDF.N && kdf.r === KDF.r && kdf.p === KDF.p;
  if (!isKnownKdf || cipher.name !== CIPHER || !text(kdf.salt) || !text(cipher.iv) || !text(cipher.tag)) {
    throw new TransferError('This export file uses an encryption that is not supported.');
  }
  if (!passphrase) {
    throw new TransferError('This file is encrypted. Enter the passphrase it was exported with.', 'PASSPHRASE_REQUIRED');
  }

  const key = await deriveKey(passphrase, Buffer.from(kdf.salt, 'base64'));
  try {
    const decipher = createDecipheriv(CIPHER, key, Buffer.from(cipher.iv, 'base64'), { authTagLength: 16 });
    decipher.setAAD(Buffer.from(JSON.stringify(sealedHeader(exportId, createdAt, kdf.salt)), 'utf8'));
    decipher.setAuthTag(Buffer.from(cipher.tag, 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]).toString('utf8');
  } catch {
    throw new TransferError('The passphrase is wrong, or the file was changed or damaged.', 'WRONG_PASSPHRASE');
  } finally {
    key.fill(0);
  }
}

// ─── JSON ───────────────────────────────────────────────────────────────────

function assertCount(count: number): void {
  if (count <= MAX_CREDENTIALS_PER_FILE) return;
  throw new TransferError(
    `This file has more than ${MAX_CREDENTIALS_PER_FILE} credentials. Split it into several files.`,
    'FILE_TOO_LARGE',
  );
}

const JSON_FORMAT = 'infra-vault-credentials';
const TEXT_KEYS = ['project', 'environment', 'folder', 'name', 'type', 'description', 'value'] as const;
const OBJECT_KEYS = ['metadata', 'fields'] as const;
const ENTRY_KEYS = new Set<string>([...TEXT_KEYS, ...OBJECT_KEYS, 'example']);
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

/** `count` is for the whole file. */
function assertDetails(count: number): void {
  if (count <= MAX_JSON_VALUES) return;
  throw new TransferError('This file has too many details. Split it into several files.', 'FILE_TOO_LARGE');
}

/** JSON.parse() quotes the text around a mistake, which can be a secret. Only the place is kept. */
function parseJson(text: string): unknown {
  assertDetails(countValues(text));
  try {
    return JSON.parse(text);
  } catch (err) {
    const place = /\(line \d+ column \d+\)/.exec((err as Error).message)?.[0];
    throw new TransferError(`This file is not valid JSON${place ? ` ${place}` : ''}.`);
  }
}

function readJsonEntry(entry: unknown, position: number): FileRow {
  const row: FileRow = { position, credential: {}, problems: [], hints: [] };
  if (!isObject(entry)) {
    row.problems.push('This entry is not an object with "name", "type" and so on');
    return row;
  }
  const unknown = Object.keys(entry).filter(key => !ENTRY_KEYS.has(key));
  if (unknown.length > 0) {
    row.problems.push(
      `These keys are not known: ${unknown.slice(0, 5).map(shorten).join(', ')}. Extra details belong into "fields" or "metadata"`,
    );
  }
  // What has a problem is left out, because it is looked up in the database before the row is refused
  for (const key of TEXT_KEYS) {
    const value = entry[key];
    if (value === undefined || value === null) continue;
    if (typeof value !== 'string') row.problems.push(`"${key}" has to be text in quotation marks`);
    else if (acceptDetails(row, key, value)) row.credential[key] = (key === 'value' ? value : value.trim()) || undefined;
  }
  for (const key of OBJECT_KEYS) {
    const value = entry[key];
    if (value === undefined || value === null) continue;
    if (!isObject(value)) row.problems.push(`"${key}" has to be an object`);
    else if (acceptDetails(row, key, value) && Object.keys(value).length > 0) row.credential[key] = value;
  }
  return row;
}

function readJson(root: unknown): CredentialFile {
  const document = isObject(root) ? root : {};
  const entries = Array.isArray(root) ? root : document.credentials;
  if (!Array.isArray(entries) || (document.format ?? JSON_FORMAT) !== JSON_FORMAT) {
    throw new TransferError(
      'This JSON file is not a list of credentials. Download the JSON template to see how it has to look.',
    );
  }
  if ((document.version ?? 1) !== 1) {
    throw new TransferError('This file was made by a newer version of Infra Vault.');
  }
  const isExample = (entry: unknown) => isObject(entry) && entry.example === true;
  const examples = entries.filter(isExample).length;
  assertCount(entries.length - examples);
  return {
    format: 'json',
    rows: entries.flatMap((entry, index) => (isExample(entry) ? [] : [readJsonEntry(entry, index + 1)])),
    notes: examples > 0 ? [`${examples} example ${examples === 1 ? 'entry was' : 'entries were'} left out.`] : [],
    ...(typeof document.exportId === 'string' && UUID.test(document.exportId) ? { exportId: document.exportId } : {}),
  };
}

const jsonDocument = (extra: Record<string, unknown>, credentials: unknown[]): string =>
  `${JSON.stringify({ format: JSON_FORMAT, version: 1, ...extra, credentials }, null, 2)}\n`;

export const writeJson = (credentials: FileCredential[], exportId: string): string =>
  jsonDocument({ exportId, exportedAt: new Date().toISOString() }, credentials);

// ─── CSV ────────────────────────────────────────────────────────────────────

const PLACE_COLUMNS = ['project', 'environment', 'folder', 'name', 'type'] as const;
const METADATA_COLUMNS = ['owner', 'rotationDays', 'classification'] as const;
const BASE_COLUMNS = [...PLACE_COLUMNS, 'description', ...METADATA_COLUMNS, 'value'] as const;
const REST_COLUMNS = ['otherFields', 'otherMetadata'] as const;
const isPlaceColumn = (column: string): boolean => (PLACE_COLUMNS as readonly string[]).includes(column);
/** The template for all types has about 100. */
const MAX_COLUMNS = 300;

const simplify = (heading: string): string => heading.toLowerCase().replace(/[\s_-]+/g, '');

/** Every column a file may have, by its simplified heading. Upper case, spaces, "_" and "-" do not matter. */
const KNOWN_COLUMNS = new Map<string, string>([
  ...CREDENTIAL_TYPES.flatMap(type => fieldNames(type).map((name): [string, string] => [simplify(name), name])),
  ...[...BASE_COLUMNS, ...REST_COLUMNS].map((name): [string, string] => [simplify(name), name]),
  ['env', 'environment'],
  ['folderpath', 'folder'],
  ['credentialtype', 'type'],
]);

/** Names from the file are repeated in messages, but not at any length. */
export const shorten = (text: string): string => `"${text.length > 24 ? `${text.slice(0, 24)}…` : text}"`;

/**
 * Spreadsheets run cells that start with one of these characters as a formula. Such cells get an
 * apostrophe in front, which the import takes away again. Cells that already have one get another,
 * so that every value comes back exactly as it was.
 */
const guardCell = (cell: string): string => (/^'*\s*[=+\-@\t\r]/.test(cell) ? `'${cell}` : cell);
const isGuarded = (cell: string): boolean => /^'+\s*[=+\-@\t\r]/.test(cell);

const isRotationDays = (days: unknown): days is number => Number.isInteger(days) && Number(days) >= 0 && Number(days) <= 3650;

const looksDamaged = (text: string): boolean => text.includes('\uFFFD');
const looksShortened = (text: string): boolean => /^\d([.,]\d+)?E\+\d+$/i.test(text);

/** Spreadsheets save rows with empty cells at the end. A small file can have hundreds of thousands of them. */
function withoutEmptyEnd(cells: string[]): string[] {
  let { length } = cells;
  while (length > 0 && !cells[length - 1].trim()) length -= 1;
  return cells.slice(0, length);
}

function readHeading(cells: string[], table: string[][]): string[] {
  if (cells.length > MAX_COLUMNS) {
    throw new TransferError(
      `This file has more than ${MAX_COLUMNS} columns. The first line has to contain the headings, as in the template.`,
    );
  }
  const columns = cells.map((cell, index) => {
    const heading = cell.trim();
    if (heading) return KNOWN_COLUMNS.get(simplify(heading)) ?? heading;
    if (table.some(row => row[index]?.trim())) {
      throw new TransferError(`Column ${index + 1} has content but no heading.`);
    }
    return '';
  });

  if (!columns.includes('name')) {
    throw new TransferError(
      'This file has no "name" column. The first line has to contain the headings, as in the template.',
    );
  }
  const unknown = columns.filter(column => column && KNOWN_COLUMNS.get(simplify(column)) !== column);
  if (unknown.length > 0) {
    throw new TransferError(
      `These columns are not known: ${unknown.slice(0, 8).map(shorten).join(', ')}. Rename them as in the template, or put their content into "otherFields".`,
    );
  }
  const repeated = columns.filter((column, index) => column && columns.indexOf(column) !== index);
  if (repeated.length > 0) {
    throw new TransferError(`This column appears more than once: ${shorten(repeated[0])}.`);
  }
  return columns;
}

function readJsonCell(row: FileRow, column: string, cell: string): Record<string, unknown> {
  if (countValues(cell) > MAX_DETAILS) {
    row.problems.push(`"${column}" has more than ${MAX_DETAILS} details`);
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(cell);
  } catch {
    // answered below, without the text that JSON.parse() quotes
  }
  if (isObject(parsed)) return acceptDetails(row, column, parsed) ? parsed : {};
  row.problems.push(`"${column}" has to be a JSON object such as {"key":"value"}`);
  return {};
}

function readCsvRow(columns: string[], cells: string[], position: number): FileRow {
  const row: FileRow = { position, credential: {}, problems: [], hints: [] };
  const { credential } = row;
  const fields: Record<string, unknown> = {};
  const metadata: Record<string, unknown> = {};

  if (cells.length > columns.length) row.problems.push('This row has more cells than there are headings');
  columns.forEach((column, index) => {
    const cell = cells[index] ?? '';
    const text = cell.trim();
    if (!column || !text) return;
    if (looksDamaged(cell)) {
      row.problems.push(`"${column}" has damaged characters. Save the file as "CSV UTF-8"`);
    }

    if (column === 'otherFields') Object.assign(fields, readJsonCell(row, column, text));
    else if (column === 'otherMetadata') Object.assign(metadata, readJsonCell(row, column, text));
    else if (column === 'rotationDays') {
      const days = Number(text);
      if (isRotationDays(days)) metadata.rotationDays = days;
      else row.problems.push('"rotationDays" has to be a whole number of days from 0 to 3650');
    } else if (column === 'owner' || column === 'classification') metadata[column] = text;
    else if (column === 'description' || isPlaceColumn(column)) {
      credential[column as 'description'] = text;
    } else {
      // A secret: spaces at the ends can be part of it, but are mostly a mistake
      if (cell !== text && !/^-----BEGIN /.test(text)) row.hints.push(`"${column}" begins or ends with a space or line break`);
      if (looksShortened(text)) row.hints.push(`"${column}" looks like a long number that the spreadsheet has shortened`);
      if (column === 'value') credential.value = cell;
      else fields[column] = cell;
    }
  });

  if (Object.keys(fields).length > 0) credential.fields = fields;
  if (Object.keys(metadata).length > 0) credential.metadata = metadata;
  return row;
}

function readCsv(text: string): CredentialFile {
  let table: string[][];
  try {
    table = parseCsv(text).map(withoutEmptyEnd);
  } catch (err) {
    if (err instanceof CsvSyntaxError) throw new TransferError(err.message);
    throw err;
  }
  const isBlank = (cells: string[]) => cells.length === 0;
  const startsWithHash = (cells: string[]) => cells[0].trim().startsWith('#');

  const headingIndex = table.findIndex(cells => !isBlank(cells) && !startsWithHash(cells));
  if (headingIndex < 0) throw new TransferError('This file is empty.');
  const columns = readHeading(table[headingIndex], table.slice(headingIndex + 1));
  // Only where a credential cannot start with "#" itself: a secret in the first column can
  const hasComments = isPlaceColumn(columns[0]);
  const jsonCells = REST_COLUMNS.map(column => columns.indexOf(column));

  let comments = 0;
  let details = 0;
  let unguarded = 0;
  const rows: FileRow[] = [];
  table.slice(headingIndex + 1).forEach((cells, index) => {
    if (isBlank(cells)) return;
    if (hasComments && startsWithHash(cells)) {
      comments += 1;
      return;
    }
    const plain = cells.map(cell => {
      if (!isGuarded(cell)) return cell;
      unguarded += 1;
      return cell.slice(1);
    });
    assertCount(rows.length + 1);
    for (const at of jsonCells) details += countValues(plain[at] ?? '');
    assertDetails(details);
    rows.push(readCsvRow(columns, plain, headingIndex + index + 2));
  });

  const notes: string[] = [];
  if (comments > 0) notes.push(`${comments} ${comments === 1 ? 'row that starts' : 'rows that start'} with # left out.`);
  if (unguarded > 0) {
    notes.push(
      `In ${unguarded} ${unguarded === 1 ? 'cell' : 'cells'} the apostrophe at the beginning was removed. Exports add it before = + - and @, so that spreadsheets do not run the text as a formula.`,
    );
  }
  return { format: 'csv', rows, notes };
}

function writeCsvLines(lines: string[][]): string {
  const quote = (cell: string) => (/[",;\t\r\n]|^\s|\s$/.test(cell) ? `"${cell.replace(/"/g, '""')}"` : cell);
  // The mark at the beginning tells spreadsheet programs that the file is UTF-8
  return `\uFEFF${lines.map(cells => cells.map(quote).join(',')).join('\r\n')}\r\n`;
}

const csvColumns = (types: CredentialType[]): string[] => [
  ...BASE_COLUMNS,
  ...new Set(types.flatMap(fieldNames).filter(name => name !== 'value')),
  ...REST_COLUMNS,
];

function writeCsvRow(columns: string[], { metadata = {}, fields = {}, ...credential }: FileCredential): string[] {
  const cells: Record<string, string | undefined> = { ...credential };

  const otherMetadata = { ...metadata };
  for (const key of METADATA_COLUMNS) {
    const detail = metadata[key];
    const fits = key === 'rotationDays' ? isRotationDays(detail) : typeof detail === 'string' && detail.trim() === detail;
    if (!fits || detail === '') continue;
    cells[key] = String(detail);
    delete otherMetadata[key];
  }

  // Columns hold text. Anything else, and names that the type does not have, keeps its form as JSON.
  const otherFields = { ...fields };
  const known = fieldNames(credential.type as CredentialType);
  for (const [key, detail] of Object.entries(fields)) {
    if (typeof detail !== 'string' || !detail.trim() || !known.includes(key)) continue;
    if (key === 'value' && credential.value && credential.value !== detail) continue;
    cells[key] = detail;
    delete otherFields[key];
  }
  if (Object.keys(otherFields).length > 0) cells.otherFields = JSON.stringify(otherFields);
  if (Object.keys(otherMetadata).length > 0) cells.otherMetadata = JSON.stringify(otherMetadata);
  return columns.map(column => guardCell(cells[column] ?? ''));
}

export function writeCsv(credentials: FileCredential[]): string {
  const used = new Set(credentials.map(credential => credential.type));
  const columns = csvColumns(CREDENTIAL_TYPES.filter(type => used.has(type)));
  return writeCsvLines([columns, ...credentials.map(credential => writeCsvRow(columns, credential))]);
}

// ─── .env ───────────────────────────────────────────────────────────────────

const ENV_LINE = /^\s*(?:export\s+)?([\w.:-]+)\s*=[ \t]*/;

/** A comment behind an unquoted value starts at the first "#" that follows a space. */
function withoutComment(text: string): string {
  for (let at = text.indexOf('#'); at >= 0; at = text.indexOf('#', at + 1)) {
    if (at > 0 && /\s/.test(text[at - 1])) return text.slice(0, at);
  }
  return text;
}

/** Not "\t": other programs keep it, so that "C:\temp" stays a path. */
const ENV_ESCAPES: Record<string, string> = { n: '\n', r: '\r', '\\': '\\', '"': '"', $: '$', '`': '`' };

function countLineBreaks(text: string): number {
  let count = 0;
  for (let at = 0; at < text.length; at += 1) {
    if (text[at] === '\n' || (text[at] === '\r' && text[at + 1] !== '\n')) count += 1;
  }
  return count;
}

function readEnv(text: string): CredentialFile {
  const rows: FileRow[] = [];
  const lineBreak = /\r\n|\r|\n|$/g;
  const endOfLine = (from: number) => {
    lineBreak.lastIndex = from;
    const { index, 0: characters } = lineBreak.exec(text)!;
    return { end: index, next: index + characters.length };
  };

  let lineNumber = 0;
  for (let at = 0; at < text.length; ) {
    const lineStart = at;
    const { end, next } = endOfLine(at);
    const line = text.slice(at, end);
    at = next;
    lineNumber += 1;
    if (!line.trim() || line.trim().startsWith('#')) continue;

    assertCount(rows.length + 1);
    // Without a type: the line can also stand for the password of a database
    const row: FileRow = { position: lineNumber, credential: {}, problems: [], hints: [] };
    rows.push(row);
    const start = ENV_LINE.exec(line);
    if (!start) {
      row.problems.push('This line is not in the form NAME=value');
      continue;
    }
    row.credential.name = start[1];

    const quote = line[start[0].length];
    let value: string;
    if (quote !== '"' && quote !== "'" && quote !== '`') {
      value = withoutComment(line.slice(start[0].length)).trim();
    } else {
      // A quoted value can go on for several lines
      const from = lineStart + start[0].length + 1;
      // Only double quotes know escaped ones
      const closing = quote === '"' ? findClosingQuote(text, from) : text.indexOf(quote, from);
      if (closing < 0) {
        row.problems.push('The quotation mark is never closed');
        break;
      }
      value = text.slice(from, closing);
      lineNumber += countLineBreaks(value);
      // A longer one is refused later, even if every character in it is escaped
      if (quote === '"' && value.length <= 2 * MAX_VALUE_LENGTH) {
        value = value.replace(/\\([\s\S])/g, (both, c: string) => ENV_ESCAPES[c] ?? both);
      }

      const rest = endOfLine(closing + 1);
      if (!/^\s*(#|$)/.test(text.slice(closing + 1, rest.end))) row.problems.push('There is text after the closing quotation mark');
      at = rest.next;
    }
    if (looksDamaged(value)) row.problems.push('This line has damaged characters. Save the file as UTF-8');
    row.credential.value = value || undefined;
  }
  return { format: 'env', rows, notes: [] };
}

function envValue(value: string): string {
  if (/^[A-Za-z0-9_./:@%+,=-]*$/.test(value)) return value;
  if (!/['\r\n]/.test(value)) return `'${value}'`;
  const escaped = value.replace(/[\\"$`]/g, '\\$&').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
  return `"${escaped}"`;
}

export function writeEnv(variables: Record<string, string>, heading: string): string {
  const lines = Object.entries(variables).map(([name, value]) => {
    // A name with a line break would add variables of its own
    if (!/^[\w.-]+$/.test(name)) {
      throw new TransferError(`${shorten(name)} cannot be the name of a variable in a .env file.`, 'EXPORT_NOT_POSSIBLE');
    }
    return `${name}=${envValue(value)}`;
  });
  return `# ${heading.replace(/[\r\n]+/g, ' ')}\n${lines.join('\n')}\n`;
}

// ─── Any file ───────────────────────────────────────────────────────────────

/** Finds out what kind of file this is and reads it. Throws TransferError when it cannot be used. */
export async function readCredentialFile(content: string, passphrase?: string): Promise<CredentialFile> {
  if (content.length > MAX_FILE_LENGTH) throw new TransferError('This file is too large.', 'FILE_TOO_LARGE');
  const text = content.replace(/^\uFEFF/, '');
  if (!text.trim()) throw new TransferError('This file is empty.');
  if (text.startsWith('PK\u0003\u0004')) {
    throw new TransferError('This is an Excel workbook. In Excel choose "Save as" and the type "CSV UTF-8", then import that file.');
  }
  if (/[\0\p{Cs}]/u.test(text)) {
    throw new TransferError('This is not a text file in UTF-8. Save it as "CSV UTF-8" and try again.');
  }

  let file: CredentialFile;
  if (/^\s*[{[]/.test(text)) {
    let root = parseJson(text);
    const isSealed = isObject(root) && root.format === SEALED_FORMAT;
    if (isSealed) root = parseJson(await openSealedDocument(root as Record<string, unknown>, passphrase));
    file = { ...readJson(root), ...(isSealed ? { format: 'encrypted' as const } : {}) };
  } else {
    const firstLine = /^[^\S\r\n]*[^\s#].*/m.exec(text)?.[0] ?? '';
    file = ENV_LINE.test(firstLine) ? readEnv(text) : readCsv(text);
  }

  if (file.rows.length === 0) {
    throw new TransferError(['There are no credentials in this file.', ...file.notes].join(' '));
  }
  return file;
}

// ─── Template ───────────────────────────────────────────────────────────────

const HOW_TO = [
  'One credential per row. Rows that start with # are ignored, also the examples below.',
  'project and environment can stay empty: then the ones you choose in the app are used. Folders are created for you, for example databases/main.',
  'Fill in the columns of the type you use. The examples show which ones belong together.',
];

export function writeTemplate(format: 'csv' | 'json', types: CredentialType[]): string {
  const samples = types.map((type): FileCredential => {
    const { value, ...others } = sampleFields(type);
    const fields = Object.entries(others).filter(([, sample]) => sample);
    return {
      project: 'My Project',
      environment: 'production',
      folder: 'databases/main',
      name: type === 'ENV_VAR' ? 'DATABASE_URL' : `${type}_MAIN`,
      type,
      description: 'What this is used for',
      metadata: { owner: 'platform-team', rotationDays: 90, classification: 'CONFIDENTIAL' },
      ...(value ? { value } : {}),
      ...(fields.length > 0 ? { fields: Object.fromEntries(fields) } : {}),
    };
  });
  if (format === 'json') {
    return jsonDocument(
      { help: ['Entries with "example": true are ignored.', HOW_TO[1]] },
      samples.map(sample => ({ example: true, ...sample })),
    );
  }

  const columns = csvColumns(types);
  const rows = samples.map(sample => writeCsvRow(columns, sample)).map(([project, ...cells]) => [`# ${project}`, ...cells]);
  return writeCsvLines([columns, ...HOW_TO.map(line => [`# ${line}`]), ...rows]);
}
