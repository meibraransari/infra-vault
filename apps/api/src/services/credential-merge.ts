/**
 * What a row of an imported file or a request does to the secret of a credential.
 *
 * A credential is stored as one text, as fields, or as fields together with a value that repeats
 * one or all of them. An update keeps this form and everything the file does not mention: whoever
 * imports may not be able to read the credential, and would not notice what gets lost.
 */

import type { CredentialType } from '../schemas/secret-schema';
import type { FileCredential } from '../utils/credential-file';
import { RequestError } from '../utils/client-error';
import { findMainField, MAIN_FIELDS, StoredSecret, withMainValue } from './secret-content';

export const isFilled = (value: unknown): boolean => value !== undefined && value !== null && value !== '';

/** What a row says about the secret. The only field of a variable is its value. */
export function readSecret(type: CredentialType, { value = '', fields = {} }: FileCredential): StoredSecret {
  const names = Object.keys(fields);
  if (type === 'ENV_VAR' && !value && names.length === 1 && typeof fields.value === 'string') {
    return { value: fields.value, payload: null };
  }
  return { value, payload: names.length > 0 ? fields : null };
}

/** The secret of a new credential. The form of GENERIC shows the value as one of the fields. */
export const newSecret = (type: CredentialType, { value, payload }: StoredSecret): StoredSecret =>
  type === 'GENERIC' && value ? { value, payload: { value, ...payload } } : { value, payload };

const ALL_FIELDS = Symbol('all fields');
/** Fields that can stand for the whole credential. */
const VALUE_FIELDS = [...MAIN_FIELDS, 'value'];

/** What the value next to fields repeats: one of them, all of them as JSON text, or nothing. */
export function findRepeated({ value, payload }: StoredSecret): string | typeof ALL_FIELDS | null {
  if (!value || !payload) return null;
  if (value === JSON.stringify(payload)) return ALL_FIELDS;
  const same = Object.keys(payload).filter(name => payload[name] === value);
  return VALUE_FIELDS.find(name => same.includes(name)) ?? (same.length === 1 ? same[0] : null);
}

/** In steps, so that nobody can find out the exact length of a secret that they may not read. */
const roughLength = (text: string): number => Math.ceil(text.length / 64) * 64;

export const sizeOfFields = (payload: StoredSecret['payload']): number =>
  Object.entries(payload ?? {}).reduce((size, [name, field]) => size + roughLength(name + JSON.stringify(field)), 0);

/** About how many characters a secret has. */
export function sizeOf(secret: StoredSecret): number {
  const size = sizeOfFields(secret.payload);
  // The text of all fields would give away the sum of their exact lengths
  return size + (findRepeated(secret) === ALL_FIELDS ? size : roughLength(secret.value));
}

interface MergeOptions {
  /** The value from the file is what programs get, so it has to be exactly that afterwards. */
  isForPrograms: boolean;
  /** Otherwise nothing may show whether the file has the stored value. */
  mayRead: boolean;
}

type MergeResult = { secret: StoredSecret; problem?: undefined } | { problem: string };

/** The complete secret after an update with this row, or why there cannot be one. */
export function mergeSecret(type: CredentialType, stored: StoredSecret, row: StoredSecret, options: MergeOptions): MergeResult {
  if (!stored.payload) return replaceText(type, stored, row);

  const repeated = findRepeated(stored);
  const hasOwnValue = Boolean(stored.value) && !repeated;
  // Of a variable with fields, programs get only the fields
  const takesValue = hasOwnValue && type !== 'ENV_VAR';
  const field = takesValue ? null : findValueField(type, stored.payload, repeated, options.isForPrograms);
  const isSame = row.value === withMainValue(stored).value;
  if (row.value && !takesValue && !field && !(isSame && options.mayRead)) {
    return {
      problem: options.isForPrograms
        ? 'This credential consists of several fields, which a .env file cannot change. Use a CSV or JSON file'
        : 'This credential consists of several fields. Fill in the field you want to change instead of "value"',
    };
  }

  const payload = { ...stored.payload, ...row.payload };
  let ownValue = hasOwnValue ? stored.value : '';
  if (row.value && !isSame) {
    if (field && !(row.payload && field in row.payload)) payload[field] = row.value;
    else if (!field || payload[field] !== row.value) ownValue = row.value;
  }
  if (ownValue || !repeated) return { secret: { value: ownValue, payload } };
  return { secret: { value: repeated === ALL_FIELDS ? JSON.stringify(payload) : String(payload[repeated] ?? ''), payload } };
}

/** What a request sends. Fields are complete, unlike the ones in a file: one that is missing was removed. */
export interface ContentChange {
  value?: string;
  payload?: Record<string, unknown>;
}

/**
 * The secret after a request changed it. A new value keeps the fields, and new fields keep a value of
 * its own: somebody who rotates the password of a database must not lose its host and user with it.
 */
export function changeSecret(type: CredentialType, stored: StoredSecret, { value, payload }: ContentChange): StoredSecret {
  if (payload) {
    if (value !== undefined) return { value, payload };
    // Fields replace a text completely. Programs must not go on getting the old one next to them.
    if (!stored.payload) return { value: isFilled(payload.value) ? String(payload.value) : '', payload };
    const repeated = findRepeated(stored);
    if (!repeated) return { value: stored.value, payload };
    return { value: repeated === ALL_FIELDS ? JSON.stringify(payload) : String(payload[repeated] ?? ''), payload };
  }
  if (!value || !stored.payload) return { value: value ?? stored.value, payload: stored.payload };
  const { secret, problem } = { secret: null, ...mergeSecret(type, stored, { value, payload: null }, { isForPrograms: false, mayRead: false }) };
  if (!secret) throw new RequestError(`${problem}`);
  return secret;
}

/** Where a new value belongs if the credential has none of its own. Null: there is no such field. */
function findValueField(
  type: CredentialType,
  payload: Record<string, unknown>,
  repeated: ReturnType<typeof findRepeated>,
  isForPrograms: boolean,
): string | null {
  if (type === 'ENV_VAR') return isFilled(payload.value) && !isForPrograms ? 'value' : null;
  if (typeof repeated === 'string') return repeated;
  // Programs get the text of all fields as the value, or if there is no main field
  if (isForPrograms) return repeated ? null : (findMainField(payload) ?? null);
  return findMainField(payload) ?? (isFilled(payload.value) ? 'value' : null);
}

/** The text can be anything, such as an address with the password in it. So fields alone cannot replace it. */
function replaceText(type: CredentialType, stored: StoredSecret, row: StoredSecret): MergeResult {
  if (!row.payload) return { secret: { value: row.value || stored.value, payload: null } };
  if (type === 'ENV_VAR') {
    return { problem: 'This variable has a single value. Fill in "value", or use another name for the fields' };
  }
  if (!row.value) {
    return { problem: 'This credential is stored as one text, which programs get. Fill in "value" as well, or use another name' };
  }
  return { secret: newSecret(type, row) };
}
