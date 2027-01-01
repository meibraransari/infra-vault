/**
 * What is encrypted as the content of a credential: one text, or fields, which can have a value next to them.
 */

const STRUCTURED_PREFIX = '__INFRA_VAULT_JSON__:';

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export function encodeSecretPayload(value = '', payload?: Record<string, unknown> | null): string {
  if (payload && Object.keys(payload).length > 0) {
    return `${STRUCTURED_PREFIX}${JSON.stringify({ value, payload })}`;
  }
  // A text that looks like the structured form would come back as something else
  return value.startsWith(STRUCTURED_PREFIX) ? `${STRUCTURED_PREFIX}${JSON.stringify({ value, payload: null })}` : value;
}

export interface StoredSecret {
  value: string;
  payload: Record<string, unknown> | null;
}

/** What is stored. The value of a structured credential can be empty, see withMainValue(). */
export function parseStoredSecret(decrypted: string): StoredSecret {
  const asText = { value: decrypted, payload: null };
  if (!decrypted.startsWith(STRUCTURED_PREFIX)) return asText;
  try {
    const { value, payload } = JSON.parse(decrypted.slice(STRUCTURED_PREFIX.length)) as Record<string, unknown>;
    return typeof value === 'string' && (payload === null || isRecord(payload)) ? { value, payload } : asText;
  } catch {
    return asText;
  }
}

export const MAIN_FIELDS = ['password', 'secretAccessKey', 'apiKey', 'token', 'privateKey', 'uri'];

/** The field that represents a structured credential without a value of its own. */
export const findMainField = (payload: Record<string, unknown>): string | undefined =>
  MAIN_FIELDS.find(field => payload[field] !== null && payload[field] !== undefined);

export function withMainValue({ value, payload }: StoredSecret): StoredSecret {
  if (value || !payload) return { value, payload };
  const field = findMainField(payload);
  return { value: field ? String(payload[field]) : JSON.stringify(payload), payload };
}

export const decodeSecretPayload = (decrypted: string): StoredSecret => withMainValue(parseStoredSecret(decrypted));
