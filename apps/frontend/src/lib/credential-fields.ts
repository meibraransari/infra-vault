/** What a credential contains: one text, or fields, which can have a value of their own next to them. */
export interface CredentialContent {
  value: string;
  payload: Record<string, unknown> | null;
}

/** The place of that value among the texts of a form. No field can be called like this. */
export const OWN_VALUE = '\u0000value';
export const OWN_VALUE_LABEL = 'Value for programs';

/** Imported files and the API can store numbers, lists and objects, too. */
export const fieldText = (field: unknown): string =>
  field === null || field === undefined ? '' : typeof field === 'object' ? JSON.stringify(field) : String(field);

/** What programs get as the value, unless it only repeats one or all of the fields. */
function findOwnValue({ value, payload }: CredentialContent): string | null {
  if (!payload || !value || value === JSON.stringify(payload)) return null;
  return Object.values(payload).some(field => fieldText(field) === value) ? null : value;
}

/** Every field with its label, and the value of its own. Null: the credential is one text. */
export function listFields(content: CredentialContent): Array<{ key: string; label: string; text: string }> | null {
  if (!content.payload) return null;
  const fields = Object.entries(content.payload).map(([name, field]) => ({ key: name, label: name, text: fieldText(field) }));
  const own = findOwnValue(content);
  return own === null ? fields : [...fields, { key: OWN_VALUE, label: OWN_VALUE_LABEL, text: own }];
}

/** The texts a form starts with. One text belongs into the field "value" if the type has one. */
export function toFormTexts(content: CredentialContent, hasValueField = true): Record<string, string> {
  const fields = listFields(content);
  if (!fields) return { [hasValueField ? 'value' : OWN_VALUE]: content.value };
  return Object.fromEntries(fields.map(({ key, text }) => [key, text]));
}

/** An edited text as the kind of value the field had before. */
function toField(text: string, before: unknown): unknown {
  if (before !== undefined && fieldText(before) === text) return before;
  if (typeof before === 'number' && String(Number(text)) === text) return Number(text);
  if (typeof before === 'boolean' && ['true', 'false'].includes(text)) return text === 'true';
  if (typeof before === 'object' && before !== null) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed === 'object' && parsed !== null) return parsed;
    } catch {
      // Then it is a text from now on
    }
  }
  return text;
}

/** What to send for the texts of a form. */
export function fromFormTexts(
  texts: Record<string, string>,
  before: Record<string, unknown> | null,
): { value?: string; payload?: Record<string, unknown> } {
  const { [OWN_VALUE]: value, ...fields } = texts;
  const names = Object.keys(fields);
  return {
    ...(value === undefined ? {} : { value }),
    ...(names.length > 0 ? { payload: Object.fromEntries(names.map(name => [name, toField(fields[name], before?.[name])])) } : {}),
  };
}
