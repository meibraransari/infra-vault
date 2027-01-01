import { describe, expect, it } from 'vitest';
import type { CredentialType } from '../schemas/secret-schema';
import type { FileCredential } from '../utils/credential-file';
import { changeSecret, ContentChange, mergeSecret, newSecret, readSecret, sizeOf } from './credential-merge';
import { StoredSecret, withMainValue } from './secret-content';

const LOGIN = { username: 'me', password: 'old', url: 'https://x' };
const CLOUD = { clientId: 'id', clientSecret: 'old' };
const text = (value: string): StoredSecret => ({ value, payload: null });
const fields = (payload: Record<string, unknown>, value = ''): StoredSecret => ({ value, payload });
const allOf = (payload: Record<string, unknown>) => fields(payload, JSON.stringify(payload));

function update(type: CredentialType, stored: StoredSecret, row: FileCredential, options = {}) {
  const before = JSON.stringify(stored);
  const result = mergeSecret(type, stored, readSecret(type, row), { isForPrograms: false, mayRead: true, ...options });
  expect(JSON.stringify(stored)).toBe(before);
  return result.problem ?? result.secret;
}
const SEVERAL_FIELDS = expect.stringMatching(/^This credential consists of several fields/);
const ONE_TEXT = 'This credential is stored as one text, which programs get. Fill in "value" as well, or use another name';

describe('an update from a file', () => {
  const cases: Array<[string, CredentialType, StoredSecret, FileCredential, StoredSecret | string]> = [
    // One text
    ['a new text', 'PASSWORD', text('old'), { value: 'new' }, text('new')],
    ['only a description', 'PASSWORD', text('old'), {}, text('old')],
    ['the main field for a text', 'POSTGRES', text('postgres://me:old@db/shop'), { fields: { password: 'new' } }, ONE_TEXT],
    ['all required fields for a text', 'OAUTH', text('old'), { fields: { ...CLOUD, clientSecret: 'new' } }, ONE_TEXT],
    ['a value and fields for a text', 'POSTGRES', text('old'), { value: 'new', fields: { password: 'p' } }, fields({ password: 'p' }, 'new')],
    ['a value and a note for a text', 'GENERIC', text('old'), { value: 'new', fields: { notes: 'n' } }, fields({ value: 'new', notes: 'n' }, 'new')],
    ['the field of a variable', 'ENV_VAR', text('old'), { fields: { value: 'new' } }, text('new')],
    ['several fields for a variable', 'ENV_VAR', text('old'), { fields: { A: '1', B: '2' } }, expect.stringMatching(/^This variable has a single value/)],
    // Fields, the way the web app stores them
    ['one field', 'PASSWORD', fields(LOGIN), { fields: { password: 'new' } }, fields({ ...LOGIN, password: 'new' })],
    ['a value for the main field', 'PASSWORD', fields(LOGIN), { value: 'new' }, fields({ ...LOGIN, password: 'new' })],
    ['a value that repeats the new field', 'PASSWORD', fields(LOGIN), { value: 'new', fields: { password: 'new' } }, fields({ ...LOGIN, password: 'new' })],
    ['a value beside the new field', 'PASSWORD', fields(LOGIN), { value: 'v', fields: { password: 'new' } }, fields({ ...LOGIN, password: 'new' }, 'v')],
    ['a value for a note', 'GENERIC', fields({ value: 'old', notes: 'n' }), { value: 'new' }, fields({ value: 'new', notes: 'n' })],
    ['a value that belongs nowhere', 'OAUTH', fields(CLOUD), { value: 'new' }, SEVERAL_FIELDS],
    ['a value for several variables', 'ENV_VAR', fields({ A: '1', B: '2' }), { value: 'new' }, SEVERAL_FIELDS],
    ['one more variable', 'ENV_VAR', fields({ A: '1' }), { fields: { B: '2' } }, fields({ A: '1', B: '2' })],
    // Programs do not get the value beside them
    ['a value beside several variables', 'ENV_VAR', fields({ password: '1', B: '2' }, 'own'), { value: 'new' }, SEVERAL_FIELDS],
    ['one variable beside a value', 'ENV_VAR', fields({ A: '1' }, 'own'), { fields: { A: '2' } }, fields({ A: '2' }, 'own')],
    ['the variable called value', 'ENV_VAR', fields({ value: '1', B: '2' }), { value: 'new' }, fields({ value: 'new', B: '2' })],
    // Fields and a value that repeats one of them
    ['the value of a copy', 'PASSWORD', fields(LOGIN, 'old'), { value: 'new' }, fields({ ...LOGIN, password: 'new' }, 'new')],
    ['the field of a copy', 'PASSWORD', fields(LOGIN, 'old'), { fields: { password: 'new' } }, fields({ ...LOGIN, password: 'new' }, 'new')],
    ['the field, with the old copy', 'PASSWORD', fields(LOGIN, 'old'), { value: 'old', fields: { password: 'new' } }, fields({ ...LOGIN, password: 'new' }, 'new')],
    ['another field', 'PASSWORD', fields(LOGIN, 'old'), { fields: { url: 'https://y' } }, fields({ ...LOGIN, url: 'https://y' }, 'old')],
    ['a copy of a field with any name', 'OAUTH', fields(CLOUD, 'old'), { fields: { clientSecret: 'new' } }, fields({ ...CLOUD, clientSecret: 'new' }, 'new')],
    // Fields and a value that repeats all of them, like the demo data
    ['one of all fields', 'PASSWORD', allOf(LOGIN), { fields: { password: 'new' } }, allOf({ ...LOGIN, password: 'new' })],
    ['one of all fields, with the old text', 'PASSWORD', allOf(LOGIN), { value: JSON.stringify(LOGIN), fields: { password: 'new' } }, allOf({ ...LOGIN, password: 'new' })],
    ['a value for all fields', 'PASSWORD', allOf(LOGIN), { value: 'new' }, allOf({ ...LOGIN, password: 'new' })],
    ['a value for all fields without a main one', 'OAUTH', allOf(CLOUD), { value: 'new' }, SEVERAL_FIELDS],
    // Fields and a value of its own
    ['a value of its own', 'PASSWORD', fields(LOGIN, 'own'), { value: 'new' }, fields(LOGIN, 'new')],
    ['a field beside a value of its own', 'PASSWORD', fields(LOGIN, 'own'), { fields: { password: 'new' } }, fields({ ...LOGIN, password: 'new' }, 'own')],
  ];
  it.each(cases)('keeps the rest: %s', (_name, type, stored, row, expected) => {
    expect(update(type, stored, row)).toEqual(expected);
  });

  it('changes nothing if the file has what is stored', () => {
    for (const [type, stored] of [
      ['PASSWORD', text('old')], ['PASSWORD', fields(LOGIN)], ['PASSWORD', fields(LOGIN, 'old')], ['PASSWORD', allOf(LOGIN)],
      ['PASSWORD', fields(LOGIN, 'own')], ['OAUTH', fields(CLOUD)], ['GENERIC', fields({ value: 'old', notes: 'n' })],
      ['ENV_VAR', fields({ A: '1', B: '2' })], ['ENV_VAR', fields({ value: 'old' })], ['ENV_VAR', fields({ A: '1' }, 'own')],
    ] as Array<[CredentialType, StoredSecret]>) {
      const { value, payload } = stored;
      const asExported = { ...(value ? { value } : {}), ...(payload ? { fields: payload } : {}) };
      expect(update(type, stored, asExported)).toEqual(stored);
      expect(update(type, stored, {})).toEqual(stored);
      expect(update(type, stored, { value: withMainValue(stored).value }, { isForPrograms: true })).toEqual(stored);
      expect(newSecret(type, readSecret(type, asExported))).toEqual(type === 'ENV_VAR' && payload?.value ? text('old') : stored);
    }
  });

  it('gives programs exactly what a .env file says, or nothing changes', () => {
    const results = [text('old'), fields(LOGIN), fields(LOGIN, 'old'), fields(LOGIN, 'own'), allOf(LOGIN), fields(CLOUD), fields({ value: 'old', notes: 'n' })]
      .map(stored => mergeSecret('PASSWORD', stored, text('new'), { isForPrograms: true, mayRead: true }))
      .map(({ problem, ...rest }) => problem ?? withMainValue((rest as { secret: StoredSecret }).secret).value);
    const refused = expect.stringMatching(/which a \.env file cannot change/);
    expect(results).toEqual(['new', 'new', 'new', 'new', refused, refused, refused]);
  });

  it('answers the same for a right and a wrong guess, unless the user may read the credential', () => {
    for (const isForPrograms of [true, false]) {
      for (const stored of [text('old'), fields(LOGIN), fields(LOGIN, 'old'), fields(LOGIN, 'own'), allOf(LOGIN), fields(CLOUD), allOf(CLOUD)]) {
        const answers = [withMainValue(stored).value, 'wrong'].map(
          value => mergeSecret('PASSWORD', stored, text(value), { isForPrograms, mayRead: false }).problem,
        );
        expect(answers[0]).toBe(answers[1]);
      }
    }
  });

  it('has a size that does not give away the length of a password, whatever is stored with it', () => {
    const sizes = (password: string) =>
      Array.from({ length: 130 }, (_, length) => 'x'.repeat(length)).flatMap(filler =>
        [text(password), fields({ password, filler }), fields({ password, filler }, password), allOf({ password, filler })].map(sizeOf),
      );
    expect(sizes('short')).toEqual(sizes('a password of forty characters, or nearly'));
    expect(sizeOf(text('x'.repeat(5_000)))).toBeGreaterThanOrEqual(5_000);
    expect(sizeOf(allOf({ password: 'x'.repeat(5_000) }))).toBeGreaterThanOrEqual(10_000);
  });
});

describe('a change by a request', () => {
  const NEW = { ...LOGIN, password: 'new' };
  const cases: Array<[string, CredentialType, StoredSecret, ContentChange, StoredSecret]> = [
    ['a new text', 'PASSWORD', text('old'), { value: 'new' }, text('new')],
    ['the text of a form with fields', 'GENERIC', text('old'), { payload: { value: 'new', notes: 'n' } }, fields({ value: 'new', notes: 'n' }, 'new')],
    ['fields instead of a text', 'PASSWORD', text('old'), { payload: NEW }, fields(NEW)],
    ['fields next to a text', 'PASSWORD', text('old'), { value: 'old', payload: NEW }, fields(NEW, 'old')],
    ['new fields', 'PASSWORD', fields(LOGIN), { payload: NEW }, fields(NEW)],
    ['fields without the ones that were removed', 'PASSWORD', fields(LOGIN), { payload: { password: 'new' } }, fields({ password: 'new' })],
    ['a value that repeats a field', 'PASSWORD', fields(LOGIN, 'old'), { payload: NEW }, fields(NEW, 'new')],
    ['a value that repeats all fields', 'PASSWORD', allOf(LOGIN), { payload: NEW }, allOf(NEW)],
    ['a value of its own', 'PASSWORD', fields(LOGIN, 'own'), { payload: NEW }, fields(NEW, 'own')],
    ['a value of its own that was emptied', 'PASSWORD', fields(LOGIN, 'own'), { value: '', payload: NEW }, fields(NEW)],
    ['a value for the main field', 'PASSWORD', fields(LOGIN), { value: 'new' }, fields(NEW)],
    ['a value for the main field and its copy', 'PASSWORD', fields(LOGIN, 'old'), { value: 'new' }, fields(NEW, 'new')],
    ['a value next to the fields', 'PASSWORD', fields(LOGIN, 'own'), { value: 'new' }, fields(LOGIN, 'new')],
  ];
  it.each(cases)('stores %s', (_name, type, stored, change, expected) => {
    expect(changeSecret(type, stored, change)).toEqual(expected);
  });

  it('never leaves the old secret where programs find it', () => {
    for (const [name, type, stored, change] of cases.filter(([, , before]) => withMainValue(before).value.includes('old'))) {
      if (change.value === 'old') continue;
      expect(withMainValue(changeSecret(type, stored, change)).value, name).toContain('new');
    }
  });

  it('refuses a value if nobody can say which field it belongs to', () => {
    expect(() => changeSecret('OAUTH', fields(CLOUD), { value: 'new' })).toThrow(/consists of several fields/);
  });
});
