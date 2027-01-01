import assert from 'node:assert/strict';
import test from 'node:test';
import { fromFormTexts, listFields, OWN_VALUE, toFormTexts, type CredentialContent } from './credential-fields.ts';

const payload = { host: 'db', port: 5432, tls: { ca: 'pem' }, ssl: true, note: null, password: 'old' };

test('a form that is saved without a change sends exactly what was stored', () => {
  for (const value of ['', 'old', '5432', JSON.stringify(payload), 'postgres://app:old@db/shop']) {
    const sent = fromFormTexts(toFormTexts({ value, payload }), payload);
    assert.deepEqual(sent.payload, payload);
    assert.equal(sent.value, value.startsWith('postgres://') ? value : undefined);
  }
});

test('a value of its own is shown next to the fields and can be changed or removed', () => {
  const content: CredentialContent = { value: 'postgres://app:old@db/shop', payload };
  assert.deepEqual(listFields(content)?.at(-1), { key: OWN_VALUE, label: 'Value for programs', text: content.value });
  assert.equal(listFields({ value: 'old', payload })?.length, Object.keys(payload).length);
  assert.equal(listFields({ value: 'text', payload: null }), null);
  assert.equal(fromFormTexts({ ...toFormTexts(content), [OWN_VALUE]: '' }, payload).value, '');
});

test('one text goes to the field "value", or stays one text if the type has no such field', () => {
  const content: CredentialContent = { value: 'postgres://db', payload: null };
  assert.deepEqual(fromFormTexts(toFormTexts(content), null), { payload: { value: 'postgres://db' } });
  assert.deepEqual(fromFormTexts(toFormTexts(content, false), null), { value: 'postgres://db' });
});

test('an edited field keeps its kind if the new text fits', () => {
  const texts = { ...toFormTexts({ value: '', payload }), port: '5433', ssl: 'false', tls: '{"ca":"new"}' };
  assert.deepEqual(fromFormTexts(texts, payload).payload, { ...payload, port: 5433, ssl: false, tls: { ca: 'new' } });
  const unfitting = fromFormTexts({ port: '05433', ssl: 'maybe', tls: '{' }, payload).payload;
  assert.deepEqual(unfitting, { port: '05433', ssl: 'maybe', tls: '{' });
});
