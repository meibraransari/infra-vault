// Run with: node --test src/lib/transfer-file.test.ts
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ImportPreviewRow } from './api.ts';
import { countOf, findSizeProblem, fitsIntoRequest, isEncryptedExport, sortByAttention } from './transfer-file.ts';

const MB = 1024 * 1024;

test('numbers are easy to read', () => {
  assert.equal(countOf(1, 'credential'), '1 credential');
  assert.equal(countOf(0, 'credential'), '0 credentials');
  assert.equal(countOf(5000, 'credential'), '5,000 credentials');
  assert.equal(countOf(2, 'entry', 'entries'), '2 entries');
});

test('empty and very large files are refused before they are sent', () => {
  assert.match(findSizeProblem(0) ?? '', /empty/);
  assert.equal(findSizeProblem(7 * MB), null);
  assert.match(findSizeProblem(7.3 * MB) ?? '', /7\.3 MB/);
});

test('a file that grows too much in a request is noticed', () => {
  assert.equal(fitsIntoRequest('x'.repeat(7 * MB)), true);
  assert.equal(fitsIntoRequest('"'.repeat(7 * MB)), false);
});

test('an encrypted export is recognized, and nothing else is', () => {
  assert.equal(isEncryptedExport('{\n  "format": "infra-vault-export",\n  "version": 1'), true);
  assert.equal(isEncryptedExport('\uFEFF{"format":"infra-vault-export"}'), true);
  assert.equal(isEncryptedExport('{"format":"infra-vault-credentials","version":1}'), false);
  assert.equal(isEncryptedExport('name,value\nA,{"format":"infra-vault-export"}'), false);
});

test('rows that need attention come first, in the order of the file', () => {
  const row = (position: number, problems: string[] = [], hints: string[] = []) =>
    ({ position, problems, hints }) as unknown as ImportPreviewRow;
  const rows = [row(2), row(3, [], ['look']), row(4, ['wrong']), row(5), row(6, ['wrong'], ['look'])];
  assert.deepEqual(sortByAttention(rows).map(item => item.position), [4, 6, 3, 2, 5]);
  assert.equal(rows[0].position, 2, 'the list itself is not changed');
});
