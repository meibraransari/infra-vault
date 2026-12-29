const assert = require('node:assert/strict');
const { test } = require('node:test');
const { safePath } = require('./safe-path.cjs');

const MARKER = 'ext_marker0123456789abcdef';

test('share tokens and query strings never reach the log', () => {
  for (const url of [
    `/share/${MARKER}`,
    `/share/${MARKER}?_rsc=abc`,
    `//share//${MARKER}`,
    `/SHARE/${MARKER}/`,
    `/%73hare/${MARKER}`,
    `/share%2F${MARKER}`,
    `/share%252F${MARKER}`,
    `/vault?token=${MARKER}`,
    `/other/${MARKER}`,
    `/share/%zz${MARKER}`,
  ]) {
    assert.ok(!safePath(url).includes('marker0123456789'), url);
  }
});

test('ordinary paths stay readable', () => {
  assert.equal(safePath('/vault?projectId=1'), '/vault');
  assert.equal(safePath(undefined), '/');
  assert.equal(safePath('/a%0Ab'), '/ab');
});
