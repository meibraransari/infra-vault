import assert from 'node:assert/strict';
import { test } from 'node:test';
import { contentSecurityPolicy, findApiOrigins } from './content-security-policy.ts';

const read = (policy: string) =>
  new Map(policy.split('; ').map(part => [part.split(' ')[0], part.split(' ').slice(1)] as const));

test('only scripts with the one-time value run', () => {
  const policy = read(contentSecurityPolicy({ nonce: 'abc123', apiOrigins: [], isDevelopment: false }));
  assert.deepEqual(policy.get('script-src'), ["'self'", "'nonce-abc123'", "'strict-dynamic'"]);
  for (const name of ['script-src', 'style-src', 'default-src']) {
    assert.ok(!policy.get(name)?.some(source => source.startsWith("'unsafe-")), name);
  }
});

test('a page connects to the address of the vault only', () => {
  const policy = read(contentSecurityPolicy({ nonce: 'x', apiOrigins: [], isDevelopment: false }));
  assert.deepEqual(policy.get('connect-src'), ["'self'"]);
  assert.deepEqual(policy.get('form-action'), ["'self'"]);
  for (const name of ['object-src', 'frame-src', 'base-uri', 'frame-ancestors']) {
    assert.deepEqual(policy.get(name), ["'none'"], name);
  }
});

test('an API at another address is allowed', () => {
  assert.deepEqual(findApiOrigins('same-origin', '8081', 'vault.example.com'), []);
  assert.deepEqual(findApiOrigins('https://api.example.com/base/', undefined, 'x'), ['https://api.example.com']);
  const besideThePage = ['http://localhost:8081', 'https://localhost:8081'];
  assert.deepEqual(findApiOrigins('auto', '8081', 'localhost:8082'), besideThePage);
  assert.deepEqual(findApiOrigins(undefined, undefined, 'localhost:8082'), besideThePage);
  const policy = read(contentSecurityPolicy({ nonce: 'x', apiOrigins: besideThePage, isDevelopment: false }));
  assert.deepEqual(policy.get('connect-src'), ["'self'", ...besideThePage]);
});

test('nothing from the request or a wrong setting changes the rules', () => {
  for (const host of [null, '', "a; script-src 'unsafe-inline'", 'a b', "x'y", 'a,b', '[::1]:8082']) {
    assert.deepEqual(findApiOrigins('auto', '8081', host), [], String(host));
  }
  assert.deepEqual(findApiOrigins('javascript:alert(1)', '8081', 'localhost'), []);
  assert.deepEqual(findApiOrigins('not an address', '8081', 'localhost'), []);
  assert.deepEqual(findApiOrigins('auto', "1 'unsafe-inline'", 'localhost')[0], 'http://localhost:8081');
});
