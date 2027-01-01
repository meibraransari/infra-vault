import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describeSignInProblem, sanitizeNextPath } from './single-sign-on.ts';

test('after single sign-on, addresses inside the app are kept', () => {
  for (const path of ['/dashboard', '/vault?env=prod', '/audit?from=2026-01-01#entry-3', '/shares/']) {
    assert.equal(sanitizeNextPath(path), path);
  }
});

test('after single sign-on, no address leads to another site', () => {
  const attempts = [
    'https://evil.example',
    '//evil.example',
    '/\\evil.example',
    '\\\\evil.example',
    '/\t/evil.example',
    '/\n/evil.example',
    '/.//evil.example',
    '/vault/..//evil.example',
    '/%2e//evil.example',
    'javascript:alert(1)',
    ' //evil.example',
    '',
    null,
    undefined,
  ];
  for (const attempt of attempts) {
    assert.equal(sanitizeNextPath(attempt), '/dashboard', JSON.stringify(attempt));
  }
});

test('the login page never shows a text from its address', () => {
  const text = 'Your vault is locked. Call 0900 123456 to unlock it.';
  assert.ok(!describeSignInProblem(text).includes('0900'));
  assert.match(describeSignInProblem('account_deactivated'), /deactivated/);
  assert.notEqual(describeSignInProblem('no_account'), describeSignInProblem('provider_error'));
});
