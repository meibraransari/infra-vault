import assert from 'node:assert/strict';
import test from 'node:test';
import { describeAuthMethod } from './auth-method.ts';

test('the sign-in method of a session is shown in words', () => {
  assert.equal(describeAuthMethod('PASSWORD'), 'Password');
  assert.equal(describeAuthMethod('OIDC_TOTP'), 'Single sign-on + authenticator');
  assert.equal(describeAuthMethod('LDAP_TOTP_ENROLL'), 'Directory (LDAP) + authenticator');
  assert.equal(describeAuthMethod('RECOVERY_CODE'), 'Recovery code');
  assert.equal(describeAuthMethod('SOMETHING_NEW'), 'SOMETHING_NEW');
  assert.equal(describeAuthMethod(null), 'Unknown');
});
