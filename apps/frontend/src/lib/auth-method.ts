const FIRST_STEP: Record<string, string> = {
  PASSWORD: 'Password',
  OTP: 'Email code',
  RECOVERY_CODE: 'Recovery code',
  OIDC: 'Single sign-on',
  LDAP: 'Directory (LDAP)',
};

/** The sign-in method of a session as it is stored, in words: "OIDC_TOTP" is "Single sign-on + authenticator". */
export function describeAuthMethod(method: string | null | undefined): string {
  if (!method) return 'Unknown';
  const usedAuthenticator = /_TOTP(_ENROLL)?$/.test(method);
  const first = method.replace(/_TOTP(_ENROLL)?$/, '');
  return `${FIRST_STEP[first] ?? first}${usedAuthenticator ? ' + authenticator' : ''}`;
}
