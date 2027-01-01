/** The way back from the identity provider: where it may lead, and what went wrong. */

const HOME = '/dashboard';

/** Only addresses inside this app, read the way a browser reads them. */
export function sanitizeNextPath(raw: string | null | undefined): string {
  if (!raw?.startsWith('/')) return HOME;
  const base = 'https://this-app.invalid';
  try {
    const { origin, pathname, search, hash } = new URL(raw, base);
    // "/.//other.site" stays on this site, but what is left of it names another one
    return origin === base && !pathname.startsWith('//') ? `${pathname}${search}${hash}` : HOME;
  } catch {
    return HOME;
  }
}

const PROBLEMS = new Map([
  ['state_invalid', 'This sign-in has expired or was started in another browser. Please start again.'],
  ['not_allowed', 'The identity provider did not let you in, or the sign-in was cancelled.'],
  ['unverified_email', 'The identity provider has not verified your email address. Ask your administrator.'],
  [
    'account_exists',
    'There is already an account with your email address that uses a password. Sign in with it, or ask an administrator to connect it.',
  ],
  ['account_deactivated', 'This account has been deactivated. Contact your administrator.'],
  [
    'link_needs_authenticator',
    'Administrator accounts need an authenticator app before single sign-on can be connected. Sign in with your password and set one up first.',
  ],
  ['no_account', 'There is no account for you here yet. Ask an administrator to invite you.'],
]);

/** The address of the login page carries only a code, so nobody can make the page show a text of theirs. */
export const describeSignInProblem = (code: string): string =>
  PROBLEMS.get(code) ?? 'Single sign-on did not work. Try again, or tell your administrator if it keeps failing.';
