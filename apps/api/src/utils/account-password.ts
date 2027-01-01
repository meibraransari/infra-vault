/**
 * Accounts that sign in through an identity provider or a directory have no password here. Their
 * password column holds a marker that no password can match, instead of the hash of a random one,
 * so the rest of the code can tell the two apart.
 */

export const NO_LOCAL_PASSWORD = '!external';

export const hasLocalPassword = (stored: string | null | undefined): stored is string =>
  typeof stored === 'string' && stored.startsWith('$2');
