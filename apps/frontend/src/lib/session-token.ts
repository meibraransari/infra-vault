/**
 * Holds the short-lived access token, in memory only.
 *
 * The refresh token is an HttpOnly cookie that no script can read. When the access token runs out,
 * `renewAccessToken()` exchanges that cookie for a new one.
 *
 * Pages keep using the token they got at sign-in as the key of their data loading. `bearerFor()`
 * replaces it with the renewed one when a request is sent, so a silent renewal does not reload the
 * page under the user.
 */

interface Claims {
  sub: string;
  tenantId: string;
  lifetimeMs: number;
}

interface HeldToken {
  /** The token the pages know. */
  key: string;
  /** The token that is sent. */
  current: string;
  sub: string;
  tenantId: string;
  renewAt: number;
}

export type RenewalResult =
  | 'renewed'
  /** Somebody else signed in in another tab, or the membership in this organization ended. */
  | 'changed'
  | 'signed-out'
  /** The server could not be asked. This says nothing about the session. */
  | 'unavailable';

const RENEW_BEFORE_MS = 30_000;
const SUPERSEDED_RETRIES = 4;
const LOCK_NAME = 'infra-vault-session-renewal';

let held: HeldToken | null = null;
let renewal: Promise<RenewalResult> | null = null;
let sendRenewal: (tenantId?: string) => Promise<Response> = () => Promise.reject(new Error('Not configured'));

/** The API client supplies the request, so that this module needs to know no addresses. */
export function configureRenewal(send: (tenantId?: string) => Promise<Response>): void {
  sendRenewal = send;
}

export function readClaims(token: string): Claims | null {
  try {
    const payload = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const claims = JSON.parse(atob(payload)) as { sub?: string; tenantId?: string; exp?: number; iat?: number };
    if (!claims.sub || !claims.tenantId || !claims.exp || !claims.iat) return null;
    // exp - iat instead of exp: the clock of this device may be wrong
    return { sub: claims.sub, tenantId: claims.tenantId, lifetimeMs: (claims.exp - claims.iat) * 1000 };
  } catch {
    return null;
  }
}

function hold(key: string, token: string, claims: Claims): void {
  held = {
    key,
    current: token,
    sub: claims.sub,
    tenantId: claims.tenantId,
    renewAt: Date.now() + Math.max(claims.lifetimeMs / 2, claims.lifetimeMs - RENEW_BEFORE_MS),
  };
}

/** Start using the token of a new sign-in or of another organization. */
export function startToken(token: string): void {
  const claims = readClaims(token);
  if (!claims) throw new Error('The server returned an unreadable session. Please sign in again.');
  hold(token, token, claims);
}

/** Continue the same session with a new token, for example after a password change. */
export function replaceToken(token: string): void {
  const claims = readClaims(token);
  if (claims && held) hold(held.key, token, claims);
}

export function clearToken(): void {
  held = null;
}

export function heldToken(): string | null {
  return held?.key ?? null;
}

export function bearerFor(key: string): string {
  return held && held.key === key ? held.current : key;
}

export function isHeld(key: string): boolean {
  return held?.key === key || held?.current === key;
}

export function needsRenewal(key: string): boolean {
  return held !== null && isHeld(key) && Date.now() >= held.renewAt;
}

/** One tab at a time, because each renewal replaces the cookie that all tabs share. */
async function oneTabAtATime<T>(work: () => Promise<T>): Promise<T> {
  if (typeof navigator === 'undefined' || !navigator.locks) return work();
  return navigator.locks.request(LOCK_NAME, work) as Promise<T>;
}

async function requestRenewal(): Promise<RenewalResult> {
  const before = held;
  for (let attempt = 0; ; attempt++) {
    let response: Response;
    try {
      response = await sendRenewal(before?.tenantId);
    } catch {
      return 'unavailable';
    }

    // Another tab was faster. The browser already has its cookie, or will in a moment.
    if (response.status === 409 && attempt < SUPERSEDED_RETRIES) {
      await new Promise(resolve => setTimeout(resolve, 150 * (attempt + 1)));
      continue;
    }
    if (response.status === 401) return 'signed-out';
    if (!response.ok) return 'unavailable';

    const body = (await response.json().catch(() => null)) as { accessToken?: string } | null;
    const claims = body?.accessToken ? readClaims(body.accessToken) : null;
    if (!body?.accessToken || !claims) return 'unavailable';

    // Signed out, signed in again or switched while the answer was on its way: that state wins.
    if (held !== before) return held ? 'renewed' : 'unavailable';

    const same = before !== null && before.sub === claims.sub && before.tenantId === claims.tenantId;
    hold(same ? before.key : body.accessToken, body.accessToken, claims);
    return same ? 'renewed' : 'changed';
  }
}

/** Simultaneous callers share one renewal. */
export function renewAccessToken(): Promise<RenewalResult> {
  renewal ??= oneTabAtATime(requestRenewal).finally(() => {
    renewal = null;
  });
  return renewal;
}
