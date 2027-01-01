/**
 * The cookies this API sets. None of them can be read by scripts, and each is only sent to the
 * paths that need it.
 */

import type { CookieOptions, Request, Response } from 'express';
import { config } from '../config/env';

export const REFRESH_COOKIE = 'iv_refresh_token';
export const DOCS_COOKIE = 'infra_vault_docs_token';
/** Ties the answer of the identity provider to the browser that started the sign-in. */
export const SSO_STATE_COOKIE = 'iv_oidc_state';
/** Ties the one-time code at the end of it to the same browser. */
export const SSO_TICKET_COOKIE = 'iv_oidc_ticket';

const COOKIE_PATH: Record<string, string> = {
  [REFRESH_COOKIE]: '/api/v1/auth',
  [DOCS_COOKIE]: '/api-docs',
  [SSO_STATE_COOKIE]: '/api/v1/auth/oidc',
  [SSO_TICKET_COOKIE]: '/api/v1/auth/oidc',
};

function options(req: Request, name: string): CookieOptions {
  return {
    httpOnly: true,
    // The identity provider sends the browser back from another site, where a strict cookie stays away
    sameSite: name === SSO_STATE_COOKIE ? 'lax' : 'strict',
    secure: config.COOKIE_SECURE || req.secure,
    path: COOKIE_PATH[name],
  };
}

export function readCookie(req: Request, name: string): string | undefined {
  for (const part of (req.headers.cookie || '').split(';')) {
    const separator = part.indexOf('=');
    if (separator <= 0 || part.slice(0, separator).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      return undefined;
    }
  }
  return undefined;
}

export function setCookie(req: Request, res: Response, name: string, value: string, expires: Date): void {
  res.cookie(name, value, { ...options(req, name), expires });
}

export function clearCookie(req: Request, res: Response, name: string): void {
  res.clearCookie(name, options(req, name));
}

export function clearSessionCookies(req: Request, res: Response): void {
  clearCookie(req, res, REFRESH_COOKIE);
  clearCookie(req, res, DOCS_COOKIE);
  // Earlier versions set the docs cookie for the whole site
  res.clearCookie(DOCS_COOKIE, { httpOnly: true, sameSite: 'lax', path: '/' });
}
