/**
 * The two cookies this API sets. Neither can be read by scripts, and each is only sent to the
 * paths that need it.
 */

import type { CookieOptions, Request, Response } from 'express';
import { config } from '../config/env';

export const REFRESH_COOKIE = 'iv_refresh_token';
export const DOCS_COOKIE = 'infra_vault_docs_token';

const COOKIE_PATH: Record<string, string> = {
  [REFRESH_COOKIE]: '/api/v1/auth',
  [DOCS_COOKIE]: '/api-docs',
};

function options(req: Request, name: string): CookieOptions {
  return {
    httpOnly: true,
    sameSite: 'strict',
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

export function clearSessionCookies(req: Request, res: Response): void {
  res.clearCookie(REFRESH_COOKIE, options(req, REFRESH_COOKIE));
  res.clearCookie(DOCS_COOKIE, options(req, DOCS_COOKIE));
  // Earlier versions set the docs cookie for the whole site
  res.clearCookie(DOCS_COOKIE, { httpOnly: true, sameSite: 'lax', path: '/' });
}
