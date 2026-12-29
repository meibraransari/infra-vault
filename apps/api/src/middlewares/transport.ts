import type { NextFunction, Request, Response } from 'express';
import { config } from '../config/env';

// Carry no credentials: container health checks and the web server's own settings lookup
const PLAIN_HTTP_PATHS = new Set(['/health', '/api/v1/health', '/api/v1/system-settings/public']);

/**
 * Production accepts requests only over TLS. `req.secure` is true for direct TLS connections and
 * for requests that a trusted proxy marked with X-Forwarded-Proto: https.
 */
export function requireHttps(req: Request, res: Response, next: NextFunction): void {
  if (!config.REQUIRE_HTTPS || req.secure || PLAIN_HTTP_PATHS.has(req.path)) {
    next();
    return;
  }
  res.status(403).json({
    error: 'This server accepts requests only over HTTPS. Use the https:// address of the gateway.',
    code: 'HTTPS_REQUIRED',
  });
}

/**
 * Routes that act on the session cookie alone also need this header. Browsers only let another
 * site send it after a CORS preflight, which the API answers for its own web address only.
 */
export function requireCsrfHeader(req: Request, res: Response, next: NextFunction): void {
  if (req.headers['x-infravault-csrf'] === '1') {
    next();
    return;
  }
  res.status(403).json({ error: 'The X-InfraVault-CSRF header is required', code: 'CSRF_HEADER_REQUIRED' });
}
