import { Request, Response, NextFunction } from 'express';
import { config } from '../config/env';
import { logger } from '../utils/logger';
import { safeRequestPath } from '../utils/redact';

/**
 * What operators get to see about an error. Prisma messages quote the whole query including its
 * values, so only their last line (the actual reason) is kept.
 */
function describeError(err: any): Record<string, unknown> {
  const isPrismaError = typeof err?.name === 'string' && err.name.startsWith('PrismaClient');
  const message = String(err?.message || 'unknown error');
  return {
    name: err?.name,
    type: err?.type,
    code: err?.code,
    reason: (isPrismaError ? message.trim().split('\n').pop() || '' : message).slice(0, 300),
    // Stack frames only, without the message in front of them
    ...(config.IS_PRODUCTION || !err?.stack ? {} : { stack: String(err.stack).match(/^\s+at .*$/gm)?.slice(0, 8) }),
  };
}

/**
 * Global Error Handler — clients get a generic answer, details go to the server log only.
 */
export const errorHandler = (err: any, req: Request, res: Response, next: NextFunction) => {
  const isClientError =
    err?.type === 'entity.too.large' ||
    err?.type === 'entity.parse.failed' ||
    (typeof err?.message === 'string' && err.message.startsWith('CORS:'));
  const details = { method: req.method, path: safeRequestPath(req), ...describeError(err) };
  if (isClientError) logger.warn('[ErrorHandler]', details);
  else logger.error('[ErrorHandler]', details);

  if (res.headersSent) {
    next(err);
    return;
  }

  // Payload Too Large (body exceeds limit)
  if (err.type === 'entity.too.large') {
    res.status(413).json({ error: 'Payload Too Large' });
    return;
  }

  // Malformed JSON in request body
  if (err instanceof SyntaxError && (err as any).status === 400 && 'body' in err) {
    res.status(400).json({ error: 'Bad Request: Invalid JSON format' });
    return;
  }

  // CORS rejection
  if (typeof err.message === 'string' && err.message.startsWith('CORS:')) {
    res.status(403).json({ error: 'Forbidden: Origin not allowed' });
    return;
  }

  // Everything else, including database errors, never exposes details to the client.
  res.status(500).json({ error: 'Internal Server Error' });
};
