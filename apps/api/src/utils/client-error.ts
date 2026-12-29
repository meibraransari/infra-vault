import type { Response } from 'express';
import { logger } from './logger';

/**
 * Answer a failed request. Problems the caller can fix carry their own message; anything from the
 * database, the network or the runtime is only logged and answered with the general one.
 */
export function sendFailure(res: Response, err: unknown, message: string, status = 400): void {
  const code = (err as { code?: string } | null)?.code;
  const isInternal =
    !(err instanceof Error) || Boolean(code) || err.name.startsWith('Prisma') || err instanceof TypeError;
  if (isInternal) {
    logger.error(message, { error: code || (err as Error | null)?.name || 'unknown' });
    res.status(500).json({ error: message });
    return;
  }
  res.status(status).json({ error: err.message || message });
}
