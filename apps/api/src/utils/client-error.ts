import type { Response } from 'express';
import { logger } from './logger';

/**
 * Problems the caller can fix carry their own message. Anything from the database, the network or
 * the runtime is only logged, and the result is null.
 */
export function messageForCaller(err: unknown, message: string): string | null {
  const code = (err as { code?: string } | null)?.code;
  const isInternal =
    !(err instanceof Error) || Boolean(code) || err.name.startsWith('Prisma') || err instanceof TypeError;
  if (!isInternal) return err.message || message;
  logger.error(message, { error: code || (err as Error | null)?.name || 'unknown' });
  return null;
}

/** Answer a failed request, with the general message unless the caller can fix the problem. */
export function sendFailure(res: Response, err: unknown, message: string, status = 400): void {
  const ownMessage = messageForCaller(err, message);
  res.status(ownMessage === null ? 500 : status).json({ error: ownMessage ?? message });
}
