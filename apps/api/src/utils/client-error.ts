import type { Response } from 'express';
import { logger } from './logger';

/** A request that cannot be done the way it was made. The message is meant for the caller. */
export class RequestError extends Error {
  constructor(
    message: string,
    public readonly status: 400 | 403 | 404 | 409 = 400,
  ) {
    super(message);
  }
}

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
  const known = err instanceof RequestError ? err.status : status;
  res.status(ownMessage === null ? 500 : known).json({ error: ownMessage ?? message });
}
