import { Request, Response, NextFunction } from 'express';
import { config } from '../config/env';
import { countValues, isStorable } from '../utils/json';
import { logger } from '../utils/logger';
import { safeRequestPath } from '../utils/redact';

/** What is wrong with a request that cannot be read, by the type its parser gives it. The status comes from there, too. */
const REQUEST_PROBLEMS: Record<string, string> = {
  'entity.too.large': 'Payload Too Large',
  'parameters.too.many': 'Payload Too Large',
  'entity.parse.failed': 'Bad Request: Invalid JSON format',
  'encoding.unsupported': 'Unsupported Media Type: Requests cannot be compressed',
  'charset.unsupported': 'Unsupported Media Type: JSON has to be UTF-8',
  'request.aborted': 'Bad Request: The request was broken off',
  'request.size.invalid': 'Bad Request: The size of the request is wrong',
  'request.not.storable': 'Bad Request: The request has characters that cannot be stored, or is nested too deeply',
};

const requestError = (status: number, type: string) => Object.assign(new Error(type), { status, type });

/** Twice as many as the largest credential has. */
const MAX_BODY_VALUES = 20_000;

/** Stops a JSON body before it is parsed. A megabyte of "{}" would become many times as large in memory. */
export function assertFewValues(body: Buffer, charset: string): void {
  if (charset !== 'utf-8') throw requestError(415, 'charset.unsupported');
  if (countValues(body.toString('utf8')) > MAX_BODY_VALUES) throw requestError(413, 'entity.too.large');
}

/** Stops a request before anything of it is used. `body` is what the parser made of it. */
export function assertStorable(req: Request, body: unknown): void {
  if (req.url.includes('%00') || !isStorable(body)) throw requestError(400, 'request.not.storable');
}

function findRequestProblem(err: any): string | undefined {
  if (err?.status === 400 && err.name === 'URIError') return 'Bad Request: The address is not valid';
  return REQUEST_PROBLEMS[err?.type];
}

/**
 * What operators get to see about an error. Prisma messages quote the whole query including its
 * values, so only their last line (the actual reason) is kept.
 */
function describeError(err: any): Record<string, unknown> {
  const isPrismaError = typeof err?.name === 'string' && err.name.startsWith('PrismaClient');
  // The parsers quote the body and the address, which can contain a credential or the token of a share link
  const message = findRequestProblem(err) ?? String(err?.message || 'unknown error');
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
  const requestProblem = findRequestProblem(err);
  const isCorsError = typeof err?.message === 'string' && err.message.startsWith('CORS:');
  const details = { method: req.method, path: safeRequestPath(req), ...describeError(err) };
  if (requestProblem || isCorsError) logger.warn('[ErrorHandler]', details);
  else logger.error('[ErrorHandler]', details);

  if (res.headersSent) {
    next(err);
    return;
  }

  if (requestProblem) {
    res.status(err.status || 400).json({ error: requestProblem });
    return;
  }

  if (isCorsError) {
    res.status(403).json({ error: 'Forbidden: Origin not allowed' });
    return;
  }

  // Everything else, including database errors, never exposes details to the client.
  res.status(500).json({ error: 'Internal Server Error' });
};
