import express, { NextFunction, Request, RequestHandler, Response } from 'express';
import { countValues } from '../utils/json';
import { createQueue } from '../utils/queue';
import { getAuthContext } from '../utils/request';
import { assertStorable } from './error-handler';

/**
 * Files of several megabytes are kept in memory while they are read or written. So every user can
 * have one in progress, the whole process a few, and only two of those are worked on at a time.
 */
const MAX_IN_PROGRESS = 8;
const inTurn = createQueue(2);
const TIME_LIMIT_MS = 120_000;

const inProgress = new Set<string>();

// Larger than the file itself, because quotes and line breaks are escaped in JSON
const rawBody = express.raw({ type: 'application/json', limit: '12mb', inflate: false });
/** The file is one of these values. Far more than there are options. */
const MAX_REQUEST_VALUES = 50;

const receive = (req: Request, res: Response): Promise<void> =>
  new Promise((resolve, reject) => {
    rawBody(req, res, err => (err ? reject(err) : resolve()));
  });

/** Returns undefined for anything but a small JSON object with a file in it. */
function parseRequest(body: unknown): unknown {
  const text = Buffer.isBuffer(body) ? body.toString('utf8') : '';
  if (countValues(text) > MAX_REQUEST_VALUES) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined; // the message would quote the file
  }
}

/** Runs a step of the route. Returns false if it answered the request itself. */
const passes = (step: RequestHandler, req: Request, res: Response): Promise<boolean> =>
  new Promise((resolve, reject) => {
    const result: unknown = step(req, res, err => (err ? reject(err) : resolve(true)));
    Promise.resolve(result).then(() => resolve(false), reject);
  });

interface TransferOptions {
  /** Who may do this. Checked again when it is the request's turn: until then rights can have ended. */
  checks: RequestHandler[];
  /** The body is only read here, so nobody can send a large one before all checks passed. */
  readsFile?: boolean;
}

/** The last step of a route that works with a whole file. */
export const fileTransfer =
  (handler: (req: Request, res: Response) => Promise<void>, { checks, readsFile = false }: TransferOptions) =>
  async (req: Request, res: Response, _next: NextFunction): Promise<void> => {
    const { actorId } = getAuthContext(req);
    if (inProgress.has(actorId) || inProgress.size >= MAX_IN_PROGRESS) {
      res.setHeader('Retry-After', 5);
      res.status(429).json({
        error: inProgress.has(actorId)
          ? 'You already have a file in progress. Wait until it is finished and try again.'
          : 'Several files are being processed right now. Try again in a few seconds.',
        code: 'TRANSFER_BUSY',
      });
      return;
    }

    inProgress.add(actorId);
    req.setTimeout(TIME_LIMIT_MS);
    res.setTimeout(TIME_LIMIT_MS);
    try {
      if (readsFile) await receive(req, res);
      await inTurn(async () => {
        if (res.destroyed) return; // nobody is waiting for the result any more
        for (const check of checks) if (!(await passes(check, req, res))) return;
        if (readsFile) req.body = parseRequest(req.body);
        if (req.body === undefined) {
          res.status(400).json({ error: 'Bad Request: Invalid JSON format' });
          return;
        }
        assertStorable(req, req.body);
        await handler(req, res);
      });
    } finally {
      inProgress.delete(actorId);
    }
  };
