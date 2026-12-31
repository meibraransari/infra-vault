import type { RequestHandler } from 'express';

/** Closes connections on which nothing is sent or received for that long. */
const timeLimit = (milliseconds: number): RequestHandler => (req, res, next) => {
  req.setTimeout(milliseconds);
  res.setTimeout(milliseconds);
  next();
};

/** For every request: nobody can keep many of them open. */
export const usualTimeLimit = timeLimit(10_000);

/** For work on thousands of credentials. Only the last step of a route's checks, when the body has arrived. */
export const longTimeLimit = timeLimit(120_000);
