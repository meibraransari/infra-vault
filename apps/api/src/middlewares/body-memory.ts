import type { RequestHandler } from 'express';
import { clientNetwork } from '../utils/ip-allowlist';

const MB = 1024 * 1024;

/** The largest body that is read before a route has checked who sends it. */
export const MAX_BODY = MB;
/** Smaller ones are not counted. The gateway limits how many requests a client can have open. */
const SMALL_BODY = 64 * 1024;
const MAX_PER_CLIENT = 16 * MB;
const MAX_OVERALL = 128 * MB;

const perClient = new Map<string, number>();
let overall = 0;

/**
 * Bodies arrive before anybody knows who sends them, and a sender can stop just before the end. So
 * the space for large ones is limited: per client, because otherwise one could use up the share of
 * all others, and overall, because an attacker can have many addresses.
 */
export const limitBodyMemory: RequestHandler = (req, res, next) => {
  const announced = req.headers['transfer-encoding'] ? MAX_BODY : Number(req.headers['content-length']) || 0;
  const size = Math.min(announced, MAX_BODY);
  if (size <= SMALL_BODY) {
    next();
    return;
  }

  const client = clientNetwork(req);
  const inUse = perClient.get(client) ?? 0;
  if (inUse + size > MAX_PER_CLIENT || overall + size > MAX_OVERALL) {
    res.setHeader('Retry-After', 5);
    res.status(429).json({ error: 'Too Many Requests', retryAfter: 5 });
    return;
  }
  perClient.set(client, inUse + size);
  overall += size;
  // Also comes when the connection ends early
  res.once('close', () => {
    const left = (perClient.get(client) ?? 0) - size;
    if (left > 0) perClient.set(client, left);
    else perClient.delete(client);
    overall -= size;
  });
  next();
};
