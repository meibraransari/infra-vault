/**
 * Rate Limiting Middleware — Redis-backed Sliding Window
 *
 * Uses Redis sorted sets for a true sliding window rate limiter.
 * Falls back to in-memory express-rate-limit if Redis is unavailable.
 *
 * Key format: infravault:ratelimit:{IP}:{route}
 * TTL: windowMs (auto-expires old keys)
 */
import { Request, Response, NextFunction } from 'express';
import { rateLimit } from 'express-rate-limit';
import { getRedisClient } from '../config/redis';
import { clientNetwork } from '../utils/ip-allowlist';
import { logger } from '../utils/logger';

const KEY_PREFIX = 'infravault:ratelimit:';

/**
 * Create a rate limiting middleware.
 *
 * @param max - Maximum requests per window
 * @param windowStr - Window duration (e.g. '60s', '300s')
 * @param bucket - Counts everything with this name together, instead of each path on its own. Needed
 *   where the path contains an id: otherwise every id would get a limit of its own.
 */
export const rateLimitMiddleware = (max: number, windowStr: string, bucket?: string) => {
  const windowMs = parseInt(windowStr.replace('s', '')) * 1000;
  const windowS = isNaN(windowMs) ? 60 : windowMs / 1000;

  // In-memory fallback for when Redis is unavailable
  const fallback = rateLimit({
    windowMs: isNaN(windowMs) ? 60000 : windowMs,
    max,
    keyGenerator: req => getIdentifier(req, bucket),
    message: { error: 'Too Many Requests' },
    standardHeaders: true,
    legacyHeaders: false,
  });

  return async (req: Request, res: Response, next: NextFunction) => {
    const redis = await getRedisClient();

    if (!redis) {
      // Redis unavailable — use in-memory fallback
      return fallback(req, res, next);
    }

    try {
      const identifier = getIdentifier(req, bucket);
      const key = `${KEY_PREFIX}${identifier}`;
      const now = Date.now();
      const windowStart = now - (windowS * 1000);

      // Sliding window using Redis sorted set
      const multi = redis.multi();

      // 1. Remove entries outside the window
      multi.zRemRangeByScore(key, 0, windowStart);

      // 2. Count entries in the current window
      multi.zCard(key);

      // 3. Add the current request
      multi.zAdd(key, { score: now, value: `${now}-${Math.random().toString(36).slice(2, 8)}` });

      // 4. Set TTL on the key (auto-cleanup)
      multi.expire(key, Math.ceil(windowS));

      const results = await multi.exec();

      // results[1] = count of requests in current window (before this request)
      const currentCount = results[1] as number;

      // Set rate limit headers
      res.setHeader('X-RateLimit-Limit', max);
      res.setHeader('X-RateLimit-Remaining', Math.max(0, max - currentCount - 1));
      res.setHeader('X-RateLimit-Reset', Math.ceil((now + windowS * 1000) / 1000));

      if (currentCount >= max) {
        // Over limit
        res.setHeader('Retry-After', windowS);
        return res.status(429).json({
          error: 'Too Many Requests',
          retryAfter: windowS,
        });
      }

      next();
    } catch (err: any) {
      logger.warn('[RateLimit] Redis error, falling back to in-memory', { error: err.message });
      // Fall back to in-memory on any Redis error
      return fallback(req, res, next);
    }
  };
};

/**
 * One bucket per client and endpoint. Public share links are counted per route instead of
 * per token: otherwise every guessed token would get a bucket of its own, and the token itself
 * would end up as a key in Redis.
 */
function getIdentifier(req: Request, bucket?: string): string {
  const client = clientNetwork(req);
  if (bucket) return `${client}:${bucket}`;
  // Routes ignore upper and lower case and a trailing slash, so the bucket has to as well
  const base = req.baseUrl.toLowerCase();
  const path = base.endsWith('/public') && req.route ? req.route.path : req.path;
  return `${client}:${base}${path.toLowerCase().replace(/\/+$/, '')}`;
}

export default rateLimitMiddleware;
