/**
 * Values that can be taken out exactly once, within a short time. They are kept in Redis, or in this
 * process while Redis is not available. The key itself is never stored, only its hash.
 */

import { createHash } from 'crypto';
import { getRedisClient } from '../config/redis';

const MAX_IN_MEMORY = 10_000;

export const sha256Hex = (value: string): string => createHash('sha256').update(value).digest('hex');

export class OneTimeStore<T> {
  private readonly memory = new Map<string, { value: T; expiresAt: number }>();

  constructor(
    private readonly prefix: string,
    private readonly seconds: number,
  ) {}

  async put(key: string, value: T): Promise<void> {
    const name = this.prefix + sha256Hex(key);
    try {
      const client = await getRedisClient();
      if (client) {
        await client.set(name, JSON.stringify(value), { EX: this.seconds });
        return;
      }
    } catch {
      // kept in memory instead
    }
    const now = Date.now();
    for (const [stored, { expiresAt }] of this.memory) if (expiresAt <= now) this.memory.delete(stored);
    if (this.memory.size >= MAX_IN_MEMORY) this.memory.delete(this.memory.keys().next().value as string);
    this.memory.set(name, { value, expiresAt: now + this.seconds * 1000 });
  }

  async take(key: string): Promise<T | null> {
    const name = this.prefix + sha256Hex(key);
    const local = this.memory.get(name);
    this.memory.delete(name);
    if (local) return local.expiresAt > Date.now() ? local.value : null;
    try {
      const client = await getRedisClient();
      // One command, so two requests at the same moment cannot both get it
      const stored = client ? await client.getDel(name) : null;
      return stored ? (JSON.parse(stored) as T) : null;
    } catch {
      return null;
    }
  }
}
