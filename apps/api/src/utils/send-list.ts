import type { Response } from 'express';
import { pipeline } from 'stream/promises';
import { logger } from './logger';

async function* toJson(key: string, batches: AsyncIterable<unknown[]>): AsyncGenerator<string> {
  let before = `{${JSON.stringify(key)}:[`;
  for await (const batch of batches) {
    if (batch.length === 0) continue;
    yield before + JSON.stringify(batch).slice(1, -1);
    before = ',';
  }
  yield before === ',' ? ']}' : `${before}]}`;
}

/** Answers with `{"<key>":[…]}`, piece by piece: a long list never is in the memory as a whole. */
export async function sendList(res: Response, key: string, batches: AsyncIterable<unknown[]>): Promise<void> {
  const pieces = toJson(key, batches);
  const first = await pieces.next(); // if this fails, the caller can still answer with an error
  res.type('json');
  try {
    await pipeline(async function* () {
      yield first.value;
      yield* pieces;
    }, res);
  } catch (err) {
    // The connection is closed now, so nobody can take the first pieces for the complete list
    const { code } = err as NodeJS.ErrnoException;
    if (code !== 'ERR_STREAM_PREMATURE_CLOSE') logger.error('[Lists] Broken off', { key, code: code ?? 'unknown' });
  }
}
