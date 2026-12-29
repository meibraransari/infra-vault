import { describe, expect, it } from 'vitest';
import { assertSchemaIsCurrent, findSchemaProblems } from './schema-check';

const row = (migration_name: string, state: 'finished' | 'failed' | 'rolled-back' = 'finished') => ({
  migration_name,
  finished_at: state === 'finished' ? new Date() : null,
  rolled_back_at: state === 'rolled-back' ? new Date() : null,
});

describe('schema check at startup', () => {
  it('accepts a database with every migration', async () => {
    expect(findSchemaProblems(['a', 'b'], [row('a'), row('b')])).toEqual([]);
    await expect(assertSchemaIsCurrent()).resolves.toBeUndefined();
  });

  it('reports missing and failed migrations', () => {
    expect(findSchemaProblems(['a', 'b'], [row('a')])).toEqual(['b is missing']);
    expect(findSchemaProblems(['a', 'b'], [row('a'), row('b', 'failed')])).toEqual(['b did not finish']);
    expect(findSchemaProblems(['a'], [])).toEqual(['a is missing']);
  });

  it('accepts a migration that succeeded after a rolled back attempt', () => {
    expect(findSchemaProblems(['a'], [row('a', 'rolled-back'), row('a')])).toEqual([]);
    expect(findSchemaProblems(['a'], [row('a', 'rolled-back')])).toEqual(['a is missing']);
  });

  it('accepts a database that is ahead, so an older release can be rolled back to', () => {
    expect(findSchemaProblems(['a'], [row('a'), row('b')])).toEqual([]);
  });
});
