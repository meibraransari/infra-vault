import { readdirSync } from 'fs';
import path from 'path';
import prisma from '../lib/prisma';

const MIGRATIONS_FOLDER = path.resolve(__dirname, '../../prisma/migrations');

interface MigrationRow {
  migration_name: string;
  finished_at: Date | null;
  rolled_back_at: Date | null;
}

/** Compares the migrations of this release with the ones recorded in the database. */
export function findSchemaProblems(expected: string[], recorded: MigrationRow[]): string[] {
  const active = recorded.filter(row => !row.rolled_back_at);
  const finished = new Set(active.filter(row => row.finished_at).map(row => row.migration_name));
  const failed = active.filter(row => !row.finished_at && !finished.has(row.migration_name));
  return [
    ...failed.map(row => `${row.migration_name} did not finish`),
    ...expected
      .filter(name => !finished.has(name) && !failed.some(row => row.migration_name === name))
      .map(name => `${name} is missing`),
  ];
}

/** The API never changes the schema itself, and never runs on one that does not match its code. */
export async function assertSchemaIsCurrent(): Promise<void> {
  const expected = readdirSync(MIGRATIONS_FOLDER, { withFileTypes: true })
    .filter(entry => entry.isDirectory())
    .map(entry => entry.name)
    .sort();
  if (expected.length === 0) throw new Error('This installation contains no database migrations.');

  let recorded: MigrationRow[];
  try {
    recorded = await prisma.$queryRaw<MigrationRow[]>`
      SELECT migration_name, finished_at, rolled_back_at FROM "_prisma_migrations"`;
  } catch (err) {
    // 42P01: the table does not exist, so nothing was ever migrated
    if (!String(err).includes('42P01')) throw err;
    recorded = [];
  }
  const problems = findSchemaProblems(expected, recorded);
  if (problems.length > 0) {
    throw new Error(`The database schema does not match this release (${problems.join(', ')}). Run "npm run db:deploy" first.`);
  }
}
