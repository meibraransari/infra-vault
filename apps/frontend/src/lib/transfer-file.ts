/** Helpers for files with credentials. They save the user a request: the server checks everything again. */

import type { ExportMode, ImportPreviewRow } from './api.ts';

const MB = 1024 * 1024;
/** The server accepts files up to this size, in requests of up to 12 MB. */
const MAX_FILE_BYTES = 7 * MB;
const MAX_CONTENT_BYTES = 11.5 * MB;

/** What the installation allows, as chosen in the settings */
export const EXPORT_MODES: Record<ExportMode, string> = {
  ENCRYPTED_ONLY: '🔒 Encrypted files only',
  ALLOW_PLAINTEXT: '⚠️ Also readable CSV, JSON and .env files',
  DISABLED: '🚫 No exports',
};

/** "1 credential", "5,000 credentials" */
export function countOf(count: number, singular: string, plural = `${singular}s`): string {
  return `${count.toLocaleString('en-US')} ${count === 1 ? singular : plural}`;
}

/** Why a file cannot be imported, judged by its size alone. */
export function findSizeProblem(bytes: number): string | null {
  if (bytes === 0) return 'This file is empty.';
  if (bytes <= MAX_FILE_BYTES) return null;
  return `This file has ${(bytes / MB).toFixed(1)} MB. Up to 7 MB can be imported at once: split it, for example by project.`;
}

/** In a request, line breaks and quotes take more space than in the file. */
export function fitsIntoRequest(content: string): boolean {
  return new TextEncoder().encode(JSON.stringify(content)).length <= MAX_CONTENT_BYTES;
}

/** Whether this is a file from an encrypted export, which needs its passphrase. */
export function isEncryptedExport(content: string): boolean {
  return /^\uFEFF?\s*\{\s*"format"\s*:\s*"infra-vault-export"/.test(content);
}

/** What needs attention comes first; otherwise the order of the file stays. */
export function sortByAttention(rows: ImportPreviewRow[]): ImportPreviewRow[] {
  const rank = (row: ImportPreviewRow) => (row.problems.length > 0 ? 0 : row.hints.length > 0 ? 1 : 2);
  return [...rows].sort((a, b) => rank(a) - rank(b) || a.position - b.position);
}
