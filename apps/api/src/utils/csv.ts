/**
 * One CSV field. Spreadsheet programs run text that starts with one of these characters as a
 * formula, so such values get a leading apostrophe and stay text.
 */
export function csvField(value: unknown): string {
  const text = value === null || value === undefined ? '' : String(value);
  const isNumber = typeof value === 'number';
  const safe = !isNumber && /^[\s]*[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function csvDocument(header: string[], rows: unknown[][]): string {
  return [header.join(','), ...rows.map(row => row.map(csvField).join(','))].join('\n');
}
