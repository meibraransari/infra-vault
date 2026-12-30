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

export const csvLine = (cells: unknown[]): string => cells.map(csvField).join(',');

export function csvDocument(header: string[], rows: unknown[][]): string {
  return [header.join(','), ...rows.map(csvLine)].join('\n');
}

/** The message names the row, never its content. */
export class CsvSyntaxError extends Error {}

/** Spreadsheet programs separate with commas, semicolons or tabs, depending on the language of the computer. */
function findDelimiter(text: string): string {
  const heading = text.split(/\r\n|\r|\n/, 200).find(line => line.trim() && !/^"?\s*#/.test(line)) || '';
  const unquoted = heading.replace(/"[^"]*"/g, '');
  const count = (delimiter: string) => unquoted.split(delimiter).length;
  return [',', ';', '\t'].reduce((best, next) => (count(next) > count(best) ? next : best));
}

// A small file can consist of millions of empty cells, and each of them takes memory
const MAX_ROWS = 20_000;
const MAX_CELLS = 1_000_000;

/** Every row with its cells. Index 0 is what a spreadsheet shows as row 1. */
export function parseCsv(text: string): string[][] {
  const cellEnd = new RegExp(`[${findDelimiter(text)}\r\n]|$`, 'g');
  const rows: string[][] = [];
  let row: string[] = [];
  let cellCount = 0;
  let at = 0;
  for (;;) {
    cellCount += 1;
    if (rows.length >= MAX_ROWS || cellCount > MAX_CELLS) {
      throw new CsvSyntaxError(`This file has more than ${MAX_ROWS} rows or ${MAX_CELLS} cells.`);
    }
    let cell = '';
    const isQuoted = text[at] === '"';
    if (isQuoted) {
      for (at += 1; ; at += 2) {
        const quote = text.indexOf('"', at);
        if (quote < 0) throw new CsvSyntaxError(`A quotation mark opened in row ${rows.length + 1} is never closed.`);
        cell += text.slice(at, quote);
        at = quote;
        if (text[quote + 1] !== '"') break;
        cell += '"';
      }
      at += 1;
    }
    cellEnd.lastIndex = at;
    const end = cellEnd.exec(text)!.index;
    const rest = text.slice(at, end);
    if (isQuoted && rest.trim()) {
      throw new CsvSyntaxError(`Row ${rows.length + 1} has text after a closing quotation mark.`);
    }
    row.push(isQuoted ? cell : rest);

    at = end + 1;
    if (end < text.length && !/[\r\n]/.test(text[end])) continue;
    rows.push(row);
    row = [];
    if (text[end] === '\r' && text[at] === '\n') at += 1;
    if (at >= text.length) return rows;
  }
}
