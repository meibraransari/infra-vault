/** The position of the quotation mark that ends the text starting at `from`, or -1. */
export function findClosingQuote(text: string, from: number): number {
  for (let at = text.indexOf('"', from); at >= 0; at = text.indexOf('"', at + 1)) {
    let backslashes = 0;
    while (at - 1 - backslashes >= from && text[at - 1 - backslashes] === '\\') backslashes += 1;
    if (backslashes % 2 === 0) return at;
  }
  return -1;
}

/**
 * Counts the values of a JSON text without creating them. JSON.parse() takes about 60 bytes for
 * each "[]", so without this check a few megabytes could use up the memory of the server.
 */
export function countValues(text: string): number {
  let count = 1;
  for (let at = 0; at < text.length; at += 1) {
    const character = text[at];
    if (character === '"') {
      at = findClosingQuote(text, at + 1);
      if (at < 0) break; // not valid JSON, so nothing behind it will be created
    } else if (character === '[' || character === '{' || character === ',') count += 1;
  }
  return count;
}

/** More levels than anybody needs, but few enough for functions that call themselves for each one. */
export const MAX_NESTING = 100;

/** The names under which requests carry secrets. These are stored encrypted, so they can hold a NUL character. */
const SECRET_KEYS = new Set(['value', 'newValue', 'payload', 'content']);

/**
 * Whether the database can store what a request contains. It has no NUL characters, and half of a
 * surrogate pair is not a character at all. Such text would otherwise fail in the middle of a
 * request, as an error of the server.
 */
export function isStorable(body: unknown): boolean {
  let level: Array<{ value: unknown; isSecret: boolean }> = [{ value: body, isSecret: false }];
  for (let nesting = 0; level.length > 0; nesting += 1) {
    if (nesting > MAX_NESTING) return false;
    const inner: typeof level = [];
    for (const { value, isSecret } of level) {
      if (typeof value === 'string') {
        if (/\p{Cs}/u.test(value) || (!isSecret && value.includes('\0'))) return false;
      } else if (typeof value === 'object' && value !== null) {
        for (const [key, detail] of Object.entries(value)) {
          inner.push({ value: key, isSecret: false }, { value: detail, isSecret: isSecret || SECRET_KEYS.has(key) });
        }
      }
    }
    level = inner;
  }
  return true;
}
