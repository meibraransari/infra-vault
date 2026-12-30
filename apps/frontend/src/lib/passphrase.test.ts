// Run with: node --test src/lib/passphrase.test.ts
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generatePassphrase } from './passphrase.ts';

test('a passphrase has 25 readable characters in five groups', () => {
  for (let i = 0; i < 200; i += 1) assert.match(generatePassphrase(), /^([0-9a-hjkmnp-tv-z]{5}-){4}[0-9a-hjkmnp-tv-z]{5}$/);
});

test('all characters are equally likely, and no passphrase comes twice', () => {
  const passphrases = Array.from({ length: 4000 }, generatePassphrase);
  assert.equal(new Set(passphrases).size, passphrases.length);

  const counts = new Map<string, number>();
  for (const character of passphrases.join('').replace(/-/g, '')) counts.set(character, (counts.get(character) ?? 0) + 1);
  assert.equal(counts.size, 32);
  const expected = (4000 * 25) / 32;
  for (const [character, count] of counts) {
    assert.ok(Math.abs(count - expected) < expected * 0.15, `${character} came ${count} times instead of about ${expected}`);
  }
});
