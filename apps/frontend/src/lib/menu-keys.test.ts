import assert from 'node:assert/strict';
import test from 'node:test';
import { handleMenuKeys } from './menu-keys.ts';

class FakeInput {
  type = 'number';
}
const page: { activeElement: unknown } = { activeElement: null };
Object.assign(globalThis, { document: page, HTMLInputElement: FakeInput });

/** Presses one key with the focus on entry `at` (-1 is the field of the menu) and reports what happened. */
function press(key: string, { at, count = 3, chosen = -1, shiftKey = false, columns = 1, target = {} as object }: {
  at: number; count?: number; chosen?: number; shiftKey?: boolean; columns?: number; target?: object;
}) {
  const entries = Array.from({ length: count }, (_, i) => ({
    classList: { contains: (name: string) => name === 'is-selected' && i === chosen },
    focus() {
      page.activeElement = this;
    },
  }));
  page.activeElement = entries[at] ?? 'field';
  const result = { focus: -1, closed: false, prevented: false };
  const event = { key, shiftKey, target, preventDefault: () => (result.prevented = true) };
  const menu = { querySelectorAll: () => entries };
  handleMenuKeys(event as unknown as KeyboardEvent, menu as unknown as HTMLElement, () => (result.closed = true), columns);
  result.focus = entries.findIndex(entry => entry === page.activeElement);
  return result;
}

test('the arrow keys lead from the field to the chosen entry and stop at both ends', () => {
  assert.equal(press('ArrowDown', { at: -1 }).focus, 0);
  assert.equal(press('ArrowDown', { at: -1, chosen: 2 }).focus, 2);
  assert.equal(press('ArrowDown', { at: 0 }).focus, 1);
  assert.equal(press('ArrowDown', { at: 2 }).focus, 2);
  assert.equal(press('ArrowUp', { at: 0 }).focus, 0);
  assert.equal(press('a', { at: 0 }).prevented, false);
});

test('the Tab key leads through the menu and closes it at its ends', () => {
  assert.equal(press('Tab', { at: -1 }).focus, 0);
  assert.equal(press('Tab', { at: 1 }).focus, 2);
  // The browser goes on from the field, so the key keeps its effect
  assert.deepEqual(press('Tab', { at: 2 }), { focus: 2, closed: true, prevented: false });
  assert.deepEqual(press('Tab', { at: 0, shiftKey: true }), { focus: 0, closed: true, prevented: true });
  assert.deepEqual(press('Tab', { at: -1, shiftKey: true }), { focus: -1, closed: true, prevented: false });
});

test('a calendar moves by days and by weeks, and its number fields keep the arrow keys', () => {
  assert.equal(press('ArrowDown', { at: 3, count: 40, columns: 7 }).focus, 10);
  assert.equal(press('ArrowLeft', { at: 3, count: 40, columns: 7 }).focus, 2);
  assert.equal(press('ArrowLeft', { at: 1 }).prevented, false);
  assert.equal(press('ArrowUp', { at: 3, count: 40, columns: 7, target: new FakeInput() }).prevented, false);
});

test('Escape closes the menu', () => {
  assert.equal(press('Escape', { at: 1 }).closed, true);
});
