const ARROWS: Record<string, [row: number, column: number]> = {
  ArrowDown: [1, 0],
  ArrowUp: [-1, 0],
  ArrowRight: [0, 1],
  ArrowLeft: [0, -1],
};

/**
 * The keys of an open menu. It is drawn at the end of the page, but the arrow keys and the Tab key treat it
 * as if it stood right behind its field: they lead into it, and after the last entry on to the next field.
 *
 * @param close closes the menu and gives the focus back to its field
 * @param columns how many entries stand in one row
 */
export function handleMenuKeys(e: KeyboardEvent, menu: HTMLElement | null, close: () => void, columns = 1): void {
  if (e.key === 'Escape') return close();

  const isTab = e.key === 'Tab';
  const [row, column] = ARROWS[e.key] ?? [0, 0];
  const step = isTab ? (e.shiftKey ? -1 : 1) : row * columns + (columns > 1 ? column : 0);
  const entries = [...(menu?.querySelectorAll<HTMLElement>('input, button:not(:disabled)') ?? [])];
  // In a number field the arrow keys change the number
  const isNumber = e.target instanceof HTMLInputElement && e.target.type === 'number';
  if (step === 0 || entries.length === 0 || (isNumber && !isTab)) return;

  const at = entries.findIndex(entry => entry === document.activeElement);
  const chosen = entries.findIndex(entry => entry.classList.contains('is-selected'));
  const next = at >= 0 ? at + step : step > 0 ? Math.max(chosen, 0) : -1;
  if (isTab && !entries[next]) {
    close();
    // Backwards the field itself comes first. Forwards the browser goes on from there.
    if (at >= 0 && e.shiftKey) e.preventDefault();
    return;
  }
  e.preventDefault();
  entries[Math.min(Math.max(next, 0), entries.length - 1)].focus();
}
