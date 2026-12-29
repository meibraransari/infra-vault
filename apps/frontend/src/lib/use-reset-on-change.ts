'use client';

import { useState } from 'react';

/**
 * Calls `reset` in the render where `key` differs from the previous one (never on the first render),
 * so state that depends on `key` is already reset when that render is painted. `reset` may only set
 * state of the component that calls this hook.
 * See https://react.dev/reference/react/useState#storing-information-from-previous-renders
 */
export function useResetOnChange(key: string | number | boolean | null | undefined, reset: () => void): void {
  const [seenKey, setSeenKey] = useState(key);
  if (!Object.is(seenKey, key)) {
    setSeenKey(key);
    reset();
  }
}
