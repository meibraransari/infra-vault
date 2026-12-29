'use client';

import { useCallback, useSyncExternalStore } from 'react';

const STEP_MS = 1000;

/**
 * Rounded up to a whole second: every read during one render gives the same value, and an item
 * created a moment ago never gets a negative age.
 */
function readClock(): number {
  return Math.ceil(Date.now() / STEP_MS) * STEP_MS;
}

function readServerClock(): number {
  return 0;
}

/**
 * Current time in milliseconds for relative times and expiry badges. It is fresh on every render,
 * and the component re-renders every `intervalMs` so the labels keep moving on an idle page.
 */
export function useNow(intervalMs = 30_000): number {
  const subscribe = useCallback(
    (onTick: () => void) => {
      const timer = setInterval(onTick, intervalMs);
      return () => clearInterval(timer);
    },
    [intervalMs],
  );
  return useSyncExternalStore(subscribe, readClock, readServerClock);
}
