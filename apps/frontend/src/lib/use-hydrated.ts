'use client';

import { useSyncExternalStore } from 'react';

const subscribe = () => () => {};

/** False in server HTML and while hydrating it, true afterwards. Guards portals and other browser-only output. */
export function useHydrated(): boolean {
  return useSyncExternalStore(
    subscribe,
    () => true,
    () => false,
  );
}
