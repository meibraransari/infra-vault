'use client';

import { useCallback, useSyncExternalStore } from 'react';

interface StoredEntry {
  value: string | null;
  listeners: Set<() => void>;
}

/** One entry per key that a mounted component uses. */
const entries = new Map<string, StoredEntry>();

function readStorage(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function getValue(key: string): string | null {
  const entry = entries.get(key);
  return entry ? entry.value : readStorage(key);
}

function addListener(key: string, listener: () => void): () => void {
  const entry = entries.get(key) ?? { value: readStorage(key), listeners: new Set() };
  entries.set(key, entry);
  entry.listeners.add(listener);
  return () => {
    entry.listeners.delete(listener);
    if (entry.listeners.size === 0) entries.delete(key);
  };
}

function setValue(key: string, next: string | null): void {
  try {
    if (next === null) localStorage.removeItem(key);
    else localStorage.setItem(key, next);
  } catch {
    // Storage is blocked or full: the value still applies until the page is left.
  }
  const entry = entries.get(key);
  if (!entry) return;
  entry.value = next;
  entry.listeners.forEach(listener => listener());
}

/**
 * A localStorage string and its setter; storing null removes the key. The value is read when the
 * first component using the key mounts and then changes only through the setter, so another browser
 * tab cannot switch the layout under the user. It is null in server HTML and while hydrating it.
 */
export function useStoredValue(key: string): [string | null, (next: string | null) => void] {
  const subscribe = useCallback((listener: () => void) => addListener(key, listener), [key]);
  const getSnapshot = useCallback(() => getValue(key), [key]);
  const value = useSyncExternalStore(subscribe, getSnapshot, () => null);
  const store = useCallback((next: string | null) => setValue(key, next), [key]);
  return [value, store];
}
