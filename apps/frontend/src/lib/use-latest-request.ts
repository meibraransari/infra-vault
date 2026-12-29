'use client';

import { useCallback, useRef } from 'react';

/**
 * Keeps an old response from replacing a newer one, for example after switching organization while
 * a list is still loading. Call the returned function when a request starts; it returns a check that
 * stays true until the next request starts. Apply the response only while that check is true.
 */
export function useLatestRequest(): () => () => boolean {
  const latestId = useRef(0);
  return useCallback(() => {
    const id = latestId.current + 1;
    latestId.current = id;
    return () => latestId.current === id;
  }, []);
}
