import { useEffect, useState } from 'react';
import * as api from './api';

/** The minimum from System Settings. The API checks it again; this only avoids a failed attempt. */
export function useMinPasswordLength(): number {
  const [minLength, setMinLength] = useState(12);
  useEffect(() => {
    api
      .getPublicSystemSettings()
      .then(settings => {
        if (settings.minPasswordLength) setMinLength(settings.minPasswordLength);
      })
      .catch(() => {});
  }, []);
  return minLength;
}
