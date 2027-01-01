'use client';

import { useState } from 'react';
import { getPublicSystemSettings } from './api';
import { useAuth } from './auth-context';
import { useToast } from './toast-context';

const STANDARD_SECONDS = 30;

/** One for all pages: a secret must not stay in the clipboard because the page was left in the meantime. */
const clipboard: { countdown?: ReturnType<typeof setInterval> } = {};

/** Copies secrets, and empties the clipboard after the time an administrator has set. */
export function useSecretClipboard() {
  const { accessToken } = useAuth();
  const { addToast } = useToast();
  const [secondsLeft, setSecondsLeft] = useState(0);

  async function copySecret(text: string, label: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      addToast('The browser did not allow copying. Select the text and copy it yourself', 'error');
      return;
    }
    const settings = await getPublicSystemSettings(accessToken ?? undefined).catch(() => null);
    let left = settings?.clipboardClearSeconds ?? STANDARD_SECONDS;
    clearInterval(clipboard.countdown);
    setSecondsLeft(Math.max(0, left));
    addToast(left > 0 ? `${label} copied (auto-clears in ${left}s)` : `${label} copied`);
    if (left <= 0) return;
    clipboard.countdown = setInterval(() => {
      left -= 1;
      setSecondsLeft(left);
      if (left > 0) return;
      clearInterval(clipboard.countdown);
      navigator.clipboard.writeText('').catch(() => {});
    }, 1000);
  }

  return { copySecret, secondsLeft };
}
