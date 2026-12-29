'use client';

import { useEffect, useRef, useState } from 'react';
import PasswordInput from '@/components/PasswordInput';
import { useAuth } from '@/lib/auth-context';
import * as api from '@/lib/api';

/**
 * Opens when the server wants the password again before a sensitive action. The request that
 * triggered it is repeated after a successful confirmation, and fails if the dialog is cancelled.
 */
export default function ReauthenticationDialog() {
  const { user, accessToken } = useAuth();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const pending = useRef<{ answer: Promise<boolean>; resolve: (confirmed: boolean) => void } | null>(null);

  useEffect(() => {
    api.setReauthenticationPrompt(() => {
      if (!pending.current) {
        let resolve: (confirmed: boolean) => void = () => {};
        const answer = new Promise<boolean>(r => {
          resolve = r;
        });
        pending.current = { answer, resolve };
        setOpen(true);
      }
      return pending.current.answer;
    });
    return () => {
      api.setReauthenticationPrompt(null);
      pending.current?.resolve(false);
      pending.current = null;
    };
  }, []);

  function close(confirmed: boolean) {
    pending.current?.resolve(confirmed);
    pending.current = null;
    setOpen(false);
    setPassword('');
    setTotpCode('');
    setError('');
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken) return;
    setBusy(true);
    setError('');
    try {
      await api.reauthenticate(accessToken, { password, ...(user?.totpEnabled ? { totpCode: totpCode.trim() } : {}) });
      close(true);
    } catch (err: unknown) {
      setTotpCode('');
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!open) return null;

  return (
    <div className="modal-overlay" style={{ zIndex: 9800 }}>
      <form
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="reauth-title"
        style={{ maxWidth: 420 }}
        onSubmit={handleSubmit}
        onKeyDown={e => {
          if (e.key === 'Escape' && !busy) close(false);
        }}
      >
        <h3 id="reauth-title" style={{ margin: 0, fontSize: '1.05rem' }}>
          Confirm it&apos;s you
        </h3>
        <p style={{ margin: '0.35rem 0 1rem', fontSize: '0.82rem', color: 'var(--on-surface-variant)' }}>
          This action needs a sign-in from the last 10 minutes. Enter your password to continue.
        </p>
        <div className="form-group">
          <label className="form-label" htmlFor="reauth-password">Password</label>
          <PasswordInput
            id="reauth-password"
            autoComplete="current-password"
            value={password}
            onChange={e => setPassword(e.target.value)}
            autoFocus
            required
          />
        </div>
        {user?.totpEnabled && (
          <div className="form-group">
            <label className="form-label" htmlFor="reauth-totp">6-Digit Authenticator Code</label>
            <input
              id="reauth-totp"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="\d{6}"
              maxLength={6}
              className="form-input"
              value={totpCode}
              onChange={e => setTotpCode(e.target.value)}
              style={{ fontFamily: 'var(--font-mono)', letterSpacing: '0.18em' }}
              required
            />
          </div>
        )}
        {error && (
          <p role="alert" style={{ margin: '0 0 0.75rem', fontSize: '0.8rem', color: '#fda4af' }}>{error}</p>
        )}
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
          <button type="button" className="btn btn-ghost" onClick={() => close(false)} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Checking…' : 'Confirm'}
          </button>
        </div>
      </form>
    </div>
  );
}
