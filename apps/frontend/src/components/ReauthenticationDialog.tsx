'use client';

import { useEffect, useRef, useState } from 'react';
import AuthenticatorCodeField from '@/components/AuthenticatorCodeField';
import Modal, { ModalOverlay } from '@/components/Modal';
import PasswordInput from '@/components/PasswordInput';
import { useAuth } from '@/lib/auth-context';
import * as api from '@/lib/api';

/**
 * Opens when the server wants to know again who is there before a sensitive action. The request that
 * triggered it is repeated after a successful confirmation, and fails if the dialog is cancelled.
 *
 * What is asked for depends on the account: somebody who signs in through an identity provider has no
 * password here, and confirms with the authenticator app, an emailed code or a new sign-in there.
 */
export default function ReauthenticationDialog() {
  const { user, accessToken } = useAuth();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [emailCode, setEmailCode] = useState('');
  const [emailNotice, setEmailNotice] = useState('');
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

  if (!open || !user) return null;

  const proofs = user.identityProofs ?? [];
  const isDirectoryAccount = proofs.includes('directory');
  const asksForPassword = proofs.includes('password') || isDirectoryAccount;
  const asksForTotp = Boolean(user.totpEnabled);
  const asksForEmailCode = !asksForPassword && !asksForTotp && proofs.includes('email_code');
  const canConfirmHere = asksForPassword || asksForTotp || asksForEmailCode;
  const canUseProvider = proofs.includes('provider');

  function close(confirmed: boolean) {
    pending.current?.resolve(confirmed);
    pending.current = null;
    setOpen(false);
    setPassword('');
    setEmailCode('');
    setEmailNotice('');
    setTotpCode('');
    setError('');
  }

  /** Runs one step and shows what went wrong with it. */
  async function run(step: () => Promise<void>) {
    setBusy(true);
    setError('');
    try {
      await step();
    } catch (err: unknown) {
      setTotpCode('');
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !canConfirmHere) return;
    void run(async () => {
      await api.reauthenticate(accessToken, {
        ...(asksForPassword ? { password } : {}),
        ...(asksForEmailCode ? { emailCode: emailCode.trim() } : {}),
        ...(asksForTotp ? { totpCode: totpCode.trim() } : {}),
      });
      close(true);
    });
  }

  function requestEmailCode() {
    if (!user) return;
    void run(async () => {
      const { message } = await api.sendOtp(user.email);
      setEmailNotice(message || 'The code is on its way.');
    });
  }

  let instruction = 'Your account has no way to confirm this at the moment. Contact your administrator.';
  if (asksForPassword) {
    instruction = `Enter your ${isDirectoryAccount ? 'directory password' : 'password'} to continue.`;
  } else if (asksForTotp) {
    instruction = 'Enter the code of your authenticator app to continue.';
  } else if (asksForEmailCode) {
    instruction = 'We can send a code to your email address.';
  } else if (canUseProvider) {
    instruction = 'Sign in once more at your identity provider.';
  }

  return (
    <ModalOverlay onClose={busy ? undefined : () => close(false)} style={{ zIndex: 9800 }}>
      <Modal style={{ maxWidth: 420 }}>
        <h3 style={{ margin: 0, fontSize: '1.05rem' }}>
          Confirm it&apos;s you
        </h3>
        <p style={{ margin: '0.35rem 0 1rem', fontSize: '0.82rem', color: 'var(--on-surface-variant)' }}>
          This action needs a sign-in from the last 10 minutes. {instruction}
        </p>
        <form onSubmit={handleSubmit}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem', marginBottom: '1rem' }}>
            {asksForPassword && (
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label" htmlFor="reauth-password">
                  {isDirectoryAccount ? 'Directory Password' : 'Password'}
                </label>
                <PasswordInput
                  id="reauth-password"
                  autoComplete="current-password"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  autoFocus
                  required
                />
              </div>
            )}
            {asksForEmailCode && (
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label" htmlFor="reauth-email-code">Code from the Email</label>
                <div style={{ display: 'flex', gap: '0.45rem' }}>
                  <input
                    id="reauth-email-code"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    className="form-input"
                    style={{ flex: 1, minWidth: 0, fontFamily: 'var(--font-mono)', letterSpacing: '0.18em' }}
                    value={emailCode}
                    onChange={e => setEmailCode(e.target.value)}
                    required
                  />
                  <button type="button" className="btn btn-ghost" onClick={requestEmailCode} disabled={busy}>
                    {emailNotice ? 'Send again' : 'Send code'}
                  </button>
                </div>
                {emailNotice && (
                  <p style={{ margin: '0.35rem 0 0', fontSize: '0.75rem', color: 'var(--on-surface-variant)' }}>{emailNotice}</p>
                )}
              </div>
            )}
            {asksForTotp && (
              <AuthenticatorCodeField
                id="reauth-totp"
                value={totpCode}
                onChange={setTotpCode}
                autoFocus={!asksForPassword}
              />
            )}
            {canUseProvider && (
              <div>
                <button
                  type="button"
                  className={canConfirmHere ? 'btn btn-ghost' : 'btn btn-primary'}
                  style={{ width: '100%' }}
                  disabled={busy}
                  onClick={() => api.openSingleSignOn(window.location.pathname + window.location.search, true)}
                >
                  🆔 {canConfirmHere ? 'Use single sign-on instead' : 'Continue with single sign-on'}
                </button>
                <p style={{ margin: '0.35rem 0 0', fontSize: '0.75rem', color: 'var(--on-surface-variant)' }}>
                  You leave this page and come back to it afterwards. What you have not saved is lost.
                </p>
              </div>
            )}
          </div>
          {error && (
            <p role="alert" style={{ margin: '0 0 0.75rem', fontSize: '0.8rem', color: '#fda4af' }}>{error}</p>
          )}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
            <button type="button" className="btn btn-ghost" onClick={() => close(false)} disabled={busy}>
              Cancel
            </button>
            {canConfirmHere && (
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? 'Checking…' : 'Confirm'}
              </button>
            )}
          </div>
        </form>
      </Modal>
    </ModalOverlay>
  );
}
