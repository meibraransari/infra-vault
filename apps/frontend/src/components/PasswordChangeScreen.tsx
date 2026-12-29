'use client';

import { useState } from 'react';
import PasswordInput from '@/components/PasswordInput';
import { useAuth } from '@/lib/auth-context';
import * as api from '@/lib/api';
import { useMinPasswordLength } from '@/lib/use-min-password-length';

/** Replaces the app while the account still has a temporary password: the server refuses everything else. */
export default function PasswordChangeScreen() {
  const { user, accessToken, updateTokens, clearMustChangePassword, logout } = useAuth();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const minLength = useMinPasswordLength();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken) return;
    if (newPassword !== confirmPassword) {
      setError('The two new passwords do not match.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const res = await api.changePassword(accessToken, currentPassword, newPassword);
      if (res.accessToken) updateTokens(res.accessToken);
      clearMustChangePassword();
    } catch (err: unknown) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <div className="auth-page">
      <form className="card" style={{ width: '100%', maxWidth: 440 }} onSubmit={handleSubmit}>
        <h1 style={{ margin: 0, fontSize: '1.3rem' }}>Set your own password</h1>
        <p style={{ margin: '0.4rem 0 1.1rem', fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          {user?.email} still has a temporary password. Choose a new one to continue.
        </p>
        <div className="form-group">
          <label className="form-label" htmlFor="temp-password">Temporary password</label>
          <PasswordInput
            id="temp-password"
            autoComplete="current-password"
            value={currentPassword}
            onChange={e => setCurrentPassword(e.target.value)}
            autoFocus
            required
          />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="new-password">New password (min {minLength} characters)</label>
          <PasswordInput
            id="new-password"
            autoComplete="new-password"
            value={newPassword}
            onChange={e => setNewPassword(e.target.value)}
            minLength={minLength}
            required
          />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="confirm-password">Repeat the new password</label>
          <PasswordInput
            id="confirm-password"
            autoComplete="new-password"
            value={confirmPassword}
            onChange={e => setConfirmPassword(e.target.value)}
            required
          />
        </div>
        {error && (
          <p role="alert" style={{ margin: '0 0 0.75rem', fontSize: '0.8rem', color: '#fda4af' }}>{error}</p>
        )}
        <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem' }}>
          <button type="button" className="btn btn-ghost" onClick={() => void logout()} disabled={busy}>
            Sign Out
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Saving…' : 'Save and Continue'}
          </button>
        </div>
      </form>
    </div>
  );
}
