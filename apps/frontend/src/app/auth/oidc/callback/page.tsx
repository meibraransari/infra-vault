'use client';

import { Suspense, useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import * as api from '@/lib/api';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { IconShield } from '@/components/kv-icons';

function sanitizeNextPath(raw?: string | null): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\')) {
    return '/dashboard';
  }
  return raw;
}

function OidcCallbackInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { applySession } = useAuth();
  const { addToast } = useToast();

  const [statusMessage, setStatusMessage] = useState('Completing Single Sign-On verification…');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [forcedTotpSetup, setForcedTotpSetup] = useState<api.TotpSetup | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [verifyingTotp, setVerifyingTotp] = useState(false);

  const ssoCode = searchParams.get('sso_code') || '';
  const nextPath = sanitizeNextPath(searchParams.get('redirect'));
  const displayError = !ssoCode ? 'Missing single-use SSO ticket. Please start sign-in again.' : errorMessage;

  useEffect(() => {
    if (!ssoCode) {
      return;
    }

    let cancelled = false;
    (async () => {
      try {
        const res = await api.exchangeOidcCode(ssoCode);
        if (cancelled) return;
        if (res.requiresTotpSetup && res.totpSetup) {
          setForcedTotpSetup(res.totpSetup);
          setStatusMessage('Administrator policy requires Authenticator App 2FA to finish SSO.');
          return;
        }
        if (res.success && res.accessToken) {
          await applySession(res.accessToken);
          addToast('Signed in via Single Sign-On');
          router.replace(nextPath);
          return;
        }
        setErrorMessage(res.message || 'Single Sign-On could not complete');
      } catch (err: unknown) {
        if (!cancelled) {
          setErrorMessage((err as Error).message || 'Single Sign-On verification failed');
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [ssoCode, nextPath, applySession, addToast, router]);

  async function handleFinishForcedTotp(e: React.FormEvent) {
    e.preventDefault();
    if (!forcedTotpSetup) return;
    setVerifyingTotp(true);
    try {
      const res = await api.completeForcedTotpEnrollment(forcedTotpSetup.enrollToken, totpCode.trim());
      if (res.success && res.accessToken) {
        await applySession(res.accessToken);
        addToast('Authenticator 2FA enrolled — signed in via SSO');
        router.replace(nextPath);
      }
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setVerifyingTotp(false);
    }
  }

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '2rem',
        background: 'var(--background)',
      }}
    >
      <div className="card" style={{ width: '100%', maxWidth: 460, padding: '2rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', marginBottom: '1rem' }}>
          <div
            style={{
              width: 38,
              height: 38,
              borderRadius: 10,
              background: 'rgba(45, 212, 191, 0.12)',
              border: '1px solid rgba(45, 212, 191, 0.28)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: 'var(--primary)',
            }}
          >
            <IconShield size={18} />
          </div>
          <div>
            <div style={{ fontSize: '0.7rem', letterSpacing: '0.12em', color: 'var(--primary)', textTransform: 'uppercase' }}>
              Enterprise Single Sign-On
            </div>
            <h1 style={{ margin: 0, fontSize: '1.15rem' }}>Infra Vault OIDC Callback</h1>
          </div>
        </div>

        {displayError ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div
              style={{
                padding: '0.85rem 1rem',
                borderRadius: 10,
                background: 'rgba(244, 63, 94, 0.12)',
                border: '1px solid rgba(244, 63, 94, 0.35)',
                color: '#fda4af',
                fontSize: '0.84rem',
              }}
            >
              ❌ {displayError}
            </div>
            <button type="button" className="btn btn-primary" onClick={() => router.replace('/login')}>
              ← Return to Sign In
            </button>
          </div>
        ) : forcedTotpSetup ? (
          <form onSubmit={handleFinishForcedTotp} style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
            <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--on-surface-variant)' }}>{statusMessage}</p>
            <div style={{ textAlign: 'center', padding: '0.75rem', background: '#fff', borderRadius: 12 }}>
              <img src={forcedTotpSetup.qrDataUrl} alt="Authenticator QR" style={{ width: 176, height: 176, margin: '0 auto' }} />
            </div>
            <code
              style={{
                display: 'block',
                textAlign: 'center',
                fontSize: '0.76rem',
                padding: '0.45rem',
                background: 'var(--surface-container-low)',
                borderRadius: 8,
              }}
            >
              {forcedTotpSetup.secret}
            </code>
            <input
              className="form-input"
              placeholder="Enter 6-digit authenticator code"
              inputMode="numeric"
              maxLength={6}
              value={totpCode}
              onChange={e => setTotpCode(e.target.value)}
              required
            />
            <button type="submit" className="btn btn-primary" disabled={verifyingTotp || totpCode.trim().length < 6}>
              {verifyingTotp ? 'Verifying…' : 'Verify & Complete SSO →'}
            </button>
          </form>
        ) : (
          <p style={{ margin: 0, fontSize: '0.88rem', color: 'var(--on-surface-variant)' }}>
            🔄 {statusMessage}
          </p>
        )}
      </div>
    </div>
  );
}

export default function OidcCallbackPage() {
  return (
    <Suspense fallback={null}>
      <OidcCallbackInner />
    </Suspense>
  );
}
