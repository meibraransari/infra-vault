'use client';

import { Suspense, useCallback, useEffect, useRef, useState } from 'react';
import Image from 'next/image';
import { useRouter, useSearchParams } from 'next/navigation';
import AuthenticatorCodeField from '@/components/AuthenticatorCodeField';
import { IconShield } from '@/components/kv-icons';
import * as api from '@/lib/api';
import { useAuth } from '@/lib/auth-context';
import { sanitizeNextPath } from '@/lib/single-sign-on';
import { useToast } from '@/lib/toast-context';

/** What the server still needs before it opens the session */
type Step =
  | { kind: 'working' }
  | { kind: 'code'; ssoCode: string }
  | { kind: 'enrollment'; setup: api.TotpSetup }
  | { kind: 'failed'; message: string };

function OidcCallbackInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { applySession } = useAuth();
  const { addToast } = useToast();

  const [step, setStep] = useState<Step>({ kind: 'working' });
  const [totpCode, setTotpCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const wasExchanged = useRef(false);

  const firstCode = searchParams.get('sso_code') || '';
  const nextPath = sanitizeNextPath(searchParams.get('redirect'));

  const openSession = useCallback(
    async (accessToken: string | undefined) => {
      if (!accessToken) throw new Error('Single sign-on could not be completed.');
      await applySession(accessToken);
      addToast('Signed in via Single Sign-On');
      router.replace(nextPath);
    },
    [applySession, addToast, router, nextPath],
  );

  /** The server takes each code only once, and answers with the next one while the authenticator code is missing. */
  const exchange = useCallback(
    async (ssoCode: string, authenticatorCode?: string) => {
      try {
        const { accessToken } = await api.exchangeOidcCode(ssoCode, authenticatorCode);
        await openSession(accessToken);
      } catch (err: unknown) {
        const problem = err as api.ApiError;
        if (problem.requiresTotpSetup && problem.totpSetup) {
          setStep({ kind: 'enrollment', setup: problem.totpSetup });
        } else if (problem.requiresTotp && problem.ssoCode) {
          setStep({ kind: 'code', ssoCode: problem.ssoCode });
          if (authenticatorCode) setError(problem.message);
        } else {
          setStep({ kind: 'failed', message: problem.message || 'Single sign-on could not be completed.' });
        }
      }
    },
    [openSession],
  );

  useEffect(() => {
    if (!firstCode || wasExchanged.current) return;
    wasExchanged.current = true;
    void exchange(firstCode);
  }, [firstCode, exchange]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError('');
    if (step.kind === 'code') {
      await exchange(step.ssoCode, totpCode.trim());
    } else if (step.kind === 'enrollment') {
      try {
        const { accessToken } = await api.completeForcedTotpEnrollment(step.setup.enrollToken, totpCode.trim());
        await openSession(accessToken);
      } catch (err: unknown) {
        setError((err as Error).message);
      }
    }
    setTotpCode('');
    setBusy(false);
  }

  const failure = firstCode
    ? step.kind === 'failed' && step.message
    : 'This address only works right after a single sign-on. Please start the sign-in again.';

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '1.25rem',
        background: 'var(--background)',
      }}
    >
      <div className="card" style={{ width: '100%', maxWidth: 460, padding: '1.75rem' }}>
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
              Infra Vault
            </div>
            <h1 style={{ margin: 0, fontSize: '1.15rem' }}>Single Sign-On</h1>
          </div>
        </div>

        {failure ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div
              role="alert"
              style={{
                padding: '0.85rem 1rem',
                borderRadius: 10,
                background: 'rgba(244, 63, 94, 0.12)',
                border: '1px solid rgba(244, 63, 94, 0.35)',
                color: '#fda4af',
                fontSize: '0.84rem',
              }}
            >
              ❌ {failure}
            </div>
            <button type="button" className="btn btn-primary" onClick={() => router.replace('/login')}>
              ← Return to Sign In
            </button>
          </div>
        ) : step.kind === 'code' || step.kind === 'enrollment' ? (
          <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
            <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--on-surface-variant)' }}>
              {step.kind === 'code'
                ? 'Your account is protected with an authenticator app. Enter its current code to finish signing in.'
                : 'Everybody here needs an authenticator app. Scan the QR code with yours, then enter the code it shows.'}
            </p>
            {step.kind === 'enrollment' && (
              <>
                <div style={{ textAlign: 'center', padding: '0.75rem', background: '#fff', borderRadius: 12 }}>
                  <Image
                    src={step.setup.qrDataUrl}
                    alt="QR code for the authenticator app"
                    width={176}
                    height={176}
                    unoptimized
                    style={{ margin: '0 auto' }}
                  />
                </div>
                <code
                  style={{
                    display: 'block',
                    textAlign: 'center',
                    fontSize: '0.76rem',
                    padding: '0.45rem',
                    background: 'var(--surface-container-low)',
                    borderRadius: 8,
                    wordBreak: 'break-all',
                  }}
                >
                  {step.setup.secret}
                </code>
              </>
            )}
            <AuthenticatorCodeField id="sso-totp" value={totpCode} onChange={setTotpCode} autoFocus />
            {error && <p role="alert" style={{ margin: 0, fontSize: '0.8rem', color: '#fda4af' }}>{error}</p>}
            <button type="submit" className="btn btn-primary" disabled={busy || totpCode.trim().length < 6}>
              {busy ? 'Verifying…' : 'Verify & Sign In →'}
            </button>
          </form>
        ) : (
          <p style={{ margin: 0, fontSize: '0.88rem', color: 'var(--on-surface-variant)' }}>
            🔄 Completing single sign-on…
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
