'use client';

import { useCallback, useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import * as api from '@/lib/api';
import { listFields } from '@/lib/credential-fields';
import { getCredentialTypeDef } from '@/lib/credential-types';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import CloseButton from '@/components/CloseButton';
import PasswordInput from '@/components/PasswordInput';
import { IconCheck, IconCopy, IconGitHub, IconShield } from '@/components/kv-icons';

interface ShareMeta {
  // Null while the link still needs its PIN
  credentialName: string | null;
  credentialType: string | null;
  environment: string | null;
  requiresPin: boolean;
  usedViews?: number;
  remainingViews: number;
  maxViews: number;
  expiresAt: string;
  note?: string | null;
}

interface RevealedShare {
  credentialName: string;
  credentialType: string;
  environment: string;
  viewNumber?: number;
  maxViews?: number;
  remainingViews: number;
  expiresAt: string;
  note?: string | null;
  value: string;
  payload: Record<string, unknown> | null;
}

interface ClosedReceipt {
  credentialName: string;
  credentialType: string;
  environment: string;
  viewCount: number;
  maxViews: number;
  remainingViews: number;
  expiresAt: string;
}

export default function PublicExternalSharePage() {
  const params = useParams<{ token: string }>();
  const token = params?.token || '';

  const [meta, setMeta] = useState<ShareMeta | null>(null);
  const [error, setError] = useState('');
  const [pin, setPin] = useState('');
  const [revealed, setRevealed] = useState<RevealedShare | null>(null);
  const [closedReceipt, setClosedReceipt] = useState<ClosedReceipt | null>(null);
  const [loading, setLoading] = useState(true);
  const [revealing, setRevealing] = useState(false);
  const [closing, setClosing] = useState(false);
  const [confirmCopied, setConfirmCopied] = useState(false);
  const [confirmHintError, setConfirmHintError] = useState(false);
  const [showPlaintext, setShowPlaintext] = useState(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copiedMsg, setCopiedMsg] = useState('');
  const [windowCloseHint, setWindowCloseHint] = useState('');

  // Leaves an error already on screen in place (a wrong PIN, for example).
  const refreshMetaQuiet = useCallback(async () => {
    if (!token) return;
    await api
      .getPublicShareMeta(token)
      .then(setMeta)
      .catch((err: unknown) => {
        setMeta(null);
        setError((err as Error).message);
      });
  }, [token]);

  const fetchMeta = useCallback(() => {
    if (!token) return;
    api
      .getPublicShareMeta(token)
      .then(res => {
        setMeta(res);
        setError('');
      })
      .catch((err: unknown) => {
        setMeta(null);
        setError((err as Error).message);
      })
      .finally(() => setLoading(false));
  }, [token]);

  useResetOnChange(token, () => setLoading(true));

  useEffect(() => {
    fetchMeta();
  }, [fetchMeta]);

  function loadMeta() {
    setLoading(true);
    fetchMeta();
  }

  // Real-time view counter & burn-status sync while waiting on pre-reveal card
  const awaitingReveal = Boolean(meta) && !revealed && !closedReceipt;
  const revealedFields = revealed && listFields(revealed);
  useEffect(() => {
    if (!awaitingReveal) return;

    const onFocusOrVisible = () => {
      if (document.visibilityState === 'visible') {
        void refreshMetaQuiet();
      }
    };
    window.addEventListener('focus', onFocusOrVisible);
    document.addEventListener('visibilitychange', onFocusOrVisible);
    const interval = setInterval(() => {
      void refreshMetaQuiet();
    }, 5000);

    return () => {
      window.removeEventListener('focus', onFocusOrVisible);
      document.removeEventListener('visibilitychange', onFocusOrVisible);
      clearInterval(interval);
    };
  }, [awaitingReveal, refreshMetaQuiet]);

  async function handleReveal(e: React.FormEvent) {
    e.preventDefault();
    if (!token) return;
    setRevealing(true);
    setError('');
    setConfirmCopied(false);
    setConfirmHintError(false);
    setClosedReceipt(null);
    setWindowCloseHint('');
    try {
      const data = await api.revealPublicShare(token, pin.trim() || undefined);
      setRevealed(data);
    } catch (err) {
      setError((err as Error).message);
      await refreshMetaQuiet();
    } finally {
      setRevealing(false);
    }
  }

  function copyWithAutoClear(text: string, keyLabel: string) {
    navigator.clipboard.writeText(text).catch(() => {});
    setCopiedKey(keyLabel);
    setCopiedMsg('Copied to clipboard (auto-clears in 30s)');
    setTimeout(() => {
      setCopiedKey(prev => (prev === keyLabel ? null : prev));
    }, 2500);
    setTimeout(() => {
      navigator.clipboard.writeText('').catch(() => {});
      setCopiedMsg('');
    }, 30000);
  }

  function clearClipboardNow() {
    navigator.clipboard.writeText('').catch(() => {});
    setCopiedKey(null);
    setCopiedMsg('Clipboard wiped immediately');
  }

  async function handleConfirmAndClose() {
    if (!revealed) return;
    if (!confirmCopied) {
      setConfirmHintError(true);
      return;
    }

    setClosing(true);
    const maxV = revealed.maxViews ?? meta?.maxViews ?? 1;
    const remV = Math.max(0, revealed.remainingViews);
    const usedV = revealed.viewNumber ?? Math.max(1, maxV - remV);

    try {
      const ack = await api.acknowledgePublicShareClose(token, true);
      navigator.clipboard.writeText('').catch(() => {});
      setClosedReceipt({
        credentialName: revealed.credentialName,
        credentialType: revealed.credentialType,
        environment: revealed.environment,
        viewCount: ack.viewCount ?? usedV,
        maxViews: ack.maxViews ?? maxV,
        remainingViews: ack.remainingViews ?? remV,
        expiresAt: ack.expiresAt ?? revealed.expiresAt,
      });
    } catch {
      navigator.clipboard.writeText('').catch(() => {});
      setClosedReceipt({
        credentialName: revealed.credentialName,
        credentialType: revealed.credentialType,
        environment: revealed.environment,
        viewCount: usedV,
        maxViews: maxV,
        remainingViews: remV,
        expiresAt: revealed.expiresAt,
      });
    } finally {
      setRevealed(null);
      setPin('');
      setCopiedMsg('');
      setClosing(false);
    }
  }

  function handleCloseBrowserTab() {
    navigator.clipboard.writeText('').catch(() => {});
    window.close();
    setWindowCloseHint('This decrypted session is wiped from memory — you may safely close this browser tab.');
  }

  const effectiveMaxViews = revealed?.maxViews ?? meta?.maxViews ?? 1;
  const effectiveRemainingViews = revealed ? revealed.remainingViews : (meta?.remainingViews ?? 0);
  const currentViewNum = revealed?.viewNumber ?? Math.max(1, effectiveMaxViews - effectiveRemainingViews);
  const isBurnedAfterThisView = effectiveRemainingViews === 0;

  return (
    <div className="auth-page" style={{ padding: '1.5rem' }}>
      <a
        href="https://github.com/meibraransari/infra-vault"
        target="_blank"
        rel="noopener noreferrer"
        title="Infra Vault on GitHub"
        aria-label="Infra Vault on GitHub"
        className="icon-btn"
        style={{
          position: 'fixed',
          top: '0.9rem',
          right: '1.1rem',
          zIndex: 40,
          border: '1px solid var(--border-subtle)',
          background: 'rgba(15, 22, 34, 0.85)',
          backdropFilter: 'blur(8px)',
          color: 'var(--on-surface)',
        }}
      >
        <IconGitHub size={17} />
      </a>

      <div
        className="auth-card"
        style={{
          maxWidth: 590,
          width: '100%',
          boxShadow: '0 24px 64px rgba(0, 0, 0, 0.55)',
          borderColor: revealed
            ? 'rgba(45, 212, 191, 0.32)'
            : closedReceipt
              ? 'rgba(16, 185, 129, 0.38)'
              : undefined,
        }}
      >
        {/* Top Header */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.75rem',
            marginBottom: '1.15rem',
            paddingBottom: '0.85rem',
            borderBottom: '1px solid var(--border-subtle)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div className="page-header-icon" aria-hidden style={{ width: 40, height: 40 }}>
              <IconShield size={19} />
            </div>
            <div>
              <div style={{ fontWeight: 700, fontSize: '1.06rem', letterSpacing: '-0.01em' }}>Infra Vault</div>
              <div style={{ fontSize: '0.71rem', color: 'var(--primary)', fontFamily: 'var(--font-mono)', letterSpacing: '0.04em' }}>
                {effectiveMaxViews === 1
                  ? 'BURN-AFTER-READ ENCRYPTED CREDENTIAL DROP'
                  : 'TIME & VIEW-BOUND ENCRYPTED CREDENTIAL DROP'}
              </div>
            </div>
          </div>

          {revealed && (
            <CloseButton
              label={
                confirmCopied
                  ? 'Done & Close Credential View'
                  : 'Check copy confirmation box below before closing'
              }
              onClick={() => void handleConfirmAndClose()}
            />
          )}
        </div>

        {/* 1. Loading */}
        {loading ? (
          <div style={{ padding: '1.25rem 0', textAlign: 'center', color: 'var(--outline)', fontSize: '0.88rem' }}>
            🔐 Verifying encrypted share link &amp; view allowance…
          </div>
        ) : closedReceipt ? (
          /* 4. Post-Close Thank You Screen */
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div
              style={{
                padding: '1.35rem 1.1rem',
                borderRadius: 'var(--radius-lg)',
                background: 'linear-gradient(155deg, rgba(16, 185, 129, 0.12), rgba(15, 23, 42, 0.85))',
                border: '1px solid rgba(16, 185, 129, 0.35)',
                textAlign: 'center',
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                gap: '0.6rem',
              }}
            >
              <div
                style={{
                  width: 52,
                  height: 52,
                  borderRadius: '50%',
                  background: 'rgba(16, 185, 129, 0.18)',
                  border: '1px solid rgba(52, 211, 153, 0.45)',
                  display: 'grid',
                  placeItems: 'center',
                  color: '#34d399',
                }}
              >
                <IconCheck size={26} />
              </div>

              <h2 style={{ margin: '0.2rem 0 0', fontSize: '1.2rem', color: '#f8fafc' }}>
                Thank You — Credential Session Closed
              </h2>

              <div
                style={{
                  fontSize: '0.82rem',
                  fontFamily: 'var(--font-mono)',
                  color: 'var(--on-surface-variant)',
                }}
              >
                {getCredentialTypeDef(closedReceipt.credentialType).emoji} {closedReceipt.credentialName} ({closedReceipt.environment})
              </div>

              {closedReceipt.remainingViews === 0 ? (
                <div
                  className="badge badge-warning"
                  style={{ marginTop: '0.25rem', fontSize: '0.76rem', padding: '0.35rem 0.75rem' }}
                >
                  🔥 Link Burned · {closedReceipt.viewCount} / {closedReceipt.maxViews} View(s) Used · 0 Pending Views Remaining
                </div>
              ) : (
                <div
                  className="badge badge-primary"
                  style={{ marginTop: '0.25rem', fontSize: '0.76rem', padding: '0.35rem 0.75rem' }}
                >
                  ⏳ Pending Views Remaining: {closedReceipt.remainingViews} of {closedReceipt.maxViews}
                </div>
              )}

              <p style={{ margin: '0.45rem 0 0', fontSize: '0.83rem', lineHeight: 1.55, color: 'var(--on-surface-variant)', maxWidth: 460 }}>
                {closedReceipt.remainingViews === 0 ? (
                  <>
                    Thank you for confirming you copied this credential. All allocated views (
                    <strong>
                      {closedReceipt.viewCount} of {closedReceipt.maxViews}
                    </strong>
                    ) have been consumed, the plaintext has been wiped from memory, and this link is now permanently destroyed.
                  </>
                ) : (
                  <>
                    Thank you for confirming you copied this credential (View{' '}
                    <strong>
                      {closedReceipt.viewCount} of {closedReceipt.maxViews}
                    </strong>
                    ). The plaintext has been wiped from this screen. You still have{' '}
                    <strong style={{ color: 'var(--primary)' }}>
                      {closedReceipt.remainingViews} pending view(s)
                    </strong>{' '}
                    remaining until {new Date(closedReceipt.expiresAt).toLocaleString()}.
                  </>
                )}
              </p>
            </div>

            <div style={{ display: 'flex', gap: '0.6rem', justifyContent: 'flex-end', flexWrap: 'wrap' }}>
              {closedReceipt.remainingViews > 0 && (
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => {
                    setClosedReceipt(null);
                    setWindowCloseHint('');
                    loadMeta();
                  }}
                >
                  🔄 View Again ({closedReceipt.remainingViews} pending)
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary"
                onClick={handleCloseBrowserTab}
              >
                🚪 Close Window
              </button>
            </div>

            {windowCloseHint && (
              <div
                style={{
                  fontSize: '0.76rem',
                  color: 'var(--primary)',
                  textAlign: 'center',
                  fontFamily: 'var(--font-mono)',
                }}
              >
                {windowCloseHint}
              </div>
            )}
          </div>
        ) : revealed ? (
          /* 3. Decrypted Secret Viewing Stage */
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.95rem' }}>
            {/* Top View & Expiry Telemetry */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', flexWrap: 'wrap' }}>
              <span className={`badge ${isBurnedAfterThisView ? 'badge-warning' : 'badge-primary'}`} style={{ fontSize: '0.74rem' }}>
                {isBurnedAfterThisView
                  ? `🔥 View ${currentViewNum} of ${effectiveMaxViews} · Burned (0 remaining)`
                  : `👁️ View ${currentViewNum} of ${effectiveMaxViews} · ${effectiveRemainingViews} pending view(s) left`}
              </span>
              <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>
                ⏰ Expires {new Date(revealed.expiresAt).toLocaleString()}
              </span>
            </div>

            {/* Credential Title + Mask Toggle */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.6rem',
                flexWrap: 'wrap',
                padding: '0.65rem 0.85rem',
                borderRadius: 'var(--radius-md)',
                background: 'var(--surface-container-low)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontFamily: 'var(--font-mono)', fontWeight: 600, fontSize: '0.92rem' }}>
                <span>{getCredentialTypeDef(revealed.credentialType).emoji}</span>
                <span>{revealed.credentialName}</span>
                <span className="badge" style={{ fontSize: '0.68rem' }}>
                  {revealed.environment}
                </span>
              </div>
              <button
                type="button"
                className="vault-scope-btn"
                style={{ padding: '0.25rem 0.65rem', fontSize: '0.73rem' }}
                onClick={() => setShowPlaintext(prev => !prev)}
              >
                {showPlaintext ? '🙈 Mask Secret' : '👁️ Show Secret'}
              </button>
            </div>

            {revealed.note && (
              <div
                style={{
                  padding: '0.6rem 0.85rem',
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(56, 189, 248, 0.08)',
                  border: '1px solid rgba(56, 189, 248, 0.25)',
                  fontSize: '0.79rem',
                  color: 'var(--on-surface-variant)',
                }}
              >
                <strong style={{ color: '#7dd3fc' }}>Sender Note:</strong> {revealed.note}
              </div>
            )}

            {/* Secret Value / Fields */}
            {revealedFields ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                {revealedFields.map(({ key, label, text }) => {
                  const isCopied = copiedKey === key;
                  return (
                    <div key={key} className="surface-item" style={{ padding: '0.65rem 0.85rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                        <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)', textTransform: 'uppercase' }}>
                          {label}
                        </span>
                        <button
                          type="button"
                          className={`vault-scope-btn ${isCopied ? 'accent' : ''}`}
                          style={{ padding: '0.2rem 0.6rem', fontSize: '0.72rem' }}
                          onClick={() => copyWithAutoClear(text, key)}
                        >
                          {isCopied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                          <span>{isCopied ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <pre
                        style={{
                          margin: '0.35rem 0 0',
                          fontSize: '0.82rem',
                          fontFamily: 'var(--font-mono)',
                          color: 'var(--primary-fixed)',
                          whiteSpace: 'pre-wrap',
                          wordBreak: 'break-all',
                        }}
                      >
                        {showPlaintext ? text : '•'.repeat(Math.min(28, Math.max(8, text.length)))}
                      </pre>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="surface-item" style={{ padding: '0.85rem 0.95rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                  <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)', letterSpacing: '0.04em' }}>
                    SECRET VALUE
                  </span>
                  <button
                    type="button"
                    className={`vault-scope-btn ${copiedKey === '__SINGLE__' ? 'accent' : ''}`}
                    style={{ padding: '0.22rem 0.65rem', fontSize: '0.72rem' }}
                    onClick={() => copyWithAutoClear(revealed.value, '__SINGLE__')}
                  >
                    {copiedKey === '__SINGLE__' ? <IconCheck size={12} /> : <IconCopy size={12} />}
                    <span>{copiedKey === '__SINGLE__' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <pre
                  style={{
                    margin: 0,
                    fontSize: '0.86rem',
                    fontFamily: 'var(--font-mono)',
                    color: 'var(--primary-fixed)',
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-all',
                  }}
                >
                  {showPlaintext ? revealed.value : '•'.repeat(Math.min(32, Math.max(8, revealed.value.length)))}
                </pre>
              </div>
            )}

            {copiedMsg && (
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', fontSize: '0.75rem', color: 'var(--primary)' }}>
                <span>✓ {copiedMsg}</span>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ padding: '0.18rem 0.5rem', fontSize: '0.7rem' }}
                  onClick={clearClipboardNow}
                >
                  🧹 Clear Clipboard
                </button>
              </div>
            )}

            {/* Mandatory Copy Confirmation & Close Panel */}
            <div
              style={{
                marginTop: '0.25rem',
                padding: '0.9rem 1rem',
                borderRadius: 'var(--radius-md)',
                background: confirmCopied
                  ? 'rgba(16, 185, 129, 0.1)'
                  : confirmHintError
                    ? 'rgba(244, 63, 94, 0.1)'
                    : 'rgba(15, 23, 42, 0.72)',
                border: confirmCopied
                  ? '1px solid rgba(52, 211, 153, 0.45)'
                  : confirmHintError
                    ? '1px solid rgba(244, 63, 94, 0.48)'
                    : '1px solid var(--border-subtle)',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.75rem',
              }}
            >
              <label
                style={{
                  display: 'flex',
                  alignItems: 'flex-start',
                  gap: '0.6rem',
                  cursor: 'pointer',
                  fontSize: '0.83rem',
                  lineHeight: 1.45,
                  color: confirmCopied ? '#ecfdf5' : 'var(--on-surface)',
                }}
              >
                <input
                  type="checkbox"
                  checked={confirmCopied}
                  onChange={e => {
                    setConfirmCopied(e.target.checked);
                    if (e.target.checked) setConfirmHintError(false);
                  }}
                  style={{ marginTop: '0.2rem', width: 16, height: 16, accentColor: '#10b981', flexShrink: 0 }}
                />
                <span>
                  <strong>I confirm I have copied and saved this credential securely.</strong>
                  <span style={{ display: 'block', fontSize: '0.74rem', color: 'var(--outline)', marginTop: 2 }}>
                    {isBurnedAfterThisView
                      ? `Max Views (${effectiveMaxViews}): Closing clears this screen permanently with 0 pending views remaining.`
                      : `Max Views (${effectiveMaxViews}): After closing, you will have ${effectiveRemainingViews} pending view(s) remaining.`}
                  </span>
                </span>
              </label>

              {confirmHintError && (
                <div style={{ fontSize: '0.75rem', color: '#fda4af', fontWeight: 500 }}>
                  ⚠️ Please tick the confirmation checkbox above before closing to make sure you saved the credential.
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={closing}
                  onClick={() => void handleConfirmAndClose()}
                  style={{
                    width: '100%',
                    opacity: confirmCopied ? 1 : 0.72,
                  }}
                >
                  {closing ? 'Closing & Auditing…' : '✅ Done & Close Credential View'}
                </button>
              </div>
            </div>
          </div>
        ) : error && !meta ? (
          /* Burned / Expired / Revoked Error Card */
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
            <div
              style={{
                padding: '1rem 1.1rem',
                borderRadius: 'var(--radius-md)',
                background: 'rgba(248, 113, 113, 0.1)',
                border: '1px solid rgba(248, 113, 113, 0.3)',
                color: '#fecaca',
                fontSize: '0.86rem',
                lineHeight: 1.5,
              }}
            >
              <strong>⚠️ Share Link Unavailable:</strong> {error}
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-ghost" onClick={handleCloseBrowserTab}>
                🚪 Close Window
              </button>
            </div>
            {windowCloseHint && (
              <div style={{ fontSize: '0.75rem', color: 'var(--outline)', textAlign: 'center' }}>{windowCloseHint}</div>
            )}
          </div>
        ) : meta ? (
          /* 2. Pre-Reveal Prompt */
          <form onSubmit={handleReveal} style={{ display: 'flex', flexDirection: 'column', gap: '0.95rem' }}>
            <div
              style={{
                padding: '0.9rem 1rem',
                borderRadius: 'var(--radius-md)',
                background: 'var(--surface-container-low)',
                border: '1px solid var(--border-subtle)',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.4rem',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', flexWrap: 'wrap' }}>
                <div style={{ fontWeight: 600, fontFamily: 'var(--font-mono)', fontSize: '0.95rem' }}>
                  {meta.credentialName && meta.credentialType
                    ? `${getCredentialTypeDef(meta.credentialType).emoji} ${meta.credentialName}`
                    : '🔒 PIN-protected credential'}
                </div>
                <span className="badge" style={{ fontSize: '0.68rem' }}>
                  {meta.environment}
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', flexWrap: 'wrap', fontSize: '0.76rem', color: 'var(--outline)' }}>
                <span>
                  {(() => {
                    const used = meta.usedViews ?? Math.max(0, meta.maxViews - meta.remainingViews);
                    return meta.maxViews === 1
                      ? `🔥 Burn After Read · Viewed ${used} of 1 · ${meta.remainingViews} pending view left`
                      : `👁️ Viewed ${used} of ${meta.maxViews} · ${meta.remainingViews} pending view(s) remaining`;
                  })()}{' '}
                  · Expires {new Date(meta.expiresAt).toLocaleString()}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ padding: '0.15rem 0.45rem', fontSize: '0.69rem' }}
                  title="Sync real-time remaining views"
                  onClick={() => void refreshMetaQuiet()}
                >
                  🔄 Sync
                </button>
              </div>
              {meta.note && (
                <div
                  style={{
                    fontSize: '0.79rem',
                    marginTop: 4,
                    padding: '0.45rem 0.65rem',
                    borderRadius: 'var(--radius-sm)',
                    background: 'rgba(45, 212, 191, 0.08)',
                    border: '1px solid rgba(45, 212, 191, 0.2)',
                    color: 'var(--on-surface-variant)',
                  }}
                >
                  📝 {meta.note}
                </div>
              )}
            </div>

            {meta.requiresPin && (
              <div>
                <label htmlFor="share-pin" className="form-label">Access PIN Required *</label>
                <PasswordInput id="share-pin"
                  placeholder="Enter recipient access PIN"
                  value={pin}
                  onChange={e => setPin(e.target.value)}
                  required
                />
              </div>
            )}

            {error && <div style={{ fontSize: '0.8rem', color: 'var(--error)' }}>{error}</div>}

            <button type="submit" className="btn btn-primary" style={{ width: '100%' }} disabled={revealing || meta.remainingViews <= 0}>
              {revealing
                ? 'Decrypting…'
                : meta.remainingViews <= 1
                  ? `🔥 Reveal Credential (${meta.remainingViews} of ${meta.maxViews} left · Burns link after read)`
                  : `🔓 Reveal Credential (${meta.remainingViews} pending of ${meta.maxViews} total views)`}
            </button>
          </form>
        ) : null}
      </div>
    </div>
  );
}
