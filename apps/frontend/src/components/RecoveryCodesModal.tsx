'use client';

import CloseButton from '@/components/CloseButton';
import { useToast } from '@/lib/toast-context';

interface RecoveryCodesModalProps {
  confirmOpen: boolean;
  codes: string[] | null;
  accountEmail?: string | null;
  busy?: boolean;
  onCancelConfirm: () => void;
  onConfirmRegenerate: () => void;
  onCloseCodes: () => void;
}

export default function RecoveryCodesModal({
  confirmOpen,
  codes,
  accountEmail,
  busy = false,
  onCancelConfirm,
  onConfirmRegenerate,
  onCloseCodes,
}: RecoveryCodesModalProps) {
  const { addToast } = useToast();

  if (!confirmOpen && (!codes || codes.length === 0)) {
    return null;
  }

  function handleSaveTxt() {
    if (!codes) return;
    const content = [
      'Infra Vault - Emergency Recovery Codes',
      `Account: ${accountEmail || 'operator'}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      'Keep these codes in a safe offline place. Each code can be used once:',
      ...codes.map((c, i) => `${i + 1}. ${c}`),
      '',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'infravault-recovery-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
    addToast('Downloaded infravault-recovery-codes.txt');
  }

  function handleCopyAll() {
    if (!codes) return;
    navigator.clipboard?.writeText(codes.join('\n')).catch(() => {});
    addToast('Copied all recovery codes to clipboard');
  }

  if (codes && codes.length > 0) {
    return (
      <div className="modal-overlay" onClick={onCloseCodes}>
        <div
          className="modal"
          style={{
            maxWidth: 460,
            background: 'var(--surface-container)',
            borderColor: 'var(--border-strong)',
            boxShadow: '0 24px 80px rgba(0, 0, 0, 0.55)',
          }}
          onClick={e => e.stopPropagation()}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: '0.9rem' }}>
            <div>
              <p
                style={{
                  margin: 0,
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.69rem',
                  textTransform: 'uppercase',
                  letterSpacing: '0.12em',
                  color: 'var(--tertiary)',
                }}
              >
                Emergency Fallback Ready
              </p>
              <h3 style={{ margin: '0.2rem 0 0', fontSize: '1.2rem', color: '#fff' }}>
                Save Recovery Codes
              </h3>
              <p style={{ margin: '0.25rem 0 0', fontSize: '0.76rem', color: 'var(--on-surface-variant)' }}>
                Shown once for <code>{accountEmail || 'your account'}</code>. Store offline for emergency OTP/2FA fallback login.
              </p>
            </div>
            <CloseButton onClick={onCloseCodes} />
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: '1fr 1fr',
              gap: '0.5rem',
              padding: '0.85rem',
              borderRadius: 'var(--radius-md)',
              background: '#071019',
              border: '1px solid var(--border-subtle)',
              marginBottom: '0.9rem',
            }}
          >
            {codes.map(code => (
              <code
                key={code}
                style={{
                  borderRadius: 6,
                  background: '#101c29',
                  padding: '0.4rem 0.5rem',
                  textAlign: 'center',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.8rem',
                  letterSpacing: '0.06em',
                  color: 'var(--primary-fixed-dim)',
                }}
              >
                {code}
              </code>
            ))}
          </div>

          <div style={{ display: 'flex', gap: '0.55rem', marginBottom: '0.75rem' }}>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ flex: 1, padding: '0.58rem 0.75rem', fontSize: '0.8rem' }}
              onClick={handleSaveTxt}
            >
              💾 Save Code
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ flex: 1, padding: '0.58rem 0.75rem', fontSize: '0.8rem' }}
              onClick={handleCopyAll}
            >
              📋 Copy All
            </button>
          </div>

          <button
            type="button"
            className="btn btn-primary"
            style={{ width: '100%', padding: '0.7rem 1rem' }}
            onClick={onCloseCodes}
          >
            I Have Saved These Codes →
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="modal-overlay" onClick={() => !busy && onCancelConfirm()}>
      <div
        className="modal"
        style={{
          maxWidth: 460,
          borderColor: 'rgba(245, 158, 11, 0.4)',
        }}
        onClick={e => e.stopPropagation()}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: '0.65rem' }}>
          <h3 style={{ margin: 0, color: '#fbbf24' }}>🔄 Regenerate Backup Recovery Codes?</h3>
          <CloseButton onClick={() => !busy && onCancelConfirm()} />
        </div>
        <div
          style={{
            padding: '0.75rem 0.9rem',
            borderRadius: 'var(--radius-md)',
            background: 'rgba(245, 158, 11, 0.1)',
            border: '1px solid rgba(245, 158, 11, 0.3)',
            fontSize: '0.81rem',
            color: '#fde68a',
            lineHeight: 1.5,
            marginBottom: 'var(--space-md)',
          }}
        >
          All previously generated unused recovery codes for <strong>{accountEmail || 'your account'}</strong> will be{' '}
          <strong>permanently invalidated</strong> and replaced with 8 new one-time codes.
        </div>
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={busy}
            onClick={onCancelConfirm}
          >
            Cancel
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={onConfirmRegenerate}
          >
            {busy ? 'Generating…' : '🔑 Generate 8 New Codes'}
          </button>
        </div>
      </div>
    </div>
  );
}
