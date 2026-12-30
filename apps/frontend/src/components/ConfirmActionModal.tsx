'use client';

import { useEffect, useState, type ReactNode } from 'react';
import CloseButton from '@/components/CloseButton';
import { useResetOnChange } from '@/lib/use-reset-on-change';

export interface ConfirmDetailItem {
  label: string;
  value: string;
  mono?: boolean;
}

export interface ConfirmActionModalProps {
  open: boolean;
  tone?: 'danger' | 'warning';
  icon?: ReactNode;
  title: string;
  subtitle?: string;
  itemTitle?: string;
  itemSubtitle?: string;
  badge?: string;
  details?: ConfirmDetailItem[];
  message: ReactNode;
  requireCheckboxLabel?: string;
  confirmLabel?: string;
  confirmBusyLabel?: string;
  cancelLabel?: string;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: () => void | Promise<void>;
}

/**
 * Reusable zero-trust confirmation dialog replacing native browser confirm() popups.
 */
export default function ConfirmActionModal({
  open,
  tone = 'danger',
  icon,
  title,
  subtitle,
  itemTitle,
  itemSubtitle,
  badge,
  details,
  message,
  requireCheckboxLabel,
  confirmLabel = 'Confirm',
  confirmBusyLabel = 'Processing…',
  cancelLabel = 'Cancel',
  busy = false,
  onCancel,
  onConfirm,
}: ConfirmActionModalProps) {
  const [checked, setChecked] = useState(false);

  useResetOnChange(JSON.stringify([open, title, itemTitle]), () => setChecked(false));

  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape' && !busy) {
        onCancel();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busy, onCancel]);

  if (!open) return null;

  const isWarning = tone === 'warning';
  const accentColor = isWarning ? '#fcd34d' : '#fda4af';
  const borderColor = isWarning ? 'rgba(245, 158, 11, 0.45)' : 'rgba(244, 63, 94, 0.45)';
  const bgGradient = isWarning
    ? 'linear-gradient(160deg, rgba(16, 22, 34, 0.98), rgba(30, 22, 12, 0.95))'
    : 'linear-gradient(160deg, rgba(16, 22, 34, 0.98), rgba(30, 14, 24, 0.95))';
  const iconBg = isWarning ? 'rgba(245, 158, 11, 0.16)' : 'rgba(244, 63, 94, 0.16)';
  const iconBorder = isWarning ? 'rgba(245, 158, 11, 0.35)' : 'rgba(244, 63, 94, 0.35)';
  const calloutBg = isWarning ? 'rgba(245, 158, 11, 0.1)' : 'rgba(244, 63, 94, 0.1)';
  const calloutBorder = isWarning ? 'rgba(245, 158, 11, 0.32)' : 'rgba(244, 63, 94, 0.32)';
  const calloutText = isWarning ? '#fde68a' : '#fecdd3';
  const btnBg = isWarning
    ? 'linear-gradient(135deg, #b45309, #d97706)'
    : 'linear-gradient(135deg, #be123c, #e11d48)';
  const btnBorder = isWarning ? 'rgba(251, 191, 36, 0.45)' : 'rgba(251, 113, 133, 0.45)';

  const confirmDisabled = busy || (Boolean(requireCheckboxLabel) && !checked);

  return (
    <div className="modal-overlay" onClick={() => !busy && onCancel()}>
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="confirm-action-modal-title"
        style={{
          maxWidth: 500,
          borderColor,
          background: bgGradient,
        }}
        onClick={e => e.stopPropagation()}
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'flex-start',
            gap: '0.75rem',
            marginBottom: '0.85rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem', minWidth: 0 }}>
            <div
              style={{
                width: 40,
                height: 40,
                borderRadius: 'var(--radius-md)',
                background: iconBg,
                border: `1px solid ${iconBorder}`,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontSize: '1.1rem',
                flexShrink: 0,
              }}
            >
              {icon || (isWarning ? '⚠️' : '🗑️')}
            </div>
            <div style={{ minWidth: 0 }}>
              <h3 id="confirm-action-modal-title" style={{ margin: 0, fontSize: '1.04rem', color: accentColor }}>
                {title}
              </h3>
              {subtitle && (
                <p style={{ margin: '0.2rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                  {subtitle}
                </p>
              )}
            </div>
          </div>
          <CloseButton onClick={() => !busy && onCancel()} />
        </div>

        {(itemTitle || (details && details.length > 0)) && (
          <div
            style={{
              padding: '0.8rem 0.9rem',
              borderRadius: 'var(--radius-md)',
              background: 'rgba(15, 23, 42, 0.72)',
              border: '1px solid var(--border-subtle)',
              marginBottom: '0.85rem',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.55rem',
            }}
          >
            {(itemTitle || badge) && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '0.5rem',
                  flexWrap: 'wrap',
                }}
              >
                {itemTitle && (
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        fontWeight: 600,
                        fontSize: '0.88rem',
                        color: 'var(--on-surface)',
                        wordBreak: 'break-word',
                      }}
                    >
                      {itemTitle}
                    </div>
                    {itemSubtitle && (
                      <div
                        style={{
                          fontFamily: 'var(--font-mono)',
                          fontSize: '0.72rem',
                          color: 'var(--outline)',
                          marginTop: 2,
                          wordBreak: 'break-word',
                        }}
                      >
                        {itemSubtitle}
                      </div>
                    )}
                  </div>
                )}
                {badge && (
                  <span className={`badge ${isWarning ? 'badge-warning' : 'badge-error'}`}>
                    {badge}
                  </span>
                )}
              </div>
            )}

            {details && details.length > 0 && (
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
                  gap: '0.5rem',
                  paddingTop: itemTitle || badge ? '0.5rem' : 0,
                  borderTop: itemTitle || badge ? '1px solid var(--border-subtle)' : 'none',
                  fontSize: '0.75rem',
                }}
              >
                {details.map(item => (
                  <div key={item.label} style={{ minWidth: 0 }}>
                    <span
                      style={{
                        color: 'var(--outline)',
                        display: 'block',
                        fontSize: '0.66rem',
                        textTransform: 'uppercase',
                        letterSpacing: '0.04em',
                      }}
                    >
                      {item.label}
                    </span>
                    <span
                      style={{
                        fontFamily: item.mono ? 'var(--font-mono)' : 'inherit',
                        color: 'var(--on-surface)',
                        fontWeight: 500,
                        wordBreak: 'break-word',
                      }}
                    >
                      {item.value}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        <div
          style={{
            padding: '0.75rem 0.9rem',
            borderRadius: 'var(--radius-md)',
            background: calloutBg,
            border: `1px solid ${calloutBorder}`,
            fontSize: '0.79rem',
            lineHeight: 1.5,
            color: calloutText,
            marginBottom: requireCheckboxLabel ? '0.75rem' : 'var(--space-md)',
          }}
        >
          {message}
        </div>

        {requireCheckboxLabel && (
          <label
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.55rem',
              padding: '0.65rem 0.8rem',
              borderRadius: 'var(--radius-md)',
              background: 'rgba(15, 23, 42, 0.55)',
              border: '1px solid var(--border-subtle)',
              fontSize: '0.78rem',
              color: 'var(--on-surface)',
              cursor: busy ? 'not-allowed' : 'pointer',
              marginBottom: 'var(--space-md)',
              userSelect: 'none',
            }}
          >
            <input
              type="checkbox"
              checked={checked}
              disabled={busy}
              onChange={e => setChecked(e.target.checked)}
              style={{ accentColor: isWarning ? '#f59e0b' : '#f43f5e', width: 15, height: 15, flexShrink: 0 }}
            />
            <span>{requireCheckboxLabel}</span>
          </label>
        )}

        <div
          style={{
            display: 'flex',
            justifyContent: 'flex-end',
            gap: '0.55rem',
            paddingTop: 'var(--space-sm)',
            borderTop: '1px solid var(--border-subtle)',
          }}
        >
          <button type="button" className="btn btn-ghost" disabled={busy} onClick={onCancel}>
            {cancelLabel}
          </button>
          <button
            type="button"
            className="btn"
            disabled={confirmDisabled}
            onClick={() => void onConfirm()}
            style={{
              background: btnBg,
              color: '#fff',
              border: `1px solid ${btnBorder}`,
              opacity: confirmDisabled ? 0.55 : 1,
              cursor: confirmDisabled ? 'not-allowed' : 'pointer',
            }}
          >
            {busy ? confirmBusyLabel : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
