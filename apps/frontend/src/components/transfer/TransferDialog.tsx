'use client';

import { useEffect, useId, useRef, type ReactNode } from 'react';
import CloseButton from '@/components/CloseButton';
import { keepFocusInside } from '@/components/Modal';
import styles from './transfer.module.css';

interface TransferDialogProps {
  icon: string;
  title: string;
  subtitle: string;
  /** While a request runs, the dialog cannot be closed. */
  busy: boolean;
  /** Shown above the buttons, where it is visible no matter how far the user has scrolled. */
  error?: string;
  onClose: () => void;
  /** For the Enter key in any field. Without it, only a click on the button does something. */
  onSubmit?: () => void;
  children: ReactNode;
  footer: ReactNode;
}

/** The frame that the import and the export dialog share. */
export default function TransferDialog({
  icon,
  title,
  subtitle,
  busy,
  error,
  onClose,
  onSubmit,
  children,
  footer,
}: TransferDialogProps) {
  const titleId = useId();
  const dialogRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    const before = document.activeElement;
    return () => {
      if (before instanceof HTMLElement) before.focus();
    };
  }, []);

  // The focus is lost when a button gets disabled or the next step replaces it, and with it the Escape key
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!busy && !dialog?.contains(document.activeElement)) dialog?.focus();
  }, [busy, title]);

  return (
    <div className="modal-overlay">
      <form
        ref={dialogRef}
        className={`modal ${styles.dialog}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-busy={busy}
        tabIndex={-1}
        onSubmit={e => {
          e.preventDefault();
          if (!busy) onSubmit?.();
        }}
        onKeyDown={e => {
          keepFocusInside(e);
          // An open menu inside the dialog closes with this key first
          const hasOpenMenu = e.currentTarget.querySelector('[aria-expanded="true"]');
          if (e.key === 'Escape' && !busy && !hasOpenMenu) onClose();
        }}
      >
        <header className={styles.header}>
          <span className={styles.icon} aria-hidden="true">{icon}</span>
          <div className={styles.titles}>
            <h3 id={titleId}>{title}</h3>
            <p>{subtitle}</p>
          </div>
          <CloseButton onClick={() => !busy && onClose()} />
        </header>
        <div className={styles.body}>{children}</div>
        {error && (
          <div className={styles.error}>
            <Notice tone="danger">{error}</Notice>
          </div>
        )}
        <footer className={styles.footer}>{footer}</footer>
      </form>
    </div>
  );
}

/** A box that stands out from the rest: something to know, to be careful about, or that went wrong. */
export function Notice({ tone = 'info', children }: { tone?: 'info' | 'warning' | 'danger' | 'success'; children: ReactNode }) {
  return (
    <div className={`${styles.notice} ${styles[tone]}`} role={tone === 'danger' ? 'alert' : undefined}>
      {children}
    </div>
  );
}

interface ChoiceProps {
  name: string;
  title: string;
  text?: string;
  checked: boolean;
  disabled?: boolean;
  onChoose: () => void;
}

/** One option of a group, with an explanation. */
export function Choice({ name, title, text, checked, disabled = false, onChoose }: ChoiceProps) {
  return (
    <label className={`${styles.choice} ${checked ? styles.chosen : ''} ${disabled ? styles.unavailable : ''}`}>
      <input type="radio" name={name} checked={checked} disabled={disabled} onChange={onChoose} />
      <span>
        <strong>{title}</strong>
        {text && <small>{text}</small>}
      </span>
    </label>
  );
}

/** Up to eight short facts in a row, and how many more there are. */
export function Chips({ items }: { items: ReactNode[] }) {
  const shown = items.slice(0, 8);
  return (
    <div className={styles.chips}>
      {shown.map((item, idx) => (
        <span key={idx} className={styles.chip}>{item}</span>
      ))}
      {items.length > shown.length && <span className={styles.chip}>+ {items.length - shown.length} more</span>}
    </div>
  );
}
