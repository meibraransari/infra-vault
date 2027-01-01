'use client';

import { useEffect, useId, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react';

interface ModalOverlayProps {
  /** Called by a click beside the dialog and by the Escape key. Leave it out while something is shown that cannot be shown again. */
  onClose?: () => void;
  style?: CSSProperties;
  children: ReactNode;
}

/** The dimmed page behind a dialog. */
export function ModalOverlay({ onClose, style, children }: ModalOverlayProps) {
  // Marking text in a field often ends beside the dialog. That must not close it and lose what was typed.
  const pressedBeside = useRef(false);

  return (
    <div
      className="modal-overlay"
      style={style}
      onMouseDown={e => {
        pressedBeside.current = e.target === e.currentTarget;
      }}
      onClick={e => {
        if (pressedBeside.current && e.target === e.currentTarget) onClose?.();
      }}
      onKeyDown={e => {
        if (e.key !== 'Escape' || e.defaultPrevented) return;
        // A dialog around this one stays open
        e.preventDefault();
        // An open menu inside the dialog closes with this key first
        if (!e.currentTarget.querySelector('[aria-expanded="true"]')) onClose?.();
      }}
    >
      {children}
    </div>
  );
}

/** The Tab key goes round in the dialog and not into the page behind it. */
export function keepFocusInside(e: KeyboardEvent<HTMLElement>) {
  if (e.key !== 'Tab') return;
  const stops = [...e.currentTarget.querySelectorAll<HTMLElement>('a[href], button, input, select, textarea, [tabindex]')].filter(
    el => el.tabIndex >= 0 && !el.matches(':disabled') && el.getClientRects().length > 0,
  );
  const [last, next] = e.shiftKey ? [stops[0], stops.at(-1)] : [stops.at(-1), stops[0]];
  if (e.target !== last && !(e.shiftKey && e.target === e.currentTarget)) return;
  e.preventDefault();
  next?.focus();
}

interface ModalProps {
  /** The name of a dialog without a heading. */
  label?: string;
  className?: string;
  style?: CSSProperties;
  children: ReactNode;
}

/** A dialog. Its first heading is its name, and the focus stays inside until it closes. */
export default function Modal({ label, className = 'modal', style, children }: ModalProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const [opener] = useState(() => (typeof document === 'undefined' ? null : document.activeElement));

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog?.contains(document.activeElement)) dialog?.focus({ preventScroll: true });
    return () => {
      if (opener instanceof HTMLElement) opener.focus({ preventScroll: true });
    };
  }, [opener]);

  // After every change: there may be another heading, and a button that was disabled or removed has lost the focus
  useEffect(() => {
    const dialog = dialogRef.current;
    const heading = dialog?.querySelector('h2, h3');
    if (heading) heading.id = titleId;
    if (document.activeElement === document.body) dialog?.focus({ preventScroll: true });
  });

  return (
    <div
      ref={dialogRef}
      className={className}
      role="dialog"
      aria-modal="true"
      aria-label={label}
      aria-labelledby={label ? undefined : titleId}
      tabIndex={-1}
      style={style}
      onKeyDown={keepFocusInside}
    >
      {children}
    </div>
  );
}
