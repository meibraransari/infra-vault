'use client';

import type { ReactNode } from 'react';

export function LoadingState({
  label = 'Loading…',
  hint,
  compact = false,
}: {
  label?: string;
  hint?: string;
  compact?: boolean;
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        gap: '0.55rem',
        padding: compact ? 'var(--space-md)' : 'var(--space-xl)',
        textAlign: 'center',
      }}
    >
      <span className="ui-spinner" aria-hidden="true" />
      <div style={{ fontSize: '0.84rem', fontWeight: 500, color: 'var(--on-surface-variant)' }}>
        {label}
      </div>
      {hint && (
        <div style={{ fontSize: '0.75rem', color: 'var(--outline)', maxWidth: 420 }}>
          {hint}
        </div>
      )}
    </div>
  );
}

export function EmptyState({
  icon = '📭',
  title,
  description,
  action,
}: {
  icon?: string;
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state-box">
      <div style={{ fontSize: '2rem', lineHeight: 1 }} aria-hidden="true">
        {icon}
      </div>
      <div style={{ fontWeight: 600, fontSize: '0.94rem', color: 'var(--on-surface)' }}>
        {title}
      </div>
      {description && (
        <p style={{ margin: 0, fontSize: '0.81rem', color: 'var(--outline)', maxWidth: 460, lineHeight: 1.5 }}>
          {description}
        </p>
      )}
      {action && <div style={{ marginTop: 4 }}>{action}</div>}
    </div>
  );
}
