import type { ReactNode } from 'react';

type AppPageHeaderProps = {
  kicker?: string;
  title: string;
  description?: string;
  actions?: ReactNode;
  icon?: ReactNode;
};

export default function AppPageHeader({ kicker, title, description, actions, icon }: AppPageHeaderProps) {
  return (
    <div
      className="page-header"
      style={{
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'space-between',
        gap: 'var(--space-lg)',
        flexWrap: 'wrap',
        marginBottom: 'var(--space-lg)',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.9rem', minWidth: 0 }}>
        {icon && (
          <div className="page-header-icon" aria-hidden>
            {icon}
          </div>
        )}
        <div style={{ minWidth: 0 }}>
          {kicker && <div className="kv-kicker" style={{ marginBottom: '0.35rem' }}>{kicker}</div>}
          <h1 style={{ fontSize: '1.5rem', letterSpacing: '-0.02em', margin: 0 }}>{title}</h1>
          {description && (
            <p style={{ marginTop: '0.4rem', marginBottom: 0, maxWidth: '46rem', color: 'var(--on-surface-variant)' }}>
              {description}
            </p>
          )}
        </div>
      </div>
      {actions ? (
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap', flexShrink: 0 }}>
          {actions}
        </div>
      ) : null}
    </div>
  );
}
