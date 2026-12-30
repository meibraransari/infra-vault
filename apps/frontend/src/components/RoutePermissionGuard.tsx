'use client';

import type { ReactNode } from 'react';
import Link from 'next/link';
import { IconLock } from '@/components/kv-icons';

interface RoutePermissionGuardProps {
  allowed: boolean;
  pageTitle: string;
  requiredHint: string;
  children: ReactNode;
}

export default function RoutePermissionGuard({
  allowed,
  pageTitle,
  requiredHint,
  children,
}: RoutePermissionGuardProps) {
  if (allowed) return <>{children}</>;

  return (
    <div
      className="card"
      style={{
        maxWidth: 640,
        margin: '3rem auto',
        padding: '2rem',
        border: '1px solid rgba(244, 63, 94, 0.3)',
        background: 'rgba(244, 63, 94, 0.05)',
        textAlign: 'center',
      }}
    >
      <div
        style={{
          width: 48,
          height: 48,
          margin: '0 auto 1rem',
          borderRadius: 'var(--radius-md)',
          display: 'grid',
          placeItems: 'center',
          background: 'rgba(244, 63, 94, 0.14)',
          border: '1px solid rgba(244, 63, 94, 0.35)',
          color: '#fda4af',
        }}
      >
        <IconLock size={22} />
      </div>
      <div
        style={{
          fontSize: '0.7rem',
          fontWeight: 700,
          letterSpacing: '0.1em',
          textTransform: 'uppercase',
          color: '#fda4af',
          marginBottom: '0.35rem',
        }}
      >
        Access Restricted · Least-Privilege Policy
      </div>
      <h2 style={{ fontSize: '1.25rem', marginBottom: '0.5rem' }}>{pageTitle} is not assigned to your role</h2>
      <p style={{ fontSize: '0.86rem', color: 'var(--on-surface-variant)', marginBottom: '1.25rem', lineHeight: 1.55 }}>
        Your current organization role or per-user permission profile does not grant access to this section.
        <br />
        Required capability: <span style={{ color: '#fff', fontFamily: 'var(--font-mono)' }}>{requiredHint}</span>
      </p>
      <div style={{ display: 'flex', justifyContent: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
        <Link href="/dashboard" className="btn btn-primary btn-sm">
          ← Return to Dashboard
        </Link>
        <Link href="/shares" className="btn btn-secondary btn-sm">
          Open Shared With Me
        </Link>
        <Link href="/profile" className="btn btn-secondary btn-sm">
          My Profile &amp; Sessions
        </Link>
      </div>
    </div>
  );
}
