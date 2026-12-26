'use client';

import { useEffect, useState } from 'react';
import * as api from '@/lib/api';

export default function IpAccessGuard() {
  const [blocked, setBlocked] = useState<{ clientIp?: string; message: string } | null>(null);

  useEffect(() => {
    const onRestricted = (ev: Event) => {
      const detail = (ev as CustomEvent<{ clientIp?: string; message?: string }>).detail;
      setBlocked({
        clientIp: detail?.clientIp,
        message:
          detail?.message ||
          'Access denied: your IP address is not within the global allowed IP/subnet policy.',
      });
    };

    window.addEventListener('infravault:ip-restricted', onRestricted);
    api.getPublicSystemSettings().catch(() => {
      // If API returned 403 IP_RESTRICTED, apiFetch already dispatched the event above
    });

    return () => {
      window.removeEventListener('infravault:ip-restricted', onRestricted);
    };
  }, []);

  if (!blocked) return null;

  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 9999,
        background: 'rgba(5, 9, 17, 0.96)',
        backdropFilter: 'blur(12px)',
        display: 'grid',
        placeItems: 'center',
        padding: '1.5rem',
      }}
    >
      <div
        className="card"
        style={{
          maxWidth: 520,
          width: '100%',
          borderColor: 'rgba(244, 63, 94, 0.45)',
          textAlign: 'center',
        }}
      >
        <div style={{ fontSize: '2.2rem', marginBottom: '0.5rem' }}>🛡️</div>
        <h2 style={{ margin: 0, fontSize: '1.25rem', color: '#fda4af' }}>
          Network Access Restricted
        </h2>
        <p style={{ fontSize: '0.86rem', color: 'var(--on-surface-variant)', marginTop: '0.6rem', lineHeight: 1.55 }}>
          {blocked.message}
        </p>
        {blocked.clientIp && (
          <div
            style={{
              margin: '0.9rem auto',
              padding: '0.5rem 0.85rem',
              borderRadius: 'var(--radius-md)',
              background: 'var(--surface-container-low)',
              border: '1px solid var(--border-subtle)',
              fontFamily: 'var(--font-mono)',
              fontSize: '0.8rem',
              display: 'inline-block',
            }}
          >
            Detected Client IP: <strong>{blocked.clientIp}</strong>
          </div>
        )}
        <div style={{ marginTop: '0.9rem' }}>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => window.location.reload()}
          >
            Retry Connection
          </button>
        </div>
      </div>
    </div>
  );
}
