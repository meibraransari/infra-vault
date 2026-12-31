'use client';

import { useAuth } from '@/lib/auth-context';
import * as api from '@/lib/api';
import { usePathname, useRouter } from 'next/navigation';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import Sidebar from '@/components/Sidebar';
import AppTopBar from '@/components/AppTopBar';
import PasswordChangeScreen from '@/components/PasswordChangeScreen';
import ExistingAccountDialog from '@/components/ExistingAccountDialog';
import ReauthenticationDialog from '@/components/ReauthenticationDialog';
import CommandPalette from '@/components/CommandPalette';
import { useStoredValue } from '@/lib/use-stored-value';

const SIDEBAR_STORAGE_KEY = 'infra_vault_sidebar_collapsed';

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading, user, accessToken, sessionWarning, staySignedIn, logout } = useAuth();
  const router = useRouter();
  const pathname = usePathname();
  const [storedCollapsed, storeCollapsed] = useStoredValue(SIDEBAR_STORAGE_KEY);
  const collapsed = storedCollapsed === 'true';
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [maintenanceBanner, setMaintenanceBanner] = useState('');
  const [dismissedBannerText, setDismissedBannerText] = useState('');
  const [vaultReadOnlyMode, setVaultReadOnlyMode] = useState(false);

  useEffect(() => {
    if (!isAuthenticated) return;
    let cancelled = false;
    api
      .getPublicSystemSettings(accessToken || undefined)
      .then(cfg => {
        if (!cancelled) {
          setMaintenanceBanner((cfg.maintenanceBannerText || '').trim());
          setVaultReadOnlyMode(Boolean(cfg.vaultReadOnlyMode));
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isAuthenticated, accessToken, pathname]);

  useEffect(() => {
    if (!isLoading && !isAuthenticated) {
      router.replace('/');
    }
  }, [isLoading, isAuthenticated, router]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen(prev => !prev);
      } else if (e.key === 'Escape') {
        setPaletteOpen(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  function toggleCollapse() {
    storeCollapsed(String(!collapsed));
  }

  if (isLoading) {
    return (
      <div className="auth-page">
        <div style={{ color: 'var(--primary)', fontSize: '0.875rem', fontFamily: 'var(--font-mono)' }}>
          Initializing Infra Vault control plane…
        </div>
      </div>
    );
  }

  if (!isAuthenticated) return null;
  if (user?.mustChangePassword) return <PasswordChangeScreen />;

  return (
    <div className={`app-layout ${collapsed ? 'sidebar-collapsed' : ''}`}>
      <Sidebar
        collapsed={collapsed}
        mobileOpen={mobileOpen}
        onToggleCollapse={toggleCollapse}
        onCloseMobile={() => setMobileOpen(false)}
      />
      {mobileOpen && (
        <div
          onClick={() => setMobileOpen(false)}
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0,0,0,0.5)',
            zIndex: 90,
          }}
        />
      )}
      <main className="main-content">
        <AppTopBar
          onOpenMobileSidebar={() => setMobileOpen(true)}
          onOpenCommandPalette={() => setPaletteOpen(true)}
        />
        {maintenanceBanner && dismissedBannerText !== maintenanceBanner && (
          <div
            style={{
              background: 'linear-gradient(90deg, rgba(56, 189, 248, 0.16), rgba(45, 212, 191, 0.12))',
              borderBottom: '1px solid rgba(56, 189, 248, 0.35)',
              padding: '0.55rem 2rem',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: '1rem',
              fontSize: '0.82rem',
              color: '#e0f2fe',
            }}
          >
            <span>📣 <strong>System Notice:</strong> {maintenanceBanner}</span>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '0.18rem 0.55rem', fontSize: '0.72rem' }}
              onClick={() => setDismissedBannerText(maintenanceBanner)}
            >
              Dismiss
            </button>
          </div>
        )}
        {vaultReadOnlyMode && (
          <div
            style={{
              background: 'rgba(244, 63, 94, 0.13)',
              borderBottom: '1px solid rgba(244, 63, 94, 0.35)',
              padding: '0.45rem 2rem',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: '1rem',
              fontSize: '0.8rem',
              color: '#fecdd3',
            }}
          >
            <span>
              ❄️ <strong>Incident Read-Only Freeze Active (`VAULT_READ_ONLY_MODE`):</strong> Reading stays possible; writes, deletes, shares, imports, exports, and passports are temporarily locked.
            </span>
            <Link href="/settings" className="btn btn-ghost" style={{ padding: '0.18rem 0.55rem', fontSize: '0.72rem', borderColor: 'rgba(244, 63, 94, 0.4)', color: '#fda4af' }}>
              Settings →
            </Link>
          </div>
        )}
        {user?.mustSetupTotp && (
          <div
            style={{
              background: 'rgba(45, 212, 191, 0.12)',
              borderBottom: '1px solid rgba(45, 212, 191, 0.35)',
              padding: '0.55rem 2rem',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: '1rem',
              fontSize: '0.82rem',
            }}
          >
            <span>📱 Administrator policy enforces <strong>Authenticator App 2FA (Offline TOTP)</strong> for all users. Enroll now to remain compliant.</span>
            <Link href="/profile" className="btn btn-primary" style={{ padding: '0.25rem 0.7rem', fontSize: '0.75rem' }}>
              Enable 2FA →
            </Link>
          </div>
        )}
        <div className="main-content-inner">{children}</div>
      </main>
      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
      <ReauthenticationDialog />
      <ExistingAccountDialog />
      {sessionWarning && (
        <div className="modal-overlay" style={{ zIndex: 9900 }}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            style={{
              maxWidth: 440,
              borderColor: 'rgba(245, 158, 11, 0.45)',
              background: 'linear-gradient(160deg, rgba(16, 22, 34, 0.98), rgba(30, 22, 12, 0.95))',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem', marginBottom: '0.85rem' }}>
              <div
                style={{
                  width: 40,
                  height: 40,
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(245, 158, 11, 0.16)',
                  border: '1px solid rgba(245, 158, 11, 0.35)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: '1.15rem',
                  flexShrink: 0,
                }}
              >
                ⏳
              </div>
              <div>
                <h3 style={{ margin: 0, fontSize: '1.02rem', color: '#fcd34d' }}>Session Expiring Soon</h3>
                <p style={{ margin: '0.2rem 0 0', fontSize: '0.75rem', color: 'var(--outline)' }}>
                  {sessionWarning.kind === 'idle' ? 'Automatic inactivity security guard' : 'Maximum session length reached'}
                </p>
              </div>
            </div>
            <div
              style={{
                padding: '0.75rem 0.9rem',
                borderRadius: 'var(--radius-md)',
                background: 'rgba(245, 158, 11, 0.1)',
                border: '1px solid rgba(245, 158, 11, 0.3)',
                fontSize: '0.82rem',
                color: '#fde68a',
                lineHeight: 1.5,
                marginBottom: 'var(--space-md)',
              }}
            >
              {sessionWarning.kind === 'idle'
                ? 'You have been inactive. For zero-trust security, Infra Vault will sign you out automatically in'
                : 'This session cannot be extended. Save your work; you will have to sign in again in'}{' '}
              <span className="badge badge-warning" style={{ fontFamily: 'var(--font-mono)', fontWeight: 700 }}>
                {sessionWarning.seconds}s
              </span>
              .
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', paddingTop: 'var(--space-sm)', borderTop: '1px solid var(--border-subtle)' }}>
              <button type="button" className="btn btn-ghost" onClick={() => void logout()}>
                Sign Out Now
              </button>
              <button type="button" className="btn btn-primary" onClick={staySignedIn}>
                {sessionWarning.kind === 'idle' ? '✓ Stay Signed In' : 'Continue Working'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
