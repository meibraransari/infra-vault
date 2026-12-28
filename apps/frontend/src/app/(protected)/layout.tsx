'use client';

import { useAuth } from '@/lib/auth-context';
import * as api from '@/lib/api';
import { usePathname, useRouter } from 'next/navigation';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import Sidebar from '@/components/Sidebar';
import AppTopBar from '@/components/AppTopBar';
import CommandPalette from '@/components/CommandPalette';

const SIDEBAR_STORAGE_KEY = 'infra_vault_sidebar_collapsed';

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading, user, accessToken, idleWarningSeconds, staySignedIn, logout } = useAuth();
  const router = useRouter();
  const pathname = usePathname();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [maintenanceBanner, setMaintenanceBanner] = useState('');
  const [dismissedBannerText, setDismissedBannerText] = useState('');
  const [vaultReadOnlyMode, setVaultReadOnlyMode] = useState(false);

  useEffect(() => {
    if (typeof window !== 'undefined') {
      setCollapsed(localStorage.getItem(SIDEBAR_STORAGE_KEY) === 'true');
    }
  }, []);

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
    setCollapsed(prev => {
      const next = !prev;
      if (typeof window !== 'undefined') {
        localStorage.setItem(SIDEBAR_STORAGE_KEY, String(next));
      }
      return next;
    });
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
          sidebarCollapsed={collapsed}
          onToggleSidebar={toggleCollapse}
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
              ❄️ <strong>Incident Read-Only Freeze Active (`VAULT_READ_ONLY_MODE`):</strong> Reads &amp; exports remain online; writes, deletes, shares, and passports are temporarily locked.
            </span>
            <Link href="/settings" className="btn btn-ghost" style={{ padding: '0.18rem 0.55rem', fontSize: '0.72rem', borderColor: 'rgba(244, 63, 94, 0.4)', color: '#fda4af' }}>
              Settings →
            </Link>
          </div>
        )}
        {user?.mustChangePassword && (
          <div
            style={{
              background: 'rgba(245, 158, 11, 0.14)',
              borderBottom: '1px solid rgba(245, 158, 11, 0.35)',
              padding: '0.55rem 2rem',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: '1rem',
              fontSize: '0.82rem',
            }}
          >
            <span>⚠️ Your account was provisioned with a temporary password. Change it now for security.</span>
            <Link href="/profile" className="btn btn-primary" style={{ padding: '0.25rem 0.7rem', fontSize: '0.75rem' }}>
              Change Password →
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
      {idleWarningSeconds !== null && (
        <div className="modal-overlay" style={{ zIndex: 9900 }}>
          <div className="modal" style={{ maxWidth: 420 }}>
            <h3 style={{ marginTop: 0, marginBottom: '0.45rem' }}>⏳ Session Expiring Soon</h3>
            <p style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)', marginBottom: 'var(--space-md)' }}>
              You have been inactive. For security, Infra Vault will sign you out automatically in{' '}
              <strong style={{ color: 'var(--tertiary)', fontFamily: 'var(--font-mono)' }}>{idleWarningSeconds}s</strong>.
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button type="button" className="btn btn-ghost" onClick={logout}>
                Sign Out Now
              </button>
              <button type="button" className="btn btn-primary" onClick={staySignedIn}>
                Stay Signed In
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
