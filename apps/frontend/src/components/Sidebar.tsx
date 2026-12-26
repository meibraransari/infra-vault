'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useState } from 'react';
import { useAuth } from '@/lib/auth-context';
import * as api from '@/lib/api';
import OrgAvatar from '@/components/OrgAvatar';
import { IconLogOut } from '@/components/kv-icons';

interface SidebarProps {
  collapsed: boolean;
  mobileOpen: boolean;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
}

export default function Sidebar({
  collapsed,
  mobileOpen,
  onToggleCollapse,
  onCloseMobile,
}: SidebarProps) {
  const pathname = usePathname();
  const { user, accessToken, activeOrganization, activeProject, logout } = useAuth();
  const [sharedCount, setSharedCount] = useState(0);

  useEffect(() => {
    if (!accessToken) return;
    api
      .listReceivedShares(accessToken)
      .then(res => setSharedCount((res.data || []).length))
      .catch(() => setSharedCount(0));
  }, [accessToken, pathname]);

  const initials = user?.email ? user.email.substring(0, 2).toUpperCase() : 'IV';

  const navItems = [
    { href: '/dashboard', label: 'Dashboard', emoji: '📊' },
    { href: '/workspace', label: 'Org & Project', emoji: '🧭' },
    { href: '/vault', label: 'Vault Explorer', emoji: '🔐' },
    { href: '/shares', label: 'Shared With Me', emoji: '🔗', badge: sharedCount },
    { href: '/projects', label: 'Manage Orgs', emoji: '🏢' },
    { href: '/access', label: 'Access & Roles', emoji: '🛡️' },
    { href: '/audit', label: 'Audit Logs', emoji: '📜' },
    { href: '/runtime-cli', label: 'Runtime CLI', emoji: '🔑' },
    { href: '/system-info', label: 'System Info', emoji: '🖥️' },
    { href: '/settings', label: 'Settings', emoji: '⚙️' },
  ];

  return (
    <aside className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileOpen ? 'mobile-open' : ''}`}>
      <div className="sidebar-brand">
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: collapsed ? 'center' : 'space-between',
            gap: '0.5rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', minWidth: 0 }}>
            <div
              aria-hidden
              style={{
                width: 36,
                height: 36,
                borderRadius: 'var(--radius-md)',
                background: 'linear-gradient(145deg, #1b283b, #0f1724)',
                border: '1px solid rgba(45, 212, 191, 0.35)',
                display: 'grid',
                placeItems: 'center',
                fontSize: '1.05rem',
                flexShrink: 0,
              }}
            >
              🛡️
            </div>
            {!collapsed && (
              <div style={{ minWidth: 0 }}>
                <h2 style={{ fontSize: '1rem', margin: 0, whiteSpace: 'nowrap' }}>Infra Vault</h2>
                <span>Control Plane</span>
              </div>
            )}
          </div>

          {!collapsed && (
            <button
              type="button"
              onClick={onToggleCollapse}
              className="icon-btn"
              title="Minimize sidebar"
              aria-label="Minimize sidebar"
              style={{ border: '1px solid var(--border-subtle)', fontSize: '0.85rem' }}
            >
              «
            </button>
          )}
        </div>

        {collapsed && (
          <div style={{ display: 'flex', justifyContent: 'center', marginTop: '0.5rem' }}>
            <button
              type="button"
              onClick={onToggleCollapse}
              className="icon-btn"
              title="Maximize sidebar"
              aria-label="Maximize sidebar"
              style={{ border: '1px solid var(--border-subtle)', fontSize: '0.85rem' }}
            >
              »
            </button>
          </div>
        )}

        {/* Active Org -> Project pill */}
        {!collapsed ? (
          <Link
            href="/workspace"
            onClick={onCloseMobile}
            style={{
              display: 'block',
              marginTop: 'var(--space-md)',
              padding: '0.5rem 0.65rem',
              borderRadius: 'var(--radius-md)',
              background: 'var(--surface-container-low)',
              border: '1px solid var(--border-subtle)',
              textDecoration: 'none',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', minWidth: 0 }}>
              <OrgAvatar
                name={activeOrganization?.name}
                icon={activeOrganization?.icon}
                imageUrl={activeOrganization?.imageUrl}
                size={20}
              />
              <div style={{ fontSize: '0.68rem', color: 'var(--outline)', textTransform: 'uppercase', letterSpacing: '0.06em', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {activeOrganization?.name || 'Select Organization'}
              </div>
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--primary)', fontWeight: 600, marginTop: '4px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              📁 {activeProject?.name || 'Select Project →'}
            </div>
          </Link>
        ) : (
          <Link
            href="/workspace"
            onClick={onCloseMobile}
            title={`${activeOrganization?.name || 'Organization'} › ${activeProject?.name || 'Select Project'}`}
            style={{
              display: 'grid',
              placeItems: 'center',
              marginTop: '0.65rem',
              padding: '0.35rem',
              borderRadius: 'var(--radius-md)',
              background: 'var(--surface-container-low)',
              border: '1px solid var(--border-subtle)',
              textDecoration: 'none',
            }}
          >
            <OrgAvatar
              name={activeOrganization?.name}
              icon={activeOrganization?.icon}
              imageUrl={activeOrganization?.imageUrl}
              size={24}
            />
          </Link>
        )}
      </div>

      <nav className="sidebar-nav" aria-label="Primary">
        {navItems.map(({ href, label, emoji, badge }) => {
          const active =
            pathname === href ||
            pathname.startsWith(`${href}/`) ||
            (href === '/vault' && pathname.startsWith('/secrets')) ||
            (href === '/access' && pathname.startsWith('/identities'));
          return (
            <Link
              key={href}
              href={href}
              onClick={onCloseMobile}
              className={active ? 'active' : ''}
              title={collapsed ? label : undefined}
              style={{ position: 'relative' }}
            >
              <span className="nav-icon" aria-hidden style={{ fontSize: '1rem' }}>
                {emoji}
              </span>
              {!collapsed && <span style={{ flex: 1 }}>{label}</span>}
              {typeof badge === 'number' && badge > 0 && (
                <span
                  style={{
                    fontSize: '0.64rem',
                    fontFamily: 'var(--font-mono)',
                    padding: collapsed ? '0 4px' : '1px 7px',
                    borderRadius: '999px',
                    background: 'rgba(45, 212, 191, 0.16)',
                    color: 'var(--primary)',
                    border: '1px solid rgba(45, 212, 191, 0.35)',
                    ...(collapsed ? { position: 'absolute', top: 4, right: 6 } : {}),
                  }}
                >
                  {badge}
                </span>
              )}
            </Link>
          );
        })}
      </nav>

      <div className="sidebar-user">
        <div className="sidebar-user-avatar" title={user?.email || 'Operator'}>
          {initials}
        </div>
        {!collapsed && (
          <div className="sidebar-user-info">
            <div className="name">{user?.email?.split('@')[0] || 'Operator'}</div>
            <div className="role">{user?.customRoleName || user?.role?.toLowerCase() || 'member'}</div>
          </div>
        )}
        <button
          type="button"
          onClick={logout}
          className="icon-btn"
          title="Sign out"
          aria-label="Sign out"
        >
          <IconLogOut size={18} />
        </button>
      </div>
    </aside>
  );
}
