'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useMemo, useState } from 'react';
import { canVisitHref, evaluateUiAccess } from '@/lib/access-control';
import { useAuth } from '@/lib/auth-context';
import * as api from '@/lib/api';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import OrgAvatar from '@/components/OrgAvatar';
import UserAvatar from '@/components/UserAvatar';
import AppUsageInfoModal from '@/components/AppUsageInfoModal';
import {
  IconBell,
  IconBuilding,
  IconChevronsLeft,
  IconChevronsRight,
  IconClock,
  IconCompass,
  IconCpu,
  IconDashboard,
  IconInfo,
  IconLink,
  IconLock,
  IconLogOut,
  IconScroll,
  IconSettings,
  IconShield,
  IconTerminal,
  IconTrash,
  VaultFolderIcon,
} from '@/components/kv-icons';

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
  const { user, accessToken, activeOrganization, activeProject, projects, logout } = useAuth();
  const uiAccess = useMemo(
    () => evaluateUiAccess({ user, activeOrganization, projects }),
    [user, activeOrganization, projects],
  );
  const [sharedCount, setSharedCount] = useState(0);
  const [recycleBinCount, setRecycleBinCount] = useState(0);
  const [infoOpen, setInfoOpen] = useState(false);

  useResetOnChange(Boolean(accessToken && activeOrganization?.id && uiAccess.canAccessRecycleBin), () =>
    setRecycleBinCount(0),
  );

  useEffect(() => {
    if (!accessToken) return;
    Promise.all([
      api.listReceivedShares(accessToken).then(r => (r.data || []).length).catch(() => 0),
      api.listReceivedFolderShares(accessToken).then(r => (r.data || []).length).catch(() => 0),
      api.listReceivedScopeShares(accessToken).then(r => (r.data || []).length).catch(() => 0),
    ]).then(([c, f, s]) => setSharedCount(c + f + s));
  }, [accessToken, pathname]);

  useEffect(() => {
    if (!accessToken || !activeOrganization?.id || !uiAccess.canAccessRecycleBin) {
      return;
    }
    const refreshBin = () => {
      api
        .listRecycleBin(accessToken)
        .then(r => setRecycleBinCount(r.counts?.total ?? 0))
        .catch(() => setRecycleBinCount(0));
    };
    refreshBin();
    window.addEventListener('infravault:recycle-bin-updated', refreshBin);
    return () => window.removeEventListener('infravault:recycle-bin-updated', refreshBin);
  }, [accessToken, activeOrganization?.id, pathname, uiAccess.canAccessRecycleBin]);

  const allNavItems = [
    { href: '/dashboard', label: 'Dashboard', Icon: IconDashboard },
    { href: '/workspace', label: 'Org & Project', Icon: IconCompass },
    { href: '/vault', label: 'Vault Explorer', Icon: IconLock },
    { href: '/shares', label: 'Shared With Me', Icon: IconLink, badge: sharedCount },
    { href: '/recycle-bin', label: 'Recycle Bin', Icon: IconTrash, badge: recycleBinCount },
    { href: '/projects', label: 'Manage Orgs', Icon: IconBuilding },
    uiAccess.canAccessAccessRoles
      ? { href: '/access', label: 'Access & Roles', Icon: IconShield }
      : { href: '/access', label: 'Temporary Access', Icon: IconClock },
    { href: '/audit', label: 'Audit Logs', Icon: IconScroll },
    { href: '/alerts', label: 'Alerts', Icon: IconBell },
    { href: '/runtime-cli', label: 'Runtime CLI', Icon: IconTerminal },
    { href: '/system-info', label: 'System Info', Icon: IconCpu },
    { href: '/settings', label: 'Settings', Icon: IconSettings },
  ];
  const navItems = allNavItems.filter(item => canVisitHref(item.href, uiAccess));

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
          {/* A plain anchor, not <Link>: the full page load is what refreshes the in-memory state. */}
          <a
            href="/dashboard"
            onClick={onCloseMobile}
            title="Refresh & Go to Dashboard"
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.65rem',
              minWidth: 0,
              textDecoration: 'none',
              color: 'inherit',
              cursor: 'pointer',
            }}
          >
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
                color: 'var(--primary)',
                flexShrink: 0,
              }}
            >
              <IconShield size={18} />
            </div>
            {!collapsed && (
              <div style={{ minWidth: 0 }}>
                <h2 style={{ fontSize: '1rem', margin: 0, whiteSpace: 'nowrap' }}>Infra Vault</h2>
                <span className="sidebar-brand-subtitle">Control Plane</span>
              </div>
            )}
          </a>

          {!collapsed && (
            <button
              type="button"
              onClick={onToggleCollapse}
              className="icon-btn"
              title="Minimize sidebar"
              aria-label="Minimize sidebar"
              style={{ border: '1px solid var(--border-subtle)' }}
            >
              <IconChevronsLeft size={15} />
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
              style={{ border: '1px solid var(--border-subtle)' }}
            >
              <IconChevronsRight size={15} />
            </button>
          </div>
        )}

      </div>

      {/* Active Org -> Project Switcher Card (outside .sidebar-brand to avoid subtitle CSS override) */}
      <div className="sidebar-workspace-wrap">
        {!collapsed ? (
          <Link
            href="/workspace"
            onClick={onCloseMobile}
            className="sidebar-workspace-card"
            title="Switch Organization or Project"
          >
            <OrgAvatar
              name={activeOrganization?.name}
              icon={activeOrganization?.icon}
              imageUrl={activeOrganization?.imageUrl}
              size={34}
            />
            <div style={{ minWidth: 0, flex: 1 }}>
              <div
                style={{
                  fontSize: '0.82rem',
                  fontWeight: 600,
                  color: '#f8fafc',
                  lineHeight: 1.25,
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
              >
                {activeOrganization?.name || 'Select Organization'}
              </div>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.32rem',
                  fontSize: '0.73rem',
                  color: activeProject ? 'var(--primary)' : 'var(--on-surface-variant)',
                  fontWeight: 500,
                  marginTop: '3px',
                  lineHeight: 1.25,
                  minWidth: 0,
                }}
              >
                <VaultFolderIcon size="xs" open={Boolean(activeProject)} active={Boolean(activeProject)} />
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {activeProject?.name || 'Select Project →'}
                </span>
              </div>
            </div>
            <svg
              aria-hidden
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              style={{ color: 'var(--outline)', flexShrink: 0 }}
            >
              <path d="m7 15 5 5 5-5" />
              <path d="m7 9 5-5 5 5" />
            </svg>
          </Link>
        ) : (
          <Link
            href="/workspace"
            onClick={onCloseMobile}
            title={`${activeOrganization?.name || 'Organization'} › ${activeProject?.name || 'Select Project'}`}
            className="sidebar-workspace-card-collapsed"
          >
            <OrgAvatar
              name={activeOrganization?.name}
              icon={activeOrganization?.icon}
              imageUrl={activeOrganization?.imageUrl}
              size={28}
            />
          </Link>
        )}
      </div>

      <nav className="sidebar-nav" aria-label="Primary">
        {navItems.map(({ href, label, Icon, badge }) => {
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
              <span className="nav-icon" aria-hidden style={{ display: 'inline-flex', alignItems: 'center' }}>
                <Icon size={17} />
              </span>
              {!collapsed && <span style={{ flex: 1 }}>{label}</span>}
              {typeof badge === 'number' && badge > 0 && (
                <span
                  style={{
                    fontSize: '0.64rem',
                    fontFamily: 'var(--font-mono)',
                    padding: collapsed ? '0 4px' : '1px 7px',
                    borderRadius: '999px',
                    background: href === '/recycle-bin' ? 'rgba(245, 158, 11, 0.16)' : 'rgba(45, 212, 191, 0.16)',
                    color: href === '/recycle-bin' ? '#fcd34d' : 'var(--primary)',
                    border: href === '/recycle-bin' ? '1px solid rgba(245, 158, 11, 0.35)' : '1px solid rgba(45, 212, 191, 0.35)',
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

      <div className="sidebar-info-wrap">
        <button
          type="button"
          className="sidebar-info-btn"
          onClick={() => {
            onCloseMobile();
            setInfoOpen(true);
          }}
          title="App Usage Guide & Quick Info"
          aria-label="Open application usage guide"
        >
          <span className="nav-icon" aria-hidden style={{ display: 'inline-flex', alignItems: 'center', color: 'var(--primary)' }}>
            <IconInfo size={17} />
          </span>
          {!collapsed && (
            <>
              <span style={{ flex: 1, textAlign: 'left' }}>Info</span>
              <span
                style={{
                  fontSize: '0.66rem',
                  fontFamily: 'var(--font-mono)',
                  padding: '1px 6px',
                  borderRadius: '999px',
                  background: 'rgba(45, 212, 191, 0.14)',
                  color: 'var(--primary)',
                  border: '1px solid rgba(45, 212, 191, 0.28)',
                }}
              >
                Guide
              </span>
            </>
          )}
        </button>
      </div>

      <div className="sidebar-user">
        <Link
          href="/profile"
          onClick={onCloseMobile}
          title="My Profile & Avatar"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.65rem',
            flex: 1,
            minWidth: 0,
            textDecoration: 'none',
            color: 'inherit',
          }}
        >
          <UserAvatar
            name={user?.displayName}
            email={user?.email}
            avatarIcon={user?.avatarIcon}
            avatarUrl={user?.avatarUrl}
            size={34}
            title="Open My Profile & Avatar"
          />
          {!collapsed && (
            <div className="sidebar-user-info">
              <div className="name">{user?.displayName || user?.email?.split('@')[0] || 'Operator'}</div>
              <div className="role">{user?.customRoleName || user?.role?.toLowerCase() || 'member'}</div>
            </div>
          )}
        </Link>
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

      <AppUsageInfoModal open={infoOpen} onClose={() => setInfoOpen(false)} />
    </aside>
  );
}
