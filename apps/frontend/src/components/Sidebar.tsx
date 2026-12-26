'use client';

import Link from 'next/link';
import { usePathname, useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useState, type ComponentType } from 'react';
import { useAuth } from '@/lib/auth-context';
import * as api from '@/lib/api';
import OrgAvatar from '@/components/OrgAvatar';
import UserAvatar from '@/components/UserAvatar';
import {
  IconBell,
  IconBuilding,
  IconChevronDown,
  IconChevronRight,
  IconChevronsLeft,
  IconChevronsRight,
  IconCompass,
  IconCpu,
  IconDashboard,
  IconFolder,
  IconLink,
  IconLock,
  IconLogOut,
  IconScroll,
  IconSettings,
  IconShield,
  IconTerminal,
} from '@/components/kv-icons';

interface SidebarProps {
  collapsed: boolean;
  mobileOpen: boolean;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
}

interface NavItem {
  href: string;
  label: string;
  Icon: ComponentType<{ size?: number; className?: string }>;
  badge?: number;
  hasDashboardPair?: boolean;
  matchPrefixes?: string[];
}

function SearchTabObserver({ onTab }: { onTab: (isDash: boolean) => void }) {
  const searchParams = useSearchParams();
  const isDash = searchParams?.get('tab') === 'dashboard';
  useEffect(() => {
    onTab(isDash);
  }, [isDash, onTab]);
  return null;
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
  const [isDashboardTab, setIsDashboardTab] = useState(false);
  const [expandedHref, setExpandedHref] = useState<string | null>(null);

  useEffect(() => {
    if (!accessToken) return;
    api
      .listReceivedShares(accessToken)
      .then(res => setSharedCount((res.data || []).length))
      .catch(() => setSharedCount(0));
  }, [accessToken, pathname]);

  const navItems: NavItem[] = [
    { href: '/dashboard', label: 'Dashboard', Icon: IconDashboard, hasDashboardPair: false },
    { href: '/workspace', label: 'Org & Project', Icon: IconCompass, hasDashboardPair: true },
    {
      href: '/vault',
      label: 'Vault Explorer',
      Icon: IconLock,
      hasDashboardPair: true,
      matchPrefixes: ['/vault', '/secrets'],
    },
    { href: '/shares', label: 'Shared With Me', Icon: IconLink, badge: sharedCount, hasDashboardPair: true },
    { href: '/projects', label: 'Manage Orgs', Icon: IconBuilding, hasDashboardPair: true },
    {
      href: '/access',
      label: 'Access & Roles',
      Icon: IconShield,
      hasDashboardPair: true,
      matchPrefixes: ['/access', '/identities'],
    },
    { href: '/audit', label: 'Audit Logs', Icon: IconScroll, hasDashboardPair: true },
    { href: '/alerts', label: 'Alerts', Icon: IconBell, hasDashboardPair: true },
    { href: '/runtime-cli', label: 'Runtime CLI', Icon: IconTerminal, hasDashboardPair: true },
    { href: '/system-info', label: 'System Info', Icon: IconCpu, hasDashboardPair: false },
    { href: '/settings', label: 'Settings', Icon: IconSettings, hasDashboardPair: false },
  ];

  function isItemActive(item: NavItem) {
    if (pathname === item.href || pathname.startsWith(`${item.href}/`)) return true;
    return (item.matchPrefixes || []).some(p => pathname === p || pathname.startsWith(`${p}/`));
  }

  useEffect(() => {
    const activeItem = navItems.find(item => item.hasDashboardPair && isItemActive(item));
    if (activeItem) {
      setExpandedHref(activeItem.href);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathname]);

  const isProfileActive = pathname === '/profile' || pathname.startsWith('/profile/');

  return (
    <aside className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileOpen ? 'mobile-open' : ''}`}>
      <Suspense fallback={null}>
        <SearchTabObserver onTab={setIsDashboardTab} />
      </Suspense>

      <div className="sidebar-brand">
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: collapsed ? 'center' : 'space-between',
            gap: '0.5rem',
          }}
        >
          <a
            href="/dashboard"
            onClick={e => {
              e.preventDefault();
              onCloseMobile();
              window.location.assign('/dashboard');
            }}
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
                <span>Control Plane</span>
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

        {/* Active Org -> Project pill */}
        {!collapsed ? (
          <Link
            href="/workspace"
            onClick={onCloseMobile}
            style={{
              display: 'block',
              marginTop: 'var(--space-md)',
              padding: '0.55rem 0.68rem',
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
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem', color: 'var(--primary)', fontWeight: 600, marginTop: '6px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              <IconFolder size={13} style={{ flexShrink: 0 }} />
              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {activeProject?.name || 'Select Project →'}
              </span>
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
        {navItems.map(item => {
          const { href, label, Icon, badge, hasDashboardPair } = item;
          const active = isItemActive(item);
          const isExpanded = !collapsed && hasDashboardPair && (active || expandedHref === href);

          return (
            <div key={href} className="sidebar-group">
              <div style={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <Link
                  href={href}
                  onClick={() => {
                    if (hasDashboardPair) setExpandedHref(href);
                    onCloseMobile();
                  }}
                  className={active ? 'active' : ''}
                  title={collapsed ? label : undefined}
                  style={{ position: 'relative', flex: 1, minWidth: 0 }}
                >
                  <span className="nav-icon" aria-hidden style={{ display: 'inline-flex', alignItems: 'center' }}>
                    <Icon size={17} />
                  </span>
                  {!collapsed && <span style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis' }}>{label}</span>}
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
                  {!collapsed && hasDashboardPair && (
                    <span
                      onClick={e => {
                        e.preventDefault();
                        e.stopPropagation();
                        setExpandedHref(prev => (prev === href ? null : href));
                      }}
                      title={isExpanded ? 'Collapse sub-pages' : 'View Dashboard & Page'}
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        width: 20,
                        height: 20,
                        borderRadius: 4,
                        opacity: 0.72,
                      }}
                    >
                      {isExpanded ? <IconChevronDown size={13} /> : <IconChevronRight size={13} />}
                    </span>
                  )}
                </Link>
              </div>

              {isExpanded && (
                <div className="sidebar-subnav" aria-label={`${label} views`}>
                  <Link
                    href={`${href}?tab=dashboard`}
                    onClick={onCloseMobile}
                    className={`sidebar-sublink ${active && isDashboardTab ? 'active' : ''}`}
                  >
                    <IconDashboard size={13} />
                    <span>Dashboard</span>
                  </Link>
                  <Link
                    href={href}
                    onClick={onCloseMobile}
                    className={`sidebar-sublink ${active && !isDashboardTab ? 'active' : ''}`}
                  >
                    <Icon size={13} />
                    <span>{label}</span>
                  </Link>
                </div>
              )}
            </div>
          );
        })}
      </nav>

      {!collapsed && isProfileActive && (
        <div
          className="sidebar-subnav"
          style={{ margin: '0 var(--space-md) 0.45rem var(--space-lg)', paddingLeft: 10 }}
          aria-label="Profile views"
        >
          <Link
            href="/profile?tab=dashboard"
            onClick={onCloseMobile}
            className={`sidebar-sublink ${isDashboardTab ? 'active' : ''}`}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.45rem',
              padding: '0.32rem 0.55rem',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.75rem',
              color: isDashboardTab ? '#5eead4' : 'var(--on-surface-variant)',
              background: isDashboardTab ? 'rgba(45, 212, 191, 0.14)' : 'transparent',
            }}
          >
            <IconDashboard size={13} />
            <span>Profile Dashboard</span>
          </Link>
          <Link
            href="/profile"
            onClick={onCloseMobile}
            className={`sidebar-sublink ${!isDashboardTab ? 'active' : ''}`}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.45rem',
              padding: '0.32rem 0.55rem',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.75rem',
              color: !isDashboardTab ? '#5eead4' : 'var(--on-surface-variant)',
              background: !isDashboardTab ? 'rgba(45, 212, 191, 0.14)' : 'transparent',
            }}
          >
            <IconShield size={13} />
            <span>Profile &amp; Avatar</span>
          </Link>
        </div>
      )}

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
    </aside>
  );
}
