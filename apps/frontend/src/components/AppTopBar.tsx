'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import SmoothSelect from '@/components/SmoothSelect';
import UserAvatar from '@/components/UserAvatar';
import {
  IconBuilding,
  IconChevronRight,
  IconChevronsLeft,
  IconChevronsRight,
  IconFolder,
  IconGitHub,
  IconLink,
  IconMenu,
  IconSearch,
  IconShield,
} from '@/components/kv-icons';

const ROUTE_LABELS: Record<string, string> = {
  dashboard: 'Dashboard',
  workspace: 'Workspace Selection',
  vault: 'Vault Explorer',
  secrets: 'Vault Explorer',
  shares: 'Shared With Me',
  projects: 'Manage Orgs',
  access: 'Access & Roles',
  identities: 'Access & Roles',
  audit: 'Audit Logs',
  alerts: 'Alerts',
  'runtime-cli': 'Runtime CLI',
  'system-info': 'System Info',
  settings: 'Settings',
  profile: 'My Profile & Avatar',
};

interface AppTopBarProps {
  sidebarCollapsed?: boolean;
  onToggleSidebar?: () => void;
  onOpenMobileSidebar?: () => void;
  onOpenCommandPalette?: () => void;
}

export default function AppTopBar({
  sidebarCollapsed,
  onToggleSidebar,
  onOpenMobileSidebar,
  onOpenCommandPalette,
}: AppTopBarProps) {
  const pathname = usePathname();
  const router = useRouter();
  const { addToast } = useToast();
  const {
    user,
    organizations,
    activeOrganization,
    projects,
    activeProject,
    switchOrganization,
    selectProject,
  } = useAuth();

  const parts = pathname.split('/').filter(Boolean);
  const section = parts[0] || 'dashboard';
  const title = ROUTE_LABELS[section] || section;

  async function handleOrgChange(orgId: string) {
    if (!orgId || orgId === activeOrganization?.id) return;
    try {
      await switchOrganization(orgId, null);
      addToast('Organization switched — please select a project');
      router.push('/workspace?step=project');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  function handleProjectChange(projectId: string) {
    if (!projectId) return;
    selectProject(projectId);
    addToast('Project context updated');
  }

  return (
    <header className="app-topbar" style={{ gap: '0.75rem', flexWrap: 'wrap' }}>
      <div className="kv-breadcrumb">
        {onOpenMobileSidebar && (
          <button
            type="button"
            className="icon-btn lg:hidden"
            onClick={onOpenMobileSidebar}
            title="Open menu"
            aria-label="Open menu"
            style={{ border: '1px solid var(--border-subtle)' }}
          >
            <IconMenu size={16} />
          </button>
        )}
        {onToggleSidebar && (
          <button
            type="button"
            className="icon-btn hidden lg:inline-flex"
            onClick={onToggleSidebar}
            title={sidebarCollapsed ? 'Maximize sidebar' : 'Minimize sidebar'}
            aria-label={sidebarCollapsed ? 'Maximize sidebar' : 'Minimize sidebar'}
            style={{ border: '1px solid var(--border-subtle)' }}
          >
            {sidebarCollapsed ? <IconChevronsRight size={15} /> : <IconChevronsLeft size={15} />}
          </button>
        )}

        <a
          href="/dashboard"
          onClick={e => {
            e.preventDefault();
            window.location.assign('/dashboard');
          }}
          title="Refresh & Go to Dashboard"
          style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontWeight: 600, cursor: 'pointer' }}
        >
          <IconShield size={15} style={{ color: 'var(--primary)' }} />
          <span>Infra Vault</span>
        </a>
        <IconChevronRight aria-hidden className="opacity-50" />
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
          <IconBuilding size={13} style={{ color: 'var(--outline)' }} />
          <SmoothSelect
            ariaLabel="Active Organization"
            compact
            value={activeOrganization?.id || ''}
            onChange={handleOrgChange}
            options={organizations.map(org => ({
              value: org.id,
              label: `${org.name} (${org.role})`,
            }))}
            style={{ width: 'auto', minWidth: 165 }}
          />
        </div>
        <IconChevronRight aria-hidden className="opacity-50" />
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
          <IconFolder size={13} style={{ color: 'var(--outline)' }} />
          <SmoothSelect
            ariaLabel="Active Project"
            compact
            value={activeProject?.id || ''}
            onChange={handleProjectChange}
            placeholder="Select project…"
            options={[
              { value: '', label: 'Select project…' },
              ...projects.map(p => ({ value: p.id, label: p.name })),
            ]}
            style={{ width: 'auto', minWidth: 165 }}
          />
        </div>
        <IconChevronRight aria-hidden className="opacity-50" />
        <strong>{title}</strong>
      </div>

      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: '0.6rem',
          fontSize: '0.75rem',
          color: 'var(--on-surface-variant)',
          fontFamily: 'var(--font-mono)',
        }}
      >
        {onOpenCommandPalette && (
          <button
            type="button"
            className="vault-scope-btn"
            onClick={onOpenCommandPalette}
            style={{ padding: '0.28rem 0.65rem', fontSize: '0.74rem', border: '1px solid var(--border-subtle)' }}
            title="Quick Jump (Ctrl+K)"
          >
            <IconSearch size={13} />
            <span>Quick Jump</span>
            <span style={{ opacity: 0.55, fontSize: '0.68rem' }}>Ctrl+K</span>
          </button>
        )}
        <Link
          href="/shares"
          className="badge badge-primary"
          style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}
        >
          <IconLink size={12} />
          <span>Shared Vault</span>
        </Link>
        <Link
          href="/profile"
          title="Open My Profile & Avatar"
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.45rem',
            padding: '0.18rem 0.52rem 0.18rem 0.22rem',
            borderRadius: 999,
            border: '1px solid var(--border-subtle)',
            background: 'rgba(148, 163, 184, 0.06)',
            color: 'var(--on-surface)',
            textDecoration: 'none',
            maxWidth: 210,
          }}
        >
          <UserAvatar
            name={user?.displayName}
            email={user?.email}
            avatarIcon={user?.avatarIcon}
            avatarUrl={user?.avatarUrl}
            size={22}
          />
          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {user?.displayName || user?.email}
          </span>
        </Link>
        <a
          href="https://github.com/meibraransari/infra-vault"
          target="_blank"
          rel="noopener noreferrer"
          title="Infra Vault on GitHub"
          aria-label="Infra Vault on GitHub"
          className="icon-btn"
          style={{ border: '1px solid var(--border-subtle)', color: 'var(--on-surface)' }}
        >
          <IconGitHub size={16} />
        </a>
      </div>
    </header>
  );
}
