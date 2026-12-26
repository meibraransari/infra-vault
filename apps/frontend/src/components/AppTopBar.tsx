'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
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
  'runtime-cli': 'Runtime CLI',
  'system-info': 'System Info',
  settings: 'Settings',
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

        <Link href="/dashboard" style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontWeight: 600 }}>
          <IconShield size={15} style={{ color: 'var(--primary)' }} />
          <span>Infra Vault</span>
        </Link>
        <IconChevronRight aria-hidden className="opacity-50" />
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
          <IconBuilding size={13} style={{ color: 'var(--outline)' }} />
          <select
            aria-label="Active Organization"
            value={activeOrganization?.id || ''}
            onChange={e => handleOrgChange(e.target.value)}
            className="form-input"
            style={{
              width: 'auto',
              minWidth: 155,
              padding: '0.25rem 0.6rem',
              fontSize: '0.78rem',
              background: 'var(--surface-container-low)',
            }}
          >
            {organizations.map(org => (
              <option key={org.id} value={org.id}>
                {org.name} ({org.role})
              </option>
            ))}
          </select>
        </div>
        <IconChevronRight aria-hidden className="opacity-50" />
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
          <IconFolder size={13} style={{ color: 'var(--outline)' }} />
          <select
            aria-label="Active Project"
            value={activeProject?.id || ''}
            onChange={e => handleProjectChange(e.target.value)}
            className="form-input"
            style={{
              width: 'auto',
              minWidth: 160,
              padding: '0.25rem 0.6rem',
              fontSize: '0.78rem',
              background: 'var(--surface-container-low)',
            }}
          >
            <option value="">Select project…</option>
            {projects.map(p => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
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
        <span>{user?.email}</span>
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
