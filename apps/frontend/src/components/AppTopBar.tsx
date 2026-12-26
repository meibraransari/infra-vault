'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { IconChevronRight } from '@/components/kv-icons';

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
            ☰
          </button>
        )}
        {onToggleSidebar && (
          <button
            type="button"
            className="icon-btn hidden lg:inline-flex"
            onClick={onToggleSidebar}
            title={sidebarCollapsed ? 'Maximize sidebar' : 'Minimize sidebar'}
            aria-label={sidebarCollapsed ? 'Maximize sidebar' : 'Minimize sidebar'}
            style={{ border: '1px solid var(--border-subtle)', fontSize: '0.85rem' }}
          >
            {sidebarCollapsed ? '»' : '«'}
          </button>
        )}

        <Link href="/dashboard">🛡️ Infra Vault</Link>
        <IconChevronRight aria-hidden className="opacity-50" />
        <select
          aria-label="Active Organization"
          value={activeOrganization?.id || ''}
          onChange={e => handleOrgChange(e.target.value)}
          className="form-input"
          style={{
            width: 'auto',
            minWidth: 160,
            padding: '0.25rem 0.6rem',
            fontSize: '0.78rem',
            background: 'var(--surface-container-low)',
          }}
        >
          {organizations.map(org => (
            <option key={org.id} value={org.id}>
              🏢 {org.name} ({org.role})
            </option>
          ))}
        </select>
        <IconChevronRight aria-hidden className="opacity-50" />
        <select
          aria-label="Active Project"
          value={activeProject?.id || ''}
          onChange={e => handleProjectChange(e.target.value)}
          className="form-input"
          style={{
            width: 'auto',
            minWidth: 165,
            padding: '0.25rem 0.6rem',
            fontSize: '0.78rem',
            background: 'var(--surface-container-low)',
          }}
        >
          <option value="">Select project…</option>
          {projects.map(p => (
            <option key={p.id} value={p.id}>
              📁 {p.name}
            </option>
          ))}
        </select>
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
            className="btn btn-ghost"
            onClick={onOpenCommandPalette}
            style={{ padding: '0.22rem 0.6rem', fontSize: '0.72rem' }}
            title="Quick Jump (Ctrl+K)"
          >
            🔎 Quick Jump <span style={{ opacity: 0.65 }}>Ctrl+K</span>
          </button>
        )}
        <Link href="/shares" className="badge badge-primary" style={{ textDecoration: 'none' }}>
          🔗 Shared Vault
        </Link>
        <span>{user?.email}</span>
      </div>
    </header>
  );
}
