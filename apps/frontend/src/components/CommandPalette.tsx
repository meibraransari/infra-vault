'use client';

import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import { useAuth } from '@/lib/auth-context';
import { canVisitHref, evaluateUiAccess } from '@/lib/access-control';
import { useToast } from '@/lib/toast-context';
import * as api from '@/lib/api';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import CloseButton from '@/components/CloseButton';
import Modal, { ModalOverlay } from '@/components/Modal';
import { IconSearch, VaultFolderIcon } from '@/components/kv-icons';

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
}

const NAV_COMMANDS = [
  { id: 'nav-dashboard', label: 'Go to Operations Dashboard', hint: '/dashboard', emoji: '📊', href: '/dashboard' },
  { id: 'nav-vault', label: 'Open Vault Explorer', hint: '/vault', emoji: '🔐', href: '/vault' },
  { id: 'nav-transfer', label: 'Import or Export Credentials (📥 / 📤 in the Vault Explorer)', hint: '/vault', emoji: '📥', href: '/vault' },
  { id: 'nav-shares', label: 'View Shared With Me', hint: '/shares', emoji: '🔗', href: '/shares' },
  { id: 'nav-workspace', label: 'Switch Organization / Project', hint: '/workspace', emoji: '🧭', href: '/workspace' },
  { id: 'nav-access', label: 'Access, Roles & JIT Requests', hint: '/access', emoji: '🛡️', href: '/access' },
  { id: 'nav-audit', label: 'Security Audit Logs', hint: '/audit', emoji: '📜', href: '/audit' },
  { id: 'nav-alerts', label: 'Alerts & Webhook Channels', hint: '/alerts', emoji: '🔔', href: '/alerts' },
  { id: 'nav-cli', label: 'Runtime CLI & Active Workspace', hint: '/runtime-cli', emoji: '🔑', href: '/runtime-cli' },
  { id: 'nav-sysinfo', label: 'System Info & Service Health', hint: '/system-info', emoji: '🖥️', href: '/system-info' },
  { id: 'nav-recycle-bin', label: 'Recycle Bin (Restore / Permanent Delete)', hint: '/recycle-bin', emoji: '🗑️', href: '/recycle-bin' },
  { id: 'nav-settings', label: 'Settings, Security & Webhooks', hint: '/settings', emoji: '⚙️', href: '/settings' },
  { id: 'nav-profile', label: 'My Profile & Avatar', hint: '/profile', emoji: '👤', href: '/profile' },
];

export default function CommandPalette({ open, onClose }: CommandPaletteProps) {
  const router = useRouter();
  const { addToast } = useToast();
  const {
    accessToken,
    organizations,
    activeOrganization,
    projects,
    switchOrganization,
    selectProject,
    user,
  } = useAuth();

  const uiAccess = useMemo(
    () => evaluateUiAccess({ user, activeOrganization, projects }),
    [user, activeOrganization, projects],
  );

  const [query, setQuery] = useState('');
  const [orgSecrets, setOrgSecrets] = useState<api.SecretMeta[]>([]);

  useResetOnChange(open, () => setQuery(''));
  useResetOnChange(uiAccess.canAccessVault, () => {
    if (!uiAccess.canAccessVault) setOrgSecrets([]);
  });

  useEffect(() => {
    if (open && accessToken && activeOrganization?.id && uiAccess.canAccessVault) {
      api
        .listOrgSecrets(accessToken, activeOrganization.id)
        .then(r => setOrgSecrets(r.secrets || []))
        .catch(() => setOrgSecrets([]));
    }
  }, [open, accessToken, activeOrganization?.id, uiAccess.canAccessVault]);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list: Array<{
      id: string;
      label: string;
      hint: string;
      emoji: ReactNode;
      run: () => void | Promise<void>;
    }> = [];

    for (const nav of NAV_COMMANDS) {
      if (!canVisitHref(nav.href, uiAccess)) continue;
      list.push({
        id: nav.id,
        label: nav.href === '/access' && !uiAccess.canAccessAccessRoles ? 'Request Temporary Access' : nav.label,
        hint: nav.hint,
        emoji: nav.emoji,
        run: () => {
          router.push(nav.href);
          onClose();
        },
      });
    }

    for (const org of organizations) {
      list.push({
        id: `org-${org.id}`,
        label: `Switch Organization: ${org.name}`,
        hint: org.role,
        emoji: '🏢',
        run: async () => {
          await switchOrganization(org.id, null);
          addToast(`Switched to ${org.name}`);
          router.push('/workspace?step=project');
          onClose();
        },
      });
    }

    for (const proj of projects) {
      list.push({
        id: `proj-${proj.id}`,
        label: `Open Project: ${proj.name}`,
        hint: `${proj.secretCount ?? 0} credentials`,
        emoji: <VaultFolderIcon size="xs" open />,
        run: () => {
          selectProject(proj.id);
          router.push('/vault');
          onClose();
        },
      });
    }

    const visibleSecrets = uiAccess.canAccessVault ? orgSecrets : [];
    for (const sec of visibleSecrets.slice(0, 40)) {
      list.push({
        id: `sec-${sec.id}`,
        label: sec.name,
        hint: `${sec.environment}${sec.folderPath ? ` › ${sec.folderPath}` : ''} · ${sec.credentialType}`,
        emoji: '🔑',
        run: () => {
          if (sec.projectId) selectProject(sec.projectId);
          router.push('/vault');
          onClose();
        },
      });
    }

    if (!q) return list.slice(0, 14);
    return list
      .filter(it => `${it.label} ${it.hint}`.toLowerCase().includes(q))
      .slice(0, 16);
  }, [query, organizations, projects, orgSecrets, router, onClose, switchOrganization, selectProject, addToast, uiAccess]);

  if (!open) return null;

  return (
    <ModalOverlay onClose={onClose} style={{ alignItems: 'flex-start', paddingTop: '10vh' }}>
      <Modal
        label="Quick Jump"
        style={{ maxWidth: 620, padding: '1rem' }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.75rem' }}>
          <div className="search-input-wrap" style={{ flex: 1 }}>
            <span className="search-icon">
              <IconSearch size={15} />
            </span>
            <input
              className="form-input"
              placeholder="Jump to organization, project, credential, or page…"
              value={query}
              onChange={e => setQuery(e.target.value)}
              autoFocus
            />
          </div>
          <CloseButton onClick={onClose} label="Close Quick Jump (Esc)" />
        </div>

        <div style={{ maxHeight: '52vh', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
          {items.length === 0 ? (
            <div style={{ padding: '1.25rem', textAlign: 'center', color: 'var(--outline)', fontSize: '0.84rem' }}>
              No matching workspaces, credentials, or pages.
            </div>
          ) : (
            items.map(item => (
              <button
                key={item.id}
                type="button"
                onClick={() => void item.run()}
                style={{
                  width: '100%',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: '0.75rem',
                  padding: '0.55rem 0.75rem',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid transparent',
                  background: 'var(--surface-container-low)',
                  color: 'var(--on-surface)',
                  cursor: 'pointer',
                  textAlign: 'left',
                }}
              >
                <span style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '0.84rem', fontWeight: 500 }}>
                  <span>{item.emoji}</span>
                  <span>{item.label}</span>
                </span>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)' }}>
                  {item.hint}
                </span>
              </button>
            ))
          )}
        </div>
      </Modal>
    </ModalOverlay>
  );
}
