'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CalendarPicker from '@/components/CalendarPicker';
import CloseButton from '@/components/CloseButton';
import Modal, { ModalOverlay } from '@/components/Modal';
import FolderTreePicker from '@/components/FolderTreePicker';
import { LoadingState } from '@/components/LoadingState';
import { SharesPageDashboard } from '@/components/dashboards/VaultOrgDashboards';
import { FolderInlineLabel, IconFolder, IconFolderOpen, IconLink, VaultFolderIcon } from '@/components/kv-icons';
import { PageModeTabs, usePageModeTab, useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import RecipientSelect from '@/components/RecipientSelect';
import SmoothSelect from '@/components/SmoothSelect';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { fromFormTexts, listFields, toFormTexts } from '@/lib/credential-fields';
import { getCredentialTypeDef } from '@/lib/credential-types';
import { listShareLevels, mayGiveShares, mayShareWholeProject } from '@/lib/share-rights';
import { useLatestRequest } from '@/lib/use-latest-request';
import { useNow } from '@/lib/use-now';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import { useSecretClipboard } from '@/lib/use-secret-clipboard';
import * as api from '@/lib/api';
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';

type GrantLevel = 'TENANT' | 'PROJECT' | 'ENVIRONMENT' | 'FOLDER' | 'SUBFOLDER' | 'CREDENTIAL';
type LevelFilter = 'ALL' | GrantLevel;

function formatTimeRemaining(iso: string, now: number): string {
  const diff = new Date(iso).getTime() - now;
  if (diff <= 0) return 'Expired';
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${mins}m left`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ${mins % 60}m left`;
  const days = Math.floor(hrs / 24);
  return `${days}d ${hrs % 24}h left`;
}

function defaultExpiryString(hoursAhead = 24) {
  const d = new Date(Date.now() + hoursAhead * 3600 * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function toPickerString(iso: string) {
  const d = new Date(iso);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

const LEVEL_BADGE: Record<GrantLevel, { icon: ReactNode; label: string }> = {
  TENANT: { icon: '🏢', label: 'TENANT / ORG' },
  PROJECT: { icon: <VaultFolderIcon size="xs" />, label: 'PROJECT' },
  ENVIRONMENT: { icon: '🌿', label: 'ENVIRONMENT' },
  FOLDER: { icon: <VaultFolderIcon size="xs" open />, label: 'FOLDER' },
  SUBFOLDER: { icon: <VaultFolderIcon size="xs" open active />, label: 'SUB-FOLDER' },
  CREDENTIAL: { icon: '🔑', label: 'SINGLE CREDENTIAL' },
};

interface GrantedLists {
  credentials: api.CredentialShareItem[];
  folders: api.FolderShareItem[];
  scopes: api.ScopeShareItem[];
  external: api.GrantedExternalShareLinkItem[];
}

const NOTHING_GRANTED: GrantedLists = { credentials: [], folders: [], scopes: [], external: [] };

/** Everything shared with the signed-in user, or empty lists when loading fails. */
function fetchReceivedLists(token: string) {
  return Promise.all([
    api.listReceivedShares(token),
    api.listReceivedFolderShares(token),
    api.listReceivedScopeShares(token),
  ])
    .then(([rec, recF, recS]) => ({
      credentials: rec.data || [],
      folders: recF.data || [],
      scopes: recS.data || [],
    }))
    .catch(() => ({ credentials: [], folders: [], scopes: [] }));
}

/** Everything the organization has granted, or empty lists when loading fails. */
function fetchGrantedLists(token: string): Promise<GrantedLists> {
  return Promise.all([
    api.listGrantedShares(token),
    api.listGrantedFolderShares(token),
    api.listGrantedScopeShares(token),
    api.listGrantedExternalLinks(token),
  ])
    .then(([gr, grF, grS, grExt]) => ({
      credentials: gr.data || [],
      folders: grF.data || [],
      scopes: grS.data || [],
      external: grExt.data || [],
    }))
    .catch(() => NOTHING_GRANTED);
}

export default function SharesPage() {
  const { accessToken, activeOrganization, projects, user, hasPermission } = useAuth();
  const { addToast } = useToast();
  const now = useNow();

  const [tab, setTab] = useState<'received' | 'scopes' | 'granted' | 'external'>('received');
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [sharesViewMode, setSharesViewMode] = useViewMode('infravault_view_shares_list', 'row');

  const [searchQuery, setSearchQuery] = useState('');
  const [levelFilter, setLevelFilter] = useState<LevelFilter>('ALL');

  const [received, setReceived] = useState<api.ReceivedShareItem[]>([]);
  const [receivedFolders, setReceivedFolders] = useState<api.ReceivedFolderShareItem[]>([]);
  const [receivedScopes, setReceivedScopes] = useState<api.ReceivedScopeShareItem[]>([]);
  const [granted, setGranted] = useState<api.CredentialShareItem[]>([]);
  const [grantedFolders, setGrantedFolders] = useState<api.FolderShareItem[]>([]);
  const [grantedScopes, setGrantedScopes] = useState<api.ScopeShareItem[]>([]);
  const [grantedExternal, setGrantedExternal] = useState<api.GrantedExternalShareLinkItem[]>([]);
  const [loading, setLoading] = useState(true);

  // Unified Extend / Edit Modal (Credential, Folder, or Scope)
  const [editTarget, setEditTarget] = useState<{
    kind: 'CREDENTIAL' | 'FOLDER' | 'SCOPE';
    id: string;
    title: string;
    recipientEmail: string;
    permission: 'READ' | 'WRITE';
    expiresAt: string;
    note?: string | null;
    mayEdit?: boolean;
  } | null>(null);
  const [editSharePerm, setEditSharePerm] = useState<'READ' | 'WRITE'>('READ');
  const [editShareExpiry, setEditShareExpiry] = useState('');
  const [editShareNote, setEditShareNote] = useState('');
  const [savingShare, setSavingShare] = useState(false);

  // Grant Multi-Level Share Modal (Tenant / Project / Environment / Folder / Sub-Folder / Single Credential)
  const [grantModalOpen, setGrantModalOpen] = useState(false);
  const [grantLevel, setGrantLevel] = useState<GrantLevel>('CREDENTIAL');
  const [grantProjectId, setGrantProjectId] = useState('');
  const [grantEnvs, setGrantEnvs] = useState<string[]>([]);
  const [chosenEnv, setGrantEnv] = useState('production');
  // Empty until the environments that this person has in the project are known
  const grantEnv = grantEnvs.includes(chosenEnv) ? chosenEnv : (grantEnvs[0] ?? '');
  const [grantFolders, setGrantFolders] = useState<string[]>([]);
  const [grantFolderPath, setGrantFolderPath] = useState('');
  const [grantFolderCustom, setGrantFolderCustom] = useState(false);
  const [grantSecrets, setGrantSecrets] = useState<api.SecretMeta[]>([]);
  const [grantSecretId, setGrantSecretId] = useState('');
  const [grantEmail, setGrantEmail] = useState('');
  const [grantPerm, setGrantPerm] = useState<'READ' | 'WRITE'>('READ');
  const [grantExpiry, setGrantExpiry] = useState(() => defaultExpiryString(24));
  const [grantNote, setGrantNote] = useState('');
  const [creatingGrant, setCreatingGrant] = useState(false);

  // Reveal & Inline Write Modal
  const [revealed, setRevealed] = useState<{
    sourceKind: 'CREDENTIAL' | 'FOLDER' | 'SCOPE';
    shareId: string;
    secretId?: string;
    permission: 'READ' | 'WRITE';
    expiresAt: string;
    credentialType: string;
    name: string;
    folderPath: string;
    environment: string;
    value: string;
    payload: Record<string, unknown> | null;
  } | null>(null);

  const [editTexts, setEditTexts] = useState<Record<string, string>>({});
  const revealedFields = revealed && listFields(revealed);
  const { copySecret, secondsLeft } = useSecretClipboard();
  const [updating, setUpdating] = useState(false);

  // The API says whose shares somebody manages: those of the whole organization, or only of some projects
  const canShareOrganization = Boolean(activeOrganization?.canShare);
  const canShare = canShareOrganization || projects.some(project => project.canShare);
  const mayGiveOrganization = canShareOrganization && hasPermission('read_secrets');
  const shareableProjects = projects.filter(mayGiveShares);
  const wholeProjects = projects.filter(mayShareWholeProject);
  const sharingArea = canShareOrganization ? activeOrganization?.name || 'this organization' : 'your projects';

  const startRequest = useLatestRequest();

  const fetchShares = useCallback(async () => {
    const isLatest = startRequest();
    if (!accessToken) return;
    await fetchReceivedLists(accessToken).then(lists => {
      if (!isLatest()) return;
      setReceived(lists.credentials);
      setReceivedFolders(lists.folders);
      setReceivedScopes(lists.scopes);
    });
    if (!isLatest()) return;
    await (canShare ? fetchGrantedLists(accessToken) : Promise.resolve(NOTHING_GRANTED)).then(lists => {
      if (!isLatest()) return;
      setGranted(lists.credentials);
      setGrantedFolders(lists.folders);
      setGrantedScopes(lists.scopes);
      setGrantedExternal(lists.external);
      setLoading(false);
    });
  }, [accessToken, canShare, startRequest]);

  async function loadShares() {
    if (!accessToken) return;
    setLoading(true);
    await fetchShares();
  }

  useResetOnChange(JSON.stringify([accessToken, activeOrganization?.id, canShare]), () => {
    if (accessToken) setLoading(true);
  });

  useEffect(() => {
    void fetchShares();
  }, [fetchShares, activeOrganization?.id]);

  if (!canShare && (tab === 'granted' || tab === 'external')) setTab('received');
  if ((grantLevel === 'TENANT' && !mayGiveOrganization) || (grantLevel === 'PROJECT' && wholeProjects.length === 0)) {
    setGrantLevel('CREDENTIAL');
  }

  // The Grant modal starts with the first project.
  const grantProjects = grantLevel === 'PROJECT' ? wholeProjects : shareableProjects;
  const firstProjectId = grantProjects[0]?.id;
  const grantProject = grantProjects.find(project => project.id === grantProjectId);
  if (grantModalOpen && accessToken && !grantProject && firstProjectId) setGrantProjectId(firstProjectId);
  const mayGrantWriting = grantLevel === 'TENANT' ? hasPermission('manage_secrets') : grantProject?.canEdit;
  if (grantPerm === 'WRITE' && !mayGrantWriting) setGrantPerm('READ');

  // Load Vault summary when Grant modal project changes
  useResetOnChange(grantProjectId, () => setGrantEnvs([]));
  useEffect(() => {
    if (!grantModalOpen || !accessToken || !grantProjectId) return;
    let cancelled = false;
    api
      .getVaultSummary(accessToken, grantProjectId)
      .then(sum => {
        if (cancelled) return;
        setGrantEnvs(sum.environments);
        setGrantFolders(sum.folders || []);
      })
      .catch(() => {
        if (!cancelled) setGrantFolders([]);
      });
    return () => {
      cancelled = true;
    };
  }, [grantModalOpen, grantProjectId, accessToken]);

  // Load secrets when picking Single Credential in Grant modal
  const pickingSecret = Boolean(
    grantModalOpen && accessToken && grantLevel === 'CREDENTIAL' && grantProjectId && grantEnv,
  );
  useResetOnChange(pickingSecret, () => setGrantSecrets([]));
  useEffect(() => {
    if (!pickingSecret || !accessToken) return;
    let cancelled = false;
    api
      .listVaultCredentials(accessToken, grantProjectId, grantEnv)
      .then(res => {
        if (cancelled) return;
        const list = res.data || [];
        setGrantSecrets(list);
        if (list.length > 0 && !list.some(s => s.id === grantSecretId)) {
          setGrantSecretId(list[0].id);
        }
      })
      .catch(() => {
        if (!cancelled) setGrantSecrets([]);
      });
    return () => {
      cancelled = true;
    };
  }, [pickingSecret, accessToken, grantProjectId, grantEnv, grantSecretId]);

  function openRevealModal(data: {
    sourceKind: 'CREDENTIAL' | 'FOLDER' | 'SCOPE';
    shareId: string;
    secretId?: string;
    permission: 'READ' | 'WRITE';
    expiresAt: string;
    credentialType: string;
    name: string;
    folderPath: string;
    environment: string;
    value: string;
    payload: Record<string, unknown> | null;
  }) {
    setRevealed(data);
    setEditTexts(toFormTexts(data));
  }

  async function handleReveal(shareId: string) {
    if (!accessToken) return;
    try {
      const res = await api.getReceivedShareValue(accessToken, shareId);
      openRevealModal({ ...res, sourceKind: 'CREDENTIAL', shareId });
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleRevealFolderSecret(folderShareId: string, secretId: string) {
    if (!accessToken) return;
    try {
      const res = await api.getFolderShareSecretValue(accessToken, folderShareId, secretId);
      openRevealModal({ ...res, sourceKind: 'FOLDER', shareId: folderShareId, secretId });
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleRevealScopeSecret(scopeShareId: string, secretId: string) {
    if (!accessToken) return;
    try {
      const res = await api.getScopeShareSecretValue(accessToken, scopeShareId, secretId);
      openRevealModal({ ...res, sourceKind: 'SCOPE', shareId: scopeShareId, secretId });
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleUpdateShared() {
    if (!accessToken || !revealed) return;
    const body = revealed.payload ? fromFormTexts(editTexts, revealed.payload) : { value: editTexts.value };
    if (!revealed.payload && !editTexts.value.trim()) {
      addToast('Credential value cannot be empty', 'error');
      return;
    }

    setUpdating(true);
    try {
      if (revealed.sourceKind === 'CREDENTIAL') {
        await api.updateReceivedShareValue(accessToken, revealed.shareId, body);
      } else if (revealed.sourceKind === 'FOLDER' && revealed.secretId) {
        await api.updateFolderShareSecretValue(accessToken, revealed.shareId, revealed.secretId, body);
      } else if (revealed.sourceKind === 'SCOPE' && revealed.secretId) {
        await api.updateScopeShareSecretValue(accessToken, revealed.shareId, revealed.secretId, body);
      }
      addToast('Shared credential updated (new active version created)');
      setRevealed(null);
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setUpdating(false);
    }
  }

  async function handleRevoke(shareId: string) {
    if (!accessToken) return;
    try {
      await api.revokeCredentialShare(accessToken, shareId);
      addToast('Credential share revoked');
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleRevokeFolder(folderShareId: string) {
    if (!accessToken) return;
    try {
      await api.revokeFolderShare(accessToken, folderShareId);
      addToast('Folder share revoked');
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleRevokeScope(scopeShareId: string) {
    if (!accessToken) return;
    try {
      await api.revokeScopeShare(accessToken, scopeShareId);
      addToast('Scope share revoked');
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleRevokeExternal(linkId: string) {
    if (!accessToken) return;
    try {
      await api.revokeExternalLink(accessToken, linkId);
      addToast('External burn link revoked');
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  type GrantedShare = api.CredentialShareItem | api.FolderShareItem | api.ScopeShareItem;
  const findProject = (share: GrantedShare) => projects.find(project => project.id === share.project?.id);

  /** Changing a share is limited like giving it. The API refuses it for the person who received the share. */
  function changeShareProps(share: GrantedShare) {
    const isWholeProject = 'scopeLevel' in share && share.scopeLevel === 'PROJECT';
    const mayGive = !share.project
      ? mayGiveOrganization
      : (isWholeProject ? mayShareWholeProject : mayGiveShares)(findProject(share));
    if (share.sharedWithUser.id === user?.id) {
      return { disabled: true, title: 'This share was given to you, so somebody else has to change it' };
    }
    return mayGive ? {} : { disabled: true, title: 'You can revoke this share. To change it, you need the right to read what it opens' };
  }

  function openEditModal(kind: 'CREDENTIAL' | 'FOLDER' | 'SCOPE', title: string, share: GrantedShare) {
    const { id, permission, expiresAt, note, sharedWithUser } = share;
    const mayEdit = share.project ? findProject(share)?.canEdit : hasPermission('manage_secrets');
    setEditTarget({ kind, id, title, recipientEmail: sharedWithUser.email, permission, expiresAt, note, mayEdit });
    setEditSharePerm(mayEdit ? permission : 'READ');
    setEditShareExpiry(toPickerString(expiresAt));
    setEditShareNote(note || '');
  }

  async function handleSaveShareUpdate(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !editTarget) return;
    const expDate = new Date(editShareExpiry);
    if (Number.isNaN(expDate.getTime()) || expDate.getTime() <= Date.now()) {
      addToast('Expiry must be in the future', 'error');
      return;
    }
    setSavingShare(true);
    try {
      const payload = {
        permission: editSharePerm,
        expiresAt: expDate.toISOString(),
        note: editShareNote.trim() || null,
      };
      if (editTarget.kind === 'CREDENTIAL') {
        await api.updateCredentialShare(accessToken, editTarget.id, payload);
      } else if (editTarget.kind === 'FOLDER') {
        await api.updateFolderShare(accessToken, editTarget.id, payload);
      } else {
        await api.updateScopeShare(accessToken, editTarget.id, payload);
      }
      addToast('Share updated');
      setEditTarget(null);
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingShare(false);
    }
  }

  async function handleCreateUnifiedShare(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !grantEmail.trim()) return;
    const expDate = new Date(grantExpiry);
    if (Number.isNaN(expDate.getTime()) || expDate.getTime() <= Date.now()) {
      addToast('Expiry must be in the future', 'error');
      return;
    }
    setCreatingGrant(true);
    try {
      if (grantLevel === 'TENANT' || grantLevel === 'PROJECT' || grantLevel === 'ENVIRONMENT') {
        await api.createScopeShare(accessToken, {
          scopeLevel: grantLevel,
          projectId: grantLevel !== 'TENANT' ? grantProjectId : undefined,
          environment: grantLevel === 'ENVIRONMENT' ? grantEnv : undefined,
          email: grantEmail.trim(),
          permission: grantPerm,
          expiresAt: expDate.toISOString(),
          note: grantNote.trim() || undefined,
        });
      } else if (grantLevel === 'FOLDER' || grantLevel === 'SUBFOLDER') {
        const cleanedFolder = grantFolderPath.trim().replace(/^\/+|\/+$/g, '');
        if (!grantProjectId || !cleanedFolder) {
          addToast('Project and folder/sub-folder path are required', 'error');
          setCreatingGrant(false);
          return;
        }
        await api.createFolderShare(accessToken, grantProjectId, {
          environment: grantEnv,
          folderPath: cleanedFolder,
          email: grantEmail.trim(),
          permission: grantPerm,
          expiresAt: expDate.toISOString(),
          note: grantNote.trim() || undefined,
        });
      } else {
        if (!grantProjectId || !grantSecretId) {
          addToast('Select a project and credential', 'error');
          setCreatingGrant(false);
          return;
        }
        await api.createCredentialShare(accessToken, grantProjectId, grantSecretId, {
          email: grantEmail.trim(),
          permission: grantPerm,
          expiresAt: expDate.toISOString(),
          note: grantNote.trim() || undefined,
        });
      }

      addToast(`Granted ${LEVEL_BADGE[grantLevel].label} share to ${grantEmail.trim()}`);
      setGrantModalOpen(false);
      setGrantEmail('');
      setGrantNote('');
      await loadShares();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCreatingGrant(false);
    }
  }

  // Unified searchable list across ALL received levels (Tenant, Project, Env, Folder, Subfolder, Credential)
  const q = searchQuery.trim().toLowerCase();

  const filteredReceived = useMemo(() => {
    if (levelFilter !== 'ALL' && levelFilter !== 'CREDENTIAL') return [];
    if (!q) return received;
    return received.filter(item =>
      `${item.credential.name} ${item.organization.name} ${item.project?.name || ''} ${item.credential.environment} ${item.credential.folderPath} ${item.sharedBy.email} ${item.note || ''}`
        .toLowerCase()
        .includes(q),
    );
  }, [received, levelFilter, q]);

  const filteredReceivedFolders = useMemo(() => {
    return receivedFolders.filter(fs => {
      const itemLevel: GrantLevel = fs.folderPath.includes('/') ? 'SUBFOLDER' : 'FOLDER';
      if (levelFilter !== 'ALL' && levelFilter !== itemLevel) return false;
      if (!q) return true;
      const credNames = fs.credentials.map(c => c.name).join(' ');
      return `${fs.organization.name} ${fs.project.name} ${fs.environment} ${fs.folderPath} ${fs.sharedBy.email} ${credNames} ${fs.note || ''}`
        .toLowerCase()
        .includes(q);
    });
  }, [receivedFolders, levelFilter, q]);

  const filteredReceivedScopes = useMemo(() => {
    return receivedScopes.filter(ss => {
      if (levelFilter !== 'ALL' && levelFilter !== ss.scopeLevel) return false;
      if (!q) return true;
      const credNames = ss.credentials.map(c => `${c.name} ${c.folderPath || ''}`).join(' ');
      return `${ss.organization.name} ${ss.project?.name || ''} ${ss.environment || ''} ${ss.sharedBy.email} ${credNames} ${ss.note || ''}`
        .toLowerCase()
        .includes(q);
    });
  }, [receivedScopes, levelFilter, q]);

  const filteredGranted = useMemo(() => {
    if (levelFilter !== 'ALL' && levelFilter !== 'CREDENTIAL') return [];
    if (!q) return granted;
    return granted.filter(s =>
      `${s.secret?.name || ''} ${s.project?.name || ''} ${s.secret?.environment || ''} ${s.secret?.folderPath || ''} ${s.sharedWithUser.email}`
        .toLowerCase()
        .includes(q),
    );
  }, [granted, levelFilter, q]);

  const filteredGrantedFolders = useMemo(() => {
    return grantedFolders.filter(fs => {
      const itemLevel: GrantLevel = fs.folderPath.includes('/') ? 'SUBFOLDER' : 'FOLDER';
      if (levelFilter !== 'ALL' && levelFilter !== itemLevel) return false;
      if (!q) return true;
      return `${fs.project?.name || ''} ${fs.environment} ${fs.folderPath} ${fs.sharedWithUser.email}`
        .toLowerCase()
        .includes(q);
    });
  }, [grantedFolders, levelFilter, q]);

  const filteredGrantedScopes = useMemo(() => {
    return grantedScopes.filter(ss => {
      if (levelFilter !== 'ALL' && levelFilter !== ss.scopeLevel) return false;
      if (!q) return true;
      return `${ss.scopeLevel} ${ss.project?.name || ''} ${ss.environment || ''} ${ss.sharedWithUser.email}`
        .toLowerCase()
        .includes(q);
    });
  }, [grantedScopes, levelFilter, q]);

  const totalReceivedCount = received.length + receivedFolders.length + receivedScopes.length;
  const totalGrantedCount = granted.length + grantedFolders.length + grantedScopes.length;
  const filteredReceivedTotal = filteredReceived.length + filteredReceivedFolders.length + filteredReceivedScopes.length;

  const subfolderOptions = useMemo(() => {
    const base = new Set<string>(grantFolders.filter(Boolean));
    return Array.from(base).sort();
  }, [grantFolders]);

  return (
    <>
      <AppPageHeader
        kicker="Micro-Level Access"
        title="Shared Credentials & Folders"
        icon={<IconLink size={20} />}
        description="Unified multi-level, time-bound sharing across Tenants (Organizations), Projects, Environments, Folders, Sub-Folders, and Single Credentials."
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Shared With Me"
        primaryIcon={<IconLink size={15} />}
        rightSlot={
          pageMode === 'workspace' ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
              {(mayGiveOrganization || shareableProjects.length > 0) && (
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ padding: '0.4rem 0.85rem', fontSize: '0.8rem' }}
                  onClick={() => {
                    setGrantExpiry(defaultExpiryString(24));
                    setGrantModalOpen(true);
                  }}
                >
                  + Grant Share (Any Level)
                </button>
              )}
              <ViewModeToggle value={sharesViewMode} onChange={setSharesViewMode} />
            </div>
          ) : undefined
        }
      />

      {pageMode === 'dashboard' ? (
        <SharesPageDashboard
          accessToken={accessToken}
          activeOrganization={activeOrganization}
          received={received}
          receivedFolders={receivedFolders}
          granted={granted}
          grantedFolders={grantedFolders}
        />
      ) : (
        <>
          <div style={{ display: 'flex', gap: '0.5rem', marginBottom: 'var(--space-md)', flexWrap: 'wrap' }}>
            <button
              type="button"
              className={`btn ${tab === 'received' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => setTab('received')}
            >
              📥 Shared With Me ({totalReceivedCount})
            </button>
            <button
              type="button"
              className={`btn ${tab === 'scopes' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => setTab('scopes')}
            >
              🌐 Scopes &amp; Folders ({receivedScopes.length + receivedFolders.length})
            </button>
            {canShare && (
              <>
                <button
                  type="button"
                  className={`btn ${tab === 'granted' ? 'btn-primary' : 'btn-ghost'}`}
                  onClick={() => setTab('granted')}
                >
                  📤 {canShareOrganization ? 'Granted by Organization' : 'Granted in My Projects'} ({totalGrantedCount})
                </button>
                <button
                  type="button"
                  className={`btn ${tab === 'external' ? 'btn-primary' : 'btn-ghost'}`}
                  onClick={() => setTab('external')}
                >
                  🔥 External Burn Links ({grantedExternal.length})
                </button>
              </>
            )}
          </div>

          {tab !== 'external' && (
            <div className="card" style={{ padding: '0.75rem 1rem', marginBottom: 'var(--space-lg)', display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' }}>
              <input
                className="form-input"
                style={{ flex: '1 1 260px' }}
                placeholder="Search by credential, person email, organization, project, or folder (e.g. server-9/db)…"
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
              />
              <div style={{ minWidth: 210 }}>
                <SmoothSelect ariaLabel="Filter by scope level"
                  value={levelFilter}
                  onChange={v => setLevelFilter(v as LevelFilter)}
                  options={[
                    { value: 'ALL', label: '🌐 All Sharing Levels' },
                    { value: 'TENANT', label: '🏢 Tenant / Organization' },
                    { value: 'PROJECT', label: 'Project Level', icon: <VaultFolderIcon size="xs" /> },
                    { value: 'ENVIRONMENT', label: '🌿 Environment Level' },
                    { value: 'FOLDER', label: 'Folder Level', icon: <VaultFolderIcon size="xs" open /> },
                    { value: 'SUBFOLDER', label: 'Sub-Folder Level', icon: <VaultFolderIcon size="xs" open active /> },
                    { value: 'CREDENTIAL', label: '🔑 Single Credential' },
                  ]}
                />
              </div>
              {(searchQuery || levelFilter !== 'ALL') && (
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ fontSize: '0.76rem' }}
                  onClick={() => {
                    setSearchQuery('');
                    setLevelFilter('ALL');
                  }}
                >
                  Clear Filter
                </button>
              )}
            </div>
          )}

          {tab === 'received' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
              {loading ? (
                <div className="card" style={{ padding: 0 }}>
                  <LoadingState label="Loading shared credentials…" />
                </div>
              ) : filteredReceivedTotal === 0 ? (
                <div className="card" style={{ padding: 'var(--space-xl)', textAlign: 'center' }}>
                  <div style={{ fontSize: '2rem', marginBottom: 8 }}>🔗</div>
                  <div style={{ fontWeight: 600 }}>No matching active shares</div>
                  <p style={{ fontSize: '0.82rem', color: 'var(--outline)', marginTop: 4 }}>
                    Credentials, folders, sub-folders, projects, or tenants shared with your account appear here in one unified view.
                  </p>
                </div>
              ) : (
                <>
                  {/* Individual Credential Micro-Shares */}
                  {filteredReceived.length > 0 && (
                    <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                      <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', fontWeight: 600, fontSize: '0.9rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span>🔑 Single Credential Micro-Shares ({filteredReceived.length})</span>
                      </div>
                      {sharesViewMode === 'card' ? (
                        <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
                          {filteredReceived.map(item => {
                            const typeDef = getCredentialTypeDef(item.credential.credentialType);
                            return (
                              <div key={item.shareId} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff', fontSize: '0.84rem' }}>
                                    🔗 {item.credential.name}
                                  </span>
                                  <span className="badge badge-primary">{item.permission}</span>
                                </div>
                                <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)' }}>
                                  {typeDef.emoji} {typeDef.shortLabel} · By {item.sharedBy.email}
                                </div>
                                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--primary)', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                                  <span>🏢 {item.organization.name} ›</span>
                                  <FolderInlineLabel open>{item.project?.name || 'Default'}</FolderInlineLabel>
                                  <span>› 🌿 {item.credential.environment}</span>
                                  {item.credential.folderPath && (
                                    <>
                                      <span>›</span>
                                      <FolderInlineLabel open>{item.credential.folderPath}</FolderInlineLabel>
                                    </>
                                  )}
                                </div>
                                <div style={{ fontSize: '0.72rem', color: 'var(--tertiary)', fontWeight: 600 }}>
                                  ⏳ {formatTimeRemaining(item.expiresAt, now)}
                                </div>
                                <button type="button" className="btn btn-primary" style={{ marginTop: 'auto', padding: '0.32rem 0.65rem', fontSize: '0.76rem' }} onClick={() => handleReveal(item.shareId)}>
                                  👁️ Access Credential
                                </button>
                              </div>
                            );
                          })}
                        </div>
                      ) : (
                        <div style={{ overflowX: 'auto' }}>
                          <table className="data-table">
                            <thead>
                              <tr>
                                <th>Shared Credential</th>
                                <th>Origin Path (Org › Project › Env › Folder)</th>
                                <th>Permission</th>
                                <th>Expires</th>
                                <th>Shared By</th>
                                <th style={{ textAlign: 'right' }}>Action</th>
                              </tr>
                            </thead>
                            <tbody>
                              {filteredReceived.map(item => {
                                const typeDef = getCredentialTypeDef(item.credential.credentialType);
                                return (
                                  <tr key={item.shareId} style={{ cursor: 'default' }}>
                                    <td style={{ minWidth: 240 }}>
                                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                        <span title="Shared credential">🔗</span>
                                        <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff' }}>
                                          {item.credential.name}
                                        </span>
                                        <span className="badge" style={{ color: typeDef.color, background: 'var(--surface-container-high)', border: '1px solid var(--border-strong)' }}>
                                          {typeDef.emoji} {typeDef.shortLabel}
                                        </span>
                                      </div>
                                      {item.note && (
                                        <div style={{ fontSize: '0.73rem', color: 'var(--outline)', marginTop: 4 }}>{item.note}</div>
                                      )}
                                    </td>
                                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem', color: 'var(--primary)', minWidth: 230 }}>
                                      <div style={{ display: 'inline-flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                                        <span>🏢 {item.organization.name} ›</span>
                                        <FolderInlineLabel open>{item.project?.name || 'Default'}</FolderInlineLabel>
                                      </div>
                                      <div style={{ color: 'var(--on-surface-variant)', marginTop: 2, display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                                        <span>🌿 {item.credential.environment}</span>
                                        {item.credential.folderPath && (
                                          <>
                                            <span>›</span>
                                            <FolderInlineLabel open>{item.credential.folderPath}</FolderInlineLabel>
                                          </>
                                        )}
                                      </div>
                                    </td>
                                    <td style={{ whiteSpace: 'nowrap' }}>
                                      <span className="badge badge-primary">
                                        {item.permission === 'READ' ? '👁️ READ ONLY' : '✏️ READ & WRITE'}
                                      </span>
                                    </td>
                                    <td style={{ whiteSpace: 'nowrap' }}>
                                      <div style={{ fontSize: '0.78rem', color: 'var(--tertiary)', fontWeight: 600 }}>{formatTimeRemaining(item.expiresAt, now)}</div>
                                      <div style={{ fontSize: '0.7rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)', marginTop: 2 }}>{new Date(item.expiresAt).toLocaleString()}</div>
                                    </td>
                                    <td style={{ fontSize: '0.78rem', fontFamily: 'var(--font-mono)', whiteSpace: 'nowrap' }}>{item.sharedBy.email}</td>
                                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                                      <button type="button" className="btn btn-primary" style={{ padding: '0.36rem 0.78rem', fontSize: '0.76rem' }} onClick={() => handleReveal(item.shareId)}>
                                        👁️ Access
                                      </button>
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Folder & Sub-Folder Shares */}
                  {filteredReceivedFolders.map(fs => {
                    const isSub = fs.folderPath.includes('/');
                    return (
                      <div key={fs.folderShareId} className="card">
                        <div className="section-header" style={{ flexWrap: 'wrap', gap: 8 }}>
                          <div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                              <span className="badge" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                <VaultFolderIcon size="xs" open active={isSub} />
                                <span>{isSub ? 'SUB-FOLDER SHARE' : 'FOLDER SHARE'}</span>
                              </span>
                              <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--primary)', display: 'inline-flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                                <span>🏢 {fs.organization.name} ›</span>
                                <FolderInlineLabel open>{fs.project.name}</FolderInlineLabel>
                                <span>› 🌿 {fs.environment} ›</span>
                                <FolderInlineLabel open active={isSub}>{`${fs.folderPath}/*`}</FolderInlineLabel>
                              </span>
                            </div>
                            <div style={{ fontSize: '0.74rem', color: 'var(--outline)', marginTop: 4 }}>
                              Shared by {fs.sharedBy.email} · {formatTimeRemaining(fs.expiresAt, now)} ({new Date(fs.expiresAt).toLocaleString()})
                              {fs.note ? ` · ${fs.note}` : ''}
                            </div>
                          </div>
                          <span className="badge badge-primary">{fs.permission === 'READ' ? '👁️ READ ONLY' : '✏️ READ & WRITE'}</span>
                        </div>
                        {fs.credentials.length === 0 ? (
                          <p style={{ fontSize: '0.82rem', color: 'var(--outline)', margin: 0 }}>No credentials currently in this folder scope.</p>
                        ) : (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                            {fs.credentials.map(cred => {
                              const def = getCredentialTypeDef(cred.credentialType);
                              return (
                                <div key={cred.id} className="surface-item" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.55rem 0.78rem', gap: 8 }}>
                                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
                                    <span>{def.emoji}</span>
                                    <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{cred.name}</span>
                                    <span style={{ fontSize: '0.72rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>{cred.folderPath}</span>
                                  </div>
                                  <button type="button" className="btn btn-primary" style={{ padding: '0.26rem 0.7rem', fontSize: '0.74rem', flexShrink: 0 }} onClick={() => handleRevealFolderSecret(fs.folderShareId, cred.id)}>
                                    {fs.permission === 'WRITE' ? '👁️ / ✏️ Access' : '👁️ Access'}
                                  </button>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    );
                  })}

                  {/* Tenant / Project / Environment Scope Shares */}
                  {filteredReceivedScopes.map(ss => {
                    const meta = LEVEL_BADGE[ss.scopeLevel];
                    return (
                      <div key={ss.scopeShareId} className="card">
                        <div className="section-header" style={{ flexWrap: 'wrap', gap: 8 }}>
                          <div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                              <span className="badge" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                {meta.icon} <span>{meta.label} SHARE</span>
                              </span>
                              <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--primary)', display: 'inline-flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                                <span>🏢 {ss.organization.name}</span>
                                <span>›</span>
                                {ss.project ? <FolderInlineLabel open>{ss.project.name}</FolderInlineLabel> : <span>(All Projects)</span>}
                                {ss.environment && <span>› 🌿 {ss.environment}</span>}
                              </span>
                            </div>
                            <div style={{ fontSize: '0.74rem', color: 'var(--outline)', marginTop: 4 }}>
                              Shared by {ss.sharedBy.email} · {formatTimeRemaining(ss.expiresAt, now)} ({new Date(ss.expiresAt).toLocaleString()}) · {ss.credentials.length} credential(s)
                              {ss.note ? ` · ${ss.note}` : ''}
                            </div>
                          </div>
                          <span className="badge badge-primary">{ss.permission === 'READ' ? '👁️ READ ONLY' : '✏️ READ & WRITE'}</span>
                        </div>
                        {ss.credentials.length === 0 ? (
                          <p style={{ fontSize: '0.82rem', color: 'var(--outline)', margin: 0 }}>No credentials currently in this shared scope.</p>
                        ) : (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                            {ss.credentials.map(cred => {
                              const def = getCredentialTypeDef(cred.credentialType);
                              return (
                                <div key={cred.id} className="surface-item" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.55rem 0.78rem', gap: 8 }}>
                                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
                                    <span>{def.emoji}</span>
                                    <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{cred.name}</span>
                                    <span style={{ fontSize: '0.72rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>
                                      {cred.project?.name ? `${cred.project.name} › ` : ''}{cred.environment}{cred.folderPath ? ` › ${cred.folderPath}` : ''}
                                    </span>
                                  </div>
                                  <button type="button" className="btn btn-primary" style={{ padding: '0.26rem 0.7rem', fontSize: '0.74rem', flexShrink: 0 }} onClick={() => handleRevealScopeSecret(ss.scopeShareId, cred.id)}>
                                    {ss.permission === 'WRITE' ? '👁️ / ✏️ Access' : '👁️ Access'}
                                  </button>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </>
              )}
            </div>
          )}

          {tab === 'scopes' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
              {filteredReceivedScopes.length === 0 && filteredReceivedFolders.length === 0 ? (
                <div className="empty-state">
                  <div style={{ fontWeight: 600 }}>No active Tenant, Project, Environment, Folder, or Sub-Folder shares</div>
                  <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--outline)' }}>
                    Multi-level scope shares granted to your account will appear here.
                  </p>
                </div>
              ) : (
                <>
                  {filteredReceivedScopes.map(ss => {
                    const meta = LEVEL_BADGE[ss.scopeLevel];
                    return (
                      <div key={ss.scopeShareId} className="card">
                        <div className="section-header">
                          <div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                              <span className="badge" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                {meta.icon} <span>{meta.label}</span>
                              </span>
                              <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--primary)', display: 'inline-flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                                <span>🏢 {ss.organization.name}</span>
                                {ss.project && (
                                  <>
                                    <span>›</span>
                                    <FolderInlineLabel open>{ss.project.name}</FolderInlineLabel>
                                  </>
                                )}
                                {ss.environment && <span>› 🌿 {ss.environment}</span>}
                              </span>
                            </div>
                            <div style={{ fontSize: '0.74rem', color: 'var(--outline)', marginTop: 2 }}>
                              Shared by {ss.sharedBy.email} · {formatTimeRemaining(ss.expiresAt, now)}
                            </div>
                          </div>
                          <span className="badge badge-primary">{ss.permission}</span>
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                          {ss.credentials.map(cred => {
                            const def = getCredentialTypeDef(cred.credentialType);
                            return (
                              <div key={cred.id} className="surface-item" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.55rem 0.78rem' }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                  <span>{def.emoji}</span>
                                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{cred.name}</span>
                                  <span style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
                                    {cred.project?.name ? `${cred.project.name} › ` : ''}{cred.environment}{cred.folderPath ? ` › ${cred.folderPath}` : ''}
                                  </span>
                                </div>
                                <button type="button" className="btn btn-primary" style={{ padding: '0.26rem 0.7rem', fontSize: '0.74rem' }} onClick={() => handleRevealScopeSecret(ss.scopeShareId, cred.id)}>
                                  Access
                                </button>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })}

                  {filteredReceivedFolders.map(fs => (
                    <div key={fs.folderShareId} className="card">
                      <div className="section-header">
                        <div>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                            <span className="badge" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                              <VaultFolderIcon size="xs" open active={fs.folderPath.includes('/')} />
                              <span>{fs.folderPath.includes('/') ? 'SUB-FOLDER' : 'FOLDER'}</span>
                            </span>
                            <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--primary)' }}>
                              {fs.organization.name} › {fs.project.name} › {fs.environment} › {`${fs.folderPath}/*`}
                            </span>
                          </div>
                          <div style={{ fontSize: '0.74rem', color: 'var(--outline)', marginTop: 2 }}>
                            Shared by {fs.sharedBy.email} · {formatTimeRemaining(fs.expiresAt, now)}
                          </div>
                        </div>
                        <span className="badge badge-primary">{fs.permission}</span>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                        {fs.credentials.map(cred => {
                          const def = getCredentialTypeDef(cred.credentialType);
                          return (
                            <div key={cred.id} className="surface-item" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.55rem 0.78rem' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                <span>{def.emoji}</span>
                                <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{cred.name}</span>
                                <span style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>{cred.folderPath}</span>
                              </div>
                              <button type="button" className="btn btn-primary" style={{ padding: '0.26rem 0.7rem', fontSize: '0.74rem' }} onClick={() => handleRevealFolderSecret(fs.folderShareId, cred.id)}>
                                Access
                              </button>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  ))}
                </>
              )}
            </div>
          )}

          {tab === 'granted' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
              {/* Tenant / Project / Environment Scope Shares Granted */}
              <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', fontWeight: 600, fontSize: '0.9rem' }}>
                  🌐 Tenant, Project &amp; Environment Scope Shares ({filteredGrantedScopes.length})
                </div>
                {filteredGrantedScopes.length === 0 ? (
                  <div style={{ padding: 'var(--space-lg)', color: 'var(--outline)', fontSize: '0.84rem' }}>
                    No tenant, project, or environment scope shares granted in {sharingArea}.
                  </div>
                ) : (
                  <div style={{ overflowX: 'auto' }}>
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Level &amp; Scope</th>
                          <th>Recipient</th>
                          <th>Permission</th>
                          <th>Status / Expiry</th>
                          <th style={{ textAlign: 'right' }}>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredGrantedScopes.map(ss => {
                          const isRevoked = !!ss.revokedAt;
                          const isExpired = !isRevoked && new Date(ss.expiresAt).getTime() <= now;
                          const meta = LEVEL_BADGE[ss.scopeLevel];
                          const scopeLabel =
                            ss.scopeLevel === 'TENANT'
                              ? `${activeOrganization?.name || 'Organization'} (All Projects)`
                              : ss.scopeLevel === 'PROJECT'
                                ? `${ss.project?.name || 'Project'} (All Envs)`
                                : `${ss.project?.name || 'Project'} › ${ss.environment}`;
                          return (
                            <tr key={ss.id} style={{ cursor: 'default' }}>
                              <td>
                                <span className="badge" style={{ marginRight: 6, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                  {meta.icon} <span>{ss.scopeLevel}</span>
                                </span>
                                <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                  {ss.scopeLevel === 'PROJECT' ? (
                                    <FolderInlineLabel open>{scopeLabel}</FolderInlineLabel>
                                  ) : ss.scopeLevel === 'TENANT' ? (
                                    <span>🏢 {scopeLabel}</span>
                                  ) : (
                                    <span>🌿 {scopeLabel}</span>
                                  )}
                                </span>
                              </td>
                              <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>{ss.sharedWithUser.email}</td>
                              <td><span className="badge badge-primary">{ss.permission}</span></td>
                              <td style={{ whiteSpace: 'nowrap', fontSize: '0.76rem' }}>
                                {isRevoked ? (
                                  <span style={{ color: 'var(--error)' }}>Revoked</span>
                                ) : isExpired ? (
                                  <span style={{ color: 'var(--tertiary)' }}>Expired</span>
                                ) : (
                                  <span style={{ color: 'var(--primary)' }}>Active · {formatTimeRemaining(ss.expiresAt, now)}</span>
                                )}
                              </td>
                              <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                                {!isRevoked && !isExpired && (
                                  <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                                    <button
                                      type="button"
                                      className="vault-scope-btn"
                                      {...changeShareProps(ss)}
                                      onClick={() => openEditModal('SCOPE', scopeLabel, ss)}
                                    >
                                      ✏️ Extend
                                    </button>
                                    <button type="button" className="vault-scope-btn danger" onClick={() => handleRevokeScope(ss.id)}>
                                      Revoke
                                    </button>
                                  </div>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Single Credential Shares Granted */}
              <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', fontWeight: 600, fontSize: '0.9rem' }}>
                  🔑 Single Credential Shares ({filteredGranted.length})
                </div>
                {filteredGranted.length === 0 ? (
                  <div style={{ padding: 'var(--space-lg)', color: 'var(--outline)', fontSize: '0.84rem' }}>
                    No individual credential shares granted in {sharingArea}.
                  </div>
                ) : sharesViewMode === 'card' ? (
                  <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
                    {filteredGranted.map(s => {
                      const isRevoked = !!s.revokedAt;
                      const isExpired = !isRevoked && new Date(s.expiresAt).getTime() <= now;
                      return (
                        <div key={s.id} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                            <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff', fontSize: '0.84rem' }}>
                              🔗 {s.secret?.name}
                            </span>
                            <span className="badge badge-primary">{s.permission}</span>
                          </div>
                          <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)' }}>
                            To: <span style={{ fontFamily: 'var(--font-mono)' }}>{s.sharedWithUser.email}</span>
                          </div>
                          <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                            <FolderInlineLabel open>{s.project?.name || 'Default'}</FolderInlineLabel>
                            <span>› 🌿 {s.secret?.environment}</span>
                            {s.secret?.folderPath && (
                              <>
                                <span>›</span>
                                <FolderInlineLabel open>{s.secret.folderPath}</FolderInlineLabel>
                              </>
                            )}
                          </div>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 'auto', paddingTop: 4 }}>
                            <span style={{ fontSize: '0.74rem', color: isRevoked ? 'var(--error)' : isExpired ? 'var(--tertiary)' : 'var(--primary)' }}>
                              {isRevoked ? 'Revoked' : isExpired ? 'Expired' : `Active · ${formatTimeRemaining(s.expiresAt, now)}`}
                            </span>
                            {!isRevoked && !isExpired && (
                              <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                                <button
                                  type="button"
                                  className="vault-scope-btn"
                                  {...changeShareProps(s)}
                                  onClick={() => openEditModal('CREDENTIAL', s.secret?.name || 'Credential', s)}
                                >
                                  ✏️ Extend / Edit
                                </button>
                                <button type="button" className="vault-scope-btn danger" onClick={() => handleRevoke(s.id)}>
                                  Revoke
                                </button>
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div style={{ overflowX: 'auto' }}>
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Credential</th>
                          <th>Recipient</th>
                          <th>Permission</th>
                          <th>Status / Expiry</th>
                          <th style={{ textAlign: 'right' }}>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredGranted.map(s => {
                          const isRevoked = !!s.revokedAt;
                          const isExpired = !isRevoked && new Date(s.expiresAt).getTime() <= now;
                          return (
                            <tr key={s.id} style={{ cursor: 'default' }}>
                              <td>
                                <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>🔗 {s.secret?.name}</div>
                                <div style={{ fontSize: '0.72rem', color: 'var(--outline)', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5, marginTop: 2 }}>
                                  <FolderInlineLabel open>{s.project?.name || 'Default'}</FolderInlineLabel>
                                  <span>› 🌿 {s.secret?.environment}</span>
                                  {s.secret?.folderPath && (
                                    <>
                                      <span>›</span>
                                      <FolderInlineLabel open>{s.secret.folderPath}</FolderInlineLabel>
                                    </>
                                  )}
                                </div>
                              </td>
                              <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem', whiteSpace: 'nowrap' }}>{s.sharedWithUser.email}</td>
                              <td style={{ whiteSpace: 'nowrap' }}><span className="badge badge-primary">{s.permission}</span></td>
                              <td style={{ whiteSpace: 'nowrap' }}>
                                {isRevoked ? (
                                  <span style={{ color: 'var(--error)', fontSize: '0.78rem' }}>Revoked</span>
                                ) : isExpired ? (
                                  <span style={{ color: 'var(--tertiary)', fontSize: '0.78rem' }}>Expired</span>
                                ) : (
                                  <span style={{ color: 'var(--primary)', fontSize: '0.78rem' }}>Active · {formatTimeRemaining(s.expiresAt, now)}</span>
                                )}
                              </td>
                              <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                                {!isRevoked && !isExpired && (
                                  <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                                    <button
                                      type="button"
                                      className="vault-scope-btn"
                                      {...changeShareProps(s)}
                                      onClick={() => openEditModal('CREDENTIAL', s.secret?.name || 'Credential', s)}
                                    >
                                      ✏️ Extend
                                    </button>
                                    <button type="button" className="vault-scope-btn danger" onClick={() => handleRevoke(s.id)}>
                                      Revoke
                                    </button>
                                  </div>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Folder & Sub-Folder Shares Granted */}
              <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', fontWeight: 600, fontSize: '0.9rem' }}>
                  <FolderInlineLabel size="sm" open>Folder &amp; Sub-Folder Shares ({filteredGrantedFolders.length})</FolderInlineLabel>
                </div>
                {filteredGrantedFolders.length === 0 ? (
                  <div style={{ padding: 'var(--space-lg)', color: 'var(--outline)', fontSize: '0.84rem' }}>
                    No folder or sub-folder shares granted in {sharingArea}.
                  </div>
                ) : (
                  <div style={{ overflowX: 'auto' }}>
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Folder / Sub-Folder</th>
                          <th>Recipient</th>
                          <th>Permission</th>
                          <th>Status / Expiry</th>
                          <th style={{ textAlign: 'right' }}>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredGrantedFolders.map(fs => {
                          const isRevoked = !!fs.revokedAt;
                          const isExpired = !isRevoked && new Date(fs.expiresAt).getTime() <= now;
                          const isSub = fs.folderPath.includes('/');
                          const label = `${fs.project?.name} › ${fs.environment} › ${fs.folderPath}/*`;
                          return (
                            <tr key={fs.id} style={{ cursor: 'default' }}>
                              <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}>
                                <div style={{ display: 'inline-flex', alignItems: 'center', flexWrap: 'wrap', gap: 6 }}>
                                  <span className="badge" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                    <VaultFolderIcon size="xs" open active={isSub} />
                                    <span>{isSub ? 'SUB-FOLDER' : 'FOLDER'}</span>
                                  </span>
                                  <FolderInlineLabel open>{fs.project?.name}</FolderInlineLabel>
                                  <span>› 🌿 {fs.environment} ›</span>
                                  <FolderInlineLabel open active={isSub}>{`${fs.folderPath}/*`}</FolderInlineLabel>
                                </div>
                              </td>
                              <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>{fs.sharedWithUser.email}</td>
                              <td><span className="badge badge-primary">{fs.permission}</span></td>
                              <td style={{ whiteSpace: 'nowrap', fontSize: '0.76rem' }}>
                                {isRevoked ? 'Revoked' : isExpired ? 'Expired' : `Active · ${formatTimeRemaining(fs.expiresAt, now)}`}
                              </td>
                              <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                                {!isRevoked && !isExpired && (
                                  <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                                    <button
                                      type="button"
                                      className="vault-scope-btn"
                                      {...changeShareProps(fs)}
                                      onClick={() => openEditModal('FOLDER', label, fs)}
                                    >
                                      ✏️ Extend
                                    </button>
                                    <button type="button" className="vault-scope-btn danger" onClick={() => handleRevokeFolder(fs.id)}>
                                      Revoke
                                    </button>
                                  </div>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'external' && (
            <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
              <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', fontWeight: 600, fontSize: '0.9rem' }}>
                🔥 External Burn-After-Reading Share Links ({grantedExternal.length})
              </div>
              {grantedExternal.length === 0 ? (
                <div style={{ padding: 'var(--space-lg)', color: 'var(--outline)', fontSize: '0.84rem' }}>
                  No external burn-after-reading links generated in {sharingArea}. Create one from any secret&apos;s Share modal in Vault Explorer.
                </div>
              ) : sharesViewMode === 'card' ? (
                <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
                  {grantedExternal.map(link => {
                    const isBurned = link.viewCount >= link.maxViews;
                    const isRevoked = !!link.revokedAt;
                    const isExpired = !isRevoked && new Date(link.expiresAt).getTime() <= now;
                    return (
                      <div key={link.id} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                          <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff', fontSize: '0.84rem' }}>
                            🔥 {link.secret?.name || 'Credential'}
                          </span>
                          <span className="badge badge-primary">{link.viewCount} / {link.maxViews} views</span>
                        </div>
                        <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                          <FolderInlineLabel open>{link.project?.name || 'Default'}</FolderInlineLabel>
                          <span>› 🌿 {link.secret?.environment} · {link.pinProtected ? '🔐 PIN Protected' : 'No PIN'}</span>
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 'auto', paddingTop: 4 }}>
                          <span style={{ fontSize: '0.74rem', color: isRevoked || isBurned ? 'var(--error)' : isExpired ? 'var(--tertiary)' : 'var(--primary)' }}>
                            {isRevoked ? 'Revoked' : isBurned ? 'Burned' : isExpired ? 'Expired' : `Active · ${formatTimeRemaining(link.expiresAt, now)}`}
                          </span>
                          {!isRevoked && !isExpired && !isBurned && (
                            <button type="button" className="vault-scope-btn danger" onClick={() => void handleRevokeExternal(link.id)}>
                              Revoke
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div style={{ overflowX: 'auto' }}>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Credential</th>
                        <th>Views</th>
                        <th>PIN</th>
                        <th>Status / Expiry</th>
                        <th>Created By</th>
                        <th style={{ textAlign: 'right' }}>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {grantedExternal.map(link => {
                        const isBurned = link.viewCount >= link.maxViews;
                        const isRevoked = !!link.revokedAt;
                        const isExpired = !isRevoked && new Date(link.expiresAt).getTime() <= now;
                        return (
                          <tr key={link.id} style={{ cursor: 'default' }}>
                            <td>
                              <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>🔥 {link.secret?.name || 'Credential'}</div>
                              <div style={{ fontSize: '0.72rem', color: 'var(--outline)', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5, marginTop: 2 }}>
                                <FolderInlineLabel open>{link.project?.name || 'Default'}</FolderInlineLabel>
                                <span>› 🌿 {link.secret?.environment}</span>
                              </div>
                            </td>
                            <td><span className="badge badge-primary">{link.viewCount} / {link.maxViews}</span></td>
                            <td style={{ whiteSpace: 'nowrap', fontSize: '0.76rem' }}>{link.pinProtected ? '🔐 PIN' : 'Public'}</td>
                            <td style={{ whiteSpace: 'nowrap', fontSize: '0.76rem' }}>
                              {isRevoked ? 'Revoked' : isBurned ? 'Burned' : isExpired ? 'Expired' : `Active · ${formatTimeRemaining(link.expiresAt, now)}`}
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', whiteSpace: 'nowrap' }}>{link.createdBy?.email || '—'}</td>
                            <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                              {!isRevoked && !isExpired && !isBurned && (
                                <button type="button" className="vault-scope-btn danger" onClick={() => void handleRevokeExternal(link.id)}>
                                  Revoke
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Grant Share Modal Across All 5+ Levels */}
          {grantModalOpen && (
            <ModalOverlay onClose={() => setGrantModalOpen(false)}>
              <Modal style={{ maxWidth: 560 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
                  <h3 style={{ margin: 0 }}>🔗 Grant Micro-Level Share</h3>
                  <CloseButton onClick={() => setGrantModalOpen(false)} />
                </div>
                <form onSubmit={handleCreateUnifiedShare} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
                  <div>
                    <label htmlFor="grant-sharing-scope-level" className="form-label">Sharing Scope Level *</label>
                    <SmoothSelect id="grant-sharing-scope-level"
                      value={grantLevel}
                      onChange={v => setGrantLevel(v as GrantLevel)}
                      options={[
                        ...(mayGiveOrganization
                          ? [{ value: 'TENANT', label: '🏢 Tenant / Organization (All Projects & Secrets)' }]
                          : []),
                        ...(wholeProjects.length > 0
                          ? [
                              {
                                value: 'PROJECT',
                                label: 'Project Level (All Environments & Folders)',
                                icon: (
                                  <span className="vault-folder-icon-wrap" style={{ width: 20, height: 20, borderRadius: 5 }} aria-hidden="true">
                                    <IconFolder size={12} />
                                  </span>
                                ),
                              },
                            ]
                          : []),
                        { value: 'ENVIRONMENT', label: '🌿 Environment Level (All Folders in Env)' },
                        {
                          value: 'FOLDER',
                          label: 'Folder Level (Includes nested sub-folders)',
                          icon: (
                            <span className="vault-folder-icon-wrap" style={{ width: 20, height: 20, borderRadius: 5 }} aria-hidden="true">
                              <IconFolderOpen size={12} />
                            </span>
                          ),
                        },
                        {
                          value: 'SUBFOLDER',
                          label: 'Sub-Folder Level (Nested path & children)',
                          icon: (
                            <span className="vault-folder-icon-wrap" style={{ width: 20, height: 20, borderRadius: 5 }} aria-hidden="true">
                              <IconFolderOpen size={12} />
                            </span>
                          ),
                        },
                        { value: 'CREDENTIAL', label: '🔑 Single Credential Level (Exact secret)' },
                      ]}
                    />
                  </div>

                  {grantLevel !== 'TENANT' && (
                    <div>
                      <label htmlFor="grant-project" className="form-label">Project *</label>
                      <SmoothSelect id="grant-project"
                        value={grantProjectId}
                        onChange={setGrantProjectId}
                        options={grantProjects.map(p => ({
                          value: p.id,
                          label: p.name,
                          icon: (
                            <span className="vault-folder-icon-wrap" style={{ width: 20, height: 20, borderRadius: 5 }} aria-hidden="true">
                              {p.id === grantProjectId ? <IconFolderOpen size={12} /> : <IconFolder size={12} />}
                            </span>
                          ),
                        }))}
                      />
                    </div>
                  )}

                  {(grantLevel === 'ENVIRONMENT' || grantLevel === 'FOLDER' || grantLevel === 'SUBFOLDER' || grantLevel === 'CREDENTIAL') && (
                    <div>
                      <label htmlFor="grant-environment" className="form-label">Environment *</label>
                      <SmoothSelect id="grant-environment"
                        value={grantEnv}
                        onChange={setGrantEnv}
                        options={grantEnvs.map(env => ({ value: env, label: `🌿 ${env}` }))}
                      />
                    </div>
                  )}

                  {(grantLevel === 'FOLDER' || grantLevel === 'SUBFOLDER') && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                      <div>
                        <label htmlFor="grant-folder" className="form-label">
                          {grantLevel === 'SUBFOLDER' ? 'Sub-Folder Path (e.g. server-9/db) *' : 'Folder Path (e.g. server-9) *'}
                        </label>
                        <FolderTreePicker id="grant-folder"
                          paths={subfolderOptions}
                          value={grantFolderCustom ? '' : grantFolderPath}
                          allowRoot={false}
                          allowCustomOption
                          customSelected={grantFolderCustom}
                          customOptionLabel="Enter custom folder path…"
                          placeholder={grantLevel === 'SUBFOLDER' ? 'Select sub-folder (e.g. server-9/db)…' : 'Select folder (e.g. server-9)…'}
                          onChange={nextPath => {
                            if (nextPath === '__CUSTOM__') {
                              setGrantFolderCustom(true);
                            } else {
                              setGrantFolderCustom(false);
                              setGrantFolderPath(nextPath);
                            }
                          }}
                        />
                      </div>
                      {grantFolderCustom && (
                        <input
                          className="form-input"
                          placeholder={grantLevel === 'SUBFOLDER' ? 'server-9/db' : 'server-9'}
                          value={grantFolderPath}
                          onChange={e => setGrantFolderPath(e.target.value)}
                          required
                        />
                      )}
                    </div>
                  )}

                  {grantLevel === 'CREDENTIAL' && (
                    <div>
                      <label htmlFor="grant-credential" className="form-label">Credential *</label>
                      <SmoothSelect id="grant-credential"
                        value={grantSecretId}
                        onChange={setGrantSecretId}
                        options={
                          grantSecrets.length === 0
                            ? [{ value: '', label: 'No credentials in selected project/env' }]
                            : grantSecrets.map(s => ({
                                value: s.id,
                                label: `${getCredentialTypeDef(s.credentialType).emoji} ${s.name}${s.folderPath ? ` (${s.folderPath})` : ''}`,
                              }))
                        }
                      />
                    </div>
                  )}

                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 'var(--space-sm)' }}>
                    <div style={{ minWidth: 0 }}>
                      <label className="form-label" htmlFor="unified-grant-recipient">Recipient User *</label>
                      <RecipientSelect
                        id="unified-grant-recipient"
                        value={grantEmail}
                        onChange={setGrantEmail}
                      />
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <label htmlFor="grant-permission" className="form-label">Permission *</label>
                      <SmoothSelect id="grant-permission"
                        value={grantPerm}
                        onChange={v => setGrantPerm(v as 'READ' | 'WRITE')}
                        options={listShareLevels(mayGrantWriting)}
                      />
                    </div>
                  </div>

                  <div>
                    <label htmlFor="grant-expires-at" className="form-label">Expires At (Date &amp; Time) *</label>
                    <CalendarPicker id="grant-expires-at" mode="datetime" minNow allowClear={false} value={grantExpiry} onChange={setGrantExpiry} />
                  </div>

                  <div>
                    <label htmlFor="grant-note" className="form-label">Note (Optional)</label>
                    <input id="grant-note" className="form-input" maxLength={300} placeholder="Audit or maintenance window context" value={grantNote} onChange={e => setGrantNote(e.target.value)} />
                  </div>

                  {/* Live Effective Scope Preview */}
                  <div
                    style={{
                      padding: '0.65rem 0.85rem',
                      borderRadius: 'var(--radius-md)',
                      background: 'rgba(45, 212, 191, 0.08)',
                      border: '1px solid rgba(45, 212, 191, 0.28)',
                      fontSize: '0.77rem',
                      color: 'var(--on-surface-variant)',
                      lineHeight: 1.45,
                    }}
                  >
                    <strong style={{ color: 'var(--primary)' }}>🔎 Effective Access Preview:</strong> Grants{' '}
                    <strong style={{ color: '#fff' }}>{grantPerm === 'WRITE' ? 'READ & WRITE' : 'READ ONLY'}</strong> access to{' '}
                    <strong style={{ color: '#fff' }}>
                      {grantLevel === 'TENANT'
                        ? `${activeOrganization?.name || 'Organization'} (all projects & environments)`
                        : grantLevel === 'PROJECT'
                          ? `Project "${projects.find(p => p.id === grantProjectId)?.name || 'Selected'}" (all environments & folders)`
                          : grantLevel === 'ENVIRONMENT'
                            ? `Environment "${grantEnv}" inside "${projects.find(p => p.id === grantProjectId)?.name || 'Selected'}"`
                            : grantLevel === 'FOLDER' || grantLevel === 'SUBFOLDER'
                              ? `Folder "${grantFolderPath || '/'}" (& nested subfolders) in ${grantEnv}`
                              : `Single credential "${grantSecrets.find(s => s.id === grantSecretId)?.name || 'selected secret'}" in ${grantEnv}`}
                    </strong>{' '}
                    without permanent org/project membership, expiring automatically on{' '}
                    <span style={{ fontFamily: 'var(--font-mono)', color: '#fde68a' }}>
                      {grantExpiry ? new Date(grantExpiry).toLocaleString() : 'selected date'}
                    </span>.
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-sm)' }}>
                    <button type="button" className="btn btn-ghost" onClick={() => setGrantModalOpen(false)}>Cancel</button>
                    <button type="submit" className="btn btn-primary" disabled={creatingGrant || !grantEmail}>
                      {creatingGrant ? 'Granting…' : '🔗 Grant Share'}
                    </button>
                  </div>
                </form>
              </Modal>
            </ModalOverlay>
          )}

          {/* Extend / Edit Share Modal */}
          {editTarget && (
            <ModalOverlay onClose={() => setEditTarget(null)}>
              <Modal style={{ maxWidth: 460 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
                  <h3 style={{ margin: 0 }}>✏️ Update {editTarget.kind === 'SCOPE' ? 'Scope Share' : editTarget.kind === 'FOLDER' ? 'Folder Share' : 'Micro-Share'}</h3>
                  <CloseButton onClick={() => setEditTarget(null)} />
                </div>
                <p style={{ fontSize: '0.8rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
                  Adjust permission or extend expiry for <strong>{editTarget.title}</strong> shared with{' '}
                  <code>{editTarget.recipientEmail}</code>.
                </p>
                <form onSubmit={handleSaveShareUpdate} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
                  <div>
                    <label htmlFor="edit-share-permission" className="form-label">Permission</label>
                    <SmoothSelect id="edit-share-permission"
                      value={editSharePerm}
                      onChange={v => setEditSharePerm(v as 'READ' | 'WRITE')}
                      options={listShareLevels(editTarget.mayEdit)}
                    />
                  </div>
                  <div>
                    <label htmlFor="edit-share-new-expiry-date-time" className="form-label">New Expiry Date &amp; Time *</label>
                    <CalendarPicker id="edit-share-new-expiry-date-time"
                      mode="datetime"
                      value={editShareExpiry}
                      onChange={setEditShareExpiry}
                      minNow
                    />
                  </div>
                  <div>
                    <label htmlFor="edit-share-note" className="form-label">Note (Optional)</label>
                    <input id="edit-share-note" className="form-input" maxLength={300} value={editShareNote} onChange={e => setEditShareNote(e.target.value)} />
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-sm)' }}>
                    <button type="button" className="btn btn-ghost" onClick={() => setEditTarget(null)}>Cancel</button>
                    <button type="submit" className="btn btn-primary" disabled={savingShare}>
                      {savingShare ? 'Saving…' : 'Save Share Changes'}
                    </button>
                  </div>
                </form>
              </Modal>
            </ModalOverlay>
          )}

          {/* Reveal & Inline Write Modal */}
          {revealed && (
            <ModalOverlay onClose={() => setRevealed(null)}>
              <Modal style={{ maxWidth: 580 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
                  <div>
                    <h3 style={{ margin: 0, marginBottom: 4 }}>
                      🔗 {getCredentialTypeDef(revealed.credentialType).emoji} {revealed.name}
                    </h3>
                    <div style={{ fontSize: '0.75rem', color: 'var(--outline)' }}>
                      Permission: <strong>{revealed.permission}</strong> · Expires: {new Date(revealed.expiresAt).toLocaleString()}
                    </div>
                  </div>
                  <CloseButton onClick={() => setRevealed(null)} />
                </div>

                {secondsLeft > 0 && (
                  <div className="badge badge-warning" style={{ marginBottom: '0.75rem' }}>
                    ⏱️ Clipboard auto-clear in {secondsLeft}s
                  </div>
                )}

                {revealedFields ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: '55vh', overflowY: 'auto' }}>
                    {revealedFields.map(({ key, label, text }) => (
                      <div key={key} style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', padding: '0.55rem 0.75rem' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                          <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>{label}</span>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '1px 8px', fontSize: '0.7rem' }}
                            onClick={() => copySecret(text, label)}
                          >
                            Copy
                          </button>
                        </div>
                        {revealed.permission === 'WRITE' ? (
                          <textarea
                            className="form-input"
                            aria-label={label}
                            rows={Math.min(8, text.split('\n').length)}
                            style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', resize: 'vertical' }}
                            value={editTexts[key] ?? ''}
                            onChange={e => setEditTexts(prev => ({ ...prev, [key]: e.target.value }))}
                          />
                        ) : (
                          <pre style={{ marginTop: 4, fontSize: '0.8rem', fontFamily: 'var(--font-mono)', color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                            {text}
                          </pre>
                        )}
                      </div>
                    ))}
                  </div>
                ) : (
                  <div style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', padding: '0.75rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                      <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>DECRYPTED VALUE</span>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ padding: '1px 8px', fontSize: '0.7rem' }}
                        onClick={() => copySecret(revealed.value, revealed.name)}
                      >
                        Copy
                      </button>
                    </div>
                    <pre style={{ fontSize: '0.84rem', fontFamily: 'var(--font-mono)', color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                      {revealed.value}
                    </pre>
                  </div>
                )}

                {revealed.permission === 'WRITE' && (
                  <div style={{ marginTop: 'var(--space-md)', borderTop: '1px solid var(--border-subtle)', paddingTop: 'var(--space-md)' }}>
                    {!revealed.payload ? (
                      <>
                        <label htmlFor="received-value" className="form-label">Update Shared Value (WRITE permission)</label>
                        <div style={{ display: 'flex', gap: '0.5rem' }}>
                          <textarea id="received-value"
                            className="form-input"
                            aria-label="New value"
                            rows={Math.min(8, revealed.value.split('\n').length)}
                            style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', resize: 'vertical' }}
                            value={editTexts.value ?? ''}
                            onChange={e => setEditTexts({ value: e.target.value })}
                          />
                          <button type="button" className="btn btn-primary" onClick={handleUpdateShared} disabled={updating}>
                            {updating ? 'Saving…' : 'Update'}
                          </button>
                        </div>
                      </>
                    ) : (
                      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                        <button type="button" className="btn btn-primary" onClick={handleUpdateShared} disabled={updating}>
                          {updating ? 'Saving…' : 'Save Structured Changes'}
                        </button>
                      </div>
                    )}
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 'var(--space-md)' }}>
                  <button type="button" className="btn btn-ghost" onClick={() => setRevealed(null)}>
                    Close
                  </button>
                </div>
              </Modal>
            </ModalOverlay>
          )}
        </>
      )}
    </>
  );
}
