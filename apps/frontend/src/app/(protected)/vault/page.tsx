'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CalendarPicker from '@/components/CalendarPicker';
import CloseButton from '@/components/CloseButton';
import Modal, { ModalOverlay } from '@/components/Modal';
import ConfirmActionModal from '@/components/ConfirmActionModal';
import FolderBestPracticesModal from '@/components/FolderBestPracticesModal';
import FolderTreePicker from '@/components/FolderTreePicker';
import PasswordInput from '@/components/PasswordInput';
import { VaultPageDashboard } from '@/components/dashboards/VaultOrgDashboards';
import {
  FolderInlineLabel,
  IconChevronDown,
  IconChevronRight,
  IconDownload,
  IconFolder,
  IconFolderOpen,
  IconLock,
  VaultFolderIcon,
} from '@/components/kv-icons';
import { PageModeTabs, usePageModeTab, useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import RecipientSelect from '@/components/RecipientSelect';
import SmoothSelect from '@/components/SmoothSelect';
import ExportCredentialsModal, { type ExportChoice } from '@/components/transfer/ExportCredentialsModal';
import ImportCredentialsModal, { type ImportPlace } from '@/components/transfer/ImportCredentialsModal';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { buildConnectionCommand } from '@/lib/connection-command';
import { fromFormTexts, listFields, OWN_VALUE, OWN_VALUE_LABEL, toFormTexts, type CredentialContent } from '@/lib/credential-fields';
import { CREDENTIAL_TYPE_CATALOG, getCredentialTypeDef, type CredentialFieldDef } from '@/lib/credential-types';
import { countOf } from '@/lib/transfer-file';
import { useLatestRequest } from '@/lib/use-latest-request';
import { useNow } from '@/lib/use-now';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import { listShareLevels, mayGiveShares } from '@/lib/share-rights';
import { useSecretClipboard } from '@/lib/use-secret-clipboard';
import * as api from '@/lib/api';
import { Suspense, useCallback, useEffect, useEffectEvent, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';

function IconEye({ size = 13 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7Z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

function IconPencil({ size = 13 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 20h9" />
      <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
    </svg>
  );
}

function IconTrash({ size = 13 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M3 6h18" />
      <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6" />
      <path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
    </svg>
  );
}

function IconFolderPlus({ size = 13 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 10v6" />
      <path d="M9 13h6" />
      <path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z" />
    </svg>
  );
}

function IconSearch({ size = 15 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="11" cy="11" r="8" />
      <path d="m21 21-4.3-4.3" />
    </svg>
  );
}

function IconShare({ size = 13 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
      <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
    </svg>
  );
}

const ENV_ICON_PRESETS = ['🛠️', '🧪', '🚀', '🛡️', '🌐', '☁️', '⚡', '🔥', '💻', '📦', '🔒', '🌿'];

function getEnvIcon(slug: string, explicit?: string | null): string {
  if (explicit && explicit.trim()) return explicit.trim();
  const s = slug.trim().toLowerCase();
  if (s === 'development' || s === 'dev') return '🛠️';
  if (s === 'quality' || s === 'qa') return '🧪';
  if (s === 'staging' || s === 'preview') return '🚀';
  if (s === 'production' || s === 'prod') return '🛡️';
  if (s === 'sandbox' || s === 'local') return '💻';
  return '🌿';
}

interface FolderTreeNode {
  name: string;
  path: string;
  meta: api.VaultFolderItem | null;
  directSecrets: number;
  totalSecrets: number;
  children: FolderTreeNode[];
}

function buildFolderTree(
  paths: string[],
  folderDetails: api.VaultFolderItem[],
  credentials: api.SecretMeta[],
): FolderTreeNode[] {
  const metaMap = new Map(folderDetails.map(f => [f.path, f]));
  const credCountMap = new Map<string, number>();
  for (const c of credentials) {
    if (c.folderPath) {
      credCountMap.set(c.folderPath, (credCountMap.get(c.folderPath) || 0) + 1);
    }
  }

  const nodeMap = new Map<string, FolderTreeNode>();
  const ensureNode = (fullPath: string): FolderTreeNode => {
    const existing = nodeMap.get(fullPath);
    if (existing) return existing;
    const parts = fullPath.split('/');
    const name = parts[parts.length - 1];
    const meta = metaMap.get(fullPath) || null;
    const direct = meta?.secretCount ?? credCountMap.get(fullPath) ?? 0;
    const node: FolderTreeNode = {
      name,
      path: fullPath,
      meta,
      directSecrets: direct,
      totalSecrets: direct,
      children: [],
    };
    nodeMap.set(fullPath, node);
    if (parts.length > 1) {
      const parentPath = parts.slice(0, -1).join('/');
      const parent = ensureNode(parentPath);
      if (!parent.children.some(ch => ch.path === fullPath)) {
        parent.children.push(node);
      }
    }
    return node;
  };

  for (const p of paths) {
    if (p.trim()) ensureNode(p.trim());
  }

  const finalize = (node: FolderTreeNode): number => {
    node.children.sort((a, b) => a.name.localeCompare(b.name));
    let sum = node.directSecrets;
    for (const child of node.children) {
      sum += finalize(child);
    }
    node.totalSecrets = node.meta?.totalSecretCount ?? sum;
    return sum;
  };

  const roots = Array.from(nodeMap.values())
    .filter(n => !n.path.includes('/'))
    .sort((a, b) => a.name.localeCompare(b.name));
  for (const root of roots) finalize(root);
  return roots;
}

function toLocalDateTimeInput(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function generateStrongSecret(length = 28): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_';
  const arr = new Uint32Array(length);
  window.crypto.getRandomValues(arr);
  return Array.from(arr, n => chars[n % chars.length]).join('');
}

function formatAgeLabel(iso: string, now: number): { label: string; stale: boolean } {
  const days = Math.floor((now - new Date(iso).getTime()) / (1000 * 60 * 60 * 24));
  if (days <= 0) return { label: 'Today', stale: false };
  if (days < 90) return { label: `${days}d ago`, stale: false };
  return { label: `⚠️ ${days}d (rotate)`, stale: true };
}

function getRotationBadge(
  updatedAt: string,
  metadata: Record<string, unknown> | null | undefined,
  now: number,
): { text: string; overdue: boolean } | null {
  const rawDays = Number(metadata?.rotationDays);
  if (!Number.isFinite(rawDays) || rawDays <= 0) return null;
  const ageDays = Math.floor((now - new Date(updatedAt).getTime()) / (1000 * 60 * 60 * 24));
  const remaining = Math.ceil(rawDays - ageDays);
  if (remaining <= 0) {
    return { text: `⚠️ Rotation Overdue (${Math.abs(remaining)}d)`, overdue: true };
  }
  if (remaining <= 14) {
    return { text: `🔄 Rotate in ${remaining}d`, overdue: false };
  }
  return null;
}

export default function VaultExplorerPage() {
  // useSearchParams needs a Suspense boundary
  return (
    <Suspense fallback={null}>
      <VaultExplorer />
    </Suspense>
  );
}

function VaultExplorer() {
  const {
    accessToken,
    hasPermission,
    organizations,
    activeOrganization,
    projects,
    activeProject,
    switchOrganization,
    selectProject,
    refreshOrganizations,
  } = useAuth();
  const { addToast } = useToast();
  const now = useNow();
  const activeProjectId = activeProject?.id;
  const hasActiveProject = Boolean(accessToken && activeProjectId);

  const canRevealCreds = activeProject?.canReveal;
  const canManageCreds = activeProject?.canEdit;
  // The form shows what is stored
  const canEditCreds = canManageCreds && canRevealCreds;
  const canRotateCreds = activeProject?.canRotate;
  const canDeleteCreds = activeProject?.canDelete;
  const canShareCreds = activeProject?.canShare;
  const canGiveShares = mayGiveShares(activeProject);
  const canExportCreds = activeProject?.canExport;
  const canManageEnvs = activeProject?.canManageEnvironments;
  const canAddEnvs = canManageEnvs && !activeProject?.allowedEnvironments?.length;
  const canDeleteEnvs = activeProject?.canDeleteEnvironments;
  const canManageFolders = activeProject?.canManageFolders;
  const canDeleteFolders = canManageFolders || canDeleteEnvs;

  // Deep link from an approved JIT request: /vault?orgId=…&projectId=…&jitRequestId=…
  const searchParams = useSearchParams();
  const deepLinkHandled = useRef(false);
  const [jitNoticeId, setJitNoticeId] = useState<string | null>(() => searchParams.get('jitRequestId') || null);
  const [vaultConfirm, setVaultConfirm] = useState<
    | { kind: 'soft-delete'; item: api.SecretMeta }
    | { kind: 'bulk-delete'; count: number; secretIds: string[] }
    | null
  >(null);
  const [vaultConfirmBusy, setVaultConfirmBusy] = useState(false);

  const [summary, setSummary] = useState<api.VaultSummary | null>(null);

  useEffect(() => {
    if (deepLinkHandled.current || organizations.length === 0) return;
    deepLinkHandled.current = true;
    const orgId = searchParams.get('orgId');
    const projectId = searchParams.get('projectId');

    if (orgId && orgId !== activeOrganization?.id && organizations.some(o => o.id === orgId)) {
      void switchOrganization(orgId, projectId || null);
      return;
    }
    if (projectId && projectId !== activeProject?.id) {
      if (projects.some(p => p.id === projectId)) {
        selectProject(projectId);
      } else {
        void refreshOrganizations().then(() => selectProject(projectId));
      }
    }
  }, [searchParams, organizations, activeOrganization?.id, projects, activeProject?.id, switchOrganization, selectProject, refreshOrganizations]);
  const [envDetails, setEnvDetails] = useState<api.VaultEnvironmentItem[]>([]);
  const [folderDetails, setFolderDetails] = useState<api.VaultFolderItem[]>([]);
  // Somebody can be limited to some environments. The server refuses all others, and records the attempt.
  const pickOwnEnv = (env: string) => {
    const own = activeProject?.environmentDefaults ?? [];
    return own.length === 0 || own.includes(env) ? env : own[0];
  };
  const [activeEnv, setActiveEnv] = useState(() => pickOwnEnv('development'));
  useResetOnChange(activeProjectId, () => setActiveEnv(pickOwnEnv));
  const [customEnvInput, setCustomEnvInput] = useState('');
  const [activeFolder, setActiveFolder] = useState<string>('__ALL__');
  const [typeFilter, setTypeFilter] = useState<string>('__ALL__');
  const [searchQuery, setSearchQuery] = useState('');
  const [credentials, setCredentials] = useState<api.SecretMeta[]>([]);
  const [loading, setLoading] = useState(hasActiveProject);

  // View Modes: List | Compare Envs Diff | Envs & Folders Manager
  const [viewMode, setViewMode] = useState<'list' | 'diff' | 'manage'>('list');
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [credViewMode, setCredViewMode] = useViewMode('infravault_view_vault_creds', 'row');
  const [diffMatrix, setDiffMatrix] = useState<api.DiffMatrixResponse | null>(null);
  const [loadingDiff, setLoadingDiff] = useState(false);
  const [vaultReadOnlyMode, setVaultReadOnlyMode] = useState(false);
  const [allowExternalShareLinks, setAllowExternalShareLinks] = useState(true);
  const [requireExternalSharePin, setRequireExternalSharePin] = useState(false);
  const [maxExternalShareViews, setMaxExternalShareViews] = useState(10);
  const [vaultPage, setVaultPage] = useState(1);
  const [vaultPageSize, setVaultPageSize] = useState(25);

  // Environment Manager Modals (View / Edit-Rename / Delete)
  const [viewEnvModal, setViewEnvModal] = useState<api.VaultEnvironmentItem | null>(null);
  const [editEnvModal, setEditEnvModal] = useState<api.VaultEnvironmentItem | null>(null);
  const [deleteEnvTarget, setDeleteEnvTarget] = useState<api.VaultEnvironmentItem | null>(null);
  const [deleteEnvUnlock, setDeleteEnvUnlock] = useState(false);
  const [deletingEnv, setDeletingEnv] = useState(false);
  const [envFormName, setEnvFormName] = useState('');
  const [envFormDesc, setEnvFormDesc] = useState('');
  const [envFormIcon, setEnvFormIcon] = useState('🌿');
  const [envFormColor, setEnvFormColor] = useState('#2dd4bf');
  const [envFormProtected, setEnvFormProtected] = useState(false);
  const [envFormRegion, setEnvFormRegion] = useState('');
  const [envFormCluster, setEnvFormCluster] = useState('');
  const [envFormUrl, setEnvFormUrl] = useState('');
  const [envFormOwner, setEnvFormOwner] = useState('');
  const [savingEnv, setSavingEnv] = useState(false);

  // Folder Manager Modals (View / Create / Edit-Rename-Move / Delete)
  const [expandedFolders, setExpandedFolders] = useState<Record<string, boolean>>({});
  const [treeCollapsed, setTreeCollapsed] = useState(false);
  const [viewFolderModal, setViewFolderModal] = useState<api.VaultFolderItem | null>(null);
  const [bestPracticesOpen, setBestPracticesOpen] = useState(false);
  const [folderModalMode, setFolderModalMode] = useState<'closed' | 'create' | 'edit'>('closed');
  const [editingFolder, setEditingFolder] = useState<api.VaultFolderItem | null>(null);
  const [folderFormParent, setFolderFormParent] = useState('');
  const [folderFormName, setFolderFormName] = useState('');
  const [folderFormDesc, setFolderFormDesc] = useState('');
  const [folderFormHost, setFolderFormHost] = useState('');
  const [folderFormService, setFolderFormService] = useState('');
  const [folderFormOwner, setFolderFormOwner] = useState('');
  const [folderFormNotes, setFolderFormNotes] = useState('');
  const [savingFolder, setSavingFolder] = useState(false);
  const [deleteFolderTarget, setDeleteFolderTarget] = useState<api.VaultFolderItem | null>(null);
  const [chosenDeleteFolderMode, setDeleteFolderMode] = useState<'unlink' | 'purge'>('unlink');
  const deleteFolderMode = !canManageFolders ? 'purge' : !canDeleteEnvs ? 'unlink' : chosenDeleteFolderMode;

  // Create / Edit Modal
  const [editorMode, setEditorMode] = useState<'closed' | 'create' | 'edit'>('closed');
  const [editingSecret, setEditingSecret] = useState<api.SecretMeta | null>(null);
  const [formTypeCategory, setFormTypeCategory] = useState<string>('ALL');
  const [formType, setFormType] = useState('ENV_VAR');
  const [formEnv, setFormEnv] = useState('development');
  const [formTopFolder, setFormTopFolder] = useState('');
  const [formSubFolder, setFormSubFolder] = useState('');
  const [modalFolders, setModalFolders] = useState<api.VaultFolderItem[]>([]);
  const [loadingModalFolders, setLoadingModalFolders] = useState(false);
  const [formName, setFormName] = useState('');
  const [formFolder, setFormFolder] = useState('');
  const [formDescription, setFormDescription] = useState('');
  const [formVersionNote, setFormVersionNote] = useState('');
  const [formFields, setFormFields] = useState<Record<string, string>>({});
  const [editingContent, setEditingContent] = useState<(CredentialContent & { credentialType: string }) | null>(null);
  const [maskedInputs, setMaskedInputs] = useState<Record<string, boolean>>({});
  const [envPairs, setEnvPairs] = useState<Array<{ key: string; value: string }>>([{ key: '', value: '' }]);
  const [generatingSsh, setGeneratingSsh] = useState(false);
  const [saving, setSaving] = useState(false);

  // Reveal Modal + 30s clipboard auto-clear
  const [revealed, setRevealed] = useState<{
    id: string;
    name: string;
    credentialType: string;
    folderPath: string;
    environment: string;
    version: number;
    value: string;
    payload: Record<string, unknown> | null;
  } | null>(null);
  const [resolveRefs, setResolveRefs] = useState(false);
  const { copySecret, secondsLeft } = useSecretClipboard();

  // Version History & Activation Modal
  const [historyTarget, setHistoryTarget] = useState<api.SecretMeta | null>(null);
  const [versions, setVersions] = useState<api.SecretVersionItem[]>([]);
  const [rollingBack, setRollingBack] = useState<number | null>(null);
  const [inspectedVersion, setInspectedVersion] = useState<{
    version: number;
    value: string;
    payload: Record<string, unknown> | null;
  } | null>(null);
  const [inspectingVersion, setInspectingVersion] = useState<number | null>(null);

  // Micro-Share Modal (User Share + External Burn Link)
  const [shareTarget, setShareTarget] = useState<api.SecretMeta | null>(null);
  const [shareTab, setShareTab] = useState<'user' | 'external'>('user');
  const [existingShares, setExistingShares] = useState<api.CredentialShareItem[]>([]);
  /** Shares of its folder, environment, project or organization, which include the credential as well */
  const [widerShareCount, setWiderShareCount] = useState(0);
  const [shareEmail, setShareEmail] = useState('');
  const [sharePermission, setSharePermission] = useState<'READ' | 'WRITE'>('READ');
  const [shareExpiry, setShareExpiry] = useState(() =>
    toLocalDateTimeInput(new Date(Date.now() + 24 * 60 * 60 * 1000)),
  );
  const [shareNote, setShareNote] = useState('');
  const [sharing, setSharing] = useState(false);

  // External Burn-After-Reading Link state
  const [externalLinks, setExternalLinks] = useState<api.ExternalShareLinkItem[]>([]);
  const [extMaxViews, setExtMaxViews] = useState(1);
  const [extPin, setExtPin] = useState('');
  const [extNote, setExtNote] = useState('');
  const [extExpiry, setExtExpiry] = useState(() =>
    toLocalDateTimeInput(new Date(Date.now() + 24 * 60 * 60 * 1000)),
  );
  const [createdExtUrl, setCreatedExtUrl] = useState('');

  // Folder Share Modal
  const [folderShareOpen, setFolderShareOpen] = useState(false);
  const [folderShareEmail, setFolderShareEmail] = useState('');
  const [folderSharePerm, setFolderSharePerm] = useState<'READ' | 'WRITE'>('READ');
  const [folderShareExpiry, setFolderShareExpiry] = useState(() =>
    toLocalDateTimeInput(new Date(Date.now() + 24 * 60 * 60 * 1000)),
  );
  const [folderShareNote, setFolderShareNote] = useState('');
  const [sharingFolder, setSharingFolder] = useState(false);

  // Inline .env import inside the Credential Env section
  const [showInlineEnvImport, setShowInlineEnvImport] = useState(false);
  const [importText, setImportText] = useState('');

  // Import and export of credentials as files
  const [importStart, setImportStart] = useState<ImportPlace | null>(null);
  const [exportRequest, setExportRequest] = useState<{
    choices: ExportChoice[];
    initialChoice: string;
    initialFormat?: api.TransferFormat;
  } | null>(null);

  // Bulk multi-select state
  const [selectedSecretIds, setSelectedSecretIds] = useState<string[]>([]);
  const [bulkMoveOpen, setBulkMoveOpen] = useState(false);
  const [bulkMoveTarget, setBulkMoveTarget] = useState('');
  const [bulkMoveCustom, setBulkMoveCustom] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);

  // ─── Loading: environments and summary per project, folders and credentials per environment ───

  const startStructureRequest = useLatestRequest();
  const startFoldersRequest = useLatestRequest();
  const startCredentialsRequest = useLatestRequest();

  async function refreshStructure(env: string = activeEnv) {
    const isLatest = startStructureRequest();
    if (!accessToken || !activeProjectId) return;
    await Promise.all([
      api.getVaultSummary(accessToken, activeProjectId),
      api.listVaultEnvironments(accessToken, activeProjectId),
    ])
      .then(([sum, envsRes]) => {
        if (!isLatest()) return;
        setSummary(sum);
        setEnvDetails(envsRes.data || []);
        const validSlugs = (envsRes.data || []).map(e => e.slug);
        if (validSlugs.length > 0 && !validSlugs.includes(env)) {
          setActiveEnv(validSlugs[0]);
        }
      })
      .catch(() => {
        if (isLatest()) setSummary(null);
      });
  }

  const refreshFolders = useCallback(async (env: string = activeEnv) => {
    const isLatest = startFoldersRequest();
    if (!accessToken || !activeProjectId) return;
    await api
      .listVaultFolders(accessToken, activeProjectId, env)
      .then(res => {
        if (isLatest()) setFolderDetails(res.data || []);
      })
      .catch(() => {
        if (isLatest()) setFolderDetails([]);
      });
  }, [accessToken, activeProjectId, activeEnv, startFoldersRequest]);

  // An action that also switches the environment names it: `activeEnv` still has the old one until the next render.
  const fetchCredentials = useCallback(async (env: string = activeEnv) => {
    const isLatest = startCredentialsRequest();
    if (!accessToken || !activeProjectId) return;
    await Promise.all([api.listVaultCredentials(accessToken, activeProjectId, env), refreshFolders(env)])
      .then(([res]) => {
        if (isLatest()) setCredentials(res.data || []);
      })
      .catch((err: unknown) => {
        if (!isLatest()) return;
        setCredentials([]);
        addToast((err as Error).message, 'error');
      })
      .finally(() => {
        if (isLatest()) setLoading(false);
      });
  }, [accessToken, activeProjectId, activeEnv, refreshFolders, addToast, startCredentialsRequest]);

  async function loadCredentials(env: string = activeEnv) {
    if (!hasActiveProject) return;
    setLoading(true);
    await fetchCredentials(env);
  }

  useResetOnChange(hasActiveProject, () => {
    setSummary(null);
    setEnvDetails([]);
    setFolderDetails([]);
    setCredentials([]);
  });
  useResetOnChange(JSON.stringify([accessToken, activeProjectId, activeEnv]), () => setLoading(hasActiveProject));

  // Reads the active environment, but must not run again when only that changes
  const onProjectChange = useEffectEvent(() => refreshStructure());
  useEffect(() => {
    void onProjectChange();
  }, [accessToken, activeProjectId]);

  useEffect(() => {
    void fetchCredentials();
  }, [fetchCredentials]);

  function toggleSelectSecret(id: string) {
    setSelectedSecretIds(prev => (prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]));
  }

  async function handleBulkMove(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeProject?.id || selectedSecretIds.length === 0) return;
    setBulkBusy(true);
    try {
      const res = await api.bulkMoveVaultCredentials(accessToken, activeProject.id, selectedSecretIds, bulkMoveTarget.trim());
      addToast(`Moved ${res.movedCount} credential(s)${res.skipped.length ? ` (${res.skipped.length} skipped due to name collision)` : ''}`);
      setBulkMoveOpen(false);
      setSelectedSecretIds([]);
      await Promise.all([refreshStructure(), refreshFolders(), loadCredentials()]);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setBulkBusy(false);
    }
  }

  function handleBulkDelete() {
    if (!accessToken || !activeProject?.id || selectedSecretIds.length === 0) return;
    setVaultConfirm({ kind: 'bulk-delete', count: selectedSecretIds.length, secretIds: [...selectedSecretIds] });
  }

  useEffect(() => {
    if (!accessToken) return;
    api
      .getPublicSystemSettings(accessToken)
      .then(pub => {
        if (pub.vaultReadOnlyMode) {
          setVaultReadOnlyMode(true);
        }
        if (pub.allowExternalShareLinks === false) {
          setAllowExternalShareLinks(false);
        }
        if (pub.requireExternalSharePin) {
          setRequireExternalSharePin(true);
        }
        if (typeof pub.maxExternalShareViews === 'number' && pub.maxExternalShareViews > 0) {
          setMaxExternalShareViews(pub.maxExternalShareViews);
        }
      })
      .catch(() => {});
  }, [accessToken]);

  const environments = useMemo(() => {
    if (envDetails.length > 0) return envDetails.map(e => e.slug);
    return summary?.environments || activeProject?.environmentDefaults || [];
  }, [envDetails, summary?.environments, activeProject?.environmentDefaults]);

  async function loadDiffMatrix() {
    if (!accessToken || !activeProject?.id) return;
    setLoadingDiff(true);
    try {
      const diff = await api.getVaultDiffMatrix(accessToken, activeProject.id, environments);
      setDiffMatrix(diff);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setLoadingDiff(false);
    }
  }

  const foldersInEnv = useMemo(() => {
    const set = new Set<string>(folderDetails.map(f => f.path));
    for (const c of credentials) {
      if (c.folderPath) set.add(c.folderPath);
    }
    return Array.from(set).sort();
  }, [folderDetails, credentials]);

  const folderTree = useMemo(
    () => buildFolderTree(foldersInEnv, folderDetails, credentials),
    [foldersInEnv, folderDetails, credentials],
  );

  function isFolderExpanded(path: string): boolean {
    return expandedFolders[path] !== false;
  }

  function toggleFolderExpanded(path: string) {
    setExpandedFolders(prev => ({
      ...prev,
      [path]: prev[path] === false ? true : false,
    }));
  }

  const normalizedFolderName = folderFormName
    .trim()
    .replace(/\\/g, '/')
    .split('/')
    .map(s => s.trim())
    .filter(Boolean)
    .join('/');

  const computedFolderPath = folderFormParent
    ? normalizedFolderName
      ? `${folderFormParent}/${normalizedFolderName}`
      : folderFormParent
    : normalizedFolderName;

  const immediateSubfoldersInActive = useMemo(() => {
    if (activeFolder === '__ALL__') return [];
    const prefix = `${activeFolder}/`;
    return foldersInEnv.filter(
      p => p.startsWith(prefix) && !p.slice(prefix.length).includes('/'),
    );
  }, [activeFolder, foldersInEnv]);

  // ─── Environment Manager Handlers ────────────────────────────────────────

  async function handleCreateEnvironmentQuick() {
    const label = customEnvInput.trim();
    if (!label || !/[a-z0-9]/i.test(label) || !accessToken || !activeProject?.id) return;
    try {
      const res = await api.createVaultEnvironment(accessToken, activeProject.id, { name: label });
      setCustomEnvInput('');
      await refreshStructure();
      await refreshOrganizations();
      setActiveEnv(res.environment.slug);
      setActiveFolder('__ALL__');
      addToast(`Environment "${res.environment.name}" created`);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleViewEnvironment(slug: string) {
    if (!accessToken || !activeProject?.id) return;
    try {
      const res = await api.getVaultEnvironmentDetails(accessToken, activeProject.id, slug);
      setViewEnvModal(res.environment);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  function openEditEnvironment(env: api.VaultEnvironmentItem) {
    setEditEnvModal(env);
    setEnvFormName(env.name);
    setEnvFormDesc(env.description || '');
    setEnvFormIcon(getEnvIcon(env.slug, env.icon));
    setEnvFormColor(env.color || '#2dd4bf');
    setEnvFormProtected(Boolean(env.isProtected));
    setEnvFormRegion(env.metadata?.region || '');
    setEnvFormCluster(env.metadata?.cluster || '');
    setEnvFormUrl(env.metadata?.deploymentUrl || '');
    setEnvFormOwner(env.metadata?.ownerTeam || '');
  }

  async function resolveEnvItem(slug: string): Promise<api.VaultEnvironmentItem | null> {
    const existing = envDetails.find(e => e.slug === slug);
    if (existing) return existing;
    if (!accessToken || !activeProject?.id) return null;
    try {
      const res = await api.getVaultEnvironmentDetails(accessToken, activeProject.id, slug);
      return res.environment;
    } catch {
      return {
        id: slug,
        name: slug,
        slug,
        description: null,
        color: '#2dd4bf',
        isProtected: slug === 'production' || slug === 'prod',
        metadata: null,
        sortOrder: 0,
        secretCount: summary?.envCounts?.[slug] ?? 0,
        folderCount: 0,
      };
    }
  }

  async function openEditEnvironmentBySlug(slug: string) {
    const env = await resolveEnvItem(slug);
    if (env) openEditEnvironment(env);
  }

  function openDeleteEnvironment(env: api.VaultEnvironmentItem) {
    setDeleteEnvTarget(env);
    setDeleteEnvUnlock(false);
  }

  async function openDeleteEnvironmentBySlug(slug: string) {
    const env = await resolveEnvItem(slug);
    if (env) openDeleteEnvironment(env);
  }

  async function handleSaveEnvironment(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeProject?.id || !editEnvModal || !envFormName.trim()) return;
    setSavingEnv(true);
    try {
      const res = await api.updateVaultEnvironment(accessToken, activeProject.id, editEnvModal.slug, {
        name: envFormName.trim(),
        description: envFormDesc.trim() || null,
        icon: envFormIcon.trim() || getEnvIcon(editEnvModal.slug),
        color: envFormColor,
        isProtected: envFormProtected,
        metadata: {
          region: envFormRegion.trim() || undefined,
          cluster: envFormCluster.trim() || undefined,
          deploymentUrl: envFormUrl.trim() || undefined,
          ownerTeam: envFormOwner.trim() || undefined,
        },
      });
      const nextEnv = activeEnv === editEnvModal.slug ? res.environment.slug : activeEnv;
      setActiveEnv(nextEnv);
      setEditEnvModal(null);
      await refreshStructure(nextEnv);
      await refreshOrganizations();
      await loadCredentials(nextEnv);
      addToast('Environment updated');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingEnv(false);
    }
  }

  async function handleConfirmDeleteEnvironment() {
    if (!accessToken || !activeProject?.id || !deleteEnvTarget) return;
    if (deleteEnvTarget.isProtected && !deleteEnvUnlock) {
      addToast(`Confirm protection override before deleting "${deleteEnvTarget.slug}"`, 'error');
      return;
    }
    setDeletingEnv(true);
    try {
      await api.deleteVaultEnvironment(
        accessToken,
        activeProject.id,
        deleteEnvTarget.slug,
        Boolean(deleteEnvTarget.isProtected && deleteEnvUnlock),
      );
      addToast(`Deleted environment "${deleteEnvTarget.slug}" (moved to Recycle Bin)`);
      window.dispatchEvent(new Event('infravault:recycle-bin-updated'));
      const next = envDetails.find(e => e.slug !== deleteEnvTarget.slug);
      if (activeEnv === deleteEnvTarget.slug && next) {
        setActiveEnv(next.slug);
      }
      setDeleteEnvTarget(null);
      setDeleteEnvUnlock(false);
      await refreshStructure();
      await refreshOrganizations();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setDeletingEnv(false);
    }
  }

  // ─── Folder Manager Handlers ─────────────────────────────────────────────

  function openCreateFolderModal(parentPath = '', suggestedName = '', suggestedService = '') {
    setFolderModalMode('create');
    setEditingFolder(null);
    setFolderFormParent(parentPath);
    setFolderFormName(suggestedName);
    setFolderFormDesc('');
    setFolderFormHost('');
    setFolderFormService(suggestedService);
    setFolderFormOwner('');
    setFolderFormNotes('');
  }

  async function handleViewFolder(path: string) {
    if (!accessToken || !activeProject?.id) return;
    try {
      const res = await api.getVaultFolderDetails(accessToken, activeProject.id, activeEnv, path);
      setViewFolderModal(res.folder);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function resolveFolderItem(path: string): Promise<api.VaultFolderItem | null> {
    const existing = folderDetails.find(f => f.path === path);
    if (existing) return existing;
    if (!accessToken || !activeProject?.id) return null;
    try {
      const res = await api.getVaultFolderDetails(accessToken, activeProject.id, activeEnv, path);
      return res.folder;
    } catch {
      const prefix = `${path}/`;
      return {
        id: path,
        envSlug: activeEnv,
        path,
        description: null,
        metadata: null,
        secretCount: credentials.filter(c => (c.folderPath || '') === path).length,
        subfolderCount: foldersInEnv.filter(p => p.startsWith(prefix)).length,
        shareCount: 0,
      };
    }
  }

  function openEditFolderModal(folder: api.VaultFolderItem) {
    const idx = folder.path.lastIndexOf('/');
    setFolderModalMode('edit');
    setEditingFolder(folder);
    setFolderFormParent(idx > 0 ? folder.path.slice(0, idx) : '');
    setFolderFormName(idx > 0 ? folder.path.slice(idx + 1) : folder.path);
    setFolderFormDesc(folder.description || '');
    setFolderFormHost(folder.metadata?.serverHost || '');
    setFolderFormService(folder.metadata?.serviceType || '');
    setFolderFormOwner(folder.metadata?.ownerTeam || '');
    setFolderFormNotes(folder.metadata?.notes || '');
  }

  async function openEditFolderByPath(path: string) {
    const folder = await resolveFolderItem(path);
    if (folder) openEditFolderModal(folder);
  }

  async function openDeleteFolderByPath(path: string) {
    const folder = await resolveFolderItem(path);
    if (folder) {
      setDeleteFolderTarget(folder);
      setDeleteFolderMode('unlink');
    }
  }

  async function handleSaveFolder(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeProject?.id || !normalizedFolderName) return;
    const nextPath = computedFolderPath;
    if (!nextPath) return;

    setSavingFolder(true);
    const metadata: api.VaultFolderItem['metadata'] = {
      serverHost: folderFormHost.trim() || undefined,
      serviceType: folderFormService.trim() || undefined,
      ownerTeam: folderFormOwner.trim() || undefined,
      notes: folderFormNotes.trim() || undefined,
    };
    try {
      if (folderModalMode === 'create') {
        await api.createVaultFolder(accessToken, activeProject.id, activeEnv, {
          path: nextPath,
          description: folderFormDesc.trim() || undefined,
          metadata,
        });
        if (folderFormParent) {
          setExpandedFolders(prev => ({ ...prev, [folderFormParent]: true }));
        }
        addToast(`Created folder "${nextPath}" in ${activeEnv}`);
        setActiveFolder(nextPath);
      } else if (folderModalMode === 'edit' && editingFolder) {
        await api.updateVaultFolder(accessToken, activeProject.id, activeEnv, {
          path: editingFolder.path,
          ...(nextPath !== editingFolder.path ? { newPath: nextPath } : {}),
          description: folderFormDesc.trim() || null,
          metadata,
        });
        if (activeFolder === editingFolder.path) {
          setActiveFolder(nextPath);
        } else if (activeFolder.startsWith(`${editingFolder.path}/`)) {
          setActiveFolder(`${nextPath}${activeFolder.slice(editingFolder.path.length)}`);
        }
        addToast('Folder updated');
      }
      setFolderModalMode('closed');
      await refreshStructure();
      await loadCredentials();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingFolder(false);
    }
  }

  async function handleConfirmDeleteFolder() {
    if (!accessToken || !activeProject?.id || !deleteFolderTarget) return;
    try {
      await api.deleteVaultFolder(
        accessToken,
        activeProject.id,
        activeEnv,
        deleteFolderTarget.path,
        deleteFolderMode,
      );
      if (activeFolder === deleteFolderTarget.path) {
        setActiveFolder('__ALL__');
      }
      setDeleteFolderTarget(null);
      addToast(`Deleted folder "${deleteFolderTarget.path}" (moved to Recycle Bin)`);
      window.dispatchEvent(new Event('infravault:recycle-bin-updated'));
      await refreshStructure();
      await loadCredentials();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  const filteredCredentials = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return credentials.filter(c => {
      if (activeFolder !== '__ALL__' && (c.folderPath || '') !== activeFolder) return false;
      if (typeFilter !== '__ALL__' && c.credentialType !== typeFilter) return false;
      if (q) {
        const hay = `${c.name} ${c.folderPath || ''} ${c.credentialType} ${c.description || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [credentials, activeFolder, typeFilter, searchQuery]);

  const totalVaultPages = Math.max(1, Math.ceil(filteredCredentials.length / vaultPageSize));
  const safeVaultPage = Math.min(vaultPage, totalVaultPages);
  const paginatedCredentials = useMemo(() => {
    const start = (safeVaultPage - 1) * vaultPageSize;
    return filteredCredentials.slice(start, start + vaultPageSize);
  }, [filteredCredentials, safeVaultPage, vaultPageSize]);

  useResetOnChange(JSON.stringify([activeProjectId, activeEnv, activeFolder, typeFilter, searchQuery, vaultPageSize]), () => {
    setVaultPage(1);
    setSelectedSecretIds([]);
  });

  useResetOnChange(JSON.stringify([editorMode, formEnv, accessToken, activeProjectId]), () => {
    if (editorMode !== 'closed' && hasActiveProject && formEnv) setLoadingModalFolders(true);
  });
  useEffect(() => {
    if (editorMode === 'closed' || !accessToken || !activeProjectId || !formEnv) return;
    let cancelled = false;
    api
      .listVaultFolders(accessToken, activeProjectId, formEnv)
      .then(res => {
        if (!cancelled) setModalFolders(res.data || []);
      })
      .catch(() => {
        if (!cancelled) setModalFolders([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingModalFolders(false);
      });
    return () => {
      cancelled = true;
    };
  }, [editorMode, formEnv, accessToken, activeProjectId]);

  const resolvedFormFolder = useMemo(() => {
    if (formTopFolder === '__CUSTOM__') {
      return formFolder
        .trim()
        .replace(/\\/g, '/')
        .split('/')
        .map(s => s.trim())
        .filter(Boolean)
        .join('/');
    }
    if (!formTopFolder) return '';
    return formSubFolder ? `${formTopFolder}/${formSubFolder}` : formTopFolder;
  }, [formTopFolder, formSubFolder, formFolder]);

  const filteredTypeCatalog = useMemo(() => {
    if (formTypeCategory === 'ALL') return CREDENTIAL_TYPE_CATALOG;
    return CREDENTIAL_TYPE_CATALOG.filter(t => t.category === formTypeCategory);
  }, [formTypeCategory]);

  const activeTypeDef = useMemo(() => getCredentialTypeDef(formType), [formType]);
  // One variable has a single value. Imported ones can consist of several, which must not get lost.
  const isSingleValue = formType === 'ENV_VAR' && !(editingContent?.credentialType === 'ENV_VAR' && editingContent.payload);
  const formFieldDefs = useMemo((): CredentialFieldDef[] => {
    if (isSingleValue || !editingContent) return activeTypeDef.fields;
    const ofType = formType === 'ENV_VAR' ? [] : activeTypeDef.fields;
    const others = Object.keys(formFields).filter(name => !ofType.some(field => field.key === name));
    return [
      ...ofType,
      ...others.map(name => ({
        key: name,
        label: name === OWN_VALUE ? `${OWN_VALUE_LABEL} (separate from the fields, so change it together with them)` : name,
        type: formFields[name].includes('\n') ? ('textarea' as const) : ('password' as const),
      })),
    ];
  }, [activeTypeDef, editingContent, formFields, formType, isSingleValue]);

  function applyFolderSelectionState(targetPath: string) {
    const clean = targetPath.trim().replace(/^\/+|\/+$/g, '');
    setFormFolder(clean);
    if (!clean) {
      setFormTopFolder('');
      setFormSubFolder('');
      return;
    }
    const idx = clean.indexOf('/');
    if (idx === -1) {
      setFormTopFolder(clean);
      setFormSubFolder('');
    } else {
      setFormTopFolder(clean.slice(0, idx));
      setFormSubFolder(clean.slice(idx + 1));
    }
  }

  function openCreateModal() {
    setEditorMode('create');
    setEditingSecret(null);
    setFormTypeCategory('ALL');
    setFormType('ENV_VAR');
    setFormEnv(activeEnv);
    setFormName('');
    applyFolderSelectionState(activeFolder !== '__ALL__' ? activeFolder : '');
    setFormDescription('');
    setFormVersionNote('');
    setFormFields({});
    setEditingContent(null);
    setMaskedInputs({});
    setEnvPairs([{ key: '', value: '' }]);
    setShowInlineEnvImport(false);
    setImportText('');
  }

  function openCreateModalForTarget(targetEnv: string, targetName: string, targetType: string, targetFolder: string) {
    setEditorMode('create');
    setEditingSecret(null);
    setFormTypeCategory('ALL');
    setFormType(targetType || 'ENV_VAR');
    setFormEnv(targetEnv);
    setFormName(targetName);
    applyFolderSelectionState(targetFolder || '');
    setFormDescription('');
    setFormVersionNote('');
    setFormFields({});
    setEditingContent(null);
    setMaskedInputs({});
    setEnvPairs([{ key: targetName, value: '' }]);
    setShowInlineEnvImport(false);
    setImportText('');
  }

  async function openEditModal(item: api.SecretMeta) {
    if (!accessToken || !activeProject?.id) return;
    try {
      const detail = await api.getVaultCredentialValue(accessToken, activeProject.id, item.id);
      setEditorMode('edit');
      setEditingSecret(item);
      setFormTypeCategory('ALL');
      setFormType(detail.credentialType || 'ENV_VAR');
      setFormEnv(detail.environment || activeEnv);
      setFormName(detail.name);
      applyFolderSelectionState(detail.folderPath || '');
      setFormDescription(detail.description || '');
      setFormVersionNote('');
      setMaskedInputs({});
      setShowInlineEnvImport(false);
      setImportText('');
      setEditingContent({ credentialType: detail.credentialType, value: detail.value, payload: detail.payload });
      setFormFields(toFormTexts(detail, getCredentialTypeDef(detail.credentialType).fields.some(({ key }) => key === 'value')));
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleGenerateSshKeypair() {
    if (!accessToken) return;
    setGeneratingSsh(true);
    try {
      const res = await api.generateSshKeypair(accessToken);
      setFormFields(prev => ({
        ...prev,
        privateKey: res.privateKey,
      }));
      addToast('Generated fresh Ed25519 private key (PKCS8 PEM)');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setGeneratingSsh(false);
    }
  }

  async function handleSaveCredential(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeProject?.id) return;

    const isEnvMultiCreate = editorMode === 'create' && formType === 'ENV_VAR';

    if (isEnvMultiCreate) {
      const validPairs = envPairs
        .map(p => ({ key: p.key.trim(), value: p.value }))
        .filter(p => p.key !== '' || p.value !== '');

      if (validPairs.length === 0) {
        addToast('Add at least one key-value pair', 'error');
        return;
      }

      for (const pair of validPairs) {
        if (!pair.key || !pair.value) {
          addToast('Both key and value are required for every row', 'error');
          return;
        }
      }

      setSaving(true);
      try {
        for (const pair of validPairs) {
          await api.createVaultCredential(accessToken, activeProject.id, formEnv, {
            name: pair.key,
            credentialType: 'ENV_VAR',
            folderPath: resolvedFormFolder,
            description: formDescription.trim() || undefined,
            value: pair.value,
          });
        }
        const envDisplay = envDetails.find(ed => ed.slug === formEnv)?.name || formEnv;
        const locLabel = resolvedFormFolder ? `${envDisplay} / ${resolvedFormFolder}` : envDisplay;
        addToast(
          validPairs.length === 1
            ? `Credential "${validPairs[0].key}" stored in ${locLabel}`
            : `Stored ${validPairs.length} environment variables in ${locLabel}`,
        );
        setEditorMode('closed');
        setActiveEnv(formEnv);
        setActiveFolder(resolvedFormFolder || '__ALL__');
        await refreshStructure(formEnv);
        await loadCredentials(formEnv);
      } catch (err: unknown) {
        addToast((err as Error).message, 'error');
      } finally {
        setSaving(false);
      }
      return;
    }

    // An emptied field is removed. The value next to the fields is no field, so it has to be sent as empty.
    const cleanFields = Object.fromEntries(
      Object.entries(formFields).filter(
        ([name, text]) => (text !== '' || name === OWN_VALUE) && (editingContent || activeTypeDef.fields.some(({ key }) => key === name)),
      ),
    );
    const content = isSingleValue ? { value: formFields.value ?? '' } : fromFormTexts(cleanFields, editingContent?.payload ?? null);

    if (!content.value && !('payload' in content && content.payload)) {
      addToast(isSingleValue ? 'Credential value is required' : 'Fill in at least one credential field', 'error');
      return;
    }

    setSaving(true);
    try {
      const envDisplay = envDetails.find(ed => ed.slug === formEnv)?.name || formEnv;
      const locLabel = resolvedFormFolder ? `${envDisplay} / ${resolvedFormFolder}` : envDisplay;
      if (editorMode === 'create') {
        await api.createVaultCredential(accessToken, activeProject.id, formEnv, {
          name: formName.trim(),
          credentialType: formType,
          folderPath: resolvedFormFolder,
          description: formDescription.trim() || undefined,
          ...content,
        });
        addToast(`Credential "${formName}" stored in ${locLabel}`);
      } else if (editorMode === 'edit' && editingSecret) {
        const res = await api.updateVaultCredential(accessToken, activeProject.id, editingSecret.id, {
          credentialType: formType,
          environment: formEnv,
          folderPath: resolvedFormFolder,
          description: formDescription.trim(),
          changeNote: formVersionNote.trim() || undefined,
          ...content,
        });
        addToast(`Credential "${editingSecret.name}" saved as active v${res.secret.version} (${locLabel})`);
      }

      setEditorMode('closed');
      setActiveEnv(formEnv);
      setActiveFolder(resolvedFormFolder || '__ALL__');
      await refreshStructure(formEnv);
      await loadCredentials(formEnv);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSaving(false);
    }
  }

  async function handleReveal(item: api.SecretMeta, resolve = resolveRefs) {
    if (!accessToken || !activeProject?.id) return;
    try {
      const detail = await api.getVaultCredentialValue(accessToken, activeProject.id, item.id, resolve);
      setRevealed(detail);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function openHistoryModal(item: api.SecretMeta) {
    if (!accessToken || !activeProject?.id) return;
    setHistoryTarget(item);
    setInspectedVersion(null);
    try {
      const res = await api.listSecretVersions(accessToken, activeProject.id, item.id);
      setVersions(res.data || []);
    } catch {
      setVersions([]);
    }
  }

  async function handleInspectVersion(version: number) {
    if (!accessToken || !activeProject?.id || !historyTarget) return;
    if (inspectedVersion?.version === version) {
      setInspectedVersion(null);
      return;
    }
    setInspectingVersion(version);
    try {
      const detail = await api.getSecretVersionValue(accessToken, activeProject.id, historyTarget.id, version);
      setInspectedVersion({
        version: detail.version,
        value: detail.value,
        payload: detail.payload,
      });
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setInspectingVersion(null);
    }
  }

  async function handleActivateVersion(version: number) {
    if (!accessToken || !activeProject?.id || !historyTarget) return;
    setRollingBack(version);
    try {
      const res = await api.activateSecretVersion(accessToken, activeProject.id, historyTarget.id, version);
      addToast(`Reactivated v${version} for "${historyTarget.name}"`);
      setHistoryTarget(prev => (prev ? { ...prev, version: res.secret.version } : prev));
      const refreshed = await api.listSecretVersions(accessToken, activeProject.id, historyTarget.id);
      setVersions(refreshed.data || []);
      await loadCredentials();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setRollingBack(null);
    }
  }

  function handleDelete(item: api.SecretMeta) {
    if (!accessToken || !activeProject?.id) return;
    setVaultConfirm({ kind: 'soft-delete', item });
  }

  async function executeVaultConfirm() {
    if (!accessToken || !activeProject?.id || !vaultConfirm) return;
    setVaultConfirmBusy(true);
    try {
      if (vaultConfirm.kind === 'soft-delete') {
        await api.deleteVaultCredential(accessToken, activeProject.id, vaultConfirm.item.id);
        addToast(`Moved "${vaultConfirm.item.name}" to Recycle Bin`);
        window.dispatchEvent(new Event('infravault:recycle-bin-updated'));
        setVaultConfirm(null);
        await Promise.all([refreshStructure(), loadCredentials()]);
      } else if (vaultConfirm.kind === 'bulk-delete') {
        setBulkBusy(true);
        try {
          const res = await api.bulkDeleteVaultCredentials(accessToken, activeProject.id, vaultConfirm.secretIds);
          addToast(`Moved ${res.deletedCount} credential(s) to Recycle Bin`);
          window.dispatchEvent(new Event('infravault:recycle-bin-updated'));
          setSelectedSecretIds([]);
          setVaultConfirm(null);
          await Promise.all([refreshStructure(), loadCredentials()]);
        } finally {
          setBulkBusy(false);
        }
      }
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setVaultConfirmBusy(false);
    }
  }

  async function openShareModal(item: api.SecretMeta) {
    if (!accessToken || !activeProject?.id) return;
    setShareTarget(item);
    setExistingShares([]);
    setExternalLinks([]);
    setWiderShareCount(0);
    setShareTab('user');
    setShareEmail('');
    setSharePermission('READ');
    setShareNote('');
    setCreatedExtUrl('');
    setExtPin('');
    setExtNote('');
    setExtMaxViews(1);
    setShareExpiry(toLocalDateTimeInput(new Date(Date.now() + 24 * 60 * 60 * 1000)));
    setExtExpiry(toLocalDateTimeInput(new Date(Date.now() + 24 * 60 * 60 * 1000)));

    try {
      const [userRes, extRes] = await Promise.all([
        api.listCredentialShares(accessToken, activeProject.id, item.id),
        api.listExternalLinks(accessToken, activeProject.id, item.id),
      ]);
      const shares = userRes.data || [];
      const active = shares.filter(s => !s.revokedAt && new Date(s.expiresAt).getTime() > Date.now());
      setExistingShares(shares);
      setWiderShareCount(Math.max(0, (item.sharedCount ?? 0) - active.length));
      setExternalLinks(extRes.data || []);
    } catch {
      setExistingShares([]);
      setExternalLinks([]);
    }
  }

  async function handleCreateShare(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeProject?.id || !shareTarget) return;
    const expiryDate = new Date(shareExpiry);
    if (Number.isNaN(expiryDate.getTime()) || expiryDate.getTime() <= Date.now()) {
      addToast('Expiry date and time must be in the future', 'error');
      return;
    }

    setSharing(true);
    try {
      await api.createCredentialShare(accessToken, activeProject.id, shareTarget.id, {
        email: shareEmail.trim(),
        permission: sharePermission,
        expiresAt: expiryDate.toISOString(),
        note: shareNote.trim() || undefined,
      });
      addToast(`Shared "${shareTarget.name}" with ${shareEmail.trim()}`);
      setShareEmail('');
      setShareNote('');
      const res = await api.listCredentialShares(accessToken, activeProject.id, shareTarget.id);
      setExistingShares(res.data || []);
      await loadCredentials();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSharing(false);
    }
  }

  async function handleCreateExternalLink(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeProject?.id || !shareTarget) return;
    if (!allowExternalShareLinks) {
      addToast('External burn-after-reading links are disabled by system policy', 'error');
      return;
    }
    if (requireExternalSharePin && extPin.trim().length < 4) {
      addToast('System security policy requires a PIN code (minimum 4 characters)', 'error');
      return;
    }
    const expiryDate = new Date(extExpiry);
    if (Number.isNaN(expiryDate.getTime()) || expiryDate.getTime() <= Date.now()) {
      addToast('Expiry date and time must be in the future', 'error');
      return;
    }

    setSharing(true);
    try {
      const res = await api.createExternalLink(accessToken, activeProject.id, shareTarget.id, {
        expiresAt: expiryDate.toISOString(),
        maxViews: extMaxViews,
        pin: extPin.trim() || undefined,
        note: extNote.trim() || undefined,
      });
      const url = `${window.location.origin}/share/${res.link.token}`;
      setCreatedExtUrl(url);
      addToast('One-time external share link created');
      const list = await api.listExternalLinks(accessToken, activeProject.id, shareTarget.id);
      setExternalLinks(list.data || []);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSharing(false);
    }
  }

  async function handleRevokeExternalLink(linkId: string) {
    if (!accessToken || !activeProject?.id || !shareTarget) return;
    try {
      await api.revokeExternalLink(accessToken, linkId);
      addToast('External link revoked');
      const list = await api.listExternalLinks(accessToken, activeProject.id, shareTarget.id);
      setExternalLinks(list.data || []);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleRevokeShare(shareId: string) {
    if (!accessToken || !activeProject?.id || !shareTarget) return;
    try {
      await api.revokeCredentialShare(accessToken, shareId);
      addToast('Share revoked immediately');
      const res = await api.listCredentialShares(accessToken, activeProject.id, shareTarget.id);
      setExistingShares(res.data || []);
      await loadCredentials();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleCreateFolderShare(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeProject?.id || activeFolder === '__ALL__') return;
    const expDate = new Date(folderShareExpiry);
    if (Number.isNaN(expDate.getTime()) || expDate.getTime() <= Date.now()) {
      addToast('Expiry must be in the future', 'error');
      return;
    }
    setSharingFolder(true);
    try {
      await api.createFolderShare(accessToken, activeProject.id, {
        environment: activeEnv,
        folderPath: activeFolder,
        email: folderShareEmail.trim(),
        permission: canManageCreds ? folderSharePerm : 'READ',
        expiresAt: expDate.toISOString(),
        note: folderShareNote.trim() || undefined,
      });
      addToast(`Shared folder "${activeFolder}" with ${folderShareEmail.trim()}`);
      setFolderShareOpen(false);
      setFolderShareEmail('');
      setFolderShareNote('');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSharingFolder(false);
    }
  }

  function handleApplyImportedEnvLines(rawText = importText) {
    const lines = rawText
      .split(/\r?\n/)
      .map(l => l.trim())
      .filter(l => l && !l.startsWith('#'));

    const parsed: Array<{ key: string; value: string }> = [];
    for (const line of lines) {
      const cleanedLine = line.startsWith('export ') ? line.slice(7).trim() : line;
      const idx = cleanedLine.indexOf('=');
      if (idx <= 0) continue;
      const key = cleanedLine.slice(0, idx).trim();
      let value = cleanedLine.slice(idx + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }
      if (key) parsed.push({ key, value });
    }

    if (parsed.length === 0) {
      addToast('No valid KEY=VALUE lines found', 'error');
      return;
    }

    setEnvPairs(prev => {
      const nonEmpty = prev.filter(r => r.key.trim() !== '' || r.value !== '');
      const merged = new Map<string, string>();
      for (const row of nonEmpty) merged.set(row.key.trim(), row.value);
      for (const row of parsed) merged.set(row.key, row.value);
      return Array.from(merged.entries()).map(([key, value]) => ({ key, value }));
    });
    setShowInlineEnvImport(false);
    setImportText('');
    addToast(`Loaded ${parsed.length} variable(s) into key-value pairs — click Encrypt & Save when ready.`);
  }

  function openImport() {
    setImportStart({
      projectId: activeProjectId ?? '',
      environment: activeProjectId ? activeEnv : '',
      folderPath: activeFolder === '__ALL__' ? '' : activeFolder,
    });
  }

  /** Offers everything that can be exported from here. The place the user clicked on is chosen already. */
  function openExport(
    initialChoice: api.ExportScope['kind'],
    place: { environment?: string; folderPath?: string; includeSubfolders?: boolean } = {},
    initialFormat?: api.TransferFormat,
  ) {
    if (!activeProject) return;
    const projectId = activeProject.id;
    const {
      environment = activeEnv,
      folderPath = activeFolder === '__ALL__' ? '' : activeFolder,
      includeSubfolders = true,
    } = place;
    const environmentName = envDetails.find(e => e.slug === environment)?.name || environment;

    const choices: ExportChoice[] = [
      { id: 'ENVIRONMENT', label: `🌿 Environment: ${environmentName}`, scope: { kind: 'ENVIRONMENT', projectId, environment } },
      { id: 'PROJECT', label: `Project: ${activeProject.name}`, scope: { kind: 'PROJECT', projectId } },
      {
        id: 'ORGANIZATION',
        label: `🏢 Organization: ${activeOrganization?.name ?? ''} (every project you may export)`,
        scope: { kind: 'ORGANIZATION' },
      },
    ];
    if (folderPath) {
      choices.unshift({
        id: 'FOLDER',
        label: `Folder: ${environmentName} / ${folderPath}`,
        scope: { kind: 'FOLDER', projectId, environment, folderPath, includeSubfolders },
      });
    }
    if (selectedSecretIds.length > 0) {
      choices.unshift({
        id: 'CREDENTIALS',
        label: `✓ Selection: ${countOf(selectedSecretIds.length, 'credential')}`,
        scope: { kind: 'CREDENTIALS', projectId, secretIds: selectedSecretIds },
      });
    }
    setExportRequest({ choices, initialChoice, initialFormat });
  }

  /** From the form for environment variables: the folder it is about, without subfolders. */
  function openEnvFileExport() {
    openExport(
      resolvedFormFolder ? 'FOLDER' : 'ENVIRONMENT',
      { environment: formEnv, folderPath: resolvedFormFolder, includeSubfolders: false },
      'env',
    );
  }

  function handleImported() {
    void Promise.all([refreshStructure(), loadCredentials(), refreshOrganizations()]);
  }

  const importDialog = importStart && (
    <ImportCredentialsModal
      projects={projects}
      start={importStart}
      onClose={() => setImportStart(null)}
      onImported={handleImported}
    />
  );

  if (!activeProject) {
    // An import can create the project, so a newcomer does not need one first
    const canImport = hasPermission('manage_projects') || projects.some(project => project.canEdit);
    return (
      <>
        <AppPageHeader
          kicker="Zero-Trust Secrets Vault"
          title={pageMode === 'dashboard' ? 'Vault Analytics Dashboard' : 'Vault Explorer'}
          icon={<IconLock size={20} />}
          description="Select an Organization and Project before browsing or storing credentials."
        />
        <PageModeTabs
          mode={pageMode}
          onChange={setPageMode}
          observer={pageTabObserver}
          primaryLabel="Vault Explorer"
          primaryIcon={<IconLock size={15} />}
        />
        {pageMode === 'dashboard' ? (
          <VaultPageDashboard
            accessToken={accessToken}
            activeOrganization={activeOrganization}
            activeProject={null}
            credentials={credentials}
            environments={envDetails}
            folders={folderDetails}
            onSelectEnvironment={() => setPageMode('workspace')}
          />
        ) : (
          <div className="card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
            <div>
              <div style={{ fontWeight: 600 }}>Choose a project workspace</div>
              <p style={{ fontSize: '0.85rem', color: 'var(--on-surface-variant)', marginTop: 4 }}>
                Active Organization: <strong>{activeOrganization?.name || 'None'}</strong>
              </p>
            </div>
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              {canImport && (
                <button type="button" className="btn btn-ghost" disabled={vaultReadOnlyMode} onClick={openImport}>
                  📥 Import from a File
                </button>
              )}
              <Link href="/workspace" className="btn btn-primary">
                Select Organization &amp; Project →
              </Link>
            </div>
          </div>
        )}
        {importDialog}
      </>
    );
  }

  const connectionCommand = revealed ? buildConnectionCommand(revealed.credentialType, revealed.payload) : null;
  const revealedFields = revealed && listFields(revealed);
  const inspectedFields = inspectedVersion && listFields(inspectedVersion);

  function renderTreeFolderNodes(nodes: FolderTreeNode[], depth = 0): React.ReactNode {
    return nodes.map(node => {
      const hasChildren = node.children.length > 0;
      const expanded = isFolderExpanded(node.path);
      const isSelected = activeFolder === node.path;
      return (
        <div key={node.path} style={{ display: 'flex', flexDirection: 'column', gap: '0.12rem' }}>
          <div className={`vault-tree-row${isSelected ? ' is-active' : ''}`}>
            {hasChildren ? (
              <button
                type="button"
                className="vault-tree-chevron"
                title={expanded ? 'Collapse subfolder' : 'Expand subfolder'}
                onClick={() => toggleFolderExpanded(node.path)}
              >
                {expanded ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
              </button>
            ) : (
              <span className="vault-tree-leaf-guide" aria-hidden="true" />
            )}
            <button
              type="button"
              onClick={() => setActiveFolder(node.path)}
              style={{
                flex: 1,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.5rem',
                textAlign: 'left',
                padding: '0.28rem 0.45rem 0.28rem 0.15rem',
                borderRadius: 'var(--radius-sm)',
                border: 'none',
                background: 'transparent',
                color: isSelected ? '#ffffff' : 'var(--on-surface)',
                fontSize: '0.84rem',
                fontFamily: 'var(--font-mono)',
                fontWeight: isSelected ? 600 : 500,
                cursor: 'pointer',
                minWidth: 0,
              }}
            >
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                  overflow: 'hidden',
                  minWidth: 0,
                }}
              >
                <span className="vault-folder-icon-wrap" aria-hidden="true">
                  {hasChildren && expanded ? <IconFolderOpen size={15} /> : <IconFolder size={15} />}
                </span>
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {node.name}
                </span>
                {hasChildren && !expanded && (
                  <span
                    style={{
                      fontSize: '0.68rem',
                      color: 'var(--outline)',
                      fontWeight: 400,
                      flexShrink: 0,
                    }}
                  >
                    ({node.children.length})
                  </span>
                )}
              </span>
              {node.totalSecrets > 0 && (
                <span className="vault-count-pill">{node.totalSecrets}</span>
              )}
            </button>
            <div className="vault-row-actions">
              {canManageFolders && (
                <button
                  type="button"
                  className="vault-mini-btn accent"
                  title={`Create subfolder inside ${node.path}`}
                  onClick={() => openCreateFolderModal(node.path)}
                >
                  <IconFolderPlus size={13} />
                </button>
              )}
              <button
                type="button"
                className="vault-mini-btn"
                title={`View folder ${node.path}`}
                onClick={() => void handleViewFolder(node.path)}
              >
                <IconEye size={13} />
              </button>
              {canExportCreds && (
                <button
                  type="button"
                  className="vault-mini-btn"
                  title={`Export folder ${node.path}`}
                  disabled={vaultReadOnlyMode}
                  onClick={() => openExport('FOLDER', { folderPath: node.path })}
                >
                  <IconDownload size={13} />
                </button>
              )}
              {canManageFolders && (
                <button
                  type="button"
                  className="vault-mini-btn"
                  title={`Rename / Move / Edit folder ${node.path}`}
                  onClick={() => void openEditFolderByPath(node.path)}
                >
                  <IconPencil size={13} />
                </button>
              )}
              {canDeleteFolders && (
                <button
                  type="button"
                  className="vault-mini-btn danger"
                  title={`Delete folder ${node.path}`}
                  onClick={() => void openDeleteFolderByPath(node.path)}
                >
                  <IconTrash size={13} />
                </button>
              )}
            </div>
          </div>
          {hasChildren && expanded && (
            <div className="vault-tree-branch" data-depth={depth + 1}>
              {renderTreeFolderNodes(node.children, depth + 1)}
            </div>
          )}
        </div>
      );
    });
  }

  function renderManagerFolderNodes(nodes: FolderTreeNode[], depth = 0): React.ReactNode {
    return nodes.map(node => {
      const hasChildren = node.children.length > 0;
      const expanded = isFolderExpanded(node.path);
      const folderItem: api.VaultFolderItem = node.meta || {
        id: node.path,
        envSlug: activeEnv,
        path: node.path,
        description: null,
        metadata: null,
        secretCount: node.directSecrets,
        totalSecretCount: node.totalSecrets,
        subfolderCount: node.children.length,
        shareCount: 0,
      };
      return (
        <div key={node.path} style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
          <div
            style={{
              padding: '0.7rem 0.75rem',
              borderRadius: 'var(--radius-md)',
              border: node.path === activeFolder ? '1px solid var(--primary)' : '1px solid var(--border-subtle)',
              background: depth === 0 ? 'var(--surface-container-low)' : 'rgba(15, 23, 42, 0.55)',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.38rem',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', minWidth: 0 }}>
                {hasChildren ? (
                  <button
                    type="button"
                    onClick={() => toggleFolderExpanded(node.path)}
                    title={expanded ? 'Collapse subfolders' : 'Expand subfolders'}
                    className="vault-tree-chevron"
                    style={{
                      background: 'var(--surface-container-high)',
                      border: '1px solid var(--border-subtle)',
                      width: 24,
                      height: 24,
                      color: 'var(--on-surface)',
                    }}
                  >
                    {expanded ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
                  </button>
                ) : (
                  <span style={{ width: 24, display: 'inline-flex', justifyContent: 'center' }} aria-hidden="true">
                    <span className="vault-tree-leaf-guide" />
                  </span>
                )}
                <span
                  className="vault-folder-icon-wrap"
                  style={{
                    width: 28,
                    height: 28,
                    ...(node.path === activeFolder
                      ? { background: 'rgba(45, 212, 191, 0.16)', borderColor: 'rgba(45, 212, 191, 0.42)', color: 'var(--primary)' }
                      : {}),
                  }}
                  aria-hidden="true"
                >
                  {hasChildren && expanded ? <IconFolderOpen size={16} /> : <IconFolder size={16} />}
                </span>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                    <strong style={{ fontFamily: 'var(--font-mono)', fontSize: '0.9rem' }}>
                      {node.name}
                    </strong>
                    {depth > 0 && (
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--outline)' }}>
                        ({node.path})
                      </span>
                    )}
                    {hasChildren && (
                      <span className="badge badge-primary" style={{ fontSize: '0.64rem' }}>
                        {node.children.length} subfolder{node.children.length === 1 ? '' : 's'}
                      </span>
                    )}
                  </div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
                    {folderItem.secretCount} direct secret(s) · {folderItem.shareCount} active share(s)
                  </div>
                </div>
              </div>
              <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                {canManageFolders && (
                  <button
                    type="button"
                    className="vault-scope-btn accent"
                    onClick={() => openCreateFolderModal(node.path)}
                  >
                    <IconFolderPlus size={12} /> Subfolder
                  </button>
                )}
                <button type="button" className="vault-scope-btn" onClick={() => void handleViewFolder(node.path)}>
                  <IconEye size={12} /> View
                </button>
                {canExportCreds && (
                  <button
                    type="button"
                    className="vault-scope-btn"
                    disabled={vaultReadOnlyMode}
                    onClick={() => openExport('FOLDER', { folderPath: node.path })}
                  >
                    <IconDownload size={12} /> Export
                  </button>
                )}
                {canManageFolders && (
                  <button type="button" className="vault-scope-btn" onClick={() => openEditFolderModal(folderItem)}>
                    <IconPencil size={12} /> Rename / Move
                  </button>
                )}
                {canDeleteFolders && (
                  <button
                    type="button"
                    className="vault-scope-btn danger"
                    onClick={() => {
                      setDeleteFolderTarget(folderItem);
                      setDeleteFolderMode('unlink');
                    }}
                  >
                    <IconTrash size={12} /> Delete
                  </button>
                )}
              </div>
            </div>
            {folderItem.description && <div style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)', paddingLeft: 26 }}>{folderItem.description}</div>}
            {(folderItem.metadata?.serverHost || folderItem.metadata?.serviceType || folderItem.metadata?.ownerTeam) && (
              <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap', paddingLeft: 26 }}>
                {folderItem.metadata?.serverHost && <span className="badge" style={{ fontSize: '0.66rem', fontFamily: 'var(--font-mono)' }}>🖥️ {folderItem.metadata.serverHost}</span>}
                {folderItem.metadata?.serviceType && <span className="badge" style={{ fontSize: '0.66rem' }}>⚙️ {folderItem.metadata.serviceType}</span>}
                {folderItem.metadata?.ownerTeam && <span className="badge" style={{ fontSize: '0.66rem' }}>👥 {folderItem.metadata.ownerTeam}</span>}
              </div>
            )}
          </div>
          {hasChildren && expanded && (
            <div style={{ paddingLeft: '1.25rem', borderLeft: '2px dashed var(--border-strong)', marginLeft: '0.65rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
              {renderManagerFolderNodes(node.children, depth + 1)}
            </div>
          )}
        </div>
      );
    });
  }

  return (
    <>
      {jitNoticeId && (
        <div
          className="card"
          style={{
            marginBottom: 'var(--space-md)',
            padding: '0.7rem 0.95rem',
            borderColor: 'rgba(45, 212, 191, 0.38)',
            background: 'rgba(45, 212, 191, 0.08)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.75rem',
          }}
        >
          <div style={{ fontSize: '0.8rem', color: 'var(--on-surface)' }}>
            ⏳ <strong>JIT Access Session Opened</strong> — You entered <strong>{activeProject.name}</strong> via JIT Request{' '}
            <code style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>{jitNoticeId}</code>.
          </div>
          <CloseButton onClick={() => setJitNoticeId(null)} label="Dismiss JIT session banner" />
        </div>
      )}

      {vaultReadOnlyMode && (
        <div
          className="card"
          style={{
            marginBottom: 'var(--space-md)',
            borderColor: 'rgba(245, 158, 11, 0.5)',
            background: 'rgba(245, 158, 11, 0.1)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.75rem',
            flexWrap: 'wrap',
            padding: '0.75rem 1rem',
          }}
        >
          <div style={{ fontSize: '0.82rem', color: '#fde68a' }}>
            <strong>🔒 Incident Read-Only Freeze Mode Active (`VAULT_READ_ONLY_MODE`):</strong> Reading credentials stays possible; writes, deletes, shares, imports, exports, and passport creation are paused until disabled in Settings.
          </div>
        </div>
      )}

      <AppPageHeader
        kicker="Zero-Trust Secrets Vault"
        title="Vault Explorer"
        icon={<IconLock size={20} />}
        description="Manage AWS, GCP, Azure, PostgreSQL, Grafana, SSH, API keys, and environment variables across environments and server folders."
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            {canManageCreds && (
              <button
                type="button"
                className="btn btn-ghost"
                disabled={vaultReadOnlyMode}
                title={vaultReadOnlyMode ? 'Paused while the freeze mode is active' : 'Create or update many credentials from a file. A template is included'}
                onClick={openImport}
              >
                📥 Import
              </button>
            )}
            {canExportCreds && (
              <button
                type="button"
                className="btn btn-ghost"
                disabled={vaultReadOnlyMode}
                title={vaultReadOnlyMode ? 'Paused while the freeze mode is active' : 'Save credentials of a folder, environment, project or the organization as a file'}
                onClick={() => openExport(activeFolder === '__ALL__' ? 'ENVIRONMENT' : 'FOLDER')}
              >
                📤 Export
              </button>
            )}
            <button
              type="button"
              className={`btn ${viewMode === 'manage' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => setViewMode(viewMode === 'manage' ? 'list' : 'manage')}
            >
              <VaultFolderIcon size="xs" open={viewMode === 'manage'} active={viewMode === 'manage'} />
              <span>{viewMode === 'manage' ? 'Back to Credentials' : 'Manage Envs & Folders'}</span>
            </button>
            <button
              type="button"
              className={`btn ${viewMode === 'diff' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => {
                if (viewMode === 'diff') {
                  setViewMode('list');
                } else {
                  setViewMode('diff');
                  void loadDiffMatrix();
                }
              }}
            >
              ⚖️ {viewMode === 'diff' ? 'Back to List' : 'Compare Envs'}
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => setBestPracticesOpen(true)}
              title="Open beginner-friendly best-practices blueprint for environments, folders & services"
            >
              📘 Folder Best Practices
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              disabled={!accessToken || !activeProject?.id}
              title="Export metadata-only vault inventory report as CSV (zero secret values included)"
              onClick={async () => {
                if (!accessToken || !activeProject?.id) return;
                try {
                  const blob = (await api.exportVaultInventory(accessToken, activeProject.id, 'csv')) as Blob;
                  const dlUrl = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = dlUrl;
                  a.download = `vault-inventory-${activeProject.slug || activeProject.id}.csv`;
                  document.body.appendChild(a);
                  a.click();
                  document.body.removeChild(a);
                  URL.revokeObjectURL(dlUrl);
                  addToast('Exported metadata-only Vault Inventory CSV (zero plaintext)');
                } catch (err: unknown) {
                  addToast((err as Error).message, 'error');
                }
              }}
            >
              📊 Inventory CSV (no secrets)
            </button>
            {canManageCreds && (
              <button type="button" className="btn btn-primary" onClick={openCreateModal}>
                + Add Credential
              </button>
            )}
          </div>
        }
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Vault Explorer"
        primaryIcon={<IconLock size={15} />}
        rightSlot={pageMode === 'workspace' && viewMode === 'list' ? <ViewModeToggle value={credViewMode} onChange={setCredViewMode} /> : undefined}
      />

      {pageMode === 'dashboard' ? (
        <VaultPageDashboard
          accessToken={accessToken}
          activeOrganization={activeOrganization}
          activeProject={activeProject}
          credentials={credentials}
          environments={envDetails}
          folders={folderDetails}
          onSelectEnvironment={slug => {
            setActiveEnv(slug);
            setViewMode('list');
            setPageMode('workspace');
          }}
        />
      ) : (
        <>

      {viewMode === 'list' && (
        <div
          className="card"
          style={{
            marginBottom: 'var(--space-md)',
            padding: '0.68rem 1rem',
            borderColor: 'rgba(45, 212, 191, 0.28)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '0.6rem',
            fontSize: '0.78rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.38rem', fontWeight: 600, color: '#5eead4' }}>
              <span
                style={{
                  width: 22,
                  height: 22,
                  borderRadius: '50%',
                  background: 'linear-gradient(135deg, #0d9488, #2dd4bf)',
                  color: '#042f2e',
                  fontWeight: 800,
                  fontSize: '0.72rem',
                  display: 'inline-grid',
                  placeItems: 'center',
                  boxShadow: '0 0 10px rgba(45, 212, 191, 0.3)',
                }}
              >
                1
              </span>
              Select Environment
            </span>
            <span style={{ color: 'var(--outline)' }}>→</span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.38rem', fontWeight: 600, color: '#7dd3fc' }}>
              <span
                style={{
                  width: 22,
                  height: 22,
                  borderRadius: '50%',
                  background: 'linear-gradient(135deg, #2563eb, #38bdf8)',
                  color: '#082f49',
                  fontWeight: 800,
                  fontSize: '0.72rem',
                  display: 'inline-grid',
                  placeItems: 'center',
                  boxShadow: '0 0 10px rgba(56, 189, 248, 0.3)',
                }}
              >
                2
              </span>
              Select or Create Folder
            </span>
            <span style={{ color: 'var(--outline)' }}>→</span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.38rem', fontWeight: 600, color: '#c4b5fd' }}>
              <span
                style={{
                  width: 22,
                  height: 22,
                  borderRadius: '50%',
                  background: 'linear-gradient(135deg, #7c3aed, #c084fc)',
                  color: '#2e1065',
                  fontWeight: 800,
                  fontSize: '0.72rem',
                  display: 'inline-grid',
                  placeItems: 'center',
                  boxShadow: '0 0 10px rgba(168, 85, 247, 0.3)',
                }}
              >
                3
              </span>
              Add or Manage Credentials
            </span>
          </div>
          <span style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
            Follow steps 1 → 2 → 3 to store or view encrypted secrets
          </span>
        </div>
      )}

      {viewMode === 'diff' ? (
        <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
          <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <h3 style={{ fontSize: '1rem', margin: 0 }}>⚖️ Environment Comparison Matrix</h3>
              <p style={{ fontSize: '0.78rem', color: 'var(--outline)', margin: 0, marginTop: 2 }}>
                Spot missing production credentials or version drift across environments.
              </p>
            </div>
            <button type="button" className="btn btn-ghost" style={{ padding: '0.3rem 0.7rem', fontSize: '0.75rem' }} onClick={loadDiffMatrix}>
              ↻ Refresh
            </button>
          </div>

          {loadingDiff ? (
            <div style={{ padding: 'var(--space-xl)', textAlign: 'center', color: 'var(--outline)' }}>Comparing environments…</div>
          ) : !diffMatrix || diffMatrix.rows.length === 0 ? (
            <div style={{ padding: 'var(--space-xl)', textAlign: 'center', color: 'var(--outline)' }}>No credentials to compare yet.</div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Credential</th>
                    <th>Folder</th>
                    <th>Type</th>
                    {diffMatrix.environments.map(e => {
                      const meta = envDetails.find(ed => ed.slug === e);
                      return (
                        <th key={e}>
                          {getEnvIcon(e, meta?.icon)} {meta?.name || e}
                        </th>
                      );
                    })}
                  </tr>
                </thead>
                <tbody>
                  {diffMatrix.rows.map(row => {
                    const def = getCredentialTypeDef(row.credentialType);
                    return (
                      <tr key={`${row.folderPath}::${row.name}`}>
                        <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{row.name}</td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--outline)' }}>
                          {row.folderPath || '—'}
                        </td>
                        <td>{def.emoji} {def.shortLabel}</td>
                        {diffMatrix.environments.map(e => {
                          const cell = row.cells[e];
                          return (
                            <td key={e}>
                              {cell ? (
                                <span className="badge badge-success">✓ v{cell.version}</span>
                              ) : (
                                <button
                                  type="button"
                                  className="vault-scope-btn"
                                  style={{ whiteSpace: 'nowrap' }}
                                  title={`Add ${row.name} to ${e}`}
                                  onClick={() => openCreateModalForTarget(e, row.name, row.credentialType, row.folderPath)}
                                >
                                  + Add to {e}
                                </button>
                              )}
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : viewMode === 'manage' ? (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 420px), 1fr))', gap: 'var(--space-lg)' }}>
          {/* Environments Manager Card */}
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)', gap: '0.5rem', flexWrap: 'wrap' }}>
              <div>
                <h3 style={{ margin: 0, fontSize: '1rem' }}>🌿 Environments Manager ({envDetails.length})</h3>
                <p style={{ margin: '0.15rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                  View metadata, rename slugs (cascades across secrets/folders), toggle protection, or delete.
                </p>
              </div>
              {canAddEnvs && (
                <div style={{ display: 'flex', gap: '0.35rem' }}>
                  <input
                    className="form-input"
                    placeholder="New env (e.g. qa)"
                    value={customEnvInput}
                    onChange={e => setCustomEnvInput(e.target.value)}
                    style={{ width: 135, padding: '0.28rem 0.5rem', fontSize: '0.78rem' }}
                  />
                  <button type="button" className="btn btn-primary" style={{ padding: '0.28rem 0.7rem', fontSize: '0.76rem' }} onClick={() => void handleCreateEnvironmentQuick()}>
                    + Add Env
                  </button>
                </div>
              )}
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
              {envDetails.map(env => (
                <div
                  key={env.id}
                  style={{
                    padding: '0.75rem',
                    borderRadius: 'var(--radius-md)',
                    border: env.slug === activeEnv ? `1px solid ${env.color}` : '1px solid var(--border-subtle)',
                    background: 'var(--surface-container-low)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.45rem',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                      <span style={{ width: 10, height: 10, borderRadius: '50%', background: env.color, display: 'inline-block', flexShrink: 0 }} />
                      <span
                        aria-hidden="true"
                        style={{
                          width: 26,
                          height: 26,
                          borderRadius: 'var(--radius-sm)',
                          background: 'var(--surface-container-high)',
                          border: `1px solid ${env.color}55`,
                          display: 'inline-flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          fontSize: '0.9rem',
                          flexShrink: 0,
                        }}
                      >
                        {getEnvIcon(env.slug, env.icon)}
                      </span>
                      <strong style={{ fontFamily: 'var(--font-mono)', fontSize: '0.88rem' }}>{env.name}</strong>
                      {env.isProtected && <span className="badge badge-primary" style={{ fontSize: '0.66rem' }}>🔒 Protected</span>}
                      <span style={{ fontSize: '0.74rem', color: 'var(--outline)' }}>
                        {env.secretCount} secret(s) · {env.folderCount} folder(s)
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                      <button type="button" className="vault-scope-btn" onClick={() => void handleViewEnvironment(env.slug)}>
                        <IconEye size={12} /> View
                      </button>
                      {canExportCreds && (
                        <button
                          type="button"
                          className="vault-scope-btn"
                          disabled={vaultReadOnlyMode}
                          onClick={() => openExport('ENVIRONMENT', { environment: env.slug, folderPath: '' })}
                        >
                          <IconDownload size={12} /> Export
                        </button>
                      )}
                      {canManageEnvs && (
                        <button type="button" className="vault-scope-btn" onClick={() => openEditEnvironment(env)}>
                          <IconPencil size={12} /> Rename / Edit
                        </button>
                      )}
                      {canDeleteEnvs && (
                        <button type="button" className="vault-scope-btn danger" onClick={() => openDeleteEnvironment(env)}>
                          <IconTrash size={12} /> Delete
                        </button>
                      )}
                    </div>
                  </div>
                  {env.description && <div style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)' }}>{env.description}</div>}
                  {(env.metadata?.region || env.metadata?.cluster || env.metadata?.ownerTeam || env.metadata?.deploymentUrl) && (
                    <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                      {env.metadata?.region && <span className="badge" style={{ fontSize: '0.66rem' }}>🌍 {env.metadata.region}</span>}
                      {env.metadata?.cluster && <span className="badge" style={{ fontSize: '0.66rem' }}>☸️ {env.metadata.cluster}</span>}
                      {env.metadata?.ownerTeam && <span className="badge" style={{ fontSize: '0.66rem' }}>👥 {env.metadata.ownerTeam}</span>}
                      {env.metadata?.deploymentUrl && <span className="badge" style={{ fontSize: '0.66rem', fontFamily: 'var(--font-mono)' }}>{env.metadata.deploymentUrl}</span>}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Folders Manager Card */}
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)', gap: '0.5rem', flexWrap: 'wrap' }}>
              <div>
                <h3 style={{ margin: 0, fontSize: '1rem', display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <VaultFolderIcon size="sm" open />
                  <span>Folders in {getEnvIcon(activeEnv, envDetails.find(e => e.slug === activeEnv)?.icon)} {envDetails.find(e => e.slug === activeEnv)?.name || activeEnv} ({folderDetails.length})</span>
                </h3>
                <p style={{ margin: '0.15rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                  Create folders, inspect server metadata, rename paths across credentials/shares, or remove.
                </p>
              </div>
              <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                <SmoothSelect ariaLabel="Environment"
                  compact
                  value={activeEnv}
                  onChange={val => {
                    setActiveEnv(val);
                    setActiveFolder('__ALL__');
                  }}
                  options={environments.map(e => {
                    const meta = envDetails.find(ed => ed.slug === e);
                    return {
                      value: e,
                      label: `${getEnvIcon(e, meta?.icon)} ${meta?.name || e}`,
                    };
                  })}
                  style={{ width: 'auto', minWidth: 160 }}
                />
                {canManageFolders && (
                  <button type="button" className="btn btn-primary" style={{ padding: '0.28rem 0.7rem', fontSize: '0.76rem' }} onClick={() => openCreateFolderModal('')}>
                    + New Folder
                  </button>
                )}
              </div>
            </div>

            {folderTree.length === 0 ? (
              <p style={{ fontSize: '0.82rem', color: 'var(--outline)' }}>
                No folders in <code>{activeEnv}</code> yet. Click <strong>+ New Folder</strong> (e.g. <code>server-9/db</code>).
              </p>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                {renderManagerFolderNodes(folderTree, 0)}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: 'var(--space-md)',
            width: '100%',
            minWidth: 0,
          }}
        >
          {/* Top Full-Width Infrastructure Tree Card */}
          <section
            className="card vault-tree-card"
            style={{
              padding: '0.95rem 1.15rem',
              width: '100%',
              boxSizing: 'border-box',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.8rem',
            }}
          >
            {/* Tree Header: Org › Project Switcher + Custom Env + Collapse Toggle */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.75rem',
                flexWrap: 'wrap',
                paddingBottom: treeCollapsed ? 0 : '0.65rem',
                borderBottom: treeCollapsed ? 'none' : '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap', minWidth: 0 }}>
                <span style={{ fontSize: '0.68rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)', textTransform: 'uppercase', letterSpacing: '0.1em', fontWeight: 600 }}>
                  Infrastructure Tree
                </span>
                <span style={{ color: 'var(--outline)' }}>·</span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.82rem', fontWeight: 600, color: '#fff' }}>
                  <span>🏢</span>
                  <span>{activeOrganization?.name}</span>
                </span>
                <span style={{ color: 'var(--outline)' }}>›</span>
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                  {projects.map(proj => {
                    const isSelectedProj = proj.id === activeProject.id;
                    return (
                      <button
                        key={proj.id}
                        type="button"
                        onClick={() => selectProject(proj.id)}
                        className={`vault-scope-btn ${isSelectedProj ? 'accent' : ''}`}
                        style={{ padding: '0.24rem 0.62rem', fontSize: '0.76rem' }}
                      >
                        <VaultFolderIcon size="xs" open={isSelectedProj} active={isSelectedProj} />
                        <span>{proj.name}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                {canAddEnvs && (
                  <>
                    <input
                      className="form-input"
                      placeholder="+ Add custom env…"
                      value={customEnvInput}
                      onChange={e => setCustomEnvInput(e.target.value)}
                      onKeyDown={e => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          void handleCreateEnvironmentQuick();
                        }
                      }}
                      style={{ width: 170, padding: '0.26rem 0.58rem', fontSize: '0.74rem', height: 30 }}
                    />
                    <button
                      type="button"
                      className="vault-scope-btn accent"
                      style={{ height: 30 }}
                      disabled={!customEnvInput.trim()}
                      onClick={() => void handleCreateEnvironmentQuick()}
                    >
                      + Add Env
                    </button>
                  </>
                )}
                <button
                  type="button"
                  className="vault-scope-btn"
                  style={{ height: 30 }}
                  onClick={() => setTreeCollapsed(prev => !prev)}
                >
                  {treeCollapsed ? 'Expand Tree ▾' : 'Collapse ▴'}
                </button>
              </div>
            </div>

            {!treeCollapsed && (
              <>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', marginBottom: '-0.25rem' }}>
                  <span
                    aria-hidden
                    style={{
                      width: 22,
                      height: 22,
                      borderRadius: '50%',
                      background: 'linear-gradient(135deg, #0d9488, #2dd4bf)',
                      color: '#042f2e',
                      fontWeight: 800,
                      fontSize: '0.72rem',
                      display: 'inline-grid',
                      placeItems: 'center',
                      boxShadow: '0 0 10px rgba(45, 212, 191, 0.3)',
                      flexShrink: 0,
                    }}
                  >
                    1
                  </span>
                  <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: '#5eead4', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em' }}>
                    Select Environment
                  </span>
                </div>

                {/* Environments Strip (Horizontal Grid) */}
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                    gap: '0.55rem',
                  }}
                >
                  {environments.map(env => {
                    const isEnv = env === activeEnv;
                    const envMeta = envDetails.find(e => e.slug === env);
                    const count = envMeta?.secretCount ?? summary?.envCounts?.[env] ?? (isEnv ? credentials.length : 0);
                    return (
                      <div
                        key={env}
                        className={`vault-tree-row${isEnv ? ' is-active' : ''}`}
                        style={{
                          border: isEnv ? '1px solid rgba(45, 212, 191, 0.35)' : '1px solid var(--border-subtle)',
                          background: isEnv ? 'rgba(45, 212, 191, 0.1)' : 'rgba(15, 22, 34, 0.65)',
                          padding: '0.35rem 0.5rem',
                          borderRadius: 'var(--radius-md)',
                        }}
                      >
                        <button
                          type="button"
                          onClick={() => {
                            setActiveEnv(env);
                            setActiveFolder('__ALL__');
                          }}
                          style={{
                            flex: 1,
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: '0.4rem',
                            padding: '0.2rem 0.25rem',
                            border: 'none',
                            background: 'transparent',
                            color: isEnv ? '#fff' : 'var(--on-surface-variant)',
                            fontSize: '0.8rem',
                            fontWeight: isEnv ? 600 : 500,
                            cursor: 'pointer',
                            minWidth: 0,
                          }}
                        >
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.42rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            <span style={{ width: 7, height: 7, borderRadius: '50%', background: envMeta?.color || '#2dd4bf', flexShrink: 0 }} />
                            <span>{getEnvIcon(env, envMeta?.icon)}</span>
                            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{envMeta?.name || env}</span>
                            {envMeta?.isProtected && <span title="Protected environment" style={{ fontSize: '0.68rem', opacity: 0.85 }}>🔒</span>}
                          </span>
                          <span className="vault-count-pill">{count}</span>
                        </button>
                        <div className="vault-row-actions">
                          <button
                            type="button"
                            className="vault-mini-btn"
                            title={`View ${envMeta?.name || env} metadata & details`}
                            onClick={() => void handleViewEnvironment(env)}
                          >
                            <IconEye size={12} />
                          </button>
                          {canManageEnvs && (
                            <button
                              type="button"
                              className="vault-mini-btn"
                              title={`Rename / Edit ${envMeta?.name || env}`}
                              onClick={() => void openEditEnvironmentBySlug(env)}
                            >
                              <IconPencil size={12} />
                            </button>
                          )}
                          {canDeleteEnvs && (
                            <button
                              type="button"
                              className="vault-mini-btn danger"
                              title={`Delete ${envMeta?.name || env}`}
                              onClick={() => void openDeleteEnvironmentBySlug(env)}
                            >
                              <IconTrash size={12} />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>

                {/* Folders Branch for Active Environment */}
                <div
                  style={{
                    paddingTop: '0.55rem',
                    borderTop: '1px dashed var(--border-subtle)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.35rem',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                      <span
                        aria-hidden
                        style={{
                          width: 22,
                          height: 22,
                          borderRadius: '50%',
                          background: 'linear-gradient(135deg, #2563eb, #38bdf8)',
                          color: '#082f49',
                          fontWeight: 800,
                          fontSize: '0.72rem',
                          display: 'inline-grid',
                          placeItems: 'center',
                          boxShadow: '0 0 10px rgba(56, 189, 248, 0.3)',
                          flexShrink: 0,
                        }}
                      >
                        2
                      </span>
                      <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: '#7dd3fc', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em' }}>
                        Folders in {envDetails.find(e => e.slug === activeEnv)?.name || activeEnv}:
                      </span>
                      <button
                        type="button"
                        onClick={() => setActiveFolder('__ALL__')}
                        className={`vault-scope-btn ${activeFolder === '__ALL__' ? 'accent' : ''}`}
                        style={{ padding: '0.28rem 0.65rem', fontSize: '0.78rem' }}
                      >
                        <IconFolderOpen size={14} />
                        <span>All folders</span>
                      </button>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        onClick={() => setBestPracticesOpen(true)}
                        className="vault-scope-btn"
                        style={{ padding: '0.28rem 0.65rem', fontSize: '0.75rem' }}
                        title="See best-practices examples for environments and service sub-folders"
                      >
                        📘 Best Practices Guide
                      </button>
                      {canManageFolders && (
                        <button
                          type="button"
                          onClick={() => openCreateFolderModal(activeFolder !== '__ALL__' ? activeFolder : '')}
                          className="vault-scope-btn accent"
                          style={{ padding: '0.28rem 0.68rem', fontSize: '0.76rem' }}
                        >
                          <IconFolderPlus size={13} />
                          <span>{activeFolder !== '__ALL__' ? `Subfolder in ${activeFolder.split('/').pop()}` : 'New Folder'}</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {folderTree.length > 0 && (
                    <div className="vault-tree-container">
                      {renderTreeFolderNodes(folderTree, 0)}
                    </div>
                  )}
                </div>
              </>
            )}
          </section>

          {/* Bottom Full-Width Credentials Panel */}
          <div style={{ width: '100%', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
            {/* Search & Type Filters */}
            <div className="card" style={{ padding: '0.75rem 0.9rem', display: 'flex', flexWrap: 'wrap', gap: '0.65rem', alignItems: 'center' }}>
              <div style={{ position: 'relative', flex: '1 1 240px', display: 'flex', alignItems: 'center' }}>
                <span style={{ position: 'absolute', left: 11, color: 'var(--outline)', pointerEvents: 'none', display: 'inline-flex' }}>
                  <IconSearch size={14} />
                </span>
                <input
                  className="form-input"
                  placeholder="Search credentials, folders (e.g. aws/prod), or descriptions…"
                  value={searchQuery}
                  onChange={e => setSearchQuery(e.target.value)}
                  style={{ paddingLeft: 32, height: 38, width: '100%' }}
                />
              </div>
              <SmoothSelect ariaLabel="Filter by credential type"
                value={typeFilter}
                onChange={setTypeFilter}
                searchable
                options={[
                  { value: '__ALL__', label: `All Credential Types (${CREDENTIAL_TYPE_CATALOG.length})` },
                  ...CREDENTIAL_TYPE_CATALOG.map(t => ({
                    value: t.id,
                    label: `${t.emoji} ${t.label}`,
                    group: t.category,
                  })),
                ]}
                style={{ width: 'auto', minWidth: 235 }}
              />
            </div>

            {/* Credentials List Card */}
            <div className="card" style={{ padding: 0, overflow: 'hidden', minHeight: 370, display: 'flex', flexDirection: 'column' }}>
              <div style={{ padding: '0.85rem 1.15rem', borderBottom: '1px solid var(--border-subtle)', background: 'rgba(13, 18, 27, 0.45)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.65rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
                  <span
                    aria-hidden
                    style={{
                      width: 22,
                      height: 22,
                      borderRadius: '50%',
                      background: 'linear-gradient(135deg, #7c3aed, #c084fc)',
                      color: '#2e1065',
                      fontWeight: 800,
                      fontSize: '0.72rem',
                      display: 'inline-grid',
                      placeItems: 'center',
                      boxShadow: '0 0 10px rgba(168, 85, 247, 0.3)',
                      flexShrink: 0,
                    }}
                  >
                    3
                  </span>
                  <span style={{ width: 8, height: 8, borderRadius: '50%', background: envDetails.find(e => e.slug === activeEnv)?.color || '#2dd4bf', display: 'inline-block' }} />
                  <div style={{ fontSize: '0.92rem', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      onClick={() => setActiveFolder('__ALL__')}
                      style={{ background: 'none', border: 'none', padding: 0, cursor: 'pointer', color: activeFolder === '__ALL__' ? '#fff' : 'var(--on-surface-variant)', fontWeight: 600, fontSize: '0.92rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                    >
                      <span>{getEnvIcon(activeEnv, envDetails.find(e => e.slug === activeEnv)?.icon)}</span>
                      <span>{envDetails.find(e => e.slug === activeEnv)?.name || activeEnv}</span>
                    </button>
                    {activeFolder !== '__ALL__' &&
                      activeFolder.split('/').map((seg, idx, arr) => {
                        const segPath = arr.slice(0, idx + 1).join('/');
                        const isLast = idx === arr.length - 1;
                        return (
                          <span key={segPath} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
                            <span style={{ color: 'var(--outline)' }}>/</span>
                            <button
                              type="button"
                              onClick={() => setActiveFolder(segPath)}
                              style={{
                                background: 'none',
                                border: 'none',
                                padding: 0,
                                cursor: 'pointer',
                                fontFamily: 'var(--font-mono)',
                                fontSize: '0.86rem',
                                fontWeight: isLast ? 700 : 500,
                                color: isLast ? 'var(--primary)' : 'var(--on-surface-variant)',
                              }}
                            >
                              {seg}
                            </button>
                          </span>
                        );
                      })}
                  </div>
                  <span className="badge badge-primary" style={{ fontSize: '0.68rem', padding: '0.18rem 0.55rem' }}>
                    {filteredCredentials.length} {filteredCredentials.length === 1 ? 'item' : 'items'}
                  </span>
                </div>

                <div style={{ display: 'inline-flex', gap: '0.35rem', flexWrap: 'wrap', alignItems: 'center' }}>
                  {activeFolder === '__ALL__' ? (
                    <>
                      {canManageFolders && (
                        <button type="button" className="vault-scope-btn accent" onClick={() => openCreateFolderModal('')}>
                          <IconFolderPlus size={13} /> New Folder
                        </button>
                      )}
                      <button type="button" className="vault-scope-btn" onClick={() => void handleViewEnvironment(activeEnv)}>
                        <IconEye size={13} /> Details
                      </button>
                      {canExportCreds && (
                        <button
                          type="button"
                          className="vault-scope-btn"
                          disabled={vaultReadOnlyMode}
                          onClick={() => openExport('ENVIRONMENT')}
                        >
                          <IconDownload size={13} /> Export
                        </button>
                      )}
                      {canManageEnvs && (
                        <button type="button" className="vault-scope-btn" onClick={() => void openEditEnvironmentBySlug(activeEnv)}>
                          <IconPencil size={13} /> Edit
                        </button>
                      )}
                      {canDeleteEnvs && (
                        <button type="button" className="vault-scope-btn danger" onClick={() => void openDeleteEnvironmentBySlug(activeEnv)}>
                          <IconTrash size={13} /> Delete
                        </button>
                      )}
                    </>
                  ) : (
                    <>
                      {canManageFolders && (
                        <button type="button" className="vault-scope-btn accent" onClick={() => openCreateFolderModal(activeFolder)}>
                          <IconFolderPlus size={13} /> Subfolder
                        </button>
                      )}
                      <button type="button" className="vault-scope-btn" onClick={() => void handleViewFolder(activeFolder)}>
                        <IconEye size={13} /> Details
                      </button>
                      {canExportCreds && (
                        <button
                          type="button"
                          className="vault-scope-btn"
                          disabled={vaultReadOnlyMode}
                          onClick={() => openExport('FOLDER')}
                        >
                          <IconDownload size={13} /> Export
                        </button>
                      )}
                      {canManageFolders && (
                        <button type="button" className="vault-scope-btn" onClick={() => void openEditFolderByPath(activeFolder)}>
                          <IconPencil size={13} /> Rename
                        </button>
                      )}
                      {canGiveShares && (
                        <button type="button" className="vault-scope-btn accent" onClick={() => setFolderShareOpen(true)}>
                          <IconShare size={13} /> Share
                        </button>
                      )}
                      {canDeleteFolders && (
                        <button type="button" className="vault-scope-btn danger" onClick={() => void openDeleteFolderByPath(activeFolder)}>
                          <IconTrash size={13} /> Delete
                        </button>
                      )}
                    </>
                  )}
                </div>
              </div>

              {immediateSubfoldersInActive.length > 0 && (
                <div style={{ padding: '0.55rem 1.15rem', borderBottom: '1px solid var(--border-subtle)', background: 'var(--surface-container-low)', display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                  <span style={{ fontSize: '0.7rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>Subfolders:</span>
                  {immediateSubfoldersInActive.map(sub => {
                    const seg = sub.slice(activeFolder.length + 1);
                    return (
                      <button
                        key={sub}
                        type="button"
                        className="vault-scope-btn"
                        style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}
                        onClick={() => setActiveFolder(sub)}
                      >
                        <VaultFolderIcon size="xs" open />
                        <span>{seg}</span>
                      </button>
                    );
                  })}
                </div>
              )}

              {selectedSecretIds.length > 0 && (
                <div
                  style={{
                    padding: '0.6rem 1.15rem',
                    borderBottom: '1px solid rgba(45, 212, 191, 0.35)',
                    background: 'rgba(13, 148, 136, 0.14)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '0.6rem',
                    flexWrap: 'wrap',
                  }}
                >
                  <span style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--primary)' }}>
                    ✓ {selectedSecretIds.length} credential(s) selected
                  </span>
                  <div style={{ display: 'inline-flex', gap: '0.45rem', flexWrap: 'wrap' }}>
                    {selectedSecretIds.length < Math.min(filteredCredentials.length, api.MAX_SELECTED) && (
                      <button
                        type="button"
                        className="vault-scope-btn"
                        disabled={bulkBusy}
                        onClick={() => setSelectedSecretIds(filteredCredentials.slice(0, api.MAX_SELECTED).map(c => c.id))}
                      >
                        Select {filteredCredentials.length > api.MAX_SELECTED ? `the first ${api.MAX_SELECTED}` : `all ${filteredCredentials.length}`}
                      </button>
                    )}
                    {canManageCreds && (
                      <button
                        type="button"
                        className="vault-scope-btn accent"
                        disabled={bulkBusy}
                        onClick={() => {
                          setBulkMoveTarget(activeFolder !== '__ALL__' ? activeFolder : '');
                          setBulkMoveOpen(true);
                        }}
                      >
                        <VaultFolderIcon size="xs" open active />
                        <span>Move to Folder</span>
                      </button>
                    )}
                    {canExportCreds && (
                      <button
                        type="button"
                        className="vault-scope-btn accent"
                        disabled={bulkBusy || vaultReadOnlyMode}
                        onClick={() => openExport('CREDENTIALS')}
                      >
                        📤 Export Selected
                      </button>
                    )}
                    {canDeleteCreds && (
                      <button
                        type="button"
                        className="vault-scope-btn danger"
                        disabled={bulkBusy}
                        onClick={() => void handleBulkDelete()}
                      >
                        🗑️ Move Selected to Trash
                      </button>
                    )}
                    <button
                      type="button"
                      className="vault-scope-btn"
                      disabled={bulkBusy}
                      onClick={() => setSelectedSecretIds([])}
                    >
                      Clear
                    </button>
                  </div>
                </div>
              )}

              {loading ? (
                <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 'var(--space-2xl)', color: 'var(--outline)', fontSize: '0.85rem' }}>
                  Decrypting vault index…
                </div>
              ) : filteredCredentials.length === 0 ? (
                <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', padding: '2.75rem 1.5rem', textAlign: 'center' }}>
                  <div
                    style={{
                      width: 56,
                      height: 56,
                      borderRadius: '16px',
                      background: 'radial-gradient(circle at center, rgba(45, 212, 191, 0.16) 0%, rgba(15, 23, 42, 0.6) 75%)',
                      border: '1px solid rgba(45, 212, 191, 0.28)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontSize: '1.5rem',
                      marginBottom: '0.9rem',
                    }}
                  >
                    🔐
                  </div>
                  <div style={{ fontWeight: 600, fontSize: '0.98rem', color: '#fff' }}>
                    No credentials in {envDetails.find(e => e.slug === activeEnv)?.name || activeEnv}
                    {activeFolder !== '__ALL__' ? ` / ${activeFolder}` : ''}
                  </div>
                  <p style={{ fontSize: '0.81rem', color: 'var(--on-surface-variant)', marginTop: 6, maxWidth: 440 }}>
                    Store encrypted API keys, cloud IAM secrets, databases, SSH keys, or .env pairs isolated inside this scope.
                  </p>
                  <div style={{ display: 'flex', gap: '0.55rem', marginTop: '1.15rem', flexWrap: 'wrap', justifyContent: 'center' }}>
                    {canManageCreds && (
                      <>
                        <button type="button" className="btn btn-primary" style={{ padding: '0.45rem 0.9rem', fontSize: '0.8rem' }} onClick={openCreateModal}>
                          + Add Credential
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ padding: '0.45rem 0.9rem', fontSize: '0.8rem' }}
                          disabled={vaultReadOnlyMode}
                          onClick={openImport}
                        >
                          📥 Import from a File
                        </button>
                      </>
                    )}
                    {canManageFolders && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ padding: '0.45rem 0.9rem', fontSize: '0.8rem' }}
                        onClick={() => openCreateFolderModal(activeFolder !== '__ALL__' ? activeFolder : '')}
                      >
                        <IconFolderPlus size={14} /> {activeFolder !== '__ALL__' ? 'Create Subfolder' : 'Create Folder'}
                      </button>
                    )}
                  </div>
                </div>
              ) : credViewMode === 'card' ? (
                <div className="entity-cards-grid" style={{ padding: '1rem' }}>
                  {paginatedCredentials.map(item => {
                    const typeDef = getCredentialTypeDef(item.credentialType);
                    const age = formatAgeLabel(item.updatedAt, now);
                    const rotBadge = getRotationBadge(item.updatedAt, item.metadata, now);
                    const isChecked = selectedSecretIds.includes(item.id);
                    return (
                      <div key={item.id} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.5rem', borderColor: isChecked ? 'var(--primary)' : undefined }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.45rem' }}>
                          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.45rem', minWidth: 0 }}>
                            <input
                              type="checkbox"
                              checked={isChecked}
                              onChange={() => toggleSelectSecret(item.id)}
                              aria-label={`Select ${item.name}`}
                              style={{ marginTop: 3, cursor: 'pointer' }}
                            />
                            <div style={{ minWidth: 0 }}>
                              <div style={{ fontWeight: 700, fontFamily: 'var(--font-mono)', fontSize: '0.86rem', color: '#fff', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                {item.name}
                              </div>
                              <div style={{ fontSize: '0.72rem', color: 'var(--outline)', marginTop: 2 }}>
                                {item.folderPath ? <FolderInlineLabel open>{item.folderPath}</FolderInlineLabel> : `🌿 ${item.environment}`}
                              </div>
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => openHistoryModal(item)}
                            className="badge badge-primary"
                            style={{ cursor: 'pointer', flexShrink: 0 }}
                            title="View versions"
                          >
                            v{item.version}
                          </button>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.4rem', flexWrap: 'wrap' }}>
                          <span
                            className="badge"
                            style={{
                              background: 'var(--surface-container-high)',
                              border: '1px solid var(--border-strong)',
                              color: typeDef.color,
                              fontSize: '0.71rem',
                            }}
                          >
                            {typeDef.emoji} {typeDef.shortLabel}
                          </span>
                          <span style={{ fontSize: '0.71rem', color: item.isShared ? 'var(--primary)' : rotBadge?.overdue ? 'var(--error)' : age.stale ? 'var(--tertiary)' : 'var(--outline)' }}>
                            {item.isShared ? `🔗 Shared (${item.sharedCount})` : rotBadge ? rotBadge.text : age.label}
                          </span>
                        </div>
                        {item.description && (
                          <div style={{ fontSize: '0.74rem', color: 'var(--on-surface-variant)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {item.description}
                          </div>
                        )}
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.32rem', marginTop: 'auto', paddingTop: '0.45rem', borderTop: '1px solid var(--border-subtle)' }}>
                          {canRevealCreds && (
                            <button type="button" className="vault-scope-btn" onClick={() => handleReveal(item)}>
                              <IconEye size={13} /> Reveal
                            </button>
                          )}
                          {canEditCreds && (
                            <button type="button" className="vault-scope-btn" onClick={() => openEditModal(item)}>
                              <IconPencil size={13} /> Edit
                            </button>
                          )}
                          <button type="button" className="vault-scope-btn" onClick={() => openHistoryModal(item)}>
                            History
                          </button>
                          {canShareCreds && (
                            <button type="button" className="vault-scope-btn accent" onClick={() => openShareModal(item)}>
                              <IconShare size={13} /> Share
                            </button>
                          )}
                          {canDeleteCreds && (
                            <button type="button" className="vault-scope-btn danger" onClick={() => handleDelete(item)} title={`Delete ${item.name}`}>
                              <IconTrash size={13} /> Delete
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
                        <th style={{ width: 32 }}>
                          <input
                            type="checkbox"
                            checked={
                              paginatedCredentials.length > 0 &&
                              paginatedCredentials.every(c => selectedSecretIds.includes(c.id))
                            }
                            onChange={e => {
                              if (e.target.checked) {
                                setSelectedSecretIds(prev => Array.from(new Set([...prev, ...paginatedCredentials.map(c => c.id)])));
                              } else {
                                const pageSet = new Set(paginatedCredentials.map(c => c.id));
                                setSelectedSecretIds(prev => prev.filter(id => !pageSet.has(id)));
                              }
                            }}
                            aria-label="Select all on page"
                          />
                        </th>
                        <th style={{ minWidth: 180 }}>Credential</th>
                        <th>Type</th>
                        <th>Folder / Server</th>
                        <th style={{ whiteSpace: 'nowrap' }}>Sharing</th>
                        <th>Age / Ver</th>
                        <th style={{ textAlign: 'right' }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {paginatedCredentials.map(item => {
                        const typeDef = getCredentialTypeDef(item.credentialType);
                        const age = formatAgeLabel(item.updatedAt, now);
                        const rotBadge = getRotationBadge(item.updatedAt, item.metadata, now);
                        const isChecked = selectedSecretIds.includes(item.id);
                        return (
                          <tr key={item.id}>
                            <td>
                              <input
                                type="checkbox"
                                checked={isChecked}
                                onChange={() => toggleSelectSecret(item.id)}
                                aria-label={`Select ${item.name}`}
                              />
                            </td>
                            <td>
                              <div style={{ fontWeight: 600, fontFamily: 'var(--font-mono)', fontSize: '0.84rem', color: '#fff' }}>
                                {item.name}
                              </div>
                              {rotBadge && (
                                <div style={{ fontSize: '0.7rem', color: rotBadge.overdue ? 'var(--error)' : 'var(--tertiary)', marginTop: 2, fontWeight: 600 }}>
                                  {rotBadge.text}
                                </div>
                              )}
                              {item.description && (
                                <div style={{ fontSize: '0.74rem', color: 'var(--outline)', marginTop: 2 }}>
                                  {item.description}
                                </div>
                              )}
                            </td>
                            <td>
                              <span
                                className="badge"
                                style={{
                                  background: 'var(--surface-container-high)',
                                  border: '1px solid var(--border-strong)',
                                  color: typeDef.color,
                                  whiteSpace: 'nowrap',
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '0.32rem',
                                }}
                              >
                                <span>{typeDef.emoji}</span>
                                <span>{typeDef.shortLabel}</span>
                              </span>
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem', color: 'var(--on-surface-variant)', whiteSpace: 'nowrap' }}>
                              {item.folderPath ? <FolderInlineLabel open>{item.folderPath}</FolderInlineLabel> : '—'}
                            </td>
                            <td style={{ whiteSpace: 'nowrap' }}>
                              {item.isShared ? (
                                <span
                                  className="badge"
                                  title="Micro-shared with specific user(s)"
                                  style={{
                                    background: 'rgba(45, 212, 191, 0.14)',
                                    color: 'var(--primary)',
                                    border: '1px solid rgba(45, 212, 191, 0.4)',
                                    whiteSpace: 'nowrap',
                                  }}
                                >
                                  🔗 Shared ({item.sharedCount})
                                </span>
                              ) : (
                                <span style={{ fontSize: '0.75rem', color: 'var(--outline)' }}>Private</span>
                              )}
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', whiteSpace: 'nowrap' }}>
                              <button
                                type="button"
                                onClick={() => openHistoryModal(item)}
                                title="View versions or reactivate a prior version"
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: 5,
                                  padding: '2px 7px',
                                  borderRadius: 999,
                                  background: 'rgba(45, 212, 191, 0.12)',
                                  border: '1px solid rgba(45, 212, 191, 0.3)',
                                  color: 'var(--primary)',
                                  fontFamily: 'var(--font-mono)',
                                  fontSize: '0.7rem',
                                  cursor: 'pointer',
                                  whiteSpace: 'nowrap',
                                }}
                              >
                                <span>v{item.version}</span>
                                <span style={{ fontSize: '0.62rem', opacity: 0.85 }}>Active</span>
                              </button>
                              <div style={{ fontSize: '0.68rem', color: age.stale ? 'var(--tertiary)' : 'var(--outline)', marginTop: 2 }}>
                                {age.label}
                              </div>
                            </td>
                            <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                              <div style={{ display: 'inline-flex', gap: '0.35rem', flexWrap: 'nowrap', justifyContent: 'flex-end', alignItems: 'center' }}>
                                {canRevealCreds && (
                                  <button type="button" className="vault-scope-btn" style={{ whiteSpace: 'nowrap' }} onClick={() => handleReveal(item)}>
                                    <IconEye size={13} /> Reveal
                                  </button>
                                )}
                                {canEditCreds && (
                                  <button type="button" className="vault-scope-btn" style={{ whiteSpace: 'nowrap' }} onClick={() => openEditModal(item)}>
                                    <IconPencil size={13} /> Edit
                                  </button>
                                )}
                                <button type="button" className="vault-scope-btn" style={{ whiteSpace: 'nowrap' }} onClick={() => openHistoryModal(item)}>
                                  History
                                </button>
                                {canShareCreds && (
                                  <button type="button" className="vault-scope-btn accent" style={{ whiteSpace: 'nowrap' }} onClick={() => openShareModal(item)}>
                                    <IconShare size={13} /> Share
                                  </button>
                                )}
                                {canDeleteCreds && (
                                  <button type="button" className="vault-scope-btn danger" style={{ whiteSpace: 'nowrap' }} onClick={() => handleDelete(item)} title={`Delete ${item.name}`}>
                                    <IconTrash size={13} /> Delete
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              {filteredCredentials.length > 0 && (
                <div
                  style={{
                    marginTop: 'auto',
                    padding: '0.75rem 1.15rem',
                    borderTop: '1px solid var(--border-subtle)',
                    background: 'rgba(13, 18, 27, 0.45)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: '0.65rem',
                    fontSize: '0.76rem',
                    color: 'var(--on-surface-variant)',
                  }}
                >
                  <div>
                    Showing{' '}
                    <strong style={{ color: '#fff' }}>
                      {(safeVaultPage - 1) * vaultPageSize + 1}–{Math.min(safeVaultPage * vaultPageSize, filteredCredentials.length)}
                    </strong>{' '}
                    of <strong style={{ color: '#fff' }}>{filteredCredentials.length}</strong> credentials
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                    <SmoothSelect ariaLabel="Credentials per page"
                      compact
                      value={String(vaultPageSize)}
                      onChange={v => setVaultPageSize(Number(v) || 25)}
                      options={[
                        { value: '25', label: '25 / page' },
                        { value: '50', label: '50 / page' },
                        { value: '100', label: '100 / page' },
                      ]}
                      style={{ width: 'auto', minWidth: 112 }}
                    />
                    <button
                      type="button"
                      className="vault-scope-btn"
                      disabled={safeVaultPage <= 1}
                      onClick={() => setVaultPage(p => Math.max(1, p - 1))}
                    >
                      ‹ Prev
                    </button>
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', padding: '0 4px' }}>
                      {safeVaultPage} / {totalVaultPages}
                    </span>
                    <button
                      type="button"
                      className="vault-scope-btn"
                      disabled={safeVaultPage >= totalVaultPages}
                      onClick={() => setVaultPage(p => Math.min(totalVaultPages, p + 1))}
                    >
                      Next ›
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Create / Edit Typed Credential Modal */}
      {editorMode !== 'closed' && (
        <ModalOverlay onClose={() => setEditorMode('closed')}>
          <Modal style={{ maxWidth: 780 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '1rem', marginBottom: 'var(--space-md)' }}>
              <div>
                <h3 style={{ marginBottom: 4 }}>
                  {editorMode === 'create'
                    ? `➕ Add Credential (${getEnvIcon(formEnv, envDetails.find(e => e.slug === formEnv)?.icon)} ${envDetails.find(e => e.slug === formEnv)?.name || formEnv})`
                    : `✏️ Edit ${editingSecret?.name}`}
                </h3>
                <p style={{ fontSize: '0.8rem', color: 'var(--outline)', margin: 0 }}>
                  Encrypted in RAM with a unique AES-256-GCM DEK wrapped by the master KEK.
                </p>
              </div>
              <CloseButton onClick={() => setEditorMode('closed')} />
            </div>

            <form onSubmit={handleSaveCredential} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.4rem', marginBottom: 6 }}>
                  <div className="form-label" id="new-credential-type" style={{ margin: 0 }}>
                    Credential Type ({CREDENTIAL_TYPE_CATALOG.length} supported)
                  </div>
                  <div style={{ display: 'flex', gap: '0.25rem', flexWrap: 'wrap' }}>
                    {['ALL', 'Cloud', 'Database', 'DevOps', 'Access', 'App'].map(cat => (
                      <button
                        key={cat}
                        type="button"
                        aria-pressed={formTypeCategory === cat}
                        onClick={() => setFormTypeCategory(cat)}
                        style={{
                          padding: '0.15rem 0.5rem',
                          borderRadius: 999,
                          border: formTypeCategory === cat ? '1px solid var(--primary)' : '1px solid var(--border-subtle)',
                          background: formTypeCategory === cat ? 'rgba(45, 212, 191, 0.16)' : 'transparent',
                          color: formTypeCategory === cat ? 'var(--primary)' : 'var(--outline)',
                          fontSize: '0.68rem',
                          cursor: 'pointer',
                        }}
                      >
                        {cat === 'ALL' ? `All (${CREDENTIAL_TYPE_CATALOG.length})` : cat}
                      </button>
                    ))}
                  </div>
                </div>
                <div
                  role="group"
                  aria-labelledby="new-credential-type"
                  className="credential-type-scroll"
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fill, minmax(128px, 1fr))',
                    gap: '0.38rem',
                    maxHeight: 184,
                    padding: '0.45rem',
                    paddingRight: '0.55rem',
                    borderRadius: 'var(--radius-md)',
                    border: '1px solid var(--border-subtle)',
                    background: 'rgba(10, 17, 29, 0.55)',
                  }}
                >
                  {filteredTypeCatalog.map(t => (
                    <button
                      key={t.id}
                      type="button"
                      aria-pressed={formType === t.id}
                      onClick={() => setFormType(t.id)}
                      style={{
                        padding: '0.4rem 0.5rem',
                        borderRadius: 'var(--radius-md)',
                        border: formType === t.id ? `1px solid ${t.color}` : '1px solid var(--border-subtle)',
                        background: formType === t.id ? 'rgba(45, 212, 191, 0.12)' : 'var(--surface-container-low)',
                        color: formType === t.id ? '#fff' : 'var(--on-surface-variant)',
                        fontSize: '0.73rem',
                        textAlign: 'left',
                        cursor: 'pointer',
                        whiteSpace: 'nowrap',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                      }}
                    >
                      {t.emoji} {t.shortLabel}
                    </button>
                  ))}
                </div>
              </div>

              {/* Target Location: Environment -> Hierarchical Folder / Subfolder */}
              <div style={{ padding: '0.75rem', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '0.55rem' }}>
                  <div>
                    <label htmlFor="new-credential-environment" className="form-label">Environment *</label>
                    <SmoothSelect id="new-credential-environment"
                      value={formEnv}
                      onChange={val => {
                        setFormEnv(val);
                        setFormTopFolder('');
                        setFormSubFolder('');
                        setFormFolder('');
                      }}
                      options={environments.map(slug => {
                        const meta = envDetails.find(ed => ed.slug === slug);
                        return {
                          value: slug,
                          label: `${getEnvIcon(slug, meta?.icon)} ${meta?.name || slug}`,
                        };
                      })}
                    />
                  </div>
                  <div>
                    <label htmlFor="new-credential-folder-subfolder" className="form-label">Folder / Subfolder</label>
                    <FolderTreePicker id="new-credential-folder-subfolder"
                      disabled={loadingModalFolders}
                      paths={[
                        ...modalFolders.map(f => f.path),
                        ...(formEnv === activeEnv ? foldersInEnv : []),
                      ]}
                      value={formTopFolder === '__CUSTOM__' ? '' : resolvedFormFolder}
                      customSelected={formTopFolder === '__CUSTOM__'}
                      allowCustomOption
                      customOptionLabel="Custom / New folder path…"
                      rootLabel="/ (Environment Root)"
                      onChange={nextPath => {
                        if (nextPath === '__CUSTOM__') {
                          setFormTopFolder('__CUSTOM__');
                          setFormSubFolder('');
                        } else {
                          applyFolderSelectionState(nextPath);
                        }
                      }}
                    />
                  </div>
                </div>

                {formTopFolder === '__CUSTOM__' && (
                  <div>
                    <label htmlFor="new-credential-custom-folder-subfolder-path" className="form-label">Custom Folder / Subfolder Path</label>
                    <input id="new-credential-custom-folder-subfolder-path"
                      className="form-input"
                      placeholder="e.g. server-9/db or aws/prod/rds"
                      value={formFolder}
                      onChange={e => setFormFolder(e.target.value)}
                    />
                  </div>
                )}

                <div style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)' }}>
                  Target path: {getEnvIcon(formEnv, envDetails.find(e => e.slug === formEnv)?.icon)}{' '}
                  {envDetails.find(e => e.slug === formEnv)?.name || formEnv}
                  {resolvedFormFolder ? ` / ${resolvedFormFolder}` : ' / (Root)'}
                </div>
              </div>

              {editorMode === 'create' && formType === 'ENV_VAR' ? (
                <>
                  <div>
                    <label htmlFor="new-credential-description" className="form-label">Description (optional)</label>
                    <textarea id="new-credential-description"
                      className="form-input"
                      rows={3}
                      style={{ resize: 'both', maxWidth: '100%', minHeight: '5rem' }}
                      placeholder="Environment variables for service, rotation notes, or server context..."
                      value={formDescription}
                      onChange={e => setFormDescription(e.target.value)}
                    />
                  </div>

                  <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 'var(--space-md)', display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.45rem' }}>
                      <div style={{ fontSize: '0.84rem', fontWeight: 600, color: activeTypeDef.color }}>
                        {activeTypeDef.emoji} Environment Variable Key-Value Pairs
                      </div>
                      <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ padding: '0.32rem 0.65rem', fontSize: '0.74rem' }}
                          onClick={() => setShowInlineEnvImport(prev => !prev)}
                        >
                          📥 Import .env
                        </button>
                        {canExportCreds && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '0.32rem 0.65rem', fontSize: '0.74rem' }}
                            onClick={openEnvFileExport}
                          >
                            📤 Export .env
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ padding: '0.32rem 0.7rem', fontSize: '0.76rem', borderColor: 'rgba(45, 212, 191, 0.4)', color: 'var(--primary)' }}
                          onClick={() => setEnvPairs(prev => [...prev, { key: '', value: '' }])}
                        >
                          + Add Key-Value Pair
                        </button>
                      </div>
                    </div>

                    {showInlineEnvImport && (
                      <div style={{ padding: '0.75rem', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', border: '1px solid rgba(45, 212, 191, 0.35)', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.4rem' }}>
                          <span style={{ fontSize: '0.75rem', color: 'var(--on-surface-variant)' }}>
                            Paste <code>KEY=VALUE</code> lines or load a <code>.env</code> file into pairs below:
                          </span>
                          <label className="btn btn-ghost" style={{ padding: '0.22rem 0.55rem', fontSize: '0.72rem', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                            <VaultFolderIcon size="xs" open />
                            <span>Choose .env File</span>
                            <input
                              type="file"
                              accept=".env,.txt,text/plain"
                              style={{ display: 'none' }}
                              onChange={e => {
                                const file = e.target.files?.[0];
                                if (!file) return;
                                const reader = new FileReader();
                                reader.onload = () => {
                                  const txt = String(reader.result || '');
                                  setImportText(txt);
                                  handleApplyImportedEnvLines(txt);
                                };
                                reader.readAsText(file);
                                e.target.value = '';
                              }}
                            />
                          </label>
                        </div>
                        <textarea
                          className="form-input"
                          rows={5}
                          placeholder={'DATABASE_URL=postgres://localhost/mydb\nAPI_KEY=sk-dev-xxx\nAUTH_SECRET=random-dev-key'}
                          value={importText}
                          onChange={e => setImportText(e.target.value)}
                          style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                        />
                        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.4rem' }}>
                          <button type="button" className="btn btn-ghost" style={{ padding: '0.28rem 0.65rem', fontSize: '0.74rem' }} onClick={() => setShowInlineEnvImport(false)}>
                            Cancel
                          </button>
                          <button
                            type="button"
                            className="btn btn-primary"
                            style={{ padding: '0.28rem 0.75rem', fontSize: '0.74rem' }}
                            disabled={!importText.trim()}
                            onClick={() => handleApplyImportedEnvLines()}
                          >
                            Load into Key-Value Pairs
                          </button>
                        </div>
                      </div>
                    )}

                    {envPairs.map((pair, idx) => (
                      <div
                        key={idx}
                        style={{
                          display: 'grid',
                          gridTemplateColumns: envPairs.length > 1 ? '1fr 1.4fr auto auto' : '1fr 1.4fr auto',
                          gap: '0.45rem',
                          alignItems: 'center',
                        }}
                      >
                        <input
                          className="form-input"
                          placeholder="KEY (e.g. DATABASE_URL)"
                          value={pair.key}
                          onChange={e => {
                            const val = e.target.value;
                            setEnvPairs(prev => prev.map((row, i) => (i === idx ? { ...row, key: val } : row)));
                          }}
                          style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}
                          required
                        />
                        <input
                          className="form-input"
                          placeholder="VALUE (e.g. postgres://localhost/mydb)"
                          value={pair.value}
                          onChange={e => {
                            const val = e.target.value;
                            setEnvPairs(prev => prev.map((row, i) => (i === idx ? { ...row, value: val } : row)));
                          }}
                          style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}
                          required
                        />
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ padding: '0.42rem 0.55rem', fontSize: '0.74rem' }}
                          title="Generate random secret value"
                          onClick={() => {
                            const gen = generateStrongSecret(32);
                            setEnvPairs(prev => prev.map((row, i) => (i === idx ? { ...row, value: gen } : row)));
                          }}
                        >
                          🎲
                        </button>
                        {envPairs.length > 1 && (
                          <CloseButton
                            onClick={() => setEnvPairs(prev => prev.filter((_, i) => i !== idx))}
                            label="Remove pair"
                            size={13}
                          />
                        )}
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <>
                  <div>
                    <label htmlFor="credential-name" className="form-label">Credential Name *</label>
                    <input id="credential-name"
                      className="form-input"
                      placeholder="e.g. DATABASE_URL or readonly-user"
                      value={formName}
                      onChange={e => setFormName(e.target.value)}
                      disabled={editorMode === 'edit'}
                      required
                    />
                  </div>

                  <div>
                    <label htmlFor="credential-description" className="form-label">Description (optional)</label>
                    <textarea id="credential-description"
                      className="form-input"
                      rows={3}
                      style={{ resize: 'both', maxWidth: '100%', minHeight: '5rem' }}
                      placeholder="Read-only replica credentials for analytics server..."
                      value={formDescription}
                      onChange={e => setFormDescription(e.target.value)}
                    />
                  </div>

                  <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 'var(--space-md)', display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.4rem' }}>
                      <div style={{ fontSize: '0.82rem', fontWeight: 600, color: activeTypeDef.color }}>
                        {activeTypeDef.emoji} {activeTypeDef.label} Fields
                      </div>
                      <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                        {formType === 'ENV_VAR' && canExportCreds && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '0.28rem 0.65rem', fontSize: '0.74rem' }}
                            onClick={openEnvFileExport}
                          >
                            📤 Export .env
                          </button>
                        )}
                        {formType === 'SSH_KEY' && (
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '0.28rem 0.65rem', fontSize: '0.74rem', color: 'var(--primary)' }}
                            onClick={handleGenerateSshKeypair}
                            disabled={generatingSsh}
                          >
                            {generatingSsh ? 'Generating…' : '🔑 Generate Ed25519 Key'}
                          </button>
                        )}
                      </div>
                    </div>

                    {formFieldDefs.map(field => {
                      const isSecret = field.type === 'password';
                      const showPlain = !!maskedInputs[field.key];
                      return (
                        <div key={field.key}>
                          <label htmlFor={`credential-field-${field.key}`} className="form-label">
                            {field.label} {field.required ? '*' : ''}
                          </label>
                          {field.type === 'textarea' ? (
                            <textarea
                              id={`credential-field-${field.key}`}
                              className="form-input"
                              rows={3}
                              placeholder={field.placeholder}
                              value={formFields[field.key] || ''}
                              onChange={e => setFormFields(prev => ({ ...prev, [field.key]: e.target.value }))}
                              style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                            />
                          ) : (
                            <div style={{ display: 'flex', gap: '0.4rem' }}>
                              <input
                                id={`credential-field-${field.key}`}
                                className="form-input"
                                type={isSecret && !showPlain ? 'password' : field.type === 'number' ? 'number' : 'text'}
                                placeholder={field.placeholder}
                                value={formFields[field.key] || ''}
                                onChange={e => setFormFields(prev => ({ ...prev, [field.key]: e.target.value }))}
                                style={{ fontFamily: isSecret ? 'var(--font-mono)' : undefined }}
                              />
                              {isSecret && (
                                <>
                                  <button
                                    type="button"
                                    className="btn btn-ghost"
                                    style={{ padding: '0.35rem 0.55rem', fontSize: '0.76rem' }}
                                    onClick={() => setMaskedInputs(prev => ({ ...prev, [field.key]: !prev[field.key] }))}
                                    title={showPlain ? 'Hide' : 'Show'}
                                  >
                                    {showPlain ? '🙈' : '👁️'}
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-ghost"
                                    style={{ padding: '0.35rem 0.55rem', fontSize: '0.76rem' }}
                                    onClick={() => setFormFields(prev => ({ ...prev, [field.key]: generateStrongSecret(28) }))}
                                    title="Generate strong secret"
                                  >
                                    🎲
                                  </button>
                                </>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>

                  {editorMode === 'edit' && editingSecret && (
                    <div className="surface-item" style={{ padding: '0.65rem 0.78rem', display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <label htmlFor="credential-version-change-note" className="form-label" style={{ margin: 0 }}>Version Change Note (optional)</label>
                        <span className="badge badge-primary" style={{ fontSize: '0.66rem', fontFamily: 'var(--font-mono)' }}>
                          Current Active: v{editingSecret.version} → Creates &amp; Activates New Version
                        </span>
                      </div>
                      <input id="credential-version-change-note"
                        className="form-input"
                        placeholder="e.g. Rotated API token or updated staging DB host"
                        value={formVersionNote}
                        onChange={e => setFormVersionNote(e.target.value)}
                      />
                    </div>
                  )}
                </>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.25rem' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditorMode('closed')}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? 'Encrypting…' : editorMode === 'create' ? 'Encrypt & Save' : 'Save New Version'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {/* Reveal Modal */}
      {revealed && (
        <ModalOverlay onClose={() => setRevealed(null)}>
          <Modal style={{ maxWidth: 620 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
              <div>
                <h3 style={{ margin: 0 }}>
                  {getCredentialTypeDef(revealed.credentialType).emoji} {revealed.name}
                </h3>
                <div style={{ fontSize: '0.75rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)', marginTop: 2, display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                  <span>🌿 {revealed.environment}</span>
                  {revealed.folderPath && (
                    <>
                      <span>›</span>
                      <FolderInlineLabel open>{revealed.folderPath}</FolderInlineLabel>
                    </>
                  )}
                  <span>· v{revealed.version}</span>
                </div>
              </div>
              <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                {!revealed.payload && (
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ padding: '0.25rem 0.55rem', fontSize: '0.72rem' }}
                    onClick={() => {
                      const next = !resolveRefs;
                      setResolveRefs(next);
                      const matched = credentials.find(c => c.id === revealed.id);
                      if (matched) void handleReveal(matched, next);
                    }}
                  >
                    {resolveRefs ? '✓ Refs Resolved' : 'Resolve ${KEY}'}
                  </button>
                )}
                <span className="badge badge-primary">Memory-Only</span>
                <CloseButton onClick={() => setRevealed(null)} />
              </div>
            </div>

            {secondsLeft > 0 && (
              <div className="badge badge-warning" style={{ marginBottom: '0.75rem' }}>
                ⏱️ Clipboard auto-clear in {secondsLeft}s
              </div>
            )}

            {revealedFields ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                {revealedFields.map(({ key, label, text }) => (
                  <div key={key} style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', padding: '0.6rem 0.75rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>{label}</span>
                      <button type="button" className="btn btn-ghost" style={{ padding: '2px 8px', fontSize: '0.7rem' }} onClick={() => copySecret(text, label)}>
                        Copy
                      </button>
                    </div>
                    <pre style={{ marginTop: 4, fontSize: '0.8rem', fontFamily: 'var(--font-mono)', color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                      {text}
                    </pre>
                  </div>
                ))}
                {connectionCommand && (
                  <div style={{ background: 'var(--surface-container-lowest)', border: '1px solid rgba(45, 212, 191, 0.25)', borderRadius: 'var(--radius-md)', padding: '0.6rem 0.75rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)' }}>⚡ {connectionCommand.label}</span>
                      <button type="button" className="btn btn-ghost" style={{ padding: '2px 8px', fontSize: '0.7rem' }} onClick={() => copySecret(connectionCommand.command, connectionCommand.label)}>
                        Copy Snippet
                      </button>
                    </div>
                    <pre style={{ marginTop: 4, fontSize: '0.76rem', fontFamily: 'var(--font-mono)', color: 'var(--secondary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                      {connectionCommand.command}
                    </pre>
                  </div>
                )}
              </div>
            ) : (
              <div style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', padding: '0.75rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>VALUE</span>
                  <button type="button" className="btn btn-ghost" style={{ padding: '2px 8px', fontSize: '0.7rem' }} onClick={() => copySecret(revealed.value, revealed.name)}>
                    Copy
                  </button>
                </div>
                <pre style={{ marginTop: 6, fontSize: '0.84rem', fontFamily: 'var(--font-mono)', color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                  {revealed.value}
                </pre>
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 'var(--space-md)' }}>
              <button type="button" className="btn btn-primary" onClick={() => setRevealed(null)}>
                Close &amp; Clear
              </button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Version History & Activation Modal */}
      {historyTarget && (
        <ModalOverlay onClose={() => setHistoryTarget(null)}>
          <Modal style={{ maxWidth: 660 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <div>
                <h3 style={{ marginBottom: 4 }}>Version History · {historyTarget.name}</h3>
                <p style={{ fontSize: '0.78rem', color: 'var(--outline)', margin: 0 }}>
                  Active version: <strong style={{ color: 'var(--primary)' }}>v{historyTarget.version}</strong> · {versions.length} stored version(s). Every edit creates &amp; activates a new version; you can inspect or reactivate any prior version anytime.
                </p>
              </div>
              <CloseButton onClick={() => setHistoryTarget(null)} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem', maxHeight: '58vh', overflowY: 'auto' }}>
              {versions.map(v => {
                const isVersionActive = v.isActive ?? v.version === historyTarget.version;
                const isInspecting = inspectedVersion?.version === v.version;
                return (
                  <div
                    key={v.id}
                    className={`surface-item ${isVersionActive ? 'is-active' : ''}`}
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.5rem',
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: '0.6rem',
                        flexWrap: 'wrap',
                      }}
                    >
                      <div>
                        <div style={{ fontWeight: 600, fontSize: '0.86rem', display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                          <span style={{ fontFamily: 'var(--font-mono)' }}>v{v.version}</span>
                          {isVersionActive ? (
                            <span className="badge badge-success">Active</span>
                          ) : (
                            <span className="badge" style={{ fontSize: '0.66rem', color: 'var(--outline)' }}>Inactive</span>
                          )}
                          <span style={{ fontSize: '0.7rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>
                            {v.credentialType}
                          </span>
                        </div>
                        <div style={{ fontSize: '0.72rem', color: 'var(--outline)', marginTop: 3 }}>
                          {v.changeNote || 'Snapshot'} · {v.createdByEmail || 'system'} · {new Date(v.createdAt).toLocaleString()}
                        </div>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                        {canRevealCreds && (
                          <button
                            type="button"
                            className="vault-scope-btn"
                            onClick={() => handleInspectVersion(v.version)}
                            disabled={inspectingVersion === v.version}
                          >
                            {inspectingVersion === v.version ? 'Decrypting…' : isInspecting ? 'Hide Value' : 'Inspect'}
                          </button>
                        )}
                        {!isVersionActive && canRotateCreds && (
                          <button
                            type="button"
                            className="vault-scope-btn accent"
                            onClick={() => handleActivateVersion(v.version)}
                            disabled={rollingBack === v.version}
                          >
                            {rollingBack === v.version ? 'Activating…' : `Reactivate v${v.version}`}
                          </button>
                        )}
                      </div>
                    </div>

                    {isInspecting && inspectedVersion && (
                      <div
                        style={{
                          padding: '0.55rem 0.7rem',
                          borderRadius: 6,
                          background: '#060c14',
                          border: '1px solid var(--border-subtle)',
                          fontFamily: 'var(--font-mono)',
                          fontSize: '0.75rem',
                        }}
                      >
                        {inspectedFields ? (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                            {inspectedFields.map(({ key, label, text }) => (
                              <div key={key} style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem', wordBreak: 'break-all' }}>
                                <span style={{ color: 'var(--outline)' }}>{label}:</span>
                                <span style={{ color: 'var(--primary-fixed)' }}>{text}</span>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <pre style={{ margin: 0, color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                            {inspectedVersion.value}
                          </pre>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 'var(--space-md)' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setHistoryTarget(null)}>Close</button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Micro-Level Credential Share + External Burn Link Modal */}
      {shareTarget && (
        // A new link cannot be shown again, so a click beside the dialog no longer closes it
        <ModalOverlay onClose={createdExtUrl ? undefined : () => setShareTarget(null)}>
          <Modal style={{ maxWidth: 660 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <div>
                <h3 style={{ margin: 0, marginBottom: 4 }}>🔗 Share Credential</h3>
                <p style={{ fontSize: '0.78rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)', margin: 0, display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                  <span>🏢 {activeOrganization?.name} ›</span>
                  <FolderInlineLabel open>{activeProject.name}</FolderInlineLabel>
                  <span>› 🌿 {shareTarget.environment}</span>
                  {shareTarget.folderPath && (
                    <>
                      <span>›</span>
                      <FolderInlineLabel open>{shareTarget.folderPath}</FolderInlineLabel>
                    </>
                  )}
                  <span>› {shareTarget.name}</span>
                </p>
              </div>
              <CloseButton onClick={() => setShareTarget(null)} />
            </div>

            <div style={{ display: 'flex', gap: '0.5rem', marginBottom: 'var(--space-md)' }}>
              <button
                type="button"
                className={`btn ${shareTab === 'user' ? 'btn-primary' : 'btn-ghost'}`}
                onClick={() => setShareTab('user')}
              >
                👤 User Micro-Share
              </button>
              <button
                type="button"
                className={`btn ${shareTab === 'external' ? 'btn-primary' : 'btn-ghost'}`}
                onClick={() => setShareTab('external')}
              >
                🔥 One-Time External Link
              </button>
            </div>

            {shareTab === 'user' ? (
              <>
                {!canGiveShares ? (
                  <p style={{ fontSize: '0.8rem', color: 'var(--on-surface-variant)', marginBottom: 'var(--space-lg)' }}>
                    🔒 You can take back shares here. To give new ones, you also need the right to read this credential.
                  </p>
                ) : (
                <form onSubmit={handleCreateShare} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)', padding: 'var(--space-md)', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', marginBottom: 'var(--space-lg)' }}>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 'var(--space-sm)' }}>
                    <div style={{ minWidth: 0 }}>
                      <label className="form-label" htmlFor="vault-share-recipient">Recipient User *</label>
                      <RecipientSelect
                        id="vault-share-recipient"
                        value={shareEmail}
                        onChange={setShareEmail}
                      />
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <label htmlFor="share-access-level" className="form-label">Access Level *</label>
                      <SmoothSelect id="share-access-level"
                        value={sharePermission}
                        onChange={val => setSharePermission(val as 'READ' | 'WRITE')}
                        options={listShareLevels(canManageCreds)}
                      />
                    </div>
                  </div>
                  <div>
                    <label htmlFor="share-expires-at" className="form-label">Expires At (Date &amp; Time) *</label>
                    <CalendarPicker id="share-expires-at"
                      mode="datetime"
                      minNow
                      allowClear={false}
                      value={shareExpiry}
                      onChange={setShareExpiry}
                    />
                  </div>
                  <div>
                    <label htmlFor="share-note" className="form-label">Note (optional)</label>
                    <input id="share-note" className="form-input" placeholder="Temporary DB read access" value={shareNote} onChange={e => setShareNote(e.target.value)} />
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 4 }}>
                    <button type="submit" className="btn btn-primary" disabled={sharing || !shareEmail}>
                      {sharing ? 'Sharing…' : '🔗 Grant Time-Bound Share'}
                    </button>
                  </div>
                </form>
                )}

                <div>
                  <h4 style={{ fontSize: '0.88rem', marginBottom: '0.5rem' }}>Active &amp; Historical User Shares</h4>
                  {widerShareCount > 0 && (
                    <p style={{ fontSize: '0.8rem', color: 'var(--on-surface-variant)', marginBottom: '0.5rem' }}>
                      ⚠️ {widerShareCount === 1 ? 'One more share gives' : `${widerShareCount} more shares give`} access to this
                      credential through its folder, environment, project or organization. Revoking a share below does not
                      end that. You find it in <Link href="/shares">Shared With Me</Link> under “Granted”.
                    </p>
                  )}
                  {existingShares.length === 0 ? (
                    <p style={{ fontSize: '0.8rem', color: 'var(--outline)' }}>No user shares yet.</p>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                      {existingShares.map(s => {
                        const isRevoked = !!s.revokedAt;
                        const isExpired = !isRevoked && new Date(s.expiresAt).getTime() <= now;
                        return (
                          <div key={s.id} style={{ padding: '0.6rem 0.75rem', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-subtle)', background: 'var(--surface-container-lowest)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                            <div>
                              <div style={{ fontSize: '0.82rem', fontWeight: 600 }}>
                                {s.sharedWithUser.email} <span className="badge badge-primary" style={{ marginLeft: 4 }}>{s.permission}</span>
                                {isRevoked && <span className="badge badge-error" style={{ marginLeft: 4 }}>Revoked</span>}
                                {isExpired && <span className="badge badge-warning" style={{ marginLeft: 4 }}>Expired</span>}
                              </div>
                              <div style={{ fontSize: '0.72rem', color: 'var(--outline)', marginTop: 2 }}>
                                Expires: {new Date(s.expiresAt).toLocaleString()}
                              </div>
                            </div>
                            {!isRevoked && !isExpired && (
                              <button type="button" className="vault-scope-btn danger" onClick={() => handleRevokeShare(s.id)}>
                                Revoke
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </>
            ) : (
              <>
                {!canGiveShares ? (
                  <p style={{ fontSize: '0.8rem', color: 'var(--on-surface-variant)', marginBottom: 'var(--space-lg)' }}>
                    🔒 You can take back shares here. To give new ones, you also need the right to read this credential.
                  </p>
                ) : !allowExternalShareLinks ? (
                  <div style={{ padding: 'var(--space-md)', borderRadius: 'var(--radius-md)', background: 'rgba(244, 63, 94, 0.1)', border: '1px solid rgba(244, 63, 94, 0.3)', marginBottom: 'var(--space-lg)', fontSize: '0.82rem', color: '#fda4af' }}>
                    <strong>🚫 External Burn-After-Reading Links Disabled:</strong> System policy (<code>ALLOW_EXTERNAL_SHARE_LINKS=false</code>) blocks creating or revealing unauthenticated external share links. Use <strong>User Micro-Share</strong> for authenticated internal sharing.
                  </div>
                ) : (
                <form onSubmit={handleCreateExternalLink} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)', padding: 'var(--space-md)', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', marginBottom: 'var(--space-lg)' }}>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-sm)' }}>
                    <div>
                      <label htmlFor="link-max-views" className="form-label">Max Views (1 = Burn, max {maxExternalShareViews})</label>
                      <input id="link-max-views" className="form-input" type="number" min={1} max={maxExternalShareViews} value={extMaxViews} onChange={e => setExtMaxViews(Number(e.target.value) || 1)} />
                    </div>
                    <div>
                      <label htmlFor="link-pin" className="form-label">
                        {requireExternalSharePin ? 'Required PIN Code * (min 4 chars)' : 'Optional PIN Code (min 4 chars)'}
                      </label>
                      <PasswordInput id="link-pin" placeholder={requireExternalSharePin ? 'Required PIN (min 4 chars)' : 'Optional PIN'} required={requireExternalSharePin} minLength={requireExternalSharePin ? 4 : undefined} value={extPin} onChange={e => setExtPin(e.target.value)} />
                    </div>
                  </div>
                  <div>
                    <label htmlFor="link-expires-at" className="form-label">Expires At *</label>
                    <CalendarPicker id="link-expires-at"
                      mode="datetime"
                      minNow
                      allowClear={false}
                      value={extExpiry}
                      onChange={setExtExpiry}
                    />
                  </div>
                  <div>
                    <label htmlFor="link-note-for-recipient" className="form-label">Note for Recipient</label>
                    <input id="link-note-for-recipient" className="form-input" placeholder="For contractor deployment window" value={extNote} onChange={e => setExtNote(e.target.value)} />
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                    <button type="submit" className="btn btn-primary" disabled={sharing}>
                      {sharing ? 'Generating…' : '🔥 Create One-Time Share Link'}
                    </button>
                  </div>
                </form>
                )}

                {createdExtUrl && (
                  <div style={{ marginBottom: 'var(--space-md)', padding: '0.75rem', borderRadius: 'var(--radius-md)', border: '1px solid rgba(45, 212, 191, 0.45)', background: 'rgba(13, 148, 136, 0.12)' }}>
                    <div style={{ fontSize: '0.76rem', fontWeight: 600, color: 'var(--primary)', marginBottom: 4 }}>
                      Shareable One-Time URL (copy now — shown once):
                    </div>
                    <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                      <code style={{ flex: 1, fontSize: '0.75rem', wordBreak: 'break-all' }}>{createdExtUrl}</code>
                      <button type="button" className="btn btn-primary" style={{ padding: '0.25rem 0.65rem', fontSize: '0.74rem' }} onClick={() => copySecret(createdExtUrl, 'External Share URL')}>
                        Copy
                      </button>
                    </div>
                  </div>
                )}

                <div>
                  <h4 style={{ fontSize: '0.88rem', marginBottom: '0.5rem' }}>Existing External Links</h4>
                  {externalLinks.length === 0 ? (
                    <p style={{ fontSize: '0.8rem', color: 'var(--outline)' }}>No external links created.</p>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                      {externalLinks.map(l => {
                        const burned = l.viewCount >= l.maxViews;
                        const revoked = !!l.revokedAt;
                        return (
                          <div key={l.id} style={{ padding: '0.55rem 0.75rem', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-subtle)', background: 'var(--surface-container-lowest)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <div style={{ fontSize: '0.78rem' }}>
                              Views: {l.viewCount}/{l.maxViews} {l.pinProtected ? '🔒 PIN' : ''} {burned ? '· 🔥 Burned' : ''} {revoked ? '· Revoked' : ''}
                              <div style={{ fontSize: '0.7rem', color: 'var(--outline)' }}>Expires {new Date(l.expiresAt).toLocaleString()}</div>
                            </div>
                            {!burned && !revoked && (
                              <button type="button" className="vault-scope-btn danger" onClick={() => handleRevokeExternalLink(l.id)}>
                                Revoke
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 'var(--space-md)' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setShareTarget(null)}>Close</button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Folder-Level Micro-Share Modal */}
      {folderShareOpen && activeFolder !== '__ALL__' && (
        <ModalOverlay onClose={() => setFolderShareOpen(false)}>
          <Modal style={{ maxWidth: 540 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <div>
                <h3 style={{ margin: 0, marginBottom: 4 }}>🔗 Share Entire Folder</h3>
                <p style={{ fontSize: '0.78rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)', margin: 0, display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                  <span>🏢 {activeOrganization?.name} ›</span>
                  <FolderInlineLabel open>{activeProject.name}</FolderInlineLabel>
                  <span>› 🌿 {activeEnv} ›</span>
                  <FolderInlineLabel open active>{`${activeFolder}/*`}</FolderInlineLabel>
                </p>
              </div>
              <CloseButton onClick={() => setFolderShareOpen(false)} />
            </div>
            <form onSubmit={handleCreateFolderShare} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label className="form-label" htmlFor="vault-folder-share-recipient">Recipient User *</label>
                <RecipientSelect
                  id="vault-folder-share-recipient"
                  value={folderShareEmail}
                  onChange={setFolderShareEmail}
                />
              </div>
              <div>
                <label htmlFor="edit-share-permission" className="form-label">Permission</label>
                <SmoothSelect id="edit-share-permission"
                  value={canManageCreds ? folderSharePerm : 'READ'}
                  onChange={val => setFolderSharePerm(val as 'READ' | 'WRITE')}
                  options={listShareLevels(canManageCreds)}
                />
              </div>
              <div>
                <label htmlFor="edit-share-expires-at" className="form-label">Expires At *</label>
                <CalendarPicker id="edit-share-expires-at"
                  mode="datetime"
                  minNow
                  allowClear={false}
                  value={folderShareExpiry}
                  onChange={setFolderShareExpiry}
                />
              </div>
              <div>
                <label htmlFor="edit-share-note" className="form-label">Note</label>
                <input id="edit-share-note" className="form-input" placeholder="Server 9 database cluster access" value={folderShareNote} onChange={e => setFolderShareNote(e.target.value)} />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setFolderShareOpen(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={sharingFolder || !folderShareEmail}>
                  {sharingFolder ? 'Sharing…' : 'Grant Folder Share'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {/* View Environment Metadata Modal */}
      {viewEnvModal && (
        <ModalOverlay onClose={() => setViewEnvModal(null)}>
          <Modal style={{ maxWidth: 520 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 4 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
                <span style={{ width: 14, height: 14, borderRadius: '50%', background: viewEnvModal.color, display: 'inline-block' }} />
                <h3 style={{ margin: 0 }}>{getEnvIcon(viewEnvModal.slug, viewEnvModal.icon)} Environment: {viewEnvModal.name}</h3>
                {viewEnvModal.isProtected && <span className="badge badge-primary">🔒 Protected</span>}
              </div>
              <CloseButton onClick={() => setViewEnvModal(null)} />
            </div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              ID: {viewEnvModal.id} · Slug: {viewEnvModal.slug}
            </div>
            {viewEnvModal.description && <p style={{ fontSize: '0.84rem', marginBottom: 'var(--space-md)' }}>{viewEnvModal.description}</p>}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem', fontSize: '0.82rem', marginBottom: 'var(--space-md)' }}>
              <div><div className="form-label">Credentials</div>{viewEnvModal.secretCount}</div>
              <div><div className="form-label">Folders</div>{viewEnvModal.folderCount}</div>
              <div><div className="form-label">Active Folder Shares</div>{viewEnvModal.shareCount ?? 0}</div>
              <div><div className="form-label">Owner Team</div>{viewEnvModal.metadata?.ownerTeam || '—'}</div>
              <div><div className="form-label">Region</div>{viewEnvModal.metadata?.region || '—'}</div>
              <div><div className="form-label">Cluster</div>{viewEnvModal.metadata?.cluster || '—'}</div>
              <div><div className="form-label">Created</div>{viewEnvModal.createdAt ? new Date(viewEnvModal.createdAt).toLocaleString() : '—'}</div>
              <div><div className="form-label">Updated</div>{viewEnvModal.updatedAt ? new Date(viewEnvModal.updatedAt).toLocaleString() : '—'}</div>
            </div>
            {viewEnvModal.metadata?.deploymentUrl && (
              <div style={{ fontSize: '0.8rem', marginBottom: 'var(--space-md)' }}>
                <div className="form-label">Deployment URL</div>
                <code>{viewEnvModal.metadata.deploymentUrl}</code>
              </div>
            )}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => {
                  const target = viewEnvModal;
                  setViewEnvModal(null);
                  openEditEnvironment(target);
                }}
              >
                ✏️ Edit / Rename
              </button>
              <button type="button" className="btn btn-primary" onClick={() => setViewEnvModal(null)}>Close</button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Edit / Rename Environment Modal */}
      {editEnvModal && (
        <ModalOverlay onClose={() => setEditEnvModal(null)}>
          <Modal style={{ maxWidth: 540 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 4 }}>
              <h3 style={{ margin: 0 }}>✏️ Edit / Rename Environment</h3>
              <CloseButton onClick={() => setEditEnvModal(null)} />
            </div>
            <p style={{ fontSize: '0.78rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Renaming <code>{editEnvModal.slug}</code> automatically cascades across all secrets, folders, and shares in this project.
            </p>
            <form onSubmit={handleSaveEnvironment} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 125px', gap: '0.75rem', alignItems: 'end' }}>
                <div>
                  <label htmlFor="environment-name-slug" className="form-label" style={{ whiteSpace: 'nowrap' }}>Environment Name / Slug *</label>
                  <input id="environment-name-slug" className="form-input" value={envFormName} onChange={e => setEnvFormName(e.target.value)} style={{ height: 40 }} required />
                </div>
                <div>
                  <label htmlFor="environment-badge-color" className="form-label" style={{ whiteSpace: 'nowrap' }}>Badge Color</label>
                  <input id="environment-badge-color" className="form-input" type="color" value={envFormColor} onChange={e => setEnvFormColor(e.target.value)} style={{ width: '100%', height: 40, padding: '4px 6px', cursor: 'pointer' }} />
                </div>
              </div>
              <div>
                <div className="form-label" id="environment-icon">Icon / Emoji</div>
                <div role="group" aria-labelledby="environment-icon" style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap', alignItems: 'center' }}>
                  {ENV_ICON_PRESETS.map(emoji => (
                    <button
                      key={emoji}
                      type="button"
                      aria-pressed={envFormIcon === emoji}
                      onClick={() => setEnvFormIcon(emoji)}
                      style={{
                        width: 32,
                        height: 32,
                        borderRadius: 'var(--radius-sm)',
                        border: envFormIcon === emoji ? '1px solid var(--primary)' : '1px solid var(--border-subtle)',
                        background: envFormIcon === emoji ? 'rgba(45, 212, 191, 0.18)' : 'var(--surface-container-low)',
                        cursor: 'pointer',
                        fontSize: '0.95rem',
                      }}
                    >
                      {emoji}
                    </button>
                  ))}
                  <input
                    className="form-input"
                    value={envFormIcon}
                    onChange={e => setEnvFormIcon(e.target.value)}
                    maxLength={8}
                    aria-label="Custom environment icon"
                    style={{ width: 64, height: 32, textAlign: 'center', fontSize: '0.95rem', padding: '0 6px' }}
                  />
                </div>
              </div>
              <div>
                <label htmlFor="environment-description" className="form-label">Description</label>
                <textarea id="environment-description" className="form-input" rows={2} value={envFormDesc} onChange={e => setEnvFormDesc(e.target.value)} placeholder="Purpose or deployment tier notes" />
              </div>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.82rem', cursor: 'pointer' }}>
                <input type="checkbox" checked={envFormProtected} onChange={e => setEnvFormProtected(e.target.checked)} />
                🔒 Protect environment from accidental deletion
              </label>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem' }}>
                <div>
                  <label htmlFor="environment-region" className="form-label">Region</label>
                  <input id="environment-region" className="form-input" value={envFormRegion} onChange={e => setEnvFormRegion(e.target.value)} placeholder="us-east-1" />
                </div>
                <div>
                  <label htmlFor="environment-cluster-host" className="form-label">Cluster / Host</label>
                  <input id="environment-cluster-host" className="form-input" value={envFormCluster} onChange={e => setEnvFormCluster(e.target.value)} placeholder="eks-prod-01" />
                </div>
                <div>
                  <label htmlFor="environment-owner-team" className="form-label">Owner Team</label>
                  <input id="environment-owner-team" className="form-input" value={envFormOwner} onChange={e => setEnvFormOwner(e.target.value)} placeholder="SRE / DevOps" />
                </div>
                <div>
                  <label htmlFor="environment-deployment-url" className="form-label">Deployment URL</label>
                  <input id="environment-deployment-url" className="form-input" value={envFormUrl} onChange={e => setEnvFormUrl(e.target.value)} placeholder="https://api.example.com" />
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-md)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditEnvModal(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={savingEnv}>
                  {savingEnv ? 'Saving…' : 'Save Environment'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {/* View Folder Metadata Modal */}
      {viewFolderModal && (
        <ModalOverlay onClose={() => setViewFolderModal(null)}>
          <Modal style={{ maxWidth: 520 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 4 }}>
              <h3 style={{ margin: 0, display: 'inline-flex', alignItems: 'center', gap: '0.55rem' }}>
                <span className="vault-folder-icon-wrap" style={{ width: 28, height: 28 }} aria-hidden="true">
                  <IconFolderOpen size={16} />
                </span>
                <span>Folder: {viewFolderModal.path}</span>
              </h3>
              <CloseButton onClick={() => setViewFolderModal(null)} />
            </div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Environment: {viewFolderModal.envSlug} · ID: {viewFolderModal.id}
            </div>
            {viewFolderModal.description && <p style={{ fontSize: '0.84rem', marginBottom: 'var(--space-md)' }}>{viewFolderModal.description}</p>}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem', fontSize: '0.82rem', marginBottom: 'var(--space-md)' }}>
              <div><div className="form-label">Direct Credentials</div>{viewFolderModal.secretCount}</div>
              <div><div className="form-label">Total (with Subfolders)</div>{viewFolderModal.totalSecretCount ?? viewFolderModal.secretCount}</div>
              <div><div className="form-label">Nested Subfolders</div>{viewFolderModal.subfolderCount ?? 0}</div>
              <div><div className="form-label">Active Shares</div>{viewFolderModal.shareCount}</div>
              <div><div className="form-label">Server / Host</div>{viewFolderModal.metadata?.serverHost || '—'}</div>
              <div><div className="form-label">Service Type</div>{viewFolderModal.metadata?.serviceType || '—'}</div>
              <div><div className="form-label">Owner Team</div>{viewFolderModal.metadata?.ownerTeam || '—'}</div>
              <div><div className="form-label">Updated</div>{viewFolderModal.updatedAt ? new Date(viewFolderModal.updatedAt).toLocaleString() : '—'}</div>
            </div>
            {viewFolderModal.metadata?.notes && (
              <div style={{ marginBottom: 'var(--space-md)', fontSize: '0.82rem' }}>
                <div className="form-label">Notes</div>
                <p style={{ margin: 0 }}>{viewFolderModal.metadata.notes}</p>
              </div>
            )}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => {
                  const target = viewFolderModal;
                  setViewFolderModal(null);
                  openEditFolderModal(target);
                }}
              >
                ✏️ Edit / Rename
              </button>
              <button type="button" className="btn btn-primary" onClick={() => setViewFolderModal(null)}>Close</button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Create / Edit / Rename / Move Folder Modal */}
      {folderModalMode !== 'closed' && (
        <ModalOverlay onClose={() => setFolderModalMode('closed')}>
          <Modal style={{ maxWidth: 540 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 4 }}>
              <h3 style={{ margin: 0, display: 'inline-flex', alignItems: 'center', gap: '0.55rem' }}>
                <span className="vault-folder-icon-wrap" style={{ width: 28, height: 28 }} aria-hidden="true">
                  <IconFolderOpen size={16} />
                </span>
                <span>
                  {folderModalMode === 'create'
                    ? folderFormParent
                      ? `Create Subfolder inside "${folderFormParent}"`
                      : `Create Folder in ${activeEnv}`
                    : `Rename / Move / Edit Folder`}
                </span>
              </h3>
              <CloseButton onClick={() => setFolderModalMode('closed')} />
            </div>
            <p style={{ fontSize: '0.78rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Create nested directories at any depth just like Linux/Windows (or move folders cleanly with automatic cascade).
            </p>
            <form onSubmit={handleSaveFolder} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label htmlFor="folder-parent-folder" className="form-label">Parent Folder</label>
                <FolderTreePicker id="folder-parent-folder"
                  paths={foldersInEnv.filter(
                    p => !editingFolder || (p !== editingFolder.path && !p.startsWith(`${editingFolder.path}/`)),
                  )}
                  value={folderFormParent}
                  onChange={setFolderFormParent}
                  rootLabel={`/ (Top Level in ${activeEnv})`}
                />
              </div>
              <div>
                <label htmlFor="folder-name" className="form-label">Folder Name *</label>
                <input id="folder-name"
                  className="form-input"
                  value={folderFormName}
                  onChange={e => setFolderFormName(e.target.value)}
                  placeholder="e.g. db or postgres/primary"
                  required
                />
                {computedFolderPath && (
                  <div style={{ fontSize: '0.74rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)', marginTop: 6, display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                    <VaultFolderIcon size="xs" open />
                    <span>Full path: {computedFolderPath}</span>
                  </div>
                )}
              </div>
              <div>
                <label htmlFor="folder-description" className="form-label">Description</label>
                <input id="folder-description" className="form-input" value={folderFormDesc} onChange={e => setFolderFormDesc(e.target.value)} placeholder="Database replica cluster credentials" />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem' }}>
                <div>
                  <label htmlFor="folder-server-host-ip" className="form-label">Server / Host IP</label>
                  <input id="folder-server-host-ip" className="form-input" value={folderFormHost} onChange={e => setFolderFormHost(e.target.value)} placeholder="192.168.1.90" />
                </div>
                <div>
                  <label htmlFor="folder-service-type" className="form-label">Service Type</label>
                  <input id="folder-service-type" className="form-input" value={folderFormService} onChange={e => setFolderFormService(e.target.value)} placeholder="PostgreSQL 18 / Redis" />
                </div>
              </div>
              <div>
                <label htmlFor="folder-owner-team" className="form-label">Owner Team</label>
                <input id="folder-owner-team" className="form-input" value={folderFormOwner} onChange={e => setFolderFormOwner(e.target.value)} placeholder="Backend Infra" />
              </div>
              <div>
                <label htmlFor="folder-operational-notes" className="form-label">Operational Notes</label>
                <textarea id="folder-operational-notes" className="form-input" rows={2} value={folderFormNotes} onChange={e => setFolderFormNotes(e.target.value)} placeholder="Maintenance window or access instructions" />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-md)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setFolderModalMode('closed')}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={savingFolder}>
                  {savingFolder ? 'Saving…' : folderModalMode === 'create' ? 'Create Folder' : 'Save Folder'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {/* Delete Folder Confirmation Modal */}
      {deleteFolderTarget && (
        <ModalOverlay onClose={() => setDeleteFolderTarget(null)}>
          <Modal
            style={{
              maxWidth: 500,
              borderColor: 'rgba(244, 63, 94, 0.45)',
              background: 'linear-gradient(160deg, rgba(16, 22, 34, 0.98), rgba(30, 14, 24, 0.95))',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: '0.85rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem', minWidth: 0 }}>
                <div
                  style={{
                    width: 40,
                    height: 40,
                    borderRadius: 'var(--radius-md)',
                    background: 'rgba(244, 63, 94, 0.16)',
                    border: '1px solid rgba(244, 63, 94, 0.35)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0,
                  }}
                >
                  <VaultFolderIcon size="md" open style={{ background: 'transparent', borderColor: 'transparent', color: '#fda4af' }} />
                </div>
                <div style={{ minWidth: 0 }}>
                  <h3 style={{ margin: 0, fontSize: '1.02rem', color: '#fda4af' }}>
                    Delete Folder: {deleteFolderTarget.path}
                  </h3>
                  <p style={{ margin: '0.2rem 0 0', fontSize: '0.75rem', color: 'var(--outline)' }}>
                    Recoverable via sidebar Recycle Bin · Audited under FOLDER_DELETE
                  </p>
                </div>
              </div>
              <CloseButton onClick={() => setDeleteFolderTarget(null)} />
            </div>
            <p style={{ fontSize: '0.82rem', color: 'var(--on-surface-variant)', marginBottom: 'var(--space-md)' }}>
              This folder contains <strong>{deleteFolderTarget.totalSecretCount ?? deleteFolderTarget.secretCount}</strong> credential(s)
              {(deleteFolderTarget.subfolderCount ?? 0) > 0 && (
                <> and <strong>{deleteFolderTarget.subfolderCount}</strong> nested subfolder(s)</>
              )}
              . {canManageFolders && canDeleteEnvs ? 'Choose how to handle stored credentials:' : 'This happens to them:'}
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginBottom: 'var(--space-lg)' }}>
              {canManageFolders && (
                <label style={{ display: 'flex', gap: '0.55rem', alignItems: 'center', padding: '0.55rem 0.7rem', borderRadius: 'var(--radius-md)', background: 'rgba(15, 23, 42, 0.55)', border: '1px solid var(--border-subtle)', fontSize: '0.81rem', cursor: 'pointer' }}>
                  <input type="radio" name="delFolderMode" checked={deleteFolderMode === 'unlink'} onChange={() => setDeleteFolderMode('unlink')} />
                  Move credentials up to parent folder / root (safe — keeps all secrets)
                </label>
              )}
              {canDeleteEnvs && (
                <label style={{ display: 'flex', gap: '0.55rem', alignItems: 'center', padding: '0.55rem 0.7rem', borderRadius: 'var(--radius-md)', background: 'rgba(244, 63, 94, 0.1)', border: '1px solid rgba(244, 63, 94, 0.3)', fontSize: '0.81rem', color: '#fecdd3', cursor: 'pointer' }}>
                  <input type="radio" name="delFolderMode" checked={deleteFolderMode === 'purge'} onChange={() => setDeleteFolderMode('purge')} />
                  Move folder &amp; all inside credentials to Recycle Bin
                </label>
              )}
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', paddingTop: 'var(--space-sm)', borderTop: '1px solid var(--border-subtle)' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setDeleteFolderTarget(null)}>Cancel</button>
              <button
                type="button"
                className="btn"
                style={{
                  background: 'linear-gradient(135deg, #be123c, #e11d48)',
                  color: '#fff',
                  border: '1px solid rgba(251, 113, 133, 0.45)',
                }}
                onClick={() => void handleConfirmDeleteFolder()}
              >
                🗑️ Delete Folder
              </button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Delete Environment Confirmation Modal */}
      {deleteEnvTarget && (
        <ModalOverlay onClose={() => setDeleteEnvTarget(null)}>
          <Modal
            style={{
              maxWidth: 500,
              borderColor: 'rgba(244, 63, 94, 0.45)',
              background: 'linear-gradient(160deg, rgba(16, 22, 34, 0.98), rgba(30, 14, 24, 0.95))',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: '0.85rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem', minWidth: 0 }}>
                <div
                  style={{
                    width: 40,
                    height: 40,
                    borderRadius: 'var(--radius-md)',
                    background: 'rgba(244, 63, 94, 0.16)',
                    border: '1px solid rgba(244, 63, 94, 0.35)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: '1.1rem',
                    flexShrink: 0,
                  }}
                >
                  🌿
                </div>
                <div style={{ minWidth: 0 }}>
                  <h3 style={{ margin: 0, fontSize: '1.02rem', color: '#fda4af' }}>
                    Delete Environment: {deleteEnvTarget.slug}
                  </h3>
                  <p style={{ margin: '0.2rem 0 0', fontSize: '0.75rem', color: 'var(--outline)' }}>
                    Recoverable via sidebar Recycle Bin · Audited under ENV_DELETE
                  </p>
                </div>
              </div>
              <CloseButton onClick={() => setDeleteEnvTarget(null)} />
            </div>
            <div
              style={{
                padding: '0.75rem 0.9rem',
                borderRadius: 'var(--radius-md)',
                background: 'rgba(244, 63, 94, 0.1)',
                border: '1px solid rgba(244, 63, 94, 0.32)',
                fontSize: '0.8rem',
                color: '#fecdd3',
                marginBottom: 'var(--space-md)',
              }}
            >
              This environment contains <strong>{deleteEnvTarget.secretCount}</strong> credential(s) and{' '}
              <strong>{deleteEnvTarget.folderCount}</strong> folder(s). Deleting moves this environment, its folders, and its credentials into the <strong>Recycle Bin</strong>.
            </div>
            {environments.length <= 1 ? (
              <div style={{ padding: '0.65rem 0.75rem', borderRadius: 'var(--radius-md)', background: 'rgba(244, 63, 94, 0.12)', border: '1px solid rgba(244, 63, 94, 0.35)', fontSize: '0.8rem', color: '#fda4af', marginBottom: 'var(--space-md)' }}>
                A project must keep at least one environment. Create another environment before deleting this one.
              </div>
            ) : deleteEnvTarget.isProtected && (
              <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', padding: '0.65rem 0.75rem', borderRadius: 'var(--radius-md)', background: 'rgba(245, 158, 11, 0.12)', border: '1px solid rgba(245, 158, 11, 0.35)', fontSize: '0.8rem', color: '#fbbf24', cursor: 'pointer', marginBottom: 'var(--space-md)' }}>
                <input type="checkbox" checked={deleteEnvUnlock} onChange={e => setDeleteEnvUnlock(e.target.checked)} />
                🔒 Disable protection lock &amp; confirm deleting <strong>{deleteEnvTarget.slug}</strong>
              </label>
            )}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', paddingTop: 'var(--space-sm)', borderTop: '1px solid var(--border-subtle)' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setDeleteEnvTarget(null)}>Cancel</button>
              <button
                type="button"
                className="btn"
                style={{
                  background: 'linear-gradient(135deg, #be123c, #e11d48)',
                  color: '#fff',
                  border: '1px solid rgba(251, 113, 133, 0.45)',
                  opacity: deletingEnv || environments.length <= 1 || (deleteEnvTarget.isProtected && !deleteEnvUnlock) ? 0.55 : 1,
                }}
                disabled={deletingEnv || environments.length <= 1 || (deleteEnvTarget.isProtected && !deleteEnvUnlock)}
                onClick={() => void handleConfirmDeleteEnvironment()}
              >
                {deletingEnv ? 'Deleting…' : '🗑️ Delete Environment'}
              </button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Bulk Move Folder Modal */}
      {bulkMoveOpen && (
        <ModalOverlay onClose={() => !bulkBusy && setBulkMoveOpen(false)}>
          <Modal style={{ maxWidth: 460 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0, display: 'inline-flex', alignItems: 'center', gap: '0.55rem' }}>
                <span className="vault-folder-icon-wrap" style={{ width: 28, height: 28 }} aria-hidden="true">
                  <IconFolderOpen size={16} />
                </span>
                <span>Move {selectedSecretIds.length} Credential(s)</span>
              </h3>
              <CloseButton onClick={() => !bulkBusy && setBulkMoveOpen(false)} />
            </div>
            <form onSubmit={handleBulkMove} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label htmlFor="move-destination-folder-path" className="form-label">Destination Folder Path</label>
                <FolderTreePicker id="move-destination-folder-path"
                  paths={foldersInEnv}
                  value={bulkMoveCustom ? '' : bulkMoveTarget}
                  customSelected={bulkMoveCustom}
                  allowCustomOption
                  customOptionLabel="Custom / New destination path…"
                  rootLabel={`/ (Environment Root in ${activeEnv})`}
                  onChange={nextPath => {
                    if (nextPath === '__CUSTOM__') {
                      setBulkMoveCustom(true);
                    } else {
                      setBulkMoveCustom(false);
                      setBulkMoveTarget(nextPath);
                    }
                  }}
                />
              </div>
              {bulkMoveCustom && (
                <div>
                  <label htmlFor="move-custom-destination-path" className="form-label">Custom Destination Path</label>
                  <input id="move-custom-destination-path"
                    className="form-input"
                    placeholder="e.g. server-9/db"
                    value={bulkMoveTarget}
                    onChange={e => setBulkMoveTarget(e.target.value)}
                  />
                </div>
              )}
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-sm)' }}>
                <button type="button" className="btn btn-ghost" disabled={bulkBusy} onClick={() => setBulkMoveOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={bulkBusy}>
                  {bulkBusy ? 'Moving…' : 'Move Credentials'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}
      <FolderBestPracticesModal
        open={bestPracticesOpen}
        activeEnv={activeEnv}
        onClose={() => setBestPracticesOpen(false)}
        onUseTemplate={(parentPath, folderName, serviceType) => {
          setBestPracticesOpen(false);
          openCreateFolderModal(parentPath, folderName, serviceType);
        }}
      />
      <ConfirmActionModal
        open={Boolean(vaultConfirm)}
        tone="danger"
        icon="🗑️"
        title={
          vaultConfirm?.kind === 'bulk-delete'
            ? `Move ${vaultConfirm.count} Credentials to Recycle Bin`
            : 'Delete Credential (Move to Recycle Bin)'
        }
        subtitle={
          vaultConfirm?.kind === 'bulk-delete'
            ? `Batch vault soft-delete in ${activeEnv}`
            : 'Zero-trust soft-delete with version & audit trail retention'
        }
        itemTitle={
          vaultConfirm?.kind === 'soft-delete'
            ? vaultConfirm.item.name
            : vaultConfirm?.kind === 'bulk-delete'
              ? `${vaultConfirm.count} selected credential(s)`
              : undefined
        }
        itemSubtitle={
          vaultConfirm?.kind === 'soft-delete'
            ? vaultConfirm.item.description || 'Vault credential'
            : undefined
        }
        badge={vaultConfirm ? activeEnv.toUpperCase() : undefined}
        details={
          vaultConfirm?.kind === 'soft-delete'
            ? [
                { label: 'Environment', value: activeEnv, mono: true },
                { label: 'Folder / Path', value: vaultConfirm.item.folderPath || '/ (Root)', mono: true },
                { label: 'Type', value: getCredentialTypeDef(vaultConfirm.item.credentialType).shortLabel },
                { label: 'Version', value: `v${vaultConfirm.item.version}`, mono: true },
              ]
            : undefined
        }
        message={
          vaultConfirm?.kind === 'bulk-delete' ? (
            <>
              All <strong>{vaultConfirm.count}</strong> selected credentials in <code>{activeEnv}</code> will be moved to the <strong>Recycle Bin</strong> and audited under <code>DELETE</code>. You can restore or permanently purge them anytime from Recycle Bin.
            </>
          ) : vaultConfirm?.kind === 'soft-delete' ? (
            <>
              This moves <strong>{vaultConfirm.item.name}</strong> to the <strong>Recycle Bin</strong> and records a <code>DELETE</code> event in Audit Logs. You can restore it anytime from Recycle Bin before retention expires.
            </>
          ) : null
        }
        confirmLabel={
          vaultConfirm?.kind === 'bulk-delete'
            ? `🗑️ Move ${vaultConfirm.count} to Recycle Bin`
            : '🗑️ Confirm Delete'
        }
        confirmBusyLabel="Moving to Recycle Bin…"
        busy={vaultConfirmBusy}
        onCancel={() => setVaultConfirm(null)}
        onConfirm={executeVaultConfirm}
      />
        </>
      )}
      {importDialog}
      {exportRequest && <ExportCredentialsModal {...exportRequest} onClose={() => setExportRequest(null)} />}
    </>
  );
}
