'use client';

import AppPageHeader from '@/components/AppPageHeader';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { CREDENTIAL_TYPE_CATALOG, getCredentialTypeDef } from '@/lib/credential-types';
import * as api from '@/lib/api';
import { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';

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

function formatAgeLabel(iso: string): { label: string; stale: boolean } {
  const days = Math.floor((Date.now() - new Date(iso).getTime()) / (1000 * 60 * 60 * 24));
  if (days <= 0) return { label: 'Today', stale: false };
  if (days < 90) return { label: `${days}d ago`, stale: false };
  return { label: `⚠️ ${days}d (rotate)`, stale: true };
}

function buildConnectionSnippet(
  credentialType: string,
  payload: Record<string, unknown> | null,
): { label: string; command: string } | null {
  if (!payload) return null;
  if (credentialType === 'POSTGRES' && payload.host && payload.username && payload.database) {
    return {
      label: 'psql command',
      command: `psql "postgresql://${payload.username}:${payload.password || '<PASS>'}@${payload.host}:${payload.port || 5432}/${payload.database}"`,
    };
  }
  if (credentialType === 'MYSQL' && payload.host && payload.username && payload.database) {
    return {
      label: 'mysql command',
      command: `mysql -h ${payload.host} -P ${payload.port || 3306} -u ${payload.username} -p'${payload.password || ''}' ${payload.database}`,
    };
  }
  if (credentialType === 'REDIS' && payload.host) {
    return {
      label: 'redis-cli command',
      command: `redis-cli -h ${payload.host} -p ${payload.port || 6379}${payload.password ? ` -a '${payload.password}'` : ''}`,
    };
  }
  if (credentialType === 'SSH_KEY' && payload.host && payload.username) {
    return {
      label: 'ssh command',
      command: `ssh ${payload.username}@${payload.host}${payload.port && payload.port !== '22' ? ` -p ${payload.port}` : ''}`,
    };
  }
  return null;
}

export default function VaultExplorerPage() {
  const {
    accessToken,
    activeOrganization,
    projects,
    activeProject,
    selectProject,
    refreshOrganizations,
  } = useAuth();
  const { addToast } = useToast();

  const [summary, setSummary] = useState<api.VaultSummary | null>(null);
  const [envDetails, setEnvDetails] = useState<api.VaultEnvironmentItem[]>([]);
  const [folderDetails, setFolderDetails] = useState<api.VaultFolderItem[]>([]);
  const [activeEnv, setActiveEnv] = useState('dev');
  const [customEnvInput, setCustomEnvInput] = useState('');
  const [activeFolder, setActiveFolder] = useState<string>('__ALL__');
  const [typeFilter, setTypeFilter] = useState<string>('__ALL__');
  const [searchQuery, setSearchQuery] = useState('');
  const [credentials, setCredentials] = useState<api.SecretMeta[]>([]);
  const [loading, setLoading] = useState(false);

  // View Modes: List | Compare Envs Diff | Envs & Folders Manager
  const [viewMode, setViewMode] = useState<'list' | 'diff' | 'manage'>('list');
  const [diffMatrix, setDiffMatrix] = useState<api.DiffMatrixResponse | null>(null);
  const [loadingDiff, setLoadingDiff] = useState(false);

  // Environment Manager Modals (View / Edit-Rename / Delete)
  const [viewEnvModal, setViewEnvModal] = useState<api.VaultEnvironmentItem | null>(null);
  const [editEnvModal, setEditEnvModal] = useState<api.VaultEnvironmentItem | null>(null);
  const [deleteEnvTarget, setDeleteEnvTarget] = useState<api.VaultEnvironmentItem | null>(null);
  const [deleteEnvUnlock, setDeleteEnvUnlock] = useState(false);
  const [deletingEnv, setDeletingEnv] = useState(false);
  const [envFormName, setEnvFormName] = useState('');
  const [envFormDesc, setEnvFormDesc] = useState('');
  const [envFormColor, setEnvFormColor] = useState('#2dd4bf');
  const [envFormProtected, setEnvFormProtected] = useState(false);
  const [envFormRegion, setEnvFormRegion] = useState('');
  const [envFormCluster, setEnvFormCluster] = useState('');
  const [envFormUrl, setEnvFormUrl] = useState('');
  const [envFormOwner, setEnvFormOwner] = useState('');
  const [savingEnv, setSavingEnv] = useState(false);

  // Folder Manager Modals (View / Create / Edit-Rename / Delete)
  const [viewFolderModal, setViewFolderModal] = useState<api.VaultFolderItem | null>(null);
  const [folderModalMode, setFolderModalMode] = useState<'closed' | 'create' | 'edit'>('closed');
  const [editingFolder, setEditingFolder] = useState<api.VaultFolderItem | null>(null);
  const [folderFormPath, setFolderFormPath] = useState('');
  const [folderFormDesc, setFolderFormDesc] = useState('');
  const [folderFormHost, setFolderFormHost] = useState('');
  const [folderFormService, setFolderFormService] = useState('');
  const [folderFormOwner, setFolderFormOwner] = useState('');
  const [folderFormNotes, setFolderFormNotes] = useState('');
  const [savingFolder, setSavingFolder] = useState(false);
  const [deleteFolderTarget, setDeleteFolderTarget] = useState<api.VaultFolderItem | null>(null);
  const [deleteFolderMode, setDeleteFolderMode] = useState<'unlink' | 'purge'>('unlink');

  // Create / Edit Modal
  const [editorMode, setEditorMode] = useState<'closed' | 'create' | 'edit'>('closed');
  const [editingSecret, setEditingSecret] = useState<api.SecretMeta | null>(null);
  const [formType, setFormType] = useState('ENV_VAR');
  const [formName, setFormName] = useState('');
  const [formFolder, setFormFolder] = useState('');
  const [formDescription, setFormDescription] = useState('');
  const [formFields, setFormFields] = useState<Record<string, string>>({});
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
  const [clipboardTimer, setClipboardTimer] = useState(0);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  // Version History & Rollback Modal
  const [historyTarget, setHistoryTarget] = useState<api.SecretMeta | null>(null);
  const [versions, setVersions] = useState<api.SecretVersionItem[]>([]);
  const [rollingBack, setRollingBack] = useState<number | null>(null);

  // Micro-Share Modal (User Share + External Burn Link)
  const [shareTarget, setShareTarget] = useState<api.SecretMeta | null>(null);
  const [shareTab, setShareTab] = useState<'user' | 'external'>('user');
  const [existingShares, setExistingShares] = useState<api.CredentialShareItem[]>([]);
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

  // Bulk .env Import Modal
  const [showImport, setShowImport] = useState(false);
  const [importText, setImportText] = useState('');
  const [importFolder, setImportFolder] = useState('');
  const [importing, setImporting] = useState(false);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, []);

  async function refreshStructure() {
    if (!accessToken || !activeProject?.id) {
      setSummary(null);
      setEnvDetails([]);
      return;
    }
    try {
      const [sum, envsRes] = await Promise.all([
        api.getVaultSummary(accessToken, activeProject.id),
        api.listVaultEnvironments(accessToken, activeProject.id),
      ]);
      setSummary(sum);
      setEnvDetails(envsRes.data || []);
      const validSlugs = (envsRes.data || []).map(e => e.slug);
      if (validSlugs.length > 0 && !validSlugs.includes(activeEnv)) {
        setActiveEnv(validSlugs[0]);
      }
    } catch {
      setSummary(null);
    }
  }

  async function refreshFolders() {
    if (!accessToken || !activeProject?.id || !activeEnv) {
      setFolderDetails([]);
      return;
    }
    try {
      const res = await api.listVaultFolders(accessToken, activeProject.id, activeEnv);
      setFolderDetails(res.data || []);
    } catch {
      setFolderDetails([]);
    }
  }

  useEffect(() => {
    if (!accessToken || !activeProject?.id) {
      setSummary(null);
      setEnvDetails([]);
      setFolderDetails([]);
      setCredentials([]);
      return;
    }
    void refreshStructure();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [accessToken, activeProject?.id]);

  async function loadCredentials() {
    if (!accessToken || !activeProject?.id) return;
    setLoading(true);
    try {
      const [res] = await Promise.all([
        api.listVaultCredentials(accessToken, activeProject.id, activeEnv),
        refreshFolders(),
      ]);
      setCredentials(res.data || []);
    } catch (err: unknown) {
      setCredentials([]);
      addToast((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadCredentials();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [accessToken, activeProject?.id, activeEnv]);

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

  const environments = useMemo(() => {
    if (envDetails.length > 0) return envDetails.map(e => e.slug);
    return summary?.environments || ['dev', 'preview', 'prod'];
  }, [envDetails, summary?.environments]);

  const foldersInEnv = useMemo(() => {
    const set = new Set<string>(folderDetails.map(f => f.path));
    for (const c of credentials) {
      if (c.folderPath) set.add(c.folderPath);
    }
    return Array.from(set).sort();
  }, [folderDetails, credentials]);

  // ─── Environment Manager Handlers ────────────────────────────────────────

  async function handleCreateEnvironmentQuick() {
    const cleaned = customEnvInput.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '');
    if (!cleaned || !accessToken || !activeProject?.id) return;
    try {
      await api.createVaultEnvironment(accessToken, activeProject.id, { name: cleaned });
      setCustomEnvInput('');
      await refreshStructure();
      await refreshOrganizations();
      setActiveEnv(cleaned);
      setActiveFolder('__ALL__');
      addToast(`Environment "${cleaned}" created`);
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
        isProtected: slug === 'prod',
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
        color: envFormColor,
        isProtected: envFormProtected,
        metadata: {
          region: envFormRegion.trim() || undefined,
          cluster: envFormCluster.trim() || undefined,
          deploymentUrl: envFormUrl.trim() || undefined,
          ownerTeam: envFormOwner.trim() || undefined,
        },
      });
      if (activeEnv === editEnvModal.slug && res.environment.slug !== editEnvModal.slug) {
        setActiveEnv(res.environment.slug);
      }
      setEditEnvModal(null);
      await refreshStructure();
      await refreshOrganizations();
      await loadCredentials();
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
      addToast(`Deleted environment "${deleteEnvTarget.slug}"`);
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

  function openCreateFolderModal() {
    setFolderModalMode('create');
    setEditingFolder(null);
    setFolderFormPath('');
    setFolderFormDesc('');
    setFolderFormHost('');
    setFolderFormService('');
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
      return {
        id: path,
        envSlug: activeEnv,
        path,
        description: null,
        metadata: null,
        secretCount: credentials.filter(c => (c.folderPath || '') === path).length,
        shareCount: 0,
      };
    }
  }

  function openEditFolderModal(folder: api.VaultFolderItem) {
    setFolderModalMode('edit');
    setEditingFolder(folder);
    setFolderFormPath(folder.path);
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
    if (!accessToken || !activeProject?.id || !folderFormPath.trim()) return;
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
          path: folderFormPath.trim(),
          description: folderFormDesc.trim() || undefined,
          metadata,
        });
        addToast(`Created folder "${folderFormPath.trim()}" in ${activeEnv}`);
        setActiveFolder(folderFormPath.trim());
      } else if (folderModalMode === 'edit' && editingFolder) {
        const nextPath = folderFormPath.trim();
        await api.updateVaultFolder(accessToken, activeProject.id, activeEnv, {
          path: editingFolder.path,
          ...(nextPath !== editingFolder.path ? { newPath: nextPath } : {}),
          description: folderFormDesc.trim() || null,
          metadata,
        });
        if (activeFolder === editingFolder.path) {
          setActiveFolder(nextPath);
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
      addToast(`Deleted folder "${deleteFolderTarget.path}"`);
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

  const activeTypeDef = useMemo(() => getCredentialTypeDef(formType), [formType]);

  function openCreateModal() {
    setEditorMode('create');
    setEditingSecret(null);
    setFormType('ENV_VAR');
    setFormName('');
    setFormFolder(activeFolder !== '__ALL__' ? activeFolder : '');
    setFormDescription('');
    setFormFields({});
    setMaskedInputs({});
    setEnvPairs([{ key: '', value: '' }]);
  }

  async function openEditModal(item: api.SecretMeta) {
    if (!accessToken || !activeProject?.id) return;
    try {
      const detail = await api.getVaultCredentialValue(accessToken, activeProject.id, item.id);
      setEditorMode('edit');
      setEditingSecret(item);
      setFormType(detail.credentialType || 'ENV_VAR');
      setFormName(detail.name);
      setFormFolder(detail.folderPath || '');
      setFormDescription(detail.description || '');
      setMaskedInputs({});
      if (detail.payload) {
        const next: Record<string, string> = {};
        for (const [k, v] of Object.entries(detail.payload)) {
          next[k] = v == null ? '' : String(v);
        }
        setFormFields(next);
      } else {
        setFormFields({ value: detail.value });
      }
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
          await api.createVaultCredential(accessToken, activeProject.id, activeEnv, {
            name: pair.key,
            credentialType: 'ENV_VAR',
            folderPath: formFolder.trim(),
            description: formDescription.trim() || undefined,
            value: pair.value,
          });
        }
        addToast(
          validPairs.length === 1
            ? `Credential "${validPairs[0].key}" stored in ${activeEnv}`
            : `Stored ${validPairs.length} environment variables in ${activeEnv}`,
        );
        setEditorMode('closed');
        await loadCredentials();
        const s = await api.getVaultSummary(accessToken, activeProject.id);
        setSummary(s);
      } catch (err: unknown) {
        addToast((err as Error).message, 'error');
      } finally {
        setSaving(false);
      }
      return;
    }

    const cleanFields: Record<string, string> = {};
    for (const [k, v] of Object.entries(formFields)) {
      if (v !== undefined && v !== '') cleanFields[k] = v;
    }

    const isSimpleEnv = formType === 'ENV_VAR';
    const valueStr = isSimpleEnv ? cleanFields.value || '' : undefined;
    const payloadObj = isSimpleEnv ? undefined : cleanFields;

    if (isSimpleEnv && !valueStr) {
      addToast('Credential value is required', 'error');
      return;
    }
    if (!isSimpleEnv && Object.keys(cleanFields).length === 0) {
      addToast('Fill in at least one credential field', 'error');
      return;
    }

    setSaving(true);
    try {
      if (editorMode === 'create') {
        await api.createVaultCredential(accessToken, activeProject.id, activeEnv, {
          name: formName.trim(),
          credentialType: formType,
          folderPath: formFolder.trim(),
          description: formDescription.trim() || undefined,
          ...(isSimpleEnv ? { value: valueStr } : { payload: payloadObj }),
        });
        addToast(`Credential "${formName}" stored in ${activeEnv}`);
      } else if (editorMode === 'edit' && editingSecret) {
        await api.updateVaultCredential(accessToken, activeProject.id, editingSecret.id, {
          credentialType: formType,
          folderPath: formFolder.trim(),
          description: formDescription.trim(),
          ...(isSimpleEnv ? { value: valueStr } : { payload: payloadObj }),
        });
        addToast(`Credential "${editingSecret.name}" updated`);
      }

      setEditorMode('closed');
      await loadCredentials();
      const s = await api.getVaultSummary(accessToken, activeProject.id);
      setSummary(s);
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
    try {
      const res = await api.listSecretVersions(accessToken, activeProject.id, item.id);
      setVersions(res.data || []);
    } catch {
      setVersions([]);
    }
  }

  async function handleRollback(version: number) {
    if (!accessToken || !activeProject?.id || !historyTarget) return;
    if (!confirm(`Roll back "${historyTarget.name}" to v${version}?`)) return;
    setRollingBack(version);
    try {
      await api.rollbackSecretVersion(accessToken, activeProject.id, historyTarget.id, version);
      addToast(`Rolled back "${historyTarget.name}" to v${version}`);
      setHistoryTarget(null);
      await loadCredentials();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setRollingBack(null);
    }
  }

  async function handleDelete(item: api.SecretMeta) {
    if (!accessToken || !activeProject?.id) return;
    if (!confirm(`Soft-delete "${item.name}" from ${activeEnv}?`)) return;
    try {
      await api.deleteVaultCredential(accessToken, activeProject.id, item.id);
      addToast(`Deleted "${item.name}"`);
      await loadCredentials();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function openShareModal(item: api.SecretMeta) {
    if (!accessToken || !activeProject?.id) return;
    setShareTarget(item);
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
      setExistingShares(userRes.data || []);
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
        permission: folderSharePerm,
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

  async function handleImportEnv(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeProject?.id || !importText.trim()) return;
    const lines = importText
      .split(/\r?\n/)
      .map(l => l.trim())
      .filter(l => l && !l.startsWith('#'));

    const entries: Array<{ name: string; value: string }> = [];
    for (const line of lines) {
      const idx = line.indexOf('=');
      if (idx <= 0) continue;
      const name = line.slice(0, idx).trim();
      let value = line.slice(idx + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }
      if (name && value) entries.push({ name, value });
    }

    if (entries.length === 0) {
      addToast('No valid KEY=VALUE lines found', 'error');
      return;
    }

    setImporting(true);
    try {
      const res = await api.bulkImportEnv(accessToken, activeProject.id, activeEnv, entries, importFolder.trim());
      addToast(`Imported ${res.createdCount} secret(s), skipped ${res.skippedCount}`);
      setShowImport(false);
      setImportText('');
      await loadCredentials();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setImporting(false);
    }
  }

  async function handleExportEnv() {
    if (!accessToken || !activeProject?.id) return;
    try {
      const lines: string[] = [];
      for (const item of filteredCredentials) {
        const detail = await api.getVaultCredentialValue(accessToken, activeProject.id, item.id, true);
        lines.push(`${detail.name}=${detail.value}`);
      }
      const blob = new Blob([lines.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${activeProject.slug || 'project'}.${activeEnv}.env`;
      a.click();
      URL.revokeObjectURL(url);
      addToast(`Exported ${lines.length} credential(s)`);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  function copyWithAutoClear(text: string, label: string) {
    navigator.clipboard.writeText(text);
    addToast(`${label} copied (auto-clears in 30s)`);
    if (timerRef.current) clearInterval(timerRef.current);
    setClipboardTimer(30);
    timerRef.current = setInterval(() => {
      setClipboardTimer(prev => {
        if (prev <= 1) {
          if (timerRef.current) clearInterval(timerRef.current);
          navigator.clipboard.writeText('').catch(() => {});
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
  }

  if (!activeProject) {
    return (
      <>
        <AppPageHeader
          kicker="Vault Explorer"
          title="No Project Selected"
          description="Select an Organization and Project before browsing or storing credentials."
        />
        <div className="card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
          <div>
            <div style={{ fontWeight: 600 }}>Choose a project workspace</div>
            <p style={{ fontSize: '0.85rem', color: 'var(--on-surface-variant)', marginTop: 4 }}>
              Active Organization: <strong>{activeOrganization?.name || 'None'}</strong>
            </p>
          </div>
          <Link href="/workspace" className="btn btn-primary">
            Select Organization &amp; Project →
          </Link>
        </div>
      </>
    );
  }

  const connectionSnippet = revealed ? buildConnectionSnippet(revealed.credentialType, revealed.payload) : null;

  return (
    <>
      <AppPageHeader
        kicker={`${activeOrganization?.name || 'Organization'} › ${activeProject.name}`}
        title="🔐 Vault Explorer"
        description="Manage AWS, GCP, Azure, PostgreSQL, Grafana, SSH, API keys, and environment variables across environments and server folders."
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className={`btn ${viewMode === 'manage' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => setViewMode(viewMode === 'manage' ? 'list' : 'manage')}
            >
              🗂️ {viewMode === 'manage' ? 'Back to Credentials' : 'Manage Envs & Folders'}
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
            <button type="button" className="btn btn-ghost" onClick={() => setShowImport(true)}>
              📥 Import .env
            </button>
            <button type="button" className="btn btn-ghost" onClick={handleExportEnv} disabled={filteredCredentials.length === 0}>
              📤 Export .env
            </button>
            <button type="button" className="btn btn-primary" onClick={openCreateModal}>
              + Add Credential
            </button>
          </div>
        }
      />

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
                    {diffMatrix.environments.map(e => (
                      <th key={e}>🌿 {e}</th>
                    ))}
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
                                <span className="badge badge-error">Missing</span>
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
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                      <span style={{ width: 10, height: 10, borderRadius: '50%', background: env.color, display: 'inline-block' }} />
                      <strong style={{ fontFamily: 'var(--font-mono)', fontSize: '0.88rem' }}>{env.name}</strong>
                      {env.isProtected && <span className="badge badge-primary" style={{ fontSize: '0.66rem' }}>🔒 Protected</span>}
                      <span style={{ fontSize: '0.74rem', color: 'var(--outline)' }}>
                        {env.secretCount} secret(s) · {env.folderCount} folder(s)
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                      <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => void handleViewEnvironment(env.slug)}>
                        👁 View
                      </button>
                      <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => openEditEnvironment(env)}>
                        ✏️ Rename / Edit
                      </button>
                      <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem', color: 'var(--error)' }} onClick={() => openDeleteEnvironment(env)}>
                        🗑️ Delete
                      </button>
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
                <h3 style={{ margin: 0, fontSize: '1rem' }}>📂 Folders in 🌿 {activeEnv} ({folderDetails.length})</h3>
                <p style={{ margin: '0.15rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                  Create folders, inspect server metadata, rename paths across credentials/shares, or remove.
                </p>
              </div>
              <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                <select
                  className="form-input"
                  value={activeEnv}
                  onChange={e => {
                    setActiveEnv(e.target.value);
                    setActiveFolder('__ALL__');
                  }}
                  style={{ width: 'auto', padding: '0.28rem 0.5rem', fontSize: '0.78rem' }}
                >
                  {environments.map(e => (
                    <option key={e} value={e}>🌿 {e}</option>
                  ))}
                </select>
                <button type="button" className="btn btn-primary" style={{ padding: '0.28rem 0.7rem', fontSize: '0.76rem' }} onClick={openCreateFolderModal}>
                  + New Folder
                </button>
              </div>
            </div>

            {folderDetails.length === 0 ? (
              <p style={{ fontSize: '0.82rem', color: 'var(--outline)' }}>
                No folders in <code>{activeEnv}</code> yet. Click <strong>+ New Folder</strong> (e.g. <code>server-9/db</code>).
              </p>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                {folderDetails.map(folder => (
                  <div
                    key={folder.id}
                    style={{
                      padding: '0.75rem',
                      borderRadius: 'var(--radius-md)',
                      border: folder.path === activeFolder ? '1px solid var(--primary)' : '1px solid var(--border-subtle)',
                      background: 'var(--surface-container-low)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.4rem',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                      <div>
                        <strong style={{ fontFamily: 'var(--font-mono)', fontSize: '0.84rem' }}>📂 {folder.path}</strong>
                        <div style={{ fontSize: '0.73rem', color: 'var(--outline)' }}>
                          {folder.secretCount} secret(s) · {folder.shareCount} active share(s)
                        </div>
                      </div>
                      <div style={{ display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
                        <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => void handleViewFolder(folder.path)}>
                          👁 View
                        </button>
                        <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => openEditFolderModal(folder)}>
                          ✏️ Rename / Edit
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem', color: 'var(--error)' }}
                          onClick={() => {
                            setDeleteFolderTarget(folder);
                            setDeleteFolderMode('unlink');
                          }}
                        >
                          🗑️ Delete
                        </button>
                      </div>
                    </div>
                    {folder.description && <div style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)' }}>{folder.description}</div>}
                    {(folder.metadata?.serverHost || folder.metadata?.serviceType || folder.metadata?.ownerTeam) && (
                      <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                        {folder.metadata?.serverHost && <span className="badge" style={{ fontSize: '0.66rem', fontFamily: 'var(--font-mono)' }}>🖥️ {folder.metadata.serverHost}</span>}
                        {folder.metadata?.serviceType && <span className="badge" style={{ fontSize: '0.66rem' }}>⚙️ {folder.metadata.serviceType}</span>}
                        {folder.metadata?.ownerTeam && <span className="badge" style={{ fontSize: '0.66rem' }}>👥 {folder.metadata.ownerTeam}</span>}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'minmax(290px, 345px) minmax(0, 1fr)',
            gap: 'var(--space-lg)',
            alignItems: 'start',
          }}
        >
          {/* Left Hierarchy Tree */}
          <aside className="card" style={{ padding: 'var(--space-md)' }}>
            <div style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: '0.75rem' }}>
              Infrastructure Tree
            </div>

            <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--primary)', marginBottom: '0.5rem' }}>
              🏢 {activeOrganization?.name}
            </div>

            <div style={{ paddingLeft: '0.65rem', borderLeft: '1px solid var(--border-strong)', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              {projects.map(proj => {
                const isSelectedProj = proj.id === activeProject.id;
                return (
                  <div key={proj.id}>
                    <button
                      type="button"
                      onClick={() => selectProject(proj.id)}
                      style={{
                        width: '100%',
                        textAlign: 'left',
                        background: isSelectedProj ? 'rgba(45, 212, 191, 0.1)' : 'transparent',
                        border: '1px solid transparent',
                        borderColor: isSelectedProj ? 'rgba(45, 212, 191, 0.3)' : 'transparent',
                        borderRadius: 'var(--radius-md)',
                        padding: '0.35rem 0.5rem',
                        color: isSelectedProj ? '#fff' : 'var(--on-surface-variant)',
                        fontWeight: isSelectedProj ? 600 : 400,
                        fontSize: '0.82rem',
                        cursor: 'pointer',
                      }}
                    >
                      📁 {proj.name}
                    </button>

                    {isSelectedProj && (
                      <div style={{ paddingLeft: '0.85rem', marginTop: '0.35rem', borderLeft: '1px dashed var(--border-subtle)', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                        {environments.map(env => {
                          const isEnv = env === activeEnv;
                          const envMeta = envDetails.find(e => e.slug === env);
                          const count = envMeta?.secretCount ?? summary?.envCounts?.[env] ?? (isEnv ? credentials.length : 0);
                          return (
                            <div key={env}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '0.2rem' }}>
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
                                    padding: '0.3rem 0.5rem',
                                    borderRadius: 'var(--radius-sm)',
                                    border: 'none',
                                    background: isEnv ? 'var(--surface-container-high)' : 'transparent',
                                    color: isEnv ? 'var(--primary)' : 'var(--on-surface-variant)',
                                    fontFamily: 'var(--font-mono)',
                                    fontSize: '0.76rem',
                                    cursor: 'pointer',
                                    minWidth: 0,
                                  }}
                                >
                                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                    🌿 {env} {envMeta?.isProtected ? '🔒' : ''}
                                  </span>
                                  <span style={{ opacity: 0.75 }}>{count}</span>
                                </button>
                                <button
                                  type="button"
                                  title={`View ${env} metadata & details`}
                                  onClick={() => void handleViewEnvironment(env)}
                                  style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 4, cursor: 'pointer', fontSize: '0.68rem', color: 'var(--on-surface-variant)', padding: '2px 4px', lineHeight: 1 }}
                                >
                                  👁
                                </button>
                                <button
                                  type="button"
                                  title={`Rename / Edit ${env}`}
                                  onClick={() => void openEditEnvironmentBySlug(env)}
                                  style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 4, cursor: 'pointer', fontSize: '0.68rem', color: 'var(--on-surface-variant)', padding: '2px 4px', lineHeight: 1 }}
                                >
                                  ✏️
                                </button>
                                <button
                                  type="button"
                                  title={`Delete ${env}`}
                                  onClick={() => void openDeleteEnvironmentBySlug(env)}
                                  style={{ background: 'var(--surface-container-low)', border: '1px solid rgba(244, 63, 94, 0.35)', borderRadius: 4, cursor: 'pointer', fontSize: '0.68rem', color: 'var(--error)', padding: '2px 4px', lineHeight: 1 }}
                                >
                                  🗑️
                                </button>
                              </div>

                              {isEnv && (
                                <div style={{ paddingLeft: '0.75rem', marginTop: '0.2rem', display: 'flex', flexDirection: 'column', gap: '0.15rem' }}>
                                  <button
                                    type="button"
                                    onClick={() => setActiveFolder('__ALL__')}
                                    style={{
                                      textAlign: 'left',
                                      padding: '0.2rem 0.45rem',
                                      borderRadius: 'var(--radius-sm)',
                                      border: 'none',
                                      background: activeFolder === '__ALL__' ? 'rgba(45, 212, 191, 0.14)' : 'transparent',
                                      color: activeFolder === '__ALL__' ? '#fff' : 'var(--outline)',
                                      fontSize: '0.73rem',
                                      cursor: 'pointer',
                                    }}
                                  >
                                    📂 All folders
                                  </button>
                                  {foldersInEnv.map(folder => (
                                    <div key={folder} style={{ display: 'flex', alignItems: 'center', gap: '0.18rem' }}>
                                      <button
                                        type="button"
                                        onClick={() => setActiveFolder(folder)}
                                        style={{
                                          flex: 1,
                                          textAlign: 'left',
                                          padding: '0.2rem 0.45rem',
                                          borderRadius: 'var(--radius-sm)',
                                          border: 'none',
                                          background: activeFolder === folder ? 'rgba(45, 212, 191, 0.14)' : 'transparent',
                                          color: activeFolder === folder ? '#fff' : 'var(--outline)',
                                          fontSize: '0.73rem',
                                          fontFamily: 'var(--font-mono)',
                                          cursor: 'pointer',
                                          overflow: 'hidden',
                                          textOverflow: 'ellipsis',
                                          whiteSpace: 'nowrap',
                                        }}
                                      >
                                        └ 📂 {folder}
                                      </button>
                                      <button
                                        type="button"
                                        title={`View folder ${folder}`}
                                        onClick={() => void handleViewFolder(folder)}
                                        style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 4, cursor: 'pointer', fontSize: '0.64rem', color: 'var(--on-surface-variant)', padding: '2px 4px', lineHeight: 1 }}
                                      >
                                        👁
                                      </button>
                                      <button
                                        type="button"
                                        title={`Rename / Edit folder ${folder}`}
                                        onClick={() => void openEditFolderByPath(folder)}
                                        style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 4, cursor: 'pointer', fontSize: '0.64rem', color: 'var(--on-surface-variant)', padding: '2px 4px', lineHeight: 1 }}
                                      >
                                        ✏️
                                      </button>
                                      <button
                                        type="button"
                                        title={`Delete folder ${folder}`}
                                        onClick={() => void openDeleteFolderByPath(folder)}
                                        style={{ background: 'var(--surface-container-low)', border: '1px solid rgba(244, 63, 94, 0.35)', borderRadius: 4, cursor: 'pointer', fontSize: '0.64rem', color: 'var(--error)', padding: '2px 4px', lineHeight: 1 }}
                                      >
                                        🗑️
                                      </button>
                                    </div>
                                  ))}
                                  <button
                                    type="button"
                                    onClick={openCreateFolderModal}
                                    style={{
                                      textAlign: 'left',
                                      padding: '0.2rem 0.45rem',
                                      borderRadius: 'var(--radius-sm)',
                                      border: '1px dashed var(--border-subtle)',
                                      background: 'transparent',
                                      color: 'var(--primary)',
                                      fontSize: '0.7rem',
                                      cursor: 'pointer',
                                      marginTop: 2,
                                    }}
                                  >
                                    + New Folder
                                  </button>
                                </div>
                              )}
                            </div>
                          );
                        })}

                        {/* Add custom environment (persisted to PostgreSQL) */}
                        <div style={{ display: 'flex', gap: '0.25rem', marginTop: '0.35rem' }}>
                          <input
                            className="form-input"
                            placeholder="+ custom env"
                            value={customEnvInput}
                            onChange={e => setCustomEnvInput(e.target.value)}
                            style={{ padding: '0.2rem 0.45rem', fontSize: '0.72rem' }}
                          />
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                            onClick={() => void handleCreateEnvironmentQuick()}
                          >
                            Add
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </aside>

          {/* Main Credentials Panel */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
            {/* Filters */}
            <div className="card" style={{ padding: 'var(--space-md)', display: 'flex', flexWrap: 'wrap', gap: '0.75rem', alignItems: 'center' }}>
              <input
                className="form-input"
                placeholder="Search by credential name, folder (e.g. server-9/db), or type…"
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                style={{ flex: '1 1 240px' }}
              />
              <select
                className="form-input"
                value={typeFilter}
                onChange={e => setTypeFilter(e.target.value)}
                style={{ width: 'auto', minWidth: 185 }}
              >
                <option value="__ALL__">All Credential Types</option>
                {CREDENTIAL_TYPE_CATALOG.map(t => (
                  <option key={t.id} value={t.id}>
                    {t.emoji} {t.label}
                  </option>
                ))}
              </select>
            </div>

            {/* Credentials List */}
            <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
              <div style={{ padding: 'var(--space-md) var(--space-lg)', borderBottom: '1px solid var(--border-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.65rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
                  <div style={{ fontSize: '0.9rem', fontWeight: 600 }}>
                    🌿 {activeEnv}
                    {activeFolder !== '__ALL__' && (
                      <span style={{ color: 'var(--primary)', fontFamily: 'var(--font-mono)', marginLeft: 8 }}>
                        / {activeFolder}
                      </span>
                    )}
                  </div>
                  <div style={{ display: 'inline-flex', gap: '0.28rem', flexWrap: 'wrap' }}>
                    {activeFolder === '__ALL__' ? (
                      <>
                        <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => void handleViewEnvironment(activeEnv)}>
                          👁 View Env
                        </button>
                        <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => void openEditEnvironmentBySlug(activeEnv)}>
                          ✏️ Rename / Edit
                        </button>
                        <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem', color: 'var(--error)' }} onClick={() => void openDeleteEnvironmentBySlug(activeEnv)}>
                          🗑️ Delete
                        </button>
                      </>
                    ) : (
                      <>
                        <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => void handleViewFolder(activeFolder)}>
                          👁 View Folder
                        </button>
                        <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => void openEditFolderByPath(activeFolder)}>
                          ✏️ Rename / Edit
                        </button>
                        <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem', color: 'var(--error)' }} onClick={() => void openDeleteFolderByPath(activeFolder)}>
                          🗑️ Delete
                        </button>
                        <button type="button" className="btn btn-ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem', color: 'var(--primary)' }} onClick={() => setFolderShareOpen(true)}>
                          🔗 Share Folder
                        </button>
                      </>
                    )}
                  </div>
                </div>
                <span className="badge badge-primary">{filteredCredentials.length} items</span>
              </div>

              {loading ? (
                <div style={{ padding: 'var(--space-xl)', textAlign: 'center', color: 'var(--outline)' }}>
                  Decrypting vault index…
                </div>
              ) : filteredCredentials.length === 0 ? (
                <div style={{ padding: 'var(--space-xl)', textAlign: 'center' }}>
                  <div style={{ fontSize: '2rem', marginBottom: 8 }}>🔐</div>
                  <div style={{ fontWeight: 600 }}>No credentials in this scope</div>
                  <p style={{ fontSize: '0.82rem', color: 'var(--outline)', marginTop: 4 }}>
                    Add AWS, GCP, Azure, PostgreSQL, Grafana, SSH keys, API keys, or environment variables.
                  </p>
                </div>
              ) : (
                <div style={{ overflowX: 'auto' }}>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Credential</th>
                        <th>Type</th>
                        <th>Folder / Server</th>
                        <th>Sharing</th>
                        <th>Age / Ver</th>
                        <th style={{ textAlign: 'right' }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredCredentials.map(item => {
                        const typeDef = getCredentialTypeDef(item.credentialType);
                        const age = formatAgeLabel(item.updatedAt);
                        return (
                          <tr key={item.id}>
                            <td>
                              <div style={{ fontWeight: 600, fontFamily: 'var(--font-mono)', fontSize: '0.84rem', color: '#fff' }}>
                                {item.name}
                              </div>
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
                                }}
                              >
                                {typeDef.emoji} {typeDef.shortLabel}
                              </span>
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem', color: 'var(--on-surface-variant)' }}>
                              {item.folderPath ? `📂 ${item.folderPath}` : '—'}
                            </td>
                            <td>
                              {item.isShared ? (
                                <span
                                  className="badge"
                                  title="Micro-shared with specific user(s)"
                                  style={{
                                    background: 'rgba(45, 212, 191, 0.14)',
                                    color: 'var(--primary)',
                                    border: '1px solid rgba(45, 212, 191, 0.4)',
                                  }}
                                >
                                  🔗 Shared ({item.sharedCount})
                                </span>
                              ) : (
                                <span style={{ fontSize: '0.75rem', color: 'var(--outline)' }}>Private</span>
                              )}
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>
                              <div>v{item.version}</div>
                              <div style={{ fontSize: '0.68rem', color: age.stale ? 'var(--tertiary)' : 'var(--outline)' }}>
                                {age.label}
                              </div>
                            </td>
                            <td style={{ textAlign: 'right' }}>
                              <div style={{ display: 'inline-flex', gap: '0.3rem', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                                <button type="button" className="btn btn-ghost" style={{ padding: '0.26rem 0.5rem', fontSize: '0.72rem' }} onClick={() => handleReveal(item)}>
                                  👁️ Reveal
                                </button>
                                <button type="button" className="btn btn-ghost" style={{ padding: '0.26rem 0.5rem', fontSize: '0.72rem' }} onClick={() => openEditModal(item)}>
                                  ✏️ Edit
                                </button>
                                <button type="button" className="btn btn-ghost" style={{ padding: '0.26rem 0.5rem', fontSize: '0.72rem' }} onClick={() => openHistoryModal(item)}>
                                  📜 History
                                </button>
                                <button type="button" className="btn btn-ghost" style={{ padding: '0.26rem 0.5rem', fontSize: '0.72rem', borderColor: 'rgba(45, 212, 191, 0.35)', color: 'var(--primary)' }} onClick={() => openShareModal(item)}>
                                  🔗 Share
                                </button>
                                <button type="button" className="btn btn-ghost" style={{ padding: '0.26rem 0.5rem', fontSize: '0.72rem', color: 'var(--error)' }} onClick={() => handleDelete(item)}>
                                  🗑️
                                </button>
                              </div>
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
        </div>
      )}

      {/* Create / Edit Typed Credential Modal */}
      {editorMode !== 'closed' && (
        <div className="modal-overlay" onClick={() => setEditorMode('closed')}>
          <div className="modal" style={{ maxWidth: 780 }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '1rem', marginBottom: 'var(--space-md)' }}>
              <div>
                <h3 style={{ marginBottom: 4 }}>
                  {editorMode === 'create' ? `➕ Add Credential (${activeEnv})` : `✏️ Edit ${editingSecret?.name}`}
                </h3>
                <p style={{ fontSize: '0.8rem', color: 'var(--outline)', margin: 0 }}>
                  Encrypted in RAM with a unique AES-256-GCM DEK wrapped by the master KEK.
                </p>
              </div>
              <button type="button" className="btn btn-ghost" style={{ padding: '0.25rem 0.6rem', fontSize: '0.8rem' }} onClick={() => setEditorMode('closed')}>
                ✕
              </button>
            </div>

            <form onSubmit={handleSaveCredential} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
              <div>
                <label className="form-label">Credential Type</label>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(132px, 1fr))', gap: '0.4rem' }}>
                  {CREDENTIAL_TYPE_CATALOG.map(t => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => setFormType(t.id)}
                      style={{
                        padding: '0.45rem 0.55rem',
                        borderRadius: 'var(--radius-md)',
                        border: formType === t.id ? `1px solid ${t.color}` : '1px solid var(--border-subtle)',
                        background: formType === t.id ? 'rgba(45, 212, 191, 0.12)' : 'var(--surface-container-low)',
                        color: formType === t.id ? '#fff' : 'var(--on-surface-variant)',
                        fontSize: '0.75rem',
                        textAlign: 'left',
                        cursor: 'pointer',
                      }}
                    >
                      {t.emoji} {t.shortLabel}
                    </button>
                  ))}
                </div>
              </div>

              {editorMode === 'create' && formType === 'ENV_VAR' ? (
                <>
                  <div>
                    <label className="form-label">Folder / Server Path</label>
                    <input
                      className="form-input"
                      placeholder="e.g. server-9/db or app"
                      value={formFolder}
                      onChange={e => setFormFolder(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="form-label">Description (optional)</label>
                    <textarea
                      className="form-input"
                      rows={3}
                      style={{ resize: 'both', maxWidth: '100%', minHeight: '5rem' }}
                      placeholder="Environment variables for service, rotation notes, or server context..."
                      value={formDescription}
                      onChange={e => setFormDescription(e.target.value)}
                    />
                  </div>

                  <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 'var(--space-md)', display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div style={{ fontSize: '0.84rem', fontWeight: 600, color: activeTypeDef.color }}>
                        {activeTypeDef.emoji} Environment Variable Key-Value Pairs
                      </div>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ padding: '0.32rem 0.7rem', fontSize: '0.76rem', borderColor: 'rgba(45, 212, 191, 0.4)', color: 'var(--primary)' }}
                        onClick={() => setEnvPairs(prev => [...prev, { key: '', value: '' }])}
                      >
                        + Add Key-Value Pair
                      </button>
                    </div>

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
                          <button
                            type="button"
                            className="btn btn-ghost"
                            style={{ padding: '0.42rem 0.65rem', fontSize: '0.78rem', color: 'var(--error)' }}
                            onClick={() => setEnvPairs(prev => prev.filter((_, i) => i !== idx))}
                            title="Remove pair"
                          >
                            ✕
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-sm)' }}>
                    <div>
                      <label className="form-label">Credential Name *</label>
                      <input
                        className="form-input"
                        placeholder="e.g. DATABASE_URL or readonly-user"
                        value={formName}
                        onChange={e => setFormName(e.target.value)}
                        disabled={editorMode === 'edit'}
                        required
                      />
                    </div>
                    <div>
                      <label className="form-label">Folder / Server Path</label>
                      <input
                        className="form-input"
                        placeholder="e.g. server-9/db or aws/prod"
                        value={formFolder}
                        onChange={e => setFormFolder(e.target.value)}
                      />
                    </div>
                  </div>

                  <div>
                    <label className="form-label">Description (optional)</label>
                    <textarea
                      className="form-input"
                      rows={3}
                      style={{ resize: 'both', maxWidth: '100%', minHeight: '5rem' }}
                      placeholder="Read-only replica credentials for analytics server..."
                      value={formDescription}
                      onChange={e => setFormDescription(e.target.value)}
                    />
                  </div>

                  <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 'var(--space-md)', display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div style={{ fontSize: '0.82rem', fontWeight: 600, color: activeTypeDef.color }}>
                        {activeTypeDef.emoji} {activeTypeDef.label} Fields
                      </div>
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

                    {activeTypeDef.fields.map(field => {
                      const isSecret = field.type === 'password';
                      const showPlain = !!maskedInputs[field.key];
                      return (
                        <div key={field.key}>
                          <label className="form-label">
                            {field.label} {field.required ? '*' : ''}
                          </label>
                          {field.type === 'textarea' ? (
                            <textarea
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
                </>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.25rem' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditorMode('closed')}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? 'Encrypting…' : editorMode === 'create' ? 'Encrypt & Save' : 'Update & Rotate DEK'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Reveal Modal */}
      {revealed && (
        <div className="modal-overlay" onClick={() => setRevealed(null)}>
          <div className="modal" style={{ maxWidth: 620 }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
              <div>
                <h3 style={{ margin: 0 }}>
                  {getCredentialTypeDef(revealed.credentialType).emoji} {revealed.name}
                </h3>
                <div style={{ fontSize: '0.75rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)', marginTop: 2 }}>
                  🌿 {revealed.environment} {revealed.folderPath ? `› 📂 ${revealed.folderPath}` : ''} · v{revealed.version}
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
              </div>
            </div>

            {clipboardTimer > 0 && (
              <div className="badge badge-warning" style={{ marginBottom: '0.75rem' }}>
                ⏱️ Clipboard auto-clear in {clipboardTimer}s
              </div>
            )}

            {revealed.payload ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                {Object.entries(revealed.payload).map(([k, v]) => (
                  <div key={k} style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', padding: '0.6rem 0.75rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>{k}</span>
                      <button type="button" className="btn btn-ghost" style={{ padding: '2px 8px', fontSize: '0.7rem' }} onClick={() => copyWithAutoClear(String(v ?? ''), k)}>
                        Copy
                      </button>
                    </div>
                    <pre style={{ marginTop: 4, fontSize: '0.8rem', fontFamily: 'var(--font-mono)', color: 'var(--primary-fixed)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                      {String(v ?? '')}
                    </pre>
                  </div>
                ))}
                {connectionSnippet && (
                  <div style={{ background: 'var(--surface-container-lowest)', border: '1px solid rgba(45, 212, 191, 0.25)', borderRadius: 'var(--radius-md)', padding: '0.6rem 0.75rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)' }}>⚡ {connectionSnippet.label}</span>
                      <button type="button" className="btn btn-ghost" style={{ padding: '2px 8px', fontSize: '0.7rem' }} onClick={() => copyWithAutoClear(connectionSnippet.command, connectionSnippet.label)}>
                        Copy Snippet
                      </button>
                    </div>
                    <pre style={{ marginTop: 4, fontSize: '0.76rem', fontFamily: 'var(--font-mono)', color: 'var(--secondary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                      {connectionSnippet.command}
                    </pre>
                  </div>
                )}
              </div>
            ) : (
              <div style={{ background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', padding: '0.75rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>VALUE</span>
                  <button type="button" className="btn btn-ghost" style={{ padding: '2px 8px', fontSize: '0.7rem' }} onClick={() => copyWithAutoClear(revealed.value, revealed.name)}>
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
          </div>
        </div>
      )}

      {/* Version History & Rollback Modal */}
      {historyTarget && (
        <div className="modal-overlay" onClick={() => setHistoryTarget(null)}>
          <div className="modal" style={{ maxWidth: 600 }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: 4 }}>📜 Version History · {historyTarget.name}</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Current version: v{historyTarget.version}. Roll back to any prior encrypted snapshot cleanly.
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: '55vh', overflowY: 'auto' }}>
              {versions.map(v => (
                <div
                  key={v.id}
                  style={{
                    padding: '0.65rem 0.75rem',
                    borderRadius: 'var(--radius-md)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--surface-container-low)',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '0.5rem',
                  }}
                >
                  <div>
                    <div style={{ fontWeight: 600, fontSize: '0.84rem' }}>
                      v{v.version} {v.version === historyTarget.version && <span className="badge badge-success" style={{ marginLeft: 4 }}>Current</span>}
                    </div>
                    <div style={{ fontSize: '0.72rem', color: 'var(--outline)', marginTop: 2 }}>
                      {v.changeNote || 'Snapshot'} · {v.createdByEmail || 'system'} · {new Date(v.createdAt).toLocaleString()}
                    </div>
                  </div>
                  {v.version !== historyTarget.version && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ padding: '0.28rem 0.65rem', fontSize: '0.74rem', color: 'var(--primary)' }}
                      onClick={() => handleRollback(v.version)}
                      disabled={rollingBack === v.version}
                    >
                      {rollingBack === v.version ? 'Restoring…' : '↩ Rollback'}
                    </button>
                  )}
                </div>
              ))}
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 'var(--space-md)' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setHistoryTarget(null)}>Close</button>
            </div>
          </div>
        </div>
      )}

      {/* Micro-Level Credential Share + External Burn Link Modal */}
      {shareTarget && (
        <div className="modal-overlay" onClick={() => setShareTarget(null)}>
          <div className="modal" style={{ maxWidth: 660 }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: 4 }}>🔗 Share Credential</h3>
            <p style={{ fontSize: '0.78rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)', marginBottom: 'var(--space-md)' }}>
              🏢 {activeOrganization?.name} › 📁 {activeProject.name} › 🌿 {shareTarget.environment}
              {shareTarget.folderPath ? ` › 📂 ${shareTarget.folderPath}` : ''} › {shareTarget.name}
            </p>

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
                <form onSubmit={handleCreateShare} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)', padding: 'var(--space-md)', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', marginBottom: 'var(--space-lg)' }}>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 170px', gap: 'var(--space-sm)' }}>
                    <div>
                      <label className="form-label">Recipient User Email *</label>
                      <input className="form-input" type="email" placeholder="user9@company.com" value={shareEmail} onChange={e => setShareEmail(e.target.value)} required />
                    </div>
                    <div>
                      <label className="form-label">Access Level *</label>
                      <select className="form-input" value={sharePermission} onChange={e => setSharePermission(e.target.value as 'READ' | 'WRITE')}>
                        <option value="READ">👁️ Read-Only</option>
                        <option value="WRITE">✏️ Read &amp; Write</option>
                      </select>
                    </div>
                  </div>
                  <div>
                    <label className="form-label">Expires At (Date &amp; Time) *</label>
                    <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center' }}>
                      <input className="form-input" type="datetime-local" value={shareExpiry} onChange={e => setShareExpiry(e.target.value)} style={{ flex: '1 1 220px' }} required />
                      {[
                        { label: '+1h', hrs: 1 },
                        { label: '+24h', hrs: 24 },
                        { label: '+7d', hrs: 24 * 7 },
                        { label: '+30d', hrs: 24 * 30 },
                      ].map(preset => (
                        <button key={preset.label} type="button" className="btn btn-ghost" style={{ padding: '0.35rem 0.55rem', fontSize: '0.72rem' }} onClick={() => setShareExpiry(toLocalDateTimeInput(new Date(Date.now() + preset.hrs * 3600 * 1000)))}>
                          {preset.label}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div>
                    <label className="form-label">Note (optional)</label>
                    <input className="form-input" placeholder="Temporary DB read access" value={shareNote} onChange={e => setShareNote(e.target.value)} />
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 4 }}>
                    <button type="submit" className="btn btn-primary" disabled={sharing || !shareEmail}>
                      {sharing ? 'Sharing…' : '🔗 Grant Time-Bound Share'}
                    </button>
                  </div>
                </form>

                <div>
                  <h4 style={{ fontSize: '0.88rem', marginBottom: '0.5rem' }}>Active &amp; Historical User Shares</h4>
                  {existingShares.length === 0 ? (
                    <p style={{ fontSize: '0.8rem', color: 'var(--outline)' }}>No user shares yet.</p>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                      {existingShares.map(s => {
                        const isRevoked = !!s.revokedAt;
                        const isExpired = !isRevoked && new Date(s.expiresAt).getTime() <= Date.now();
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
                              <button type="button" className="btn btn-ghost" style={{ padding: '0.25rem 0.6rem', fontSize: '0.72rem', color: 'var(--error)' }} onClick={() => handleRevokeShare(s.id)}>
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
                <form onSubmit={handleCreateExternalLink} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)', padding: 'var(--space-md)', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', marginBottom: 'var(--space-lg)' }}>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-sm)' }}>
                    <div>
                      <label className="form-label">Max Views (1 = Burn after read)</label>
                      <input className="form-input" type="number" min={1} max={25} value={extMaxViews} onChange={e => setExtMaxViews(Number(e.target.value) || 1)} />
                    </div>
                    <div>
                      <label className="form-label">Optional PIN Code (min 4 chars)</label>
                      <input className="form-input" type="password" placeholder="Optional PIN" value={extPin} onChange={e => setExtPin(e.target.value)} />
                    </div>
                  </div>
                  <div>
                    <label className="form-label">Expires At *</label>
                    <input className="form-input" type="datetime-local" value={extExpiry} onChange={e => setExtExpiry(e.target.value)} required />
                  </div>
                  <div>
                    <label className="form-label">Note for Recipient</label>
                    <input className="form-input" placeholder="For contractor deployment window" value={extNote} onChange={e => setExtNote(e.target.value)} />
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                    <button type="submit" className="btn btn-primary" disabled={sharing}>
                      {sharing ? 'Generating…' : '🔥 Create One-Time Share Link'}
                    </button>
                  </div>
                </form>

                {createdExtUrl && (
                  <div style={{ marginBottom: 'var(--space-md)', padding: '0.75rem', borderRadius: 'var(--radius-md)', border: '1px solid rgba(45, 212, 191, 0.45)', background: 'rgba(13, 148, 136, 0.12)' }}>
                    <div style={{ fontSize: '0.76rem', fontWeight: 600, color: 'var(--primary)', marginBottom: 4 }}>
                      Shareable One-Time URL (copy now — shown once):
                    </div>
                    <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                      <code style={{ flex: 1, fontSize: '0.75rem', wordBreak: 'break-all' }}>{createdExtUrl}</code>
                      <button type="button" className="btn btn-primary" style={{ padding: '0.25rem 0.65rem', fontSize: '0.74rem' }} onClick={() => copyWithAutoClear(createdExtUrl, 'External Share URL')}>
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
                              <button type="button" className="btn btn-ghost" style={{ padding: '0.22rem 0.55rem', fontSize: '0.72rem', color: 'var(--error)' }} onClick={() => handleRevokeExternalLink(l.id)}>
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
          </div>
        </div>
      )}

      {/* Folder-Level Micro-Share Modal */}
      {folderShareOpen && activeFolder !== '__ALL__' && (
        <div className="modal-overlay" onClick={() => setFolderShareOpen(false)}>
          <div className="modal" style={{ maxWidth: 540 }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: 4 }}>🔗 Share Entire Folder</h3>
            <p style={{ fontSize: '0.78rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)', marginBottom: 'var(--space-md)' }}>
              🏢 {activeOrganization?.name} › 📁 {activeProject.name} › 🌿 {activeEnv} › 📂 {activeFolder}/*
            </p>
            <form onSubmit={handleCreateFolderShare} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label className="form-label">Recipient Email *</label>
                <input className="form-input" type="email" placeholder="user9@company.com" value={folderShareEmail} onChange={e => setFolderShareEmail(e.target.value)} required />
              </div>
              <div>
                <label className="form-label">Permission</label>
                <select className="form-input" value={folderSharePerm} onChange={e => setFolderSharePerm(e.target.value as 'READ' | 'WRITE')}>
                  <option value="READ">👁️ Read-Only</option>
                  <option value="WRITE">✏️ Read &amp; Write</option>
                </select>
              </div>
              <div>
                <label className="form-label">Expires At *</label>
                <input className="form-input" type="datetime-local" value={folderShareExpiry} onChange={e => setFolderShareExpiry(e.target.value)} required />
              </div>
              <div>
                <label className="form-label">Note</label>
                <input className="form-input" placeholder="Server 9 database cluster access" value={folderShareNote} onChange={e => setFolderShareNote(e.target.value)} />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setFolderShareOpen(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={sharingFolder}>
                  {sharingFolder ? 'Sharing…' : 'Grant Folder Share'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Bulk .env Import Modal */}
      {showImport && (
        <div className="modal-overlay" onClick={() => setShowImport(false)}>
          <div className="modal" style={{ maxWidth: 560 }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: 4 }}>📥 Import .env into {activeEnv}</h3>
            <p style={{ fontSize: '0.8rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Paste `KEY=VALUE` lines below to encrypt and import them in one batch.
            </p>
            <form onSubmit={handleImportEnv} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label className="form-label">Target Folder (optional)</label>
                <input className="form-input" placeholder="e.g. server-9/app" value={importFolder} onChange={e => setImportFolder(e.target.value)} />
              </div>
              <div>
                <label className="form-label">.env Content</label>
                <textarea className="form-input" rows={8} placeholder={'DATABASE_URL=postgres://localhost/mydb\nAPI_KEY=sk-dev-xxx\nAUTH_SECRET=random-dev-key'} value={importText} onChange={e => setImportText(e.target.value)} style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }} required />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setShowImport(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={importing}>{importing ? 'Importing…' : 'Encrypt & Import'}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* View Environment Metadata Modal */}
      {viewEnvModal && (
        <div className="modal-overlay" onClick={() => setViewEnvModal(null)}>
          <div className="modal" style={{ maxWidth: 520 }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: 4 }}>
              <span style={{ width: 14, height: 14, borderRadius: '50%', background: viewEnvModal.color, display: 'inline-block' }} />
              <h3 style={{ margin: 0 }}>🌿 Environment: {viewEnvModal.name}</h3>
              {viewEnvModal.isProtected && <span className="badge badge-primary">🔒 Protected</span>}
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
          </div>
        </div>
      )}

      {/* Edit / Rename Environment Modal */}
      {editEnvModal && (
        <div className="modal-overlay" onClick={() => setEditEnvModal(null)}>
          <div className="modal" style={{ maxWidth: 540 }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: 4 }}>✏️ Edit / Rename Environment</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Renaming <code>{editEnvModal.slug}</code> automatically cascades across all secrets, folders, and shares in this project.
            </p>
            <form onSubmit={handleSaveEnvironment} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 125px', gap: '0.75rem', alignItems: 'end' }}>
                <div>
                  <label className="form-label" style={{ whiteSpace: 'nowrap' }}>Environment Name / Slug *</label>
                  <input className="form-input" value={envFormName} onChange={e => setEnvFormName(e.target.value)} style={{ height: 40 }} required />
                </div>
                <div>
                  <label className="form-label" style={{ whiteSpace: 'nowrap' }}>Badge Color</label>
                  <input className="form-input" type="color" value={envFormColor} onChange={e => setEnvFormColor(e.target.value)} style={{ width: '100%', height: 40, padding: '4px 6px', cursor: 'pointer' }} />
                </div>
              </div>
              <div>
                <label className="form-label">Description</label>
                <textarea className="form-input" rows={2} value={envFormDesc} onChange={e => setEnvFormDesc(e.target.value)} placeholder="Purpose or deployment tier notes" />
              </div>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.82rem', cursor: 'pointer' }}>
                <input type="checkbox" checked={envFormProtected} onChange={e => setEnvFormProtected(e.target.checked)} />
                🔒 Protect environment from accidental deletion
              </label>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem' }}>
                <div>
                  <label className="form-label">Region</label>
                  <input className="form-input" value={envFormRegion} onChange={e => setEnvFormRegion(e.target.value)} placeholder="us-east-1" />
                </div>
                <div>
                  <label className="form-label">Cluster / Host</label>
                  <input className="form-input" value={envFormCluster} onChange={e => setEnvFormCluster(e.target.value)} placeholder="eks-prod-01" />
                </div>
                <div>
                  <label className="form-label">Owner Team</label>
                  <input className="form-input" value={envFormOwner} onChange={e => setEnvFormOwner(e.target.value)} placeholder="SRE / DevOps" />
                </div>
                <div>
                  <label className="form-label">Deployment URL</label>
                  <input className="form-input" value={envFormUrl} onChange={e => setEnvFormUrl(e.target.value)} placeholder="https://api.example.com" />
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-md)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditEnvModal(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={savingEnv}>
                  {savingEnv ? 'Saving…' : 'Save Environment'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* View Folder Metadata Modal */}
      {viewFolderModal && (
        <div className="modal-overlay" onClick={() => setViewFolderModal(null)}>
          <div className="modal" style={{ maxWidth: 520 }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: 4 }}>📂 Folder: {viewFolderModal.path}</h3>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Environment: {viewFolderModal.envSlug} · ID: {viewFolderModal.id}
            </div>
            {viewFolderModal.description && <p style={{ fontSize: '0.84rem', marginBottom: 'var(--space-md)' }}>{viewFolderModal.description}</p>}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem', fontSize: '0.82rem', marginBottom: 'var(--space-md)' }}>
              <div><div className="form-label">Credentials</div>{viewFolderModal.secretCount}</div>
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
          </div>
        </div>
      )}

      {/* Create / Edit / Rename Folder Modal */}
      {folderModalMode !== 'closed' && (
        <div className="modal-overlay" onClick={() => setFolderModalMode('closed')}>
          <div className="modal" style={{ maxWidth: 540 }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: 4 }}>
              {folderModalMode === 'create' ? `📂 Create Folder in ${activeEnv}` : `✏️ Rename / Edit Folder`}
            </h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Organize server or service credentials cleanly (e.g. <code>server-9/db</code> or <code>aws/eks</code>).
            </p>
            <form onSubmit={handleSaveFolder} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label className="form-label">Folder Path *</label>
                <input className="form-input" value={folderFormPath} onChange={e => setFolderFormPath(e.target.value)} placeholder="e.g. server-9/db" required />
              </div>
              <div>
                <label className="form-label">Description</label>
                <input className="form-input" value={folderFormDesc} onChange={e => setFolderFormDesc(e.target.value)} placeholder="Database replica cluster credentials" />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem' }}>
                <div>
                  <label className="form-label">Server / Host IP</label>
                  <input className="form-input" value={folderFormHost} onChange={e => setFolderFormHost(e.target.value)} placeholder="192.168.1.90" />
                </div>
                <div>
                  <label className="form-label">Service Type</label>
                  <input className="form-input" value={folderFormService} onChange={e => setFolderFormService(e.target.value)} placeholder="PostgreSQL 18 / Redis" />
                </div>
              </div>
              <div>
                <label className="form-label">Owner Team</label>
                <input className="form-input" value={folderFormOwner} onChange={e => setFolderFormOwner(e.target.value)} placeholder="Backend Infra" />
              </div>
              <div>
                <label className="form-label">Operational Notes</label>
                <textarea className="form-input" rows={2} value={folderFormNotes} onChange={e => setFolderFormNotes(e.target.value)} placeholder="Maintenance window or access instructions" />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-md)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setFolderModalMode('closed')}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={savingFolder}>
                  {savingFolder ? 'Saving…' : folderModalMode === 'create' ? 'Create Folder' : 'Save Folder'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete Folder Confirmation Modal */}
      {deleteFolderTarget && (
        <div className="modal-overlay" onClick={() => setDeleteFolderTarget(null)}>
          <div className="modal" style={{ maxWidth: 480 }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: 6 }}>🗑️ Delete Folder: {deleteFolderTarget.path}</h3>
            <p style={{ fontSize: '0.82rem', color: 'var(--on-surface-variant)', marginBottom: 'var(--space-md)' }}>
              This folder currently contains <strong>{deleteFolderTarget.secretCount}</strong> credential(s). Choose how to handle them:
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginBottom: 'var(--space-lg)' }}>
              <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.82rem', cursor: 'pointer' }}>
                <input type="radio" name="delFolderMode" checked={deleteFolderMode === 'unlink'} onChange={() => setDeleteFolderMode('unlink')} />
                Move credentials to environment root (safe — keeps all secrets)
              </label>
              <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.82rem', color: 'var(--error)', cursor: 'pointer' }}>
                <input type="radio" name="delFolderMode" checked={deleteFolderMode === 'purge'} onChange={() => setDeleteFolderMode('purge')} />
                Soft-delete all credentials inside this folder
              </label>
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setDeleteFolderTarget(null)}>Cancel</button>
              <button type="button" className="btn btn-primary" style={{ background: 'var(--error)', color: '#fff' }} onClick={() => void handleConfirmDeleteFolder()}>
                Delete Folder
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Environment Confirmation Modal */}
      {deleteEnvTarget && (
        <div className="modal-overlay" onClick={() => setDeleteEnvTarget(null)}>
          <div className="modal" style={{ maxWidth: 480 }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: 6 }}>🗑️ Delete Environment: {deleteEnvTarget.slug}</h3>
            <p style={{ fontSize: '0.82rem', color: 'var(--on-surface-variant)', marginBottom: 'var(--space-md)' }}>
              This environment currently contains <strong>{deleteEnvTarget.secretCount}</strong> credential(s) and <strong>{deleteEnvTarget.folderCount}</strong> folder(s). Deleting it removes those folders and soft-deletes its credentials.
            </p>
            {environments.length <= 1 ? (
              <div style={{ padding: '0.65rem 0.75rem', borderRadius: 'var(--radius-md)', background: 'rgba(244, 63, 94, 0.12)', border: '1px solid rgba(244, 63, 94, 0.35)', fontSize: '0.8rem', color: 'var(--error)', marginBottom: 'var(--space-md)' }}>
                A project must keep at least one environment. Create another environment before deleting this one.
              </div>
            ) : deleteEnvTarget.isProtected && (
              <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', padding: '0.65rem 0.75rem', borderRadius: 'var(--radius-md)', background: 'rgba(245, 158, 11, 0.12)', border: '1px solid rgba(245, 158, 11, 0.35)', fontSize: '0.8rem', color: '#fbbf24', cursor: 'pointer', marginBottom: 'var(--space-md)' }}>
                <input type="checkbox" checked={deleteEnvUnlock} onChange={e => setDeleteEnvUnlock(e.target.checked)} />
                🔒 Disable protection lock &amp; confirm deleting <strong>{deleteEnvTarget.slug}</strong>
              </label>
            )}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setDeleteEnvTarget(null)}>Cancel</button>
              <button
                type="button"
                className="btn btn-primary"
                style={{ background: 'var(--error)', color: '#fff' }}
                disabled={deletingEnv || environments.length <= 1 || (deleteEnvTarget.isProtected && !deleteEnvUnlock)}
                onClick={() => void handleConfirmDeleteEnvironment()}
              >
                {deletingEnv ? 'Deleting…' : 'Delete Environment'}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
