'use client';

import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import Link from 'next/link';
import AppPageHeader from '@/components/AppPageHeader';
import CloseButton from '@/components/CloseButton';
import Modal, { ModalOverlay } from '@/components/Modal';
import ConfirmActionModal from '@/components/ConfirmActionModal';
import RoutePermissionGuard from '@/components/RoutePermissionGuard';
import { EmptyState, LoadingState } from '@/components/LoadingState';
import { BarChart, CHART_PALETTE, DonutPieChart } from '@/components/Charts';
import { PageModeTabs, usePageModeTab, useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import SmoothSelect from '@/components/SmoothSelect';
import { FolderInlineLabel, IconEye, IconRefresh, IconTrash, VaultFolderIcon } from '@/components/kv-icons';
import { evaluateUiAccess } from '@/lib/access-control';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { getCredentialTypeDef } from '@/lib/credential-types';
import { useLatestRequest } from '@/lib/use-latest-request';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import * as api from '@/lib/api';

type KindFilter = 'ALL' | api.RecycleBinItemKind;

const KIND_META: Record<
  api.RecycleBinItemKind,
  { label: string; shortLabel: string; emoji: ReactNode; color: string }
> = {
  SECRET: { label: 'Credential', shortLabel: 'Credentials', emoji: '🔐', color: '#2dd4bf' },
  PROJECT: { label: 'Project', shortLabel: 'Projects', emoji: <VaultFolderIcon size="xs" open />, color: '#38bdf8' },
  VAULT_ENVIRONMENT: { label: 'Environment', shortLabel: 'Environments', emoji: '🌿', color: '#34d399' },
  VAULT_FOLDER: { label: 'Folder', shortLabel: 'Folders', emoji: <VaultFolderIcon size="xs" open />, color: '#f59e0b' },
  CUSTOM_ROLE: { label: 'Custom Role', shortLabel: 'Roles', emoji: '🎭', color: '#a78bfa' },
  WEBHOOK: { label: 'Alert Channel', shortLabel: 'Alerts', emoji: '🔔', color: '#f472b6' },
  ORG_MEMBER: { label: 'Deleted User', shortLabel: 'Users', emoji: '👤', color: '#818cf8' },
};

const ALL_KINDS: api.RecycleBinItemKind[] = [
  'SECRET',
  'PROJECT',
  'VAULT_ENVIRONMENT',
  'VAULT_FOLDER',
  'ORG_MEMBER',
  'CUSTOM_ROLE',
  'WEBHOOK',
];

function notifyRecycleBinChanged() {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new Event('infravault:recycle-bin-updated'));
  }
}

export default function RecycleBinPage() {
  const { accessToken, activeOrganization, projects, user, refreshOrganizations, hasPermission } = useAuth();
  const { addToast } = useToast();

  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [viewMode, setViewMode] = useViewMode('infravault_view_recycle_bin', 'row');

  const uiAccess = useMemo(
    () => evaluateUiAccess({ user, activeOrganization, projects }),
    [user, activeOrganization, projects],
  );
  const orgId = activeOrganization?.id;
  const canLoad = Boolean(accessToken && orgId && uiAccess.canAccessRecycleBin);
  const startRequest = useLatestRequest();
  const [items, setItems] = useState<api.UnifiedRecycleBinItem[]>([]);
  const [counts, setCounts] = useState<api.RecycleBinCounts>({
    total: 0,
    SECRET: 0,
    PROJECT: 0,
    VAULT_ENVIRONMENT: 0,
    VAULT_FOLDER: 0,
    CUSTOM_ROLE: 0,
    WEBHOOK: 0,
    ORG_MEMBER: 0,
  });
  const [analytics, setAnalytics] = useState<api.OrganizationAnalyticsResponse | null>(null);
  const [loading, setLoading] = useState(canLoad);
  const [restrictedError, setRestrictedError] = useState('');

  const [kindFilter, setKindFilter] = useState<KindFilter>('ALL');
  const [projectFilter, setProjectFilter] = useState<string>('');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  const [restoringKey, setRestoringKey] = useState<string | null>(null);
  const [purgeTarget, setPurgeTarget] = useState<api.UnifiedRecycleBinItem | null>(null);
  const [purging, setPurging] = useState(false);

  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkPurgeModalOpen, setBulkPurgeModalOpen] = useState(false);
  const [inspectTarget, setInspectTarget] = useState<api.UnifiedRecycleBinItem | null>(null);

  const [emptyModalOpen, setEmptyModalOpen] = useState(false);
  const [emptyConfirmText, setEmptyConfirmText] = useState('');
  const [emptying, setEmptying] = useState(false);

  const isAuditor = !user?.customRoleName && !user?.customRoleId && activeOrganization?.role === 'AUDITOR';
  const canEmptyRecycleBin =
    !isAuditor &&
    ((activeOrganization?.role === 'OWNER' && !user?.customRoleId) ||
      hasPermission('delete_secrets') ||
      hasPermission('manage_projects') ||
      hasPermission('manage_roles') ||
      hasPermission('manage_webhooks') ||
      hasPermission('invite_users')) &&
    items.some(i => i.canPurge);

  const fetchData = useCallback(async () => {
    const isLatest = startRequest();
    await Promise.resolve();
    if (!isLatest()) return;
    if (!accessToken || !orgId || !uiAccess.canAccessRecycleBin) {
      setLoading(false);
      return;
    }
    await Promise.all([
      api.listRecycleBin(accessToken),
      api.getOrganizationAnalytics(accessToken, orgId).catch(() => null),
    ])
      .then(([binRes, analyticsRes]) => {
        if (!isLatest()) return;
        setItems(binRes.items || []);
        setCounts(
          binRes.counts || {
            total: 0,
            SECRET: 0,
            PROJECT: 0,
            VAULT_ENVIRONMENT: 0,
            VAULT_FOLDER: 0,
            CUSTOM_ROLE: 0,
            WEBHOOK: 0,
            ORG_MEMBER: 0,
          },
        );
        if (analyticsRes) setAnalytics(analyticsRes);
      })
      .catch((err: unknown) => {
        if (!isLatest()) return;
        const msg = (err as Error).message || 'Failed to load Recycle Bin';
        setRestrictedError(msg);
        setItems([]);
      })
      .finally(() => {
        if (isLatest()) setLoading(false);
      });
  }, [accessToken, orgId, startRequest, uiAccess.canAccessRecycleBin]);

  function beginLoading() {
    setLoading(canLoad);
    if (canLoad) setRestrictedError('');
  }

  useResetOnChange(JSON.stringify([accessToken, orgId]), beginLoading);

  useEffect(() => {
    let active = true;
    void Promise.resolve().then(() => {
      if (active) void fetchData();
    });
    return () => {
      active = false;
    };
  }, [fetchData]);

  async function loadData() {
    beginLoading();
    await fetchData();
  }

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter(item => {
      if (kindFilter !== 'ALL' && item.itemKind !== kindFilter) return false;
      if (projectFilter && item.projectId !== projectFilter) return false;
      if (q) {
        const hay = [
          item.title,
          item.subtitle || '',
          item.projectName || '',
          item.environment || '',
          item.folderPath || '',
          item.deletedByEmail || '',
          KIND_META[item.itemKind].label,
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [items, kindFilter, projectFilter, search]);

  useResetOnChange(JSON.stringify([kindFilter, projectFilter, search, pageSize]), () => {
    setPage(1);
    setSelectedKeys([]);
  });

  const itemKey = (i: { itemKind: api.RecycleBinItemKind; id: string }) => `${i.itemKind}:${i.id}`;
  const selectableItems = filteredItems.filter(i => i.canRestore || i.canPurge);

  const selectedItems = useMemo(() => {
    const set = new Set(selectedKeys);
    return items.filter(i => set.has(`${i.itemKind}:${i.id}`));
  }, [items, selectedKeys]);

  const restorableSelected = useMemo(
    () => selectedItems.filter(i => i.canRestore),
    [selectedItems],
  );
  const purgeableSelected = useMemo(
    () => selectedItems.filter(i => i.canPurge),
    [selectedItems],
  );

  function toggleSelection(item: api.UnifiedRecycleBinItem) {
    const k = itemKey(item);
    setSelectedKeys(prev => (prev.includes(k) ? prev.filter(x => x !== k) : [...prev, k]));
  }

  async function handleBulkRestore() {
    if (!accessToken || restorableSelected.length === 0) return;
    setBulkBusy(true);
    try {
      const hasProject = restorableSelected.some(i => i.itemKind === 'PROJECT');
      const res = await api.bulkRestoreRecycleBinItems(
        accessToken,
        restorableSelected.map(i => ({ itemKind: i.itemKind, id: i.id })),
      );
      if (res.restoredCount > 0) {
        addToast(`Restored ${res.restoredCount} item(s) from Recycle Bin`);
      }
      if (res.failed.length > 0) {
        addToast(`${res.failed.length} item(s) could not be restored: ${res.failed[0].error}`, 'error');
      }
      if (hasProject) {
        await refreshOrganizations();
      }
      setSelectedKeys([]);
      notifyRecycleBinChanged();
      await loadData();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setBulkBusy(false);
    }
  }

  async function handleConfirmBulkPurge() {
    if (!accessToken || purgeableSelected.length === 0) return;
    setBulkBusy(true);
    try {
      const res = await api.bulkPurgeRecycleBinItems(
        accessToken,
        purgeableSelected.map(i => ({ itemKind: i.itemKind, id: i.id })),
      );
      if (res.purgedCount > 0) {
        addToast(`Permanently deleted ${res.purgedCount} item(s)`);
      }
      if (res.failed.length > 0) {
        addToast(`${res.failed.length} item(s) failed: ${res.failed[0].error}`, 'error');
      }
      setBulkPurgeModalOpen(false);
      setSelectedKeys([]);
      notifyRecycleBinChanged();
      await loadData();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setBulkBusy(false);
    }
  }

  const totalPages = Math.max(1, Math.ceil(filteredItems.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const paginatedItems = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredItems.slice(start, start + pageSize);
  }, [filteredItems, safePage, pageSize]);

  async function handleRestore(item: api.UnifiedRecycleBinItem) {
    if (!accessToken) return;
    const key = `${item.itemKind}:${item.id}`;
    setRestoringKey(key);
    try {
      await api.restoreRecycleBinItem(accessToken, item.itemKind, item.id);
      addToast(`Restored ${KIND_META[item.itemKind].label}: "${item.title}"`);
      if (item.itemKind === 'PROJECT') {
        await refreshOrganizations();
      }
      notifyRecycleBinChanged();
      await loadData();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setRestoringKey(null);
    }
  }

  async function handleConfirmPurge() {
    if (!accessToken || !purgeTarget) return;
    setPurging(true);
    try {
      await api.purgeRecycleBinItem(accessToken, purgeTarget.itemKind, purgeTarget.id);
      addToast(`Permanently deleted "${purgeTarget.title}"`);
      setPurgeTarget(null);
      notifyRecycleBinChanged();
      await loadData();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setPurging(false);
    }
  }

  async function handleEmptyBin(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken) return;
    if (emptyConfirmText.trim().toUpperCase() !== 'EMPTY RECYCLE BIN') {
      addToast('Type EMPTY RECYCLE BIN to confirm', 'error');
      return;
    }
    setEmptying(true);
    try {
      const res = await api.emptyRecycleBin(accessToken, emptyConfirmText.trim(), kindFilter);
      addToast(`Permanently purged ${res.totalPurged} item(s) from Recycle Bin`);
      setEmptyModalOpen(false);
      setEmptyConfirmText('');
      notifyRecycleBinChanged();
      await loadData();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setEmptying(false);
    }
  }

  const categoryChartData = useMemo(
    () =>
      ALL_KINDS.map((k, idx) => ({
        label: KIND_META[k].shortLabel,
        value: counts[k],
        color: KIND_META[k].color || CHART_PALETTE[idx % CHART_PALETTE.length],
      })),
    [counts],
  );

  const projectBreakdownData = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of items) {
      const label = item.projectName || 'Organization Scope';
      map.set(label, (map.get(label) || 0) + 1);
    }
    return Array.from(map.entries())
      .map(([label, value], idx) => ({
        label,
        value,
        color: CHART_PALETTE[idx % CHART_PALETTE.length],
      }))
      .sort((a, b) => b.value - a.value);
  }, [items]);

  const retentionDays = analytics?.governance?.trashRetentionDays ?? 30;

  return (
    <RoutePermissionGuard
      allowed={uiAccess.canAccessRecycleBin}
      pageTitle="Recycle Bin"
      requiredHint="delete_secrets, manage_secrets, manage_projects, manage_roles, manage_webhooks, invite_users, or Project Editor/Admin"
    >
      <AppPageHeader
        kicker="Soft-Deleted Recovery & Permanent Erasure"
        title="Recycle Bin"
        icon={<IconTrash size={20} />}
        description={`Recover deleted credentials, folders, environments, projects, custom roles, and alert channels in ${activeOrganization?.name || 'active organization'}, or permanently purge them with full RBAC & HMAC audit logging.`}
        actions={
          <>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '0.42rem 0.85rem', fontSize: '0.8rem' }}
              onClick={() => void loadData()}
              disabled={loading}
            >
              <IconRefresh size={14} /> Refresh
            </button>
            {canEmptyRecycleBin && counts.total > 0 && (
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setEmptyConfirmText('');
                  setEmptyModalOpen(true);
                }}
                style={{
                  background: 'linear-gradient(135deg, #be123c, #e11d48)',
                  color: '#fff',
                  border: '1px solid rgba(251, 113, 133, 0.45)',
                  padding: '0.42rem 0.9rem',
                  fontSize: '0.8rem',
                }}
              >
                <IconTrash size={14} />{' '}
                {kindFilter === 'ALL'
                  ? `Empty Recycle Bin (${counts.total})`
                  : `Purge All ${KIND_META[kindFilter].shortLabel}`}
              </button>
            )}
          </>
        }
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Recycle Bin"
        primaryIcon={<IconTrash size={14} />}
      />

      {pageMode === 'dashboard' ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
          <div className="stats-row">
            <div className="stat-card">
              <div className="stat-label">🗑️ Total Deleted Items</div>
              <div className="stat-value">{counts.total}</div>
              <div className="stat-delta neutral">
                {retentionDays > 0 ? `Auto-purge after ${retentionDays}d` : 'Auto-purge disabled'}
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">🔐 Deleted Credentials</div>
              <div className="stat-value">{counts.SECRET}</div>
              <div className="stat-delta neutral">Encrypted snapshots preserved in RAM/DB</div>
            </div>
            <div className="stat-card">
              <div className="stat-label"><FolderInlineLabel open>Projects &amp; Structure</FolderInlineLabel></div>
              <div className="stat-value">{counts.PROJECT + counts.VAULT_ENVIRONMENT + counts.VAULT_FOLDER}</div>
              <div className="stat-delta neutral">
                {counts.PROJECT} project(s) · {counts.VAULT_ENVIRONMENT} env(s) · {counts.VAULT_FOLDER} folder(s)
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">👤 Users, Roles &amp; Alerts</div>
              <div className="stat-value">{counts.ORG_MEMBER + counts.CUSTOM_ROLE + counts.WEBHOOK}</div>
              <div className="stat-delta neutral">
                {counts.ORG_MEMBER} user(s) · {counts.CUSTOM_ROLE} role(s) · {counts.WEBHOOK} alert(s)
              </div>
            </div>
          </div>

          <div className="charts-grid-2">
            <DonutPieChart
              title="🧩 Deleted Items by Resource Type"
              subtitle="Distribution of soft-deleted items currently recoverable in Recycle Bin"
              data={categoryChartData}
              centerLabel="Deleted"
              emptyMessage="Recycle Bin is currently empty."
            />
            <BarChart
              title={<FolderInlineLabel size="sm" open>Deleted Items by Workspace Scope</FolderInlineLabel>}
              subtitle="Projects and org-wide resources with recoverable items"
              data={projectBreakdownData}
              emptyMessage="No deleted items across workspaces."
            />
          </div>

          <div className="card">
            <h3 style={{ fontSize: '0.98rem', marginBottom: 6 }}>🛡️ Recovery, Sharing &amp; Audit Guarantees</h3>
            <p style={{ fontSize: '0.82rem', color: 'var(--on-surface-variant)', margin: 0, lineHeight: 1.55 }}>
              Soft-deleted credentials and projects stay encrypted at rest and immediately stop resolving across{' '}
              <Link href="/shares" style={{ color: 'var(--primary)' }}>Shared With Me</Link>, external burn links, and Runtime CLI bundles.
              Restoring re-activates encrypted secrets cleanly under least-privilege RBAC and writes immutable HMAC entries (
              <code>SECRET_RESTORE</code>, <code>PROJECT_RESTORE</code>, <code>ENV_RESTORE</code>, <code>FOLDER_RESTORE</code>,{' '}
              <code>ROLE_RESTORE</code>, <code>WEBHOOK_RESTORE</code>); permanent deletion emits <code>*_PURGE</code> events.
            </p>
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
          {isAuditor && (
            <div
              className="card"
              style={{
                borderColor: 'rgba(56, 189, 248, 0.35)',
                background: 'rgba(56, 189, 248, 0.08)',
                fontSize: '0.82rem',
                color: '#bae6fd',
              }}
            >
              👁️ <strong>Auditor Read-Only Mode:</strong> You can inspect Recycle Bin metadata across accessible projects, while Restore and Permanent Delete actions are disabled by RBAC.
            </div>
          )}

          {/* Category Tabs */}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem', alignItems: 'center' }}>
            <button
              type="button"
              className={`vault-scope-btn ${kindFilter === 'ALL' ? 'accent' : ''}`}
              onClick={() => setKindFilter('ALL')}
            >
              <span>🗑️ All Items</span>
              <span className="badge" style={{ marginLeft: 4 }}>{counts.total}</span>
            </button>
            {ALL_KINDS.map(k => {
              const meta = KIND_META[k];
              const active = kindFilter === k;
              return (
                <button
                  key={k}
                  type="button"
                  className={`vault-scope-btn ${active ? 'accent' : ''}`}
                  onClick={() => setKindFilter(k)}
                >
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>{meta.emoji} {meta.shortLabel}</span>
                  <span className="badge" style={{ marginLeft: 4 }}>{counts[k]}</span>
                </button>
              );
            })}
          </div>

          {/* Search & View Toolbar */}
          <div
            className="card"
            style={{
              padding: '0.75rem 1rem',
              display: 'flex',
              flexWrap: 'wrap',
              gap: '0.6rem',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.55rem', flex: 1, minWidth: 260 }}>
              <input
                className="form-input"
                placeholder="Search deleted name, project, environment, folder, or actor…"
                value={search}
                onChange={e => setSearch(e.target.value)}
                style={{ flex: 1, minWidth: 220, height: 36 }}
              />
              <div style={{ minWidth: 210 }}>
                <SmoothSelect ariaLabel="Filter by project"
                  value={projectFilter}
                  onChange={setProjectFilter}
                  options={[
                    { value: '', label: 'All Projects & Org Scope' },
                    ...projects.map(p => ({
                      value: p.id,
                      label: p.name,
                      icon: <VaultFolderIcon size="xs" open={p.id === projectFilter} />,
                    })),
                  ]}
                />
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <span style={{ fontSize: '0.74rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>
                {retentionDays > 0 ? `Auto-purge: ${retentionDays}d` : 'Retention: Forever'}
              </span>
              <ViewModeToggle value={viewMode} onChange={setViewMode} />
            </div>
          </div>

          {selectedItems.length > 0 && (
            <div
              className="card"
              style={{
                padding: '0.6rem 1rem',
                borderColor: 'rgba(45, 212, 191, 0.35)',
                background: 'rgba(45, 212, 191, 0.08)',
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.55rem',
              }}
            >
              <div style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--primary)' }}>
                ✓ {selectedItems.length} item(s) selected
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem' }}>
                {selectedItems.length < Math.min(selectableItems.length, api.MAX_SELECTED) && (
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ padding: '0.28rem 0.65rem', fontSize: '0.76rem' }}
                    onClick={() => setSelectedKeys(selectableItems.slice(0, api.MAX_SELECTED).map(itemKey))}
                  >
                    Select {selectableItems.length > api.MAX_SELECTED ? `the first ${api.MAX_SELECTED}` : `all ${selectableItems.length}`}
                  </button>
                )}
                <button
                  type="button"
                  className="vault-scope-btn accent"
                  disabled={bulkBusy || restorableSelected.length === 0}
                  onClick={() => void handleBulkRestore()}
                >
                  {bulkBusy ? 'Working…' : `♻️ Restore Selected (${restorableSelected.length})`}
                </button>
                <button
                  type="button"
                  className="vault-scope-btn danger"
                  disabled={bulkBusy || purgeableSelected.length === 0}
                  onClick={() => setBulkPurgeModalOpen(true)}
                >
                  <IconTrash size={13} /> Delete Selected ({purgeableSelected.length})
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ padding: '0.28rem 0.65rem', fontSize: '0.76rem' }}
                  onClick={() => setSelectedKeys([])}
                >
                  Clear
                </button>
              </div>
            </div>
          )}

          {/* Items List */}
          {loading ? (
            <div className="card" style={{ padding: 0 }}>
              <LoadingState label="Loading Recycle Bin…" />
            </div>
          ) : restrictedError ? (
            <div className="card" style={{ borderColor: 'rgba(244, 63, 94, 0.35)', color: '#fda4af' }}>
              ⚠️ {restrictedError}
            </div>
          ) : paginatedItems.length === 0 ? (
            <div className="card" style={{ padding: 0 }}>
              <EmptyState
                icon="♻️"
                title={counts.total === 0 ? 'Recycle Bin is empty' : 'No deleted items match your filters'}
                description={
                  counts.total === 0
                    ? 'Deleted credentials, folders, environments, projects, users, custom roles, and alert channels appear here for safe recovery.'
                    : 'Try clearing the search query or switching category tabs.'
                }
              />
            </div>
          ) : viewMode === 'card' ? (
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fill, minmax(min(310px, 100%), 1fr))',
                gap: '0.75rem',
              }}
            >
              {paginatedItems.map(item => {
                const meta = KIND_META[item.itemKind];
                const credDef = item.credentialType ? getCredentialTypeDef(item.credentialType) : null;
                const restoring = restoringKey === `${item.itemKind}:${item.id}`;
                const checked = selectedKeys.includes(itemKey(item));
                return (
                  <div
                    key={`${item.itemKind}:${item.id}`}
                    className="card"
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.55rem',
                      padding: '0.95rem 1rem',
                      borderColor: checked ? 'rgba(45, 212, 191, 0.5)' : undefined,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.5rem' }}>
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap', marginBottom: 4 }}>
                          {(item.canRestore || item.canPurge) && (
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleSelection(item)}
                              aria-label={`Select ${item.title}`}
                              style={{ accentColor: 'var(--primary)', width: 15, height: 15, cursor: 'pointer' }}
                            />
                          )}
                          <span
                            className="badge"
                            style={{
                              color: meta.color,
                              background: 'rgba(148, 163, 184, 0.1)',
                              border: `1px solid ${meta.color}40`,
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: 5,
                            }}
                          >
                            {meta.emoji} {meta.label}
                          </span>
                          {credDef && (
                            <span className="badge" style={{ color: credDef.color, background: 'var(--surface-container-high)' }}>
                              {credDef.emoji} {credDef.shortLabel}
                            </span>
                          )}
                          {item.version != null && (
                            <span className="badge" style={{ fontFamily: 'var(--font-mono)' }}>
                              v{item.version}
                            </span>
                          )}
                        </div>
                        <div
                          style={{
                            fontWeight: 600,
                            fontSize: '0.92rem',
                            color: 'var(--on-surface)',
                            wordBreak: 'break-word',
                            fontFamily: item.itemKind === 'SECRET' ? 'var(--font-mono)' : 'inherit',
                          }}
                        >
                          {item.title}
                        </div>
                      </div>
                    </div>

                    {item.subtitle && (
                      <div style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)', wordBreak: 'break-word' }}>
                        {item.subtitle}
                      </div>
                    )}

                    <div
                      style={{
                        display: 'flex',
                        flexWrap: 'wrap',
                        alignItems: 'center',
                        gap: '0.35rem 0.7rem',
                        fontSize: '0.73rem',
                        color: 'var(--outline)',
                        fontFamily: 'var(--font-mono)',
                      }}
                    >
                      {item.projectName && <FolderInlineLabel open>{item.projectName}</FolderInlineLabel>}
                      {item.environment && <span>🌿 {item.environment}</span>}
                      {item.folderPath && <FolderInlineLabel open>{item.folderPath}</FolderInlineLabel>}
                    </div>

                    <div style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
                      Deleted {new Date(item.deletedAt).toLocaleString()}
                      {item.deletedByEmail ? ` · by ${item.deletedByEmail}` : ''}
                    </div>

                    <div
                      style={{
                        display: 'flex',
                        gap: '0.45rem',
                        marginTop: 'auto',
                        paddingTop: '0.55rem',
                        borderTop: '1px solid var(--border-subtle)',
                      }}
                    >
                      <button
                        type="button"
                        className="vault-scope-btn"
                        onClick={() => setInspectTarget(item)}
                        title="Inspect preserved metadata & permissions"
                      >
                        <IconEye size={13} /> Details
                      </button>
                      <button
                        type="button"
                        className="vault-scope-btn accent"
                        style={{ flex: 1, justifyContent: 'center' }}
                        disabled={!item.canRestore || restoring}
                        onClick={() => void handleRestore(item)}
                        title={item.canRestore ? 'Restore this item' : 'Missing permission to restore'}
                      >
                        {restoring ? 'Restoring…' : '♻️ Restore'}
                      </button>
                      <button
                        type="button"
                        className="vault-scope-btn danger"
                        style={{ flex: 1, justifyContent: 'center' }}
                        disabled={!item.canPurge}
                        onClick={() => setPurgeTarget(item)}
                        title={item.canPurge ? 'Delete permanently' : 'Missing permission to purge'}
                      >
                        <IconTrash size={13} /> Delete
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th style={{ width: 32 }}>
                        <input
                          type="checkbox"
                          checked={
                            paginatedItems.some(i => i.canRestore || i.canPurge) &&
                            paginatedItems
                              .filter(i => i.canRestore || i.canPurge)
                              .every(i => selectedKeys.includes(itemKey(i)))
                          }
                          onChange={e => {
                            const eligible = paginatedItems.filter(i => i.canRestore || i.canPurge).map(itemKey);
                            if (e.target.checked) {
                              setSelectedKeys(prev => Array.from(new Set([...prev, ...eligible])));
                            } else {
                              setSelectedKeys(prev => prev.filter(k => !eligible.includes(k)));
                            }
                          }}
                          aria-label="Select all items on page"
                          style={{ accentColor: 'var(--primary)', width: 15, height: 15, cursor: 'pointer' }}
                        />
                      </th>
                      <th style={{ minWidth: 170 }}>Item</th>
                      <th>Category</th>
                      <th style={{ minWidth: 170 }}>Workspace / Scope</th>
                      <th style={{ minWidth: 150 }}>Deleted By</th>
                      <th>Deleted At</th>
                      <th style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {paginatedItems.map(item => {
                      const meta = KIND_META[item.itemKind];
                      const credDef = item.credentialType ? getCredentialTypeDef(item.credentialType) : null;
                      const restoring = restoringKey === `${item.itemKind}:${item.id}`;
                      const checked = selectedKeys.includes(itemKey(item));
                      return (
                        <tr key={`${item.itemKind}:${item.id}`} style={{ cursor: 'default' }}>
                          <td>
                            {(item.canRestore || item.canPurge) && (
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleSelection(item)}
                                aria-label={`Select ${item.title}`}
                                style={{ accentColor: 'var(--primary)', width: 15, height: 15, cursor: 'pointer' }}
                              />
                            )}
                          </td>
                          <td>
                            <div
                              style={{
                                fontWeight: 600,
                                fontFamily: item.itemKind === 'SECRET' ? 'var(--font-mono)' : 'inherit',
                                color: 'var(--on-surface)',
                              }}
                            >
                              {item.title}
                              {item.version != null && (
                                <span className="badge" style={{ marginLeft: 6, fontSize: '0.64rem' }}>
                                  v{item.version}
                                </span>
                              )}
                            </div>
                            {item.subtitle && (
                              <div style={{ fontSize: '0.72rem', color: 'var(--outline)', marginTop: 2, maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                {item.subtitle}
                              </div>
                            )}
                          </td>
                          <td>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 3, alignItems: 'flex-start' }}>
                              <span
                                className="badge"
                                style={{
                                  color: meta.color,
                                  background: 'rgba(148, 163, 184, 0.1)',
                                  border: `1px solid ${meta.color}40`,
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: 5,
                                }}
                              >
                                {meta.emoji} {meta.label}
                              </span>
                              {credDef && (
                                <span style={{ fontSize: '0.7rem', color: credDef.color }}>
                                  {credDef.emoji} {credDef.shortLabel}
                                </span>
                              )}
                            </div>
                          </td>
                          <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>
                            <div>{item.projectName ? <FolderInlineLabel open>{item.projectName}</FolderInlineLabel> : '🏢 Organization'}</div>
                            {(item.environment || item.folderPath) && (
                              <div style={{ color: 'var(--outline)', marginTop: 2, display: 'inline-flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                                {item.environment && <span>🌿 {item.environment}</span>}
                                {item.folderPath && (
                                  <>
                                    <span>›</span>
                                    <FolderInlineLabel open>{item.folderPath}</FolderInlineLabel>
                                  </>
                                )}
                              </div>
                            )}
                          </td>
                          <td style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)' }}>
                            {item.deletedByEmail || '—'}
                          </td>
                          <td style={{ fontSize: '0.74rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)', whiteSpace: 'nowrap' }}>
                            {new Date(item.deletedAt).toLocaleString()}
                          </td>
                          <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                            <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                              <button
                                type="button"
                                className="vault-scope-btn"
                                onClick={() => setInspectTarget(item)}
                                title="Inspect preserved metadata"
                              >
                                <IconEye size={13} /> Details
                              </button>
                              <button
                                type="button"
                                className="vault-scope-btn accent"
                                disabled={!item.canRestore || restoring}
                                onClick={() => void handleRestore(item)}
                              >
                                {restoring ? 'Restoring…' : '♻️ Restore'}
                              </button>
                              <button
                                type="button"
                                className="vault-scope-btn danger"
                                disabled={!item.canPurge}
                                onClick={() => setPurgeTarget(item)}
                              >
                                <IconTrash size={13} /> Delete
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Pagination */}
          {filteredItems.length > 0 && (
            <div
              className="card"
              style={{
                padding: '0.65rem 1rem',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: '0.6rem',
                fontSize: '0.78rem',
              }}
            >
              <div style={{ color: 'var(--outline)' }}>
                Showing <strong>{(safePage - 1) * pageSize + 1}</strong>–
                <strong>{Math.min(safePage * pageSize, filteredItems.length)}</strong> of{' '}
                <strong>{filteredItems.length}</strong> deleted item(s)
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                <SmoothSelect ariaLabel="Items per page"
                  value={String(pageSize)}
                  onChange={v => setPageSize(Number(v))}
                  options={[
                    { value: '25', label: '25 / page' },
                    { value: '50', label: '50 / page' },
                    { value: '100', label: '100 / page' },
                  ]}
                />
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ padding: '0.3rem 0.65rem', fontSize: '0.76rem' }}
                  disabled={safePage <= 1}
                  onClick={() => setPage(p => Math.max(1, p - 1))}
                >
                  ‹ Prev
                </button>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>
                  {safePage} / {totalPages}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ padding: '0.3rem 0.65rem', fontSize: '0.76rem' }}
                  disabled={safePage >= totalPages}
                  onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                >
                  Next ›
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Permanent Delete Confirmation Modal */}
      <ConfirmActionModal
        open={Boolean(purgeTarget)}
        tone="danger"
        icon="💥"
        title="Permanently Delete Item"
        subtitle="Irreversible permanent erasure from Recycle Bin"
        itemTitle={purgeTarget?.title}
        itemSubtitle={purgeTarget?.subtitle || undefined}
        badge={purgeTarget ? `${KIND_META[purgeTarget.itemKind].label.toUpperCase()} · IRREVERSIBLE` : undefined}
        details={
          purgeTarget
            ? [
                ...(purgeTarget.projectName ? [{ label: 'Project', value: purgeTarget.projectName }] : []),
                ...(purgeTarget.environment ? [{ label: 'Environment', value: purgeTarget.environment, mono: true }] : []),
                ...(purgeTarget.folderPath ? [{ label: 'Folder', value: purgeTarget.folderPath, mono: true }] : []),
                { label: 'Deleted At', value: new Date(purgeTarget.deletedAt).toLocaleString(), mono: true },
              ]
            : undefined
        }
        message={
          purgeTarget?.itemKind === 'PROJECT' ? (
            <>
              Permanently deleting project <strong>{purgeTarget.title}</strong> destroys all environments, folders, encrypted credentials, version history, and micro-shares inside it forever.
            </>
          ) : purgeTarget?.itemKind === 'ORG_MEMBER' ? (
            <>
              Permanently removes <strong>{purgeTarget.title}</strong> from this organization&apos;s Recycle Bin (and deletes their platform user account if they do not belong to any other organization).
            </>
          ) : (
            <>
              Permanently deleting <strong>{purgeTarget?.title}</strong> removes it from Recycle Bin forever and logs an immutable purge audit entry. This cannot be reversed.
            </>
          )
        }
        requireCheckboxLabel="I understand this permanently erases this item and cannot be recovered."
        confirmLabel="🗑️ Delete Permanently"
        confirmBusyLabel="Deleting Forever…"
        busy={purging}
        onCancel={() => setPurgeTarget(null)}
        onConfirm={handleConfirmPurge}
      />

      {/* Batch Permanent Delete Confirmation Modal */}
      <ConfirmActionModal
        open={bulkPurgeModalOpen}
        tone="danger"
        icon="💥"
        title={`Permanently Delete ${purgeableSelected.length} Item(s)`}
        subtitle="Irreversible batch permanent erasure from Recycle Bin"
        itemTitle={`${purgeableSelected.length} selected item(s)`}
        badge="IRREVERSIBLE BATCH"
        message={
          <>
            Permanently erases all <strong>{purgeableSelected.length}</strong> selected item(s) across{' '}
            <code>{activeOrganization?.name || 'active organization'}</code> and logs immutable purge audit entries under <code>RECYCLE_BIN_BULK_PURGE</code>. This cannot be undone.
          </>
        }
        requireCheckboxLabel="I understand batch permanent deletion cannot be undone."
        confirmLabel={`🗑️ Delete ${purgeableSelected.length} Permanently`}
        confirmBusyLabel="Deleting Batch…"
        busy={bulkBusy}
        onCancel={() => setBulkPurgeModalOpen(false)}
        onConfirm={handleConfirmBulkPurge}
      />

      {/* Snapshot Details Inspector Modal */}
      {inspectTarget && (
        <ModalOverlay onClose={() => setInspectTarget(null)}>
          <Modal style={{ maxWidth: 560 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: '0.85rem' }}>
              <div>
                <h3 style={{ margin: 0, display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                  {KIND_META[inspectTarget.itemKind].emoji}
                  <span>{inspectTarget.title}</span>
                </h3>
                <p style={{ margin: '0.2rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                  Preserved Recycle Bin Snapshot · {KIND_META[inspectTarget.itemKind].label}
                </p>
              </div>
              <CloseButton onClick={() => setInspectTarget(null)} />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem', fontSize: '0.8rem' }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '0.5rem', padding: '0.75rem', borderRadius: 'var(--radius-md)', background: 'rgba(15, 23, 42, 0.65)', border: '1px solid var(--border-subtle)' }}>
                <div>
                  <div className="form-label">Deleted By</div>
                  <span style={{ fontFamily: 'var(--font-mono)' }}>{inspectTarget.deletedByEmail || '—'}</span>
                </div>
                <div>
                  <div className="form-label">Deleted At</div>
                  <span style={{ fontFamily: 'var(--font-mono)' }}>{new Date(inspectTarget.deletedAt).toLocaleString()}</span>
                </div>
                {inspectTarget.projectName && (
                  <div>
                    <div className="form-label">Project</div>
                    <FolderInlineLabel open>{inspectTarget.projectName}</FolderInlineLabel>
                  </div>
                )}
                {inspectTarget.environment && (
                  <div>
                    <div className="form-label">Environment</div>
                    <span style={{ fontFamily: 'var(--font-mono)' }}>🌿 {inspectTarget.environment}</span>
                  </div>
                )}
                {inspectTarget.folderPath && (
                  <div>
                    <div className="form-label">Folder Path</div>
                    <span style={{ fontFamily: 'var(--font-mono)' }}>
                      <FolderInlineLabel open>{inspectTarget.folderPath}</FolderInlineLabel>
                    </span>
                  </div>
                )}
              </div>

              <pre
                style={{
                  margin: 0,
                  maxHeight: 260,
                  padding: '0.75rem',
                  borderRadius: 'var(--radius-md)',
                  background: 'var(--surface-container-lowest)',
                  border: '1px solid var(--border-subtle)',
                  fontSize: '0.73rem',
                  fontFamily: 'var(--font-mono)',
                  overflow: 'auto',
                }}
              >
                {JSON.stringify(inspectTarget.details, null, 2)}
              </pre>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                {inspectTarget.canRestore && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      const target = inspectTarget;
                      setInspectTarget(null);
                      void handleRestore(target);
                    }}
                  >
                    ♻️ Restore Now
                  </button>
                )}
                <button type="button" className="btn btn-ghost" onClick={() => setInspectTarget(null)}>
                  Close
                </button>
              </div>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {/* Empty Recycle Bin Modal */}
      {emptyModalOpen && (
        <ModalOverlay onClose={() => !emptying && setEmptyModalOpen(false)}>
          <Modal
            style={{
              maxWidth: 480,
              borderColor: 'rgba(244, 63, 94, 0.45)',
              background: 'linear-gradient(160deg, rgba(16, 22, 34, 0.98), rgba(30, 14, 24, 0.95))',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: '0.85rem' }}>
              <div>
                <h3 style={{ margin: 0, color: '#fda4af' }}>
                  💥 {kindFilter === 'ALL' ? 'Empty Entire Recycle Bin' : `Purge All ${KIND_META[kindFilter].shortLabel}`}
                </h3>
                <p style={{ margin: '0.2rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                  Irreversible organization-wide purge audited under RECYCLE_BIN_EMPTY
                </p>
              </div>
              <CloseButton onClick={() => !emptying && setEmptyModalOpen(false)} />
            </div>
            <form onSubmit={handleEmptyBin} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div
                style={{
                  padding: '0.75rem 0.9rem',
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(244, 63, 94, 0.1)',
                  border: '1px solid rgba(244, 63, 94, 0.32)',
                  fontSize: '0.8rem',
                  color: '#fecdd3',
                }}
              >
                This will permanently erase{' '}
                <strong>
                  {kindFilter === 'ALL' ? counts.total : counts[kindFilter]}
                </strong>{' '}
                deleted item(s) and cannot be undone.
              </div>
              <div>
                <label htmlFor="empty-bin-confirmation" className="form-label">
                  Type <code>EMPTY RECYCLE BIN</code> to confirm *
                </label>
                <input id="empty-bin-confirmation"
                  className="form-input"
                  placeholder="EMPTY RECYCLE BIN"
                  value={emptyConfirmText}
                  onChange={e => setEmptyConfirmText(e.target.value)}
                  required
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-xs)' }}>
                <button type="button" className="btn btn-ghost" disabled={emptying} onClick={() => setEmptyModalOpen(false)}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn"
                  disabled={emptying || emptyConfirmText.trim().toUpperCase() !== 'EMPTY RECYCLE BIN'}
                  style={{
                    background: 'linear-gradient(135deg, #be123c, #e11d48)',
                    color: '#fff',
                    border: '1px solid rgba(251, 113, 133, 0.45)',
                  }}
                >
                  {emptying ? 'Purging…' : '💥 Confirm Permanent Purge'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}
    </RoutePermissionGuard>
  );
}
