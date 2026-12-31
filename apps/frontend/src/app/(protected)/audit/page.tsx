'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CalendarPicker from '@/components/CalendarPicker';
import RoutePermissionGuard from '@/components/RoutePermissionGuard';
import { AuditPageDashboard } from '@/components/dashboards/SecurityOpsDashboards';
import { EmptyState, LoadingState } from '@/components/LoadingState';
import { PageModeTabs, usePageModeTab, useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import SmoothSelect from '@/components/SmoothSelect';
import {
  IconChevronRight,
  IconCopy,
  IconDownload,
  IconScroll,
  IconShield,
} from '@/components/kv-icons';
import { evaluateUiAccess } from '@/lib/access-control';
import { useAuth } from '@/lib/auth-context';
import { getAuditActionBadgeClass } from '@/lib/badge-styles';
import { useToast } from '@/lib/toast-context';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import * as api from '@/lib/api';
import { Fragment, useEffect, useMemo, useRef, useState } from 'react';

const ACTION_OPTIONS = [
  'REGISTER',
  'LOGIN',
  'LOGIN_FAILED',
  'LOGIN_LOCKED',
  'LOGOUT',
  'OTP_SEND',
  'OTP_LOGIN_BLOCKED',
  'PASSWORD_LOGIN_BLOCKED',
  'SIGNUP_OTP_SEND',
  'PASSWORD_CHANGE',
  'RECOVERY_CODES_REGENERATE',
  'TOTP_SETUP_INITIATED',
  'TOTP_ENABLED',
  'TOTP_DISABLED',
  'SESSIONS_REVOKED_ALL',
  'SESSIONS_REVOKED_GLOBAL',
  'SESSIONS_INVALIDATED_ON_RESTART',
  'SESSION_CONCURRENCY_EVICT',
  'SESSION_KICK',
  'SESSION_KICK_USER_ALL',
  'OFFBOARD_SHARES_REVOKED',
  'PASSPORT_LOGIN',
  'PASSPORT_LOGIN_FAILED',
  'PASSPORT_IP_DENIED',
  'PASSPORT_IP_ALLOWLIST_REQUIRED',
  'PASSPORT_TTL_DENIED',
  'PASSPORT_VIEW',
  'EXTERNAL_LINK_DISABLED_BLOCKED',
  'SECRET_TRASH_AUTO_PURGE',
  'RBAC_DENIED',
  'GLOBAL_IP_DENIED',
  'VAULT_READ_ONLY_BLOCKED',
  'ORG_CREATE',
  'ORG_UPDATE',
  'ORG_DELETE',
  'ORG_SWITCH',
  'ORG_SETTINGS_UPDATE',
  'SYSTEM_SETTINGS_LIST',
  'SYSTEM_SETTINGS_UPDATE',
  'SYSTEM_SETTING_REVEAL',
  'SYSTEM_BACKUP_EXPORT',
  'SYSTEM_BACKUP_RESTORE',
  'KEK_REWRAP',
  'DEMO_DATA_LOAD',
  'DANGER_CLEAN_ALL_DATA',
  'PROJECT_CREATE',
  'PROJECT_UPDATE',
  'PROJECT_DELETE',
  'ENV_CREATE',
  'ENV_UPDATE',
  'ENV_RENAME',
  'ENV_DELETE',
  'FOLDER_CREATE',
  'FOLDER_UPDATE',
  'FOLDER_RENAME',
  'FOLDER_DELETE',
  'MEMBER_INVITE',
  'MEMBER_ROLE_UPDATE',
  'MEMBER_PERMISSIONS_UPDATE',
  'ROLE_CREATE',
  'ROLE_UPDATE',
  'ROLE_DELETE',
  'BUILTIN_ROLE_UPDATE',
  'BUILTIN_ROLE_RESET',
  'MEMBER_PASSWORD_RESET',
  'MEMBER_REMOVE',
  'PROJECT_MEMBER_ADD',
  'PROJECT_MEMBER_UPDATE',
  'PROJECT_MEMBER_REMOVE',
  'JIT_REQUEST_CREATE',
  'JIT_DURATION_EXCEEDED',
  'JIT_APPROVE',
  'JIT_DENY',
  'JIT_EXPIRE',
  'CREATE',
  'LIST',
  'ACCESS_VALUE',
  'UPDATE',
  'ROTATE',
  'VERSION_ACTIVATE',
  'ROLLBACK',
  'DELETE',
  'SECRET_RESTORE',
  'SECRET_PURGE',
  'CREDENTIAL_EXPORT',
  'CREDENTIAL_EXPORT_DENIED',
  'CREDENTIAL_IMPORT',
  'CREDENTIAL_IMPORT_PREVIEW',
  'CREDENTIAL_IMPORT_DENIED',
  'BULK_IMPORT',
  'BULK_MOVE',
  'BULK_DELETE',
  'SHARE_RECIPIENTS_QUERY',
  'SHARES_VIEW_RECEIVED',
  'SHARE_CREATE',
  'SHARE_ACCESS',
  'SHARE_UPDATE',
  'SHARE_REVOKE',
  'RUNTIME_BUNDLE_FETCH',
  'FOLDER_SHARES_VIEW_RECEIVED',
  'FOLDER_SHARE_CREATE',
  'FOLDER_SHARE_ACCESS',
  'FOLDER_SHARE_UPDATE',
  'FOLDER_SHARE_WRITE',
  'FOLDER_SHARE_REVOKE',
  'SCOPE_SHARES_VIEW_RECEIVED',
  'SCOPE_SHARE_CREATE',
  'SCOPE_SHARE_ACCESS',
  'SCOPE_SHARE_UPDATE',
  'SCOPE_SHARE_WRITE',
  'SCOPE_SHARE_REVOKE',
  'EXTERNAL_LINK_CREATE',
  'EXTERNAL_LINK_ACCESS',
  'EXTERNAL_LINK_ACKNOWLEDGED',
  'EXTERNAL_LINK_BLOCKED',
  'EXTERNAL_LINK_PIN_FAILED',
  'EXTERNAL_LINK_REVOKE',
  'AUDIT_VERIFY',
  'AUDIT_EXPORT',
  'VAULT_DIFF',
  'VAULT_INVENTORY_EXPORT',
  'VAULT_TRASH_LIST',
  'SECRET_VERSION_LIST',
  'TENANT_SECRET_LIST',
  'SSH_KEYGEN',
  'SMTP_TEST',
  'MAINTENANCE_RUN_MANUAL',
  'WEBHOOK_CREATE',
  'WEBHOOK_UPDATE',
  'WEBHOOK_PING',
  'WEBHOOK_PREVIEW',
  'WEBHOOK_DELETE',
];

type AuditColKey = 'timestamp' | 'actor' | 'ip' | 'action' | 'resource' | 'project' | 'metadata' | 'details';

const AUDIT_COL_STORAGE_KEY = 'infravault_audit_col_widths_v2';

function readSavedColWidths(): Record<AuditColKey, number> | null {
  if (typeof window === 'undefined') return null;
  try {
    const parsed = JSON.parse(localStorage.getItem(AUDIT_COL_STORAGE_KEY) || 'null');
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    // ignore malformed storage
    return null;
  }
}

const AUDIT_COLS: Array<{ key: AuditColKey; label: string }> = [
  { key: 'timestamp', label: 'Timestamp' },
  { key: 'actor', label: 'Actor' },
  { key: 'ip', label: 'Source IP' },
  { key: 'action', label: 'Action' },
  { key: 'resource', label: 'Resource' },
  { key: 'project', label: 'Project / Org' },
  { key: 'metadata', label: 'Metadata' },
];

function formatMetadataSummary(metadata?: Record<string, unknown> | null): string {
  if (!metadata) return '—';
  const entries = Object.entries(metadata);
  if (entries.length === 0) return '—';
  return entries
    .slice(0, 3)
    .map(([k, v]) => {
      const val = typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '');
      return `${k}: ${val}`;
    })
    .join(' · ');
}

export default function AuditPage() {
  const { accessToken, user, activeOrganization, projects } = useAuth();
  const uiAccess = useMemo(
    () => evaluateUiAccess({ user, activeOrganization, projects }),
    [user, activeOrganization, projects],
  );
  const { addToast } = useToast();
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [auditViewMode, setAuditViewMode] = useViewMode('infravault_view_audit_list', 'row');
  const [auditPage, setAuditPage] = useState(1);
  const [auditPageSize, setAuditPageSize] = useState(25);
  const [colWidths, setColWidths] = useState(readSavedColWidths);
  const [resizingCol, setResizingCol] = useState<AuditColKey | null>(null);
  const thRefs = useRef<Partial<Record<AuditColKey, HTMLTableCellElement | null>>>({});

  function resetToAutoFit() {
    setColWidths(null);
    if (typeof window !== 'undefined') {
      try {
        localStorage.removeItem(AUDIT_COL_STORAGE_KEY);
      } catch {
        // ignore
      }
    }
  }

  function startColResize(col: AuditColKey, e: React.MouseEvent) {
    e.preventDefault();
    e.stopPropagation();

    // Snapshot live rendered Auto-Fit widths when switching from auto -> manual resize
    const base: Record<AuditColKey, number> = colWidths
      ? { ...colWidths }
      : {
          timestamp: Math.round(thRefs.current.timestamp?.getBoundingClientRect().width || 165),
          actor: Math.round(thRefs.current.actor?.getBoundingClientRect().width || 160),
          ip: Math.round(thRefs.current.ip?.getBoundingClientRect().width || 130),
          action: Math.round(thRefs.current.action?.getBoundingClientRect().width || 150),
          resource: Math.round(thRefs.current.resource?.getBoundingClientRect().width || 160),
          project: Math.round(thRefs.current.project?.getBoundingClientRect().width || 135),
          metadata: Math.round(thRefs.current.metadata?.getBoundingClientRect().width || 195),
          details: Math.round(thRefs.current.details?.getBoundingClientRect().width || 96),
        };

    const startX = e.clientX;
    const startWidth = base[col];
    setResizingCol(col);
    setColWidths(base);

    const onMouseMove = (moveEvt: MouseEvent) => {
      const delta = moveEvt.clientX - startX;
      const clamped = Math.min(560, Math.max(68, Math.round(startWidth + delta)));
      setColWidths(prev => ({ ...(prev || base), [col]: clamped }));
    };

    const onMouseUp = (upEvt: MouseEvent) => {
      const delta = upEvt.clientX - startX;
      const clamped = Math.min(560, Math.max(68, Math.round(startWidth + delta)));
      setResizingCol(null);
      setColWidths(prev => {
        const next = { ...(prev || base), [col]: clamped };
        if (typeof window !== 'undefined') {
          try {
            localStorage.setItem(AUDIT_COL_STORAGE_KEY, JSON.stringify(next));
          } catch {
            // ignore
          }
        }
        return next;
      });
      window.removeEventListener('mousemove', onMouseMove);
      window.removeEventListener('mouseup', onMouseUp);
    };

    window.addEventListener('mousemove', onMouseMove);
    window.addEventListener('mouseup', onMouseUp);
  }
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditTotalPages, setAuditTotalPages] = useState(1);
  const [logs, setLogs] = useState<api.AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [chainStatus, setChainStatus] = useState<'present' | 'empty'>('empty');
  const [verifyResult, setVerifyResult] = useState<{
    valid: boolean;
    totalChecked: number;
    brokenAtId?: string;
    verifiedAt: string;
  } | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [auditScope, setAuditScope] = useState<'org' | 'all'>('all');
  const [projectFilter, setProjectFilter] = useState('');
  const [action, setAction] = useState('');
  const [actorType, setActorType] = useState('');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  function toggleExpand(id: string) {
    setExpandedIds(prev => ({ ...prev, [id]: !prev[id] }));
  }

  function copyText(text: string, label: string) {
    navigator.clipboard.writeText(text);
    addToast(`${label} copied`);
  }

  const filters = useMemo<api.AuditFilters>(
    () => ({
      scope: auditScope,
      projectId: projectFilter,
      action,
      actorType,
      from: fromDate && `${fromDate}T00:00:00.000Z`,
      to: toDate && `${toDate}T23:59:59.999Z`,
    }),
    [auditScope, projectFilter, action, actorType, fromDate, toDate],
  );
  const filterKey = JSON.stringify([activeOrganization?.id, filters, auditPageSize]);
  useResetOnChange(filterKey, () => setAuditPage(1));
  useResetOnChange(JSON.stringify([filterKey, accessToken, auditPage]), () => {
    if (accessToken && activeOrganization?.id) setLoading(true);
  });

  useEffect(() => {
    let cancelled = false;
    if (!accessToken || !activeOrganization?.id || !uiAccess.canAccessAudit) {
      void Promise.resolve().then(() => {
        if (!cancelled) setLoading(false);
      });
      return () => {
        cancelled = true;
      };
    }
    api
      .listOrgAudit(accessToken, activeOrganization.id, auditPageSize, { ...filters, page: auditPage })
      .then(res => {
        if (cancelled) return;
        setLogs(res.data || []);
        setAuditTotal(res.pagination?.total ?? (res.data || []).length);
        setAuditTotalPages(res.pagination?.totalPages ?? 1);
        setChainStatus(res.chainStatus || 'empty');
      })
      .catch(() => {
        if (cancelled) return;
        setLogs([]);
        setAuditTotal(0);
        setAuditTotalPages(1);
        setChainStatus('empty');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [accessToken, activeOrganization?.id, filters, auditPage, auditPageSize, uiAccess.canAccessAudit]);

  async function handleVerifyChain() {
    if (!accessToken || !activeOrganization?.id) return;
    setVerifying(true);
    try {
      const res = await api.verifyOrgAuditChain(accessToken, activeOrganization.id);
      setVerifyResult(res);
      addToast(res.valid ? `Verified ${res.totalChecked} chained events` : 'Chain verification failed!', res.valid ? 'success' : 'error');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setVerifying(false);
    }
  }

  async function handleExport(format: 'csv' | 'json') {
    if (!accessToken || !activeOrganization?.id) return;
    try {
      const leftOut = await api.downloadAuditExport(accessToken, activeOrganization.id, format, filters);
      if (leftOut > 0) {
        addToast(`Saved the newest entries. ${leftOut.toLocaleString()} older ones did not fit: narrow the dates to get them`, 'warning');
      } else {
        addToast(`Exported audit logs (${format.toUpperCase()})`);
      }
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  return (
    <RoutePermissionGuard
      allowed={uiAccess.canAccessAudit}
      pageTitle="Security Audit Logs"
      requiredHint="read_audit or verify_audit"
    >
      <AppPageHeader
        kicker={activeOrganization?.name || 'Compliance'}
        title="Security Audit Trail"
        icon={<IconScroll size={20} />}
        description="Immutable HMAC-chained audit log capturing every read, write, rollback, share, login, JIT request, and role event. Click any row to expand full event details."
        actions={
          uiAccess.canVerifyAudit ? (
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-primary"
                onClick={handleVerifyChain}
                disabled={verifying}
                style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}
              >
                <IconShield size={15} />
                <span>{verifying ? 'Verifying…' : 'Verify HMAC Chain'}</span>
              </button>
              <button
                type="button"
                className="vault-scope-btn"
                onClick={() => handleExport('csv')}
                style={{ border: '1px solid var(--border-subtle)', padding: '0.45rem 0.85rem', fontSize: '0.8rem' }}
              >
                <IconDownload size={14} />
                <span>Export CSV</span>
              </button>
              <button
                type="button"
                className="vault-scope-btn"
                onClick={() => handleExport('json')}
                style={{ border: '1px solid var(--border-subtle)', padding: '0.45rem 0.85rem', fontSize: '0.8rem' }}
              >
                <IconDownload size={14} />
                <span>Export JSON</span>
              </button>
            </div>
          ) : undefined
        }
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Audit Logs"
        primaryIcon={<IconScroll size={15} />}
        rightSlot={pageMode === 'workspace' ? <ViewModeToggle value={auditViewMode} onChange={setAuditViewMode} /> : undefined}
      />

      {pageMode === 'dashboard' ? (
        <AuditPageDashboard
          accessToken={accessToken}
          activeOrganization={activeOrganization}
          logs={logs}
          chainStatus={chainStatus}
        />
      ) : (
        <>

      {verifyResult && (
        <div
          className="card"
          style={{
            marginBottom: 'var(--space-lg)',
            borderColor: verifyResult.valid ? 'rgba(74, 222, 128, 0.45)' : 'rgba(248, 113, 113, 0.5)',
            background: verifyResult.valid ? 'rgba(34, 197, 94, 0.08)' : 'rgba(239, 68, 68, 0.08)',
          }}
        >
          <div style={{ fontWeight: 600, color: verifyResult.valid ? '#4ade80' : 'var(--error)' }}>
            {verifyResult.valid
              ? `✓ Cryptographic HMAC Chain Verified (${verifyResult.totalChecked} events intact from genesis)`
              : `✕ Chain Integrity Mismatch at entry ${verifyResult.brokenAtId}`}
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--outline)', marginTop: 2 }}>
            Verified at {new Date(verifyResult.verifiedAt).toLocaleString()}
          </div>
        </div>
      )}

      <div className="stats-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))' }}>
        <div className="stat-card">
          <div className="stat-label">Events</div>
          <div className="stat-value">{logs.length}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">HMAC Chain</div>
          <div className="stat-value" style={{ fontSize: '1rem' }}>
            <span className={`status-led ${chainStatus === 'present' ? 'active' : 'revoked'}`}>
              {chainStatus === 'present' ? 'Chained' : 'No events'}
            </span>
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Scope</div>
          <div className="stat-value" style={{ fontSize: '0.96rem' }}>
            {auditScope === 'all' ? '🌐 All Orgs & System' : activeOrganization?.name || 'Active Org'}
            {projectFilter ? ` · ${projects.find(p => p.id === projectFilter)?.name || 'Project'}` : ''}
          </div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 'var(--space-lg)' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-md)', alignItems: 'flex-end' }}>
          <div className="form-group" style={{ minWidth: '205px', marginBottom: 0, flex: '1 1 205px' }}>
            <label className="form-label" htmlFor="audit-scope-filter">Audit Scope</label>
            <SmoothSelect
              id="audit-scope-filter"
              value={auditScope}
              onChange={v => setAuditScope(v === 'org' ? 'org' : 'all')}
              options={[
                { value: 'all', label: '🌐 All Orgs & System Events' },
                { value: 'org', label: `🏢 ${activeOrganization?.name || 'Active Org'} Only` },
              ]}
            />
          </div>
          <div className="form-group" style={{ minWidth: '185px', marginBottom: 0, flex: '1 1 185px' }}>
            <label className="form-label" htmlFor="audit-project-filter">Project</label>
            <SmoothSelect
              id="audit-project-filter"
              value={projectFilter}
              onChange={setProjectFilter}
              options={[
                { value: '', label: 'All Projects' },
                ...projects.map(p => ({ value: p.id, label: p.name })),
              ]}
            />
          </div>
          <div className="form-group" style={{ minWidth: '210px', marginBottom: 0, flex: '1 1 210px' }}>
            <label className="form-label" htmlFor="audit-action-filter">Action</label>
            <SmoothSelect
              id="audit-action-filter"
              searchable
              value={action}
              onChange={setAction}
              options={[
                { value: '', label: 'All Actions' },
                ...ACTION_OPTIONS.map(act => ({ value: act, label: act })),
              ]}
            />
          </div>
          <div className="form-group" style={{ minWidth: '175px', marginBottom: 0, flex: '1 1 175px' }}>
            <label className="form-label" htmlFor="audit-actor-filter">Actor Type</label>
            <SmoothSelect
              id="audit-actor-filter"
              value={actorType}
              onChange={setActorType}
              options={[
                { value: '', label: 'All Actor Types' },
                { value: 'USER', label: 'USER' },
                { value: 'MACHINE_IDENTITY', label: 'MACHINE_IDENTITY' },
                { value: 'EXTERNAL_LINK', label: 'EXTERNAL_LINK' },
                { value: 'SYSTEM', label: 'SYSTEM' },
              ]}
            />
          </div>
          <div className="form-group" style={{ minWidth: '165px', marginBottom: 0 }}>
            <label className="form-label" htmlFor="audit-from-filter">From Date</label>
            <CalendarPicker
              id="audit-from-filter"
              mode="date"
              value={fromDate}
              onChange={setFromDate}
              placeholder="Start date…"
            />
          </div>
          <div className="form-group" style={{ minWidth: '165px', marginBottom: 0 }}>
            <label className="form-label" htmlFor="audit-to-filter">To Date</label>
            <CalendarPicker
              id="audit-to-filter"
              mode="date"
              value={toDate}
              onChange={setToDate}
              placeholder="End date…"
            />
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => {
              setProjectFilter('');
              setAction('');
              setActorType('');
              setFromDate('');
              setToDate('');
            }}
          >
            Reset Filters
          </button>
        </div>
      </div>

      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        {loading ? (
          <LoadingState label="Loading audit stream…" />
        ) : logs.length === 0 ? (
          <EmptyState
            icon="📜"
            title="No audit events found"
            description="No audit events match the selected organization, action, IP, or date filters."
          />
        ) : auditViewMode === 'card' ? (
          <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
            {logs.map(entry => {
              const isExpanded = !!expandedIds[entry.id];
              return (
                <div key={entry.id} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                    <span className={getAuditActionBadgeClass(entry.action)}>{entry.action}</span>
                    <span style={{ fontSize: '0.7rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>{entry.actorType}</span>
                  </div>
                  <div style={{ fontWeight: 600, color: '#fff', fontSize: '0.82rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {entry.actorEmail || entry.actorType}
                  </div>
                  <div style={{ fontSize: '0.74rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)' }}>
                    {entry.resourceType}: {entry.resourceId}
                  </div>
                  {entry.ipAddress && (
                    <div style={{ fontSize: '0.71rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)' }}>
                      🌐 IP: {entry.ipAddress}
                    </div>
                  )}
                  <div style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
                    {entry.tenant?.name || '🌐 Global System'} · {entry.project?.name || 'Org-wide'} · {new Date(entry.createdAt).toLocaleString()}
                  </div>
                  <button type="button" className="vault-scope-btn" onClick={() => toggleExpand(entry.id)}>
                    {isExpanded ? 'Hide Metadata' : 'Inspect Details'}
                  </button>
                  {isExpanded && (
                    <pre style={{ margin: 0, padding: '0.5rem', borderRadius: 6, background: '#060c14', fontSize: '0.68rem', color: 'var(--primary-fixed)', overflowX: 'auto' }}>
                      {JSON.stringify(entry.metadata || {}, null, 2)}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <div>
            {/* Professional Audit Report Column Controls */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.65rem',
                flexWrap: 'wrap',
                padding: '0.6rem 1rem',
                borderBottom: '1px solid var(--border-subtle)',
                background: 'rgba(13, 18, 27, 0.55)',
                fontSize: '0.74rem',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                <span className="badge badge-primary" style={{ fontSize: '0.69rem' }}>
                  📋 Audit Report
                </span>
                <span className="badge" style={{ fontSize: '0.68rem', color: colWidths ? 'var(--tertiary)' : 'var(--primary)' }}>
                  {colWidths ? '↔️ Custom Widths' : '✨ Auto-Fit'}
                </span>
                <span style={{ color: 'var(--outline)', fontSize: '0.72rem' }}>
                  Columns auto-fit to content · Drag header dividers anytime to adjust manually
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="vault-scope-btn"
                  style={{ fontSize: '0.71rem', padding: '0.24rem 0.55rem' }}
                  onClick={() => {
                    const allOpen = logs.length > 0 && logs.every(l => expandedIds[l.id]);
                    if (allOpen) {
                      setExpandedIds({});
                    } else {
                      const next: Record<string, boolean> = {};
                      for (const l of logs) next[l.id] = true;
                      setExpandedIds(next);
                    }
                  }}
                >
                  {logs.length > 0 && logs.every(l => expandedIds[l.id]) ? '⊟ Collapse All' : '⊞ Expand All'}
                </button>
                {colWidths && (
                  <button
                    type="button"
                    className="vault-scope-btn accent"
                    style={{ fontSize: '0.71rem', padding: '0.24rem 0.55rem' }}
                    onClick={resetToAutoFit}
                  >
                    ↺ Auto-Fit Columns
                  </button>
                )}
              </div>
            </div>

            <div style={{ overflowX: 'auto' }}>
              <table
                className="data-table"
                style={{
                  tableLayout: colWidths ? 'fixed' : 'auto',
                  width: colWidths
                    ? Math.max(
                        980,
                        32 +
                          colWidths.timestamp +
                          colWidths.actor +
                          colWidths.ip +
                          colWidths.action +
                          colWidths.resource +
                          colWidths.project +
                          colWidths.metadata +
                          colWidths.details,
                      )
                    : '100%',
                }}
              >
                <thead>
                  <tr>
                    <th style={{ width: 32, padding: '0.65rem 0.35rem' }} aria-label="Expand" />
                    {AUDIT_COLS.map(col => (
                      <th
                        key={col.key}
                        ref={el => {
                          thRefs.current[col.key] = el;
                        }}
                        style={{
                          width: colWidths ? colWidths[col.key] : undefined,
                          padding: '0.65rem 0.7rem',
                          position: 'relative',
                          userSelect: 'none',
                          whiteSpace: 'nowrap',
                          ...(colWidths ? { overflow: 'hidden', textOverflow: 'ellipsis' } : {}),
                        }}
                      >
                        <span>{col.label}</span>
                        <span
                          role="separator"
                          aria-orientation="vertical"
                          title={`Drag to adjust ${col.label} width (double-click for Auto-Fit)`}
                          onMouseDown={e => startColResize(col.key, e)}
                          onDoubleClick={e => {
                            e.stopPropagation();
                            resetToAutoFit();
                          }}
                          style={{
                            position: 'absolute',
                            top: 4,
                            bottom: 4,
                            right: 0,
                            width: 8,
                            cursor: 'col-resize',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                          }}
                        >
                          <span
                            style={{
                              width: 2,
                              height: '55%',
                              borderRadius: 2,
                              background: resizingCol === col.key ? 'var(--primary)' : 'rgba(148, 163, 184, 0.22)',
                              transition: 'background 120ms ease',
                            }}
                          />
                        </span>
                      </th>
                    ))}
                    <th
                      ref={el => {
                        thRefs.current.details = el;
                      }}
                      style={{
                        width: colWidths ? colWidths.details : undefined,
                        padding: '0.65rem 0.85rem',
                        textAlign: 'right',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      Details
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map(entry => {
                    const isExpanded = !!expandedIds[entry.id];
                    const metadataEntries = entry.metadata ? Object.entries(entry.metadata) : [];
                    const metadataSummary = formatMetadataSummary(entry.metadata);

                    return (
                      <Fragment key={entry.id}>
                        <tr
                          onClick={() => toggleExpand(entry.id)}
                          style={{
                            cursor: 'pointer',
                            background: isExpanded ? 'rgba(45, 212, 191, 0.06)' : undefined,
                          }}
                        >
                          <td style={{ textAlign: 'center', padding: '0.7rem 0.35rem', color: isExpanded ? 'var(--primary)' : 'var(--outline)' }}>
                            <span
                              style={{
                                display: 'inline-flex',
                                transform: isExpanded ? 'rotate(90deg)' : 'rotate(0deg)',
                                transition: 'transform 150ms ease',
                              }}
                            >
                              <IconChevronRight size={14} />
                            </span>
                          </td>
                          <td
                            title={new Date(entry.createdAt).toLocaleString()}
                            style={{
                              padding: '0.7rem',
                              fontFamily: 'var(--font-mono)',
                              fontSize: '0.74rem',
                              color: 'var(--outline)',
                              whiteSpace: 'nowrap',
                              ...(colWidths ? { overflow: 'hidden', textOverflow: 'ellipsis' } : {}),
                            }}
                          >
                            {new Date(entry.createdAt).toLocaleString()}
                          </td>
                          <td style={{ padding: '0.7rem', fontSize: '0.77rem', ...(colWidths ? { overflow: 'hidden' } : {}) }}>
                            <div
                              title={entry.actorEmail || entry.actorId || 'system'}
                              style={{
                                fontWeight: 500,
                                whiteSpace: 'nowrap',
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                maxWidth: colWidths ? undefined : 190,
                              }}
                            >
                              {entry.actorEmail || entry.actorId?.slice(0, 14) || 'system'}
                            </div>
                            <div style={{ fontSize: '0.67rem', color: 'var(--outline)', whiteSpace: 'nowrap' }}>
                              {entry.actorType}
                            </div>
                          </td>
                          <td
                            style={{
                              padding: '0.7rem',
                              fontFamily: 'var(--font-mono)',
                              fontSize: '0.73rem',
                              whiteSpace: 'nowrap',
                              ...(colWidths ? { overflow: 'hidden', textOverflow: 'ellipsis' } : {}),
                            }}
                          >
                            {entry.ipAddress ? (
                              <span className="badge badge-primary" title={entry.ipAddress} style={{ fontSize: '0.69rem' }}>
                                🌐 {entry.ipAddress}
                              </span>
                            ) : (
                              <span style={{ color: 'var(--outline)' }}>—</span>
                            )}
                          </td>
                          <td style={{ padding: '0.7rem', whiteSpace: 'nowrap', ...(colWidths ? { overflow: 'hidden', textOverflow: 'ellipsis' } : {}) }}>
                            <span className={getAuditActionBadgeClass(entry.action)} title={entry.action} style={{ fontSize: '0.69rem' }}>
                              {entry.action}
                            </span>
                          </td>
                          <td style={{ padding: '0.7rem', fontFamily: 'var(--font-mono)', fontSize: '0.74rem', ...(colWidths ? { overflow: 'hidden' } : {}) }}>
                            <div
                              title={entry.resourceId}
                              style={{
                                maxWidth: colWidths ? undefined : 150,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                                color: 'var(--on-surface)',
                              }}
                            >
                              {entry.resourceId}
                            </div>
                            <div
                              title={entry.resourceType}
                              style={{ fontSize: '0.67rem', color: 'var(--outline)', whiteSpace: 'nowrap' }}
                            >
                              {entry.resourceType}
                            </div>
                          </td>
                          <td style={{ padding: '0.7rem', fontSize: '0.75rem', color: 'var(--on-surface-variant)', ...(colWidths ? { overflow: 'hidden' } : {}) }}>
                            <div
                              title={entry.project?.name || 'Org-wide'}
                              style={{
                                maxWidth: colWidths ? undefined : 145,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {entry.project?.name || 'Org-wide'}
                            </div>
                            <div
                              title={entry.tenant?.name || 'Global System'}
                              style={{
                                fontSize: '0.67rem',
                                color: 'var(--outline)',
                                maxWidth: colWidths ? undefined : 145,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {entry.tenant?.name || '🌐 Global System'}
                            </div>
                          </td>
                          <td
                            title={entry.metadata ? JSON.stringify(entry.metadata, null, 2) : ''}
                            style={{
                              padding: '0.7rem',
                              fontFamily: 'var(--font-mono)',
                              fontSize: '0.71rem',
                              color: 'var(--outline)',
                              maxWidth: colWidths ? undefined : 210,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {metadataSummary}
                          </td>
                          <td
                            style={{
                              padding: '0.7rem 0.85rem',
                              textAlign: 'right',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            <button
                              type="button"
                              className={`vault-scope-btn ${isExpanded ? 'accent' : ''}`}
                              style={{
                                fontSize: '0.73rem',
                                padding: '0.28rem 0.7rem',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.3rem',
                              }}
                              onClick={e => {
                                e.stopPropagation();
                                toggleExpand(entry.id);
                              }}
                              aria-expanded={isExpanded}
                            >
                              <span>{isExpanded ? 'Hide Details' : 'View Details'}</span>
                            </button>
                          </td>
                        </tr>

                      {isExpanded && (
                        <tr>
                          <td
                            colSpan={9}
                            style={{
                              padding: 'var(--space-md) var(--space-lg)',
                              background: 'rgba(10, 16, 26, 0.86)',
                              borderLeft: '3px solid var(--primary)',
                            }}
                          >
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '0.85rem' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                                <span style={{ fontSize: '0.76rem', fontWeight: 700, letterSpacing: '0.05em', textTransform: 'uppercase', color: 'var(--primary)' }}>
                                  Audit Event Details
                                </span>
                                <span className={getAuditActionBadgeClass(entry.action)}>{entry.action}</span>
                                <span
                                  className="badge"
                                  style={{
                                    fontFamily: 'var(--font-mono)',
                                    fontSize: '0.68rem',
                                    color: entry.hmacHash ? '#4ade80' : 'var(--outline)',
                                    borderColor: entry.hmacHash ? 'rgba(74, 222, 128, 0.35)' : 'var(--border-subtle)',
                                  }}
                                >
                                  {entry.hmacHash ? 'HMAC-SHA256 Signed' : 'Unsigned'}
                                </span>
                              </div>
                              <button
                                type="button"
                                className="vault-scope-btn accent"
                                onClick={() => copyText(JSON.stringify(entry, null, 2), 'Full audit event JSON')}
                              >
                                <IconCopy size={13} />
                                <span>Copy Event JSON</span>
                              </button>
                            </div>

                            <div
                              style={{
                                display: 'grid',
                                gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                                gap: '0.65rem',
                                marginBottom: '0.9rem',
                              }}
                            >
                              <div className="surface-item" style={{ padding: '0.6rem 0.75rem' }}>
                                <div className="form-label" style={{ marginBottom: 2 }}>Event ID</div>
                                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                                  <code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{entry.id}</code>
                                  <button
                                    type="button"
                                    className="vault-mini-btn"
                                    title="Copy Event ID"
                                    onClick={() => copyText(entry.id, 'Event ID')}
                                  >
                                    <IconCopy size={12} />
                                  </button>
                                </div>
                              </div>

                              <div className="surface-item" style={{ padding: '0.6rem 0.75rem' }}>
                                <div className="form-label" style={{ marginBottom: 2 }}>Timestamp (Local / UTC)</div>
                                <div style={{ fontSize: '0.76rem', fontWeight: 600 }}>
                                  {new Date(entry.createdAt).toLocaleString()}
                                </div>
                                <div style={{ fontSize: '0.69rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)', marginTop: 2 }}>
                                  {entry.createdAt}
                                </div>
                              </div>

                              <div className="surface-item" style={{ padding: '0.6rem 0.75rem' }}>
                                <div className="form-label" style={{ marginBottom: 2 }}>Actor</div>
                                <div style={{ fontSize: '0.78rem', fontWeight: 600, wordBreak: 'break-all' }}>
                                  {entry.actorEmail || 'system'}
                                </div>
                                <div style={{ fontSize: '0.7rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)', marginTop: 2, wordBreak: 'break-all' }}>
                                  {entry.actorType}
                                  {entry.actorId ? ` · ${entry.actorId}` : ''}
                                </div>
                              </div>

                              <div className="surface-item" style={{ padding: '0.6rem 0.75rem' }}>
                                <div className="form-label" style={{ marginBottom: 2 }}>Source IP Address</div>
                                <div style={{ fontSize: '0.78rem', fontWeight: 600, fontFamily: 'var(--font-mono)', color: entry.ipAddress ? 'var(--primary)' : 'var(--outline)' }}>
                                  {entry.ipAddress || '—'}
                                </div>
                              </div>

                              <div className="surface-item" style={{ padding: '0.6rem 0.75rem' }}>
                                <div className="form-label" style={{ marginBottom: 2 }}>Resource &amp; Scope</div>
                                <div style={{ fontSize: '0.78rem', fontWeight: 600, fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                                  {entry.resourceType} : {entry.resourceId}
                                </div>
                                <div style={{ fontSize: '0.7rem', color: 'var(--outline)', marginTop: 2 }}>
                                  Organization: {entry.tenant?.name || '🌐 Global System'} · Project: {entry.project?.name || 'Org-wide'}
                                  {entry.projectId ? ` (${entry.projectId})` : ''}
                                </div>
                              </div>
                            </div>

                            {entry.hmacHash && (
                              <div className="surface-item" style={{ padding: '0.55rem 0.75rem', marginBottom: '0.85rem' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                                  <span className="form-label" style={{ margin: 0 }}>HMAC Chain Signature</span>
                                  <button
                                    type="button"
                                    className="vault-scope-btn"
                                    style={{ padding: '2px 8px', fontSize: '0.68rem' }}
                                    onClick={() => copyText(entry.hmacHash || '', 'HMAC hash')}
                                  >
                                    <IconCopy size={12} />
                                    <span>Copy Hash</span>
                                  </button>
                                </div>
                                <code style={{ display: 'block', fontSize: '0.72rem', color: '#4ade80', wordBreak: 'break-all', marginTop: 4 }}>
                                  {entry.hmacHash}
                                </code>
                              </div>
                            )}

                            <div className="surface-item" style={{ padding: '0.7rem 0.85rem' }}>
                              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
                                <span className="form-label" style={{ margin: 0 }}>
                                  Event Metadata ({metadataEntries.length} {metadataEntries.length === 1 ? 'field' : 'fields'})
                                </span>
                                {entry.metadata && (
                                  <button
                                    type="button"
                                    className="vault-scope-btn"
                                    style={{ padding: '2px 8px', fontSize: '0.68rem' }}
                                    onClick={() => copyText(JSON.stringify(entry.metadata, null, 2), 'Metadata JSON')}
                                  >
                                    <IconCopy size={12} />
                                    <span>Copy Metadata</span>
                                  </button>
                                )}
                              </div>

                              {metadataEntries.length === 0 ? (
                                <div style={{ fontSize: '0.76rem', color: 'var(--outline)' }}>
                                  No additional metadata recorded for this event.
                                </div>
                              ) : (
                                <>
                                  <div
                                    style={{
                                      display: 'grid',
                                      gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
                                      gap: '0.45rem',
                                      marginBottom: '0.6rem',
                                    }}
                                  >
                                    {metadataEntries.map(([k, v]) => (
                                      <div
                                        key={k}
                                        style={{
                                          padding: '0.42rem 0.6rem',
                                          borderRadius: 6,
                                          background: 'var(--surface-base)',
                                          border: '1px solid var(--border-subtle)',
                                        }}
                                      >
                                        <div style={{ fontSize: '0.66rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>{k}</div>
                                        <div style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface)', wordBreak: 'break-all', marginTop: 2 }}>
                                          {typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '—')}
                                        </div>
                                      </div>
                                    ))}
                                  </div>

                                  <pre
                                    style={{
                                      margin: 0,
                                      padding: '0.65rem 0.75rem',
                                      borderRadius: 6,
                                      background: '#060c14',
                                      border: '1px solid var(--border-subtle)',
                                      fontFamily: 'var(--font-mono)',
                                      fontSize: '0.72rem',
                                      color: 'var(--primary-fixed)',
                                      whiteSpace: 'pre-wrap',
                                      wordBreak: 'break-word',
                                      maxHeight: 240,
                                      overflowY: 'auto',
                                    }}
                                  >
                                    {JSON.stringify(entry.metadata, null, 2)}
                                  </pre>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
            </div>
          </div>
        )}

        {logs.length > 0 && (
          <div
            style={{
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
              Showing <strong style={{ color: '#fff' }}>{(auditPage - 1) * auditPageSize + 1}–{Math.min(auditPage * auditPageSize, auditTotal)}</strong> of <strong style={{ color: '#fff' }}>{auditTotal}</strong> events
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
              <SmoothSelect
                compact
                value={String(auditPageSize)}
                onChange={v => {
                  setAuditPageSize(Number(v) || 25);
                  setAuditPage(1);
                }}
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
                disabled={auditPage <= 1}
                onClick={() => setAuditPage(p => Math.max(1, p - 1))}
              >
                ‹ Prev
              </button>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>
                {auditPage} / {auditTotalPages}
              </span>
              <button
                type="button"
                className="vault-scope-btn"
                disabled={auditPage >= auditTotalPages}
                onClick={() => setAuditPage(p => Math.min(auditTotalPages, p + 1))}
              >
                Next ›
              </button>
            </div>
          </div>
        )}
      </div>
        </>
      )}
    </RoutePermissionGuard>
  );
}
