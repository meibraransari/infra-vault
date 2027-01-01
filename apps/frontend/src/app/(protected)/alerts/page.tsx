'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CloseButton from '@/components/CloseButton';
import Modal, { ModalOverlay } from '@/components/Modal';
import ConfirmActionModal from '@/components/ConfirmActionModal';
import RoutePermissionGuard from '@/components/RoutePermissionGuard';
import { EmptyState, LoadingState } from '@/components/LoadingState';
import { AlertsPageDashboard } from '@/components/dashboards/SecurityOpsDashboards';
import { PageModeTabs, usePageModeTab, useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import SmoothMultiSelect, { type SmoothMultiSelectOption } from '@/components/SmoothMultiSelect';
import SmoothSelect from '@/components/SmoothSelect';
import {
  IconActivity,
  IconBell,
  IconCopy,
  IconPencil,
  IconPlus,
  IconRefresh,
  IconTrash,
} from '@/components/kv-icons';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { useLatestRequest } from '@/lib/use-latest-request';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import { useSecretClipboard } from '@/lib/use-secret-clipboard';
import * as api from '@/lib/api';
import { ALERT_EVENTS, type AuditEventName } from '@/lib/audit-events';
import { useCallback, useEffect, useState } from 'react';

const CHANNEL_OPTIONS = (Object.keys(api.WEBHOOK_CHANNEL_META) as api.WebhookChannelType[]).map(key => ({
  value: key,
  ...api.WEBHOOK_CHANNEL_META[key],
}));

const ALERT_EVENT_OPTIONS: SmoothMultiSelectOption[] = [
  { value: '*', label: '* (All Security & Vault Events)', description: 'Receive every audit event across the organization', group: 'Global Wildcard' },
  ...ALERT_EVENTS.map(({ name, description, group }) => ({ value: name, label: name, description, group })),
];

const EVENT_QUICK_PRESETS: Array<{ label: string; values: Array<AuditEventName | '*'> }> = [
  { label: 'All Events (*)', values: ['*'] },
  {
    label: 'Edit / Update / Delete',
    values: ['CREATE', 'UPDATE', 'CREDENTIAL_IMPORT', 'ROTATE', 'VERSION_ACTIVATE', 'DELETE', 'ENV_RENAME', 'ENV_DELETE', 'FOLDER_RENAME', 'FOLDER_DELETE', 'PROJECT_UPDATE', 'PROJECT_DELETE'],
  },
  {
    label: 'Sign-in & Attacks',
    values: [
      'LOGIN_FAILED',
      'LOGIN_LOCKED',
      'LOGIN_BLOCKED_DEPROVISIONED',
      'REAUTHENTICATION_FAILED',
      'SESSION_REFRESH_REUSE',
      'OIDC_LOGIN_FAILED',
      'OIDC_PREHIJACK_BLOCKED',
      'LDAP_LOGIN_FAILED',
      'LDAP_PREHIJACK_BLOCKED',
      'GLOBAL_IP_DENIED',
      'RBAC_DENIED',
      'EXTERNAL_LINK_PIN_LOCKED',
    ],
  },
  {
    label: 'Machines & Workloads',
    values: [
      'PASSPORT_LOGIN_FAILED',
      'PASSPORT_IP_DENIED',
      'PASSPORT_ACCESS_DENIED',
      'PASSPORT_GRANT_DENIED',
      'FEDERATED_POLICY_CREATE',
      'FEDERATED_POLICY_UPDATE',
      'FEDERATED_TOKEN_DENIED',
      'SCIM_TOKEN_CREATE',
      'SCIM_TOKEN_REJECTED',
      'SCIM_IP_REJECTED',
      'SCIM_PREHIJACK_BLOCKED',
    ],
  },
  {
    label: 'Members & Roles',
    values: [
      'MEMBER_INVITE',
      'MEMBER_ROLE_UPDATE',
      'MEMBER_PERMISSIONS_UPDATE',
      'MEMBER_CHANGE_DENIED',
      'MEMBER_REMOVE',
      'MEMBER_PASSWORD_RESET',
      'ROLE_UPDATE',
      'BUILTIN_ROLE_UPDATE',
      'ROLE_CHANGE_DENIED',
      'ROLE_MAPPING_CREATE',
      'ROLE_MAPPING_UPDATE',
      'ROLE_MAPPING_APPLIED',
      'SCIM_USER_PROVISION',
      'SCIM_USER_DEPROVISION',
      'SCIM_USER_DELETE',
      'SYSTEM_SETTINGS_UPDATE',
    ],
  },
  {
    label: 'Import & Export',
    values: ['CREDENTIAL_EXPORT', 'CREDENTIAL_EXPORT_DENIED', 'CREDENTIAL_IMPORT', 'CREDENTIAL_IMPORT_DENIED'],
  },
  {
    label: 'Sharing & JIT',
    values: ['SHARE_CREATE', 'SHARE_REVOKE', 'FOLDER_SHARE_CREATE', 'EXTERNAL_LINK_CREATE', 'EXTERNAL_LINK_ACCESS', 'JIT_REQUEST_CREATE', 'JIT_APPROVE'],
  },
];

const DEFAULT_SELECTED_EVENTS: AuditEventName[] = [
  'CREATE',
  'UPDATE',
  'ROTATE',
  'DELETE',
  'LOGIN_FAILED',
  'LOGIN_LOCKED',
  'LDAP_LOGIN_FAILED',
  'OIDC_LOGIN_FAILED',
  'SESSION_REFRESH_REUSE',
  'GLOBAL_IP_DENIED',
  'PASSPORT_LOGIN_FAILED',
  'PASSPORT_IP_DENIED',
  'FEDERATED_TOKEN_DENIED',
  'SCIM_TOKEN_REJECTED',
  'MEMBER_ROLE_UPDATE',
  'MEMBER_PERMISSIONS_UPDATE',
  'ROLE_MAPPING_UPDATE',
  'SHARE_CREATE',
  'EXTERNAL_LINK_ACCESS',
  'CREDENTIAL_EXPORT',
  'CREDENTIAL_EXPORT_DENIED',
  'CREDENTIAL_IMPORT',
  'CREDENTIAL_IMPORT_DENIED',
];

function inferChannelTypeFromUrl(url: string): api.WebhookChannelType | null {
  const lower = url.trim().toLowerCase();
  if (lower.includes('hooks.slack.com')) return 'SLACK';
  if (lower.includes('chat.googleapis.com')) return 'GOOGLE_CHAT';
  if (lower.includes('discord.com/api/webhooks') || lower.includes('discordapp.com/api/webhooks')) {
    return 'DISCORD';
  }
  if (
    lower.includes('webhook.office.com') ||
    lower.includes('logic.azure.com') ||
    lower.includes('powerplatform.com')
  ) {
    return 'MICROSOFT_TEAMS';
  }
  if (lower.includes('events.pagerduty.com') || lower.includes('pagerduty.com')) return 'PAGERDUTY';
  if (lower.includes('datadoghq.com') || lower.includes('datadoghq.eu')) return 'DATADOG';
  if (lower.includes('mattermost')) return 'MATTERMOST';
  if (lower.includes('api.telegram.org')) return 'TELEGRAM';
  return null;
}

function getChannelBadge(channelType?: string): string {
  return api.getWebhookChannelMeta(channelType).badge;
}

export default function AlertsPage() {
  const { accessToken, activeOrganization, user, hasPermission } = useAuth();
  const { addToast } = useToast();
  const { copySecret } = useSecretClipboard();

  const canManageWebhooks =
    (user?.role === 'owner' && !user?.customRoleId) ||
    activeOrganization?.role === 'OWNER' ||
    hasPermission('manage_webhooks');

  const orgId = activeOrganization?.id;
  const canLoad = Boolean(accessToken && orgId);
  const denied = canLoad && !canManageWebhooks;

  const [webhooks, setWebhooks] = useState<api.WebhookItem[]>([]);
  const [loading, setLoading] = useState(!denied);
  const [restricted, setRestricted] = useState(denied);
  const startRequest = useLatestRequest();
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [alertsViewMode, setAlertsViewMode] = useViewMode('infravault_view_alerts_list', 'row');

  // Create form
  const [name, setName] = useState('');
  const [channelType, setChannelType] = useState<api.WebhookChannelType>('SLACK');
  const [url, setUrl] = useState('');
  const [events, setEvents] = useState<string[]>(DEFAULT_SELECTED_EVENTS);
  const [creating, setCreating] = useState(false);
  const [createdSecret, setCreatedSecret] = useState('');

  // Edit modal
  const [editTarget, setEditTarget] = useState<api.WebhookItem | null>(null);
  const [editName, setEditName] = useState('');
  const [editChannelType, setEditChannelType] = useState<api.WebhookChannelType>('CUSTOM');
  const [editUrl, setEditUrl] = useState('');
  const [editEvents, setEditEvents] = useState<string[]>([]);
  const [editActive, setEditActive] = useState(true);
  const [savingEdit, setSavingEdit] = useState(false);

  const [pingingId, setPingingId] = useState<string | null>(null);
  const [deleteWebhookTarget, setDeleteWebhookTarget] = useState<api.WebhookItem | null>(null);
  const [deletingWebhook, setDeletingWebhook] = useState(false);
  const [alertSearch, setAlertSearch] = useState('');
  const [filterChannel, setFilterChannel] = useState<'ALL' | api.WebhookChannelType>('ALL');
  const [filterStatus, setFilterStatus] = useState<'ALL' | 'ACTIVE' | 'PAUSED' | 'FAILING'>('ALL');
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewData, setPreviewData] = useState<{
    channelType: api.WebhookChannelType;
    headers: Record<string, string>;
    payload: unknown;
  } | null>(null);

  const fetchWebhooks = useCallback(async () => {
    const isLatest = startRequest();
    if (!accessToken || !orgId || !canManageWebhooks) return;
    await api
      .listWebhooks(accessToken, orgId)
      .then(res => {
        if (isLatest()) setWebhooks(res.data || []);
      })
      .catch(() => {
        if (!isLatest()) return;
        setRestricted(true);
        setWebhooks([]);
      })
      .finally(() => {
        if (isLatest()) setLoading(false);
      });
  }, [accessToken, orgId, canManageWebhooks, startRequest]);

  function beginLoading() {
    setLoading(canLoad && !denied);
    setRestricted(denied);
    if (denied) setWebhooks([]);
  }

  useResetOnChange(JSON.stringify([accessToken, orgId, canManageWebhooks]), beginLoading);

  useEffect(() => {
    void fetchWebhooks();
  }, [fetchWebhooks]);

  async function loadWebhooks() {
    if (!canLoad) return;
    beginLoading();
    await fetchWebhooks();
  }

  const activeChannelMeta = CHANNEL_OPTIONS.find(c => c.value === channelType) || CHANNEL_OPTIONS[0];

  const filteredWebhooks = webhooks.filter(hook => {
    const q = alertSearch.trim().toLowerCase();
    if (
      q &&
      !hook.name.toLowerCase().includes(q) &&
      !hook.url.toLowerCase().includes(q) &&
      !(hook.channelType || '').toLowerCase().includes(q)
    ) {
      return false;
    }
    if (filterChannel !== 'ALL' && (hook.channelType || 'CUSTOM') !== filterChannel) {
      return false;
    }
    const isFailing =
      hook.isActive &&
      ((hook.lastStatus !== null && hook.lastStatus !== undefined && hook.lastStatus >= 400) ||
        Boolean(hook.lastError));
    if (filterStatus === 'ACTIVE' && !hook.isActive) return false;
    if (filterStatus === 'PAUSED' && hook.isActive) return false;
    if (filterStatus === 'FAILING' && !isFailing) return false;
    return true;
  });

  async function handlePreviewPayload() {
    if (!accessToken || !activeOrganization?.id) return;
    setPreviewLoading(true);
    try {
      const sampleEvent = events.find(ev => ev !== '*') || 'ROTATE';
      const res = await api.previewWebhookPayload(accessToken, activeOrganization.id, {
        name: name.trim() || 'sample-channel',
        url: url.trim() || activeChannelMeta.placeholderUrl,
        channelType,
        event: sampleEvent,
      });
      setPreviewData(res);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setPreviewLoading(false);
    }
  }

  async function handleCreateChannel(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !name.trim() || !url.trim()) return;
    if (events.length === 0) {
      addToast('Select at least one alert event (or * for all)', 'error');
      return;
    }
    setCreating(true);
    try {
      const res = await api.createWebhook(accessToken, activeOrganization.id, {
        name: name.trim(),
        channelType,
        url: url.trim(),
        events,
      });
      setCreatedSecret(res.webhook.signingSecret);
      setName('');
      setUrl('');
      addToast(`Alert channel "${res.webhook.name}" added`);
      await loadWebhooks();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCreating(false);
    }
  }

  function openEditModal(hook: api.WebhookItem) {
    setEditTarget(hook);
    setEditName(hook.name);
    const validKey = (hook.channelType || 'CUSTOM').toUpperCase() as api.WebhookChannelType;
    setEditChannelType(api.WEBHOOK_CHANNEL_META[validKey] ? validKey : 'CUSTOM');
    setEditUrl(hook.url);
    setEditEvents(hook.events || ['*']);
    setEditActive(hook.isActive);
  }

  async function handleSaveEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !editTarget) return;
    if (editEvents.length === 0) {
      addToast('Select at least one alert event', 'error');
      return;
    }
    setSavingEdit(true);
    try {
      await api.updateWebhook(accessToken, activeOrganization.id, editTarget.id, {
        name: editName.trim(),
        channelType: editChannelType,
        url: editUrl.trim(),
        events: editEvents,
        isActive: editActive,
      });
      addToast(`Updated alert channel "${editName.trim()}"`);
      setEditTarget(null);
      await loadWebhooks();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingEdit(false);
    }
  }

  async function handleToggleActive(hook: api.WebhookItem) {
    if (!accessToken || !activeOrganization?.id) return;
    try {
      await api.updateWebhook(accessToken, activeOrganization.id, hook.id, {
        isActive: !hook.isActive,
      });
      addToast(`${hook.name} ${!hook.isActive ? 'enabled' : 'paused'}`);
      await loadWebhooks();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handlePing(hook: api.WebhookItem) {
    if (!accessToken || !activeOrganization?.id) return;
    setPingingId(hook.id);
    try {
      const res = await api.pingWebhook(accessToken, activeOrganization.id, hook.id);
      addToast(
        res.ok
          ? `Test alert delivered to ${hook.name} (HTTP ${res.status})`
          : `Test alert returned HTTP ${res.status}${res.error ? ` (${res.error})` : ''}`,
        res.ok ? 'success' : 'error',
      );
      await loadWebhooks();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setPingingId(null);
    }
  }

  function handleDelete(hook: api.WebhookItem) {
    if (!accessToken || !activeOrganization?.id) return;
    setDeleteWebhookTarget(hook);
  }

  async function executeDeleteWebhook() {
    if (!accessToken || !activeOrganization?.id || !deleteWebhookTarget) return;
    setDeletingWebhook(true);
    try {
      await api.deleteWebhook(accessToken, activeOrganization.id, deleteWebhookTarget.id);
      addToast(`Deleted alert channel "${deleteWebhookTarget.name}" (moved to Recycle Bin)`);
      window.dispatchEvent(new Event('infravault:recycle-bin-updated'));
      setDeleteWebhookTarget(null);
      await loadWebhooks();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setDeletingWebhook(false);
    }
  }

  return (
    <RoutePermissionGuard
      allowed={canManageWebhooks}
      pageTitle="Alert Channels & Webhooks"
      requiredHint="manage_webhooks"
    >
      <AppPageHeader
        kicker="Real-Time Security & Change Notifications"
        title="Alert Channels & Webhooks"
        icon={<IconBell size={20} />}
        description="Send real-time Slack, Google Chat, Discord, Microsoft Teams, PagerDuty, Datadog, Mattermost, Telegram, or HMAC-signed Custom/SIEM alerts whenever credentials, folders, roles, shares, or settings change."
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            {activeOrganization?.id && !restricted && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  if (!accessToken || !activeOrganization?.id) return;
                  void api
                    .triggerSecurityDigest(accessToken, activeOrganization.id)
                    .then(res => {
                      addToast(
                        `Digest sent (${res.summary.activeWebhooksCount} hooks): ${res.summary.overdueSecretsCount} overdue rotations, ${res.summary.dueSoonSecretsCount} due soon, ${res.summary.expiringSharesCount} expiring shares`,
                      );
                      void loadWebhooks();
                    })
                    .catch(err => addToast((err as Error).message, 'error'));
                }}
              >
                <span>🔄 Send Security Digest Now</span>
              </button>
            )}
            <button type="button" className="btn btn-ghost" onClick={() => void loadWebhooks()} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
              <IconRefresh size={14} />
              <span>Refresh</span>
            </button>
          </div>
        }
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Alerts"
        primaryIcon={<IconBell size={15} />}
      />

      {pageMode === 'dashboard' ? (
        <AlertsPageDashboard
          accessToken={accessToken}
          activeOrganization={activeOrganization}
          webhooks={webhooks}
        />
      ) : restricted ? (
        <div className="card" style={{ borderColor: 'var(--border-strong)' }}>
          <p style={{ margin: 0, fontSize: '0.86rem', color: 'var(--on-surface-variant)' }}>
            🔒 Managing Alert Channels requires an Organization <strong>OWNER</strong>, <strong>ADMIN</strong>, or the <code>manage_webhooks</code> custom role permission.
          </p>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          {/* Add Alert Channel Form */}
          <div className="card">
            <div className="section-header">
              <div className="section-header-title">
                <span className="section-icon">
                  <IconPlus size={16} />
                </span>
                <div>
                  <h3 style={{ margin: 0, fontSize: '1rem' }}>Configure Alert Channel ({activeOrganization?.name || 'Organization'})</h3>
                  <div style={{ fontSize: '0.75rem', color: 'var(--outline)', marginTop: 2 }}>
                    Native payload formatting for Slack, Google Chat, Discord, Teams, PagerDuty, Datadog, Mattermost &amp; Telegram, plus HMAC-SHA256 headers on every call.
                  </div>
                </div>
              </div>
            </div>

            <form onSubmit={handleCreateChannel} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: 'var(--space-md)', alignItems: 'end' }}>
              <div>
                <label htmlFor="channel-name" className="form-label">Channel Name *</label>
                <input id="channel-name"
                  className="form-input"
                  placeholder="e.g. #secops-prod-alerts"
                  value={name}
                  onChange={e => setName(e.target.value)}
                  required
                />
              </div>

              <div>
                <label htmlFor="channel-type" className="form-label">Channel Type *</label>
                <SmoothSelect id="channel-type"
                  value={channelType}
                  onChange={val => setChannelType(val as api.WebhookChannelType)}
                  options={CHANNEL_OPTIONS.map(c => ({
                    value: c.value,
                    label: c.label,
                    description: c.description,
                  }))}
                />
              </div>

              <div style={{ gridColumn: '1 / -1' }}>
                <label htmlFor="channel-webhook-endpoint-url" className="form-label">Webhook Endpoint URL *</label>
                <input id="channel-webhook-endpoint-url"
                  className="form-input"
                  type="url"
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}
                  placeholder={activeChannelMeta.placeholderUrl}
                  value={url}
                  onChange={e => {
                    const nextUrl = e.target.value;
                    setUrl(nextUrl);
                    const detected = inferChannelTypeFromUrl(nextUrl);
                    if (detected) setChannelType(detected);
                  }}
                  required
                />
                {activeChannelMeta.urlHint && (
                  <div style={{ fontSize: '0.73rem', color: 'var(--outline)', marginTop: 5 }}>
                    💡 {activeChannelMeta.urlHint}
                  </div>
                )}
              </div>

              <div style={{ gridColumn: '1 / -1' }}>
                <div className="form-label">Trigger Events *</div>
                <SmoothMultiSelect
                  ariaLabel="Alert Events"
                  values={events}
                  onChange={setEvents}
                  options={ALERT_EVENT_OPTIONS}
                  placeholder="Choose events that fire this alert channel…"
                  searchPlaceholder="Search events (e.g. UPDATE, DELETE, ROTATE, LOGIN_FAILED)…"
                  quickActions={EVENT_QUICK_PRESETS}
                  customOptionValidator={query => {
                    const cleaned = query.trim().toUpperCase();
                    if (!/^(\*|[A-Z0-9_]{2,40})$/.test(cleaned)) return null;
                    return {
                      value: cleaned,
                      label: cleaned,
                      description: 'Custom audit event name',
                      group: 'Custom Event',
                    };
                  }}
                />
              </div>

              <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={previewLoading}
                  onClick={() => void handlePreviewPayload()}
                >
                  {previewLoading ? 'Generating Preview…' : '👁️ Preview JSON Payload'}
                </button>
                <button type="submit" className="btn btn-primary" disabled={creating} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
                  <IconPlus size={15} />
                  <span>{creating ? 'Adding Channel…' : 'Add Alert Channel'}</span>
                </button>
              </div>
            </form>

            {createdSecret && (
              <div
                style={{
                  marginTop: 'var(--space-md)',
                  padding: '0.75rem 0.95rem',
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(45, 212, 191, 0.08)',
                  border: '1px solid rgba(45, 212, 191, 0.35)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '0.75rem',
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ fontSize: '0.78rem' }}>
                  <strong style={{ color: 'var(--primary)' }}>🔑 HMAC Signing Secret (Shown Once):</strong>{' '}
                  <code style={{ fontFamily: 'var(--font-mono)', color: '#fff' }}>{createdSecret}</code>
                </div>
                <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                  <button
                    type="button"
                    className="vault-scope-btn accent"
                    onClick={() => copySecret(createdSecret, 'Webhook signing secret')}
                  >
                    <IconCopy size={12} />
                    <span>Copy Secret</span>
                  </button>
                  <CloseButton onClick={() => setCreatedSecret('')} label="Dismiss secret banner" />
                </div>
              </div>
            )}
          </div>

          {/* Configured Alert Channels List */}
          <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
            <div className="section-header" style={{ padding: 'var(--space-md) var(--space-lg)', marginBottom: 0, flexWrap: 'wrap', gap: '0.75rem' }}>
              <div className="section-header-title">
                <span className="section-icon">
                  <IconBell size={16} />
                </span>
                <h3 style={{ margin: 0, fontSize: '1rem' }}>
                  Configured Alert Channels ({filteredWebhooks.length}{filteredWebhooks.length !== webhooks.length ? ` of ${webhooks.length}` : ''})
                </h3>
              </div>
              <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
                <input
                  className="form-input"
                  style={{ width: 190, padding: '0.32rem 0.6rem', fontSize: '0.76rem' }}
                  placeholder="Search name, URL..."
                  value={alertSearch}
                  onChange={e => setAlertSearch(e.target.value)}
                />
                <div style={{ minWidth: 165 }}>
                  <SmoothSelect ariaLabel="Filter by channel type"
                    compact
                    value={filterChannel}
                    onChange={v => setFilterChannel(v as 'ALL' | api.WebhookChannelType)}
                    options={[
                      { value: 'ALL', label: 'All Providers' },
                      ...CHANNEL_OPTIONS.map(c => ({ value: c.value, label: c.badge })),
                    ]}
                  />
                </div>
                <div style={{ minWidth: 130 }}>
                  <SmoothSelect ariaLabel="Filter by status"
                    compact
                    value={filterStatus}
                    onChange={v => setFilterStatus(v as 'ALL' | 'ACTIVE' | 'PAUSED' | 'FAILING')}
                    options={[
                      { value: 'ALL', label: 'All Status' },
                      { value: 'ACTIVE', label: 'Active Only' },
                      { value: 'PAUSED', label: 'Paused Only' },
                      { value: 'FAILING', label: 'Failing Only' },
                    ]}
                  />
                </div>
                <ViewModeToggle value={alertsViewMode} onChange={setAlertsViewMode} />
              </div>
            </div>

            {loading ? (
              <LoadingState label="Loading configured alert channels…" />
            ) : filteredWebhooks.length === 0 ? (
              <EmptyState
                icon="🔔"
                title={webhooks.length === 0 ? 'No alert channels configured yet' : 'No matching alert channels'}
                description={
                  webhooks.length === 0
                    ? 'Add Slack, Google Chat, Discord, Microsoft Teams, PagerDuty, Datadog, Mattermost, Telegram, or Custom SIEM webhooks above to receive real-time alerts.'
                    : 'Try clearing the search query or switching the channel provider filter.'
                }
              />
            ) : alertsViewMode === 'card' ? (
              <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
                {filteredWebhooks.map(hook => (
                  <div key={hook.id} className="surface-item" style={{ padding: '0.95rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontWeight: 700, color: '#fff' }}>{hook.name}</span>
                      <span className="badge badge-primary" style={{ fontSize: '0.68rem' }}>{getChannelBadge(hook.channelType)}</span>
                    </div>
                    <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {hook.url}
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem' }}>
                      {hook.events.slice(0, 4).map(ev => (
                        <span key={ev} className="badge" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.65rem' }}>{ev}</span>
                      ))}
                      {hook.events.length > 4 && <span className="badge" style={{ fontSize: '0.65rem', color: 'var(--primary)' }}>+{hook.events.length - 4}</span>}
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.73rem', marginTop: 'auto', paddingTop: 4 }}>
                      <button
                        type="button"
                        className={`status-led ${hook.isActive ? 'active' : 'revoked'}`}
                        style={{ cursor: 'pointer', background: 'transparent', border: 'none', padding: 0 }}
                        onClick={() => void handleToggleActive(hook)}
                      >
                        {hook.isActive ? 'Active' : 'Paused'}
                      </button>
                      <span style={{ fontFamily: 'var(--font-mono)' }}>{hook.lastStatus ? `HTTP ${hook.lastStatus}` : 'Never pinged'}</span>
                    </div>
                    <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap', paddingTop: 4, borderTop: '1px solid var(--border-subtle)' }}>
                      <button type="button" className="vault-scope-btn accent" disabled={pingingId === hook.id} onClick={() => void handlePing(hook)}>
                        {pingingId === hook.id ? 'Testing…' : 'Test Alert'}
                      </button>
                      <button type="button" className="vault-scope-btn" onClick={() => openEditModal(hook)}>Edit</button>
                      <button type="button" className="vault-scope-btn danger" onClick={() => void handleDelete(hook)}>Delete</button>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Channel</th>
                      <th>Subscribed Events</th>
                      <th>Last Delivery</th>
                      <th>Status</th>
                      <th style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredWebhooks.map(hook => (
                      <tr key={hook.id}>
                        <td style={{ minWidth: 220 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                            <span style={{ fontWeight: 600 }}>{hook.name}</span>
                            <span className="badge badge-primary" style={{ fontSize: '0.68rem' }}>
                              {getChannelBadge(hook.channelType)}
                            </span>
                          </div>
                          <div
                            style={{
                              fontFamily: 'var(--font-mono)',
                              fontSize: '0.72rem',
                              color: 'var(--outline)',
                              maxWidth: 320,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                              marginTop: 3,
                            }}
                            title={hook.url}
                          >
                            {hook.url}
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.28rem', maxWidth: 340 }}>
                            {hook.events.slice(0, 6).map(ev => (
                              <span key={ev} className="badge" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.67rem' }}>
                                {ev}
                              </span>
                            ))}
                            {hook.events.length > 6 && (
                              <span className="badge" style={{ fontSize: '0.67rem', color: 'var(--primary)' }}>
                                +{hook.events.length - 6} more
                              </span>
                            )}
                          </div>
                        </td>
                        <td style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)' }}>
                          {hook.lastTriggeredAt ? (
                            <div>
                              <span className={`badge ${hook.lastStatus && hook.lastStatus >= 200 && hook.lastStatus < 300 ? 'badge-success' : 'badge-error'}`}>
                                {hook.lastStatus ? `HTTP ${hook.lastStatus}` : 'FAILED'}
                              </span>
                              <div style={{ fontSize: '0.68rem', color: 'var(--outline)', marginTop: 3 }}>
                                {new Date(hook.lastTriggeredAt).toLocaleString()}
                              </div>
                              {hook.lastError && (
                                <div style={{ fontSize: '0.68rem', color: '#fda4af', marginTop: 2 }}>
                                  {hook.lastError}
                                </div>
                              )}
                            </div>
                          ) : (
                            <span style={{ color: 'var(--outline)' }}>Never triggered</span>
                          )}
                        </td>
                        <td>
                          <button
                            type="button"
                            className={`status-led ${hook.isActive ? 'active' : 'revoked'}`}
                            style={{ cursor: 'pointer', background: 'transparent', border: 'none', padding: 0 }}
                            onClick={() => void handleToggleActive(hook)}
                            title={hook.isActive ? 'Click to pause channel' : 'Click to enable channel'}
                          >
                            {hook.isActive ? 'Active' : 'Paused'}
                          </button>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', gap: '0.35rem', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                            <button
                              type="button"
                              className="vault-scope-btn accent"
                              disabled={pingingId === hook.id}
                              onClick={() => void handlePing(hook)}
                            >
                              <IconActivity size={12} />
                              <span>{pingingId === hook.id ? 'Testing…' : 'Test Alert'}</span>
                            </button>
                            <button
                              type="button"
                              className="vault-scope-btn"
                              onClick={() => openEditModal(hook)}
                            >
                              <IconPencil size={12} />
                              <span>Edit</span>
                            </button>
                            <button
                              type="button"
                              className="vault-scope-btn danger"
                              onClick={() => void handleDelete(hook)}
                            >
                              <IconTrash size={12} />
                              <span>Delete</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Edit Alert Channel Modal */}
      {editTarget && (
        <ModalOverlay onClose={() => setEditTarget(null)}>
          <Modal style={{ maxWidth: 600 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0 }}>🔔 Edit Alert Channel</h3>
              <CloseButton onClick={() => setEditTarget(null)} />
            </div>

            <form onSubmit={handleSaveEdit} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 'var(--space-sm)' }}>
                <div>
                  <label htmlFor="edit-channel-channel-name" className="form-label">Channel Name *</label>
                  <input id="edit-channel-channel-name" className="form-input" value={editName} onChange={e => setEditName(e.target.value)} required />
                </div>
                <div>
                  <label htmlFor="edit-channel-channel-type" className="form-label">Channel Type *</label>
                  <SmoothSelect id="edit-channel-channel-type"
                    value={editChannelType}
                    onChange={val => setEditChannelType(val as api.WebhookChannelType)}
                    options={CHANNEL_OPTIONS.map(c => ({
                      value: c.value,
                      label: c.label,
                    }))}
                  />
                </div>
              </div>

              <div>
                <label htmlFor="edit-channel-webhook-endpoint-url" className="form-label">Webhook Endpoint URL *</label>
                <input id="edit-channel-webhook-endpoint-url"
                  className="form-input"
                  type="url"
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                  value={editUrl}
                  onChange={e => {
                    const next = e.target.value;
                    setEditUrl(next);
                    const detected = inferChannelTypeFromUrl(next);
                    if (detected) setEditChannelType(detected);
                  }}
                  required
                />
                <p style={{ fontSize: 12, marginTop: 6, color: 'var(--on-surface-variant)' }}>
                  The secret part is hidden. Leave the address as it is to keep it, or enter the complete new one.
                </p>
              </div>

              <div>
                <div className="form-label">Trigger Events *</div>
                <SmoothMultiSelect
                  ariaLabel="Edit Alert Events"
                  values={editEvents}
                  onChange={setEditEvents}
                  options={ALERT_EVENT_OPTIONS}
                  quickActions={EVENT_QUICK_PRESETS}
                />
              </div>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.84rem', cursor: 'pointer' }}>
                <input type="checkbox" checked={editActive} onChange={e => setEditActive(e.target.checked)} />
                Channel Active (uncheck to temporarily pause notifications)
              </label>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', paddingTop: 'var(--space-sm)', borderTop: '1px solid var(--border-subtle)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditTarget(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={savingEdit}>
                  {savingEdit ? 'Saving…' : 'Save Channel'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {/* Payload Preview Modal */}
      {previewData && (
        <ModalOverlay onClose={() => setPreviewData(null)}>
          <Modal style={{ maxWidth: 640 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.6rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <h3 style={{ margin: 0 }}>👁️ Live Webhook Payload Preview</h3>
                <span className="badge badge-primary">{getChannelBadge(previewData.channelType)}</span>
              </div>
              <CloseButton onClick={() => setPreviewData(null)} />
            </div>
            <p style={{ margin: '0 0 0.75rem', fontSize: '0.78rem', color: 'var(--outline)' }}>
              Sample formatted outbound HTTP POST headers &amp; JSON body generated by the API webhook engine (not dispatched).
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
              <div>
                <div className="form-label">HTTP Headers</div>
                <pre style={{ margin: 0, padding: '0.65rem', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-lowest)', border: '1px solid var(--border-subtle)', fontSize: '0.73rem', fontFamily: 'var(--font-mono)', overflowX: 'auto' }}>
                  {JSON.stringify(previewData.headers, null, 2)}
                </pre>
              </div>
              <div>
                <div className="form-label">Formatted Payload Body</div>
                <pre style={{ margin: 0, maxHeight: 300, padding: '0.65rem', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-lowest)', border: '1px solid var(--border-subtle)', fontSize: '0.73rem', fontFamily: 'var(--font-mono)', overflow: 'auto' }}>
                  {JSON.stringify(previewData.payload, null, 2)}
                </pre>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => {
                    navigator.clipboard.writeText(JSON.stringify(previewData.payload, null, 2));
                    addToast('Preview payload copied');
                  }}
                >
                  <IconCopy size={13} /> Copy JSON
                </button>
                <button type="button" className="btn btn-primary" onClick={() => setPreviewData(null)}>
                  Close
                </button>
              </div>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      <ConfirmActionModal
        open={Boolean(deleteWebhookTarget)}
        tone="danger"
        icon="🔕"
        title="Delete Alert Channel"
        subtitle="Remove real-time security & vault webhook delivery"
        itemTitle={deleteWebhookTarget?.name}
        itemSubtitle={deleteWebhookTarget?.url}
        badge={deleteWebhookTarget ? api.getWebhookChannelMeta(deleteWebhookTarget.channelType).badge : undefined}
        details={
          deleteWebhookTarget
            ? [
                { label: 'Channel Provider', value: api.getWebhookChannelMeta(deleteWebhookTarget.channelType).label },
                { label: 'Subscribed Events', value: `${deleteWebhookTarget.events.length} event filter(s)` },
              ]
            : undefined
        }
        message={
          <>
            Deleting <strong>{deleteWebhookTarget?.name}</strong> immediately stops all outgoing notifications to this endpoint and logs the deletion in Audit Logs.
          </>
        }
        confirmLabel="🗑️ Delete Alert Channel"
        confirmBusyLabel="Deleting…"
        busy={deletingWebhook}
        onCancel={() => setDeleteWebhookTarget(null)}
        onConfirm={executeDeleteWebhook}
      />
    </RoutePermissionGuard>
  );
}
