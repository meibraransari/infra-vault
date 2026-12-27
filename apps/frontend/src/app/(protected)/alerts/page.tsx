'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CloseButton from '@/components/CloseButton';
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
import * as api from '@/lib/api';
import { useCallback, useEffect, useState } from 'react';

const CHANNEL_OPTIONS: Array<{
  value: api.WebhookChannelType;
  label: string;
  description: string;
  placeholderUrl: string;
  badge: string;
}> = [
  {
    value: 'SLACK',
    label: '💬 Slack Incoming Webhook',
    description: 'Sends Slack Block Kit alert cards to a Slack channel',
    placeholderUrl: 'https://hooks.slack.com/services/T000/B000/XXXX',
    badge: '💬 Slack',
  },
  {
    value: 'GOOGLE_CHAT',
    label: '🗨️ Google Chat Webhook',
    description: 'Posts formatted alert messages to a Google Chat Space',
    placeholderUrl: 'https://chat.googleapis.com/v1/spaces/.../messages?key=...&token=...',
    badge: '🗨️ Google Chat',
  },
  {
    value: 'CUSTOM',
    label: '🔌 Custom Webhook / SIEM',
    description: 'HMAC-SHA256 signed JSON webhook (Discord, Teams, Datadog, PagerDuty, SIEM)',
    placeholderUrl: 'https://siem.company.com/hooks/infra-vault',
    badge: '🔌 Custom / SIEM',
  },
];

const ALERT_EVENT_OPTIONS: SmoothMultiSelectOption[] = [
  { value: '*', label: '* (All Security & Vault Events)', description: 'Receive every audit event across the organization', group: 'Global Wildcard' },

  { value: 'CREATE', label: 'CREATE', description: 'New credential stored in vault', group: 'Vault Credentials' },
  { value: 'UPDATE', label: 'UPDATE', description: 'Credential edited (creates new version)', group: 'Vault Credentials' },
  { value: 'ROTATE', label: 'ROTATE', description: 'Credential value or DEK rotated', group: 'Vault Credentials' },
  { value: 'ACTIVATE_VERSION', label: 'ACTIVATE_VERSION', description: 'Historical credential version reactivated', group: 'Vault Credentials' },
  { value: 'DELETE', label: 'DELETE', description: 'Credential soft-deleted from vault', group: 'Vault Credentials' },
  { value: 'SECRET_RESTORE', label: 'SECRET_RESTORE', description: 'Soft-deleted credential restored from Vault Trash', group: 'Vault Credentials' },
  { value: 'SECRET_PURGE', label: 'SECRET_PURGE', description: 'Soft-deleted credential permanently purged from Trash', group: 'Vault Credentials' },
  { value: 'ACCESS_VALUE', label: 'ACCESS_VALUE', description: 'Decrypted plaintext credential viewed/fetched', group: 'Vault Credentials' },
  { value: 'RUNTIME_BUNDLE_FETCH', label: 'RUNTIME_BUNDLE_FETCH', description: 'Batch runtime secret bundle injected via iv-run.sh / API', group: 'Vault Credentials' },
  { value: 'BULK_IMPORT', label: 'BULK_IMPORT', description: '.env batch import executed', group: 'Vault Credentials' },
  { value: 'BULK_MOVE', label: 'BULK_MOVE', description: 'Bulk credentials moved between folders', group: 'Vault Credentials' },
  { value: 'BULK_DELETE', label: 'BULK_DELETE', description: 'Bulk credentials moved to Vault Trash', group: 'Vault Credentials' },

  { value: 'ENV_CREATE', label: 'ENV_CREATE', description: 'Environment created', group: 'Environments & Folders' },
  { value: 'ENV_RENAME', label: 'ENV_RENAME', description: 'Environment slug renamed', group: 'Environments & Folders' },
  { value: 'ENV_UPDATE', label: 'ENV_UPDATE', description: 'Environment metadata or protection updated', group: 'Environments & Folders' },
  { value: 'ENV_DELETE', label: 'ENV_DELETE', description: 'Environment deleted', group: 'Environments & Folders' },
  { value: 'FOLDER_CREATE', label: 'FOLDER_CREATE', description: 'Server folder / subfolder created', group: 'Environments & Folders' },
  { value: 'FOLDER_RENAME', label: 'FOLDER_RENAME', description: 'Folder moved or renamed', group: 'Environments & Folders' },
  { value: 'FOLDER_UPDATE', label: 'FOLDER_UPDATE', description: 'Folder server metadata updated', group: 'Environments & Folders' },
  { value: 'FOLDER_DELETE', label: 'FOLDER_DELETE', description: 'Folder deleted', group: 'Environments & Folders' },

  { value: 'SHARE_RECIPIENTS_QUERY', label: 'SHARE_RECIPIENTS_QUERY', description: 'Recipient user directory queried during sharing', group: 'Sharing & External Drops' },
  { value: 'SHARE_CREATE', label: 'SHARE_CREATE', description: 'Micro-level user credential share granted', group: 'Sharing & External Drops' },
  { value: 'SHARE_ACCESS', label: 'SHARE_ACCESS', description: 'Micro-level user credential share decrypted/viewed', group: 'Sharing & External Drops' },
  { value: 'SHARE_UPDATE', label: 'SHARE_UPDATE', description: 'User share permission/expiry/value updated', group: 'Sharing & External Drops' },
  { value: 'SHARE_REVOKE', label: 'SHARE_REVOKE', description: 'User credential share revoked', group: 'Sharing & External Drops' },
  { value: 'FOLDER_SHARE_CREATE', label: 'FOLDER_SHARE_CREATE', description: 'Folder / sub-folder user share granted', group: 'Sharing & External Drops' },
  { value: 'FOLDER_SHARE_ACCESS', label: 'FOLDER_SHARE_ACCESS', description: 'Folder / sub-folder shared credential accessed', group: 'Sharing & External Drops' },
  { value: 'FOLDER_SHARE_UPDATE', label: 'FOLDER_SHARE_UPDATE', description: 'Folder share permission or expiry updated', group: 'Sharing & External Drops' },
  { value: 'FOLDER_SHARE_WRITE', label: 'FOLDER_SHARE_WRITE', description: 'Credential updated via READ & WRITE folder share', group: 'Sharing & External Drops' },
  { value: 'FOLDER_SHARE_REVOKE', label: 'FOLDER_SHARE_REVOKE', description: 'Folder / sub-folder user share revoked', group: 'Sharing & External Drops' },
  { value: 'SCOPE_SHARE_CREATE', label: 'SCOPE_SHARE_CREATE', description: 'Tenant / Project / Environment scope share granted', group: 'Sharing & External Drops' },
  { value: 'SCOPE_SHARE_ACCESS', label: 'SCOPE_SHARE_ACCESS', description: 'Credential accessed via Tenant / Project / Environment share', group: 'Sharing & External Drops' },
  { value: 'SCOPE_SHARE_UPDATE', label: 'SCOPE_SHARE_UPDATE', description: 'Scope share permission or expiry updated', group: 'Sharing & External Drops' },
  { value: 'SCOPE_SHARE_WRITE', label: 'SCOPE_SHARE_WRITE', description: 'Credential updated via READ & WRITE scope share', group: 'Sharing & External Drops' },
  { value: 'SCOPE_SHARE_REVOKE', label: 'SCOPE_SHARE_REVOKE', description: 'Tenant / Project / Environment scope share revoked', group: 'Sharing & External Drops' },
  { value: 'EXTERNAL_LINK_CREATE', label: 'EXTERNAL_LINK_CREATE', description: 'Burn-after-reading external share created', group: 'Sharing & External Drops' },
  { value: 'EXTERNAL_LINK_ACCESS', label: 'EXTERNAL_LINK_ACCESS', description: 'External burn-after-reading link opened', group: 'Sharing & External Drops' },
  { value: 'EXTERNAL_LINK_PIN_FAILED', label: 'EXTERNAL_LINK_PIN_FAILED', description: 'Failed PIN attempt on external burn-after-reading link', group: 'Sharing & External Drops' },
  { value: 'EXTERNAL_LINK_REVOKE', label: 'EXTERNAL_LINK_REVOKE', description: 'External burn-after-reading link revoked', group: 'Sharing & External Drops' },

  { value: 'LOGIN', label: 'LOGIN', description: 'Operator signed in successfully', group: 'Auth, JIT & Passports' },
  { value: 'OTP_SEND', label: 'OTP_SEND', description: 'One-time login verification code requested', group: 'Auth, JIT & Passports' },
  { value: 'SIGNUP_OTP_SEND', label: 'SIGNUP_OTP_SEND', description: 'Initial owner signup verification code requested', group: 'Auth, JIT & Passports' },
  { value: 'LOGOUT', label: 'LOGOUT', description: 'Operator signed out and JWT session revoked', group: 'Auth, JIT & Passports' },
  { value: 'TOTP_ENABLED', label: 'TOTP_ENABLED', description: 'Offline Authenticator 2FA enabled on user account', group: 'Auth, JIT & Passports' },
  { value: 'TOTP_DISABLED', label: 'TOTP_DISABLED', description: 'Offline Authenticator 2FA disabled on user account', group: 'Auth, JIT & Passports' },
  { value: 'SESSIONS_REVOKED_ALL', label: 'SESSIONS_REVOKED_ALL', description: 'User invalidated all active JWT sessions globally', group: 'Auth, JIT & Passports' },
  { value: 'OFFBOARD_SHARES_REVOKED', label: 'OFFBOARD_SHARES_REVOKED', description: 'All org shares revoked for offboarded user', group: 'Sharing & External Drops' },
  { value: 'LOGIN_FAILED', label: 'LOGIN_FAILED', description: 'Failed login or OTP attempt', group: 'Auth, JIT & Passports' },
  { value: 'LOGIN_LOCKED', label: 'LOGIN_LOCKED', description: 'Account temporarily locked after repeated failed attempts', group: 'Auth, JIT & Passports' },
  { value: 'PASSPORT_LOGIN', label: 'PASSPORT_LOGIN', description: 'Machine Passport API login exchanged', group: 'Auth, JIT & Passports' },
  { value: 'PASSPORT_LOGIN_FAILED', label: 'PASSPORT_LOGIN_FAILED', description: 'Failed or invalid Machine Passport authentication attempt', group: 'Auth, JIT & Passports' },
  { value: 'PASSPORT_IP_DENIED', label: 'PASSPORT_IP_DENIED', description: 'Blocked Machine Passport call from unauthorized IP', group: 'Auth, JIT & Passports' },
  { value: 'GLOBAL_IP_DENIED', label: 'GLOBAL_IP_DENIED', description: 'Blocked request from unauthorized IP against Global Allowlist', group: 'Auth, JIT & Passports' },
  { value: 'RBAC_DENIED', label: 'RBAC_DENIED', description: 'Unauthorized RBAC or permission access attempt blocked', group: 'Auth, JIT & Passports' },
  { value: 'VAULT_READ_ONLY_BLOCKED', label: 'VAULT_READ_ONLY_BLOCKED', description: 'Write/share blocked during Incident Read-Only Freeze', group: 'Auth, JIT & Passports' },
  { value: 'JIT_REQUEST_CREATE', label: 'JIT_REQUEST_CREATE', description: 'JIT project elevation requested', group: 'Auth, JIT & Passports' },
  { value: 'JIT_APPROVE', label: 'JIT_APPROVE', description: 'JIT project elevation approved', group: 'Auth, JIT & Passports' },
  { value: 'JIT_DENY', label: 'JIT_DENY', description: 'JIT project elevation denied', group: 'Auth, JIT & Passports' },
  { value: 'JIT_EXPIRE', label: 'JIT_EXPIRE', description: 'Temporary JIT project elevation expired automatically', group: 'Auth, JIT & Passports' },

  { value: 'MEMBER_INVITE', label: 'MEMBER_INVITE', description: 'Organization member provisioned/invited', group: 'RBAC, Orgs & Settings' },
  { value: 'MEMBER_ROLE_UPDATE', label: 'MEMBER_ROLE_UPDATE', description: 'Member organization role updated', group: 'RBAC, Orgs & Settings' },
  { value: 'MEMBER_REMOVE', label: 'MEMBER_REMOVE', description: 'Member removed from organization', group: 'RBAC, Orgs & Settings' },
  { value: 'SECURITY_DIGEST', label: 'SECURITY_DIGEST', description: 'Scheduled or manual rotation & expiring-share digest', group: 'RBAC, Orgs & Settings' },
  { value: 'ROLE_CREATE', label: 'ROLE_CREATE', description: 'Custom RBAC role created', group: 'RBAC, Orgs & Settings' },
  { value: 'ROLE_UPDATE', label: 'ROLE_UPDATE', description: 'Custom RBAC role updated', group: 'RBAC, Orgs & Settings' },
  { value: 'ROLE_DELETE', label: 'ROLE_DELETE', description: 'Custom RBAC role deleted', group: 'RBAC, Orgs & Settings' },
  { value: 'BUILTIN_ROLE_UPDATE', label: 'BUILTIN_ROLE_UPDATE', description: 'Built-in role override updated', group: 'RBAC, Orgs & Settings' },
  { value: 'ORG_UPDATE', label: 'ORG_UPDATE', description: 'Organization profile updated', group: 'RBAC, Orgs & Settings' },
  { value: 'PROJECT_CREATE', label: 'PROJECT_CREATE', description: 'Project created', group: 'RBAC, Orgs & Settings' },
  { value: 'PROJECT_UPDATE', label: 'PROJECT_UPDATE', description: 'Project updated', group: 'RBAC, Orgs & Settings' },
  { value: 'PROJECT_DELETE', label: 'PROJECT_DELETE', description: 'Project deleted', group: 'RBAC, Orgs & Settings' },
  { value: 'SYSTEM_SETTINGS_UPDATE', label: 'SYSTEM_SETTINGS_UPDATE', description: 'Global System Settings updated', group: 'RBAC, Orgs & Settings' },
  { value: 'WEBHOOK_CREATE', label: 'WEBHOOK_CREATE', description: 'Alert webhook created', group: 'RBAC, Orgs & Settings' },
  { value: 'WEBHOOK_UPDATE', label: 'WEBHOOK_UPDATE', description: 'Alert webhook updated', group: 'RBAC, Orgs & Settings' },
  { value: 'WEBHOOK_DELETE', label: 'WEBHOOK_DELETE', description: 'Alert webhook deleted', group: 'RBAC, Orgs & Settings' },
];

const EVENT_QUICK_PRESETS = [
  { label: 'All Events (*)', values: ['*'] },
  {
    label: 'Edit / Update / Delete',
    values: ['CREATE', 'UPDATE', 'ROTATE', 'ACTIVATE_VERSION', 'DELETE', 'ENV_RENAME', 'ENV_DELETE', 'FOLDER_RENAME', 'FOLDER_DELETE', 'PROJECT_UPDATE', 'PROJECT_DELETE'],
  },
  {
    label: 'Auth & IP Security',
    values: ['LOGIN_FAILED', 'PASSPORT_IP_DENIED', 'PASSPORT_LOGIN', 'SYSTEM_SETTINGS_UPDATE'],
  },
  {
    label: 'Sharing & JIT',
    values: ['SHARE_CREATE', 'SHARE_REVOKE', 'FOLDER_SHARE_CREATE', 'EXTERNAL_LINK_CREATE', 'EXTERNAL_LINK_ACCESS', 'JIT_REQUEST_CREATE', 'JIT_APPROVE'],
  },
];

const DEFAULT_SELECTED_EVENTS = [
  'CREATE',
  'UPDATE',
  'ROTATE',
  'DELETE',
  'LOGIN_FAILED',
  'PASSPORT_IP_DENIED',
  'SHARE_CREATE',
  'EXTERNAL_LINK_ACCESS',
];

function inferChannelTypeFromUrl(url: string): api.WebhookChannelType | null {
  const lower = url.trim().toLowerCase();
  if (lower.includes('hooks.slack.com')) return 'SLACK';
  if (lower.includes('chat.googleapis.com')) return 'GOOGLE_CHAT';
  return null;
}

function getChannelBadge(channelType?: string): string {
  if (channelType === 'SLACK') return '💬 Slack';
  if (channelType === 'GOOGLE_CHAT') return '🗨️ Google Chat';
  return '🔌 Custom / SIEM';
}

export default function AlertsPage() {
  const { accessToken, activeOrganization } = useAuth();
  const { addToast } = useToast();

  const [webhooks, setWebhooks] = useState<api.WebhookItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [restricted, setRestricted] = useState(false);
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

  const loadWebhooks = useCallback(async () => {
    if (!accessToken || !activeOrganization?.id) return;
    setLoading(true);
    setRestricted(false);
    try {
      const res = await api.listWebhooks(accessToken, activeOrganization.id);
      setWebhooks(res.data || []);
    } catch {
      setRestricted(true);
      setWebhooks([]);
    } finally {
      setLoading(false);
    }
  }, [accessToken, activeOrganization?.id]);

  useEffect(() => {
    void loadWebhooks();
  }, [loadWebhooks]);

  const activeChannelMeta = CHANNEL_OPTIONS.find(c => c.value === channelType) || CHANNEL_OPTIONS[0];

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
    setEditChannelType(
      hook.channelType === 'SLACK' || hook.channelType === 'GOOGLE_CHAT' ? hook.channelType : 'CUSTOM',
    );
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

  async function handleDelete(hook: api.WebhookItem) {
    if (!accessToken || !activeOrganization?.id) return;
    if (!confirm(`Delete alert channel "${hook.name}"?`)) return;
    try {
      await api.deleteWebhook(accessToken, activeOrganization.id, hook.id);
      addToast(`Deleted alert channel "${hook.name}"`);
      await loadWebhooks();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  return (
    <>
      <AppPageHeader
        kicker="Real-Time Security & Change Notifications"
        title="Alert Channels & Webhooks"
        icon={<IconBell size={20} />}
        description="Send real-time Slack, Google Chat, or HMAC-signed Custom/SIEM webhook alerts whenever credentials, folders, roles, shares, or settings are created, edited, updated, or deleted."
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
                    Slack &amp; Google Chat webhooks automatically format readable notification cards; Custom webhooks include HMAC-SHA256 signatures.
                  </div>
                </div>
              </div>
            </div>

            <form onSubmit={handleCreateChannel} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: 'var(--space-md)', alignItems: 'end' }}>
              <div>
                <label className="form-label">Channel Name *</label>
                <input
                  className="form-input"
                  placeholder="e.g. #secops-prod-alerts"
                  value={name}
                  onChange={e => setName(e.target.value)}
                  required
                />
              </div>

              <div>
                <label className="form-label">Channel Type *</label>
                <SmoothSelect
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
                <label className="form-label">Webhook Endpoint URL *</label>
                <input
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
              </div>

              <div style={{ gridColumn: '1 / -1' }}>
                <label className="form-label">Trigger Events *</label>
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

              <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end' }}>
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
                    onClick={() => {
                      navigator.clipboard.writeText(createdSecret);
                      addToast('Webhook signing secret copied');
                    }}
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
            <div className="section-header" style={{ padding: 'var(--space-md) var(--space-lg)', marginBottom: 0 }}>
              <div className="section-header-title">
                <span className="section-icon">
                  <IconBell size={16} />
                </span>
                <h3 style={{ margin: 0, fontSize: '1rem' }}>
                  Configured Alert Channels ({webhooks.length})
                </h3>
              </div>
              <ViewModeToggle value={alertsViewMode} onChange={setAlertsViewMode} />
            </div>

            {loading ? (
              <div style={{ padding: 'var(--space-xl)', textAlign: 'center', color: 'var(--outline)', fontSize: '0.84rem' }}>
                Loading configured alert channels…
              </div>
            ) : webhooks.length === 0 ? (
              <div style={{ padding: 'var(--space-xl)', textAlign: 'center', color: 'var(--outline)', fontSize: '0.84rem' }}>
                No alert channels configured yet. Add a Slack, Google Chat, or Custom webhook above to receive real-time alerts.
              </div>
            ) : alertsViewMode === 'card' ? (
              <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
                {webhooks.map(hook => (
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
                    {webhooks.map(hook => (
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
        <div className="modal-overlay" onClick={() => setEditTarget(null)}>
          <div className="modal" style={{ maxWidth: 600 }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0 }}>🔔 Edit Alert Channel</h3>
              <CloseButton onClick={() => setEditTarget(null)} />
            </div>

            <form onSubmit={handleSaveEdit} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 'var(--space-sm)' }}>
                <div>
                  <label className="form-label">Channel Name *</label>
                  <input className="form-input" value={editName} onChange={e => setEditName(e.target.value)} required />
                </div>
                <div>
                  <label className="form-label">Channel Type *</label>
                  <SmoothSelect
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
                <label className="form-label">Webhook Endpoint URL *</label>
                <input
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
              </div>

              <div>
                <label className="form-label">Trigger Events *</label>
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
          </div>
        </div>
      )}
    </>
  );
}
