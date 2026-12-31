'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CloseButton from '@/components/CloseButton';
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
import * as api from '@/lib/api';
import { useCallback, useEffect, useState } from 'react';

const CHANNEL_OPTIONS = (Object.keys(api.WEBHOOK_CHANNEL_META) as api.WebhookChannelType[]).map(key => ({
  value: key,
  ...api.WEBHOOK_CHANNEL_META[key],
}));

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
  { value: 'CREDENTIAL_EXPORT', label: 'CREDENTIAL_EXPORT', description: 'Credentials taken out of the vault as a file', group: 'Vault Credentials' },
  { value: 'CREDENTIAL_EXPORT_DENIED', label: 'CREDENTIAL_EXPORT_DENIED', description: 'Attempt to export credentials without the right to do so', group: 'Vault Credentials' },
  { value: 'CREDENTIAL_IMPORT', label: 'CREDENTIAL_IMPORT', description: 'Credentials created or updated from a file', group: 'Vault Credentials' },
  { value: 'CREDENTIAL_IMPORT_DENIED', label: 'CREDENTIAL_IMPORT_DENIED', description: 'Attempt to import credentials without the right to do so', group: 'Vault Credentials' },
  { value: 'BULK_MOVE', label: 'BULK_MOVE', description: 'Bulk credentials moved between folders', group: 'Vault Credentials' },
  { value: 'BULK_DELETE', label: 'BULK_DELETE', description: 'Bulk credentials moved to Vault Trash', group: 'Vault Credentials' },

  { value: 'ENV_CREATE', label: 'ENV_CREATE', description: 'Environment created', group: 'Environments & Folders' },
  { value: 'ENV_RENAME', label: 'ENV_RENAME', description: 'Environment slug renamed', group: 'Environments & Folders' },
  { value: 'ENV_UPDATE', label: 'ENV_UPDATE', description: 'Environment metadata or protection updated', group: 'Environments & Folders' },
  { value: 'ENV_DELETE', label: 'ENV_DELETE', description: 'Environment moved to Recycle Bin', group: 'Environments & Folders' },
  { value: 'ENV_RESTORE', label: 'ENV_RESTORE', description: 'Deleted environment restored from Recycle Bin', group: 'Environments & Folders' },
  { value: 'ENV_PURGE', label: 'ENV_PURGE', description: 'Deleted environment permanently purged from Recycle Bin', group: 'Environments & Folders' },
  { value: 'FOLDER_CREATE', label: 'FOLDER_CREATE', description: 'Server folder / subfolder created', group: 'Environments & Folders' },
  { value: 'FOLDER_RENAME', label: 'FOLDER_RENAME', description: 'Folder moved or renamed', group: 'Environments & Folders' },
  { value: 'FOLDER_UPDATE', label: 'FOLDER_UPDATE', description: 'Folder server metadata updated', group: 'Environments & Folders' },
  { value: 'FOLDER_DELETE', label: 'FOLDER_DELETE', description: 'Folder moved to Recycle Bin', group: 'Environments & Folders' },
  { value: 'FOLDER_RESTORE', label: 'FOLDER_RESTORE', description: 'Deleted folder restored from Recycle Bin', group: 'Environments & Folders' },
  { value: 'FOLDER_PURGE', label: 'FOLDER_PURGE', description: 'Deleted folder permanently purged from Recycle Bin', group: 'Environments & Folders' },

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
  { value: 'EXTERNAL_LINK_ACKNOWLEDGED', label: 'EXTERNAL_LINK_ACKNOWLEDGED', description: 'Recipient confirmed copying credential and closed external view', group: 'Sharing & External Drops' },
  { value: 'EXTERNAL_LINK_DISABLED_BLOCKED', label: 'EXTERNAL_LINK_DISABLED_BLOCKED', description: 'External share create/reveal blocked while ALLOW_EXTERNAL_SHARE_LINKS is off', group: 'Sharing & External Drops' },
  { value: 'EXTERNAL_LINK_PIN_FAILED', label: 'EXTERNAL_LINK_PIN_FAILED', description: 'Failed PIN attempt on external burn-after-reading link', group: 'Sharing & External Drops' },
  { value: 'EXTERNAL_LINK_REVOKE', label: 'EXTERNAL_LINK_REVOKE', description: 'External burn-after-reading link revoked', group: 'Sharing & External Drops' },
  { value: 'SECRET_TRASH_AUTO_PURGE', label: 'SECRET_TRASH_AUTO_PURGE', description: 'Scheduled TRASH_RETENTION_DAYS purged expired deleted secrets', group: 'Vault Credentials' },

  { value: 'LOGIN', label: 'LOGIN', description: 'Operator signed in successfully', group: 'Auth, JIT & Passports' },
  { value: 'OTP_SEND', label: 'OTP_SEND', description: 'One-time login verification code requested', group: 'Auth, JIT & Passports' },
  { value: 'SIGNUP_OTP_SEND', label: 'SIGNUP_OTP_SEND', description: 'Initial owner signup verification code requested', group: 'Auth, JIT & Passports' },
  { value: 'LOGOUT', label: 'LOGOUT', description: 'Operator signed out and JWT session revoked', group: 'Auth, JIT & Passports' },
  { value: 'TOTP_ENABLED', label: 'TOTP_ENABLED', description: 'Offline Authenticator 2FA enabled on user account', group: 'Auth, JIT & Passports' },
  { value: 'TOTP_DISABLED', label: 'TOTP_DISABLED', description: 'Offline Authenticator 2FA disabled on user account', group: 'Auth, JIT & Passports' },
  { value: 'SESSIONS_REVOKED_ALL', label: 'SESSIONS_REVOKED_ALL', description: 'User invalidated all active JWT sessions globally', group: 'Auth, JIT & Passports' },
  { value: 'SESSIONS_REVOKED_GLOBAL', label: 'SESSIONS_REVOKED_GLOBAL', description: 'Superadmin executed emergency global session kill-switch', group: 'Auth, JIT & Passports' },
  { value: 'OFFBOARD_SHARES_REVOKED', label: 'OFFBOARD_SHARES_REVOKED', description: 'All org shares revoked for offboarded user', group: 'Sharing & External Drops' },
  { value: 'LOGIN_FAILED', label: 'LOGIN_FAILED', description: 'Failed login or OTP attempt', group: 'Auth, JIT & Passports' },
  { value: 'LOGIN_LOCKED', label: 'LOGIN_LOCKED', description: 'Account temporarily locked after repeated failed attempts', group: 'Auth, JIT & Passports' },
  { value: 'PASSPORT_LOGIN', label: 'PASSPORT_LOGIN', description: 'Machine Passport API login exchanged', group: 'Auth, JIT & Passports' },
  { value: 'PASSPORT_LOGIN_FAILED', label: 'PASSPORT_LOGIN_FAILED', description: 'Failed or invalid Machine Passport authentication attempt', group: 'Auth, JIT & Passports' },
  { value: 'PASSPORT_IP_DENIED', label: 'PASSPORT_IP_DENIED', description: 'Blocked Machine Passport call from unauthorized IP', group: 'Auth, JIT & Passports' },
  { value: 'PASSPORT_IP_ALLOWLIST_REQUIRED', label: 'PASSPORT_IP_ALLOWLIST_REQUIRED', description: 'Passport create/update blocked by REQUIRE_PASSPORT_IP_ALLOWLIST', group: 'Auth, JIT & Passports' },
  { value: 'PASSPORT_TTL_DENIED', label: 'PASSPORT_TTL_DENIED', description: 'Passport login rejected because expiresIn exceeded MAX_PASSPORT_TOKEN_TTL', group: 'Auth, JIT & Passports' },
  { value: 'GLOBAL_IP_DENIED', label: 'GLOBAL_IP_DENIED', description: 'Blocked request from unauthorized IP against Global Allowlist', group: 'Auth, JIT & Passports' },
  { value: 'RBAC_DENIED', label: 'RBAC_DENIED', description: 'Unauthorized RBAC or permission access attempt blocked', group: 'Auth, JIT & Passports' },
  { value: 'VAULT_READ_ONLY_BLOCKED', label: 'VAULT_READ_ONLY_BLOCKED', description: 'Write/share blocked during Incident Read-Only Freeze', group: 'Auth, JIT & Passports' },
  { value: 'JIT_REQUEST_CREATE', label: 'JIT_REQUEST_CREATE', description: 'JIT project elevation requested', group: 'Auth, JIT & Passports' },
  { value: 'JIT_DURATION_EXCEEDED', label: 'JIT_DURATION_EXCEEDED', description: 'JIT request blocked because duration exceeded MAX_JIT_DURATION_HOURS', group: 'Auth, JIT & Passports' },
  { value: 'JIT_APPROVE', label: 'JIT_APPROVE', description: 'JIT project elevation approved', group: 'Auth, JIT & Passports' },
  { value: 'JIT_DENY', label: 'JIT_DENY', description: 'JIT project elevation denied', group: 'Auth, JIT & Passports' },
  { value: 'JIT_EXPIRE', label: 'JIT_EXPIRE', description: 'Temporary JIT project elevation expired automatically', group: 'Auth, JIT & Passports' },

  { value: 'MEMBER_INVITE', label: 'MEMBER_INVITE', description: 'Organization member provisioned/invited', group: 'RBAC, Orgs & Settings' },
  { value: 'MEMBER_ROLE_UPDATE', label: 'MEMBER_ROLE_UPDATE', description: 'Member organization role updated', group: 'RBAC, Orgs & Settings' },
  { value: 'MEMBER_REMOVE', label: 'MEMBER_REMOVE', description: 'Member removed and moved to Recycle Bin', group: 'RBAC, Orgs & Settings' },
  { value: 'MEMBER_RESTORE', label: 'MEMBER_RESTORE', description: 'Removed member restored from Recycle Bin', group: 'RBAC, Orgs & Settings' },
  { value: 'MEMBER_PURGE', label: 'MEMBER_PURGE', description: 'Removed member permanently purged from Recycle Bin', group: 'RBAC, Orgs & Settings' },
  { value: 'RECYCLE_BIN_BULK_RESTORE', label: 'RECYCLE_BIN_BULK_RESTORE', description: 'Batch items restored from Recycle Bin', group: 'Vault Credentials' },
  { value: 'RECYCLE_BIN_BULK_PURGE', label: 'RECYCLE_BIN_BULK_PURGE', description: 'Batch items permanently purged from Recycle Bin', group: 'Vault Credentials' },
  { value: 'RECYCLE_BIN_EMPTY', label: 'RECYCLE_BIN_EMPTY', description: 'Recycle Bin emptied by organization admin', group: 'Vault Credentials' },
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
    values: ['CREATE', 'UPDATE', 'CREDENTIAL_IMPORT', 'ROTATE', 'ACTIVATE_VERSION', 'DELETE', 'ENV_RENAME', 'ENV_DELETE', 'FOLDER_RENAME', 'FOLDER_DELETE', 'PROJECT_UPDATE', 'PROJECT_DELETE'],
  },
  {
    label: 'Auth & IP Security',
    values: ['LOGIN_FAILED', 'PASSPORT_IP_DENIED', 'PASSPORT_LOGIN', 'SYSTEM_SETTINGS_UPDATE'],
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

const DEFAULT_SELECTED_EVENTS = [
  'CREATE',
  'UPDATE',
  'ROTATE',
  'DELETE',
  'LOGIN_FAILED',
  'PASSPORT_IP_DENIED',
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
                {activeChannelMeta.urlHint && (
                  <div style={{ fontSize: '0.73rem', color: 'var(--outline)', marginTop: 5 }}>
                    💡 {activeChannelMeta.urlHint}
                  </div>
                )}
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
                  <SmoothSelect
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
                  <SmoothSelect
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
                <p style={{ fontSize: 12, marginTop: 6, color: 'var(--on-surface-variant)' }}>
                  The secret part is hidden. Leave the address as it is to keep it, or enter the complete new one.
                </p>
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

      {/* Payload Preview Modal */}
      {previewData && (
        <div className="modal-overlay" onClick={() => setPreviewData(null)}>
          <div className="modal" style={{ maxWidth: 640 }} onClick={e => e.stopPropagation()}>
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
          </div>
        </div>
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
