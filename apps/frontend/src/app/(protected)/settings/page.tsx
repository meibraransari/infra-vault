'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CloseButton from '@/components/CloseButton';
import Modal, { ModalOverlay } from '@/components/Modal';
import FederationWorkspacePanel from '@/components/FederationWorkspacePanel';
import PasswordInput from '@/components/PasswordInput';
import RecoveryCodesModal from '@/components/RecoveryCodesModal';
import RoutePermissionGuard from '@/components/RoutePermissionGuard';
import SessionKickModal, { type SessionKickTarget } from '@/components/SessionKickModal';
import SmoothSelect from '@/components/SmoothSelect';
import UserAvatar from '@/components/UserAvatar';
import { IconCheck, IconRefresh, IconSearch, IconSettings, IconSliders } from '@/components/kv-icons';
import { evaluateUiAccess } from '@/lib/access-control';
import { useAuth } from '@/lib/auth-context';
import { describeAuthMethod } from '@/lib/auth-method';
import { summarizeUserAgent } from '@/lib/format-ua';
import { useToast } from '@/lib/toast-context';
import { EXPORT_MODES } from '@/lib/transfer-file';
import { useLatestRequest } from '@/lib/use-latest-request';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import { useMinPasswordLength } from '@/lib/use-min-password-length';
import * as api from '@/lib/api';
import { useEffect, useEffectEvent, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';

type CardCategoryId =
  | 'all'
  | 'general'
  | 'swagger'
  | 'smtp'
  | 'security'
  | 'oidc'
  | 'ldap'
  | 'federation'
  | 'sessions'
  | 'network'
  | 'guardrails'
  | 'account'
  | 'backup'
  | 'danger';

interface CategoryMeta {
  id: CardCategoryId;
  icon: string;
  title: string;
  subtitle: string;
  superadminOnly?: boolean;
}

const SETTING_CARDS: CategoryMeta[] = [
  { id: 'all', icon: '⚡', title: 'All Settings', subtitle: 'Full Control Plane' },
  { id: 'general', icon: '🧩', title: 'General & Hub', subtitle: 'Base URL, CORS & Logs', superadminOnly: true },
  { id: 'swagger', icon: '📘', title: 'Swagger OpenAPI', subtitle: 'Toggle API Docs Live', superadminOnly: true },
  { id: 'smtp', icon: '✉️', title: 'Email Delivery (SMTP)', subtitle: 'Relay, TLS & OTP Fallback', superadminOnly: true },
  { id: 'security', icon: '🛡️', title: 'Security & Auth', subtitle: 'Login, OTP TTL & Retention', superadminOnly: true },
  { id: 'oidc', icon: '🆔', title: 'OIDC / SSO', subtitle: 'Arcane, Keycloak, Okta & PKCE', superadminOnly: true },
  { id: 'ldap', icon: '🗂️', title: 'LDAP / Active Directory', subtitle: 'LDAPS, StartTLS & Group Sync', superadminOnly: true },
  { id: 'federation', icon: '🧬', title: 'SCIM, Role Mapping & Federation', subtitle: 'Provisioning, Rules & Workload OIDC' },
  { id: 'sessions', icon: '💻', title: 'Session Management', subtitle: 'TTLs, Restart Policy & Active Users' },
  { id: 'network', icon: '🌐', title: 'Network & IP Access', subtitle: 'Global IP & Subnet Allowlist', superadminOnly: true },
  { id: 'guardrails', icon: '🔏', title: 'Vault Guardrails', subtitle: 'Org Metadata & Prod Rules' },
  { id: 'account', icon: '🔐', title: 'Password & Recovery', subtitle: 'Operator Auth & Codes' },
  { id: 'backup', icon: '💾', title: 'Backup & KEK Recovery', subtitle: 'Encrypted .ivbackup & Re-Wrap', superadminOnly: true },
  { id: 'danger', icon: '☢️', title: 'Demo Data & Danger Zone', subtitle: 'Superadmin Only', superadminOnly: true },
];

const SYSTEM_GROUP_HEADERS: Record<
  'general' | 'swagger' | 'smtp' | 'security' | 'oidc' | 'ldap' | 'federation' | 'sessions' | 'network',
  { icon: string; badge?: string; title: string; subtitle: string }
> = {
  general: {
    icon: '🧩',
    title: 'General & Hub Configuration',
    subtitle: 'Public URL, CORS origins, stdout request logging, and runtime logger verbosity.',
  },
  swagger: {
    icon: '📘',
    badge: 'OpenAPI',
    title: 'Swagger OpenAPI Documentation UI',
    subtitle: 'Interactive REST API explorer & schema at /api-docs and /docs (toggle off for production hardening).',
  },
  smtp: {
    icon: '✉️',
    badge: 'Nodemailer',
    title: 'Email Delivery (SMTP & OTP Relay)',
    subtitle: 'Configure outbound SMTP host, TLS credentials, sender address, or container log fallback.',
  },
  security: {
    icon: '🛡️',
    badge: 'Policy',
    title: 'Authentication & Retention Policy',
    subtitle: 'Control password login availability, OTP TTL, browser clipboard clearing, and retention defaults.',
  },
  oidc: {
    icon: '🆔',
    badge: 'OIDC + PKCE',
    title: 'Enterprise OpenID Connect (SSO)',
    subtitle: 'Configure PKCE S256 SSO with Arcane, Authentik, Keycloak, Okta, Entra ID, Google Workspace, or Pocket ID.',
  },
  ldap: {
    icon: '🗂️',
    badge: 'LDAPv3 / AD',
    title: 'LDAP / Active Directory Authentication',
    subtitle: 'Zero-dependency LDAPS / StartTLS directory bind authentication and group synchronization.',
  },
  federation: {
    icon: '🧬',
    badge: 'SCIM & Workloads',
    title: 'Global SCIM 2.0 & Workload Federation Policy',
    subtitle: 'Configure global SCIM deprovision behavior, internal JWKS trust, and workload token lifetime caps.',
  },
  sessions: {
    icon: '💻',
    badge: 'Session Guard',
    title: 'Session Management & Timeout Policy',
    subtitle: 'Configure JWT access token lifetimes, idle auto-logout timers, server-restart invalidation, and concurrency caps.',
  },
  network: {
    icon: '🌐',
    badge: 'Firewall',
    title: 'Global IP Address & Subnet Access Control',
    subtitle: 'Restrict access to the Infra Vault web console & API exclusively to approved IP addresses and CIDR subnets.',
  },
};

const SMTP_PROVIDER_META: Record<
  string,
  {
    label: string;
    host: string;
    port: string;
    secure: string;
    defaultUser?: string;
    hint: string;
  }
> = {
  CUSTOM: {
    label: '🔌 Custom SMTP Relay',
    host: '',
    port: '587',
    secure: 'false',
    hint: 'Connect any internal relay, Postfix/Exim, MailHog, or private SMTP gateway.',
  },
  AWS_SES: {
    label: '☁️ AWS SES (Amazon Simple Email Service)',
    host: 'email-smtp.us-east-1.amazonaws.com',
    port: '587',
    secure: 'false',
    hint: 'Use your AWS SES SMTP endpoint (`email-smtp.<region>.amazonaws.com`) and IAM-generated SES SMTP Username + Password with a verified From domain.',
  },
  SENDGRID: {
    label: '📧 SendGrid (Twilio SMTP)',
    host: 'smtp.sendgrid.net',
    port: '587',
    secure: 'false',
    defaultUser: 'apikey',
    hint: 'Username must be literal `apikey` (auto-filled) and Password must be your SendGrid API Key (`SG.xxx`).',
  },
  MAILGUN: {
    label: '📬 Mailgun SMTP Relay',
    host: 'smtp.mailgun.org',
    port: '587',
    secure: 'false',
    hint: 'Use `smtp.mailgun.org` (US) or `smtp.eu.mailgun.org` (EU) with your Mailgun domain SMTP login + password.',
  },
  POSTMARK: {
    label: '📮 Postmark Transactional SMTP',
    host: 'smtp.postmarkapp.com',
    port: '587',
    secure: 'false',
    hint: 'Enter your Postmark Server API Token as both SMTP Username and SMTP Password (`smtp.postmarkapp.com`).',
  },
  GMAIL: {
    label: '✉️ Gmail / Google Workspace SMTP',
    host: 'smtp.gmail.com',
    port: '587',
    secure: 'false',
    hint: 'Use your Google account email + a 16-character Google App Password (requires 2-Step Verification enabled).',
  },
  MICROSOFT_365: {
    label: '🏢 Microsoft 365 / Exchange Online',
    host: 'smtp.office365.com',
    port: '587',
    secure: 'false',
    hint: 'Use `smtp.office365.com` (STARTTLS port 587) with Authenticated SMTP enabled on the sender mailbox.',
  },
};

const AWS_SES_REGIONS = ['us-east-1', 'us-west-2', 'eu-west-1', 'eu-central-1', 'ap-south-1', 'ap-southeast-1'];

const MASKED_SENTINEL = '__MASKED__';

export default function SettingsPage() {
  const minPasswordLength = useMinPasswordLength();
  const router = useRouter();
  const {
    accessToken,
    user,
    activeOrganization,
    projects,
    refreshOrganizations,
    applySession,
    updateTokens,
    logout,
    clearMustChangePassword,
  } = useAuth();
  const { addToast } = useToast();
  const isSuperadmin = Boolean(user?.isPlatformAdmin);
  const uiAccess = useMemo(
    () => evaluateUiAccess({ user, activeOrganization, projects }),
    [user, activeOrganization, projects],
  );
  const isCardAllowed = (id: CardCategoryId) => {
    if (!uiAccess.canAccessSettings) return false;
    switch (id) {
      case 'all':
        return true;
      case 'federation':
        return uiAccess.settingsSections.federation;
      case 'sessions':
        return uiAccess.settingsSections.sessions;
      case 'guardrails':
        return uiAccess.settingsSections.guardrails;
      case 'account':
        return uiAccess.settingsSections.platform || uiAccess.isUnrestrictedOwner;
      default:
        return uiAccess.settingsSections.platform;
    }
  };

  // Active card selection & search filter
  const [selectedCard, setSelectedCard] = useState<CardCategoryId>('all');
  const [searchQuery, setSearchQuery] = useState('');

  // PostgreSQL system_setting items
  const [systemSettings, setSystemSettings] = useState<api.SystemSettingItem[]>([]);
  const [draftValues, setDraftValues] = useState<Record<string, string>>({});
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, string>>({});
  const [loadingSystem, setLoadingSystem] = useState(Boolean(accessToken) && isSuperadmin);
  const [systemRestricted, setSystemRestricted] = useState(!isSuperadmin);
  const [approvingKey, setApprovingKey] = useState<string | null>(null);
  const [savingSystem, setSavingSystem] = useState(false);
  const [currentClientIp, setCurrentClientIp] = useState('');
  const [smtpTestEmail, setSmtpTestEmail] = useState('');
  const [testingSmtpMode, setTestingSmtpMode] = useState<'verify' | 'send' | null>(null);
  const [smtpTestResult, setSmtpTestResult] = useState<{
    ok: boolean;
    provider?: string;
    messageId?: string;
    message: string;
  } | null>(null);
  const [testingOidc, setTestingOidc] = useState(false);
  const [oidcTestResult, setOidcTestResult] = useState<{
    ok: boolean;
    message: string;
    jwksKeyCount?: number;
    issuer?: string;
  } | null>(null);
  const [ldapTestUsername, setLdapTestUsername] = useState('');
  const [testingLdap, setTestingLdap] = useState(false);
  const [ldapTestResult, setLdapTestResult] = useState<{
    ok: boolean;
    message: string;
    sampleUser?: { dn: string; email?: string; groups: string[] } | null;
  } | null>(null);

  // Organization guardrails
  const [guardrails, setGuardrails] = useState<api.SecretGuardrailsSettings>({
    requireOwnerMetadata: true,
    requireRotationDaysMetadata: true,
    requireClassificationMetadata: true,
    enforceProdCreateConfirmation: true,
    enforceProdRotateConfirmation: true,
    enforceProdDeleteTypedConfirmation: true,
  });
  const [savingGuardrails, setSavingGuardrails] = useState(false);

  // Profile password & recovery codes
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [changingPass, setChangingPass] = useState(false);
  const [newRecoveryCodes, setNewRecoveryCodes] = useState<string[] | null>(null);
  const [recoveryConfirmOpen, setRecoveryConfirmOpen] = useState(false);
  const [regeneratingCodes, setRegeneratingCodes] = useState(false);

  // Superadmin Demo Data & Danger Zone (explicit confirmations)
  const [loadingDemo, setLoadingDemo] = useState(false);
  const [demoModalOpen, setDemoModalOpen] = useState(false);
  const [demoConfirmAck, setDemoConfirmAck] = useState(false);
  const [demoConfirmText, setDemoConfirmText] = useState('');
  const [demoSummary, setDemoSummary] = useState<api.DemoLoadSummary | null>(null);
  const [cleanModalStep, setCleanModalStep] = useState<0 | 1 | 2>(0);
  const [cleanConfirmAck, setCleanConfirmAck] = useState(false);
  const [cleanConfirmText, setCleanConfirmText] = useState('');
  const [cleanFactoryReset, setCleanFactoryReset] = useState(false);
  const [cleaningAll, setCleaningAll] = useState(false);

  // Encrypted Backup & Master KEK Re-Wrap (Superadmin OWNER only)
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [exportingBackup, setExportingBackup] = useState(false);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const [restoreConfirmText, setRestoreConfirmText] = useState('');
  const [restoreBundleObj, setRestoreBundleObj] = useState<unknown>(null);
  const [restoreFileName, setRestoreFileName] = useState('');
  const [restoringBackup, setRestoringBackup] = useState(false);
  const [prevKekHex, setPrevKekHex] = useState('');
  const [rewrappingKek, setRewrappingKek] = useState(false);

  // Session Management (Active User Sessions + RBAC Kickout)
  const [sessions, setSessions] = useState<api.OrgActiveSession[]>([]);
  const [sessionScope, setSessionScope] = useState<'organization' | 'self'>('self');
  const [canKickAnySession, setCanKickAnySession] = useState(false);
  const [loadingSessions, setLoadingSessions] = useState(Boolean(accessToken));
  const startSessionsRequest = useLatestRequest();
  const [sessionSearch, setSessionSearch] = useState('');
  const [kickingSessionId, setKickingSessionId] = useState<string | null>(null);
  const [kickConfirmTarget, setKickConfirmTarget] = useState<SessionKickTarget | null>(null);
  const [revokingOtherSessions, setRevokingOtherSessions] = useState(false);
  const [globalKillModalOpen, setGlobalKillModalOpen] = useState(false);
  const [globalKillConfirmText, setGlobalKillConfirmText] = useState('');
  const [globalKillKeepSelf, setGlobalKillKeepSelf] = useState(true);
  const [globalKillingSessions, setGlobalKillingSessions] = useState(false);
  const [runningMaintenance, setRunningMaintenance] = useState(false);

  function handleDiscardSystemSettings() {
    const resetMap: Record<string, string> = {};
    for (const item of systemSettings) {
      resetMap[item.key] = item.value;
    }
    setDraftValues(resetMap);
    addToast('Reverted unsaved system setting changes');
  }

  async function handleExportEncryptedBackup(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !isSuperadmin) return;
    if (backupPassphrase.length < 12) {
      addToast('Backup passphrase must be at least 12 characters', 'error');
      return;
    }
    setExportingBackup(true);
    try {
      const bundle = await api.exportEncryptedBackup(accessToken, backupPassphrase);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `infra-vault-backup-${new Date().toISOString().slice(0, 10)}.ivbackup.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setBackupPassphrase('');
      addToast(`Exported encrypted backup (${bundle.counts.organizations} orgs, ${bundle.counts.secrets} secrets)`);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setExportingBackup(false);
    }
  }

  async function handleRestoreEncryptedBackup(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !isSuperadmin || !restoreBundleObj) return;
    setRestoringBackup(true);
    try {
      const res = await api.restoreEncryptedBackup(accessToken, {
        passphrase: restorePassphrase,
        confirmPhrase: restoreConfirmText.trim(),
        bundle: restoreBundleObj,
      });
      await refreshOrganizations();
      const refreshed = await api.listSystemSettings(accessToken);
      setSystemSettings(refreshed.data || []);
      const map: Record<string, string> = {};
      for (const item of refreshed.data || []) map[item.key] = item.value;
      setDraftValues(map);
      setRestorePassphrase('');
      setRestoreConfirmText('');
      setRestoreBundleObj(null);
      setRestoreFileName('');
      addToast(
        `Restored backup: ${res.summary.restoredOrganizations} orgs, ${res.summary.restoredProjects} projects, ${res.summary.restoredSecrets} secrets`,
      );
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setRestoringBackup(false);
    }
  }

  async function handleRewrapKek(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !isSuperadmin) return;
    setRewrappingKek(true);
    try {
      const res = await api.rewrapMasterKey(accessToken, prevKekHex.trim());
      setPrevKekHex('');
      addToast(
        `KEK re-wrap complete: ${res.summary.rewrappedSecrets} secrets, ${res.summary.rewrappedVersions} versions, ${res.summary.rewrappedSettings} settings, ${res.summary.rewrappedTotpUsers} TOTP records updated (${res.summary.skippedAlreadyValid} already valid)`,
      );
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setRewrappingKek(false);
    }
  }

  function openDemoConfirmModal() {
    setDemoConfirmAck(false);
    setDemoConfirmText('');
    setDemoModalOpen(true);
  }

  async function handleLoadDemoData(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !isSuperadmin || !demoConfirmAck || demoConfirmText.trim() !== 'LOAD DEMO DATA') return;
    setLoadingDemo(true);
    try {
      const res = await api.loadDemoData(accessToken, {
        confirmDemoLoad: true,
        confirmPhrase: demoConfirmText.trim(),
      });
      setDemoSummary(res.summary);
      setDemoModalOpen(false);
      await refreshOrganizations();
      addToast(
        `Loaded demo dataset: ${res.summary.organizationsCreated} orgs, ${res.summary.projectsCreated} projects, ${res.summary.credentialsCreated} credentials`,
      );
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setLoadingDemo(false);
    }
  }

  function openCleanStepOne() {
    setCleanConfirmAck(false);
    setCleanConfirmText('');
    setCleanFactoryReset(false);
    setCleanModalStep(1);
  }

  async function handleExecuteCleanAll(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !isSuperadmin || !cleanConfirmAck || cleanConfirmText.trim() !== 'DELETE ALL DATA') return;
    setCleaningAll(true);
    try {
      const res = await api.cleanAllData(accessToken, {
        confirmStepOne: true,
        confirmPhrase: cleanConfirmText.trim(),
        resetToFactory: cleanFactoryReset,
      });
      setCleanModalStep(0);
      setDemoSummary(null);
      addToast(res.message);

      if (res.summary.resetToFactory || !res.session) {
        await logout();
        router.push('/');
        return;
      }

      await applySession(res.session.accessToken);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCleaningAll(false);
    }
  }

  function fetchSystemSettings(token: string) {
    return api
      .listSystemSettings(token)
      .then(res => {
        setSystemSettings(res.data || []);
        const initialDraft: Record<string, string> = {};
        for (const item of res.data || []) {
          initialDraft[item.key] = item.value;
        }
        setDraftValues(initialDraft);
        setRevealedSecrets({});
      })
      .catch(() => {
        setSystemRestricted(true);
        setSystemSettings([]);
      })
      .finally(() => setLoadingSystem(false));
  }

  function beginLoadingSystem() {
    setLoadingSystem(true);
    setSystemRestricted(false);
  }

  useResetOnChange(accessToken, () => {
    if (accessToken && isSuperadmin) beginLoadingSystem();
  });

  useEffect(() => {
    if (!accessToken) return;
    api.getPublicSystemSettings(accessToken).then(pub => {
      if (pub.clientIp) setCurrentClientIp(pub.clientIp);
    }).catch(() => {});
  }, [accessToken]);

  useEffect(() => {
    if (!accessToken || !isSuperadmin) return;
    void fetchSystemSettings(accessToken);
  }, [accessToken, isSuperadmin]);

  function fetchActiveSessions(token: string, orgId?: string) {
    const isLatest = startSessionsRequest();
    const request = orgId
      ? api.listOrgSessions(token, orgId).then(res => {
          if (!isLatest()) return;
          setSessions(res.sessions || []);
          setSessionScope(res.scope || 'self');
          setCanKickAnySession(Boolean(res.canKickAny));
        })
      : api.getMySessions(token).then(myRes => {
          if (!isLatest()) return;
          setSessionScope('self');
          setCanKickAnySession(false);
          setSessions(
            (myRes.sessions || [])
              .filter(s => s.status === 'ACTIVE')
              .map(s => ({
                id: s.id,
                userId: user?.id || '',
                email: user?.email || '',
                displayName: user?.displayName || null,
                avatarIcon: user?.avatarIcon || null,
                avatarUrl: user?.avatarUrl || null,
                orgRole: (user?.role || 'USER').toUpperCase(),
                activeTenantName: s.activeTenantName,
                ipAddress: s.ipAddress,
                userAgent: s.userAgent,
                authMethod: s.authMethod,
                createdAt: s.createdAt,
                lastActiveAt: s.lastActiveAt,
                expiresAt: s.expiresAt,
                isCurrent: s.isCurrent,
                canKick: false,
                kickBlockedReason: null,
              })),
          );
        });
    return request
      .catch(() => {
        if (isLatest()) setSessions([]);
      })
      .finally(() => {
        if (isLatest()) setLoadingSessions(false);
      });
  }

  async function loadActiveSessions(token: string, orgId?: string) {
    setLoadingSessions(true);
    await fetchActiveSessions(token, orgId);
  }

  useResetOnChange(JSON.stringify([accessToken, activeOrganization?.id]), () => {
    if (accessToken) setLoadingSessions(true);
  });

  // An effect event: it reads the current user, but a new user object must not reload the list.
  const onSessionScopeChange = useEffectEvent(fetchActiveSessions);

  useEffect(() => {
    if (!accessToken || !uiAccess.accessTabs.sessions) return;
    void onSessionScopeChange(accessToken, activeOrganization?.id);
  }, [accessToken, activeOrganization?.id, uiAccess.accessTabs.sessions]);

  async function handleExecuteKickConfirm() {
    if (!accessToken || !activeOrganization?.id || !kickConfirmTarget) return;
    const target = kickConfirmTarget;
    if (target.mode === 'single') {
      setKickingSessionId(target.session.id);
      try {
        await api.kickOrgSession(accessToken, activeOrganization.id, target.session.id);
        addToast(`Kicked out session for ${target.session.email} (${target.session.ipAddress})`);
        setKickConfirmTarget(null);
        await loadActiveSessions(accessToken, activeOrganization.id);
      } catch (err: unknown) {
        addToast((err as Error).message, 'error');
      } finally {
        setKickingSessionId(null);
      }
      return;
    }

    setKickingSessionId(`user:${target.session.userId}`);
    try {
      const res = await api.kickOrgUserAllSessions(accessToken, activeOrganization.id, target.session.userId);
      addToast(`Terminated ${res.revokedCount} active session(s) for ${target.session.email}`);
      setKickConfirmTarget(null);
      await loadActiveSessions(accessToken, activeOrganization.id);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setKickingSessionId(null);
    }
  }

  async function handleRevokeOtherOwnSessions() {
    if (!accessToken) return;
    setRevokingOtherSessions(true);
    try {
      const res = await api.revokeAllSessions(accessToken);
      const nextToken = res.accessToken || accessToken;
      if (res.accessToken) {
        updateTokens(res.accessToken);
      }
      addToast(res.message || 'Signed out all other sessions for your account');
      await loadActiveSessions(nextToken, activeOrganization?.id);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setRevokingOtherSessions(false);
    }
  }

  async function handleExecuteGlobalSessionKill(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !isSuperadmin || globalKillConfirmText.trim() !== 'REVOKE ALL SESSIONS') return;
    setGlobalKillingSessions(true);
    try {
      const res = await api.revokeAllSessionsGlobal(accessToken, {
        confirmPhrase: globalKillConfirmText.trim(),
        keepCurrentSession: globalKillKeepSelf,
      });
      setGlobalKillModalOpen(false);
      setGlobalKillConfirmText('');
      if (res.keepCurrentSession && res.accessToken) {
        updateTokens(res.accessToken);
        addToast(
          `Emergency purge complete: terminated ${res.revokedSessionsCount} session(s) across ${res.affectedUsersCount} operator(s).`,
        );
        await loadActiveSessions(res.accessToken, activeOrganization?.id);
      } else {
        addToast('All global sessions revoked — redirecting to login…');
        await logout();
      }
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setGlobalKillingSessions(false);
    }
  }

  useEffect(() => {
    if (!accessToken || !activeOrganization?.id || !uiAccess.settingsSections.guardrails) return;
    api
      .getOrgSettings(accessToken, activeOrganization.id)
      .then(res => setGuardrails(prev => ({ ...prev, ...(res.settings.secretGuardrails || {}) })))
      .catch(() => {});
  }, [accessToken, activeOrganization?.id, uiAccess.settingsSections.guardrails]);

  const dirtyKeys = useMemo(() => {
    return systemSettings.filter(item => (draftValues[item.key] ?? item.value) !== item.value).map(i => i.key);
  }, [systemSettings, draftValues]);

  const swaggerEnabled = (draftValues['ENABLE_SWAGGER'] ?? 'true') === 'true';

  function updateDraft(key: string, nextValue: string) {
    setDraftValues(prev => ({ ...prev, [key]: nextValue }));
  }

  function handleSelectSmtpProvider(nextProvider: string) {
    const preset = SMTP_PROVIDER_META[nextProvider] || SMTP_PROVIDER_META.CUSTOM;
    setSmtpTestResult(null);
    setDraftValues(prev => {
      const curUser = (prev['SMTP_USER'] ?? '').trim();
      const next: Record<string, string> = {
        ...prev,
        SMTP_PROVIDER: nextProvider,
        ...(nextProvider !== 'CUSTOM'
          ? {
              SMTP_HOST: preset.host,
              SMTP_PORT: preset.port,
              SMTP_SECURE: preset.secure,
            }
          : {}),
      };
      if (nextProvider === 'SENDGRID' && (!curUser || curUser === 'apikey')) {
        next['SMTP_USER'] = 'apikey';
      } else if (nextProvider !== 'SENDGRID' && curUser === 'apikey') {
        next['SMTP_USER'] = '';
      }
      return next;
    });
  }

  async function handleSaveSystemSettings(onlyKeys?: string[]): Promise<boolean> {
    if (!accessToken) return false;
    const keysToSave = onlyKeys ?? dirtyKeys;
    if (keysToSave.length === 0) return true;

    const payload: Record<string, string> = {};
    for (const key of keysToSave) {
      payload[key] = draftValues[key] ?? '';
    }

    setSavingSystem(true);
    try {
      const res = await api.updateSystemSettings(accessToken, payload);
      setSystemSettings(res.data || []);
      const refreshed: Record<string, string> = {};
      for (const item of res.data || []) {
        refreshed[item.key] = item.value;
      }
      setDraftValues(refreshed);
      setRevealedSecrets({});
      addToast(`Applied ${res.updatedKeys.length} system setting(s) live in RAM & system_setting`);
      return true;
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
      return false;
    } finally {
      setSavingSystem(false);
    }
  }

  async function handleApproveException(key: string) {
    if (!accessToken) return;
    setApprovingKey(key);
    try {
      const res = await api.approveSettingException(accessToken, key);
      setSystemSettings(res.data || []);
      addToast(`Approved ${key} for another 90 days`);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setApprovingKey(null);
    }
  }

  async function handleToggleRevealSecret(item: api.SystemSettingItem) {
    if (!accessToken) return;
    if (revealedSecrets[item.key] !== undefined) {
      setRevealedSecrets(prev => {
        const next = { ...prev };
        delete next[item.key];
        return next;
      });
      return;
    }
    try {
      const res = await api.revealSystemSetting(accessToken, item.key);
      setRevealedSecrets(prev => ({ ...prev, [item.key]: res.value }));
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleTestSmtp(mode: 'verify' | 'send') {
    if (!accessToken) return;
    const targetRecipient = mode === 'send' ? (smtpTestEmail.trim() || user?.email || '') : undefined;
    if (mode === 'send' && !targetRecipient) {
      addToast('Enter a recipient email address to send a test email', 'error');
      return;
    }

    setTestingSmtpMode(mode);
    setSmtpTestResult(null);
    try {
      const smtpDirtyKeys = systemSettings
        .filter(s => s.category === 'smtp' && (draftValues[s.key] ?? s.value) !== s.value)
        .map(s => s.key);
      if (smtpDirtyKeys.length > 0) {
        const savedOk = await handleSaveSystemSettings(smtpDirtyKeys);
        if (!savedOk) {
          return;
        }
      }
      const res = await api.testSystemSmtp(accessToken, targetRecipient);
      setSmtpTestResult(res);
      addToast(res.message, res.ok ? 'success' : 'error');
    } catch (err: unknown) {
      const msg = (err as Error).message;
      setSmtpTestResult({ ok: false, message: msg });
      addToast(msg, 'error');
    } finally {
      setTestingSmtpMode(null);
    }
  }

  async function handleSaveGuardrails() {
    if (!accessToken || !activeOrganization?.id) return;
    setSavingGuardrails(true);
    try {
      await api.updateOrgSettings(accessToken, activeOrganization.id, {
        secretGuardrails: guardrails,
      });
      addToast('Organization guardrails updated');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingGuardrails(false);
    }
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !currentPassword || newPassword.length < minPasswordLength) return;
    setChangingPass(true);
    try {
      const res = await api.changePassword(accessToken, currentPassword, newPassword);
      if (res.accessToken) {
        updateTokens(res.accessToken);
      }
      clearMustChangePassword();
      setCurrentPassword('');
      setNewPassword('');
      addToast(res.message || 'Password changed successfully');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setChangingPass(false);
    }
  }

  async function handleRegenerateCodes() {
    if (!accessToken) return;
    setRegeneratingCodes(true);
    try {
      const res = await api.regenerateRecoveryCodes(accessToken);
      setRecoveryConfirmOpen(false);
      setNewRecoveryCodes(res.recoveryCodes);
      addToast('New recovery codes generated — save or copy them now');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setRegeneratingCodes(false);
    }
  }

  function countForCard(id: CardCategoryId): number | null {
    if (id === 'all') {
      return systemSettings.length + 6 + 2 + (isSuperadmin ? 5 : 0);
    }
    if (id === 'general' || id === 'swagger' || id === 'smtp' || id === 'security' || id === 'oidc' || id === 'ldap' || id === 'network') {
      return systemSettings.filter(s => s.category === id).length;
    }
    if (id === 'federation') {
      const c = systemSettings.filter(s => s.category === 'federation').length;
      return c > 0 ? c : 3;
    }
    if (id === 'sessions') {
      const policyCount = systemSettings.filter(s => s.category === 'sessions').length;
      return policyCount > 0 ? policyCount : sessions.length;
    }
    if (id === 'guardrails') return 6;
    if (id === 'account') return 2;
    if (id === 'backup') return 3;
    if (id === 'danger') return 2;
    return null;
  }

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const visibleSystemCategories = useMemo(() => {
    const order: Array<'general' | 'swagger' | 'smtp' | 'security' | 'oidc' | 'ldap' | 'federation' | 'sessions' | 'network'> = [
      'general',
      'swagger',
      'smtp',
      'security',
      'oidc',
      'ldap',
      'federation',
      'sessions',
      'network',
    ];
    return order.filter(cat => selectedCard === 'all' || selectedCard === cat);
  }, [selectedCard]);

  const filteredSessions = useMemo(() => {
    const q = sessionSearch.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter(
      s =>
        s.email.toLowerCase().includes(q) ||
        (s.displayName || '').toLowerCase().includes(q) ||
        s.ipAddress.toLowerCase().includes(q) ||
        s.orgRole.toLowerCase().includes(q) ||
        (s.customRoleName || '').toLowerCase().includes(q) ||
        `${s.authMethod} ${describeAuthMethod(s.authMethod)}`.toLowerCase().includes(q) ||
        s.userAgent.toLowerCase().includes(q),
    );
  }, [sessions, sessionSearch]);

  function getFilteredItems(category: string) {
    const items = systemSettings.filter(s => s.category === category);
    if (!normalizedQuery) return items;
    return items.filter(
      s =>
        s.label.toLowerCase().includes(normalizedQuery) ||
        s.key.toLowerCase().includes(normalizedQuery) ||
        (s.description || '').toLowerCase().includes(normalizedQuery),
    );
  }

  const showCard = (id: CardCategoryId) => {
    if (!isCardAllowed(id)) return false;
    if (selectedCard !== 'all' && selectedCard !== id) return false;
    if (!normalizedQuery) return true;
    const meta = SETTING_CARDS.find(c => c.id === id);
    return (
      (meta?.title.toLowerCase().includes(normalizedQuery) ?? false) ||
      (meta?.subtitle.toLowerCase().includes(normalizedQuery) ?? false)
    );
  };

  return (
    <RoutePermissionGuard
      allowed={uiAccess.canAccessSettings}
      pageTitle="Settings, System Engine & Security"
      requiredHint="manage_tenant, manage_identities, manage_roles, invite_users, or Platform Admin"
    >
      <AppPageHeader
        kicker="Database-Backed Runtime Control Plane"
        title="Settings, System Engine & Security"
        icon={<IconSettings size={20} />}
        description="Configure Swagger OpenAPI access, SMTP email delivery, runtime logging, vault guardrails, webhooks, and operator credentials."
      />

      {/* System Settings Engine Banner (matches Zero-Restart Hot Reload design) */}
      <div
        className="card"
        style={{
          marginBottom: 'var(--space-md)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 'var(--space-md)',
          flexWrap: 'wrap',
          background: 'linear-gradient(135deg, rgba(16, 185, 129, 0.08), rgba(15, 23, 42, 0.92))',
          borderColor: 'rgba(16, 185, 129, 0.28)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.85rem', maxWidth: 760 }}>
          <div
            style={{
              width: 38,
              height: 38,
              borderRadius: 'var(--radius-md)',
              background: 'rgba(16, 185, 129, 0.16)',
              border: '1px solid rgba(16, 185, 129, 0.35)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#34d399',
              flexShrink: 0,
            }}
          >
            <IconSliders size={18} />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
              <h2 style={{ fontSize: '1.05rem', margin: 0 }}>System Settings Engine</h2>
              <span
                style={{
                  fontSize: '0.7rem',
                  fontWeight: 600,
                  padding: '0.15rem 0.55rem',
                  borderRadius: 999,
                  background: 'rgba(16, 185, 129, 0.18)',
                  color: '#34d399',
                  border: '1px solid rgba(16, 185, 129, 0.35)',
                }}
              >
                Zero-Restart Hot Reload
              </span>
              <span
                style={{
                  fontSize: '0.7rem',
                  fontFamily: 'var(--font-mono)',
                  color: 'var(--outline)',
                }}
              >
                PostgreSQL: system_setting
              </span>
            </div>
            <p style={{ margin: '0.35rem 0 0', fontSize: '0.82rem', color: 'var(--on-surface-variant)' }}>
              Configure Swagger documentation, SMTP email gateways, security policies, and runtime flags directly in PostgreSQL{' '}
              <code>system_setting</code>. Select a setting card below — saved changes apply <strong>immediately in memory</strong>{' '}
              without restarting containers.
            </p>
          </div>
        </div>

        <button
          type="button"
          className="btn btn-primary"
          disabled={savingSystem || dirtyKeys.length === 0}
          onClick={() => void handleSaveSystemSettings()}
          style={{
            opacity: dirtyKeys.length === 0 ? 0.55 : 1,
            whiteSpace: 'nowrap',
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.4rem',
          }}
        >
          <IconCheck size={15} />
          <span>{savingSystem ? 'Applying…' : dirtyKeys.length > 0 ? `Save & Apply Now (${dirtyKeys.length})` : 'Save & Apply Now'}</span>
        </button>
      </div>

      {/* Card-Wise Selector Grid + Search Box */}
      <div className="card" style={{ marginBottom: 'var(--space-lg)', padding: 'var(--space-md)' }}>
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fill, minmax(175px, 1fr))',
            gap: '0.55rem',
            marginBottom: 'var(--space-sm)',
          }}
        >
          {SETTING_CARDS.filter(c => isCardAllowed(c.id)).map(card => {
            const isSelected = selectedCard === card.id;
            const count = countForCard(card.id);
            return (
              <button
                key={card.id}
                type="button"
                onClick={() => setSelectedCard(card.id)}
                style={{
                  textAlign: 'left',
                  padding: '0.6rem 0.75rem',
                  borderRadius: 'var(--radius-md)',
                  border: isSelected ? '1px solid #10b981' : '1px solid var(--border-subtle)',
                  background: isSelected ? 'rgba(16, 185, 129, 0.14)' : 'var(--surface-container-low)',
                  color: 'var(--on-surface)',
                  cursor: 'pointer',
                  transition: 'all 140ms ease',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.2rem',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '0.45rem' }}>
                  <span style={{ fontSize: '0.84rem', fontWeight: 600 }}>
                    {card.icon} {card.title}
                  </span>
                  {count !== null && (
                    <span
                      style={{
                        fontSize: '0.68rem',
                        fontWeight: 700,
                        padding: '0.08rem 0.45rem',
                        borderRadius: 999,
                        flexShrink: 0,
                        background: isSelected ? '#10b981' : 'var(--surface-container-high)',
                        color: isSelected ? '#052e16' : 'var(--on-surface-variant)',
                      }}
                    >
                      {count}
                    </span>
                  )}
                </div>
                <span style={{ fontSize: '0.7rem', color: 'var(--outline)' }}>{card.subtitle}</span>
              </button>
            );
          })}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
          <div className="search-input-wrap" style={{ flex: '1 1 260px' }}>
            <span className="search-icon">
              <IconSearch size={15} />
            </span>
            <input
              className="form-input"
              placeholder="Search setting name, key, or description (e.g. ENABLE_SWAGGER, SMTP_HOST)…"
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
            />
          </div>
          {(selectedCard !== 'all' || searchQuery) && (
            <button
              type="button"
              className="vault-scope-btn"
              onClick={() => {
                setSelectedCard('all');
                setSearchQuery('');
              }}
            >
              Reset Filter
            </button>
          )}
        </div>
      </div>

      {/* System Setting Cards (stored in system_setting table) */}
      {systemRestricted && (selectedCard === 'all' || ['general', 'swagger', 'smtp', 'security', 'sessions', 'network'].includes(selectedCard)) && (
        <div className="card" style={{ marginBottom: 'var(--space-lg)', borderColor: 'var(--border-strong)' }}>
          <p style={{ margin: 0, fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
            🔒 Global <code>system_setting</code> controls require an organization <strong>OWNER</strong> or <strong>ADMIN</strong> role. You can still manage your operator password, recovery codes, and workspace info below.
          </p>
        </div>
      )}

      {loadingSystem && (
        <div className="card" style={{ marginBottom: 'var(--space-lg)' }}>
          <p style={{ margin: 0, fontSize: '0.84rem', color: 'var(--outline)' }}>Loading settings from PostgreSQL system_setting table…</p>
        </div>
      )}

      {!systemRestricted &&
        !loadingSystem &&
        visibleSystemCategories.map(category => {
          const items = getFilteredItems(category);
          if (items.length === 0) return null;
          const header = SYSTEM_GROUP_HEADERS[category];

          return (
            <div key={category} className="card" style={{ marginBottom: 'var(--space-lg)' }}>
              {/* Card Header */}
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 'var(--space-md)',
                  flexWrap: 'wrap',
                  paddingBottom: 'var(--space-md)',
                  borderBottom: '1px solid var(--border-subtle)',
                  marginBottom: 'var(--space-sm)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                  <div
                    style={{
                      width: 36,
                      height: 36,
                      borderRadius: 'var(--radius-md)',
                      background: 'rgba(45, 212, 191, 0.12)',
                      border: '1px solid rgba(45, 212, 191, 0.28)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontSize: '1rem',
                      flexShrink: 0,
                    }}
                  >
                    {header.icon}
                  </div>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      <h3 style={{ margin: 0, fontSize: '1rem' }}>{header.title}</h3>
                      {header.badge && (
                        <span
                          style={{
                            fontSize: '0.68rem',
                            padding: '0.1rem 0.45rem',
                            borderRadius: 6,
                            background: 'var(--surface-container-high)',
                            color: 'var(--on-surface-variant)',
                            border: '1px solid var(--border-subtle)',
                          }}
                        >
                          {header.badge}
                        </span>
                      )}
                    </div>
                    <p style={{ margin: '0.2rem 0 0', fontSize: '0.78rem', color: 'var(--outline)' }}>{header.subtitle}</p>
                  </div>
                </div>

                {category === 'swagger' && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    {swaggerEnabled ? (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{
                          fontSize: '0.78rem',
                          borderColor: 'rgba(45, 212, 191, 0.35)',
                          color: 'var(--primary)',
                        }}
                        onClick={async () => {
                          if (!accessToken) return;
                          const win = window.open('about:blank', '_blank');
                          if (win) win.opener = null;
                          try {
                            await api.createSwaggerSession(accessToken);
                            const targetUrl = `${api.getApiBase()}/api-docs/`;
                            if (win) {
                              win.location.href = targetUrl;
                            } else {
                              window.open(targetUrl, '_blank', 'noopener,noreferrer');
                            }
                          } catch (err: unknown) {
                            if (win) win.close();
                            addToast((err as Error).message, 'error');
                          }
                        }}
                      >
                        Open /api-docs ↗
                      </button>
                    ) : (
                      <span
                        className="btn btn-ghost"
                        style={{ fontSize: '0.78rem', opacity: 0.45, cursor: 'not-allowed' }}
                        title="Enable Swagger first and Save & Apply Now"
                      >
                        /api-docs Disabled
                      </span>
                    )}
                  </div>
                )}

                {category === 'smtp' && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                    <input
                      className="form-input"
                      style={{ width: 230, padding: '0.35rem 0.65rem', fontSize: '0.78rem' }}
                      type="email"
                      placeholder={user?.email ? `Test email (default: ${user.email})` : 'Recipient test email'}
                      value={smtpTestEmail}
                      onChange={e => setSmtpTestEmail(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: '0.78rem' }}
                      onClick={() => void handleTestSmtp('verify')}
                      disabled={Boolean(testingSmtpMode) || savingSystem}
                    >
                      {testingSmtpMode === 'verify' ? 'Verifying…' : '🔌 Test Connection'}
                    </button>
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{ fontSize: '0.78rem' }}
                      onClick={() => void handleTestSmtp('send')}
                      disabled={Boolean(testingSmtpMode) || savingSystem}
                    >
                      {testingSmtpMode === 'send' ? 'Sending…' : '📧 Send Test Email'}
                    </button>
                  </div>
                )}

                {category === 'security' && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                    {isSuperadmin && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: '0.78rem' }}
                        disabled={runningMaintenance || savingSystem}
                        onClick={async () => {
                          if (!accessToken) return;
                          setRunningMaintenance(true);
                          try {
                            const res = await api.runMaintenanceNow(accessToken);
                            addToast(
                              `Maintenance complete: purged ${res.purgedTrashCount} expired trash secret(s) & pruned ${res.prunedAuditCount} expired audit log(s).`,
                            );
                          } catch (err: unknown) {
                            addToast((err as Error).message, 'error');
                          } finally {
                            setRunningMaintenance(false);
                          }
                        }}
                      >
                        {runningMaintenance ? 'Running Cleanup…' : '🧹 Run Retention Cleanup Now'}
                      </button>
                    )}
                    {(() => {
                      const enforced = (draftValues['REQUIRE_TOTP_2FA'] ?? 'false') === 'true';
                      return (
                        <button
                          type="button"
                          className={`btn ${enforced ? 'btn-primary' : 'btn-ghost'}`}
                          style={{ fontSize: '0.78rem' }}
                          disabled={savingSystem}
                          onClick={async () => {
                            if (!accessToken) return;
                            const nextVal = enforced ? 'false' : 'true';
                            updateDraft('REQUIRE_TOTP_2FA', nextVal);
                            setSavingSystem(true);
                            try {
                              const res = await api.updateSystemSettings(accessToken, { REQUIRE_TOTP_2FA: nextVal });
                              setSystemSettings(res.data || []);
                              const refreshed: Record<string, string> = {};
                              for (const item of res.data || []) refreshed[item.key] = item.value;
                              setDraftValues(refreshed);
                              addToast(
                                nextVal === 'true'
                                  ? '📱 Enforced Authenticator App 2FA (Offline TOTP) for ALL users'
                                  : 'Disabled mandatory Authenticator App 2FA enforcement',
                              );
                            } catch (err: unknown) {
                              addToast((err as Error).message, 'error');
                            } finally {
                              setSavingSystem(false);
                            }
                          }}
                        >
                          {enforced ? '🔒 TOTP 2FA Enforced (All Users)' : '📱 Force TOTP 2FA for All Users'}
                        </button>
                      );
                    })()}
                  </div>
                )}

                {category === 'network' && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                    {currentClientIp && (
                      <span
                        style={{
                          fontFamily: 'var(--font-mono)',
                          fontSize: '0.75rem',
                          padding: '0.28rem 0.6rem',
                          borderRadius: 6,
                          background: 'var(--surface-container-low)',
                          border: '1px solid var(--border-subtle)',
                          color: 'var(--on-surface-variant)',
                        }}
                      >
                        Your IP: <strong style={{ color: 'var(--primary)' }}>{currentClientIp}</strong>
                      </span>
                    )}
                    {currentClientIp && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: '0.76rem', borderColor: 'rgba(45, 212, 191, 0.35)', color: 'var(--primary)' }}
                        onClick={() => {
                          const curRaw = draftValues['GLOBAL_ALLOWED_IPS'] ?? '';
                          const list = curRaw
                            .split(/[\n,;]+/)
                            .map(s => s.trim())
                            .filter(Boolean);
                          if (!list.includes(currentClientIp)) {
                            updateDraft('GLOBAL_ALLOWED_IPS', [...list, currentClientIp].join(', '));
                            addToast(`Added ${currentClientIp} to draft allowlist`);
                          } else {
                            addToast(`${currentClientIp} is already in allowlist`);
                          }
                        }}
                      >
                        + Add My Current IP
                      </button>
                    )}
                  </div>
                )}

                {category === 'oidc' && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: '0.76rem' }}
                      onClick={() => {
                        const base = (draftValues['APP_BASE_URL'] || (typeof window !== 'undefined' ? window.location.origin : 'https://localhost:8443')).replace(/\/+$/, '');
                        const cb = `${base}/api/v1/auth/oidc/callback`;
                        navigator.clipboard?.writeText(cb).catch(() => {});
                        addToast(`Copied Redirect URI: ${cb}`);
                      }}
                    >
                      📋 Copy Redirect URI
                    </button>
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{ fontSize: '0.76rem' }}
                      disabled={testingOidc || !accessToken}
                      onClick={async () => {
                        if (!accessToken) return;
                        setTestingOidc(true);
                        try {
                          const res = await api.testOidcDiscovery(accessToken, {
                            issuerUrl: draftValues['OIDC_ISSUER_URL'] || undefined,
                            allowInternal: (draftValues['OIDC_ALLOW_INTERNAL_ISSUER'] ?? 'false') === 'true',
                          });
                          setOidcTestResult({
                            ok: true,
                            issuer: res.issuer,
                            jwksKeyCount: res.jwksKeyCount,
                            message: `Discovery verified (${res.issuer}) · ${res.jwksKeyCount} JWKS signing key(s)`,
                          });
                          addToast('OIDC Discovery & JWKS verified');
                        } catch (err: unknown) {
                          setOidcTestResult({ ok: false, message: (err as Error).message });
                          addToast((err as Error).message, 'error');
                        } finally {
                          setTestingOidc(false);
                        }
                      }}
                    >
                      {testingOidc ? 'Testing Discovery…' : '🔍 Test OIDC Discovery'}
                    </button>
                  </div>
                )}

                {category === 'ldap' && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                    <input
                      className="form-input"
                      style={{ width: 200, padding: '0.35rem 0.65rem', fontSize: '0.76rem' }}
                      placeholder="Optional lookup username"
                      value={ldapTestUsername}
                      onChange={e => setLdapTestUsername(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{ fontSize: '0.76rem' }}
                      disabled={testingLdap || !accessToken || dirtyKeys.some(key => key.startsWith('LDAP_'))}
                      title={
                        dirtyKeys.some(key => key.startsWith('LDAP_'))
                          ? 'The test uses the saved settings. Save your changes first'
                          : undefined
                      }
                      onClick={async () => {
                        if (!accessToken) return;
                        setTestingLdap(true);
                        try {
                          const res = await api.testLdapConnection(accessToken, ldapTestUsername.trim() || undefined);
                          setLdapTestResult({
                            ok: true,
                            sampleUser: res.sampleUser,
                            message: `Bound to ${res.baseDn} cleanly${res.sampleUser ? ` · Found ${res.sampleUser.dn}` : ''}`,
                          });
                          addToast('LDAP Bind & Search succeeded');
                        } catch (err: unknown) {
                          setLdapTestResult({ ok: false, message: (err as Error).message });
                          addToast((err as Error).message, 'error');
                        } finally {
                          setTestingLdap(false);
                        }
                      }}
                    >
                      {testingLdap ? 'Binding…' : '🔌 Test LDAP Bind & Search'}
                    </button>
                  </div>
                )}
              </div>

              {category === 'oidc' && (
                <div style={{ marginBottom: '0.75rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                  <div
                    style={{
                      padding: '0.65rem 0.85rem',
                      borderRadius: 'var(--radius-md)',
                      background: 'rgba(45, 212, 191, 0.06)',
                      border: '1px solid rgba(45, 212, 191, 0.22)',
                      fontSize: '0.76rem',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '0.5rem',
                      flexWrap: 'wrap',
                    }}
                  >
                    <span>
                      <strong>Redirect URI:</strong>{' '}
                      <code>
                        {(draftValues['APP_BASE_URL'] || (typeof window !== 'undefined' ? window.location.origin : 'https://localhost:8443')).replace(/\/+$/, '')}
                        /api/v1/auth/oidc/callback
                      </code>
                    </span>
                    <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                      {[
                        { label: 'Arcane / Authentik', scopes: 'openid email profile groups', groups: 'groups', issuer: '' },
                        { label: 'Google Workspace', scopes: 'openid email profile', groups: 'groups', issuer: 'https://accounts.google.com' },
                        { label: 'Keycloak', scopes: 'openid email profile roles', groups: 'groups', issuer: '' },
                        { label: 'Okta / Entra', scopes: 'openid email profile groups', groups: 'groups', issuer: '' },
                        { label: 'Pocket ID', scopes: 'openid email profile groups', groups: 'groups', issuer: '' },
                      ].map(p => (
                        <button
                          key={p.label}
                          type="button"
                          className="vault-scope-btn"
                          style={{ padding: '0.15rem 0.45rem', fontSize: '0.7rem' }}
                          onClick={() => {
                            updateDraft('OIDC_PROVIDER_NAME', p.label);
                            updateDraft('OIDC_SCOPES', p.scopes);
                            updateDraft('OIDC_GROUPS_CLAIM', p.groups);
                            if (p.issuer) updateDraft('OIDC_ISSUER_URL', p.issuer);
                            addToast(`Applied ${p.label} preset claims & scopes to draft`);
                          }}
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                  </div>
                  {oidcTestResult && (
                    <div
                      style={{
                        padding: '0.55rem 0.8rem',
                        borderRadius: 8,
                        fontSize: '0.77rem',
                        background: oidcTestResult.ok ? 'rgba(16, 185, 129, 0.1)' : 'rgba(244, 63, 94, 0.1)',
                        border: oidcTestResult.ok ? '1px solid rgba(52, 211, 153, 0.35)' : '1px solid rgba(244, 63, 94, 0.35)',
                        color: oidcTestResult.ok ? '#6ee7b7' : '#fda4af',
                      }}
                    >
                      {oidcTestResult.ok ? '✅' : '❌'} {oidcTestResult.message}
                    </div>
                  )}
                </div>
              )}

              {category === 'ldap' && ldapTestResult && (
                <div
                  style={{
                    marginBottom: '0.75rem',
                    padding: '0.55rem 0.8rem',
                    borderRadius: 8,
                    fontSize: '0.77rem',
                    background: ldapTestResult.ok ? 'rgba(16, 185, 129, 0.1)' : 'rgba(244, 63, 94, 0.1)',
                    border: ldapTestResult.ok ? '1px solid rgba(52, 211, 153, 0.35)' : '1px solid rgba(244, 63, 94, 0.35)',
                    color: ldapTestResult.ok ? '#6ee7b7' : '#fda4af',
                  }}
                >
                  {ldapTestResult.ok ? '✅' : '❌'} {ldapTestResult.message}
                </div>
              )}

              {/* Provider Guidance & Live Test Result inside Email Delivery */}
              {category === 'smtp' && (() => {
                const activeProv = draftValues['SMTP_PROVIDER'] || 'CUSTOM';
                const provInfo = SMTP_PROVIDER_META[activeProv] || SMTP_PROVIDER_META.CUSTOM;
                return (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem', marginBottom: '0.65rem' }}>
                    <div
                      style={{
                        padding: '0.7rem 0.9rem',
                        borderRadius: 'var(--radius-md)',
                        background: 'rgba(45, 212, 191, 0.06)',
                        border: '1px solid rgba(45, 212, 191, 0.24)',
                        fontSize: '0.77rem',
                        lineHeight: 1.5,
                        color: 'var(--on-surface-variant)',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                        <strong style={{ color: 'var(--primary)' }}>
                          Single Active Outbound Transport: {provInfo.label}
                        </strong>
                        <span className="badge badge-primary" style={{ fontSize: '0.66rem' }}>
                          1 Active Provider Mode
                        </span>
                      </div>
                      <div style={{ marginTop: 3 }}>{provInfo.hint}</div>

                      {activeProv === 'AWS_SES' && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap', marginTop: '0.45rem' }}>
                          <span style={{ fontSize: '0.71rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>
                            AWS Region:
                          </span>
                          {AWS_SES_REGIONS.map(region => {
                            const expectedHost = `email-smtp.${region}.amazonaws.com`;
                            const isCurrent = (draftValues['SMTP_HOST'] || '').trim() === expectedHost;
                            return (
                              <button
                                key={region}
                                type="button"
                                className={`vault-scope-btn ${isCurrent ? 'accent' : ''}`}
                                style={{ padding: '0.16rem 0.48rem', fontSize: '0.69rem' }}
                                onClick={() => updateDraft('SMTP_HOST', expectedHost)}
                              >
                                {region}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    {smtpTestResult && (
                      <div
                        style={{
                          padding: '0.6rem 0.85rem',
                          borderRadius: 'var(--radius-md)',
                          background: smtpTestResult.ok ? 'rgba(16, 185, 129, 0.1)' : 'rgba(244, 63, 94, 0.1)',
                          border: smtpTestResult.ok
                            ? '1px solid rgba(52, 211, 153, 0.35)'
                            : '1px solid rgba(244, 63, 94, 0.35)',
                          color: smtpTestResult.ok ? '#6ee7b7' : '#fda4af',
                          fontSize: '0.78rem',
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: '0.5rem',
                          flexWrap: 'wrap',
                        }}
                      >
                        <span>
                          {smtpTestResult.ok ? '✅' : '❌'} {smtpTestResult.message}
                        </span>
                        {smtpTestResult.messageId && (
                          <code style={{ fontSize: '0.7rem', color: 'var(--outline)' }}>
                            id: {smtpTestResult.messageId}
                          </code>
                        )}
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* Setting Rows */}
              <div style={{ display: 'flex', flexDirection: 'column' }}>
                {items.map((item, idx) => {
                  const val = draftValues[item.key] ?? item.value;
                  const isDirty = val !== item.value;
                  const boolVal = val === 'true';
                  const revealedVal = revealedSecrets[item.key];

                  return (
                    <div
                      key={item.key}
                      className="setting-row"
                      style={{ borderBottom: idx === items.length - 1 ? 'none' : '1px solid var(--border-subtle)' }}
                    >
                      {/* Left Label & Metadata */}
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                          <span style={{ fontWeight: 600, fontSize: '0.88rem' }}>{item.label}</span>
                          {item.isSecret && (
                            <span
                              style={{
                                fontSize: '0.66rem',
                                fontWeight: 600,
                                padding: '0.08rem 0.42rem',
                                borderRadius: 999,
                                background: 'rgba(244, 63, 94, 0.14)',
                                color: '#fb7185',
                                border: '1px solid rgba(244, 63, 94, 0.35)',
                              }}
                            >
                              🔒 Secret
                            </span>
                          )}
                          {isDirty && (
                            <span
                              style={{
                                fontSize: '0.66rem',
                                fontWeight: 600,
                                padding: '0.08rem 0.42rem',
                                borderRadius: 999,
                                background: 'rgba(250, 204, 21, 0.14)',
                                color: '#facc15',
                              }}
                            >
                              Unsaved
                            </span>
                          )}
                        </div>
                        <div
                          style={{
                            fontFamily: 'var(--font-mono)',
                            fontSize: '0.7rem',
                            color: 'var(--outline)',
                            marginTop: '0.15rem',
                          }}
                        >
                          {item.key}
                        </div>
                        {item.description && (
                          <div style={{ fontSize: '0.75rem', color: 'var(--on-surface-variant)', marginTop: '0.2rem' }}>
                            {item.description}
                          </div>
                        )}
                        {item.exception && (
                          <div
                            style={{
                              marginTop: '0.45rem',
                              padding: '0.5rem 0.65rem',
                              borderRadius: 'var(--radius-sm)',
                              border: '1px solid rgba(245, 158, 11, 0.35)',
                              background: 'rgba(245, 158, 11, 0.08)',
                              fontSize: '0.74rem',
                              color: '#fde68a',
                            }}
                          >
                            <div>
                              ⚠️ Differs from the security baseline ({item.exception.expected}).{' '}
                              {item.exception.owner && item.exception.approvedAt && item.exception.reviewBy
                                ? `Approved by ${item.exception.owner} on ${new Date(item.exception.approvedAt).toLocaleDateString()}, review by ${new Date(item.exception.reviewBy).toLocaleDateString()}.`
                                : 'Nobody has approved this yet.'}
                            </div>
                            {item.exception.needsReview && (
                              <button
                                type="button"
                                className="vault-scope-btn"
                                style={{ marginTop: '0.4rem' }}
                                disabled={approvingKey === item.key}
                                onClick={() => void handleApproveException(item.key)}
                              >
                                {approvingKey === item.key ? 'Approving…' : 'Approve for 90 days'}
                              </button>
                            )}
                          </div>
                        )}
                      </div>

                      {/* Right Control */}
                      <div>
                        {item.valueType === 'boolean' ? (
                          <div
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              padding: '0.55rem 0.8rem',
                              borderRadius: 'var(--radius-md)',
                              background: 'var(--surface-container-low)',
                              border: '1px solid var(--border-subtle)',
                            }}
                          >
                            <span style={{ fontSize: '0.8rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)' }}>
                              Status:{' '}
                              <strong style={{ color: boolVal ? '#34d399' : 'var(--outline)' }}>
                                {boolVal ? 'ENABLED' : 'DISABLED'}
                              </strong>
                            </span>
                            <button
                              type="button"
                              role="switch"
                              aria-label={item.label}
                              aria-checked={boolVal}
                              onClick={() => updateDraft(item.key, boolVal ? 'false' : 'true')}
                              style={{
                                width: 46,
                                height: 24,
                                borderRadius: 999,
                                border: 'none',
                                cursor: 'pointer',
                                background: boolVal ? '#10b981' : '#334155',
                                position: 'relative',
                                transition: 'background 150ms ease',
                                flexShrink: 0,
                              }}
                            >
                              <span
                                style={{
                                  position: 'absolute',
                                  top: 3,
                                  left: boolVal ? 25 : 3,
                                  width: 18,
                                  height: 18,
                                  borderRadius: '50%',
                                  background: '#ffffff',
                                  transition: 'left 150ms ease',
                                }}
                              />
                            </button>
                          </div>
                        ) : item.valueType === 'select' ? (
                          <SmoothSelect ariaLabel={item.label}
                            value={val}
                            onChange={nextVal =>
                              item.key === 'SMTP_PROVIDER'
                                ? handleSelectSmtpProvider(nextVal)
                                : updateDraft(item.key, nextVal)
                            }
                            options={item.options.map(opt => {
                              const ttlLabels: Record<string, string> = {
                                '15m': '15 Minutes (High Security)',
                                '1h': '1 Hour (Standard)',
                                '4h': '4 Hours (Extended CI/CD)',
                                '12h': '12 Hours (Shift Window)',
                                '24h': '24 Hours (Max)',
                              };
                              const label =
                                item.key === 'SMTP_PROVIDER' && SMTP_PROVIDER_META[opt]
                                  ? SMTP_PROVIDER_META[opt].label
                                  : item.key === 'MAX_PASSPORT_TOKEN_TTL' && ttlLabels[opt]
                                    ? ttlLabels[opt]
                                    : item.key === 'CREDENTIAL_EXPORT_MODE'
                                      ? EXPORT_MODES[opt as api.ExportMode]
                                      : opt;
                              return { value: opt, label };
                            })}
                          />
                        ) : item.isSecret ? (
                          <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                            <input
                              aria-label={item.label}
                              className="form-input"
                              style={{ flex: 1, fontFamily: 'var(--font-mono)' }}
                              type={revealedVal !== undefined || (val !== MASKED_SENTINEL && val !== '') ? 'text' : 'password'}
                              placeholder={item.hasValue ? 'Stored encrypted (type to replace)' : 'Not configured'}
                              value={
                                revealedVal !== undefined && val === MASKED_SENTINEL
                                  ? revealedVal
                                  : val === MASKED_SENTINEL
                                    ? '••••••••'
                                    : val
                              }
                              onChange={e => updateDraft(item.key, e.target.value)}
                            />
                            {item.hasValue && (
                              <button
                                type="button"
                                className="btn btn-ghost"
                                title={revealedVal !== undefined ? 'Hide' : 'Reveal encrypted value'}
                                onClick={() => void handleToggleRevealSecret(item)}
                              >
                                {revealedVal !== undefined ? '🙈' : '👁'}
                              </button>
                            )}
                          </div>
                        ) : (
                          <div>
                            <input
                              aria-label={item.label}
                              className="form-input"
                              style={{ fontFamily: item.valueType === 'number' ? 'var(--font-mono)' : undefined }}
                              type={item.valueType === 'number' ? 'number' : 'text'}
                              min={item.valueType === 'number' ? 0 : undefined}
                              value={val}
                              onChange={e => updateDraft(item.key, e.target.value)}
                            />
                            {item.key === 'MAINTENANCE_BANNER_TEXT' && val.trim().length > 0 && (
                              <div
                                style={{
                                  marginTop: 6,
                                  padding: '0.4rem 0.65rem',
                                  borderRadius: 'var(--radius-sm)',
                                  background: 'rgba(56, 189, 248, 0.14)',
                                  border: '1px solid rgba(56, 189, 248, 0.35)',
                                  fontSize: '0.74rem',
                                  color: '#e0f2fe',
                                }}
                              >
                                📣 <strong>Banner Preview:</strong> {val.trim()}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}

      {/* Organization Role Mapping, SCIM 2.0 Tokens & Federated Workload Credentials */}
      {showCard('federation') && (
        <div style={{ marginBottom: 'var(--space-lg)' }}>
          <FederationWorkspacePanel compact />
        </div>
      )}

      {/* Dedicated User Session Management Card (Visible to All Operators in Settings -> Session Management) */}
      {showCard('sessions') && uiAccess.accessTabs.sessions && (
        <div className="card" style={{ marginBottom: 'var(--space-lg)' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 'var(--space-md)',
              flexWrap: 'wrap',
              paddingBottom: 'var(--space-md)',
              borderBottom: '1px solid var(--border-subtle)',
              marginBottom: 'var(--space-md)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <div
                style={{
                  width: 36,
                  height: 36,
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(56, 189, 248, 0.12)',
                  border: '1px solid rgba(56, 189, 248, 0.28)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: '1rem',
                  flexShrink: 0,
                }}
              >
                🖥️
              </div>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                  <h3 style={{ margin: 0, fontSize: '1rem' }}>
                    Live Active Sessions {activeOrganization ? `— ${activeOrganization.name}` : ''}
                  </h3>
                  <span className={`badge ${sessionScope === 'organization' ? 'badge-primary' : ''}`}>
                    {sessionScope === 'organization' ? 'Organization Scope' : 'Self Only (Least Privilege)'}
                  </span>
                  <span className="badge">{sessions.length} active</span>
                </div>
                <p style={{ margin: '0.2rem 0 0', fontSize: '0.78rem', color: 'var(--outline)' }}>
                  {sessionScope === 'organization'
                    ? 'Inspect live logged-in users, source IPs, and clients. ADMIN can terminate USER/AUDITOR/ADMIN sessions; only OWNER can terminate OWNER sessions.'
                    : 'Least-privilege view: Showing your own active sessions. Use "Sign Out Other Devices" to invalidate remote logins immediately.'}
                </p>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
              <input
                className="form-input"
                style={{ width: 210, padding: '0.35rem 0.6rem', fontSize: '0.78rem' }}
                placeholder="Filter email, IP, client..."
                value={sessionSearch}
                onChange={e => setSessionSearch(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-ghost"
                style={{ fontSize: '0.76rem' }}
                disabled={loadingSessions || !accessToken}
                onClick={() => accessToken && void loadActiveSessions(accessToken, activeOrganization?.id)}
              >
                <IconRefresh size={13} /> {loadingSessions ? 'Loading…' : 'Refresh'}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                style={{
                  fontSize: '0.76rem',
                  borderColor: 'rgba(244, 63, 94, 0.35)',
                  color: '#fda4af',
                }}
                disabled={revokingOtherSessions}
                onClick={() => void handleRevokeOtherOwnSessions()}
              >
                {revokingOtherSessions ? 'Signing Out…' : '🚪 Sign Out Other Devices'}
              </button>
              {isSuperadmin && (
                <button
                  type="button"
                  className="btn"
                  style={{
                    fontSize: '0.76rem',
                    padding: '0.35rem 0.65rem',
                    background: 'rgba(225, 29, 72, 0.16)',
                    border: '1px solid rgba(244, 63, 94, 0.5)',
                    color: '#fda4af',
                  }}
                  onClick={() => {
                    setGlobalKillConfirmText('');
                    setGlobalKillKeepSelf(true);
                    setGlobalKillModalOpen(true);
                  }}
                >
                  🚨 Emergency Purge All Globally
                </button>
              )}
              <Link href="/profile" className="btn btn-ghost" style={{ fontSize: '0.76rem', textDecoration: 'none' }}>
                👤 My History
              </Link>
              <Link href="/access" className="btn btn-ghost" style={{ fontSize: '0.76rem', textDecoration: 'none' }}>
                🛡️ Full Access View
              </Link>
            </div>
          </div>

          {loadingSessions ? (
            <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--outline)' }}>Loading live user sessions…</p>
          ) : filteredSessions.length === 0 ? (
            <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--outline)' }}>
              No matching active sessions found.
            </p>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid var(--border-subtle)', textAlign: 'left', color: 'var(--outline)', fontSize: '0.72rem', textTransform: 'uppercase' }}>
                    <th style={{ padding: '0.55rem 0.6rem' }}>Operator &amp; Role</th>
                    <th style={{ padding: '0.55rem 0.6rem' }}>IP Address</th>
                    <th style={{ padding: '0.55rem 0.6rem' }}>Device / Client</th>
                    <th style={{ padding: '0.55rem 0.6rem' }}>Auth Method</th>
                    <th style={{ padding: '0.55rem 0.6rem' }}>Last Active</th>
                    <th style={{ padding: '0.55rem 0.6rem', textAlign: 'right' }}>Session Control</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredSessions.map(s => (
                    <tr key={s.id} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                      <td style={{ padding: '0.6rem' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
                          <UserAvatar
                            name={s.displayName}
                            email={s.email}
                            avatarIcon={s.avatarIcon}
                            avatarUrl={s.avatarUrl}
                            size={28}
                          />
                          <div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                              <span style={{ fontWeight: 600 }}>{s.displayName || s.email}</span>
                              <span
                                className={`badge ${
                                  s.orgRole === 'OWNER'
                                    ? 'badge-warning'
                                    : s.orgRole === 'ADMIN'
                                      ? 'badge-primary'
                                      : ''
                                }`}
                                style={{ fontSize: '0.64rem' }}
                              >
                                {s.customRoleName ? `🎭 ${s.customRoleName}` : s.orgRole}
                              </span>
                              {s.isCurrent && (
                                <span className="badge badge-primary" style={{ fontSize: '0.64rem' }}>
                                  Current Device
                                </span>
                              )}
                            </div>
                            <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--outline)' }}>
                              {s.email}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td style={{ padding: '0.6rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)' }}>
                        🌐 {s.ipAddress}
                      </td>
                      <td style={{ padding: '0.6rem' }}>
                        <div>💻 {summarizeUserAgent(s.userAgent)}</div>
                        {s.activeTenantName && (
                          <div style={{ fontSize: '0.7rem', color: 'var(--outline)' }}>🏢 {s.activeTenantName}</div>
                        )}
                      </td>
                      <td style={{ padding: '0.6rem', fontSize: '0.74rem' }} title={s.authMethod}>
                        {describeAuthMethod(s.authMethod)}
                      </td>
                      <td style={{ padding: '0.6rem', fontFamily: 'var(--font-mono)', fontSize: '0.73rem', color: 'var(--on-surface-variant)' }}>
                        {new Date(s.lastActiveAt).toLocaleString()}
                      </td>
                      <td style={{ padding: '0.6rem', textAlign: 'right' }}>
                        <div style={{ display: 'inline-flex', gap: '0.35rem', alignItems: 'center' }}>
                          {s.isCurrent ? (
                            <span style={{ fontSize: '0.72rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>
                              This Device
                            </span>
                          ) : s.canKick ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-ghost"
                                style={{
                                  padding: '0.28rem 0.55rem',
                                  fontSize: '0.73rem',
                                  borderColor: 'rgba(244, 63, 94, 0.38)',
                                  color: '#fda4af',
                                }}
                                disabled={kickingSessionId === s.id}
                                onClick={() => setKickConfirmTarget({ mode: 'single', session: s })}
                              >
                                👢 Kick Out
                              </button>
                              {canKickAnySession && (
                                <button
                                  type="button"
                                  className="btn btn-ghost"
                                  style={{ padding: '0.28rem 0.5rem', fontSize: '0.73rem' }}
                                  title={`Terminate all sessions for ${s.email}`}
                                  disabled={kickingSessionId === `user:${s.userId}`}
                                  onClick={() =>
                                    setKickConfirmTarget({
                                      mode: 'all',
                                      session: s,
                                      activeCountForUser: sessions.filter(item => item.userId === s.userId).length,
                                    })
                                  }
                                >
                                  🧹 All
                                </button>
                              )}
                            </>
                          ) : (
                            <span
                              title={s.kickBlockedReason || 'Restricted by RBAC hierarchy'}
                              style={{ fontSize: '0.72rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}
                            >
                              🔒 Protected
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Domain Cards: Operator Password & Recovery, Org Guardrails, Webhooks */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(340px, 100%), 1fr))', gap: 'var(--space-lg)' }}>
        {showCard('account') && (
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0, fontSize: '1rem' }}>🔐 Operator Password &amp; Recovery</h3>
              <Link href="/profile" className="vault-scope-btn accent" style={{ textDecoration: 'none', fontSize: '0.75rem' }}>
                👤 Edit Avatar &amp; Profile →
              </Link>
            </div>
            <form onSubmit={handleChangePassword} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label htmlFor="password-current-password" className="form-label">Current Password</label>
                <PasswordInput id="password-current-password" value={currentPassword} onChange={e => setCurrentPassword(e.target.value)} required />
              </div>
              <div>
                <label htmlFor="password-new-password" className="form-label">New Password (min {minPasswordLength} chars)</label>
                <PasswordInput id="password-new-password" minLength={minPasswordLength} value={newPassword} onChange={e => setNewPassword(e.target.value)} required />
              </div>
              <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginTop: 4 }}>
                <button type="submit" className="btn btn-primary" disabled={changingPass}>
                  {changingPass ? 'Updating…' : 'Update Password'}
                </button>
                <button type="button" className="btn btn-ghost" onClick={() => setRecoveryConfirmOpen(true)}>
                  🔄 Regenerate Recovery Codes
                </button>
              </div>
            </form>
          </div>
        )}

        {showCard('guardrails') && (
          <div className="card">
            <h3 style={{ marginBottom: 'var(--space-md)', fontSize: '1rem' }}>🔏 Organization Secret Guardrails Policy</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
              {[
                { key: 'requireOwnerMetadata', label: 'Require owner metadata on credentials' },
                { key: 'requireRotationDaysMetadata', label: 'Require rotation interval metadata' },
                { key: 'requireClassificationMetadata', label: 'Require classification tag' },
                { key: 'enforceProdCreateConfirmation', label: 'Require confirmation for prod writes' },
                { key: 'enforceProdRotateConfirmation', label: 'Require confirmation for prod rotations' },
                { key: 'enforceProdDeleteTypedConfirmation', label: 'Require typed confirmation for prod deletes' },
              ].map(item => (
                <label key={item.key} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.84rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={!!guardrails[item.key as keyof api.SecretGuardrailsSettings]}
                    onChange={e =>
                      setGuardrails(prev => ({
                        ...prev,
                        [item.key]: e.target.checked,
                      }))
                    }
                  />
                  {item.label}
                </label>
              ))}
            </div>
            <div style={{ marginTop: 'var(--space-lg)' }}>
              <button type="button" className="btn btn-primary" onClick={handleSaveGuardrails} disabled={savingGuardrails}>
                {savingGuardrails ? 'Saving…' : 'Save Organization Policy'}
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Superadmin Only: Encrypted Control-Plane Backup, Restore & Master KEK Re-Wrap */}
      {isSuperadmin && showCard('backup') && (
        <div
          className="card"
          style={{
            marginTop: 'var(--space-lg)',
            borderColor: 'rgba(56, 220, 201, 0.35)',
            background: 'linear-gradient(135deg, rgba(56, 220, 201, 0.05), rgba(15, 22, 34, 0.94))',
          }}
        >
          <div className="section-header">
            <div className="section-header-title">
              <span className="section-icon">💾</span>
              <div>
                <h3 style={{ margin: 0, fontSize: '1rem' }}>Encrypted Disaster-Recovery Backup &amp; Master KEK Migration</h3>
                <div style={{ fontSize: '0.75rem', color: 'var(--on-surface-variant)', marginTop: 2 }}>
                  Export portable AES-256-GCM <code>.ivbackup.json</code> snapshots, restore onto clean stacks, or re-wrap legacy records after rotating <code>ENCRYPTION_MASTER_KEY</code>.
                </div>
              </div>
            </div>
            <span className="badge badge-primary">Superadmin Only</span>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 'var(--space-md)' }}>
            {/* Export Encrypted Backup */}
            <form onSubmit={handleExportEncryptedBackup} className="surface-item" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '0.75rem' }}>
              <div>
                <div style={{ fontWeight: 700, fontSize: '0.92rem', color: 'var(--primary)' }}>📤 Export Encrypted Snapshot</div>
                <p style={{ fontSize: '0.77rem', color: 'var(--on-surface-variant)', margin: '0.35rem 0 0.6rem', lineHeight: 1.45 }}>
                  Packages Organizations, Projects, Envs, Folders, Secrets &amp; Versions, RBAC roles, and Settings encrypted under a scrypt-derived AES-256-GCM passphrase.
                </p>
                <label htmlFor="backup-passphrase" className="form-label">Backup Passphrase (min 12 chars) *</label>
                <PasswordInput id="backup-passphrase"
                  placeholder="Strong disaster-recovery passphrase"
                  value={backupPassphrase}
                  onChange={e => setBackupPassphrase(e.target.value)}
                  required
                />
              </div>
              <button type="submit" className="btn btn-primary" disabled={exportingBackup || backupPassphrase.length < 12}>
                {exportingBackup ? 'Encrypting Snapshot…' : '💾 Export .ivbackup.json'}
              </button>
            </form>

            {/* Restore Encrypted Backup */}
            <form onSubmit={handleRestoreEncryptedBackup} className="surface-item" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '0.75rem' }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                <div style={{ fontWeight: 700, fontSize: '0.92rem', color: '#38bdf8' }}>📥 Restore Encrypted Snapshot</div>
                <p style={{ fontSize: '0.77rem', color: 'var(--on-surface-variant)', margin: '0.1rem 0', lineHeight: 1.4 }}>
                  Decrypts in RAM and restores missing orgs, vaults, versions, roles, and settings onto the live Master KEK.
                </p>
                <label htmlFor="backup-select-ivbackup-json-file" className="form-label">Select .ivbackup.json File *</label>
                <input id="backup-select-ivbackup-json-file"
                  type="file"
                  accept=".json,.ivbackup,.ivbackup.json"
                  className="form-input"
                  style={{ fontSize: '0.75rem', padding: '0.35rem' }}
                  onChange={e => {
                    const f = e.target.files?.[0];
                    if (!f) return;
                    setRestoreFileName(f.name);
                    void f.text().then(txt => {
                      try {
                        setRestoreBundleObj(JSON.parse(txt));
                      } catch {
                        addToast('Invalid JSON backup file', 'error');
                      }
                    });
                  }}
                />
                {restoreFileName && (
                  <div style={{ fontSize: '0.7rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)' }}>
                    Loaded: {restoreFileName}
                  </div>
                )}
                <PasswordInput aria-label="Backup passphrase"
                  placeholder="Backup passphrase"
                  value={restorePassphrase}
                  onChange={e => setRestorePassphrase(e.target.value)}
                  required
                />
                <input
                  className="form-input"
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                  placeholder='Type "RESTORE BACKUP" to confirm'
                  value={restoreConfirmText}
                  onChange={e => setRestoreConfirmText(e.target.value)}
                  required
                />
              </div>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={restoringBackup || !restoreBundleObj || restorePassphrase.length < 12 || restoreConfirmText.trim() !== 'RESTORE BACKUP'}
              >
                {restoringBackup ? 'Restoring Snapshot…' : '📥 Restore Snapshot'}
              </button>
            </form>

            {/* Master KEK Re-Wrap Utility */}
            <form onSubmit={handleRewrapKek} className="surface-item" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '0.75rem' }}>
              <div>
                <div style={{ fontWeight: 700, fontSize: '0.92rem', color: '#fbbf24' }}>🔑 Master KEK Rotation Re-Wrap</div>
                <p style={{ fontSize: '0.77rem', color: 'var(--on-surface-variant)', margin: '0.35rem 0 0.6rem', lineHeight: 1.45 }}>
                  To change <code>ENCRYPTION_MASTER_KEY</code>, use <code>rotate-key</code> on the server (see <code>docs/settings-operations.md</code>): until records are converted, authenticator sign-in fails. To convert remaining records, paste the previous 64-hex KEK here to migrate DEKs, secret versions, TOTP keys, and encrypted settings onto the live key.
                </p>
                <label htmlFor="kek-previous-64-hex-master-kek" className="form-label">Previous 64-Hex Master KEK *</label>
                <PasswordInput id="kek-previous-64-hex-master-kek"
                  placeholder="64 hex characters (previous ENCRYPTION_MASTER_KEY)"
                  value={prevKekHex}
                  onChange={e => setPrevKekHex(e.target.value)}
                  required
                />
              </div>
              <button type="submit" className="btn btn-ghost" style={{ borderColor: 'rgba(245, 158, 11, 0.45)', color: '#fde68a' }} disabled={rewrappingKek || prevKekHex.trim().length !== 64}>
                {rewrappingKek ? 'Re-Wrapping DEKs…' : '🔑 Migrate Records to Live KEK'}
              </button>
            </form>
          </div>
        </div>
      )}

      {/* Superadmin Only: Load Dummy Demo Data & Danger Zone (Clean All Data) */}
      {isSuperadmin && showCard('danger') && (
        <div
          className="card"
          style={{
            marginTop: 'var(--space-lg)',
            borderColor: 'rgba(244, 63, 94, 0.38)',
            background: 'linear-gradient(135deg, rgba(244, 63, 94, 0.06), rgba(15, 22, 34, 0.94))',
          }}
        >
          <div className="section-header" style={{ borderBottomColor: 'rgba(244, 63, 94, 0.25)' }}>
            <div className="section-header-title">
              <span
                className="section-icon"
                style={{
                  background: 'rgba(244, 63, 94, 0.14)',
                  borderColor: 'rgba(244, 63, 94, 0.35)',
                  color: '#fda4af',
                }}
              >
                ☢️
              </span>
              <div>
                <h3 style={{ margin: 0, fontSize: '1rem', color: '#ffe4e6' }}>
                  Demo Data &amp; Danger Zone
                </h3>
                <div style={{ fontSize: '0.75rem', color: 'var(--on-surface-variant)', marginTop: 2 }}>
                  Restricted strictly to <strong>Superadmin (platform administrator)</strong>. Populate full showcase data for demos or permanently wipe all vault data.
                </div>
              </div>
            </div>
            <span className="badge badge-error">Superadmin Only</span>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(300px, 100%), 1fr))',
              gap: 'var(--space-md)',
            }}
          >
            {/* Load Demo Data Box */}
            <div
              className="surface-item"
              style={{
                borderColor: 'rgba(45, 212, 191, 0.32)',
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                gap: '0.85rem',
              }}
            >
              <div>
                <div style={{ fontWeight: 700, fontSize: '0.94rem', color: '#5eead4' }}>
                  🎭 Load Dummy Demo Data
                </div>
                <p style={{ fontSize: '0.79rem', color: 'var(--on-surface-variant)', marginTop: '0.4rem', lineHeight: 1.5 }}>
                  Seeds a complete enterprise demo dataset across <strong>5 Organizations</strong> (<strong>Acme FinTech Cloud</strong>, <strong>Nimbus SaaS Platform</strong>, <strong>Vertex AI &amp; MLOps</strong>, <strong>Aether Logistics &amp; IoT</strong>, <strong>Helios Healthcare Vault</strong>), <strong>15 Projects</strong>, custom environments, nested server folders, and <strong>210+ encrypted credentials/keys</strong> (AWS, GCP, Azure, PostgreSQL, Redis, Grafana, Kubernetes, Ed25519 SSH, TLS, <code>.env</code>, with v1/v2 history), micro-shares, JIT requests, Machine Passports, custom roles, and Alert channels.
                </p>
              </div>
              <div>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={loadingDemo || cleaningAll}
                  onClick={openDemoConfirmModal}
                >
                  {loadingDemo ? 'Seeding Demo Environment…' : '🎭 Load Demo Data…'}
                </button>
              </div>
            </div>

            {/* Clean All Data (Danger Zone) Box */}
            <div
              className="surface-item"
              style={{
                borderColor: 'rgba(244, 63, 94, 0.45)',
                background: 'rgba(127, 29, 29, 0.14)',
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                gap: '0.85rem',
              }}
            >
              <div>
                <div style={{ fontWeight: 700, fontSize: '0.94rem', color: '#fda4af' }}>
                  🧹 Clean All Data (Danger Zone)
                </div>
                <p style={{ fontSize: '0.79rem', color: 'var(--on-surface-variant)', marginTop: '0.4rem', lineHeight: 1.5 }}>
                  Permanently deletes all organizations, projects, environments, folders, credentials, version history, shares, external links, JIT requests, Machine Passports, Alert webhooks, custom roles, demo/member accounts, and audit logs. Requires <strong>2-step confirmation</strong> before execution.
                </p>
              </div>
              <div>
                <button
                  type="button"
                  className="btn"
                  disabled={cleaningAll || loadingDemo}
                  onClick={openCleanStepOne}
                  style={{
                    background: 'linear-gradient(135deg, #be123c, #e11d48)',
                    color: '#fff',
                    border: '1px solid rgba(251, 113, 133, 0.5)',
                  }}
                >
                  ☢️ Clean All Data…
                </button>
              </div>
            </div>
          </div>

          {demoSummary && (
            <div
              style={{
                marginTop: 'var(--space-md)',
                padding: '0.75rem 0.95rem',
                borderRadius: 'var(--radius-md)',
                background: 'rgba(45, 212, 191, 0.08)',
                border: '1px solid rgba(45, 212, 191, 0.35)',
                fontSize: '0.78rem',
              }}
            >
              <strong style={{ color: 'var(--primary)' }}>✅ Demo Dataset Loaded Successfully:</strong>{' '}
              <span style={{ fontFamily: 'var(--font-mono)' }}>
                {demoSummary.organizationsCreated} orgs · {demoSummary.projectsCreated} projects ·{' '}
                {demoSummary.foldersCreated} folders · {demoSummary.credentialsCreated} encrypted credentials ·{' '}
                {demoSummary.demoUsersCreated} demo users · {demoSummary.sharesCreated} shares ·{' '}
                {demoSummary.passportsCreated} passports · {demoSummary.jitRequestsCreated} JIT requests ·{' '}
                {demoSummary.webhooksCreated} alert channels
              </span>
            </div>
          )}
        </div>
      )}

      {/* Confirmation Modal for Load Dummy Demo Data */}
      {demoModalOpen && (
        <ModalOverlay onClose={() => !loadingDemo && setDemoModalOpen(false)}>
          <Modal style={{ maxWidth: 520, borderColor: 'rgba(245, 158, 11, 0.45)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 8 }}>
              <h3 style={{ margin: 0, color: '#fbbf24' }}>⚠️ Confirm: Inject Dummy Demo Data?</h3>
              <CloseButton onClick={() => !loadingDemo && setDemoModalOpen(false)} />
            </div>

            <form onSubmit={handleLoadDemoData} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
              <div
                style={{
                  padding: '0.75rem 0.9rem',
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(245, 158, 11, 0.1)',
                  border: '1px solid rgba(245, 158, 11, 0.35)',
                  fontSize: '0.8rem',
                  color: '#fde68a',
                  lineHeight: 1.5,
                }}
              >
                <strong>Production Safety Check:</strong> This will create <strong>5 sample Organizations</strong>,{' '}
                <strong>15 sample Projects</strong>, <strong>210+ dummy credentials</strong>, sample demo user accounts, shares, and alert channels in this database. Avoid running this on an active production instance.
              </div>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.82rem', cursor: 'pointer', color: 'var(--on-surface)' }}>
                <input
                  type="checkbox"
                  checked={demoConfirmAck}
                  onChange={e => setDemoConfirmAck(e.target.checked)}
                />
                I confirm this is a non-production or sandbox workspace and want to inject demo data.
              </label>

              <div>
                <label htmlFor="demo-confirmation" className="form-label" style={{ color: '#fbbf24' }}>
                  Type <code>LOAD DEMO DATA</code> to confirm *
                </label>
                <input id="demo-confirmation"
                  className="form-input"
                  style={{ fontFamily: 'var(--font-mono)', borderColor: 'rgba(245, 158, 11, 0.45)' }}
                  placeholder="LOAD DEMO DATA"
                  value={demoConfirmText}
                  onChange={e => setDemoConfirmText(e.target.value)}
                  autoFocus
                  required
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', paddingTop: 'var(--space-sm)', borderTop: '1px solid var(--border-subtle)' }}>
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={loadingDemo}
                  onClick={() => setDemoModalOpen(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={loadingDemo || !demoConfirmAck || demoConfirmText.trim() !== 'LOAD DEMO DATA'}
                  style={{
                    opacity: loadingDemo || !demoConfirmAck || demoConfirmText.trim() !== 'LOAD DEMO DATA' ? 0.45 : 1,
                  }}
                >
                  {loadingDemo ? 'Seeding Demo Data…' : '🎭 Confirm & Inject Demo Data'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {/* 2-Step Confirmation Modal for Clean All Data */}
      {cleanModalStep > 0 && (
        <ModalOverlay onClose={() => !cleaningAll && setCleanModalStep(0)}>
          <Modal style={{ maxWidth: 540, borderColor: 'rgba(244, 63, 94, 0.5)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 8 }}>
              <h3 style={{ margin: 0, color: '#fda4af' }}>
                {cleanModalStep === 1
                  ? '⚠️ Confirmation 1 of 2: Clean All Data?'
                  : '☢️ Confirmation 2 of 2: Final Irreversible Wipe'}
              </h3>
              <CloseButton onClick={() => !cleaningAll && setCleanModalStep(0)} />
            </div>

            {cleanModalStep === 1 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
                <p style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)', lineHeight: 1.55, margin: 0 }}>
                  You are about to permanently erase <strong>every organization, project, environment, folder, encrypted credential, version snapshot, share link, Machine Passport, Alert channel, custom role, member account, and audit log</strong> across Infra Vault.
                </p>
                <div
                  style={{
                    padding: '0.75rem 0.9rem',
                    borderRadius: 'var(--radius-md)',
                    background: 'rgba(244, 63, 94, 0.1)',
                    border: '1px solid rgba(244, 63, 94, 0.3)',
                    fontSize: '0.78rem',
                    color: '#fecdd3',
                  }}
                >
                  This action cannot be rolled back. Are you sure you want to proceed to the final confirmation step?
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                  <button type="button" className="btn btn-ghost" onClick={() => setCleanModalStep(0)}>
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="btn"
                    style={{ background: '#dc2626', color: '#fff' }}
                    onClick={() => setCleanModalStep(2)}
                  >
                    Yes, Proceed to Confirmation 2 →
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleExecuteCleanAll} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.82rem', cursor: 'pointer', color: '#fecdd3' }}>
                  <input
                    type="checkbox"
                    checked={cleanConfirmAck}
                    onChange={e => setCleanConfirmAck(e.target.checked)}
                  />
                  I understand this permanently deletes all stored data and cannot be undone.
                </label>

                <div>
                  <label htmlFor="wipe-confirmation" className="form-label" style={{ color: '#fda4af' }}>
                    Type <code>DELETE ALL DATA</code> to confirm *
                  </label>
                  <input id="wipe-confirmation"
                    className="form-input"
                    style={{ fontFamily: 'var(--font-mono)', borderColor: 'rgba(244, 63, 94, 0.45)' }}
                    placeholder="DELETE ALL DATA"
                    value={cleanConfirmText}
                    onChange={e => setCleanConfirmText(e.target.value)}
                    autoFocus
                    required
                  />
                </div>

                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.78rem', cursor: 'pointer', color: 'var(--on-surface-variant)' }}>
                  <input
                    type="checkbox"
                    checked={cleanFactoryReset}
                    onChange={e => setCleanFactoryReset(e.target.checked)}
                  />
                  Also wipe Superadmin account &amp; System Settings (Full Factory Reset to Setup screen)
                </label>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', paddingTop: 'var(--space-sm)', borderTop: '1px solid var(--border-subtle)' }}>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    disabled={cleaningAll}
                    onClick={() => setCleanModalStep(1)}
                  >
                    ← Back
                  </button>
                  <button
                    type="submit"
                    className="btn"
                    disabled={cleaningAll || !cleanConfirmAck || cleanConfirmText.trim() !== 'DELETE ALL DATA'}
                    style={{
                      background: 'linear-gradient(135deg, #be123c, #e11d48)',
                      color: '#fff',
                      opacity: cleaningAll || !cleanConfirmAck || cleanConfirmText.trim() !== 'DELETE ALL DATA' ? 0.45 : 1,
                    }}
                  >
                    {cleaningAll ? 'Cleaning All Data…' : '☢️ Confirm & Clean All Data'}
                  </button>
                </div>
              </form>
            )}
          </Modal>
        </ModalOverlay>
      )}
      <RecoveryCodesModal
        confirmOpen={recoveryConfirmOpen}
        codes={newRecoveryCodes}
        accountEmail={user?.email}
        busy={regeneratingCodes}
        onCancelConfirm={() => setRecoveryConfirmOpen(false)}
        onConfirmRegenerate={() => void handleRegenerateCodes()}
        onCloseCodes={() => setNewRecoveryCodes(null)}
      />

      <SessionKickModal
        target={kickConfirmTarget}
        busy={Boolean(kickingSessionId)}
        onCancel={() => setKickConfirmTarget(null)}
        onConfirm={() => void handleExecuteKickConfirm()}
      />

      {globalKillModalOpen && (
        <ModalOverlay onClose={() => !globalKillingSessions && setGlobalKillModalOpen(false)}>
          <Modal style={{ maxWidth: 480, borderColor: 'rgba(244, 63, 94, 0.45)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
              <h3 style={{ margin: 0, color: '#fda4af' }}>🚨 Emergency Global Session Purge</h3>
              <CloseButton onClick={() => !globalKillingSessions && setGlobalKillModalOpen(false)} />
            </div>
            <p style={{ fontSize: '0.82rem', color: 'var(--on-surface-variant)', lineHeight: 1.55, marginBottom: 'var(--space-md)' }}>
              Immediately revoke <strong>every active operator session</strong> across all organizations, blacklist active JTIs in Redis, and increment token epochs so all issued browser/API sessions must re-authenticate.
            </p>
            <form onSubmit={handleExecuteGlobalSessionKill} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer', color: '#e2e8f0' }}>
                <input
                  type="checkbox"
                  checked={globalKillKeepSelf}
                  onChange={e => setGlobalKillKeepSelf(e.target.checked)}
                />
                Keep my current browser session active (rotate my token &amp; boot everyone else)
              </label>
              <div>
                <label htmlFor="sessions-confirmation" className="form-label">Type <code>REVOKE ALL SESSIONS</code> to confirm</label>
                <input id="sessions-confirmation"
                  className="form-input"
                  style={{ fontFamily: 'var(--font-mono)' }}
                  placeholder="REVOKE ALL SESSIONS"
                  value={globalKillConfirmText}
                  onChange={e => setGlobalKillConfirmText(e.target.value)}
                  required
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                <button type="button" className="btn btn-ghost" disabled={globalKillingSessions} onClick={() => setGlobalKillModalOpen(false)}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn"
                  disabled={globalKillingSessions || globalKillConfirmText.trim() !== 'REVOKE ALL SESSIONS'}
                  style={{
                    background: 'linear-gradient(135deg, #be123c, #e11d48)',
                    color: '#fff',
                    opacity: globalKillingSessions || globalKillConfirmText.trim() !== 'REVOKE ALL SESSIONS' ? 0.45 : 1,
                  }}
                >
                  {globalKillingSessions ? 'Purging Globally…' : '🚨 Execute Global Purge'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {/* Floating Sticky Unsaved-Changes Bar */}
      {dirtyKeys.length > 0 && !systemRestricted && (
        <div
          style={{
            position: 'sticky',
            bottom: 16,
            zIndex: 40,
            marginTop: 'var(--space-lg)',
            padding: '0.75rem 1.1rem',
            borderRadius: 'var(--radius-lg)',
            background: 'rgba(11, 20, 32, 0.96)',
            border: '1px solid rgba(45, 212, 191, 0.45)',
            boxShadow: '0 16px 40px rgba(0, 0, 0, 0.55)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 'var(--space-md)',
            flexWrap: 'wrap',
            backdropFilter: 'blur(10px)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '0.84rem' }}>
            <span className="badge badge-primary">{dirtyKeys.length} unsaved</span>
            <span style={{ color: '#e2e8f0', fontWeight: 600 }}>
              Pending control-plane setting changes ({dirtyKeys.slice(0, 3).join(', ')}
              {dirtyKeys.length > 3 ? ` +${dirtyKeys.length - 3} more` : ''})
            </span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <button type="button" className="btn btn-ghost" onClick={handleDiscardSystemSettings} disabled={savingSystem}>
              Discard Changes
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleSaveSystemSettings()}
              disabled={savingSystem}
            >
              {savingSystem ? 'Applying…' : `✓ Save & Apply Now (${dirtyKeys.length})`}
            </button>
          </div>
        </div>
      )}
    </RoutePermissionGuard>
  );
}
