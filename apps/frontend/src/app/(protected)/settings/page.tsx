'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CloseButton from '@/components/CloseButton';
import PasswordInput from '@/components/PasswordInput';
import RecoveryCodesModal from '@/components/RecoveryCodesModal';
import SmoothSelect from '@/components/SmoothSelect';
import { IconCheck, IconSearch, IconSettings, IconSliders } from '@/components/kv-icons';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import * as api from '@/lib/api';
import { useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';

type CardCategoryId =
  | 'all'
  | 'general'
  | 'swagger'
  | 'smtp'
  | 'security'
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
  systemSection?: boolean;
  superadminOnly?: boolean;
}

const SETTING_CARDS: CategoryMeta[] = [
  { id: 'all', icon: '⚡', title: 'All Settings', subtitle: 'Full Control Plane' },
  { id: 'general', icon: '🧩', title: 'General & Hub', subtitle: 'Base URL, CORS & Logs', systemSection: true },
  { id: 'swagger', icon: '📘', title: 'Swagger OpenAPI', subtitle: 'Toggle API Docs Live', systemSection: true },
  { id: 'smtp', icon: '✉️', title: 'Email Delivery (SMTP)', subtitle: 'Relay, TLS & OTP Fallback', systemSection: true },
  { id: 'security', icon: '🛡️', title: 'Security & Auth', subtitle: 'Login, OTP TTL & Retention', systemSection: true },
  { id: 'network', icon: '🌐', title: 'Network & IP Access', subtitle: 'Global IP & Subnet Allowlist', systemSection: true },
  { id: 'guardrails', icon: '🔏', title: 'Vault Guardrails', subtitle: 'Org Metadata & Prod Rules' },
  { id: 'account', icon: '🔐', title: 'Password & Recovery', subtitle: 'Operator Auth & Codes' },
  { id: 'backup', icon: '💾', title: 'Backup & KEK Recovery', subtitle: 'Encrypted .ivbackup & Re-Wrap', superadminOnly: true },
  { id: 'danger', icon: '☢️', title: 'Demo Data & Danger Zone', subtitle: 'Superadmin Only', superadminOnly: true },
];

const SYSTEM_GROUP_HEADERS: Record<
  'general' | 'swagger' | 'smtp' | 'security' | 'network',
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
  network: {
    icon: '🌐',
    badge: 'Firewall',
    title: 'Global IP Address & Subnet Access Control',
    subtitle: 'Restrict access to the Infra Vault web console & API exclusively to approved IP addresses and CIDR subnets.',
  },
};

const MASKED_SENTINEL = '__MASKED__';

export default function SettingsPage() {
  const router = useRouter();
  const {
    accessToken,
    user,
    activeOrganization,
    refreshOrganizations,
    applySession,
    updateTokens,
    logout,
    clearMustChangePassword,
  } = useAuth();
  const { addToast } = useToast();
  const isSuperadmin = user?.role === 'owner';

  // Active card selection & search filter
  const [selectedCard, setSelectedCard] = useState<CardCategoryId>('all');
  const [searchQuery, setSearchQuery] = useState('');

  // PostgreSQL system_setting items
  const [systemSettings, setSystemSettings] = useState<api.SystemSettingItem[]>([]);
  const [draftValues, setDraftValues] = useState<Record<string, string>>({});
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, string>>({});
  const [loadingSystem, setLoadingSystem] = useState(false);
  const [systemRestricted, setSystemRestricted] = useState(false);
  const [savingSystem, setSavingSystem] = useState(false);
  const [currentClientIp, setCurrentClientIp] = useState('');
  const [smtpTestEmail, setSmtpTestEmail] = useState('');
  const [testingSmtp, setTestingSmtp] = useState(false);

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
        logout();
        router.push('/');
        return;
      }

      applySession({
        accessToken: res.session.accessToken,
        refreshToken: res.session.refreshToken,
        user: res.session.user,
        organizations: res.session.organizations,
        activeProjectId: null,
      });
      await loadSystemSettings(res.session.accessToken);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCleaningAll(false);
    }
  }

  async function loadSystemSettings(token: string) {
    setLoadingSystem(true);
    setSystemRestricted(false);
    try {
      const res = await api.listSystemSettings(token);
      setSystemSettings(res.data || []);
      const initialDraft: Record<string, string> = {};
      for (const item of res.data || []) {
        initialDraft[item.key] = item.value;
      }
      setDraftValues(initialDraft);
      setRevealedSecrets({});
    } catch {
      setSystemRestricted(true);
      setSystemSettings([]);
    } finally {
      setLoadingSystem(false);
    }
  }

  useEffect(() => {
    api.getPublicSystemSettings().then(pub => {
      if (pub.clientIp) setCurrentClientIp(pub.clientIp);
    }).catch(() => {});
  }, []);

  useEffect(() => {
    if (!accessToken) return;
    void loadSystemSettings(accessToken);
  }, [accessToken]);

  useEffect(() => {
    if (!accessToken || !activeOrganization?.id) return;
    api
      .getOrgSettings(accessToken, activeOrganization.id)
      .then(res => setGuardrails(prev => ({ ...prev, ...(res.settings.secretGuardrails || {}) })))
      .catch(() => {});
  }, [accessToken, activeOrganization?.id]);

  const dirtyKeys = useMemo(() => {
    return systemSettings.filter(item => (draftValues[item.key] ?? item.value) !== item.value).map(i => i.key);
  }, [systemSettings, draftValues]);

  const swaggerEnabled = (draftValues['ENABLE_SWAGGER'] ?? 'true') === 'true';

  function updateDraft(key: string, nextValue: string) {
    setDraftValues(prev => ({ ...prev, [key]: nextValue }));
  }

  async function handleSaveSystemSettings(onlyKeys?: string[]) {
    if (!accessToken) return;
    const keysToSave = onlyKeys ?? dirtyKeys;
    if (keysToSave.length === 0) return;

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
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingSystem(false);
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

  async function handleTestSmtp() {
    if (!accessToken) return;
    setTestingSmtp(true);
    try {
      if (dirtyKeys.length > 0) {
        await handleSaveSystemSettings();
      }
      const res = await api.testSystemSmtp(accessToken, smtpTestEmail.trim() || undefined);
      addToast(res.message, res.ok ? 'success' : 'error');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setTestingSmtp(false);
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
    if (!accessToken || !currentPassword || newPassword.length < 8) return;
    setChangingPass(true);
    try {
      const res = await api.changePassword(accessToken, currentPassword, newPassword);
      if (res.accessToken) {
        updateTokens(res.accessToken, res.refreshToken || null);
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
    if (id === 'general' || id === 'swagger' || id === 'smtp' || id === 'security' || id === 'network') {
      return systemSettings.filter(s => s.category === id).length;
    }
    if (id === 'guardrails') return 6;
    if (id === 'account') return 2;
    if (id === 'backup') return 3;
    if (id === 'danger') return 2;
    return null;
  }

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const visibleSystemCategories = useMemo(() => {
    const order: Array<'general' | 'swagger' | 'smtp' | 'security' | 'network'> = ['general', 'swagger', 'smtp', 'security', 'network'];
    return order.filter(cat => selectedCard === 'all' || selectedCard === cat);
  }, [selectedCard]);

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
    if (selectedCard !== 'all' && selectedCard !== id) return false;
    if (!normalizedQuery) return true;
    const meta = SETTING_CARDS.find(c => c.id === id);
    return (
      (meta?.title.toLowerCase().includes(normalizedQuery) ?? false) ||
      (meta?.subtitle.toLowerCase().includes(normalizedQuery) ?? false)
    );
  };

  return (
    <>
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
          {SETTING_CARDS.filter(c => !c.superadminOnly || isSuperadmin).map(card => {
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
      {systemRestricted && (selectedCard === 'all' || ['general', 'swagger', 'smtp', 'security', 'network'].includes(selectedCard)) && (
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
                      <a
                        href={`${api.getApiBase()}/api-docs/`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="btn btn-ghost"
                        style={{
                          fontSize: '0.78rem',
                          borderColor: 'rgba(45, 212, 191, 0.35)',
                          color: 'var(--primary)',
                        }}
                      >
                        Open /api-docs ↗
                      </a>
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
                      style={{ width: 200, padding: '0.35rem 0.6rem', fontSize: '0.78rem' }}
                      placeholder="Optional test recipient email"
                      value={smtpTestEmail}
                      onChange={e => setSmtpTestEmail(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: '0.78rem' }}
                      onClick={handleTestSmtp}
                      disabled={testingSmtp}
                    >
                      {testingSmtp ? 'Testing…' : '🧪 Verify SMTP'}
                    </button>
                  </div>
                )}

                {category === 'security' && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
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
              </div>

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
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'minmax(220px, 0.95fr) minmax(260px, 1.45fr)',
                        gap: 'var(--space-md)',
                        alignItems: 'center',
                        padding: '0.85rem 0',
                        borderBottom: idx === items.length - 1 ? 'none' : '1px solid var(--border-subtle)',
                      }}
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
                          <SmoothSelect
                            value={val}
                            onChange={nextVal => updateDraft(item.key, nextVal)}
                            options={item.options.map(opt => ({ value: opt, label: opt }))}
                          />
                        ) : item.isSecret ? (
                          <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                            <input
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
                          <input
                            className="form-input"
                            style={{ fontFamily: item.valueType === 'number' ? 'var(--font-mono)' : undefined }}
                            type={item.valueType === 'number' ? 'number' : 'text'}
                            min={item.valueType === 'number' ? 0 : undefined}
                            value={val}
                            onChange={e => updateDraft(item.key, e.target.value)}
                          />
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}

      {/* Domain Cards: Operator Password & Recovery, Org Guardrails, Webhooks */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 'var(--space-lg)' }}>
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
                <label className="form-label">Current Password</label>
                <PasswordInput value={currentPassword} onChange={e => setCurrentPassword(e.target.value)} required />
              </div>
              <div>
                <label className="form-label">New Password (min 8 chars)</label>
                <PasswordInput minLength={8} value={newPassword} onChange={e => setNewPassword(e.target.value)} required />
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
                <label className="form-label">Backup Passphrase (min 12 chars) *</label>
                <PasswordInput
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
                <label className="form-label">Select .ivbackup.json File *</label>
                <input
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
                <PasswordInput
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
                  After updating <code>ENCRYPTION_MASTER_KEY</code> in <code>.env</code>, paste the previous 64-hex KEK here to seamlessly migrate DEKs, secret versions, TOTP keys, and encrypted settings onto the live key.
                </p>
                <label className="form-label">Previous 64-Hex Master KEK *</label>
                <PasswordInput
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
                  Restricted strictly to <strong>Superadmin (OWNER)</strong>. Populate full showcase data for demos or permanently wipe all vault data.
                </div>
              </div>
            </div>
            <span className="badge badge-error">Superadmin Only</span>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))',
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
        <div className="modal-overlay" onClick={() => !loadingDemo && setDemoModalOpen(false)}>
          <div className="modal" style={{ maxWidth: 520, borderColor: 'rgba(245, 158, 11, 0.45)' }} onClick={e => e.stopPropagation()}>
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
                <label className="form-label" style={{ color: '#fbbf24' }}>
                  Type <code>LOAD DEMO DATA</code> to confirm *
                </label>
                <input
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
          </div>
        </div>
      )}

      {/* 2-Step Confirmation Modal for Clean All Data */}
      {cleanModalStep > 0 && (
        <div className="modal-overlay" onClick={() => !cleaningAll && setCleanModalStep(0)}>
          <div className="modal" style={{ maxWidth: 540, borderColor: 'rgba(244, 63, 94, 0.5)' }} onClick={e => e.stopPropagation()}>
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
                  <label className="form-label" style={{ color: '#fda4af' }}>
                    Type <code>DELETE ALL DATA</code> to confirm *
                  </label>
                  <input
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
          </div>
        </div>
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
    </>
  );
}
