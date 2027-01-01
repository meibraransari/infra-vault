'use client';

import AppPageHeader from '@/components/AppPageHeader';
import { ProfilePageDashboard } from '@/components/dashboards/SecurityOpsDashboards';
import { PageModeTabs, usePageModeTab } from '@/components/PageViewChrome';
import SmoothSelect from '@/components/SmoothSelect';
import UserAvatar from '@/components/UserAvatar';
import PasswordInput from '@/components/PasswordInput';
import RecoveryCodesModal from '@/components/RecoveryCodesModal';
import { IconCheck, IconClock, IconKey, IconRefresh, IconShield } from '@/components/kv-icons';
import { useAuth } from '@/lib/auth-context';
import { describeAuthMethod } from '@/lib/auth-method';
import { summarizeUserAgent } from '@/lib/format-ua';
import { useToast } from '@/lib/toast-context';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import { useMinPasswordLength } from '@/lib/use-min-password-length';
import * as api from '@/lib/api';
import { useEffect, useMemo, useState } from 'react';
import Image from 'next/image';

const AVATAR_EMOJI_PRESETS = ['👨‍💻', '👩‍💻', '🛡️', '🚀', '⚙️', '🔐', '🦊', '🦅', '⚡', '🌟', '🧠', '🛰️'];

const COMMON_TIMEZONES = [
  'UTC',
  'Asia/Kolkata',
  'America/New_York',
  'America/Chicago',
  'America/Denver',
  'America/Los_Angeles',
  'Europe/London',
  'Europe/Berlin',
  'Europe/Paris',
  'Asia/Dubai',
  'Asia/Singapore',
  'Asia/Tokyo',
  'Australia/Sydney',
];

export default function ProfilePage() {
  const minPasswordLength = useMinPasswordLength();
  const {
    accessToken,
    user,
    organizations,
    activeOrganization,
    clearMustChangePassword,
    updateLocalProfile,
    updateTokens,
  } = useAuth();
  const { addToast } = useToast();

  const [profileMeta, setProfileMeta] = useState<api.UserProfile | null>(null);
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [displayName, setDisplayName] = useState('');
  const [jobTitle, setJobTitle] = useState('');
  const [department, setDepartment] = useState('');
  const [phone, setPhone] = useState('');
  const [timezone, setTimezone] = useState('UTC');
  const [bio, setBio] = useState('');
  const [avatarIcon, setAvatarIcon] = useState('');
  const [avatarUrl, setAvatarUrl] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  // Security / Password, TOTP & Recovery
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [changingPass, setChangingPass] = useState(false);
  const [newRecoveryCodes, setNewRecoveryCodes] = useState<string[] | null>(null);
  const [recoveryConfirmOpen, setRecoveryConfirmOpen] = useState(false);
  const [regeneratingCodes, setRegeneratingCodes] = useState(false);
  const [totpSetupData, setTotpSetupData] = useState<{ secret: string; qrDataUrl: string } | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [totpDisablePass, setTotpDisablePass] = useState('');
  const [totpDisableCode, setTotpDisableCode] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);
  const [totpEnforcedByPolicy, setTotpEnforcedByPolicy] = useState(false);
  const [revokingSessions, setRevokingSessions] = useState(false);
  const [mySessions, setMySessions] = useState<api.MyRecentSession[]>([]);
  const [loadingMySessions, setLoadingMySessions] = useState(Boolean(accessToken));

  // Whoever signs in through the organization's directory or identity provider has no password here
  const hasPassword = user?.identityProofs?.includes('password') ?? true;
  const passwordKeeper = user?.identityProofs?.includes('directory')
    ? 'your organization’s directory (LDAP / Active Directory)'
    : 'your organization’s identity provider';

  const detectedTz = useMemo(() => {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    } catch {
      return 'UTC';
    }
  }, []);

  const timezoneOptions = useMemo(() => {
    const set = new Set([detectedTz, timezone || 'UTC', ...COMMON_TIMEZONES]);
    return Array.from(set).filter(Boolean).map(tz => ({
      value: tz,
      label: tz === detectedTz ? `${tz} (Detected Local)` : tz,
    }));
  }, [detectedTz, timezone]);

  function fetchMySessions(token: string) {
    api
      .getMySessions(token, 5)
      .then(res => setMySessions(res.sessions || []))
      .catch(() => setMySessions([]))
      .finally(() => setLoadingMySessions(false));
  }

  function loadMySessions(token: string) {
    setLoadingMySessions(true);
    fetchMySessions(token);
  }

  useEffect(() => {
    api.getPublicSystemSettings()
      .then(pub => setTotpEnforcedByPolicy(Boolean(pub.requireTotp2fa)))
      .catch(() => {});
  }, []);

  useResetOnChange(accessToken, () => {
    if (!accessToken) return;
    setLoading(true);
    setLoadingMySessions(true);
  });

  useEffect(() => {
    if (!accessToken) return;
    let cancelled = false;
    fetchMySessions(accessToken);
    api
      .getUserProfile(accessToken)
      .then(res => {
        if (cancelled) return;
        const p = res.profile;
        setProfileMeta(p);
        setDisplayName(p.displayName || '');
        setJobTitle(p.jobTitle || '');
        setDepartment(p.department || '');
        setPhone(p.phone || '');
        setTimezone(p.timezone || 'UTC');
        setBio(p.bio || '');
        setAvatarIcon(p.avatarIcon || '');
        setAvatarUrl(p.avatarUrl || '');
      })
      .catch(err => {
        if (!cancelled) addToast((err as Error).message, 'error');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [accessToken, addToast]);

  function handleAvatarUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      addToast('Only raster PNG, JPEG, or WebP avatars are permitted (SVG blocked for security)', 'error');
      return;
    }
    if (file.size > 280 * 1024) {
      addToast('Avatar image must be smaller than 280 KB', 'error');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setAvatarUrl(reader.result);
        setAvatarIcon('');
      }
    };
    reader.readAsDataURL(file);
  }

  async function handleSaveProfile(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken) return;
    setSaving(true);
    try {
      const res = await api.updateUserProfile(accessToken, {
        displayName: displayName.trim() || null,
        jobTitle: jobTitle.trim() || null,
        department: department.trim() || null,
        phone: phone.trim() || null,
        timezone: timezone.trim() || 'UTC',
        bio: bio.trim() || null,
        avatarIcon: avatarUrl ? null : (avatarIcon.trim() || null),
        avatarUrl: avatarUrl.trim() || null,
      });
      setProfileMeta(res.profile);
      updateLocalProfile({
        displayName: res.profile.displayName,
        jobTitle: res.profile.jobTitle,
        department: res.profile.department,
        phone: res.profile.phone,
        timezone: res.profile.timezone,
        bio: res.profile.bio,
        avatarIcon: res.profile.avatarIcon,
        avatarUrl: res.profile.avatarUrl,
      });
      addToast('Profile and avatar updated');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSaving(false);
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
        loadMySessions(res.accessToken);
      }
      clearMustChangePassword();
      setCurrentPassword('');
      setNewPassword('');
      addToast(res.message || 'Password updated and previous sessions invalidated');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setChangingPass(false);
    }
  }

  async function handleInitiateTotp() {
    if (!accessToken) return;
    setTotpBusy(true);
    try {
      const data = await api.setupTotp(accessToken);
      setTotpSetupData({ secret: data.secret, qrDataUrl: data.qrDataUrl });
      setTotpVerifyCode('');
      addToast('Scan the QR code with your Authenticator app and enter the 6-digit code');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setTotpBusy(false);
    }
  }

  async function handleCancelTotp() {
    if (!accessToken) return;
    setTotpSetupData(null);
    setTotpVerifyCode('');
    await api.cancelTotpSetup(accessToken).catch(() => {
      // An unfinished setup changes nothing and is replaced by the next one.
    });
  }

  async function handleEnableTotp(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !totpVerifyCode.trim()) return;
    setTotpBusy(true);
    try {
      const res = await api.enableTotp(accessToken, totpVerifyCode.trim());
      setProfileMeta(prev => (prev ? { ...prev, totpEnabled: true } : prev));
      updateLocalProfile({ totpEnabled: true, mustSetupTotp: false });
      setTotpSetupData(null);
      setTotpVerifyCode('');
      addToast(res.message);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setTotpBusy(false);
    }
  }

  async function handleDisableTotp(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || (hasPassword && !totpDisablePass.trim())) return;
    setTotpBusy(true);
    try {
      const res = await api.disableTotp(accessToken, {
        ...(hasPassword ? { password: totpDisablePass } : {}),
        code: totpDisableCode.trim(),
      });
      if (res.accessToken) {
        updateTokens(res.accessToken);
      }
      setProfileMeta(prev => (prev ? { ...prev, totpEnabled: false } : prev));
      updateLocalProfile({ totpEnabled: false });
      setTotpDisablePass('');
      setTotpDisableCode('');
      addToast(res.message);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setTotpBusy(false);
    }
  }

  async function handleRevokeAllSessions() {
    if (!accessToken) return;
    setRevokingSessions(true);
    try {
      const res = await api.revokeAllSessions(accessToken);
      if (res.accessToken) {
        updateTokens(res.accessToken);
        loadMySessions(res.accessToken);
      } else {
        loadMySessions(accessToken);
      }
      addToast(res.message);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setRevokingSessions(false);
    }
  }

  async function handleRegenerateCodes() {
    if (!accessToken) return;
    setRegeneratingCodes(true);
    try {
      const res = await api.regenerateRecoveryCodes(accessToken);
      setRecoveryConfirmOpen(false);
      setNewRecoveryCodes(res.recoveryCodes);
      setProfileMeta(prev => (prev ? { ...prev, recoveryCodesRemaining: res.recoveryCodes.length } : prev));
      addToast('New recovery codes generated — save or copy them now');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setRegeneratingCodes(false);
    }
  }

  return (
    <>
      <AppPageHeader
        kicker="Operator Identity & Account"
        title="My Profile & Avatar"
        icon={<IconShield size={20} />}
        description="Customize your operator avatar, display name, role title, timezone, bio, password, and emergency recovery codes."
      />

      <PageModeTabs
        mode={pageMode}
        onChange={setPageMode}
        observer={pageTabObserver}
        primaryLabel="Profile & Avatar"
        primaryIcon={<IconShield size={15} />}
      />

      {pageMode === 'dashboard' ? (
        <ProfilePageDashboard
          accessToken={accessToken}
          organizations={organizations}
          activeOrganization={activeOrganization}
          profileMeta={profileMeta}
        />
      ) : loading ? (
        <div className="card">
          <p style={{ margin: 0, fontSize: '0.85rem', color: 'var(--outline)' }}>Loading your operator profile…</p>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          {/* Row 1: Side-by-Side Avatar/Summary + Operator Profile Details */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(360px, 100%), 1fr))', gap: 'var(--space-lg)', alignItems: 'stretch' }}>
            {/* Left: Avatar & Identity Summary */}
            <div className="card">
              <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', marginBottom: 'var(--space-md)' }}>
                <UserAvatar
                  name={displayName || user?.displayName}
                  email={user?.email}
                  avatarIcon={avatarIcon}
                  avatarUrl={avatarUrl}
                  size={76}
                />
                <div style={{ minWidth: 0 }}>
                  <h3 style={{ margin: 0, fontSize: '1.15rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {displayName.trim() || user?.email?.split('@')[0] || 'Operator'}
                  </h3>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem', color: 'var(--outline)', marginTop: 2 }}>
                    {user?.email}
                  </div>
                  <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap', marginTop: '0.45rem' }}>
                    <span className="badge badge-primary">
                      {user?.customRoleName || user?.role?.toUpperCase() || 'USER'}
                    </span>
                    {jobTitle.trim() && (
                      <span className="badge">{jobTitle.trim()}</span>
                    )}
                    {department.trim() && (
                      <span className="badge">{department.trim()}</span>
                    )}
                  </div>
                </div>
              </div>

              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                  gap: '0.55rem',
                  padding: '0.75rem',
                  borderRadius: 'var(--radius-md)',
                  background: 'var(--surface-container-low)',
                  border: '1px solid var(--border-subtle)',
                  fontSize: '0.76rem',
                  marginBottom: 'var(--space-md)',
                }}
              >
                <div>
                  <div style={{ color: 'var(--outline)' }}>Active Org</div>
                  <div style={{ fontWeight: 600 }}>{activeOrganization?.name || '—'}</div>
                </div>
                <div>
                  <div style={{ color: 'var(--outline)' }}>Recovery Codes Left</div>
                  <div style={{ fontWeight: 600, fontFamily: 'var(--font-mono)' }}>
                    {profileMeta?.recoveryCodesRemaining ?? 0} codes
                  </div>
                </div>
                <div>
                  <div style={{ color: 'var(--outline)' }}>Timezone</div>
                  <div style={{ fontWeight: 600, fontFamily: 'var(--font-mono)' }}>{timezone || 'UTC'}</div>
                </div>
                <div>
                  <div style={{ color: 'var(--outline)' }}>Member Since</div>
                  <div style={{ fontWeight: 600 }}>
                    {profileMeta?.createdAt ? new Date(profileMeta.createdAt).toLocaleDateString() : '—'}
                  </div>
                </div>
              </div>

              {/* Avatar Customization Controls */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                <div>
                  <div className="form-label" id="profile-emoji">Quick Emoji Avatar (or Initials)</div>
                  <div role="group" aria-labelledby="profile-emoji" style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      aria-pressed={!avatarUrl && !avatarIcon}
                      className="btn btn-ghost"
                      style={{
                        padding: '0.28rem 0.6rem',
                        fontSize: '0.75rem',
                        borderColor: !avatarUrl && !avatarIcon ? 'var(--primary)' : 'var(--border-subtle)',
                      }}
                      onClick={() => {
                        setAvatarIcon('');
                        setAvatarUrl('');
                      }}
                    >
                      Initials
                    </button>
                    {AVATAR_EMOJI_PRESETS.map(ic => (
                      <button
                        key={ic}
                        type="button"
                        aria-pressed={!avatarUrl && avatarIcon === ic}
                        className="btn btn-ghost"
                        onClick={() => {
                          setAvatarIcon(ic);
                          setAvatarUrl('');
                        }}
                        style={{
                          padding: '0.26rem 0.52rem',
                          fontSize: '1.05rem',
                          borderColor: !avatarUrl && avatarIcon === ic ? 'var(--primary)' : 'var(--border-subtle)',
                        }}
                      >
                        {ic}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <label htmlFor="profile-image" className="form-label">Upload Custom Avatar Image (PNG, JPG, WebP · max 280 KB, air-gapped raster only)</label>
                  <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap', marginBottom: '0.45rem' }}>
                    <input id="profile-image"
                      type="file"
                      accept="image/png,image/jpeg,image/webp"
                      onChange={handleAvatarUpload}
                      style={{ fontSize: '0.78rem' }}
                    />
                    {avatarUrl && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: '0.72rem', color: '#fda4af' }}
                        onClick={() => setAvatarUrl('')}
                      >
                        Remove Photo
                      </button>
                    )}
                  </div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
                    {avatarUrl
                      ? '✓ Uploaded air-gapped custom raster avatar ready (click Save Profile & Avatar to persist).'
                      : 'External http(s) URLs & SVG uploads are disabled to enforce offline XSS & privacy isolation.'}
                  </div>
                </div>
              </div>
            </div>

            {/* Right: Profile Details Form */}
            <div className="card">
              <div className="section-header">
                <div className="section-header-title">
                  <span className="section-icon">
                    <IconClock size={16} />
                  </span>
                  <h3 style={{ margin: 0, fontSize: '1rem' }}>Operator Profile Details</h3>
                </div>
                {profileMeta?.updatedAt && (
                  <span style={{ fontSize: '0.72rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>
                    Updated {new Date(profileMeta.updatedAt).toLocaleDateString()}
                  </span>
                )}
              </div>

              <form onSubmit={handleSaveProfile} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 'var(--space-sm)' }}>
                  <div>
                    <label htmlFor="profile-display-name" className="form-label">Display Name</label>
                    <input id="profile-display-name"
                      className="form-input"
                      placeholder="e.g. Ibrar Ansari"
                      value={displayName}
                      onChange={e => setDisplayName(e.target.value)}
                    />
                  </div>
                  <div>
                    <label htmlFor="profile-job-title-role" className="form-label">Job Title / Role</label>
                    <input id="profile-job-title-role"
                      className="form-input"
                      placeholder="e.g. Principal DevOps Engineer"
                      value={jobTitle}
                      onChange={e => setJobTitle(e.target.value)}
                    />
                  </div>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 'var(--space-sm)' }}>
                  <div>
                    <label htmlFor="profile-department-team" className="form-label">Department / Team</label>
                    <input id="profile-department-team"
                      className="form-input"
                      placeholder="e.g. Platform Security"
                      value={department}
                      onChange={e => setDepartment(e.target.value)}
                    />
                  </div>
                  <div>
                    <label htmlFor="profile-phone-on-call-contact" className="form-label">Phone / On-Call Contact</label>
                    <input id="profile-phone-on-call-contact"
                      className="form-input"
                      placeholder="e.g. +1 555 0100"
                      value={phone}
                      onChange={e => setPhone(e.target.value)}
                    />
                  </div>
                </div>

                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                    <label htmlFor="profile-preferred-timezone" className="form-label" style={{ margin: 0 }}>Preferred Timezone</label>
                    <button
                      type="button"
                      className="calendar-preset-btn"
                      onClick={() => setTimezone(detectedTz)}
                    >
                      Use Browser TZ ({detectedTz})
                    </button>
                  </div>
                  <SmoothSelect id="profile-preferred-timezone"
                    value={timezone || 'UTC'}
                    onChange={setTimezone}
                    searchable
                    options={timezoneOptions}
                  />
                </div>

                <div>
                  <label htmlFor="profile-bio-operational-notes" className="form-label">Bio / Operational Notes</label>
                  <textarea id="profile-bio-operational-notes"
                    className="form-input"
                    rows={4}
                    style={{ resize: 'vertical' }}
                    placeholder="On-call schedule, escalation notes, SSH fingerprint or infrastructure ownership summary…"
                    value={bio}
                    onChange={e => setBio(e.target.value)}
                  />
                </div>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.6rem', paddingTop: 'var(--space-sm)', borderTop: '1px solid var(--border-subtle)' }}>
                  <button type="submit" className="btn btn-primary" disabled={saving} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
                    <IconCheck size={15} />
                    <span>{saving ? 'Saving Profile…' : 'Save Profile & Avatar'}</span>
                  </button>
                </div>
              </form>
            </div>
          </div>

          {/* Row 2: Side-by-Side Password/Recovery + Authenticator 2FA */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(360px, 100%), 1fr))', gap: 'var(--space-lg)', alignItems: 'stretch' }}>
            {/* Password & Emergency Recovery */}
            <div className="card">
              <div className="section-header">
                <div className="section-header-title">
                  <span className="section-icon">
                    <IconKey size={16} />
                  </span>
                  <h3 style={{ margin: 0, fontSize: '1rem' }}>Password &amp; Recovery Codes</h3>
                </div>
              </div>
              <form onSubmit={handleChangePassword} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
                {hasPassword ? (
                  <>
                    <div>
                      <label htmlFor="password-current-password" className="form-label">Current Password</label>
                      <PasswordInput id="password-current-password" value={currentPassword} onChange={e => setCurrentPassword(e.target.value)} required />
                    </div>
                    <div>
                      <label htmlFor="password-new-password" className="form-label">New Password (min {minPasswordLength} chars)</label>
                      <PasswordInput id="password-new-password" minLength={minPasswordLength} value={newPassword} onChange={e => setNewPassword(e.target.value)} required />
                    </div>
                  </>
                ) : (
                  <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--on-surface-variant)', lineHeight: 1.5 }}>
                    🆔 Your password is kept by {passwordKeeper}, not by Infra Vault. Change it there.
                  </p>
                )}
                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginTop: 4 }}>
                  {hasPassword && (
                    <button type="submit" className="btn btn-primary" disabled={changingPass}>
                      {changingPass ? 'Updating…' : 'Update Password'}
                    </button>
                  )}
                  <button type="button" className="btn btn-ghost" onClick={() => setRecoveryConfirmOpen(true)} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                    <IconRefresh size={14} />
                    <span>Regenerate Recovery Codes</span>
                  </button>
                </div>
              </form>
            </div>

            {/* Offline RFC 6238 Authenticator 2FA (TOTP) */}
            <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
              <div>
                <div className="section-header" style={{ marginBottom: '0.75rem' }}>
                  <div className="section-header-title">
                    <span className="section-icon">📱</span>
                    <div>
                      <h3 style={{ margin: 0, fontSize: '1rem' }}>Authenticator App 2FA (Offline TOTP)</h3>
                      <div style={{ fontSize: '0.75rem', color: 'var(--outline)', marginTop: 2 }}>
                        Works 100% air-gapped with Google Authenticator, Authy, 1Password, or Bitwarden.
                      </div>
                    </div>
                  </div>
                  <span className={`badge ${profileMeta?.totpEnabled ? 'badge-success' : 'badge-warning'}`}>
                    {profileMeta?.totpEnabled ? 'Enabled' : 'Disabled'}
                  </span>
                </div>

                {profileMeta?.totpEnabled ? (
                  totpEnforcedByPolicy ? (
                    <div style={{ marginTop: 8, padding: '0.75rem 0.9rem', borderRadius: 'var(--radius-sm)', background: 'rgba(45, 212, 191, 0.08)', border: '1px solid rgba(45, 212, 191, 0.3)', fontSize: '0.8rem', color: 'var(--primary)' }}>
                      🔒 Authenticator App 2FA is <strong>enforced globally by System Settings</strong> and cannot be disabled.
                    </div>
                  ) : (
                    <form onSubmit={handleDisableTotp} style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem', marginTop: 8 }}>
                      {hasPassword && (
                        <div>
                          <label htmlFor="authenticator-current-password" className="form-label">Current Password (to disable Authenticator 2FA)</label>
                          <PasswordInput id="authenticator-current-password"
                            placeholder="Enter account password to confirm"
                            value={totpDisablePass}
                            onChange={e => setTotpDisablePass(e.target.value)}
                            required
                          />
                        </div>
                      )}
                      <div>
                        <label className="form-label" htmlFor="totp-disable-code">Current 6-Digit Authenticator Code</label>
                        <input
                          id="totp-disable-code"
                          className="form-input"
                          inputMode="numeric"
                          autoComplete="one-time-code"
                          pattern="\d{6}"
                          maxLength={6}
                          placeholder="123456"
                          value={totpDisableCode}
                          onChange={e => setTotpDisableCode(e.target.value)}
                          style={{ fontFamily: 'var(--font-mono)', letterSpacing: '0.16em' }}
                          required
                        />
                      </div>
                      <div>
                        <button type="submit" className="vault-scope-btn danger" disabled={totpBusy}>
                          {totpBusy ? 'Disabling…' : 'Disable Authenticator 2FA'}
                        </button>
                      </div>
                    </form>
                  )
                ) : totpSetupData ? (
                  <form onSubmit={handleEnableTotp} style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem', marginTop: 10 }}>
                    <div style={{ display: 'flex', gap: '0.85rem', alignItems: 'center', flexWrap: 'wrap', padding: '0.75rem', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)' }}>
                      <Image
                        src={totpSetupData.qrDataUrl}
                        alt="TOTP QR Code"
                        width={130}
                        height={130}
                        unoptimized
                        style={{ borderRadius: 8, background: '#f8fafc', padding: 4 }}
                      />
                      <div style={{ flex: 1, minWidth: 180 }}>
                        <div style={{ fontSize: '0.74rem', color: 'var(--outline)', marginBottom: 4 }}>Manual Setup Key (Base32):</div>
                        <code style={{ fontSize: '0.78rem', color: 'var(--primary)', wordBreak: 'break-all' }}>{totpSetupData.secret}</code>
                      </div>
                    </div>
                    <div style={{ display: 'flex', gap: '0.5rem' }}>
                      <input
                        className="form-input"
                        placeholder="Enter 6-digit code from app"
                        maxLength={6}
                        value={totpVerifyCode}
                        onChange={e => setTotpVerifyCode(e.target.value)}
                        style={{ fontFamily: 'var(--font-mono)', letterSpacing: '0.16em' }}
                        required
                      />
                      <button type="submit" className="btn btn-primary" disabled={totpBusy}>
                        {totpBusy ? 'Verifying…' : 'Verify & Enable'}
                      </button>
                      <button type="button" className="btn btn-ghost" disabled={totpBusy} onClick={() => void handleCancelTotp()}>
                        Cancel
                      </button>
                    </div>
                  </form>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                    <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--on-surface-variant)', lineHeight: 1.5 }}>
                      Add an extra verification step at login using standard 6-digit TOTP codes generated locally on your phone or password manager.
                    </p>
                    <div>
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={totpBusy}
                        onClick={() => void handleInitiateTotp()}
                      >
                        {totpBusy ? 'Generating QR…' : '🔐 Enable Authenticator 2FA'}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Row 3: Full-Width Dedicated Personal Session History & Sign Out All Other Sessions Card */}
          <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
            <div
              style={{
                padding: 'var(--space-lg)',
                borderBottom: '1px solid var(--border-subtle)',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 'var(--space-md)',
                flexWrap: 'wrap',
              }}
            >
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
                  <h3 style={{ margin: 0, fontSize: '1.04rem' }}>
                    💻 My Recent Signed-In History (Max 5 Latest)
                  </h3>
                  <span className="badge badge-primary" style={{ fontSize: '0.68rem', fontFamily: 'var(--font-mono)' }}>
                    {user?.email}
                  </span>
                </div>
                <p style={{ margin: '0.25rem 0 0', fontSize: '0.8rem', color: 'var(--outline)' }}>
                  Dedicated exclusively to your own account. Inspect your 5 most recent logins across PCs/browsers and sign out all other devices while keeping this browser active.
                </p>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={loadingMySessions || !accessToken}
                  onClick={() => accessToken && loadMySessions(accessToken)}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                >
                  <IconRefresh size={14} />
                  <span>{loadingMySessions ? 'Refreshing…' : 'Refresh'}</span>
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={revokingSessions}
                  title="Immediately signs out all OTHER PCs and browsers for your account only, keeping this device signed in"
                  onClick={() => void handleRevokeAllSessions()}
                  style={{
                    background: 'rgba(244, 63, 94, 0.14)',
                    color: '#fda4af',
                    border: '1px solid rgba(244, 63, 94, 0.4)',
                  }}
                >
                  {revokingSessions ? 'Signing Out Other Devices…' : '🚫 Sign Out All Other Sessions (My Account)'}
                </button>
              </div>
            </div>

            {mySessions.length === 0 ? (
              <div style={{ padding: 'var(--space-xl)', textAlign: 'center', fontSize: '0.84rem', color: 'var(--outline)' }}>
                {loadingMySessions ? 'Loading your recent signed-in history…' : 'No recorded login sessions found yet.'}
              </div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Device / Browser</th>
                      <th>Auth Method</th>
                      <th>Workspace</th>
                      <th>Signed In</th>
                      <th>Last Active</th>
                      <th style={{ textAlign: 'right' }}>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {mySessions.map(s => (
                      <tr key={s.id} style={s.isCurrent ? { background: 'rgba(45, 212, 191, 0.05)' } : undefined}>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <span className="badge badge-primary" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.73rem' }}>
                            🌐 {s.ipAddress}
                          </span>
                        </td>
                        <td>
                          <div style={{ fontWeight: 600, fontSize: '0.82rem' }}>{summarizeUserAgent(s.userAgent)}</div>
                          <div
                            style={{
                              fontFamily: 'var(--font-mono)',
                              fontSize: '0.7rem',
                              color: 'var(--outline)',
                              maxWidth: 340,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                            title={s.userAgent}
                          >
                            {s.userAgent}
                          </div>
                        </td>
                        <td>
                          <span className="badge" style={{ fontSize: '0.7rem' }} title={s.authMethod}>
                            {describeAuthMethod(s.authMethod)}
                          </span>
                        </td>
                        <td style={{ fontSize: '0.78rem', color: 'var(--on-surface-variant)', whiteSpace: 'nowrap' }}>
                          {s.activeTenantName ? `🏢 ${s.activeTenantName}` : '—'}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--on-surface-variant)', whiteSpace: 'nowrap' }}>
                          {new Date(s.createdAt).toLocaleString()}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--outline)', whiteSpace: 'nowrap' }}>
                          {new Date(s.lastActiveAt).toLocaleString()}
                        </td>
                        <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                          {s.isCurrent ? (
                            <span className="badge badge-success" style={{ fontSize: '0.7rem' }}>✓ This PC (Active)</span>
                          ) : (
                            <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'flex-end', gap: 2 }}>
                              <span
                                className={`badge ${s.status === 'ACTIVE' ? 'badge-success' : s.status === 'REVOKED' ? 'badge-error' : 'badge-warning'}`}
                                style={{ fontSize: '0.7rem' }}
                              >
                                {s.status}
                              </span>
                              {s.revokeReason && (
                                <span style={{ fontSize: '0.67rem', color: 'var(--error)' }}>{s.revokeReason}</span>
                              )}
                            </div>
                          )}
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

      <RecoveryCodesModal
        confirmOpen={recoveryConfirmOpen}
        codes={newRecoveryCodes}
        accountEmail={user?.email}
        busy={regeneratingCodes}
        onCancelConfirm={() => setRecoveryConfirmOpen(false)}
        onConfirmRegenerate={() => void handleRegenerateCodes()}
        onCloseCodes={() => setNewRecoveryCodes(null)}
      />
    </>
  );
}
