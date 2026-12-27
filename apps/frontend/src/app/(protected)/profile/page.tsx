'use client';

import AppPageHeader from '@/components/AppPageHeader';
import { ProfilePageDashboard } from '@/components/dashboards/SecurityOpsDashboards';
import { PageModeTabs, usePageModeTab } from '@/components/PageViewChrome';
import SmoothSelect from '@/components/SmoothSelect';
import UserAvatar from '@/components/UserAvatar';
import PasswordInput from '@/components/PasswordInput';
import { IconCheck, IconClock, IconKey, IconRefresh, IconShield } from '@/components/kv-icons';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import * as api from '@/lib/api';
import { useEffect, useMemo, useState } from 'react';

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
  const [totpSetupData, setTotpSetupData] = useState<{ secret: string; qrDataUrl: string } | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [totpDisablePass, setTotpDisablePass] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);
  const [totpEnforcedByPolicy, setTotpEnforcedByPolicy] = useState(false);
  const [revokingSessions, setRevokingSessions] = useState(false);
  const [mySessions, setMySessions] = useState<api.MyRecentSession[]>([]);
  const [loadingMySessions, setLoadingMySessions] = useState(false);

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

  function loadMySessions(token: string) {
    setLoadingMySessions(true);
    api
      .getMySessions(token, 5)
      .then(res => setMySessions(res.sessions || []))
      .catch(() => setMySessions([]))
      .finally(() => setLoadingMySessions(false));
  }

  useEffect(() => {
    api.getPublicSystemSettings()
      .then(pub => setTotpEnforcedByPolicy(Boolean(pub.requireTotp2fa)))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!accessToken) return;
    setLoading(true);
    loadMySessions(accessToken);
    api
      .getUserProfile(accessToken)
      .then(res => {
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
      .catch(err => addToast((err as Error).message, 'error'))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [accessToken]);

  function handleAvatarUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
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
    if (!accessToken || !currentPassword || newPassword.length < 8) return;
    setChangingPass(true);
    try {
      const res = await api.changePassword(accessToken, currentPassword, newPassword);
      if (res.accessToken) {
        updateTokens(res.accessToken, res.refreshToken || null);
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
    if (!accessToken || !totpDisablePass.trim()) return;
    setTotpBusy(true);
    try {
      const res = await api.disableTotp(accessToken, { password: totpDisablePass });
      if (res.accessToken) {
        updateTokens(res.accessToken, res.refreshToken || null);
      }
      setProfileMeta(prev => (prev ? { ...prev, totpEnabled: false } : prev));
      updateLocalProfile({ totpEnabled: false });
      setTotpDisablePass('');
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
        updateTokens(res.accessToken, res.refreshToken || null);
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
    if (!confirm('Regenerate backup recovery codes? All previous unused codes will be invalidated.')) return;
    try {
      const res = await api.regenerateRecoveryCodes(accessToken);
      setNewRecoveryCodes(res.recoveryCodes);
      setProfileMeta(prev => (prev ? { ...prev, recoveryCodesRemaining: res.recoveryCodes.length } : prev));
      addToast('New recovery codes generated');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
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
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 'var(--space-lg)', alignItems: 'start' }}>
          {/* Left: Avatar & Identity Summary */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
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
                  <label className="form-label">Quick Emoji Avatar (or Initials)</label>
                  <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                    <button
                      type="button"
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
                  <label className="form-label">Upload Custom Avatar Image (PNG, JPG, WebP, SVG · max 280 KB)</label>
                  <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap', marginBottom: '0.45rem' }}>
                    <input
                      type="file"
                      accept="image/png,image/jpeg,image/webp,image/svg+xml"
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
                  <input
                    className="form-input"
                    placeholder="Or paste https://... avatar image URL"
                    value={avatarUrl.startsWith('data:') ? '(Uploaded custom avatar loaded)' : avatarUrl}
                    onChange={e => setAvatarUrl(e.target.value)}
                    readOnly={avatarUrl.startsWith('data:')}
                  />
                </div>
              </div>
            </div>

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
                  <button type="button" className="btn btn-ghost" onClick={handleRegenerateCodes} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                    <IconRefresh size={14} />
                    <span>Regenerate Recovery Codes</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    disabled={revokingSessions}
                    title="Immediately signs out all OTHER PCs and browsers for your account only, keeping this device signed in"
                    onClick={() => void handleRevokeAllSessions()}
                  >
                    {revokingSessions ? 'Revoking…' : '🚫 Sign Out All Other Sessions (My Account)'}
                  </button>
                </div>
              </form>

              {/* My Latest 5 Signed-In Sessions (Current User Dedicated) */}
              <div style={{ marginTop: 'var(--space-lg)', paddingTop: 'var(--space-md)', borderTop: '1px solid var(--border-subtle)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '0.88rem' }}>
                      💻 My Recent Signed-In History (Max 5 Latest)
                    </div>
                    <div style={{ fontSize: '0.73rem', color: 'var(--outline)' }}>
                      Dedicated to <code>{user?.email}</code> only. Use <strong>Sign Out All Other Sessions</strong> above to sign out from every other PC/browser.
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ padding: '0.25rem 0.6rem', fontSize: '0.72rem' }}
                    disabled={loadingMySessions || !accessToken}
                    onClick={() => accessToken && loadMySessions(accessToken)}
                  >
                    {loadingMySessions ? '…' : 'Refresh'}
                  </button>
                </div>
                {mySessions.length === 0 ? (
                  <div style={{ fontSize: '0.76rem', color: 'var(--outline)', padding: '0.4rem 0' }}>
                    {loadingMySessions ? 'Loading your recent logins…' : 'No recorded login sessions found yet.'}
                  </div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                    {mySessions.map(s => (
                      <div
                        key={s.id}
                        className="surface-item"
                        style={{
                          padding: '0.55rem 0.72rem',
                          borderColor: s.isCurrent ? 'rgba(45, 212, 191, 0.45)' : undefined,
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: '0.5rem',
                          flexWrap: 'wrap',
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                            <span className="badge badge-primary" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.68rem' }}>
                              🌐 {s.ipAddress}
                            </span>
                            <span className="badge" style={{ fontSize: '0.66rem', fontFamily: 'var(--font-mono)' }}>
                              {s.authMethod}
                            </span>
                            {s.isCurrent ? (
                              <span className="badge badge-success" style={{ fontSize: '0.65rem' }}>✓ This PC</span>
                            ) : (
                              <span
                                className={`badge ${s.status === 'ACTIVE' ? 'badge-success' : s.status === 'REVOKED' ? 'badge-error' : 'badge-warning'}`}
                                style={{ fontSize: '0.65rem' }}
                              >
                                {s.status}
                              </span>
                            )}
                          </div>
                          <div style={{ fontSize: '0.71rem', color: 'var(--on-surface-variant)', marginTop: 3, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 360 }} title={s.userAgent}>
                            {s.userAgent}
                          </div>
                          {s.revokeReason && (
                            <div style={{ fontSize: '0.68rem', color: 'var(--error)', marginTop: 2 }}>
                              {s.revokeReason}
                            </div>
                          )}
                        </div>
                        <div style={{ textAlign: 'right', fontSize: '0.68rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>
                          <div>In: {new Date(s.createdAt).toLocaleString()}</div>
                          <div>Active: {new Date(s.lastActiveAt).toLocaleString()}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Offline RFC 6238 Authenticator 2FA (TOTP) */}
              <div style={{ marginTop: 'var(--space-lg)', paddingTop: 'var(--space-md)', borderTop: '1px solid var(--border-subtle)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '0.9rem' }}>📱 Authenticator App 2FA (Offline TOTP)</div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--outline)' }}>
                      Works 100% air-gapped with Google Authenticator, Authy, 1Password, or Bitwarden.
                    </div>
                  </div>
                  <span className={`badge ${profileMeta?.totpEnabled ? 'badge-success' : 'badge-warning'}`}>
                    {profileMeta?.totpEnabled ? 'Enabled' : 'Disabled'}
                  </span>
                </div>

                {profileMeta?.totpEnabled ? (
                  totpEnforcedByPolicy ? (
                    <div style={{ marginTop: 8, padding: '0.55rem 0.75rem', borderRadius: 'var(--radius-sm)', background: 'rgba(45, 212, 191, 0.08)', border: '1px solid rgba(45, 212, 191, 0.3)', fontSize: '0.76rem', color: 'var(--primary)' }}>
                      🔒 Authenticator App 2FA is <strong>enforced globally by System Settings</strong> and cannot be disabled.
                    </div>
                  ) : (
                    <form onSubmit={handleDisableTotp} style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginTop: 8 }}>
                      <label className="form-label">Current Password (to disable Authenticator 2FA)</label>
                      <PasswordInput
                        placeholder="Enter account password to confirm"
                        value={totpDisablePass}
                        onChange={e => setTotpDisablePass(e.target.value)}
                        required
                      />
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
                      <img
                        src={totpSetupData.qrDataUrl}
                        alt="TOTP QR Code"
                        width={130}
                        height={130}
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
                    </div>
                  </form>
                ) : (
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ marginTop: 6 }}
                    disabled={totpBusy}
                    onClick={() => void handleInitiateTotp()}
                  >
                    {totpBusy ? 'Generating QR…' : '🔐 Enable Authenticator 2FA'}
                  </button>
                )}
              </div>

              {newRecoveryCodes && (
                <div style={{ marginTop: 'var(--space-md)', padding: '0.75rem', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', border: '1px solid var(--border-strong)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8, flexWrap: 'wrap' }}>
                    <div style={{ fontSize: '0.75rem', color: 'var(--tertiary)', fontWeight: 600 }}>
                      New Backup Recovery Codes (save offline):
                    </div>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                      onClick={() => {
                        const content = [
                          'Infra Vault - Emergency Recovery Codes',
                          `Account: ${user?.email || 'operator'}`,
                          `Generated: ${new Date().toISOString()}`,
                          '',
                          ...newRecoveryCodes.map((c, i) => `${i + 1}. ${c}`),
                          '',
                        ].join('\n');
                        const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = 'infravault-recovery-codes.txt';
                        a.click();
                        URL.revokeObjectURL(url);
                        addToast('Downloaded infravault-recovery-codes.txt');
                      }}
                    >
                      💾 Save Code
                    </button>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
                    {newRecoveryCodes.map(c => (
                      <code key={c} style={{ fontSize: '0.76rem', color: 'var(--primary)' }}>{c}</code>
                    ))}
                  </div>
                </div>
              )}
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
                  <label className="form-label">Display Name</label>
                  <input
                    className="form-input"
                    placeholder="e.g. Ibrar Ansari"
                    value={displayName}
                    onChange={e => setDisplayName(e.target.value)}
                  />
                </div>
                <div>
                  <label className="form-label">Job Title / Role</label>
                  <input
                    className="form-input"
                    placeholder="e.g. Principal DevOps Engineer"
                    value={jobTitle}
                    onChange={e => setJobTitle(e.target.value)}
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 'var(--space-sm)' }}>
                <div>
                  <label className="form-label">Department / Team</label>
                  <input
                    className="form-input"
                    placeholder="e.g. Platform Security"
                    value={department}
                    onChange={e => setDepartment(e.target.value)}
                  />
                </div>
                <div>
                  <label className="form-label">Phone / On-Call Contact</label>
                  <input
                    className="form-input"
                    placeholder="e.g. +1 555 0100"
                    value={phone}
                    onChange={e => setPhone(e.target.value)}
                  />
                </div>
              </div>

              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                  <label className="form-label" style={{ margin: 0 }}>Preferred Timezone</label>
                  <button
                    type="button"
                    className="calendar-preset-btn"
                    onClick={() => setTimezone(detectedTz)}
                  >
                    Use Browser TZ ({detectedTz})
                  </button>
                </div>
                <SmoothSelect
                  value={timezone || 'UTC'}
                  onChange={setTimezone}
                  searchable
                  options={timezoneOptions}
                />
              </div>

              <div>
                <label className="form-label">Bio / Operational Notes</label>
                <textarea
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
      )}
    </>
  );
}
