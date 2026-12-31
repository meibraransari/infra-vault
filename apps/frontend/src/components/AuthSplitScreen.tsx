'use client';

import { useEffect, useState } from 'react';
import Image from 'next/image';
import { useRouter } from 'next/navigation';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import * as api from '@/lib/api';
import PasswordInput from '@/components/PasswordInput';
import { IconEye, IconEyeOff, IconGitHub } from '@/components/kv-icons';

type LoginTab = 'password' | 'otp' | 'ldap';

export default function AuthSplitScreen() {
  const [setupState, setSetupState] = useState<'loading' | 'uninitialized' | 'initialized'>('loading');
  const [loginTab, setLoginTab] = useState<LoginTab>('password');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [setupToken, setSetupToken] = useState('');
  const [minPasswordLength, setMinPasswordLength] = useState(12);
  const [otp, setOtp] = useState('');
  const [otpSent, setOtpSent] = useState(false);
  const [ldapUsername, setLdapUsername] = useState('');
  const [ldapPassword, setLdapPassword] = useState('');
  const [ssoError, setSsoError] = useState<string | null>(null);
  const [runtimeEnvInfo, setRuntimeEnvInfo] = useState<{
    isProduction: boolean;
    smtpConfigured: boolean;
    allowPasswordLogin: boolean;
    allowOtpLogin: boolean;
    oidcEnabled: boolean;
    oidcProviderName: string;
    ldapEnabled: boolean;
  } | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [showOtp, setShowOtp] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [requiresTotp, setRequiresTotp] = useState(false);
  const [forcedTotpSetup, setForcedTotpSetup] = useState<api.TotpSetup | null>(null);
  const [enrollTotpCode, setEnrollTotpCode] = useState('');
  const [loading, setLoading] = useState(false);

  const { login, register, applySession, isAuthenticated, isLoading } = useAuth();
  const { addToast } = useToast();
  const router = useRouter();

  useEffect(() => {
    if (!isLoading && isAuthenticated) {
      router.replace('/dashboard');
    }
  }, [isLoading, isAuthenticated, router]);

  useEffect(() => {
    let active = true;
    api
      .getSetupStatus()
      .then(res => {
        if (!active) return;
        setSetupState(res.initialized ? 'initialized' : 'uninitialized');
      })
      .catch(() => {
        if (!active) return;
        setSetupState('initialized');
      });
    api
      .getPublicSystemSettings()
      .then(pub => {
        if (!active) return;
        const allowPass = pub.allowPasswordLogin !== false;
        const allowOtp = pub.allowOtpLogin !== false;
        const allowLdap = Boolean(pub.ldapEnabled);
        if (pub.minPasswordLength) setMinPasswordLength(pub.minPasswordLength);
        setRuntimeEnvInfo({
          isProduction: Boolean(pub.isProduction),
          smtpConfigured: Boolean(pub.smtpConfigured),
          allowPasswordLogin: allowPass,
          allowOtpLogin: allowOtp,
          oidcEnabled: Boolean(pub.oidcEnabled),
          oidcProviderName: pub.oidcProviderName || 'Single Sign-On (OIDC)',
          ldapEnabled: allowLdap,
        });
        if (!allowPass && allowOtp) {
          setLoginTab('otp');
        } else if (!allowPass && !allowOtp && allowLdap) {
          setLoginTab('ldap');
        } else {
          setLoginTab('password');
        }
      })
      .catch(() => {});
    if (typeof window !== 'undefined') {
      const errParam = new URLSearchParams(window.location.search).get('sso_error');
      if (errParam) {
        queueMicrotask(() => {
          if (active) setSsoError(errParam);
        });
      }
    }
    return () => {
      active = false;
    };
  }, []);

  async function handleInitialRegister(e: React.FormEvent) {
    e.preventDefault();
    if (!email || !password) return;
    if (password !== confirmPassword) {
      addToast('Passwords do not match', 'error');
      return;
    }
    setLoading(true);
    try {
      const res = await register(email, password, setupToken.trim());
      if (res.success) {
        setConfirmPassword('');
        setPassword('');
        setSetupToken('');
        if (res.recoveryCodes && res.recoveryCodes.length > 0) {
          setRecoveryCodes(res.recoveryCodes);
        } else {
          setSetupState('initialized');
          addToast('Initial admin registered. Sign in below.');
        }
      } else {
        addToast(res.message, 'error');
      }
    } catch (err: unknown) {
      const msg = (err as Error).message;
      addToast(msg, 'error');
      if (msg.toLowerCase().includes('already complete')) {
        setSetupState('initialized');
      }
    } finally {
      setLoading(false);
    }
  }

  const allowPasswordLogin = runtimeEnvInfo?.allowPasswordLogin ?? true;
  const allowOtpLogin = runtimeEnvInfo?.allowOtpLogin ?? true;
  const oidcEnabled = runtimeEnvInfo?.oidcEnabled ?? false;
  const oidcProviderName = runtimeEnvInfo?.oidcProviderName ?? 'Single Sign-On (OIDC)';
  const ldapEnabled = runtimeEnvInfo?.ldapEnabled ?? false;

  async function handleLdapLogin(e: React.FormEvent) {
    e.preventDefault();
    if (!ldapEnabled) {
      addToast('LDAP / Active Directory login is disabled by System Settings', 'error');
      return;
    }
    if (!ldapUsername.trim() || !ldapPassword) return;
    setLoading(true);
    try {
      const res = await api.ldapLogin(ldapUsername.trim(), ldapPassword);
      if (res.requiresTotpSetup && res.totpSetup) {
        setForcedTotpSetup(res.totpSetup);
        setEnrollTotpCode('');
        addToast(res.message || 'Complete Authenticator 2FA enrollment', 'error');
        return;
      }
      if (res.success && res.accessToken) {
        await applySession(res.accessToken);
        addToast('Signed in via LDAP / Active Directory');
        router.push('/dashboard');
      } else {
        addToast(res.message || 'Directory authentication failed', 'error');
      }
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }

  async function handlePasswordLogin(e: React.FormEvent) {
    e.preventDefault();
    if (!allowPasswordLogin) {
      addToast('Password login is disabled by System Settings', 'error');
      return;
    }
    if (!email || !password) return;
    setLoading(true);
    try {
      const res = await login(email, { password, ...(requiresTotp && totpCode.trim() ? { totpCode: totpCode.trim() } : {}) });
      if (res.success) {
        addToast('Signed in to Infra Vault');
        router.push('/dashboard');
      } else {
        if (res.requiresTotp) setRequiresTotp(true);
        if (res.requiresTotpSetup && res.totpSetup) {
          setForcedTotpSetup(res.totpSetup);
          setEnrollTotpCode('');
        }
        addToast(res.message, 'error');
      }
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }

  async function handleSendOtp() {
    if (!allowOtpLogin) {
      addToast('OTP login is disabled by System Settings', 'error');
      return;
    }
    if (!email) {
      addToast('Enter your email address first', 'error');
      return;
    }
    setLoading(true);
    try {
      const res = await api.sendOtp(email);
      setOtpSent(true);
      addToast(res.message || 'OTP generated');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }

  async function handleOtpLogin(e: React.FormEvent) {
    e.preventDefault();
    if (!allowOtpLogin) {
      addToast('OTP login is disabled by System Settings', 'error');
      return;
    }
    if (!email || !otp) return;
    setLoading(true);
    try {
      const res = await login(email, { otp, ...(requiresTotp && totpCode.trim() ? { totpCode: totpCode.trim() } : {}) });
      if (res.success) {
        addToast('Signed in to Infra Vault');
        router.push('/dashboard');
      } else {
        if (res.requiresTotp) setRequiresTotp(true);
        if (res.requiresTotpSetup && res.totpSetup) {
          setForcedTotpSetup(res.totpSetup);
          setEnrollTotpCode('');
        }
        addToast(res.message, 'error');
      }
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }

  async function handleCompleteForcedTotp(e: React.FormEvent) {
    e.preventDefault();
    if (!forcedTotpSetup || !enrollTotpCode.trim()) return;
    setLoading(true);
    try {
      const res = await api.completeForcedTotpEnrollment(forcedTotpSetup.enrollToken, enrollTotpCode.trim());
      if (res.success && res.accessToken && res.user) {
        await applySession(res.accessToken);
        addToast('Authenticator App 2FA enabled and signed in!');
        router.push('/dashboard');
      }
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div
      className="relative h-screen w-full overflow-hidden font-body lg:grid lg:grid-cols-[1.15fr_0.85fr]"
      style={{ background: '#050b12', color: 'var(--on-surface)' }}
    >
      <a
        href="https://github.com/meibraransari/infra-vault"
        target="_blank"
        rel="noopener noreferrer"
        title="Infra Vault on GitHub"
        aria-label="Infra Vault on GitHub"
        className="icon-btn"
        style={{
          position: 'fixed',
          top: '0.9rem',
          right: '1.1rem',
          zIndex: 40,
          border: '1px solid var(--border-subtle)',
          background: 'rgba(15, 22, 34, 0.85)',
          backdropFilter: 'blur(8px)',
          color: 'var(--on-surface)',
        }}
      >
        <IconGitHub size={17} />
      </a>
      {/* Left Side — Infra Vault Visual (fits 100vh with zero scroll) */}
      <section className="relative hidden h-screen flex-col justify-between overflow-hidden border-r border-[var(--border-subtle)] bg-[#071019] p-6 lg:flex xl:p-8">
        <div
          className="pointer-events-none absolute inset-0 opacity-45"
          style={{
            background:
              'radial-gradient(circle at 20% 20%, rgba(56, 220, 201, 0.14), transparent 50%), radial-gradient(circle at 80% 80%, rgba(56, 189, 248, 0.1), transparent 45%)',
          }}
        />

        <div className="relative z-10 flex items-center gap-3 shrink-0">
          <span
            className="grid h-9 w-9 place-items-center rounded-xl border border-[rgba(56,220,201,0.35)] bg-[#0d1c2b] text-base shadow-[0_0_24px_rgba(56,220,201,0.18)]"
            aria-hidden
          >
            🛡️
          </span>
          <div>
            <div className="font-headline text-base font-bold tracking-tight text-white">Infra Vault</div>
            <div className="font-mono text-[10px] uppercase tracking-widest text-[var(--primary-fixed-dim)]">
              Infrastructure Secrets Control Plane
            </div>
          </div>
        </div>

        <div className="relative z-10 flex min-h-0 flex-1 items-center justify-center py-4">
          <div className="flex max-h-full w-full items-center justify-center overflow-hidden rounded-2xl border border-[rgba(148,163,184,0.18)] bg-[#071019] shadow-[0_24px_70px_rgba(0,0,0,0.55)]">
            <Image
              src="/infra-vault-hero.jpg"
              alt="Infra Vault zero-trust infrastructure encryption core"
              width={1152}
              height={864}
              unoptimized
              loading="eager"
              className="max-h-[74vh] w-full object-cover"
            />
          </div>
        </div>
      </section>

      {/* Right Side — Login (or First-Time Registration if not initialized) */}
      <section className="flex h-screen flex-col justify-center overflow-hidden px-6 py-4 sm:px-10 lg:px-12 xl:px-16">
        <div className="mx-auto w-full max-w-[420px]">
          <div className="mb-5 flex items-center gap-3 lg:hidden">
            <span className="grid h-9 w-9 place-items-center rounded-lg border border-[rgba(56,220,201,0.35)] bg-[#0d1c2b] text-base">
              🛡️
            </span>
            <div>
              <div className="font-headline text-base font-bold text-white">Infra Vault</div>
              <div className="text-xs text-[var(--on-surface-variant)]">Infrastructure Secrets Control Plane</div>
            </div>
          </div>

          <div
            className="rounded-2xl border border-[var(--border-strong)] p-6 shadow-[0_24px_80px_rgba(0,0,0,0.5)]"
            style={{ background: 'var(--surface-container)' }}
          >
            {setupState === 'loading' ? (
              <div className="py-10 text-center font-mono text-xs text-[var(--primary-fixed-dim)]">
                Checking Infra Vault status…
              </div>
            ) : forcedTotpSetup ? (
              <div className="space-y-4">
                <div>
                  <p className="font-mono text-[11px] uppercase tracking-widest text-[var(--primary-fixed-dim)]">
                    Mandatory 2FA Policy Active
                  </p>
                  <h2 className="mt-1 font-headline text-xl font-semibold text-white">
                    📱 Setup Authenticator App 2FA
                  </h2>
                  <p className="mt-1 text-xs text-[var(--on-surface-variant)]">
                    Administrator policy requires offline TOTP verification for all users. Scan this QR code in Google Authenticator, Authy, 1Password, or Bitwarden and verify with your 6-digit code.
                  </p>
                </div>

                <div className="flex flex-col items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[#071019] p-3">
                  <Image
                    src={forcedTotpSetup.qrDataUrl}
                    alt="Mandatory TOTP QR Code"
                    width={160}
                    height={160}
                    unoptimized
                    style={{ borderRadius: 8, background: '#f8fafc', padding: 6 }}
                  />
                  <div className="text-center">
                    <div className="text-[11px] text-[var(--outline)]">Manual Setup Key (Base32)</div>
                    <code className="font-mono text-xs text-[var(--primary)] break-all">{forcedTotpSetup.secret}</code>
                  </div>
                </div>

                <form onSubmit={handleCompleteForcedTotp} className="space-y-3">
                  <div>
                    <label className="form-label" htmlFor="enroll-totp-code">6-Digit Verification Code</label>
                    <input
                      id="enroll-totp-code"
                      type="text"
                      inputMode="numeric"
                      pattern="\d{6}"
                      maxLength={6}
                      className="form-input"
                      placeholder="123456"
                      value={enrollTotpCode}
                      onChange={e => setEnrollTotpCode(e.target.value)}
                      style={{ fontFamily: 'var(--font-mono)', letterSpacing: '0.18em' }}
                      autoFocus
                      required
                    />
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => setForcedTotpSetup(null)}
                      disabled={loading}
                    >
                      ← Back
                    </button>
                    <button type="submit" className="btn btn-primary" style={{ flex: 1 }} disabled={loading}>
                      {loading ? 'Verifying…' : 'Verify & Sign In →'}
                    </button>
                  </div>
                </form>
              </div>
            ) : recoveryCodes ? (
              <div className="space-y-4">
                <div>
                  <p className="font-mono text-[11px] uppercase tracking-widest text-[var(--tertiary)]">
                    Initial Setup Complete
                  </p>
                  <h2 className="mt-1 font-headline text-xl font-semibold text-white">Save Recovery Codes</h2>
                  <p className="mt-1 text-xs text-[var(--on-surface-variant)]">
                    Shown once. Store offline for emergency OTP fallback login.
                  </p>
                </div>
                <div className="grid grid-cols-2 gap-2 rounded-xl border border-[var(--border-subtle)] bg-[#071019] p-3">
                  {recoveryCodes.map(code => (
                    <code
                      key={code}
                      className="rounded bg-[#101c29] px-2 py-1 text-center font-mono text-xs text-[var(--primary-fixed-dim)]"
                    >
                      {code}
                    </code>
                  ))}
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ flex: 1, padding: '0.55rem 0.75rem', fontSize: '0.78rem' }}
                    onClick={() => {
                      const content = [
                        'Infra Vault - Emergency Recovery Codes',
                        `Account: ${email}`,
                        `Generated: ${new Date().toISOString()}`,
                        '',
                        'Keep these codes in a safe offline place. Each code can be used once:',
                        ...recoveryCodes.map((c, i) => `${i + 1}. ${c}`),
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
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ flex: 1, padding: '0.55rem 0.75rem', fontSize: '0.78rem' }}
                    onClick={() => {
                      navigator.clipboard?.writeText(recoveryCodes.join('\n')).catch(() => {});
                      addToast('Copied recovery codes to clipboard');
                    }}
                  >
                    📋 Copy All
                  </button>
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ width: '100%', padding: '0.7rem 1rem' }}
                  onClick={() => {
                    setRecoveryCodes(null);
                    setSetupState('initialized');
                    addToast('Recovery codes saved. Sign in with your credentials.');
                  }}
                >
                  Continue to Login →
                </button>
              </div>
            ) : setupState === 'uninitialized' ? (
              <>
                <div className="mb-5">
                  <p className="font-mono text-[11px] uppercase tracking-widest text-[var(--primary-fixed-dim)]">
                    First-Time Setup
                  </p>
                  <h1 className="mt-1 font-headline text-2xl font-semibold text-white">
                    Create Root Admin
                  </h1>
                  <p className="mt-1 text-xs text-[var(--on-surface-variant)]">
                    No users exist yet. Register the initial administrator account to unlock Infra Vault.
                  </p>
                </div>

                <form onSubmit={handleInitialRegister} className="space-y-3.5">
                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <label className="form-label" htmlFor="init-email">Admin Email</label>
                    <div className="flex gap-2">
                      <input
                        id="init-email"
                        type="email"
                        className="form-input"
                        placeholder="admin@company.com"
                        value={email}
                        onChange={e => setEmail(e.target.value)}
                        required
                        autoFocus
                      />
                    </div>
                  </div>
                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <label className="form-label" htmlFor="init-setup-token">Setup Token</label>
                    <PasswordInput
                      id="init-setup-token"
                      autoComplete="off"
                      placeholder="One-time token from the server"
                      value={setupToken}
                      onChange={e => setSetupToken(e.target.value)}
                      inputStyle={{ fontFamily: 'var(--font-mono)' }}
                      required
                    />
                    <p className="mt-1.5 text-[11px] text-[var(--on-surface-variant)]">
                      Create one on the server with <code>docker compose exec api npm run setup:token</code>. It works once, for 30 minutes.
                    </p>
                  </div>
                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <label className="form-label" htmlFor="init-pass">Password (min {minPasswordLength} chars)</label>
                    <div className="flex gap-2">
                      <input
                        id="init-pass"
                        type={showPassword ? 'text' : 'password'}
                        className="form-input"
                        placeholder={`Minimum ${minPasswordLength} characters`}
                        value={password}
                        onChange={e => setPassword(e.target.value)}
                        minLength={minPasswordLength}
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(v => !v)}
                        title={showPassword ? 'Hide password' : 'View password'}
                        aria-label={showPassword ? 'Hide password' : 'View password'}
                        className="btn btn-ghost shrink-0"
                        style={{ padding: '0 0.75rem' }}
                      >
                        {showPassword ? <IconEyeOff size={16} /> : <IconEye size={16} />}
                      </button>
                    </div>
                  </div>
                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <label className="form-label" htmlFor="init-confirm">Confirm Password</label>
                    <div className="flex gap-2">
                      <input
                        id="init-confirm"
                        type={showConfirmPassword ? 'text' : 'password'}
                        className="form-input"
                        placeholder="Re-enter password"
                        value={confirmPassword}
                        onChange={e => setConfirmPassword(e.target.value)}
                        minLength={minPasswordLength}
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowConfirmPassword(v => !v)}
                        title={showConfirmPassword ? 'Hide confirm password' : 'View confirm password'}
                        aria-label={showConfirmPassword ? 'Hide confirm password' : 'View confirm password'}
                        className="btn btn-ghost shrink-0"
                        style={{ padding: '0 0.75rem' }}
                      >
                        {showConfirmPassword ? <IconEyeOff size={16} /> : <IconEye size={16} />}
                      </button>
                    </div>
                  </div>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    style={{ width: '100%', padding: '0.72rem 1rem', marginTop: '0.35rem' }}
                    disabled={loading || !email || !setupToken || password.length < minPasswordLength || !confirmPassword}
                  >
                    {loading ? 'Initializing…' : 'Register Admin Account →'}
                  </button>
                </form>
              </>
            ) : (
              <>
                <div className="mb-5">
                  <p className="font-mono text-[11px] uppercase tracking-widest text-[var(--primary-fixed-dim)]">
                    Operator Access
                  </p>
                  <h1 className="mt-1 font-headline text-2xl font-semibold text-white">
                    Sign in to Infra Vault
                  </h1>
                  <p className="mt-1 text-xs text-[var(--on-surface-variant)]">
                    Access organizations, projects, credentials, and shared secrets.
                  </p>
                </div>

                {ssoError && (
                  <div className="mb-4 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                    ❌ {ssoError}
                  </div>
                )}

                {/* Dynamic Auth Tabs (Password | OTP / Code | Directory LDAP) */}
                {(() => {
                  const methods: Array<{ id: LoginTab; label: string }> = [
                    ...(allowPasswordLogin ? [{ id: 'password' as const, label: '🔑 Password' }] : []),
                    ...(allowOtpLogin ? [{ id: 'otp' as const, label: '📲 OTP / Code' }] : []),
                    ...(ldapEnabled ? [{ id: 'ldap' as const, label: '🗂️ LDAP / AD' }] : []),
                  ];
                  if (methods.length > 1) {
                    return (
                      <div
                        className={`mb-5 grid gap-1 rounded-xl border border-[var(--border-subtle)] p-1 ${
                          methods.length >= 3 ? 'grid-cols-3' : 'grid-cols-2'
                        }`}
                        style={{ background: 'var(--surface-container-lowest)' }}
                      >
                        {methods.map(m => (
                          <button
                            key={m.id}
                            type="button"
                            onClick={() => setLoginTab(m.id)}
                            className={`rounded-lg px-2 py-2 text-xs font-medium transition ${
                              loginTab === m.id
                                ? 'bg-[var(--primary-container)] text-[var(--on-primary-container)]'
                                : 'text-[var(--on-surface-variant)] hover:text-white'
                            }`}
                          >
                            {m.label}
                          </button>
                        ))}
                      </div>
                    );
                  }
                  if (methods.length === 1) {
                    return (
                      <div
                        className="mb-5 rounded-xl border border-[var(--border-subtle)] px-3 py-2 text-center text-xs font-medium text-[var(--primary)]"
                        style={{ background: 'var(--surface-container-lowest)' }}
                      >
                        {methods[0].label}
                      </div>
                    );
                  }
                  return null;
                })()}

                {loginTab === 'ldap' && ldapEnabled ? (
                  <form onSubmit={handleLdapLogin} className="space-y-4">
                    <div className="form-group" style={{ marginBottom: 0 }}>
                      <label className="form-label" htmlFor="ldap-user">Directory Username / UPN / Email</label>
                      <input
                        id="ldap-user"
                        type="text"
                        className="form-input"
                        placeholder="alice or alice@corp.local"
                        value={ldapUsername}
                        onChange={e => setLdapUsername(e.target.value)}
                        required
                      />
                    </div>
                    <div className="form-group" style={{ marginBottom: 0 }}>
                      <label className="form-label" htmlFor="ldap-pass">Directory Password</label>
                      <PasswordInput
                        id="ldap-pass"
                        placeholder="Active Directory / LDAP password"
                        value={ldapPassword}
                        onChange={e => setLdapPassword(e.target.value)}
                        required
                      />
                    </div>
                    <button
                      type="submit"
                      className="btn btn-primary"
                      style={{ width: '100%', padding: '0.72rem 1rem' }}
                      disabled={loading || !ldapUsername.trim() || !ldapPassword}
                    >
                      {loading ? 'Binding Directory…' : 'Sign In via LDAP / AD →'}
                    </button>
                  </form>
                ) : (loginTab === 'password' && allowPasswordLogin) || (!allowOtpLogin && allowPasswordLogin) ? (
                  <form onSubmit={handlePasswordLogin} className="space-y-4">
                    <div className="form-group" style={{ marginBottom: 0 }}>
                      <label className="form-label" htmlFor="auth-email">Work Email</label>
                      <input
                        id="auth-email"
                        type="email"
                        className="form-input"
                        placeholder="operator@company.com"
                        value={email}
                        onChange={e => setEmail(e.target.value)}
                        required
                        autoFocus
                      />
                    </div>
                    <div className="form-group" style={{ marginBottom: 0 }}>
                      <label className="form-label" htmlFor="auth-password">Password</label>
                      <div className="flex gap-2">
                        <input
                          id="auth-password"
                          type={showPassword ? 'text' : 'password'}
                          className="form-input"
                          placeholder="••••••••••••"
                          value={password}
                          onChange={e => setPassword(e.target.value)}
                          required
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword(v => !v)}
                          title={showPassword ? 'Hide password' : 'View password'}
                          aria-label={showPassword ? 'Hide password' : 'View password'}
                          className="btn btn-ghost shrink-0"
                          style={{ padding: '0 0.75rem' }}
                        >
                          {showPassword ? <IconEyeOff size={16} /> : <IconEye size={16} />}
                        </button>
                      </div>
                    </div>
                    {requiresTotp && (
                      <div className="form-group" style={{ marginBottom: 0 }}>
                        <label className="form-label" htmlFor="auth-totp">6-Digit Authenticator TOTP Code</label>
                        <input
                          id="auth-totp"
                          type="text"
                          inputMode="numeric"
                          pattern="\d{6}"
                          maxLength={6}
                          className="form-input"
                          placeholder="123456"
                          value={totpCode}
                          onChange={e => setTotpCode(e.target.value)}
                          style={{ fontFamily: 'var(--font-mono)', letterSpacing: '0.18em' }}
                          autoFocus
                          required
                        />
                      </div>
                    )}
                    <button
                      type="submit"
                      className="btn btn-primary"
                      style={{ width: '100%', padding: '0.72rem 1rem', marginTop: '0.25rem' }}
                      disabled={loading || !email || !password}
                    >
                      {loading ? 'Signing in…' : 'Sign In →'}
                    </button>
                  </form>
                ) : allowOtpLogin ? (
                  <form onSubmit={handleOtpLogin} className="space-y-4">
                    <div className="form-group" style={{ marginBottom: 0 }}>
                      <label className="form-label" htmlFor="otp-email">Work Email</label>
                      <div className="flex gap-2">
                        <input
                          id="otp-email"
                          type="email"
                          className="form-input"
                          placeholder="operator@company.com"
                          value={email}
                          onChange={e => setEmail(e.target.value)}
                          required
                        />
                        <button
                          type="button"
                          className="btn btn-ghost shrink-0"
                          onClick={handleSendOtp}
                          disabled={loading || !email}
                        >
                          {otpSent ? 'Resend' : 'Send OTP'}
                        </button>
                      </div>
                    </div>
                    <div className="form-group" style={{ marginBottom: 0 }}>
                      <label className="form-label" htmlFor="otp-code">6-Digit OTP or Recovery Code</label>
                      <div className="flex gap-2">
                        <input
                          id="otp-code"
                          type={showOtp ? 'text' : 'password'}
                          className="form-input"
                          placeholder="123456 or A1B2C3D4"
                          value={otp}
                          onChange={e => setOtp(e.target.value)}
                          style={{ fontFamily: 'var(--font-mono)', letterSpacing: '0.1em' }}
                          required
                        />
                        <button
                          type="button"
                          onClick={() => setShowOtp(v => !v)}
                          title={showOtp ? 'Hide OTP / code' : 'View OTP / code'}
                          aria-label={showOtp ? 'Hide OTP / code' : 'View OTP / code'}
                          className="btn btn-ghost shrink-0"
                          style={{ padding: '0 0.75rem' }}
                        >
                          {showOtp ? <IconEyeOff size={16} /> : <IconEye size={16} />}
                        </button>
                      </div>
                      {runtimeEnvInfo && (
                        <p className="mt-1.5 text-[11px] text-[var(--on-surface-variant)]">
                          {runtimeEnvInfo.isProduction
                            ? runtimeEnvInfo.smtpConfigured
                              ? 'Production mode: OTP is delivered via configured SMTP email only (never printed in API logs).'
                              : 'Production mode: Configure SMTP in Settings to receive login OTP by email, or sign in with Password / Recovery Code.'
                            : 'Development mode: OTP is printed in API container logs (and sent via SMTP if configured).'}
                        </p>
                      )}
                    </div>
                    {requiresTotp && (
                      <div className="form-group" style={{ marginBottom: 0 }}>
                        <label className="form-label" htmlFor="otp-totp">6-Digit Authenticator TOTP Code</label>
                        <input
                          id="otp-totp"
                          type="text"
                          inputMode="numeric"
                          pattern="\d{6}"
                          maxLength={6}
                          className="form-input"
                          placeholder="123456"
                          value={totpCode}
                          onChange={e => setTotpCode(e.target.value)}
                          style={{ fontFamily: 'var(--font-mono)', letterSpacing: '0.18em' }}
                          required
                        />
                      </div>
                    )}
                    <button
                      type="submit"
                      className="btn btn-primary"
                      style={{ width: '100%', padding: '0.72rem 1rem' }}
                      disabled={loading || !email || !otp}
                    >
                      {loading ? 'Verifying…' : 'Verify & Sign In →'}
                    </button>
                  </form>
                ) : !oidcEnabled ? (
                  <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-3.5 py-3 text-xs text-amber-200">
                    Local password and OTP login are disabled and no OIDC/LDAP provider is active. Ask a server administrator to review System Settings.
                  </div>
                ) : (
                  <div
                    className="mb-3 rounded-xl border border-[var(--border-subtle)] px-3.5 py-2.5 text-xs text-[var(--on-surface-variant)]"
                    style={{ background: 'var(--surface-container-lowest)' }}
                  >
                    🔒 <strong className="text-[var(--on-surface)]">SSO-Only Policy Active:</strong> Local password and OTP authentication are disabled. Use your identity provider below to sign in.
                  </div>
                )}

                {oidcEnabled && (
                  <div
                    className={
                      allowPasswordLogin || allowOtpLogin || ldapEnabled
                        ? 'mt-5 pt-4 border-t border-[var(--border-subtle)] space-y-3'
                        : 'mt-2 space-y-3'
                    }
                  >
                    <button
                      type="button"
                      className={allowPasswordLogin || allowOtpLogin || ldapEnabled ? 'btn btn-ghost' : 'btn btn-primary'}
                      style={{
                        width: '100%',
                        padding: '0.75rem 1rem',
                        ...(allowPasswordLogin || allowOtpLogin || ldapEnabled
                          ? { borderColor: 'rgba(45, 212, 191, 0.35)', color: 'var(--primary)', fontWeight: 600 }
                          : { fontWeight: 600 }),
                      }}
                      onClick={() => {
                        window.location.href = `${api.getApiBase()}/api/v1/auth/oidc/login?redirect=%2Fdashboard`;
                      }}
                    >
                      🪪 Sign in with {oidcProviderName}
                    </button>
                  </div>
                )}
              </>
            )}
          </div>

          <p className="mt-4 text-center text-[11px] text-[var(--outline)]">
            Infra Vault · Zero-Trust Infrastructure Secrets Platform
          </p>
        </div>
      </section>
    </div>
  );
}
