'use client';

import AppPageHeader from '@/components/AppPageHeader';
import { IconActivity, IconCpu, IconLock, IconRefresh } from '@/components/kv-icons';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { EXPORT_MODES } from '@/lib/transfer-file';
import * as api from '@/lib/api';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import { useCallback, useEffect, useState } from 'react';

function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function StatusPill({ status }: { status: 'HEALTHY' | 'DEGRADED' | 'ENABLED' | 'DISABLED' | 'ENFORCED' | 'OPTIONAL' | 'MUTED' }) {
  const good = status === 'HEALTHY' || status === 'ENABLED' || status === 'ENFORCED';
  const warn = status === 'OPTIONAL' || status === 'MUTED';
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: '0.35rem',
        whiteSpace: 'nowrap',
        flexShrink: 0,
        fontSize: '0.68rem',
        fontWeight: 700,
        letterSpacing: '0.04em',
        padding: '0.2rem 0.65rem',
        borderRadius: 999,
        fontFamily: 'var(--font-mono)',
        background: good ? 'rgba(16, 185, 129, 0.16)' : warn ? 'rgba(245, 158, 11, 0.16)' : 'rgba(244, 63, 94, 0.16)',
        color: good ? '#34d399' : warn ? '#fbbf24' : '#fb7185',
        border: good ? '1px solid rgba(16, 185, 129, 0.35)' : warn ? '1px solid rgba(245, 158, 11, 0.35)' : '1px solid rgba(244, 63, 94, 0.35)',
      }}
    >
      <span
        aria-hidden
        style={{
          width: 6,
          height: 6,
          borderRadius: '50%',
          background: good ? '#34d399' : '#fb7185',
          display: 'inline-block',
        }}
      />
      {status}
    </span>
  );
}

function MetricRow({ label, value, mono = false }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: '1rem',
        padding: '0.5rem 0',
        borderBottom: '1px solid var(--border-subtle)',
        fontSize: '0.82rem',
      }}
    >
      <span style={{ color: 'var(--outline)', whiteSpace: 'nowrap' }}>{label}</span>
      <span
        style={{
          fontWeight: 600,
          fontFamily: mono ? 'var(--font-mono)' : undefined,
          textAlign: 'right',
          color: 'var(--on-surface)',
        }}
      >
        {value}
      </span>
    </div>
  );
}

function SystemInfo() {
  const { accessToken } = useAuth();
  const { addToast } = useToast();
  const [info, setInfo] = useState<api.SystemInfoResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const fetchInfo = useCallback(() => {
    if (!accessToken) return;
    api
      .getSystemInfo(accessToken)
      .then(setInfo)
      .catch((err: unknown) => addToast((err as Error).message, 'error'))
      .finally(() => setLoading(false));
  }, [accessToken, addToast]);

  useResetOnChange(accessToken, () => setLoading(Boolean(accessToken)));

  useEffect(() => {
    fetchInfo();
  }, [fetchInfo]);

  function handleRefresh() {
    if (!accessToken) return;
    setLoading(true);
    fetchInfo();
  }

  return (
    <>
      <AppPageHeader
        kicker="Cluster Telemetry & Versions"
        title="System Info & Service Health"
        icon={<IconCpu size={20} />}
        description="Inspect live container health, PostgreSQL 18, Redis, encryption engine telemetry, and active system control plane states."
        actions={
          <button
            type="button"
            className="vault-scope-btn accent"
            style={{ border: '1px solid rgba(45, 212, 191, 0.3)', padding: '0.45rem 0.85rem', fontSize: '0.8rem' }}
            onClick={handleRefresh}
            disabled={loading}
          >
            <IconRefresh size={14} />
            <span>{loading ? 'Checking…' : 'Refresh Health'}</span>
          </button>
        }
      />

      {/* Overall Health Header */}
      <div
        className="card"
        style={{
          marginBottom: 'var(--space-lg)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 'var(--space-md)',
          flexWrap: 'wrap',
          borderColor: info?.overallStatus === 'DEGRADED' ? 'rgba(244, 63, 94, 0.4)' : 'rgba(16, 185, 129, 0.32)',
          background: 'linear-gradient(135deg, rgba(16, 185, 129, 0.07), rgba(15, 23, 42, 0.92))',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem' }}>
          <div
            style={{
              width: 40,
              height: 40,
              borderRadius: 'var(--radius-md)',
              background: info?.overallStatus === 'DEGRADED' ? 'rgba(244, 63, 94, 0.16)' : 'rgba(16, 185, 129, 0.16)',
              border: info?.overallStatus === 'DEGRADED' ? '1px solid rgba(244, 63, 94, 0.35)' : '1px solid rgba(16, 185, 129, 0.35)',
              display: 'grid',
              placeItems: 'center',
              fontSize: '1.15rem',
              flexShrink: 0,
            }}
          >
            {info?.overallStatus === 'DEGRADED' ? '⚠️' : '🟢'}
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
              <h2 style={{ margin: 0, fontSize: '1.05rem' }}>Infra Vault Cluster Status</h2>
              {info && <StatusPill status={info.overallStatus} />}
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--outline)', marginTop: 3 }}>
              {info
                ? `Last checked ${new Date(info.timestamp).toLocaleTimeString()} · Environment: ${info.services.api.environment}`
                : 'Probing backend services…'}
            </div>
          </div>
        </div>
        <span className="badge badge-primary" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem' }}>
          {info ? `API v${info.services.api.version}` : 'Telemetry Live'}
        </span>
      </div>

      {/* Balanced 2x2 Services Status Grid */}
      {info && (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 420px), 1fr))',
            gap: 'var(--space-lg)',
          }}
        >
          {/* Control Plane API */}
          <div className="card">
            <div className="section-header">
              <div className="section-header-title">
                <span className="section-icon">
                  <IconActivity size={16} />
                </span>
                <h3 style={{ margin: 0, fontSize: '1rem' }}>Control Plane API</h3>
              </div>
              <StatusPill status={info.services.api.status} />
            </div>
            <div>
              <MetricRow label="Service Name" value={info.services.api.name} />
              <MetricRow label="API Version" value={`v${info.services.api.version}`} mono />
              <MetricRow label="Node Runtime" value={info.services.api.nodeVersion} mono />
              <MetricRow label="Host Platform" value={info.services.api.platform} mono />
              <MetricRow label="Process Uptime" value={formatUptime(info.services.api.uptimeSeconds)} mono />
              <MetricRow
                label="Memory Usage (RSS / Heap)"
                value={`${info.services.api.memoryMb.rss} MB / ${info.services.api.memoryMb.heapUsed} MB`}
                mono
              />
            </div>
          </div>

          {/* PostgreSQL 18 */}
          <div className="card">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '0.75rem',
                paddingBottom: 'var(--space-sm)',
                marginBottom: 'var(--space-sm)',
                borderBottom: '1px solid var(--border-subtle)',
              }}
            >
              <h3 style={{ margin: 0, fontSize: '1rem' }}>🐘 PostgreSQL Database</h3>
              <StatusPill status={info.services.database.status} />
            </div>

            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '0.5rem',
                fontSize: '0.78rem',
                fontFamily: 'var(--font-mono)',
                color: 'var(--on-surface-variant)',
                marginBottom: 'var(--space-md)',
              }}
            >
              <span>{info.services.database.engine}</span>
              <span className="badge badge-primary" style={{ whiteSpace: 'nowrap' }}>
                Ping: {info.services.database.latencyMs ?? '—'} ms
              </span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: '0.55rem' }}>
              {[
                { label: 'Orgs', count: info.services.database.counts.organizations },
                { label: 'Projects', count: info.services.database.counts.projects },
                { label: 'Users', count: info.services.database.counts.users },
                { label: 'Credentials', count: info.services.database.counts.secrets },
                { label: 'Custom Roles', count: info.services.database.counts.customRoles },
                { label: 'Settings', count: info.services.database.counts.systemSettings },
                { label: 'Active Sessions', count: info.services.database.counts.activeSessions ?? 0 },
                { label: 'TOTP 2FA Users', count: info.services.database.counts.totpEnrolledUsers ?? 0 },
              ].map(tile => (
                <div
                  key={tile.label}
                  style={{
                    padding: '0.6rem 0.7rem',
                    borderRadius: 'var(--radius-md)',
                    background: 'var(--surface-container-low)',
                    border: '1px solid var(--border-subtle)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.2rem',
                  }}
                >
                  <span style={{ fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.05em', color: 'var(--outline)', whiteSpace: 'nowrap' }}>
                    {tile.label}
                  </span>
                  <strong style={{ fontSize: '1.15rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface)' }}>
                    {tile.count}
                  </strong>
                </div>
              ))}
            </div>
          </div>

          {/* Web Frontend Container */}
          {info.services.web && (
            <div className="card">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: '0.75rem',
                  paddingBottom: 'var(--space-sm)',
                  marginBottom: 'var(--space-xs)',
                  borderBottom: '1px solid var(--border-subtle)',
                }}
              >
                <h3 style={{ margin: 0, fontSize: '1rem' }}>🌐 Web Frontend (infra_vault_web)</h3>
                <StatusPill status={info.services.web.status} />
              </div>
              <div>
                <MetricRow label="Next.js Probe Latency" value={`${info.services.web.latencyMs ?? '—'} ms`} mono />
                <MetricRow label="Container Port" value={`:${info.services.web.port}`} mono />
                <MetricRow
                  label="Container Console Logging"
                  value={<StatusPill status={info.services.web.consoleLogEnabled ? 'ENABLED' : 'MUTED'} />}
                />
                <MetricRow label="Active Log Level" value={info.services.web.logLevel} mono />
              </div>
            </div>
          )}

          {/* 2FA, Session & IP Guardrails */}
          <div className="card">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '0.75rem',
                paddingBottom: 'var(--space-sm)',
                marginBottom: 'var(--space-xs)',
                borderBottom: '1px solid var(--border-subtle)',
              }}
            >
              <h3 style={{ margin: 0, fontSize: '1rem' }}>📱 2FA, Session &amp; IP Guardrails</h3>
              <StatusPill status={info.services.security.requireTotp2fa ? 'ENFORCED' : 'OPTIONAL'} />
            </div>
            <div>
              <MetricRow
                label="Authenticator App 2FA (TOTP)"
                value={<StatusPill status={info.services.security.requireTotp2fa ? 'ENFORCED' : 'OPTIONAL'} />}
              />
              <MetricRow
                label="TOTP Enrolled Operators"
                value={`${info.services.database.counts.totpEnrolledUsers ?? 0} / ${info.services.database.counts.users}`}
                mono
              />
              <MetricRow label="Live Operator Sessions" value={info.services.database.counts.activeSessions ?? 0} mono />
              <MetricRow
                label="Global IP Restriction"
                value={
                  info.services.security.globalIpRestrictionEnabled
                    ? `Active (${info.services.security.globalAllowedIpCount ?? 0} CIDRs)`
                    : 'Disabled'
                }
              />
              <MetricRow
                label="Incident Freeze Mode"
                value={<StatusPill status={info.services.security.vaultReadOnlyMode ? 'MUTED' : 'DISABLED'} />}
              />
              <MetricRow
                label="JWT Access TTL / Trusted Proxies"
                value={`${info.services.security.accessTokenTtlMinutes ?? 1440}m · ${info.services.security.trustedProxies || 'loopback'}`}
                mono
              />
            </div>
          </div>

          {/* Redis & Caching */}
          <div className="card">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '0.75rem',
                paddingBottom: 'var(--space-sm)',
                marginBottom: 'var(--space-xs)',
                borderBottom: '1px solid var(--border-subtle)',
              }}
            >
              <h3 style={{ margin: 0, fontSize: '1rem' }}>🧠 Redis Cache &amp; Control Plane</h3>
              <StatusPill status={info.services.redis.status} />
            </div>
            <div>
              <MetricRow label="Redis Ping Latency" value={`${info.services.redis.latencyMs ?? '—'} ms`} mono />
              <MetricRow label="Audit Chain Records" value={info.services.database.counts.auditLogs} mono />
              <MetricRow
                label="Swagger OpenAPI UI"
                value={<StatusPill status={info.services.security.swaggerEnabled ? 'ENABLED' : 'DISABLED'} />}
              />
              <MetricRow label="Console Log Level" value={info.services.security.logLevel} mono />
            </div>
          </div>

          {/* Encryption & Auth Subsystems */}
          <div className="card">
            <div className="section-header">
              <div className="section-header-title">
                <span className="section-icon">
                  <IconLock size={16} />
                </span>
                <h3 style={{ margin: 0, fontSize: '1rem' }}>Encryption &amp; Auth Subsystems</h3>
              </div>
              <StatusPill status={info.services.security.kekConfigured ? 'HEALTHY' : 'DEGRADED'} />
            </div>
            <div>
              <MetricRow label="Envelope Cipher" value={info.services.security.encryptionAlgorithm} mono />
              <MetricRow
                label="HMAC Audit Signer"
                value={
                  info.services.security.hmacAuditChain
                    ? info.services.security.dedicatedAuditHmacSecret
                      ? 'Active (Dedicated Secret)'
                      : 'Active (Domain-Separated Subkey)'
                    : 'Missing Key'
                }
              />
              <MetricRow label="Password Login" value={info.services.security.allowPasswordLogin ? 'Enabled' : 'Disabled'} />
              <MetricRow
                label="Email OTP / Code Login"
                value={info.services.security.allowOtpLogin === false ? 'Disabled' : 'Enabled'}
              />
              <MetricRow
                label="OIDC Single Sign-On"
                value={info.services.security.oidcEnabled ? 'Enabled' : 'Disabled'}
              />
              <MetricRow
                label="LDAP / Active Directory"
                value={info.services.security.ldapEnabled ? 'Enabled' : 'Disabled'}
              />
              <MetricRow
                label="Require Offline TOTP 2FA"
                value={info.services.security.requireTotp2fa ? 'Enforced' : 'Optional'}
              />
              <MetricRow
                label="Container Console Logging"
                value={info.services.security.enableConsoleLog === false ? 'Muted' : 'Enabled'}
              />
              <MetricRow
                label="Password &amp; Brute-Force Policy"
                value={`Min ${info.services.security.minPasswordLength ?? 8} chars · Lock ${info.services.security.maxFailedLoginAttempts ?? 5} fails / ${info.services.security.lockoutMinutes ?? 15}m`}
                mono
              />
              <MetricRow
                label="Idle Auto-Logout"
                value={
                  (info.services.security.sessionIdleTimeoutMinutes ?? 60) > 0
                    ? `${info.services.security.sessionIdleTimeoutMinutes ?? 60} min`
                    : 'Disabled'
                }
                mono
              />
              <MetricRow
                label="Global IP Restriction"
                value={
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem' }}>
                    <StatusPill status={info.services.security.globalIpRestrictionEnabled ? 'ENABLED' : 'DISABLED'} />
                    {typeof info.services.security.globalAllowedIpCount === 'number' && (
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--outline)' }}>
                        ({info.services.security.globalAllowedIpCount} rules)
                      </span>
                    )}
                  </span>
                }
              />
              <MetricRow
                label="SMTP Provider"
                value={info.services.security.smtpProvider || 'CUSTOM'}
                mono
              />
              <MetricRow
                label="SMTP &amp; OTP Delivery"
                value={
                  info.services.security.smtpConfigured
                    ? info.services.api.environment === 'production'
                      ? 'SMTP Mail Only (Prod)'
                      : 'SMTP + Dev API Log'
                    : info.services.api.environment === 'production'
                      ? 'SMTP Required (Prod — Logs Blocked)'
                      : info.services.security.otpConsoleFallback
                        ? 'Dev API Log Only'
                        : 'Disabled'
                }
              />
              <MetricRow
                label="External Burn Links"
                value={
                  info.services.security.allowExternalShareLinks === false
                    ? 'Blocked Globally'
                    : `Enabled · Max ${info.services.security.maxExternalShareViews ?? 10} views${info.services.security.requireExternalSharePin ? ' · PIN Required' : ''}`
                }
                mono
              />
              {info.services.security.credentialExportMode && (
                <MetricRow label="Credential Exports" value={EXPORT_MODES[info.services.security.credentialExportMode]} mono />
              )}
              <MetricRow
                label="Machine Passport Guardrails"
                value={`${info.services.security.requirePassportIpAllowlist ? 'IP Allowlist Mandatory' : 'IP Optional'} · Max JWT ${info.services.security.maxPassportTokenTtl ?? '24h'}`}
                mono
              />
              <MetricRow
                label="JIT Elevation Ceiling"
                value={`Max ${info.services.security.maxJitDurationHours ?? 168}h · ${info.services.security.allowSelfJitApproval === false ? 'Dual-Control' : 'Self-Approve On'}`}
                mono
              />
              <MetricRow
                label="Vault Trash &amp; Daily Digest"
                value={`${(info.services.security.trashRetentionDays ?? 30) > 0 ? `Purge >${info.services.security.trashRetentionDays ?? 30}d` : 'Keep Trash Forever'} · Digest ${info.services.security.enableScheduledSecurityDigest === false ? 'Manual Only' : 'Daily Auto'}`}
                mono
              />
            </div>
          </div>
        </div>
      )}
    </>
  );
}

export default function SystemInfoPage() {
  const { user } = useAuth();
  if (user?.isPlatformAdmin) return <SystemInfo />;
  return (
    <>
      <AppPageHeader
        kicker="Cluster Telemetry & Versions"
        title="System Info & Service Health"
        icon={<IconCpu size={20} />}
        description="Server details are available to platform administrators only."
      />
      <div className="card">
        <p style={{ margin: 0, color: 'var(--outline)' }}>
          Ask a platform administrator if you need the state of this installation.
        </p>
      </div>
    </>
  );
}
