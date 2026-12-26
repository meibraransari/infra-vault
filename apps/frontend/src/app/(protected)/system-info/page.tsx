'use client';

import AppPageHeader from '@/components/AppPageHeader';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import * as api from '@/lib/api';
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

function StatusPill({ status }: { status: 'HEALTHY' | 'DEGRADED' | 'ENABLED' | 'DISABLED' }) {
  const good = status === 'HEALTHY' || status === 'ENABLED';
  return (
    <span
      style={{
        fontSize: '0.68rem',
        fontWeight: 700,
        padding: '0.16rem 0.55rem',
        borderRadius: 999,
        fontFamily: 'var(--font-mono)',
        background: good ? 'rgba(16, 185, 129, 0.16)' : 'rgba(244, 63, 94, 0.16)',
        color: good ? '#34d399' : '#fb7185',
        border: good ? '1px solid rgba(16, 185, 129, 0.35)' : '1px solid rgba(244, 63, 94, 0.35)',
      }}
    >
      ● {status}
    </span>
  );
}

export default function SystemInfoPage() {
  const { accessToken } = useAuth();
  const { addToast } = useToast();
  const [info, setInfo] = useState<api.SystemInfoResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const loadInfo = useCallback(async () => {
    if (!accessToken) return;
    setLoading(true);
    try {
      const res = await api.getSystemInfo(accessToken);
      setInfo(res);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }, [accessToken, addToast]);

  useEffect(() => {
    void loadInfo();
  }, [loadInfo]);

  return (
    <>
      <AppPageHeader
        kicker="Cluster Telemetry & Versions"
        title="🖥️ System Info & Service Health"
        description="Inspect live container health, PostgreSQL 18, Redis, encryption engine telemetry, and active system control plane states."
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
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.8rem' }}>
          <div style={{ fontSize: '1.5rem' }}>{info?.overallStatus === 'DEGRADED' ? '⚠️' : '🟢'}</div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
              <h2 style={{ margin: 0, fontSize: '1.05rem' }}>Infra Vault Cluster Status</h2>
              {info && <StatusPill status={info.overallStatus} />}
            </div>
            <div style={{ fontSize: '0.76rem', color: 'var(--outline)', marginTop: 2 }}>
              {info ? `Last checked ${new Date(info.timestamp).toLocaleTimeString()} · Environment: ${info.services.api.environment}` : 'Probing backend services…'}
            </div>
          </div>
        </div>
        <button type="button" className="btn btn-ghost" onClick={() => void loadInfo()} disabled={loading}>
          🔄 {loading ? 'Checking…' : 'Refresh Health'}
        </button>
      </div>

      {/* Services Status Matrix */}
      {info && (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))',
            gap: 'var(--space-lg)',
          }}
        >
          {/* API Service */}
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0, fontSize: '1rem' }}>⚡ Control Plane API</h3>
              <StatusPill status={info.services.api.status} />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.55rem', fontSize: '0.8rem' }}>
              <div><div className="form-label">Service</div>{info.services.api.name}</div>
              <div><div className="form-label">API Version</div><code>v{info.services.api.version}</code></div>
              <div><div className="form-label">Node Runtime</div><code>{info.services.api.nodeVersion}</code></div>
              <div><div className="form-label">Platform</div><code>{info.services.api.platform}</code></div>
              <div><div className="form-label">Process Uptime</div>{formatUptime(info.services.api.uptimeSeconds)}</div>
              <div><div className="form-label">RAM (RSS / Heap)</div>{info.services.api.memoryMb.rss} / {info.services.api.memoryMb.heapUsed} MB</div>
            </div>
          </div>

          {/* PostgreSQL 18 */}
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0, fontSize: '1rem' }}>🐘 PostgreSQL Database</h3>
              <StatusPill status={info.services.database.status} />
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--on-surface-variant)', marginBottom: '0.6rem', fontFamily: 'var(--font-mono)' }}>
              {info.services.database.engine} · Ping: {info.services.database.latencyMs ?? '—'} ms
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '0.45rem', fontSize: '0.78rem' }}>
              <div style={{ padding: '0.45rem', borderRadius: 8, background: 'var(--surface-container-low)' }}>
                <div className="form-label" style={{ fontSize: '0.65rem' }}>Orgs</div>
                <strong>{info.services.database.counts.organizations}</strong>
              </div>
              <div style={{ padding: '0.45rem', borderRadius: 8, background: 'var(--surface-container-low)' }}>
                <div className="form-label" style={{ fontSize: '0.65rem' }}>Projects</div>
                <strong>{info.services.database.counts.projects}</strong>
              </div>
              <div style={{ padding: '0.45rem', borderRadius: 8, background: 'var(--surface-container-low)' }}>
                <div className="form-label" style={{ fontSize: '0.65rem' }}>Users</div>
                <strong>{info.services.database.counts.users}</strong>
              </div>
              <div style={{ padding: '0.45rem', borderRadius: 8, background: 'var(--surface-container-low)' }}>
                <div className="form-label" style={{ fontSize: '0.65rem' }}>Credentials</div>
                <strong>{info.services.database.counts.secrets}</strong>
              </div>
              <div style={{ padding: '0.45rem', borderRadius: 8, background: 'var(--surface-container-low)' }}>
                <div className="form-label" style={{ fontSize: '0.65rem' }}>Custom Roles</div>
                <strong>{info.services.database.counts.customRoles}</strong>
              </div>
              <div style={{ padding: '0.45rem', borderRadius: 8, background: 'var(--surface-container-low)' }}>
                <div className="form-label" style={{ fontSize: '0.65rem' }}>Settings</div>
                <strong>{info.services.database.counts.systemSettings}</strong>
              </div>
            </div>
          </div>

          {/* Redis & Caching */}
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0, fontSize: '1rem' }}>🧠 Redis Rate-Limit &amp; Cache</h3>
              <StatusPill status={info.services.redis.status} />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.55rem', fontSize: '0.8rem', marginBottom: 'var(--space-md)' }}>
              <div><div className="form-label">Ping Latency</div>{info.services.redis.latencyMs ?? '—'} ms</div>
              <div><div className="form-label">Audit Records</div>{info.services.database.counts.auditLogs}</div>
              <div><div className="form-label">Swagger Docs</div><StatusPill status={info.services.security.swaggerEnabled ? 'ENABLED' : 'DISABLED'} /></div>
              <div><div className="form-label">Log Level</div><code>{info.services.security.logLevel}</code></div>
            </div>
          </div>

          {/* Security & Encryption Engine */}
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
              <h3 style={{ margin: 0, fontSize: '1rem' }}>🔐 Encryption &amp; Auth Subsystems</h3>
              <StatusPill status={info.services.security.kekConfigured ? 'HEALTHY' : 'DEGRADED'} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', fontSize: '0.8rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--outline)' }}>Envelope Cipher</span>
                <code>{info.services.security.encryptionAlgorithm}</code>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--outline)' }}>HMAC Audit Signer</span>
                <strong>{info.services.security.hmacAuditChain ? 'Active' : 'Missing Key'}</strong>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--outline)' }}>Password Login</span>
                <strong>{info.services.security.allowPasswordLogin ? 'Enabled' : 'Disabled'}</strong>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--outline)' }}>SMTP Relay</span>
                <strong>{info.services.security.smtpConfigured ? 'Configured' : info.services.security.otpConsoleFallback ? 'Console OTP Fallback' : 'Disabled'}</strong>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
