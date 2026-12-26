'use client';

import AppPageHeader from '@/components/AppPageHeader';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import { getCredentialTypeDef } from '@/lib/credential-types';
import * as api from '@/lib/api';
import { useEffect, useState } from 'react';
import Link from 'next/link';

export default function DashboardPage() {
  const {
    accessToken,
    organizations,
    activeOrganization,
    projects,
    activeProject,
    switchOrganization,
    selectProject,
  } = useAuth();
  const { addToast } = useToast();

  const [summary, setSummary] = useState<api.VaultSummary | null>(null);
  const [orgSecretsCount, setOrgSecretsCount] = useState(0);
  const [receivedShares, setReceivedShares] = useState<api.ReceivedShareItem[]>([]);
  const [grantedShares, setGrantedShares] = useState<api.CredentialShareItem[]>([]);
  const [passports, setPassports] = useState<api.MachineIdentity[]>([]);
  const [auditEvents, setAuditEvents] = useState<api.AuditEntry[]>([]);
  const [chainStatus, setChainStatus] = useState<'present' | 'empty'>('empty');
  const [apiStatus, setApiStatus] = useState('checking…');
  const [apiVersion, setApiVersion] = useState('');
  const [redisStatus, setRedisStatus] = useState('');

  useEffect(() => {
    api
      .healthCheck()
      .then(h => {
        setApiStatus('online');
        setApiVersion(h.version);
        setRedisStatus(h.redis || 'connected');
      })
      .catch(() => setApiStatus('offline'));
  }, []);

  useEffect(() => {
    if (!accessToken || !activeOrganization?.id) return;

    api.listReceivedShares(accessToken).then(r => setReceivedShares(r.data || [])).catch(() => setReceivedShares([]));
    api.listGrantedShares(accessToken, activeProject?.id).then(r => setGrantedShares(r.data || [])).catch(() => setGrantedShares([]));
    api.listPassports(accessToken, activeOrganization.id).then(r => setPassports(r.data || [])).catch(() => setPassports([]));
    api.listOrgSecrets(accessToken, activeOrganization.id).then(r => setOrgSecretsCount((r.secrets || []).length)).catch(() => setOrgSecretsCount(0));

    api
      .listOrgAudit(accessToken, activeOrganization.id, 12, {
        projectId: activeProject?.id,
      })
      .then(r => {
        setAuditEvents(r.data || []);
        setChainStatus(r.chainStatus || 'empty');
      })
      .catch(() => {
        setAuditEvents([]);
        setChainStatus('empty');
      });

    if (activeProject?.id) {
      api.getVaultSummary(accessToken, activeProject.id).then(setSummary).catch(() => setSummary(null));
    } else {
      setSummary(null);
    }
  }, [accessToken, activeOrganization?.id, activeProject?.id]);

  const activeGrantedShares = grantedShares.filter(
    s => !s.revokedAt && new Date(s.expiresAt).getTime() > Date.now(),
  );
  const expiringSoonShares = activeGrantedShares.filter(s => {
    const diff = new Date(s.expiresAt).getTime() - Date.now();
    return diff > 0 && diff <= 48 * 3600 * 1000;
  });

  const activeIdentities = passports.filter(p => p.isActive).length;
  const totalEnvs = summary ? summary.environments.length : 0;
  const envEntries = summary ? Object.entries(summary.envCounts) : [];
  const maxEnvCount = envEntries.reduce((m, [, c]) => Math.max(m, c), 1);

  async function handleOrgSelect(orgId: string) {
    if (!orgId || orgId === activeOrganization?.id) return;
    try {
      await switchOrganization(orgId, null);
      addToast('Organization switched — choose a project below');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  return (
    <>
      <AppPageHeader
        kicker={`${activeOrganization?.name || 'Organization'}${activeProject ? ` › ${activeProject.name}` : ''}`}
        title="📊 Operations Dashboard"
        description="Executive view of organizations, project credentials, micro-shared access, machine identities, and HMAC audit integrity."
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <Link href="/vault" className="btn btn-primary">🔐 Open Vault</Link>
            <Link href="/shares" className="btn btn-ghost">🔗 Shared With Me ({receivedShares.length})</Link>
            <Link href="/projects" className="btn btn-ghost">🏢 Manage Orgs</Link>
          </div>
        }
      />

      {/* Organization -> Project Selector Strip */}
      <div
        className="card"
        style={{
          marginBottom: 'var(--space-lg)',
          padding: 'var(--space-lg)',
          background: 'linear-gradient(135deg, rgba(13, 148, 136, 0.08), rgba(22, 30, 44, 0.96))',
          borderColor: activeProject ? 'var(--border-subtle)' : 'rgba(45, 212, 191, 0.38)',
        }}
      >
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-md)', alignItems: 'flex-end', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-md)', flex: 1 }}>
            <div style={{ minWidth: 220, flex: '1 1 220px' }}>
              <label className="form-label" htmlFor="dash-org-select">1. Active Organization</label>
              <select
                id="dash-org-select"
                className="form-input"
                value={activeOrganization?.id || ''}
                onChange={e => handleOrgSelect(e.target.value)}
              >
                {organizations.map(org => (
                  <option key={org.id} value={org.id}>
                    🏢 {org.name} ({org.role})
                  </option>
                ))}
              </select>
            </div>
            <div style={{ minWidth: 240, flex: '1 1 240px' }}>
              <label className="form-label" htmlFor="dash-proj-select">2. Active Project</label>
              <select
                id="dash-proj-select"
                className="form-input"
                value={activeProject?.id || ''}
                onChange={e => {
                  selectProject(e.target.value || null);
                  if (e.target.value) addToast('Project selected');
                }}
              >
                <option value="">Select a project in {activeOrganization?.name || 'organization'}…</option>
                {projects.map(p => (
                  <option key={p.id} value={p.id}>
                    📁 {p.name} ({p.secretCount ?? 0} credentials)
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <Link href="/workspace" className="btn btn-ghost">🧭 Full Picker</Link>
            {activeProject && (
              <Link href="/vault" className="btn btn-primary">Manage Secrets →</Link>
            )}
          </div>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="stats-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(195px, 1fr))' }}>
        <div className="stat-card">
          <div className="stat-label">🏢 Organizations</div>
          <div className="stat-value">{organizations.length}</div>
          <div className="stat-delta neutral">{projects.length} project(s) in org</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🔐 Credentials</div>
          <div className="stat-value">{activeProject ? (summary?.totalCredentials ?? 0) : orgSecretsCount}</div>
          <div className="stat-delta neutral">
            {activeProject ? `${totalEnvs} envs in ${activeProject.name}` : `Across ${activeOrganization?.name || 'org'}`}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🔗 Micro-Shares</div>
          <div className="stat-value">{receivedShares.length}</div>
          <div className="stat-delta neutral">
            {activeGrantedShares.length} granted · {expiringSoonShares.length} expiring &lt;48h
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🤖 Machine Passports</div>
          <div className="stat-value">{activeIdentities}</div>
          <div className="stat-delta neutral">{passports.length} total identities</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🛡️ Security &amp; Health</div>
          <div className="stat-value" style={{ fontSize: '1rem', marginTop: 4 }}>
            <span className={`status-led ${apiStatus === 'online' ? 'active' : 'error'}`}>
              {apiStatus === 'online' ? `API v${apiVersion} · Redis ${redisStatus}` : 'API Offline'}
            </span>
          </div>
          <div className="stat-delta positive" style={{ marginTop: 8 }}>
            {chainStatus === 'present' ? '✓ HMAC Audit Chain Active' : 'Audit Chain Ready'}
          </div>
        </div>
      </div>

      {/* Main Analytics & Activity Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(310px, 1fr))', gap: 'var(--space-lg)', marginBottom: 'var(--space-lg)' }}>
        {/* Environment Breakdown */}
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
            <h3 style={{ fontSize: '1rem', margin: 0 }}>🌿 Credentials by Environment</h3>
            <Link href="/vault" className="btn btn-ghost" style={{ padding: '4px 10px', fontSize: '0.74rem' }}>Vault →</Link>
          </div>
          {!activeProject ? (
            <p style={{ color: 'var(--outline)', fontSize: '0.85rem' }}>
              Select a project above to inspect environment distribution (Development, Quality, Staging, Production).
            </p>
          ) : envEntries.length === 0 ? (
            <p style={{ color: 'var(--outline)', fontSize: '0.85rem' }}>
              No credentials stored in {activeProject.name} yet.
            </p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
              {envEntries.map(([env, count]) => {
                const pct = Math.round((count / maxEnvCount) * 100);
                return (
                  <div key={env}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', marginBottom: 4 }}>
                      <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>🌿 {env}</span>
                      <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary)' }}>{count}</span>
                    </div>
                    <div style={{ height: 7, borderRadius: 999, background: 'var(--surface-container-lowest)', overflow: 'hidden' }}>
                      <div style={{ width: `${pct}%`, height: '100%', background: 'linear-gradient(90deg, var(--primary-container), var(--primary))' }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Credential Types Mix */}
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 'var(--space-md)' }}>
            <h3 style={{ fontSize: '1rem', margin: 0 }}>🧩 Infrastructure Credential Mix</h3>
            <Link href="/vault" className="btn btn-ghost" style={{ padding: '4px 10px', fontSize: '0.74rem' }}>Add →</Link>
          </div>
          {summary && Object.keys(summary.typeCounts).length > 0 ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
              {Object.entries(summary.typeCounts).map(([typeId, count]) => {
                const def = getCredentialTypeDef(typeId);
                return (
                  <div key={typeId} style={{ display: 'flex', justifyContent: 'space-between', padding: '0.4rem 0', borderBottom: '1px solid var(--border-subtle)' }}>
                    <span style={{ fontSize: '0.84rem' }}>{def.emoji} {def.label}</span>
                    <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary)', fontWeight: 600 }}>{count}</span>
                  </div>
                );
              })}
            </div>
          ) : (
            <p style={{ color: 'var(--outline)', fontSize: '0.85rem' }}>
              Supports AWS, GCP, Azure, PostgreSQL, MySQL, Redis, Grafana, Kubernetes, SSH, TLS, API keys &amp; Env Vars.
            </p>
          )}
        </div>

        {/* Micro-Share Watch */}
        <div className="card">
          <div className="section-header">
            <div className="section-header-title">
              <h3 style={{ fontSize: '1rem', margin: 0 }}>Micro-Shared Credentials</h3>
            </div>
            <Link href="/shares" className="vault-scope-btn accent" style={{ textDecoration: 'none' }}>
              Open Shares →
            </Link>
          </div>
          {receivedShares.length === 0 && activeGrantedShares.length === 0 ? (
            <div className="empty-state" style={{ padding: 'var(--space-lg)' }}>
              <p style={{ color: 'var(--outline)', fontSize: '0.84rem', margin: 0 }}>
                No active micro-shares. Share any single credential with exact expiry from Vault Explorer.
              </p>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              {receivedShares.slice(0, 3).map(s => (
                <div key={s.shareId} className="surface-item" style={{ padding: '0.55rem 0.75rem', fontSize: '0.78rem' }}>
                  <div style={{ fontWeight: 600, color: '#fff', display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span>{s.credential.name}</span>
                    <span className="badge badge-primary">{s.permission}</span>
                  </div>
                  <div style={{ color: 'var(--outline)', fontSize: '0.72rem', marginTop: 2 }}>
                    {s.organization.name} › {s.project?.name || 'Default'} › {s.credential.environment}
                  </div>
                </div>
              ))}
              {activeGrantedShares.slice(0, 3).map(s => (
                <div key={s.id} className="surface-item" style={{ padding: '0.55rem 0.75rem', fontSize: '0.78rem' }}>
                  <div style={{ fontWeight: 600 }}>
                    {s.secret?.name} → {s.sharedWithUser.email}
                  </div>
                  <div style={{ color: 'var(--tertiary)', fontSize: '0.71rem', marginTop: 2 }}>
                    Expires: {new Date(s.expiresAt).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Live Audit Stream */}
      <div className="card">
        <div className="section-header">
          <div>
            <h3 style={{ fontSize: '1rem', margin: 0 }}>Recent Audit Activity</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--outline)', margin: 0, marginTop: 2 }}>
              Every read, write, rotation, share, login, and role update in {activeOrganization?.name || 'your organization'}.
            </p>
          </div>
          <Link href="/audit" className="vault-scope-btn" style={{ textDecoration: 'none' }}>
            View All Audit Logs →
          </Link>
        </div>
        {auditEvents.length === 0 ? (
          <div className="empty-state" style={{ padding: 'var(--space-lg)' }}>
            <p style={{ color: 'var(--outline)', fontSize: '0.84rem', margin: 0 }}>No audit events recorded yet.</p>
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Project</th>
                </tr>
              </thead>
              <tbody>
                {auditEvents.slice(0, 8).map(ev => (
                  <tr key={ev.id}>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--outline)' }}>
                      {new Date(ev.createdAt).toLocaleString()}
                    </td>
                    <td style={{ fontSize: '0.78rem' }}>{ev.actorEmail || ev.actorType}</td>
                    <td><span className="badge badge-primary">{ev.action}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>{ev.resourceId}</td>
                    <td style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)' }}>
                      {ev.project?.name || 'Org-wide'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
