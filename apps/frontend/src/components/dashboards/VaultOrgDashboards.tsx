'use client';

import { BarChart, CHART_PALETTE, DonutPieChart, TrendAreaChart } from '@/components/Charts';
import TransferStats from '@/components/dashboards/TransferStats';
import OrgAvatar from '@/components/OrgAvatar';
import { useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import { FolderInlineLabel, VaultFolderIcon } from '@/components/kv-icons';
import { getCredentialTypeDef } from '@/lib/credential-types';
import * as api from '@/lib/api';
import { useNow } from '@/lib/use-now';
import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';

function useOrgAnalytics(accessToken: string | null, orgId?: string, projectId?: string) {
  const [data, setData] = useState<api.OrganizationAnalyticsResponse | null>(null);

  useEffect(() => {
    if (!accessToken || !orgId) return;
    api
      .getOrganizationAnalytics(accessToken, orgId, projectId)
      .then(setData)
      .catch(() => setData(null));
  }, [accessToken, orgId, projectId]);

  return data;
}

/* ───────────────────────────────────────────────────────────────────────────
 * 1. Org & Project Workspace Dashboard (/workspace?tab=dashboard)
 * ────────────────────────────────────────────────────────────────────────── */
export function WorkspacePageDashboard({
  accessToken,
  organizations,
  activeOrganization,
  activeProject,
  onSelectProject,
  onOpenVault,
}: {
  accessToken: string | null;
  organizations: api.OrganizationSummary[];
  activeOrganization: api.OrganizationSummary | null;
  activeProject: api.ProjectSummary | null;
  onSelectProject: (projectId: string | null) => void;
  onOpenVault: (orgId: string, projectId: string) => void;
}) {
  const [viewMode, setViewMode] = useViewMode('infravault_view_workspace_dash', 'card');
  const analytics = useOrgAnalytics(accessToken, activeOrganization?.id);

  const portfolio = analytics?.portfolio;
  const orgRows = portfolio?.organizations || organizations.map(o => ({
    id: o.id,
    name: o.name,
    slug: o.slug || '',
    icon: o.icon,
    role: o.customRoleName || o.role,
    projectsCount: (o.projects || []).length,
    secretsCount: o.counts?.secrets ?? (o.projects || []).reduce((s, p) => s + (p.secretCount || 0), 0),
    membersCount: o.counts?.memberships ?? 1,
    sharesCount: o.counts?.credentialShares ?? 0,
  }));

  const projRows = useMemo(() => analytics?.vault.byProject || [], [analytics]);

  const criticalityPie = useMemo(() => {
    const map = new Map<string, number>();
    for (const p of projRows) {
      const crit = String(p.metadata?.criticality || 'MEDIUM').toUpperCase();
      map.set(crit, (map.get(crit) || 0) + 1);
    }
    const colors: Record<string, string> = {
      CRITICAL: '#fb7185',
      HIGH: '#f59e0b',
      MEDIUM: '#2dd4bf',
      LOW: '#38bdf8',
    };
    return Array.from(map.entries()).map(([label, value], i) => ({
      label,
      value,
      color: colors[label] || CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [projRows]);

  const secretsByProjectBar = useMemo(
    () =>
      projRows.slice(0, 8).map((p, i) => ({
        label: p.name,
        value: p.secretCount,
        hint: `${p.secretCount} keys · ${p.envCount} envs · ${p.folderCount} folders`,
        color: CHART_PALETTE[i % CHART_PALETTE.length],
      })),
    [projRows],
  );

  const trendLabels = (analytics?.audit.dailyTrends || []).map(d => d.label);
  const trendSeries = [
    { key: 'auditTotal', label: 'Workspace Activity', color: '#2dd4bf', values: (analytics?.audit.dailyTrends || []).map(d => d.auditTotal) },
    { key: 'writes', label: 'Secret Writes', color: '#38bdf8', values: (analytics?.audit.dailyTrends || []).map(d => d.writes) },
    { key: 'reads', label: 'Secret Reads', color: '#a78bfa', values: (analytics?.audit.dailyTrends || []).map(d => d.reads) },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          Workspace analytics across <strong>{orgRows.length}</strong> organizations and <strong>{projRows.length}</strong> projects in {activeOrganization?.name || 'org'}.
        </div>
        <ViewModeToggle value={viewMode} onChange={setViewMode} />
      </div>

      <div className="stats-grid" style={{ marginBottom: 0 }}>
        <div className="stat-card">
          <div className="stat-label">🏢 Total Organizations</div>
          <div className="stat-value">{portfolio?.totalOrganizations ?? orgRows.length}</div>
          <div className="stat-delta neutral">Your workspace memberships</div>
        </div>
        <div className="stat-card">
          <div className="stat-label"><FolderInlineLabel>Total Projects</FolderInlineLabel></div>
          <div className="stat-value">{portfolio?.totalProjects ?? projRows.length}</div>
          <div className="stat-delta neutral">{projRows.length} in active org</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🔐 Portfolio Credentials</div>
          <div className="stat-value">{portfolio?.totalSecrets ?? 0}</div>
          <div className="stat-delta positive">{analytics?.vault.secretsCount ?? 0} in {activeOrganization?.name}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">👥 Active Org Members</div>
          <div className="stat-value">{analytics?.access.membersCount ?? 0}</div>
          <div className="stat-delta neutral">{analytics?.access.customRolesCount ?? 0} custom RBAC roles</div>
        </div>
      </div>

      <TrendAreaChart
        title="📈 Workspace & Project Activity Trend (14 Days)"
        subtitle={`Daily operations, secret writes, and reads across ${activeOrganization?.name || 'organization'}`}
        labels={trendLabels}
        series={trendSeries}
      />

      <div className="charts-grid-2">
        <DonutPieChart
          title="🎯 Projects by Criticality Tier"
          subtitle="Distribution of project SLA & security tiers"
          data={criticalityPie}
          centerLabel="Projects"
        />
        <BarChart
          title="📊 Credentials per Project"
          subtitle="Top projects by stored credential volume"
          data={secretsByProjectBar}
          orientation="horizontal"
        />
      </div>

      <div className="card">
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <h3 style={{ fontSize: '1rem', margin: 0 }}>
            <FolderInlineLabel size="sm" open>Projects in {activeOrganization?.name || 'Organization'}</FolderInlineLabel>
          </h3>
          <span className="badge badge-primary">{projRows.length} projects</span>
        </div>

        {viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {projRows.map(p => (
              <div
                key={p.id}
                className="surface-item"
                style={{
                  padding: '0.9rem',
                  borderColor: activeProject?.id === p.id ? 'rgba(45, 212, 191, 0.45)' : undefined,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.45rem',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                  <span style={{ fontWeight: 700, color: '#fff', display: 'inline-flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                    <VaultFolderIcon size="xs" open={activeProject?.id === p.id} active={activeProject?.id === p.id} />
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{p.name}</span>
                  </span>
                  <span className="badge badge-primary">{String(p.metadata?.criticality || 'MEDIUM')}</span>
                </div>
                <div style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: '0.4rem' }}>
                  <span>🔑 {p.secretCount} keys · 🌿 {p.envCount} envs ·</span>
                  <FolderInlineLabel size="xs" open>{p.folderCount} folders</FolderInlineLabel>
                </div>
                <div style={{ display: 'flex', gap: '0.4rem', marginTop: 4 }}>
                  <button type="button" className="btn btn-ghost" style={{ flex: 1, padding: '0.3rem 0.5rem', fontSize: '0.74rem' }} onClick={() => onSelectProject(p.id)}>
                    Select
                  </button>
                  <button type="button" className="btn btn-primary" style={{ flex: 1, padding: '0.3rem 0.5rem', fontSize: '0.74rem' }} onClick={() => activeOrganization && onOpenVault(activeOrganization.id, p.id)}>
                    Open Vault →
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Project</th>
                  <th>Criticality</th>
                  <th>Keys</th>
                  <th>Envs</th>
                  <th>Folders</th>
                  <th>Shares</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {projRows.map(p => (
                  <tr key={p.id} style={{ cursor: 'default' }}>
                    <td style={{ fontWeight: 600, color: '#fff' }}>
                      <FolderInlineLabel size="xs" open={activeProject?.id === p.id} active={activeProject?.id === p.id}>
                        {p.name}
                      </FolderInlineLabel>
                    </td>
                    <td><span className="badge badge-primary">{String(p.metadata?.criticality || 'MEDIUM')}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary)', fontWeight: 700 }}>{p.secretCount}</td>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>{p.envCount}</td>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>{p.folderCount}</td>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>{p.shareCount}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button type="button" className="btn btn-primary" style={{ padding: '0.26rem 0.6rem', fontSize: '0.74rem' }} onClick={() => activeOrganization && onOpenVault(activeOrganization.id, p.id)}>
                        Open Vault →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────────────────────
 * 2. Vault Explorer Dashboard (/vault?tab=dashboard)
 * ────────────────────────────────────────────────────────────────────────── */
export function VaultPageDashboard({
  accessToken,
  activeOrganization,
  activeProject,
  credentials,
  environments,
  folders,
  onSelectEnvironment,
}: {
  accessToken: string | null;
  activeOrganization: api.OrganizationSummary | null;
  activeProject: api.ProjectSummary | null;
  credentials: api.SecretMeta[];
  environments: api.VaultEnvironmentItem[];
  folders: api.VaultFolderItem[];
  onSelectEnvironment: (envSlug: string) => void;
}) {
  const [viewMode, setViewMode] = useViewMode('infravault_view_vault_dash', 'card');
  const analytics = useOrgAnalytics(accessToken, activeOrganization?.id, activeProject?.id);

  const typePie = useMemo(() => {
    const source = analytics?.vault.byCredentialType || [];
    return source.slice(0, 8).map((t, i) => {
      const def = getCredentialTypeDef(t.type);
      return {
        label: `${def.emoji} ${def.label}`,
        value: t.count,
        color: CHART_PALETTE[i % CHART_PALETTE.length],
      };
    });
  }, [analytics]);

  const envBar = useMemo(
    () =>
      (analytics?.vault.byEnvironment || []).map((e, i) => ({
        label: `${e.isProtected ? '🛡️ ' : '🌿 '}${e.slug}`,
        value: e.count,
        hint: `${e.count} keys · ${e.folders} folders`,
        color: e.isProtected ? '#f59e0b' : CHART_PALETTE[i % CHART_PALETTE.length],
      })),
    [analytics],
  );

  const categoryBar = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of analytics?.vault.byCredentialType || []) {
      const def = getCredentialTypeDef(item.type);
      const label = def.category.toUpperCase();
      map.set(label, (map.get(label) || 0) + item.count);
    }
    return Array.from(map.entries()).map(([label, value], i) => ({
      label,
      value,
      color: CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [analytics]);

  const trendLabels = (analytics?.audit.dailyTrends || []).map(d => d.label);
  const vaultTrends = [
    { key: 'writes', label: 'Secret Writes & Rotations', color: '#2dd4bf', values: (analytics?.audit.dailyTrends || []).map(d => d.writes) },
    { key: 'reads', label: 'Decrypted Reads', color: '#38bdf8', values: (analytics?.audit.dailyTrends || []).map(d => d.reads) },
    { key: 'shares', label: 'Shares Granted', color: '#f59e0b', values: (analytics?.audit.dailyTrends || []).map(d => d.shares) },
  ];

  const v = analytics?.vault;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          Vault telemetry for <strong>{activeProject ? activeProject.name : activeOrganization?.name || 'Organization'}</strong> ({environments.length} environments in current project, {folders.length} folders in current env).
        </div>
        <ViewModeToggle value={viewMode} onChange={setViewMode} />
      </div>

      <div className="stats-grid" style={{ marginBottom: 0 }}>
        <div className="stat-card">
          <div className="stat-label">🔐 Stored Credentials</div>
          <div className="stat-value">{v?.secretsCount ?? credentials.length}</div>
          <div className="stat-delta positive">AES-256-GCM envelope encrypted</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">📜 Secret Versions</div>
          <div className="stat-value">{v?.versionsCount ?? 0}</div>
          <div className="stat-delta neutral">{v?.multiVersionSecretsCount ?? 0} multi-version rotated keys</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              <span>🌿 Envs &amp;</span>
              <VaultFolderIcon size="xs" open />
              <span>Folders</span>
            </span>
          </div>
          <div className="stat-value">{v?.environmentsCount ?? environments.length} / {v?.foldersCount ?? folders.length}</div>
          <div className="stat-delta neutral">{v?.protectedEnvSecretsCount ?? 0} keys in protected envs</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🧩 Active Cred Types</div>
          <div className="stat-value">{v?.byCredentialType.length ?? 0}</div>
          <div className="stat-delta neutral">Out of 35 supported types</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🔄 Rotation Cadence</div>
          <div className="stat-value">{(v?.rotationOverdueCount ?? 0) + (v?.rotationDueSoonCount ?? 0)}</div>
          <div className={`stat-delta ${(v?.rotationOverdueCount ?? 0) > 0 ? 'negative' : 'neutral'}`}>
            {v?.rotationOverdueCount ?? 0} overdue · {v?.rotationDueSoonCount ?? 0} due &lt;14d
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🗑️ Recycle Bin &amp; Retention</div>
          <div className="stat-value">{v?.trashCount ?? 0}</div>
          <div className="stat-delta neutral">
            {(analytics?.governance?.trashRetentionDays ?? 30) > 0
              ? `Auto-purge after ${analytics?.governance?.trashRetentionDays ?? 30}d`
              : 'Auto-purge disabled'}
          </div>
        </div>
        <TransferStats analytics={analytics} />
      </div>

      {analytics?.governance?.vaultReadOnlyMode && (
        <div className="card" style={{ borderColor: 'rgba(244, 63, 94, 0.4)', background: 'rgba(244, 63, 94, 0.08)', fontSize: '0.83rem', color: '#fda4af' }}>
          ❄️ <strong>Incident Read-Only Freeze Mode Active:</strong> Vault mutations and new share grants are temporarily paused across the control plane.
        </div>
      )}

      <TrendAreaChart
        title="📈 Secret Writes, Rotations & Decrypted Reads (14 Days)"
        subtitle="Tracks vault secret mutations, rotations, reads, and share events"
        labels={trendLabels}
        series={vaultTrends}
      />

      <div className="charts-grid-3">
        <DonutPieChart
          title="🧩 Top Credential Types"
          subtitle="Breakdown by secret schema type"
          data={typePie}
          centerLabel="Keys"
          variant="donut"
        />
        <BarChart
          title="🌿 Keys by Environment"
          subtitle="Secret count per deployment environment"
          data={envBar}
          orientation="horizontal"
        />
        <BarChart
          title="🏷️ Categories Distribution"
          subtitle="Cloud, Database, DevOps, Access & App"
          data={categoryBar}
          orientation="vertical"
        />
      </div>

      <div className="card">
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <h3 style={{ fontSize: '1rem', margin: 0 }}>🔑 Credentials Inventory Snapshot ({credentials.length} in current view)</h3>
          <button type="button" className="btn btn-primary" style={{ padding: '0.32rem 0.7rem', fontSize: '0.75rem' }} onClick={() => onSelectEnvironment(environments[0]?.slug || 'development')}>
            Open Vault Explorer →
          </button>
        </div>

        {credentials.length === 0 ? (
          <div className="chart-empty">No credentials loaded in the currently selected environment/folder scope.</div>
        ) : viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {credentials.slice(0, 12).map(sec => {
              const def = getCredentialTypeDef(sec.credentialType);
              return (
                <div key={sec.id} className="surface-item" style={{ padding: '0.85rem', display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                    <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: '#fff', fontSize: '0.83rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {def.emoji} {sec.name}
                    </span>
                    <span className="badge badge-primary">v{sec.version}</span>
                  </div>
                  <div style={{ fontSize: '0.74rem', color: 'var(--on-surface-variant)', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                    <span>🌿 {sec.environment}</span>
                    {sec.folderPath && (
                      <>
                        <span>›</span>
                        <FolderInlineLabel size="xs" open>{sec.folderPath}</FolderInlineLabel>
                      </>
                    )}
                  </div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--outline)', display: 'flex', justifyContent: 'space-between' }}>
                    <span>{def.label}</span>
                    <span>{sec.isShared ? '🔗 Shared' : 'Private'}</span>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Credential</th>
                  <th>Type</th>
                  <th>Environment</th>
                  <th>Folder</th>
                  <th>Version</th>
                  <th>Sharing</th>
                </tr>
              </thead>
              <tbody>
                {credentials.slice(0, 20).map(sec => {
                  const def = getCredentialTypeDef(sec.credentialType);
                  return (
                    <tr key={sec.id} style={{ cursor: 'default' }}>
                      <td className="secret-name">{sec.name}</td>
                      <td>{def.emoji} {def.label}</td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>{sec.environment}</td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>{sec.folderPath || '—'}</td>
                      <td><span className="badge badge-primary">v{sec.version}</span></td>
                      <td style={{ fontSize: '0.75rem' }}>{sec.isShared ? `🔗 ${sec.sharedCount || 1} share(s)` : 'Private'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────────────────────
 * 3. Shared Credentials & Folders Dashboard (/shares?tab=dashboard)
 * ────────────────────────────────────────────────────────────────────────── */
export function SharesPageDashboard({
  accessToken,
  activeOrganization,
  received,
  receivedFolders,
  granted,
  grantedFolders,
}: {
  accessToken: string | null;
  activeOrganization: api.OrganizationSummary | null;
  received: api.ReceivedShareItem[];
  receivedFolders: api.ReceivedFolderShareItem[];
  granted: api.CredentialShareItem[];
  grantedFolders: api.FolderShareItem[];
}) {
  const [viewMode, setViewMode] = useViewMode('infravault_view_shares_dash', 'card');
  const analytics = useOrgAnalytics(accessToken, activeOrganization?.id);

  const now = useNow();
  const activeGranted = granted.filter(s => !s.revokedAt && new Date(s.expiresAt).getTime() > now);
  const expiredOrRevoked = granted.length - activeGranted.length;
  const expiringBuckets = useMemo(() => {
    let h24 = 0;
    let d7 = 0;
    let d30 = 0;
    let later = 0;
    for (const s of activeGranted) {
      const diff = new Date(s.expiresAt).getTime() - now;
      if (diff <= 24 * 3600 * 1000) h24++;
      else if (diff <= 7 * 24 * 3600 * 1000) d7++;
      else if (diff <= 30 * 24 * 3600 * 1000) d30++;
      else later++;
    }
    return [
      { label: '< 24 Hours', value: h24, color: '#fb7185' },
      { label: '1 - 7 Days', value: d7, color: '#f59e0b' },
      { label: '7 - 30 Days', value: d30, color: '#38bdf8' },
      { label: '30+ Days', value: later, color: '#2dd4bf' },
    ];
  }, [activeGranted, now]);

  const permissionPie = [
    { label: 'READ Only', value: analytics?.shares.readVsWrite.read ?? 0, color: '#2dd4bf' },
    { label: 'WRITE Access', value: analytics?.shares.readVsWrite.write ?? 0, color: '#f59e0b' },
    { label: 'Revoked / Expired', value: expiredOrRevoked, color: '#64748b' },
  ];

  const shareTrendLabels = (analytics?.audit.dailyTrends || []).map(d => d.label);
  const shareTrendSeries = [
    { key: 'shares', label: 'Shares Granted', color: '#2dd4bf', values: (analytics?.audit.dailyTrends || []).map(d => d.shares) },
    { key: 'reads', label: 'Accesses & Reveals', color: '#a78bfa', values: (analytics?.audit.dailyTrends || []).map(d => d.reads) },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          Micro-share governance, expiry timeline, folder grants, and external burn-after-reading links.
        </div>
        <ViewModeToggle value={viewMode} onChange={setViewMode} />
      </div>

      <div className="stats-grid" style={{ marginBottom: 0 }}>
        <div className="stat-card">
          <div className="stat-label">📥 Shared With Me</div>
          <div className="stat-value">{received.length + receivedFolders.length + (analytics?.shares.receivedScopeCount ?? 0)}</div>
          <div className="stat-delta neutral">
            {received.length} keys · {receivedFolders.length} folders · {analytics?.shares.receivedScopeCount ?? 0} scopes
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">📤 Active Org Grants</div>
          <div className="stat-value">
            {activeGranted.length +
              grantedFolders.filter(f => !f.revokedAt && new Date(f.expiresAt).getTime() > now).length +
              (analytics?.shares.scopeSharesActive ?? 0)}
          </div>
          <div className="stat-delta neutral">
            {analytics?.shares.scopeSharesActive ?? 0} scope grants · {analytics?.shares.expiringSoon48h ?? 0} expiring &lt;48h
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🔥 External Burn Links</div>
          <div className="stat-value">{analytics?.shares.externalLinksActive ?? 0}</div>
          <div className="stat-delta neutral">{analytics?.shares.externalLinksTotalViews ?? 0} total views recorded</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">⚖️ Permission Split</div>
          <div className="stat-value">{analytics?.shares.readVsWrite.read ?? 0}R / {analytics?.shares.readVsWrite.write ?? 0}W</div>
          <div className="stat-delta positive">Least-privilege READ default</div>
        </div>
      </div>

      <TrendAreaChart
        title="📈 Sharing & Access Velocity (14 Days)"
        subtitle="Daily credential/folder share creations vs access reads"
        labels={shareTrendLabels}
        series={shareTrendSeries}
      />

      {analytics?.governance && (
        <div className="card" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.75rem', alignItems: 'center', justifyContent: 'space-between', padding: '0.8rem 1rem' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', alignItems: 'center' }}>
            <span className={`badge ${analytics.governance.allowExternalShareLinks ? 'badge-primary' : 'badge-error'}`}>
              {analytics.governance.allowExternalShareLinks ? '🔥 Burn Links Enabled' : '🚫 Burn Links Blocked'}
            </span>
            <span className="badge">
              {analytics.governance.requireExternalSharePin ? '🔒 External PIN Mandatory' : 'PIN Optional'}
            </span>
            <span className="badge" style={{ fontFamily: 'var(--font-mono)' }}>
              Max External Views: {analytics.governance.maxExternalShareViews}
            </span>
          </div>
          <Link href="/settings" className="btn btn-ghost" style={{ padding: '0.26rem 0.65rem', fontSize: '0.74rem' }}>
            ⚙️ Share Policy Settings →
          </Link>
        </div>
      )}

      <div className="charts-grid-2">
        <DonutPieChart
          title="🔐 Share Permission & Lifecycle Mix"
          subtitle="READ vs WRITE grants vs expired/revoked"
          data={permissionPie}
          centerLabel="Shares"
        />
        <BarChart
          title="⏳ Active Share Expiry Horizon"
          subtitle="Time remaining before automatic revocation"
          data={expiringBuckets}
          orientation="vertical"
        />
      </div>

      {activeGranted.some(g => new Date(g.expiresAt).getTime() - now <= 48 * 3600 * 1000) && (
        <div className="card" style={{ borderColor: 'rgba(245, 158, 11, 0.35)' }}>
          <div className="section-header" style={{ marginBottom: '0.65rem' }}>
            <h3 style={{ fontSize: '0.96rem', margin: 0, color: '#fcd34d' }}>⏳ Outgoing Shares Expiring Within 48 Hours</h3>
            <Link href="/shares" className="btn btn-ghost" style={{ padding: '0.25rem 0.6rem', fontSize: '0.74rem' }}>Extend / Revoke →</Link>
          </div>
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Credential</th>
                  <th>Recipient</th>
                  <th>Permission</th>
                  <th>Expires At</th>
                </tr>
              </thead>
              <tbody>
                {activeGranted
                  .filter(g => new Date(g.expiresAt).getTime() - now <= 48 * 3600 * 1000)
                  .slice(0, 8)
                  .map(g => (
                    <tr key={g.id} style={{ cursor: 'default' }}>
                      <td className="secret-name">{g.secret?.name || 'Secret'}</td>
                      <td style={{ fontSize: '0.76rem' }}>{g.sharedWithUser.email}</td>
                      <td><span className="badge badge-primary">{g.permission}</span></td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: '#fcd34d' }}>
                        {new Date(g.expiresAt).toLocaleString()}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <h3 style={{ fontSize: '1rem', margin: 0 }}>🔗 Recent Active Micro-Shares</h3>
          <span className="badge badge-primary">{received.length + activeGranted.length} items</span>
        </div>

        {received.length === 0 && activeGranted.length === 0 ? (
          <div className="chart-empty">No active credential shares in this workspace yet.</div>
        ) : viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {received.map(r => (
              <div key={r.shareId} className="surface-item" style={{ padding: '0.85rem', display: 'flex', flexDirection: 'column', gap: 4 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontWeight: 700, color: '#fff', fontFamily: 'var(--font-mono)', fontSize: '0.82rem' }}>📥 {r.credential.name}</span>
                  <span className="badge badge-primary">{r.permission}</span>
                </div>
                <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)' }}>
                  {r.organization.name} › {r.project?.name || 'Default'} › {r.credential.environment}
                </div>
                <div style={{ fontSize: '0.71rem', color: 'var(--tertiary)' }}>
                  Expires {new Date(r.expiresAt).toLocaleString()}
                </div>
              </div>
            ))}
            {activeGranted.map(g => (
              <div key={g.id} className="surface-item" style={{ padding: '0.85rem', display: 'flex', flexDirection: 'column', gap: 4 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontWeight: 700, color: '#fff', fontFamily: 'var(--font-mono)', fontSize: '0.82rem' }}>📤 {g.secret?.name || 'Secret'}</span>
                  <span className="badge badge-primary">{g.permission}</span>
                </div>
                <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)' }}>
                  To: {g.sharedWithUser.email}
                </div>
                <div style={{ fontSize: '0.71rem', color: 'var(--outline)' }}>
                  Expires {new Date(g.expiresAt).toLocaleString()}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Direction</th>
                  <th>Credential</th>
                  <th>Scope / Recipient</th>
                  <th>Permission</th>
                  <th>Expires</th>
                </tr>
              </thead>
              <tbody>
                {received.map(r => (
                  <tr key={r.shareId} style={{ cursor: 'default' }}>
                    <td><span className="badge badge-primary">Received</span></td>
                    <td className="secret-name">{r.credential.name}</td>
                    <td style={{ fontSize: '0.76rem' }}>{r.organization.name} › {r.project?.name || 'Default'}</td>
                    <td><span className="badge badge-primary">{r.permission}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>{new Date(r.expiresAt).toLocaleString()}</td>
                  </tr>
                ))}
                {activeGranted.map(g => (
                  <tr key={g.id} style={{ cursor: 'default' }}>
                    <td><span className="badge">Granted</span></td>
                    <td className="secret-name">{g.secret?.name || 'Secret'}</td>
                    <td style={{ fontSize: '0.76rem' }}>{g.sharedWithUser.email}</td>
                    <td><span className="badge badge-primary">{g.permission}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>{new Date(g.expiresAt).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────────────────────
 * 4. Manage Orgs Dashboard (/projects?tab=dashboard)
 * ────────────────────────────────────────────────────────────────────────── */
export function ManageOrgsPageDashboard({
  accessToken,
  organizations,
  activeOrganization,
  onSelectOrg,
}: {
  accessToken: string | null;
  organizations: api.OrganizationSummary[];
  activeOrganization: api.OrganizationSummary | null;
  onSelectOrg: (orgId: string) => void;
}) {
  const [viewMode, setViewMode] = useViewMode('infravault_view_orgs_dash', 'card');
  const analytics = useOrgAnalytics(accessToken, activeOrganization?.id);

  const orgRows = analytics?.portfolio.organizations || organizations.map(o => ({
    id: o.id,
    name: o.name,
    slug: o.slug || '',
    icon: o.icon,
    role: o.customRoleName || o.role,
    projectsCount: (o.projects || []).length,
    secretsCount: o.counts?.secrets ?? (o.projects || []).reduce((s, p) => s + (p.secretCount || 0), 0),
    membersCount: o.counts?.memberships ?? 1,
    sharesCount: o.counts?.credentialShares ?? 0,
  }));

  const orgSecretsPie = orgRows.map((o, i) => ({
    label: o.name,
    value: o.secretsCount,
    color: CHART_PALETTE[i % CHART_PALETTE.length],
  }));

  const orgProjectsBar = orgRows.map((o, i) => ({
    label: o.name,
    value: o.projectsCount,
    hint: `${o.projectsCount} projects · ${o.secretsCount} keys · ${o.membersCount} members`,
    color: CHART_PALETTE[i % CHART_PALETTE.length],
  }));

  const trendLabels = (analytics?.audit.dailyTrends || []).map(d => d.label);
  const orgTrendSeries = [
    { key: 'auditTotal', label: 'Org Governance & Activity', color: '#2dd4bf', values: (analytics?.audit.dailyTrends || []).map(d => d.auditTotal) },
    { key: 'writes', label: 'Secret Changes', color: '#38bdf8', values: (analytics?.audit.dailyTrends || []).map(d => d.writes) },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          Multi-tenant organization portfolio overview across {orgRows.length} tenant isolation boundaries.
        </div>
        <ViewModeToggle value={viewMode} onChange={setViewMode} />
      </div>

      <div className="stats-grid" style={{ marginBottom: 0 }}>
        <div className="stat-card">
          <div className="stat-label">🏢 Organizations</div>
          <div className="stat-value">{analytics?.portfolio.totalOrganizations ?? orgRows.length}</div>
          <div className="stat-delta positive">Strict tenant isolation</div>
        </div>
        <div className="stat-card">
          <div className="stat-label"><FolderInlineLabel>Total Projects</FolderInlineLabel></div>
          <div className="stat-value">{analytics?.portfolio.totalProjects ?? 0}</div>
          <div className="stat-delta neutral">Across all organizations</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🔐 Portfolio Keys</div>
          <div className="stat-value">{analytics?.portfolio.totalSecrets ?? 0}</div>
          <div className="stat-delta neutral">Envelope encrypted secrets</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">👥 Total Memberships</div>
          <div className="stat-value">{analytics?.portfolio.totalMemberships ?? 0}</div>
          <div className="stat-delta neutral">RBAC role seats</div>
        </div>
      </div>

      <TrendAreaChart
        title="📈 Active Organization Activity Trend (14 Days)"
        subtitle={`Recent operational throughput in ${activeOrganization?.name || 'selected organization'}`}
        labels={trendLabels}
        series={orgTrendSeries}
      />

      <div className="charts-grid-2">
        <DonutPieChart
          title="🔐 Credential Distribution by Organization"
          subtitle="Share of portfolio keys stored per organization"
          data={orgSecretsPie}
          centerLabel="Keys"
          variant="pie"
        />
        <BarChart
          title={<FolderInlineLabel size="sm" open>Projects per Organization</FolderInlineLabel>}
          subtitle="Number of managed infrastructure projects per tenant"
          data={orgProjectsBar}
          orientation="vertical"
        />
      </div>

      <div className="card">
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <h3 style={{ fontSize: '1rem', margin: 0 }}>🏢 All Organizations Matrix</h3>
          <Link href="/workspace" className="btn btn-ghost" style={{ padding: '0.28rem 0.65rem', fontSize: '0.75rem' }}>
            Switch Workspace →
          </Link>
        </div>

        {viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {orgRows.map(org => (
              <div
                key={org.id}
                className="surface-item"
                style={{
                  padding: '0.95rem',
                  borderColor: activeOrganization?.id === org.id ? 'rgba(45, 212, 191, 0.45)' : undefined,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.45rem',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                    <OrgAvatar name={org.name} icon={org.icon} size={24} />
                    <span style={{ fontWeight: 700, color: '#fff', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{org.name}</span>
                  </div>
                  <span className="badge badge-primary">{org.role}</span>
                </div>
                <div style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 5 }}>
                  <FolderInlineLabel size="xs" open>{org.projectsCount} projects</FolderInlineLabel>
                  <span>· 🔑 {org.secretsCount} keys · 👥 {org.membersCount} members</span>
                </div>
                <button type="button" className="btn btn-ghost" style={{ marginTop: 4, padding: '0.3rem 0.5rem', fontSize: '0.74rem' }} onClick={() => onSelectOrg(org.id)}>
                  {activeOrganization?.id === org.id ? '✓ Active Organization' : 'Switch to Org →'}
                </button>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Organization</th>
                  <th>Role</th>
                  <th>Projects</th>
                  <th>Keys</th>
                  <th>Members</th>
                  <th>Shares</th>
                  <th style={{ textAlign: 'right' }}>Switch</th>
                </tr>
              </thead>
              <tbody>
                {orgRows.map(org => (
                  <tr key={org.id} style={{ cursor: 'default' }}>
                    <td style={{ fontWeight: 600, color: '#fff' }}>{org.icon || '🏢'} {org.name}</td>
                    <td><span className="badge badge-primary">{org.role}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>{org.projectsCount}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary)', fontWeight: 700 }}>{org.secretsCount}</td>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>{org.membersCount}</td>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>{org.sharesCount}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button type="button" className="btn btn-ghost" style={{ padding: '0.25rem 0.55rem', fontSize: '0.74rem' }} onClick={() => onSelectOrg(org.id)}>
                        {activeOrganization?.id === org.id ? 'Active' : 'Select'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
