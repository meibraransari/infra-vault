'use client';

import { BarChart, CHART_PALETTE, DonutPieChart, TrendAreaChart } from '@/components/Charts';
import TransferStats from '@/components/dashboards/TransferStats';
import { useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import { FolderInlineLabel } from '@/components/kv-icons';
import UserAvatar from '@/components/UserAvatar';
import * as api from '@/lib/api';
import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';

function useOrgAnalytics(accessToken: string | null, orgId?: string, projectId?: string) {
  const [data, setData] = useState<api.OrganizationAnalyticsResponse | null>(null);
  useEffect(() => {
    if (!accessToken || !orgId) return;
    api.getOrganizationAnalytics(accessToken, orgId, projectId).then(setData).catch(() => setData(null));
  }, [accessToken, orgId, projectId]);
  return data;
}

/* ───────────────────────────────────────────────────────────────────────────
 * 5. Access & Roles Dashboard (/access?tab=dashboard)
 * ────────────────────────────────────────────────────────────────────────── */
export function AccessPageDashboard({
  accessToken,
  activeOrganization,
  orgMembers,
  customRoles,
  accessRequests,
  passports,
}: {
  accessToken: string | null;
  activeOrganization: api.OrganizationSummary | null;
  orgMembers: api.OrgMember[];
  customRoles: api.RoleDefinition[];
  accessRequests: api.AccessRequestItem[];
  passports: api.MachineIdentity[];
}) {
  const [viewMode, setViewMode] = useViewMode('infravault_view_access_dash', 'card');
  const analytics = useOrgAnalytics(accessToken, activeOrganization?.id);

  const rolesPie = useMemo(() => {
    if (analytics?.access.rolesBreakdown.length) {
      return analytics.access.rolesBreakdown.map((r, i) => ({
        label: r.role,
        value: r.count,
        color: CHART_PALETTE[i % CHART_PALETTE.length],
      }));
    }
    const map = new Map<string, number>();
    for (const m of orgMembers) {
      const k = m.customRoleName || m.role;
      map.set(k, (map.get(k) || 0) + 1);
    }
    return Array.from(map.entries()).map(([label, value], i) => ({
      label,
      value,
      color: CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [analytics, orgMembers]);

  const jitAndPassportBar = [
    { label: 'JIT Approved', value: analytics?.access.jitApproved ?? accessRequests.filter(r => r.status === 'APPROVED').length, color: '#34d399' },
    { label: 'JIT Pending', value: analytics?.access.jitPending ?? accessRequests.filter(r => r.status === 'PENDING').length, color: '#f59e0b' },
    { label: 'JIT Denied', value: analytics?.access.jitDenied ?? accessRequests.filter(r => r.status === 'DENIED').length, color: '#fb7185' },
    { label: 'Passports Active', value: analytics?.access.passportsActive ?? passports.filter(p => p.isActive).length, color: '#2dd4bf' },
    { label: 'IP-Bound Passports', value: analytics?.access.passportsIpBound ?? passports.filter(p => p.isActive && (p.allowedIps?.length || 0) > 0).length, color: '#38bdf8' },
  ];

  const trendLabels = (analytics?.audit.dailyTrends || []).map(d => d.label);
  const accessTrendSeries = [
    { key: 'auditTotal', label: 'RBAC & Auth Events', color: '#2dd4bf', values: (analytics?.audit.dailyTrends || []).map(d => d.auditTotal) },
    { key: 'alerts', label: 'Security Alerts / Denials', color: '#fb7185', values: (analytics?.audit.dailyTrends || []).map(d => d.securityAlerts) },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          Identity governance, RBAC role distribution, JIT elevation queue, and IP-bound Machine Passports.
        </div>
        <ViewModeToggle value={viewMode} onChange={setViewMode} />
      </div>

      <div className="stats-grid" style={{ marginBottom: 0 }}>
        <div className="stat-card">
          <div className="stat-label">👥 Organization Members</div>
          <div className="stat-value">{analytics?.access.membersCount ?? orgMembers.length}</div>
          <div className="stat-delta neutral">{analytics?.access.projectMembersCount ?? 0} project assignments</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🛡️ RBAC Roles</div>
          <div className="stat-value">{4 + (analytics?.access.customRolesCount ?? customRoles.length)}</div>
          <div className="stat-delta neutral">4 built-in + {analytics?.access.customRolesCount ?? customRoles.length} custom</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">⏳ JIT Elevation Queue</div>
          <div className="stat-value">{analytics?.access.jitPending ?? 0}</div>
          <div className="stat-delta neutral">
            {analytics?.access.activeJitLeases ?? 0} live leases · {analytics?.access.jitApproved ?? 0} approved · {analytics?.access.jitDenied ?? 0} denied
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🤖 Machine Passports</div>
          <div className="stat-value">{analytics?.access.passportsActive ?? passports.filter(p => p.isActive).length}</div>
          <div className="stat-delta positive">
            {analytics?.access.passportsIpBound ?? 0} IP-restricted · {analytics?.access.passportsExpiring7d ?? 0} exp &lt;7d
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🖥️ Active Live Sessions</div>
          <div className="stat-value">{analytics?.access.activeSessionsCount ?? 0}</div>
          <div className="stat-delta neutral">{analytics?.access.uniqueActiveIpsCount ?? 0} unique source IPs</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">📱 Offline TOTP 2FA</div>
          <div className="stat-value">
            {analytics?.access.totpEnrolledCount ?? 0} / {analytics?.access.membersCount ?? orgMembers.length}
          </div>
          <div className={`stat-delta ${analytics?.access.requireTotp2fa ? 'positive' : 'neutral'}`}>
            {analytics?.access.requireTotp2fa ? 'Enforced org-wide' : 'Optional policy'} · {analytics?.access.totpPendingCount ?? 0} pending
          </div>
        </div>
      </div>

      {analytics?.governance && (
        <div className="card" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.6rem', alignItems: 'center', justifyContent: 'space-between', padding: '0.78rem 1rem' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem', alignItems: 'center' }}>
            <span className={`badge ${analytics.governance.allowSelfJitApproval === false ? 'badge-primary' : ''}`}>
              {analytics.governance.allowSelfJitApproval === false ? '⚖️ Dual-Control JIT Enforced' : 'JIT Self-Approve Allowed'}
            </span>
            <span className="badge" style={{ fontFamily: 'var(--font-mono)' }}>
              Max JIT: {analytics.governance.maxJitDurationHours}h
            </span>
            <span className={`badge ${analytics.governance.requirePassportIpAllowlist ? 'badge-primary' : ''}`}>
              {analytics.governance.requirePassportIpAllowlist ? '🔒 Passport IP Mandatory' : 'Passport IP Optional'}
            </span>
            <span className="badge" style={{ fontFamily: 'var(--font-mono)' }}>
              Passport JWT ≤ {analytics.governance.maxPassportTokenTtl}
            </span>
          </div>
          <Link href="/settings" className="btn btn-ghost" style={{ padding: '0.25rem 0.6rem', fontSize: '0.74rem' }}>
            ⚙️ Guardrails →
          </Link>
        </div>
      )}

      <div className="charts-grid-2">
        <DonutPieChart
          title="🔑 Live Sessions by Auth Method"
          subtitle="Active non-revoked operator sessions grouped by login mechanism"
          data={(analytics?.access.sessionsByAuthMethod ?? []).map((item, i) => ({
            label: item.method,
            value: item.count,
            color: CHART_PALETTE[i % CHART_PALETTE.length],
          }))}
          centerLabel="Sessions"
        />
        <DonutPieChart
          title="📱 Authenticator App 2FA Adoption"
          subtitle={analytics?.access.requireTotp2fa ? 'Enforced via REQUIRE_TOTP_2FA setting' : 'Enrollment across organization members'}
          data={[
            { label: 'TOTP Enrolled', value: analytics?.access.totpEnrolledCount ?? 0, color: CHART_PALETTE[0] },
            { label: 'Not Yet Enrolled', value: analytics?.access.totpPendingCount ?? 0, color: CHART_PALETTE[3] },
          ]}
          centerLabel="Members"
        />
      </div>

      <TrendAreaChart
        title="📈 Identity, RBAC & Auth Security Trend (14 Days)"
        subtitle="Daily operator activity vs failed auth & IP-restriction alerts"
        labels={trendLabels}
        series={accessTrendSeries}
      />

      <div className="charts-grid-2">
        <DonutPieChart
          title="🏛️ Members by RBAC Role"
          subtitle="Built-in and custom role distribution"
          data={rolesPie}
          centerLabel="Members"
        />
        <BarChart
          title="🔐 JIT & Machine Passport Posture"
          subtitle="Elevation approvals and IP-hardened service accounts"
          data={jitAndPassportBar}
          orientation="vertical"
        />
      </div>

      <div className="card">
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <h3 style={{ fontSize: '1rem', margin: 0 }}>👥 Organization Members &amp; Passports Snapshot</h3>
          <span className="badge badge-primary">{orgMembers.length} users · {passports.length} passports</span>
        </div>

        {viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {orgMembers.map(m => (
              <div key={m.userId} className="surface-item" style={{ padding: '0.85rem', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                <UserAvatar name={m.displayName} email={m.email} avatarIcon={m.avatarIcon} avatarUrl={m.avatarUrl} size={36} />
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ fontWeight: 700, color: '#fff', fontSize: '0.84rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {m.displayName || m.email}
                  </div>
                  <div style={{ fontSize: '0.73rem', color: 'var(--outline)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{m.email}</div>
                  <div style={{ marginTop: 4 }}>
                    <span className="badge badge-primary">{m.customRoleName || m.role}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Member</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Joined</th>
                </tr>
              </thead>
              <tbody>
                {orgMembers.map(m => (
                  <tr key={m.userId} style={{ cursor: 'default' }}>
                    <td style={{ fontWeight: 600, color: '#fff' }}>{m.displayName || m.email.split('@')[0]}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>{m.email}</td>
                    <td><span className="badge badge-primary">{m.customRoleName || m.role}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--outline)' }}>{new Date(m.joinedAt).toLocaleDateString()}</td>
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
 * 6. Audit Logs Dashboard (/audit?tab=dashboard)
 * ────────────────────────────────────────────────────────────────────────── */
export function AuditPageDashboard({
  accessToken,
  activeOrganization,
  logs,
  chainStatus,
}: {
  accessToken: string | null;
  activeOrganization: api.OrganizationSummary | null;
  logs: api.AuditEntry[];
  chainStatus: 'present' | 'empty';
}) {
  const [viewMode, setViewMode] = useViewMode('infravault_view_audit_dash', 'card');
  const analytics = useOrgAnalytics(accessToken, activeOrganization?.id);

  const actorPie = (analytics?.audit.byActorType || []).map((a, i) => ({
    label: a.actorType,
    value: a.count,
    color: CHART_PALETTE[i % CHART_PALETTE.length],
  }));

  const actionBars = (analytics?.audit.byAction || []).slice(0, 8).map((a, i) => ({
    label: a.action,
    value: a.count,
    color: CHART_PALETTE[i % CHART_PALETTE.length],
  }));

  const trendLabels = (analytics?.audit.dailyTrends || []).map(d => d.label);
  const trendSeries = [
    { key: 'auditTotal', label: 'Total Events', color: '#2dd4bf', values: (analytics?.audit.dailyTrends || []).map(d => d.auditTotal) },
    { key: 'writes', label: 'Writes', color: '#38bdf8', values: (analytics?.audit.dailyTrends || []).map(d => d.writes) },
    { key: 'reads', label: 'Reads', color: '#a78bfa', values: (analytics?.audit.dailyTrends || []).map(d => d.reads) },
    { key: 'alerts', label: 'Alerts', color: '#fb7185', values: (analytics?.audit.dailyTrends || []).map(d => d.securityAlerts) },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          Cryptographic HMAC-SHA256 audit telemetry, top actions, actor split, and 14-day compliance trend.
        </div>
        <ViewModeToggle value={viewMode} onChange={setViewMode} />
      </div>

      <div className="stats-grid" style={{ marginBottom: 0 }}>
        <div className="stat-card">
          <div className="stat-label">📜 Total Audit Entries</div>
          <div className="stat-value">{analytics?.audit.totalCount ?? logs.length}</div>
          <div className="stat-delta neutral">{analytics?.audit.recent14dCount ?? 0} in last 14 days</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">⚡ Last 24h Volume</div>
          <div className="stat-value">{analytics?.audit.recent24hCount ?? 0}</div>
          <div className="stat-delta neutral">{analytics?.audit.machineAuth24h ?? 0} machine calls</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🚨 Security Alerts (24h)</div>
          <div className="stat-value">{analytics?.audit.securityAlerts24h ?? 0}</div>
          <div className="stat-delta neutral">Failed sign-ins, denials &amp; deletes</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🛡️ HMAC Chain Status</div>
          <div className="stat-value" style={{ fontSize: '1.15rem', marginTop: 6 }}>
            <span className={`status-led ${chainStatus === 'present' ? 'active' : 'warning'}`}>
              {chainStatus === 'present' ? 'Tamper-Evident Active' : 'Ready'}
            </span>
          </div>
          <div className="stat-delta positive">Immutable hash chain</div>
        </div>
        <TransferStats analytics={analytics} />
      </div>

      <TrendAreaChart
        title="📈 14-Day Audit Event Velocity"
        subtitle="Breakdown of total audit entries, writes, decrypted reads, and security alert triggers"
        labels={trendLabels}
        series={trendSeries}
      />

      <div className="charts-grid-2">
        <DonutPieChart
          title="👤 Events by Actor Origin"
          subtitle="People, machines, directories (SCIM) and the system (14d)"
          data={actorPie}
          centerLabel="Events"
        />
        <BarChart
          title="📊 Top Audited Operations"
          subtitle="Highest volume security & vault events"
          data={actionBars}
          orientation="horizontal"
        />
      </div>

      <div className="charts-grid-2">
        <BarChart
          title="🌐 Top Source IPs (Audit Trail)"
          subtitle={`${analytics?.audit.uniqueSourceIpsCount ?? 0} unique source IPs traced across recent events`}
          data={(analytics?.audit.topSourceIps ?? []).map((item, i) => ({
            label: item.ip,
            value: item.count,
            color: CHART_PALETTE[i % CHART_PALETTE.length],
          }))}
          orientation="horizontal"
        />
        <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '0.75rem' }}>
          <div>
            <h3 style={{ margin: '0 0 0.25rem', fontSize: '0.98rem' }}>🛰️ Network &amp; Session Attribution</h3>
            <p style={{ margin: 0, fontSize: '0.78rem', color: 'var(--on-surface-variant)' }}>
              Trusted client IP resolution traces every login, secret view, bulk vault operation, and session kickout inside the HMAC-signed chain.
            </p>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: '0.55rem' }}>
            <div className="surface-item" style={{ padding: '0.65rem' }}>
              <div style={{ fontSize: '0.68rem', color: 'var(--outline)', textTransform: 'uppercase' }}>Source IPs</div>
              <div style={{ fontSize: '1.15rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: '#fff' }}>
                {analytics?.audit.uniqueSourceIpsCount ?? 0}
              </div>
            </div>
            <div className="surface-item" style={{ padding: '0.65rem' }}>
              <div style={{ fontSize: '0.68rem', color: 'var(--outline)', textTransform: 'uppercase' }}>Security Alerts (24h)</div>
              <div style={{ fontSize: '1.15rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: '#fbbf24' }}>
                {analytics?.audit.securityAlerts24h ?? 0}
              </div>
            </div>
            <div className="surface-item" style={{ padding: '0.65rem' }}>
              <div style={{ fontSize: '0.68rem', color: 'var(--outline)', textTransform: 'uppercase' }}>Machine Calls (24h)</div>
              <div style={{ fontSize: '1.15rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: '#34d399' }}>
                {analytics?.audit.machineAuth24h ?? 0}
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <h3 style={{ fontSize: '1rem', margin: 0 }}>📜 Latest Filtered Audit Stream ({logs.slice(0, 12).length})</h3>
        </div>
        {logs.length === 0 ? (
          <div className="chart-empty">No matching audit entries recorded yet.</div>
        ) : viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {logs.slice(0, 12).map(ev => (
              <div key={ev.id} className="surface-item" style={{ padding: '0.85rem', display: 'flex', flexDirection: 'column', gap: 5 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                  <span className="badge badge-primary">{ev.action}</span>
                  <span style={{ fontSize: '0.7rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>{ev.actorType}</span>
                </div>
                <div style={{ fontSize: '0.8rem', fontWeight: 600, color: '#fff', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {ev.actorName || ev.actorType}
                </div>
                <div style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)' }}>
                  {ev.resourceType} · {ev.project?.name || 'Org-wide'}
                </div>
                <div style={{ fontSize: '0.7rem', color: 'var(--outline)' }}>
                  {new Date(ev.createdAt).toLocaleString()}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Project</th>
                </tr>
              </thead>
              <tbody>
                {logs.slice(0, 15).map(ev => (
                  <tr key={ev.id} style={{ cursor: 'default' }}>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.73rem', color: 'var(--outline)' }}>{new Date(ev.createdAt).toLocaleString()}</td>
                    <td style={{ fontSize: '0.78rem' }}>{ev.actorName || ev.actorType}</td>
                    <td><span className="badge badge-primary">{ev.action}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>{ev.resourceType}</td>
                    <td style={{ fontSize: '0.76rem' }}>{ev.project?.name || 'Org-wide'}</td>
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
 * 7. Alerts Dashboard (/alerts?tab=dashboard)
 * ────────────────────────────────────────────────────────────────────────── */
export function AlertsPageDashboard({
  accessToken,
  activeOrganization,
  webhooks,
}: {
  accessToken: string | null;
  activeOrganization: api.OrganizationSummary | null;
  webhooks: api.WebhookItem[];
}) {
  const [viewMode, setViewMode] = useViewMode('infravault_view_alerts_dash', 'card');
  const analytics = useOrgAnalytics(accessToken, activeOrganization?.id);

  const channelPie = useMemo(() => {
    const map = new Map<string, number>();
    for (const w of webhooks) {
      const label = api.getWebhookChannelMeta(w.channelType).shortName;
      map.set(label, (map.get(label) || 0) + 1);
    }
    return Array.from(map.entries()).map(([label, value], i) => ({
      label,
      value,
      color: CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [webhooks]);

  const subscribedEventBars = useMemo(() => {
    const map = new Map<string, number>();
    for (const w of webhooks) {
      for (const ev of w.events) {
        map.set(ev, (map.get(ev) || 0) + 1);
      }
    }
    return Array.from(map.entries())
      .map(([label, value], i) => ({ label, value, color: CHART_PALETTE[i % CHART_PALETTE.length] }))
      .sort((a, b) => b.value - a.value)
      .slice(0, 8);
  }, [webhooks]);

  const trendLabels = (analytics?.audit.dailyTrends || []).map(d => d.label);
  const alertTrendSeries = [
    { key: 'alerts', label: 'Security Alert Events', color: '#fb7185', values: (analytics?.audit.dailyTrends || []).map(d => d.securityAlerts) },
    { key: 'shares', label: 'Share / External Link Events', color: '#f59e0b', values: (analytics?.audit.dailyTrends || []).map(d => d.shares) },
    { key: 'writes', label: 'Secret Mutations', color: '#2dd4bf', values: (analytics?.audit.dailyTrends || []).map(d => d.writes) },
  ];

  const activeCount = webhooks.filter(w => w.isActive).length;
  const healthyCount = webhooks.filter(w => w.isActive && w.lastStatus !== null && w.lastStatus !== undefined && w.lastStatus >= 200 && w.lastStatus < 300).length;
  const failingHooks = webhooks.filter(w => w.isActive && ((w.lastStatus !== null && w.lastStatus !== undefined && w.lastStatus >= 400) || Boolean(w.lastError)));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          Multi-provider alert routing posture (Slack, Google Chat, Discord, Teams, PagerDuty, Datadog, Mattermost, Telegram &amp; Custom SIEM) and trigger volume.
        </div>
        <ViewModeToggle value={viewMode} onChange={setViewMode} />
      </div>

      <div className="stats-grid" style={{ marginBottom: 0 }}>
        <div className="stat-card">
          <div className="stat-label">🔔 Configured Channels</div>
          <div className="stat-value">{webhooks.length}</div>
          <div className="stat-delta neutral">{activeCount} active · {webhooks.length - activeCount} paused</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">✅ Healthy Deliveries</div>
          <div className="stat-value">{healthyCount}</div>
          <div className="stat-delta positive">Last HTTP status 2xx</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">❌ Failing Channels</div>
          <div className="stat-value" style={{ color: failingHooks.length > 0 ? '#fda4af' : undefined }}>{failingHooks.length}</div>
          <div className={`stat-delta ${failingHooks.length > 0 ? 'negative' : 'positive'}`}>
            {failingHooks.length > 0 ? 'Inspect delivery errors below' : 'Zero active delivery errors'}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🚨 Trigger Candidates (24h)</div>
          <div className="stat-value">{analytics?.audit.securityAlerts24h ?? 0}</div>
          <div className="stat-delta neutral">Security &amp; delete events</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">📡 Event Subscriptions</div>
          <div className="stat-value">{subscribedEventBars.length}</div>
          <div className="stat-delta neutral">Distinct monitored rules</div>
        </div>
      </div>

      {failingHooks.length > 0 && (
        <div className="card" style={{ borderColor: 'rgba(244, 63, 94, 0.4)', background: 'rgba(244, 63, 94, 0.06)' }}>
          <h3 style={{ fontSize: '0.95rem', margin: '0 0 0.55rem', color: '#fda4af' }}>
            ⚠️ Webhook Delivery Diagnostics ({failingHooks.length} failing)
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
            {failingHooks.map(fh => (
              <div key={fh.id} className="surface-item" style={{ padding: '0.55rem 0.8rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
                <div>
                  <span style={{ fontWeight: 700, color: '#fff' }}>{fh.name}</span>{' '}
                  <span className="badge badge-primary" style={{ fontSize: '0.66rem' }}>{api.getWebhookChannelMeta(fh.channelType).badge}</span>
                </div>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: '#fda4af' }}>
                  {fh.lastError || `HTTP ${fh.lastStatus}`} {fh.lastTriggeredAt ? `· ${new Date(fh.lastTriggeredAt).toLocaleString()}` : ''}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <TrendAreaChart
        title="📈 Alertable Security & Mutation Trend (14 Days)"
        subtitle="Daily volume of security alerts, share creations, and vault writes routed to webhooks"
        labels={trendLabels}
        series={alertTrendSeries}
      />

      <div className="charts-grid-2">
        <DonutPieChart
          title="💬 Channels by Platform"
          subtitle="Distribution across Slack, Google Chat, Discord, Teams, PagerDuty, Datadog, Mattermost, Telegram & SIEM"
          data={channelPie}
          centerLabel="Channels"
          variant="pie"
        />
        <BarChart
          title="🎯 Most Subscribed Event Rules"
          subtitle="Number of webhook channels listening per event type"
          data={subscribedEventBars}
          orientation="horizontal"
        />
      </div>

      <div className="card">
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <h3 style={{ fontSize: '1rem', margin: 0 }}>🔔 Alert Webhooks Status</h3>
        </div>
        {webhooks.length === 0 ? (
          <div className="chart-empty">No webhook alert channels configured yet.</div>
        ) : viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {webhooks.map(w => (
              <div key={w.id} className="surface-item" style={{ padding: '0.85rem', display: 'flex', flexDirection: 'column', gap: 5 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                  <span style={{ fontWeight: 700, color: '#fff' }}>{w.name}</span>
                  <span className="badge badge-primary">{api.getWebhookChannelMeta(w.channelType).badge}</span>
                </div>
                <div style={{ fontSize: '0.73rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {w.url}
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.74rem', marginTop: 4 }}>
                  <span className={`status-led ${w.isActive ? 'active' : 'revoked'}`}>{w.isActive ? 'Active' : 'Paused'}</span>
                  <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)' }}>
                    {w.lastStatus ? `HTTP ${w.lastStatus}` : 'Never pinged'}
                  </span>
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
                  <th>Platform</th>
                  <th>Events</th>
                  <th>Status</th>
                  <th>Last Delivery</th>
                </tr>
              </thead>
              <tbody>
                {webhooks.map(w => (
                  <tr key={w.id} style={{ cursor: 'default' }}>
                    <td style={{ fontWeight: 600, color: '#fff' }}>{w.name}</td>
                    <td><span className="badge badge-primary">{api.getWebhookChannelMeta(w.channelType).badge}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>{w.events.length} rule(s)</td>
                    <td><span className={`status-led ${w.isActive ? 'active' : 'revoked'}`}>{w.isActive ? 'Active' : 'Paused'}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>{w.lastStatus ? `HTTP ${w.lastStatus}` : 'Not yet triggered'}</td>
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
 * 8. Runtime CLI Dashboard (/runtime-cli?tab=dashboard)
 * ────────────────────────────────────────────────────────────────────────── */
export function RuntimeCliPageDashboard({
  accessToken,
  activeOrganization,
  activeProject,
  projects,
  canSeePassports,
}: {
  accessToken: string | null;
  activeOrganization: api.OrganizationSummary | null;
  activeProject: api.ProjectSummary | null;
  projects: api.ProjectSummary[];
  canSeePassports: boolean;
}) {
  const [viewMode, setViewMode] = useViewMode('infravault_view_cli_dash', 'card');
  const analytics = useOrgAnalytics(accessToken, activeOrganization?.id, activeProject?.id);
  const [passports, setPassports] = useState<api.MachineIdentity[]>([]);

  useEffect(() => {
    if (!accessToken || !activeOrganization?.id || !canSeePassports) return;
    api.listPassports(accessToken, activeOrganization.id).then(r => setPassports(r.data || [])).catch(() => setPassports([]));
  }, [accessToken, activeOrganization?.id, canSeePassports]);

  const passportSecurityPie = [
    { label: 'Active & IP-Bound', value: passports.filter(p => p.isActive && (p.allowedIps?.length || 0) > 0).length, color: '#2dd4bf' },
    { label: 'Active (Any IP)', value: passports.filter(p => p.isActive && !(p.allowedIps?.length || 0)).length, color: '#f59e0b' },
    { label: 'Revoked', value: passports.filter(p => !p.isActive).length, color: '#64748b' },
  ];

  const scopesBar = useMemo(() => {
    const map = new Map<string, number>();
    for (const p of passports.filter(x => x.isActive)) {
      for (const s of p.scopes) {
        map.set(s, (map.get(s) || 0) + 1);
      }
    }
    return Array.from(map.entries()).map(([label, value], i) => ({
      label,
      value,
      color: CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [passports]);

  const trendLabels = (analytics?.audit.dailyTrends || []).map(d => d.label);
  const cliTrends = [
    { key: 'reads', label: 'Secret Reads / Injections', color: '#2dd4bf', values: (analytics?.audit.dailyTrends || []).map(d => d.reads) },
    { key: 'alerts', label: 'IP Blocks / Auth Denials', color: '#fb7185', values: (analytics?.audit.dailyTrends || []).map(d => d.securityAlerts) },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          Runtime CLI (`iv-run.sh`) &amp; `/auth/passport-login` machine identity telemetry.
        </div>
        <ViewModeToggle value={viewMode} onChange={setViewMode} />
      </div>

      <div className="stats-grid" style={{ marginBottom: 0 }}>
        <div className="stat-card">
          <div className="stat-label">🤖 Active Passports</div>
          <div className="stat-value">{passports.filter(p => p.isActive).length}</div>
          <div className="stat-delta neutral">
            {passports.length} total · {analytics?.access.passportsExpiring7d ?? 0} exp &lt;7d
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🛡️ IP-Locked Passports</div>
          <div className="stat-value">{passports.filter(p => p.isActive && (p.allowedIps?.length || 0) > 0).length}</div>
          <div className="stat-delta positive">
            {analytics?.governance?.requirePassportIpAllowlist ? 'Mandatory CIDR Policy' : 'Optional CIDR Policy'}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">⚡ Machine Calls (24h)</div>
          <div className="stat-value">{analytics?.audit.machineAuth24h ?? 0}</div>
          <div className="stat-delta neutral">Max JWT TTL: {analytics?.governance?.maxPassportTokenTtl ?? '24h'}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label"><FolderInlineLabel>Target Projects</FolderInlineLabel></div>
          <div className="stat-value">{projects.length}</div>
          <div className="stat-delta neutral">{analytics?.vault.secretsCount ?? 0} injectable secrets</div>
        </div>
      </div>

      <TrendAreaChart
        title="📈 Runtime Secret Injection & Security Blocks (14 Days)"
        subtitle="Secret read fetches vs unauthorized IP/auth blocks"
        labels={trendLabels}
        series={cliTrends}
      />

      <div className="charts-grid-2">
        <DonutPieChart
          title="🔒 Machine Passport Hardening"
          subtitle="IP-bound vs open vs revoked passports"
          data={passportSecurityPie}
          centerLabel="Passports"
        />
        <BarChart
          title="🔑 Active Environment Scopes"
          subtitle="Granted read/write passport scopes"
          data={scopesBar}
          orientation="horizontal"
        />
      </div>

      <div className="card">
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <h3 style={{ fontSize: '1rem', margin: 0 }}>🔑 Machine Identity Passports</h3>
          {canSeePassports && (
            <Link href="/access?tab=passports" className="btn btn-ghost" style={{ padding: '0.28rem 0.65rem', fontSize: '0.75rem' }}>
              Manage Passports →
            </Link>
          )}
        </div>
        {!canSeePassports ? (
          <div className="chart-empty">The list of Machine Passports needs the permission manage_identities.</div>
        ) : passports.length === 0 ? (
          <div className="chart-empty">No Machine Passports created in {activeOrganization?.name || 'this organization'} yet.</div>
        ) : viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {passports.map(p => (
              <div key={p.id} className="surface-item" style={{ padding: '0.85rem', display: 'flex', flexDirection: 'column', gap: 5 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontWeight: 700, color: '#fff' }}>🤖 {p.name}</span>
                  <span className={`status-led ${p.isActive ? 'active' : 'revoked'}`}>{p.isActive ? 'Active' : 'Revoked'}</span>
                </div>
                <div style={{ fontSize: '0.74rem', fontFamily: 'var(--font-mono)', color: 'var(--primary)' }}>
                  {p.scopes.join(', ')}
                </div>
                <div style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
                  IPs: {p.allowedIps?.length ? p.allowedIps.join(', ') : 'Global / Org Policy'}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Identity</th>
                  <th>Scopes</th>
                  <th>Allowed IPs / CIDRs</th>
                  <th>Status</th>
                  <th>Last Used</th>
                </tr>
              </thead>
              <tbody>
                {passports.map(p => (
                  <tr key={p.id} style={{ cursor: 'default' }}>
                    <td style={{ fontWeight: 600, color: '#fff' }}>{p.name}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--primary)' }}>{p.scopes.join(', ')}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>{p.allowedIps?.length ? p.allowedIps.join(', ') : 'Any IP'}</td>
                    <td><span className={`status-led ${p.isActive ? 'active' : 'revoked'}`}>{p.isActive ? 'Active' : 'Revoked'}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.73rem', color: 'var(--outline)' }}>{p.lastUsedAt ? new Date(p.lastUsedAt).toLocaleString() : 'Never'}</td>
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
 * 9. Profile Dashboard (/profile?tab=dashboard)
 * ────────────────────────────────────────────────────────────────────────── */
export function ProfilePageDashboard({
  accessToken,
  organizations,
  activeOrganization,
  profileMeta,
}: {
  accessToken: string | null;
  organizations: api.OrganizationSummary[];
  activeOrganization: api.OrganizationSummary | null;
  profileMeta: api.UserProfile | null;
}) {
  const [viewMode, setViewMode] = useViewMode('infravault_view_profile_dash', 'card');
  const analytics = useOrgAnalytics(accessToken, activeOrganization?.id);

  const rolesAcrossOrgsPie = useMemo(() => {
    const map = new Map<string, number>();
    for (const o of organizations) {
      const r = o.customRoleName || o.role;
      map.set(r, (map.get(r) || 0) + 1);
    }
    return Array.from(map.entries()).map(([label, value], i) => ({
      label,
      value,
      color: CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [organizations]);

  const projectsByOrgBar = organizations.map((o, i) => ({
    label: o.name,
    value: (o.projects || []).length,
    color: CHART_PALETTE[i % CHART_PALETTE.length],
  }));

  const trendLabels = (analytics?.audit.dailyTrends || []).map(d => d.label);
  const activitySeries = [
    { key: 'auditTotal', label: 'Org Activity', color: '#2dd4bf', values: (analytics?.audit.dailyTrends || []).map(d => d.auditTotal) },
    { key: 'reads', label: 'Secret Reads', color: '#38bdf8', values: (analytics?.audit.dailyTrends || []).map(d => d.reads) },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
          Personal operator footprint, organization memberships, and recovery code readiness.
        </div>
        <ViewModeToggle value={viewMode} onChange={setViewMode} />
      </div>

      <div className="stats-grid" style={{ marginBottom: 0 }}>
        <div className="stat-card">
          <div className="stat-label">🏢 Organizations</div>
          <div className="stat-value">{organizations.length}</div>
          <div className="stat-delta neutral">Active: {activeOrganization?.name || '—'}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label"><FolderInlineLabel>Total Projects</FolderInlineLabel></div>
          <div className="stat-value">{analytics?.portfolio.totalProjects ?? 0}</div>
          <div className="stat-delta neutral">{analytics?.portfolio.totalSecrets ?? 0} accessible secrets</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🔗 Received Shares</div>
          <div className="stat-value">{analytics?.shares.receivedCredCount ?? 0}</div>
          <div className="stat-delta neutral">{analytics?.shares.receivedFolderCount ?? 0} shared folders</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">🆘 Recovery Codes</div>
          <div className="stat-value">{profileMeta?.recoveryCodesRemaining ?? 0}</div>
          <div className="stat-delta positive">Backup MFA bypass codes</div>
        </div>
      </div>

      <TrendAreaChart
        title="📈 Active Workspace Activity Trend (14 Days)"
        subtitle={`Activity inside ${activeOrganization?.name || 'your active organization'}`}
        labels={trendLabels}
        series={activitySeries}
      />

      <div className="charts-grid-2">
        <DonutPieChart
          title="🏛️ My Roles Across Organizations"
          subtitle="Assigned roles per organization membership"
          data={rolesAcrossOrgsPie}
          centerLabel="Orgs"
        />
        <BarChart
          title={<FolderInlineLabel size="sm" open>Accessible Projects per Org</FolderInlineLabel>}
          subtitle="Infrastructure breadth per organization"
          data={projectsByOrgBar}
          orientation="horizontal"
        />
      </div>

      <div className="card">
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <h3 style={{ fontSize: '1rem', margin: 0 }}>🏢 My Organization Memberships</h3>
        </div>
        {viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {organizations.map(org => (
              <div key={org.id} className="surface-item" style={{ padding: '0.85rem', display: 'flex', flexDirection: 'column', gap: 4 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontWeight: 700, color: '#fff' }}>{org.icon || '🏢'} {org.name}</span>
                  <span className="badge badge-primary">{org.customRoleName || org.role}</span>
                </div>
                <div style={{ fontSize: '0.74rem', color: 'var(--on-surface-variant)' }}>
                  {(org.projects || []).length} project(s)
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Organization</th>
                  <th>Assigned Role</th>
                  <th>Projects</th>
                </tr>
              </thead>
              <tbody>
                {organizations.map(org => (
                  <tr key={org.id} style={{ cursor: 'default' }}>
                    <td style={{ fontWeight: 600, color: '#fff' }}>{org.icon || '🏢'} {org.name}</td>
                    <td><span className="badge badge-primary">{org.customRoleName || org.role}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>{(org.projects || []).length}</td>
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
