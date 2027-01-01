'use client';

import AppPageHeader from '@/components/AppPageHeader';
import { BarChart, CHART_PALETTE, DonutPieChart, MiniSparkline, TrendAreaChart } from '@/components/Charts';
import OrgAvatar from '@/components/OrgAvatar';
import { AuditHiddenNotice, useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import SmoothSelect from '@/components/SmoothSelect';
import { IconDashboard, IconFolder, IconFolderOpen, VaultFolderIcon } from '@/components/kv-icons';
import { canVisitHref, evaluateUiAccess } from '@/lib/access-control';
import { useAuth } from '@/lib/auth-context';
import { getAuditActionBadgeClass } from '@/lib/badge-styles';
import { getCredentialTypeDef } from '@/lib/credential-types';
import { useToast } from '@/lib/toast-context';
import { countOf, EXPORT_MODES } from '@/lib/transfer-file';
import * as api from '@/lib/api';
import { useNow } from '@/lib/use-now';
import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';

export default function DashboardPage() {
  const {
    accessToken,
    user,
    organizations,
    activeOrganization,
    projects,
    activeProject,
    selectProject,
  } = useAuth();
  const { addToast } = useToast();

  const uiAccess = useMemo(
    () => evaluateUiAccess({ user, activeOrganization, projects }),
    [user, activeOrganization, projects],
  );
  const canViewGrantedShares = uiAccess.canAccessGrantedShares;
  const canViewOrgAudit = uiAccess.canReadAudit;
  const canViewWebhooks = uiAccess.canAccessAlerts;

  const now = useNow();
  const [viewMode, setViewMode] = useViewMode('infravault_view_main_dashboard', 'card');
  const [analytics, setAnalytics] = useState<api.OrganizationAnalyticsResponse | null>(null);
  const [receivedShares, setReceivedShares] = useState<api.ReceivedShareItem[]>([]);
  const [loadedGrantedShares, setGrantedShares] = useState<api.CredentialShareItem[]>([]);
  const [loadedAuditEvents, setAuditEvents] = useState<api.AuditEntry[]>([]);
  const [loadedWebhooks, setWebhooks] = useState<api.WebhookItem[]>([]);
  // Nothing loaded earlier stays visible once the permission is gone.
  const grantedShares = canViewGrantedShares ? loadedGrantedShares : [];
  const auditEvents = canViewOrgAudit ? loadedAuditEvents : [];
  const webhooks = canViewWebhooks ? loadedWebhooks : [];
  const [apiStatus, setApiStatus] = useState<'checking' | 'online' | 'offline'>('checking');

  useEffect(() => {
    api
      .healthCheck()
      .then(() => setApiStatus('online'))
      .catch(() => setApiStatus('offline'));
  }, []);

  useEffect(() => {
    if (!accessToken || !activeOrganization?.id) return;

    api
      .getOrganizationAnalytics(accessToken, activeOrganization.id, activeProject?.id)
      .then(setAnalytics)
      .catch(() => setAnalytics(null));

    api.listReceivedShares(accessToken).then(r => setReceivedShares(r.data || [])).catch(() => setReceivedShares([]));
    if (canViewGrantedShares) {
      api.listGrantedShares(accessToken, activeProject?.id).then(r => setGrantedShares(r.data || [])).catch(() => setGrantedShares([]));
    }
    if (canViewOrgAudit) {
      api
        .listOrgAudit(accessToken, activeOrganization.id, 12, { projectId: activeProject?.id })
        .then(r => setAuditEvents(r.data || []))
        .catch(() => setAuditEvents([]));
    }
    if (canViewWebhooks) {
      api.listWebhooks(accessToken, activeOrganization.id).then(r => setWebhooks(r.data || [])).catch(() => setWebhooks([]));
    }
  }, [accessToken, activeOrganization?.id, activeProject?.id, canViewGrantedShares, canViewOrgAudit, canViewWebhooks]);

  const categoryPieData = useMemo(() => {
    if (!analytics?.vault.byCredentialType.length) return [];
    const catMap = new Map<string, number>();
    for (const item of analytics.vault.byCredentialType) {
      const def = getCredentialTypeDef(item.type);
      const label = def.category.charAt(0).toUpperCase() + def.category.slice(1);
      catMap.set(label, (catMap.get(label) || 0) + item.count);
    }
    return Array.from(catMap.entries()).map(([label, value], i) => ({
      label,
      value,
      color: CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [analytics]);

  const envBarData = useMemo(() => {
    return (analytics?.vault.byEnvironment || []).map((e, i) => ({
      label: `${e.isProtected ? '🛡️ ' : '🌿 '}${e.slug}`,
      value: e.count,
      hint: `${e.count} credentials · ${e.folders} folders`,
      color: e.isProtected ? '#f59e0b' : CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [analytics]);

  const actionBarData = useMemo(() => {
    return (analytics?.audit.byAction || []).slice(0, 7).map((a, i) => ({
      label: a.action,
      value: a.count,
      color: CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [analytics]);

  const webhookChannelPieData = useMemo(() => {
    return (analytics?.alerts.byChannel || []).map((c, i) => ({
      label: api.getWebhookChannelMeta(c.channel).shortName,
      value: c.count,
      color: CHART_PALETTE[i % CHART_PALETTE.length],
    }));
  }, [analytics]);

  const dailyLabels = useMemo(
    () => (analytics?.audit.dailyTrends || []).map(d => d.label),
    [analytics],
  );

  const auditTrendSeries = useMemo(() => {
    const rows = analytics?.audit.dailyTrends || [];
    return [
      { key: 'auditTotal', label: 'All Events', color: '#2dd4bf', values: rows.map(r => r.auditTotal) },
      { key: 'writes', label: 'Writes & Rotations', color: '#38bdf8', values: rows.map(r => r.writes) },
      { key: 'reads', label: 'Decrypted Reads', color: '#a78bfa', values: rows.map(r => r.reads) },
      { key: 'shares', label: 'Shares Granted', color: '#f59e0b', values: rows.map(r => r.shares) },
      { key: 'alerts', label: 'Security Alerts', color: '#fb7185', values: rows.map(r => r.securityAlerts) },
    ];
  }, [analytics]);

  const activeGrantedShares = grantedShares.filter(
    s => !s.revokedAt && new Date(s.expiresAt).getTime() > now,
  );

  const moduleHighlights = useMemo(() => {
    const v = analytics?.vault;
    const s = analytics?.shares;
    const a = analytics?.access;
    const al = analytics?.alerts;
    const au = analytics?.audit;
    return [
      {
        title: '🧭 Org & Project Workspace',
        href: '/workspace',
        dashHref: '/workspace?tab=dashboard',
        primaryStat: `${analytics?.portfolio.totalOrganizations ?? organizations.length} Orgs · ${analytics?.portfolio.totalProjects ?? projects.length} Projects`,
        secondaryStat: `Active: ${activeOrganization?.name || '—'}${activeProject ? ` › ${activeProject.name}` : ''}`,
        badge: 'Portfolio',
      },
      {
        title: '🔐 Vault Explorer & Versioning',
        href: '/vault',
        dashHref: '/vault?tab=dashboard',
        primaryStat: `${v?.secretsCount ?? 0} Keys · ${v?.versionsCount ?? 0} Versions`,
        secondaryStat: `${v?.environmentsCount ?? 0} envs · ${v?.foldersCount ?? 0} folders · ${(v?.rotationOverdueCount ?? 0) > 0 ? `${v?.rotationOverdueCount} rotation overdue` : `${v?.protectedEnvSecretsCount ?? 0} prod keys`}`,
        badge: 'AES-256-GCM',
      },
      {
        title: '🔗 Micro-Shares & External Drops',
        href: '/shares',
        dashHref: '/shares?tab=dashboard',
        primaryStat: `${(s?.grantedActive ?? 0) + (s?.folderSharesActive ?? 0) + (s?.scopeSharesActive ?? 0)} Granted · ${(s?.receivedCredCount ?? receivedShares.length) + (s?.receivedFolderCount ?? 0) + (s?.receivedScopeCount ?? 0)} Received`,
        secondaryStat: `${s?.scopeSharesActive ?? 0} scope grants · ${s?.expiringSoon48h ?? 0} expiring <48h · ${s?.externalLinksActive ?? 0} burn links`,
        badge: 'Time-Bound',
      },
      {
        title: '🏢 Multi-Org Administration',
        href: '/projects',
        dashHref: '/projects?tab=dashboard',
        primaryStat: `${v?.projectsCount ?? projects.length} Org Projects`,
        secondaryStat: `${analytics?.portfolio.totalSecrets ?? 0} total secrets across portfolio`,
        badge: activeOrganization?.role || 'RBAC',
      },
      {
        title: '🛡️ Access, Roles, JIT & Passports',
        href: '/access',
        dashHref: '/access?tab=dashboard',
        primaryStat: `${a?.membersCount ?? 0} Members · ${a?.activeSessionsCount ?? 0} Live Sessions`,
        secondaryStat: `2FA: ${a?.totpEnrolledCount ?? 0}/${a?.membersCount ?? 0}${a?.requireTotp2fa ? ' (Enforced)' : ''} · ${a?.passportsActive ?? 0} passports · ${a?.jitPending ?? 0} JIT`,
        badge: 'Zero-Trust',
      },
      {
        title: '📜 Security Audit Trail',
        href: '/audit',
        dashHref: '/audit?tab=dashboard',
        primaryStat: `${au?.totalCount ?? 0} Total Events (${au?.recent24hCount ?? 0} / 24h)`,
        secondaryStat: `${au?.uniqueSourceIpsCount ?? 0} source IPs · ${au?.securityAlerts24h ?? 0} alerts (24h)`,
        badge: 'HMAC-SHA256',
      },
      {
        title: '🔔 Security Alert Channels',
        href: '/alerts',
        dashHref: '/alerts?tab=dashboard',
        primaryStat: `${al?.webhooksActive ?? 0} / ${al?.webhooksTotal ?? webhooks.length} Channels Active`,
        secondaryStat: `${al?.webhooksHealthy ?? 0} healthy 2xx · ${al?.webhooksFailing ?? 0} failing`,
        badge: '9 Providers',
      },
      {
        title: '💻 Runtime CLI & Machine API',
        href: '/runtime-cli',
        dashHref: '/runtime-cli?tab=dashboard',
        primaryStat: `${a?.passportsActive ?? 0} Active Identities`,
        secondaryStat: `${au?.machineAuth24h ?? 0} machine calls (24h) · Memory-only injection`,
        badge: 'iv-run.sh',
      },
    ].filter(tile => canVisitHref(tile.href, uiAccess) && (tile.href !== '/access' || uiAccess.canAccessAccessRoles));
  }, [analytics, organizations.length, projects.length, activeOrganization, activeProject, receivedShares.length, webhooks.length, uiAccess]);

  return (
    <>
      <AppPageHeader
        kicker="Security & Operations Telemetry"
        title="Enterprise Security & Operations Dashboard"
        icon={<IconDashboard size={20} />}
        description="Unified telemetry across organizations, encrypted vault secrets, micro-shares, RBAC, JIT approvals, machine passports, alerts, and HMAC audit trails."
        actions={
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <ViewModeToggle value={viewMode} onChange={setViewMode} />
            <Link href="/vault" className="btn btn-primary">🔐 Open Vault</Link>
            <Link href="/shares" className="btn btn-ghost">🔗 Shares ({receivedShares.length})</Link>
          </div>
        }
      />

      <AuditHiddenNotice />

      {/* Compact Scope Bar (Org context comes from TopBar/Sidebar switcher) */}
      <div
        className="card"
        style={{
          marginBottom: 'var(--space-lg)',
          padding: '0.7rem 1rem',
          background: 'linear-gradient(135deg, rgba(13, 148, 136, 0.08), rgba(16, 23, 36, 0.96))',
          borderColor: activeProject ? 'var(--border-subtle)' : 'rgba(45, 212, 191, 0.35)',
          display: 'flex',
          flexWrap: 'wrap',
          gap: '0.75rem',
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
          <OrgAvatar
            name={activeOrganization?.name}
            icon={activeOrganization?.icon}
            imageUrl={activeOrganization?.imageUrl}
            size={28}
          />
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
            <span style={{ fontWeight: 600, fontSize: '0.88rem', color: '#f8fafc' }}>
              {activeOrganization?.name || 'Organization'}
            </span>
            <span className="badge badge-primary">{activeOrganization?.role || 'MEMBER'}</span>
            <span style={{ color: 'var(--outline)', fontSize: '0.78rem' }}>›</span>
            <div style={{ minWidth: 220 }}>
              <SmoothSelect
                id="dash-proj-select"
                ariaLabel="Project of the figures"
                compact
                value={activeProject?.id || ''}
                onChange={val => {
                  selectProject(val || null);
                  addToast(val ? 'Dashboard scoped to selected project' : 'Showing organization-wide analytics');
                }}
                options={[
                  { value: '', label: `🌐 All Projects (${projects.length})` },
                  ...projects.map(p => ({
                    value: p.id,
                    label: p.name,
                    icon: (
                      <span className="vault-folder-icon-wrap" style={{ width: 20, height: 20, borderRadius: 5 }} aria-hidden="true">
                        {p.id === activeProject?.id ? <IconFolderOpen size={12} /> : <IconFolder size={12} />}
                      </span>
                    ),
                    description: `${p.secretCount ?? 0} credentials`,
                  })),
                ]}
              />
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
          {activeProject && (
            <button
              type="button"
              className="btn btn-ghost"
              style={{ padding: '0.35rem 0.7rem', fontSize: '0.78rem' }}
              onClick={() => {
                selectProject(null);
                addToast('Showing organization-wide analytics');
              }}
            >
              🌐 View Whole Org
            </button>
          )}
          <Link href="/workspace" className="btn btn-ghost" style={{ padding: '0.35rem 0.75rem', fontSize: '0.78rem' }}>🧭 Switch Workspace</Link>
          {uiAccess.canAccessAlerts && (
            <Link href="/alerts" className="btn btn-ghost" style={{ padding: '0.35rem 0.75rem', fontSize: '0.78rem' }}>🔔 Alerts ({webhooks.length})</Link>
          )}
        </div>
      </div>

      {/* KPI Row */}
      <div className="stats-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(195px, 1fr))', marginBottom: 'var(--space-lg)' }}>
        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap' }}>
            <div className="stat-label">🏢 Portfolio Footprint</div>
            <MiniSparkline values={auditTrendSeries[0]?.values || []} color="#2dd4bf" />
          </div>
          <div className="stat-value">{analytics?.portfolio.totalOrganizations ?? organizations.length} / {analytics?.portfolio.totalProjects ?? projects.length}</div>
          <div className="stat-delta neutral">
            Orgs / Projects · {analytics?.portfolio.totalSecrets ?? 0} total keys
          </div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap' }}>
            <div className="stat-label">🔐 Encrypted Secrets</div>
            <MiniSparkline values={auditTrendSeries[1]?.values || []} color="#38bdf8" />
          </div>
          <div className="stat-value">{analytics?.vault.secretsCount ?? 0}</div>
          <div className={`stat-delta ${(analytics?.vault.rotationOverdueCount ?? 0) > 0 ? 'negative' : 'positive'}`}>
            {analytics?.vault.versionsCount ?? 0} versions · {analytics?.vault.rotationOverdueCount ?? 0} rotation overdue
          </div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap' }}>
            <div className="stat-label">🔗 Shares &amp; Links</div>
            <MiniSparkline values={auditTrendSeries[3]?.values || []} color="#f59e0b" />
          </div>
          <div className="stat-value">
            {(analytics?.shares.grantedActive ?? 0) +
              (analytics?.shares.scopeSharesActive ?? 0) +
              (analytics?.shares.receivedCredCount ?? receivedShares.length)}
          </div>
          <div className="stat-delta neutral">
            {analytics?.shares.scopeSharesActive ?? 0} scopes · {analytics?.shares.expiringSoon48h ?? 0} exp &lt;48h · {analytics?.shares.externalLinksActive ?? 0} burn links
          </div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div className="stat-label">🛡️ RBAC, 2FA &amp; Sessions</div>
          </div>
          <div className="stat-value">
            {analytics?.access.membersCount ?? 0}{' '}
            <span style={{ fontSize: '0.78rem', fontWeight: 500, color: 'var(--on-surface-variant)' }}>
              ({analytics?.access.activeSessionsCount ?? 0} live)
            </span>
          </div>
          <div className={`stat-delta ${analytics?.access.requireTotp2fa ? 'positive' : 'neutral'}`}>
            2FA {analytics?.access.totpEnrolledCount ?? 0}/{analytics?.access.membersCount ?? 0} · {analytics?.access.passportsActive ?? 0} passports · {analytics?.access.jitPending ?? 0} JIT
          </div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div className="stat-label">🔔 Alerts &amp; Health</div>
          </div>
          <div className="stat-value" style={{ fontSize: '1.05rem', marginTop: 4 }}>
            <span className={`status-led ${apiStatus === 'online' ? 'active' : 'error'}`}>
              {apiStatus === 'online' ? 'API Online' : 'API Offline'}
            </span>
          </div>
          <div className="stat-delta positive" style={{ marginTop: 8 }}>
            {analytics?.alerts.webhooksActive ?? 0} active alerts · {analytics?.audit.chainStatus === 'present' ? '✓ HMAC Chain' : 'Chain Ready'}
          </div>
        </div>
      </div>

      {/* 14-Day Multi-Series Trend Chart */}
      <div style={{ marginBottom: 'var(--space-lg)' }}>
        <TrendAreaChart
          title="📈 14-Day Vault, Access & Security Activity Trend"
          subtitle="Click legend pills to toggle metrics. Tracks secret mutations, decrypted reads, shares, and security alerts."
          labels={dailyLabels}
          series={auditTrendSeries}
          height={235}
        />
      </div>

      {/* Pie / Donut & Bar Charts Grid */}
      <div className="charts-grid-3">
        <DonutPieChart
          title="🧩 Credential Mix by Category"
          subtitle="Across 35 supported cloud, DB, DevOps & app types"
          data={categoryPieData}
          centerLabel="Keys"
          variant="donut"
        />

        <BarChart
          title="🌿 Credentials per Environment"
          subtitle="Distribution across lifecycle tiers"
          data={envBarData}
          orientation="horizontal"
          emptyMessage="Create secrets in any environment to view lifecycle breakdown."
        />

        <DonutPieChart
          title="🔔 Alert Channels & Routing"
          subtitle="Slack, Google Chat, Discord, Teams, PagerDuty, Datadog, Telegram & SIEM"
          data={webhookChannelPieData}
          centerLabel="Channels"
          variant="pie"
          emptyMessage="No alert webhooks configured for this organization yet."
        />
      </div>

      <div className="charts-grid-2">
        <BarChart
          title="📜 Top Audit Actions (14 Days)"
          subtitle="Most frequent operator and machine activities"
          data={actionBarData}
          orientation="vertical"
          emptyMessage="No audit actions recorded in the last 14 days."
        />

        <DonutPieChart
          title="🤖 Audit Actors & Share Permissions"
          subtitle="Human vs Machine vs System event origin"
          data={(analytics?.audit.byActorType || []).map((a, i) => ({
            label: a.actorType,
            value: a.count,
            color: CHART_PALETTE[i % CHART_PALETTE.length],
          }))}
          centerLabel="14d Events"
          variant="donut"
        />
      </div>

      {/* Cross-Page Control Plane Overview (Card View vs Row View) */}
      {analytics?.governance && (() => {
        const g = analytics.governance;
        const checks = [
          { ok: g.requireTotp2fa || (analytics.access.membersCount > 0 && analytics.access.totpEnrolledCount === analytics.access.membersCount), label: 'Offline 2FA Coverage' },
          { ok: g.requirePassportIpAllowlist || (analytics.access.passportsActive === 0 || analytics.access.passportsIpBound === analytics.access.passportsActive), label: 'IP-Bound Passports' },
          { ok: (analytics.vault.rotationOverdueCount ?? 0) === 0, label: 'Zero Overdue Rotations' },
          { ok: analytics.alerts.webhooksFailing === 0, label: 'Healthy Alert Channels' },
          { ok: Boolean(g.dedicatedAuditHmacSecret), label: 'Dedicated Audit HMAC Key' },
          { ok: g.allowSelfJitApproval === false, label: 'Dual-Control JIT Approval' },
        ];
        const passed = checks.filter(c => c.ok).length;
        const postureScore = Math.round((passed / checks.length) * 100);
        const rawAttentionItems: Array<{ label: string; href: string; tone: 'danger' | 'warn' }> = [];
        if ((analytics.vault.rotationOverdueCount ?? 0) > 0) {
          rawAttentionItems.push({ label: `${analytics.vault.rotationOverdueCount} overdue secret rotation(s)`, href: '/vault?tab=dashboard', tone: 'danger' });
        }
        if (analytics.alerts.webhooksFailing > 0) {
          rawAttentionItems.push({ label: `${analytics.alerts.webhooksFailing} failing alert webhook(s)`, href: '/alerts', tone: 'danger' });
        }
        if (analytics.access.jitPending > 0 && uiAccess.accessTabs.org) {
          rawAttentionItems.push({ label: `${analytics.access.jitPending} pending JIT request(s)`, href: '/access?tab=jit', tone: 'warn' });
        }
        if (analytics.shares.expiringSoon48h > 0) {
          rawAttentionItems.push({ label: `${analytics.shares.expiringSoon48h} share(s) expiring <48h`, href: '/shares?tab=dashboard', tone: 'warn' });
        }
        if ((analytics.access.passportsExpiring7d ?? 0) > 0 && uiAccess.accessTabs.passports) {
          rawAttentionItems.push({ label: `${analytics.access.passportsExpiring7d} passport(s) expiring <7d`, href: '/access?tab=passports', tone: 'warn' });
        }
        const attentionItems = rawAttentionItems.filter(item => canVisitHref(item.href, uiAccess));

        return (
          <div className="card" style={{ marginBottom: 'var(--space-lg)' }}>
            <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
                  <h3 style={{ fontSize: '1.05rem', margin: 0 }}>🛡️ Control Plane Security &amp; Governance Posture</h3>
                  <span
                    className={`badge ${postureScore >= 80 ? 'badge-success' : postureScore >= 50 ? 'badge-warning' : 'badge-error'}`}
                    style={{ fontFamily: 'var(--font-mono)' }}
                  >
                    Readiness Score: {postureScore}% ({passed}/{checks.length})
                  </span>
                </div>
                <p style={{ fontSize: '0.78rem', color: 'var(--outline)', margin: 0, marginTop: 2 }}>
                  Live enforcement guardrails from PostgreSQL System Settings across external burn-links, Machine Passports, JIT elevation, trash retention, and sessions.
                </p>
              </div>
              {uiAccess.canAccessSettings && (
                <Link href="/settings" className="btn btn-ghost" style={{ padding: '0.32rem 0.7rem', fontSize: '0.75rem' }}>
                  ⚙️ Configure Policies →
                </Link>
              )}
            </div>

            {attentionItems.length > 0 && (
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: '0.45rem',
                  alignItems: 'center',
                  padding: '0.6rem 0.85rem',
                  marginBottom: 'var(--space-md)',
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(245, 158, 11, 0.08)',
                  border: '1px solid rgba(245, 158, 11, 0.28)',
                  fontSize: '0.76rem',
                }}
              >
                <strong style={{ color: '#fcd34d' }}>⚡ Action Needed:</strong>
                {attentionItems.map(item => (
                  <Link
                    key={item.label}
                    href={item.href}
                    className={`badge ${item.tone === 'danger' ? 'badge-error' : 'badge-warning'}`}
                    style={{ textDecoration: 'none' }}
                  >
                    {item.label} →
                  </Link>
                ))}
              </div>
            )}

            <div className="entity-cards-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(215px, 1fr))' }}>
              <div className="surface-item" style={{ padding: '0.8rem' }}>
                <div style={{ fontSize: '0.74rem', color: 'var(--outline)' }}>🔥 External Burn Links</div>
                <div style={{ fontWeight: 700, fontSize: '0.9rem', marginTop: 4, color: g.allowExternalShareLinks ? '#34d399' : '#fda4af' }}>
                  {g.allowExternalShareLinks ? 'Enabled' : 'Disabled Globally'}
                </div>
                <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)', marginTop: 3 }}>
                  Max {g.maxExternalShareViews} views · {g.requireExternalSharePin ? 'PIN Mandatory' : 'PIN Optional'}
                </div>
              </div>
              <div className="surface-item" style={{ padding: '0.8rem' }}>
                <div style={{ fontSize: '0.74rem', color: 'var(--outline)' }}>📤 Credential Exports</div>
                <div style={{ fontWeight: 700, fontSize: '0.9rem', marginTop: 4, color: g.credentialExportMode === 'ALLOW_PLAINTEXT' ? '#fcd34d' : '#34d399' }}>
                  {EXPORT_MODES[g.credentialExportMode]}
                </div>
                {analytics.transfers && (
                  <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)', marginTop: 3 }}>
                    {countOf(analytics.transfers.exports.files, 'export')} · {countOf(analytics.transfers.imports.files, 'import')} in {analytics.transfers.days} days
                  </div>
                )}
              </div>
              <div className="surface-item" style={{ padding: '0.8rem' }}>
                <div style={{ fontSize: '0.74rem', color: 'var(--outline)' }}>🤖 Passport &amp; JIT Guardrails</div>
                <div style={{ fontWeight: 700, fontSize: '0.9rem', marginTop: 4, color: '#f8fafc', fontFamily: 'var(--font-mono)' }}>
                  JWT ≤ {g.maxPassportTokenTtl} · JIT ≤ {g.maxJitDurationHours}h
                </div>
                <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)', marginTop: 3 }}>
                  {g.requirePassportIpAllowlist ? '🔒 Passport IP Allowlist Required' : 'Passport IP Optional'} · {g.allowSelfJitApproval === false ? 'Dual-Control JIT' : 'Self-Approve On'}
                </div>
              </div>
              <div className="surface-item" style={{ padding: '0.8rem' }}>
                <div style={{ fontSize: '0.74rem', color: 'var(--outline)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span>🗑️ Recycle Bin &amp; Digest</span>
                  {uiAccess.canAccessRecycleBin && (
                    <Link href="/recycle-bin" style={{ color: 'var(--primary)', fontSize: '0.72rem' }}>Open →</Link>
                  )}
                </div>
                <div style={{ fontWeight: 700, fontSize: '0.9rem', marginTop: 4, color: '#f8fafc', fontFamily: 'var(--font-mono)' }}>
                  {analytics.vault.trashCount ?? 0} Deleted · {g.trashRetentionDays > 0 ? `${g.trashRetentionDays}d Purge` : 'Keep Forever'}
                </div>
                <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)', marginTop: 3 }}>
                  Daily Digest: {g.enableScheduledSecurityDigest ? 'Scheduled Auto On' : 'Manual Only'}
                </div>
              </div>
              <div className="surface-item" style={{ padding: '0.8rem' }}>
                <div style={{ fontSize: '0.74rem', color: 'var(--outline)' }}>🔐 Auth &amp; Incident Controls</div>
                <div style={{ fontWeight: 700, fontSize: '0.9rem', marginTop: 4, color: g.vaultReadOnlyMode ? '#fda4af' : '#34d399' }}>
                  {g.vaultReadOnlyMode ? '❄️ Read-Only Freeze Active' : '✅ Normal Write Operations'}
                </div>
                <div style={{ fontSize: '0.73rem', color: 'var(--on-surface-variant)', marginTop: 3 }}>
                  2FA {g.requireTotp2fa ? 'Enforced' : 'Optional'} · Global IP {g.globalIpRestrictionEnabled ? 'On' : 'Off'}
                </div>
              </div>
            </div>
          </div>
        );
      })()}

      <div className="card" style={{ marginBottom: 'var(--space-lg)' }}>
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <div>
            <h3 style={{ fontSize: '1.05rem', margin: 0 }}>🧭 Control Plane Sections Overview</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--outline)', margin: 0, marginTop: 2 }}>
              Live status across every feature area. Jump straight to a workspace or open its dedicated analytics dashboard tab.
            </p>
          </div>
          <ViewModeToggle value={viewMode} onChange={setViewMode} />
        </div>

        {viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {moduleHighlights.map(mod => (
              <div key={mod.href} className="surface-item" style={{ padding: '0.95rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                  <span style={{ fontWeight: 700, fontSize: '0.88rem', color: '#fff' }}>{mod.title}</span>
                  <span className="badge badge-primary">{mod.badge}</span>
                </div>
                <div style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--primary)', fontFamily: 'var(--font-mono)' }}>
                  {mod.primaryStat}
                </div>
                <div style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)' }}>{mod.secondaryStat}</div>
                <div style={{ display: 'flex', gap: '0.4rem', marginTop: 'auto', paddingTop: 6 }}>
                  <Link href={mod.dashHref} className="btn btn-ghost" style={{ flex: 1, padding: '0.32rem 0.6rem', fontSize: '0.74rem' }}>
                    📊 Dashboard
                  </Link>
                  <Link href={mod.href} className="btn btn-primary" style={{ flex: 1, padding: '0.32rem 0.6rem', fontSize: '0.74rem' }}>
                    Open →
                  </Link>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Module</th>
                  <th>Live Telemetry</th>
                  <th>Breakdown</th>
                  <th>Tag</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {moduleHighlights.map(mod => (
                  <tr key={mod.href} style={{ cursor: 'default' }}>
                    <td style={{ fontWeight: 600, color: '#fff' }}>{mod.title}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary)', fontWeight: 600 }}>{mod.primaryStat}</td>
                    <td style={{ color: 'var(--on-surface-variant)', fontSize: '0.78rem' }}>{mod.secondaryStat}</td>
                    <td><span className="badge badge-primary">{mod.badge}</span></td>
                    <td style={{ textAlign: 'right' }}>
                      <div style={{ display: 'inline-flex', gap: '0.4rem' }}>
                        <Link href={mod.dashHref} className="btn btn-ghost" style={{ padding: '0.28rem 0.58rem', fontSize: '0.73rem' }}>
                          📊 Dashboard
                        </Link>
                        <Link href={mod.href} className="btn btn-primary" style={{ padding: '0.28rem 0.58rem', fontSize: '0.73rem' }}>
                          Open →
                        </Link>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Organization Portfolio & Active Projects */}
      <div className="card" style={{ marginBottom: 'var(--space-lg)' }}>
        <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
          <div>
            <h3 style={{ fontSize: '1.05rem', margin: 0 }}>🏢 Organizations &amp; Projects Matrix</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--outline)', margin: 0, marginTop: 2 }}>
              All projects inside {activeOrganization?.name || 'your active organization'} ({analytics?.vault.byProject.length ?? projects.length} projects).
            </p>
          </div>
          {uiAccess.canAccessProjects && (
            <Link href="/projects?tab=dashboard" className="btn btn-ghost" style={{ padding: '0.32rem 0.7rem', fontSize: '0.75rem' }}>
              📊 Org Dashboard →
            </Link>
          )}
        </div>

        {viewMode === 'card' ? (
          <div className="entity-cards-grid">
            {(analytics?.vault.byProject || []).map(p => (
              <div
                key={p.id}
                className="surface-item"
                style={{
                  padding: '0.9rem',
                  borderColor: activeProject?.id === p.id ? 'rgba(45, 212, 191, 0.48)' : undefined,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.45rem',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.4rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', minWidth: 0 }}>
                    <span className="vault-folder-icon-wrap" style={{ width: 22, height: 22 }} aria-hidden="true">
                      {activeProject?.id === p.id ? <IconFolderOpen size={13} /> : <IconFolder size={13} />}
                    </span>
                    <span style={{ fontWeight: 700, color: '#fff', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {p.name}
                    </span>
                  </div>
                  <span className="badge badge-primary">{String(p.metadata?.criticality || 'STANDARD')}</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)' }}>
                  <span>🔑 {p.secretCount}</span>
                  <span>🌿 {p.envCount}</span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }} title="Folders">
                    <VaultFolderIcon size="xs" open />
                    <span>{p.folderCount}</span>
                  </span>
                  <span>🔗 {p.shareCount}</span>
                </div>
                <div style={{ display: 'flex', gap: '0.4rem', marginTop: 4 }}>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ flex: 1, padding: '0.28rem 0.5rem', fontSize: '0.73rem' }}
                    onClick={() => {
                      selectProject(p.id);
                      addToast(`Scoped to ${p.name}`);
                    }}
                  >
                    Filter Scope
                  </button>
                  <Link
                    href="/vault"
                    onClick={() => selectProject(p.id)}
                    className="btn btn-primary"
                    style={{ flex: 1, padding: '0.28rem 0.5rem', fontSize: '0.73rem' }}
                  >
                    Vault →
                  </Link>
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
                  <th>Region</th>
                  <th>Credentials</th>
                  <th>Envs / Folders</th>
                  <th>Shares</th>
                  <th style={{ textAlign: 'right' }}>Open</th>
                </tr>
              </thead>
              <tbody>
                {(analytics?.vault.byProject || []).map(p => (
                  <tr key={p.id} style={{ cursor: 'default' }}>
                    <td style={{ fontWeight: 600, color: '#fff' }}>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem' }}>
                        <span className="vault-folder-icon-wrap" style={{ width: 20, height: 20, borderRadius: 5 }} aria-hidden="true">
                          {activeProject?.id === p.id ? <IconFolderOpen size={12} /> : <IconFolder size={12} />}
                        </span>
                        <span>{p.name}</span>
                      </span>
                    </td>
                    <td><span className="badge badge-primary">{String(p.metadata?.criticality || 'STANDARD')}</span></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>{String(p.metadata?.region || 'global')}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary)', fontWeight: 700 }}>{p.secretCount}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>{p.envCount} / {p.folderCount}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}>{p.shareCount}</td>
                    <td style={{ textAlign: 'right' }}>
                      <Link href="/vault" onClick={() => selectProject(p.id)} className="btn btn-ghost" style={{ padding: '0.25rem 0.55rem', fontSize: '0.73rem' }}>
                        Open Vault →
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Bottom: Micro-Shares Watch & Recent Audit Stream */}
      <div className="charts-grid-2">
        <div className="card">
          <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
            <h3 style={{ fontSize: '1rem', margin: 0 }}>🔗 Active Micro-Shares Watch</h3>
            <Link href="/shares?tab=dashboard" className="btn btn-ghost" style={{ padding: '0.28rem 0.65rem', fontSize: '0.74rem' }}>
              📊 Shares Dashboard →
            </Link>
          </div>
          {receivedShares.length === 0 && activeGrantedShares.length === 0 ? (
            <div className="chart-empty">No active micro-shares in this scope.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              {receivedShares.slice(0, 3).map(s => (
                <div key={s.shareId} className="surface-item" style={{ padding: '0.58rem 0.78rem', fontSize: '0.78rem' }}>
                  <div style={{ fontWeight: 600, color: '#fff', display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                    <span>📥 {s.credential.name}</span>
                    <span className="badge badge-primary">{s.permission}</span>
                  </div>
                  <div style={{ color: 'var(--outline)', fontSize: '0.72rem', marginTop: 2 }}>
                    {s.organization.name} › {s.project?.name || 'Default'} › {s.credential.environment}
                  </div>
                </div>
              ))}
              {activeGrantedShares.slice(0, 3).map(s => (
                <div key={s.id} className="surface-item" style={{ padding: '0.58rem 0.78rem', fontSize: '0.78rem' }}>
                  <div style={{ fontWeight: 600, color: '#fff', display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                    <span>📤 {s.secret?.name} → {s.sharedWithUser.email}</span>
                    <span className="badge badge-primary">{s.permission}</span>
                  </div>
                  <div style={{ color: 'var(--tertiary)', fontSize: '0.71rem', marginTop: 2 }}>
                    Expires: {new Date(s.expiresAt).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
            <h3 style={{ fontSize: '1rem', margin: 0 }}>📜 Live Audit Activity</h3>
            {uiAccess.canAccessAudit && (
              <Link href="/audit?tab=dashboard" className="btn btn-ghost" style={{ padding: '0.28rem 0.65rem', fontSize: '0.74rem' }}>
                📊 Audit Dashboard →
              </Link>
            )}
          </div>
          {auditEvents.length === 0 ? (
            <div className="chart-empty">No recent audit activity recorded yet.</div>
          ) : viewMode === 'card' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
              {auditEvents.slice(0, 6).map(ev => (
                <div key={ev.id} className="surface-item" style={{ padding: '0.52rem 0.75rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span className={getAuditActionBadgeClass(ev.action)}>{ev.action}</span>
                      <span style={{ fontSize: '0.76rem', color: '#fff', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {ev.actorName || ev.actorType}
                      </span>
                    </div>
                    <div style={{ fontSize: '0.7rem', color: 'var(--outline)', marginTop: 2, fontFamily: 'var(--font-mono)' }}>
                      {ev.project?.name || 'Org-wide'} · {new Date(ev.createdAt).toLocaleString()}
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
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Project</th>
                  </tr>
                </thead>
                <tbody>
                  {auditEvents.slice(0, 6).map(ev => (
                    <tr key={ev.id} style={{ cursor: 'default' }}>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)' }}>
                        {new Date(ev.createdAt).toLocaleTimeString()}
                      </td>
                      <td style={{ fontSize: '0.76rem' }}>{ev.actorName || ev.actorType}</td>
                      <td><span className={getAuditActionBadgeClass(ev.action)}>{ev.action}</span></td>
                      <td style={{ fontSize: '0.75rem' }}>{ev.project?.name || 'Org-wide'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
