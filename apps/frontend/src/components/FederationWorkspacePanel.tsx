'use client';

import { useCallback, useEffect, useState } from 'react';
import * as api from '@/lib/api';
import { useAuth } from '@/lib/auth-context';
import { useToast } from '@/lib/toast-context';
import SmoothSelect from '@/components/SmoothSelect';
import CloseButton from '@/components/CloseButton';
import { IconCopy, IconPlus, IconRefresh, IconShield, IconTrash } from '@/components/kv-icons';

interface Props {
  compact?: boolean;
}

const DEFAULT_SCOPE_CHOICES = [
  'development:read',
  'development:write',
  'staging:read',
  'staging:write',
  'production:read',
  'production:write',
  '*:read',
];

export default function FederationWorkspacePanel({ compact = false }: Props) {
  const { accessToken, organizations, activeOrganization, user, hasPermission } = useAuth();
  const { addToast } = useToast();

  const [selectedOrgId, setSelectedOrgId] = useState<string>(activeOrganization?.id || '');
  useEffect(() => {
    if (activeOrganization?.id && !selectedOrgId) {
      setSelectedOrgId(activeOrganization.id);
    }
  }, [activeOrganization?.id, selectedOrgId]);

  const effectiveOrgId = selectedOrgId || activeOrganization?.id || organizations[0]?.id || '';
  const canManageRoles = Boolean(user?.isPlatformAdmin || hasPermission('manage_roles'));
  const canManageIdentities = Boolean(user?.isPlatformAdmin || hasPermission('manage_identities'));

  const [subTab, setSubTab] = useState<'mapping' | 'scim' | 'workloads'>('mapping');
  const [loading, setLoading] = useState(false);

  const [orgProjects, setOrgProjects] = useState<api.ProjectSummary[]>([]);
  const [customRoles, setCustomRoles] = useState<api.RoleDefinition[]>([]);
  const [presets, setPresets] = useState<api.FederationPresetsResponse | null>(null);

  // Role mapping state
  const [rules, setRules] = useState<api.RoleMappingRuleItem[]>([]);
  const [ruleSource, setRuleSource] = useState<'ANY' | 'OIDC' | 'LDAP' | 'SCIM'>('ANY');
  const [ruleClaim, setRuleClaim] = useState('groups');
  const [ruleMatch, setRuleMatch] = useState<'EXACT' | 'PREFIX' | 'CONTAINS' | 'REGEX'>('EXACT');
  const [ruleValue, setRuleValue] = useState('');
  const [ruleTargetRole, setRuleTargetRole] = useState<'USER' | 'AUDITOR' | 'ADMIN' | 'OWNER'>('ADMIN');
  const [ruleCustomRoleId, setRuleCustomRoleId] = useState('');
  const [ruleProjectId, setRuleProjectId] = useState('');
  const [ruleProjectRole, setRuleProjectRole] = useState<'VIEWER' | 'EDITOR' | 'ADMIN'>('EDITOR');
  const [rulePriority, setRulePriority] = useState(100);
  const [creatingRule, setCreatingRule] = useState(false);

  // Role mapping simulator state
  const [simSource, setSimSource] = useState<'OIDC' | 'LDAP' | 'SCIM'>('OIDC');
  const [simGroups, setSimGroups] = useState('platform-admins, payments-prod-ro');
  const [simClaimsJson, setSimClaimsJson] = useState('{"email":"alex@acme.io","department":"Platform Security"}');
  const [simResult, setSimResult] = useState<Awaited<ReturnType<typeof api.simulateRoleMapping>> | null>(null);
  const [simulating, setSimulating] = useState(false);

  // SCIM tokens state
  const [scimTokens, setScimTokens] = useState<api.ScimTokenItem[]>([]);
  const [scimName, setScimName] = useState('');
  const [scimAllowedIps, setScimAllowedIps] = useState('');
  const [scimDays, setScimDays] = useState(365);
  const [creatingScim, setCreatingScim] = useState(false);
  const [revealedScimToken, setRevealedScimToken] = useState<string | null>(null);

  // Federated workload policies state
  const [policies, setPolicies] = useState<api.FederatedPolicyItem[]>([]);
  const [fedPreset, setFedPreset] = useState<api.FederatedPreset>('GITHUB_ACTIONS');
  const [fedName, setFedName] = useState('');
  const [fedProjectId, setFedProjectId] = useState('');
  const [fedIssuer, setFedIssuer] = useState('https://token.actions.githubusercontent.com');
  const [fedJwks, setFedJwks] = useState('');
  const [fedAudience, setFedAudience] = useState('infra-vault');
  const [fedSubject, setFedSubject] = useState('repo:acme-org/payments-api:environment:production');
  const [fedClaimsText, setFedClaimsText] = useState('repository_owner=acme-org');
  const [fedScopes, setFedScopes] = useState<string[]>(['production:read']);
  const [fedAllowedIps, setFedAllowedIps] = useState('');
  const [fedMaxTtl, setFedMaxTtl] = useState('15m');
  const [creatingFed, setCreatingFed] = useState(false);
  const [snippetPolicy, setSnippetPolicy] = useState<api.FederatedPolicyItem | null>(null);

  const loadAll = useCallback(async () => {
    if (!accessToken || !effectiveOrgId) return;
    setLoading(true);
    try {
      const [presetRes, projRes, rolesRes] = await Promise.all([
        api.getFederationPresets(accessToken),
        api.listOrgProjects(accessToken, effectiveOrgId),
        api.listOrgRoles(accessToken, effectiveOrgId).catch(() => ({ customRoles: [], builtinRoles: [], permissionCatalog: [] })),
      ]);
      setPresets(presetRes);
      const projs = [...(projRes.data || [])].sort((a, b) =>
        a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true }),
      );
      setOrgProjects(projs);
      if (projs.length > 0 && !fedProjectId) setFedProjectId(projs[0].id);
      setCustomRoles(rolesRes.customRoles || []);

      const calls: Promise<void>[] = [];
      if (canManageRoles) {
        calls.push(
          api.listRoleMappings(accessToken, effectiveOrgId).then(r => setRules(r.rules || [])).catch(() => setRules([])),
        );
      }
      if (canManageIdentities) {
        calls.push(
          api.listScimTokens(accessToken, effectiveOrgId).then(r => setScimTokens(r.tokens || [])).catch(() => setScimTokens([])),
          api.listFederatedPolicies(accessToken, effectiveOrgId).then(r => setPolicies(r.policies || [])).catch(() => setPolicies([])),
        );
      }
      await Promise.all(calls);
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }, [accessToken, effectiveOrgId, canManageRoles, canManageIdentities, fedProjectId, addToast]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  function applyFederatedPreset(preset: api.FederatedPreset) {
    setFedPreset(preset);
    const info = presets?.federatedPresets?.[preset];
    if (!info) return;
    if (info.issuerUrl) setFedIssuer(info.issuerUrl);
    setFedAudience(info.audience);
    setFedSubject(info.subjectHint);
    const lines = Object.entries(info.sampleClaims || {}).map(([k, v]) => `${k}=${v}`);
    setFedClaimsText(lines.join('\n'));
  }

  async function handleCreateRule(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !effectiveOrgId || !ruleValue.trim()) return;
    setCreatingRule(true);
    try {
      await api.createRoleMapping(accessToken, effectiveOrgId, {
        sourceType: ruleSource,
        claimName: ruleClaim.trim() || 'groups',
        matchType: ruleMatch,
        claimValue: ruleValue.trim(),
        targetRole: ruleTargetRole,
        targetCustomRoleId: ruleCustomRoleId || null,
        targetProjectId: ruleProjectId || null,
        targetProjectRole: ruleProjectId ? ruleProjectRole : null,
        priority: Number(rulePriority) || 100,
      });
      setRuleValue('');
      addToast('Role mapping rule created');
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCreatingRule(false);
    }
  }

  async function handleSimulate(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !effectiveOrgId) return;
    setSimulating(true);
    try {
      let claims: Record<string, unknown> = {};
      if (simClaimsJson.trim()) {
        claims = JSON.parse(simClaimsJson);
      }
      const groups = simGroups
        .split(/[,\n]+/)
        .map(s => s.trim())
        .filter(Boolean);
      const res = await api.simulateRoleMapping(accessToken, effectiveOrgId, {
        sourceType: simSource,
        claims,
        groups,
      });
      setSimResult(res);
    } catch (err: unknown) {
      addToast((err as Error).message || 'Invalid JSON claims', 'error');
    } finally {
      setSimulating(false);
    }
  }

  async function handleCreateScimToken(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !effectiveOrgId || !scimName.trim()) return;
    setCreatingScim(true);
    try {
      const res = await api.createScimToken(accessToken, effectiveOrgId, {
        name: scimName.trim(),
        allowedIps: scimAllowedIps.trim() || undefined,
        expiresInDays: Number(scimDays) || undefined,
      });
      setRevealedScimToken(res.token);
      setScimName('');
      setScimAllowedIps('');
      addToast('SCIM 2.0 Bearer token created — save it now');
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCreatingScim(false);
    }
  }

  async function handleCreateFederatedPolicy(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !effectiveOrgId || !fedProjectId || !fedName.trim()) return;
    setCreatingFed(true);
    try {
      const claimConditions: Record<string, string> = {};
      for (const line of fedClaimsText.split(/[\n;]+/)) {
        const eq = line.indexOf('=');
        if (eq > 0) {
          const k = line.slice(0, eq).trim();
          const v = line.slice(eq + 1).trim();
          if (k && v) claimConditions[k] = v;
        }
      }
      const res = await api.createFederatedPolicy(accessToken, effectiveOrgId, {
        projectId: fedProjectId,
        name: fedName.trim(),
        providerPreset: fedPreset,
        issuerUrl: fedIssuer.trim(),
        jwksUri: fedJwks.trim() || null,
        audience: fedAudience.trim() || 'infra-vault',
        subjectPattern: fedSubject.trim(),
        claimConditions: Object.keys(claimConditions).length > 0 ? claimConditions : null,
        scopes: fedScopes.length > 0 ? fedScopes : ['production:read'],
        allowedIps: fedAllowedIps.trim() || undefined,
        maxTokenTtl: fedMaxTtl.trim() || '15m',
      });
      setFedName('');
      setSnippetPolicy(res.policy);
      addToast('Federated Workload Credential Policy created');
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCreatingFed(false);
    }
  }

  const originBase = typeof window !== 'undefined' ? window.location.origin : 'https://localhost:8443';
  const scimEndpointUrl = `${api.getApiBase() === originBase ? originBase : api.getApiBase()}/api/v1/scim/v2`;

  if (!effectiveOrgId) {
    return (
      <div className="card" style={{ padding: '1rem' }}>
        <p style={{ margin: 0, fontSize: '0.84rem', color: 'var(--outline)' }}>
          Select or create an organization first to manage Role Mappings, SCIM Tokens, and Federated Workload Policies.
        </p>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: compact ? 'var(--space-md)' : 'var(--space-lg)' }}>
      {/* Organization Header & Sub-tab Strip */}
      <div
        className="card"
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: '0.75rem',
          flexWrap: 'wrap',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
            <IconShield size={16} />
            <strong style={{ fontSize: '0.92rem' }}>Organization Identity &amp; Federation Plane</strong>
          </div>
          {organizations.length > 1 && (
            <div style={{ minWidth: 210 }}>
              <SmoothSelect
                ariaLabel="Target Organization"
                value={effectiveOrgId}
                onChange={setSelectedOrgId}
                options={organizations.map(o => ({ value: o.id, label: `${o.name} (${o.role})` }))}
              />
            </div>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
          <button
            type="button"
            className={`tab-pill ${subTab === 'mapping' ? 'active' : ''}`}
            onClick={() => setSubTab('mapping')}
          >
            🎭 Role Mapping ({rules.length})
          </button>
          <button
            type="button"
            className={`tab-pill ${subTab === 'scim' ? 'active' : ''}`}
            onClick={() => setSubTab('scim')}
          >
            🔁 SCIM 2.0 Tokens ({scimTokens.filter(t => t.isActive).length})
          </button>
          <button
            type="button"
            className={`tab-pill ${subTab === 'workloads' ? 'active' : ''}`}
            onClick={() => setSubTab('workloads')}
          >
            🤖 Federated Workloads ({policies.length})
          </button>
          <button type="button" className="btn btn-ghost" style={{ fontSize: '0.75rem' }} onClick={() => void loadAll()} disabled={loading}>
            <IconRefresh size={13} />
          </button>
        </div>
      </div>

      {/* 1. Role Mapping Rules + Live Simulator */}
      {subTab === 'mapping' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 'var(--space-md)' }}>
          <div className="card">
            <h4 style={{ margin: '0 0 0.25rem' }}>🎭 Claim / Group → Vault Role Mapping Rules</h4>
            <p style={{ margin: '0 0 0.85rem', fontSize: '0.77rem', color: 'var(--outline)' }}>
              Automatically promote users on OIDC login, LDAP bind, or SCIM group push based on claim patterns. Highest matching priority wins.
            </p>
            {canManageRoles ? (
              <form onSubmit={handleCreateRule} style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: '0.6rem' }}>
                <div>
                  <label className="form-label">Source IdP</label>
                  <SmoothSelect
                    ariaLabel="Source IdP"
                    value={ruleSource}
                    onChange={v => setRuleSource(v as typeof ruleSource)}
                    options={[
                      { value: 'ANY', label: 'Any Provider (OIDC + LDAP + SCIM)' },
                      { value: 'OIDC', label: 'OIDC Only' },
                      { value: 'LDAP', label: 'LDAP / AD Only' },
                      { value: 'SCIM', label: 'SCIM 2.0 Groups Only' },
                    ]}
                  />
                </div>
                <div>
                  <label className="form-label">Match Operator</label>
                  <SmoothSelect
                    ariaLabel="Match Operator"
                    value={ruleMatch}
                    onChange={v => setRuleMatch(v as typeof ruleMatch)}
                    options={[
                      { value: 'EXACT', label: 'Exact Match' },
                      { value: 'PREFIX', label: 'Starts With (Prefix)' },
                      { value: 'CONTAINS', label: 'Contains Substring' },
                      { value: 'REGEX', label: 'Safe Regex (ReDoS-Guarded)' },
                    ]}
                  />
                </div>
                <div>
                  <label className="form-label">Claim Path / Attr</label>
                  <input className="form-input" value={ruleClaim} onChange={e => setRuleClaim(e.target.value)} placeholder="groups or department" required />
                </div>
                <div>
                  <label className="form-label">Expected Value / Pattern *</label>
                  <input className="form-input" value={ruleValue} onChange={e => setRuleValue(e.target.value)} placeholder="platform-admins" required />
                </div>
                <div>
                  <label className="form-label">Target Org Role</label>
                  <SmoothSelect
                    ariaLabel="Target Org Role"
                    value={ruleTargetRole}
                    onChange={v => setRuleTargetRole(v as typeof ruleTargetRole)}
                    options={[
                      { value: 'USER', label: 'USER' },
                      { value: 'AUDITOR', label: 'AUDITOR' },
                      { value: 'ADMIN', label: 'ADMIN' },
                      { value: 'OWNER', label: 'OWNER (Owner / Superadmin only)' },
                    ]}
                  />
                </div>
                <div>
                  <label className="form-label">Custom RBAC Role (Optional)</label>
                  <SmoothSelect
                    ariaLabel="Custom RBAC Role"
                    value={ruleCustomRoleId}
                    onChange={setRuleCustomRoleId}
                    options={[
                      { value: '', label: 'None (Use Built-In Org Role)' },
                      ...customRoles.map(cr => ({ value: cr.id, label: cr.name })),
                    ]}
                  />
                </div>
                <div>
                  <label className="form-label">Target Project (Optional)</label>
                  <SmoothSelect
                    ariaLabel="Target Project"
                    value={ruleProjectId}
                    onChange={setRuleProjectId}
                    options={[
                      { value: '', label: 'Organization-level only' },
                      ...orgProjects.map(p => ({ value: p.id, label: p.name })),
                    ]}
                  />
                </div>
                <div>
                  <label className="form-label">{ruleProjectId ? 'Project Role' : 'Evaluation Priority'}</label>
                  {ruleProjectId ? (
                    <SmoothSelect
                      ariaLabel="Project Role"
                      value={ruleProjectRole}
                      onChange={v => setRuleProjectRole(v as typeof ruleProjectRole)}
                      options={[
                        { value: 'VIEWER', label: 'Project VIEWER' },
                        { value: 'EDITOR', label: 'Project EDITOR' },
                        { value: 'ADMIN', label: 'Project ADMIN' },
                      ]}
                    />
                  ) : (
                    <input
                      className="form-input"
                      type="number"
                      min={1}
                      max={10000}
                      value={rulePriority}
                      onChange={e => setRulePriority(Number(e.target.value))}
                    />
                  )}
                </div>
                <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end' }}>
                  <button type="submit" className="btn btn-primary" disabled={creatingRule || !ruleValue.trim()}>
                    <IconPlus size={14} /> {creatingRule ? 'Saving…' : 'Add Mapping Rule'}
                  </button>
                </div>
              </form>
            ) : (
              <p className="badge badge-warning">Requires manage_roles permission to edit rules.</p>
            )}

            <div style={{ marginTop: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
              {rules.length === 0 ? (
                <div style={{ fontSize: '0.78rem', color: 'var(--outline)' }}>No role mapping rules defined yet.</div>
              ) : (
                rules.map(r => (
                  <div
                    key={r.id}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: '0.5rem',
                      padding: '0.55rem 0.7rem',
                      borderRadius: 8,
                      background: 'var(--surface-container-low)',
                      border: '1px solid var(--border-subtle)',
                      fontSize: '0.76rem',
                    }}
                  >
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                        <span className="badge">{r.sourceType}</span>
                        <code>{r.claimName}</code>
                        <span style={{ color: 'var(--outline)' }}>{r.matchType}</span>
                        <code style={{ color: 'var(--primary)' }}>&quot;{r.claimValue}&quot;</code>
                        <span>→</span>
                        <span className="badge badge-primary">{r.targetRole}</span>
                        {r.targetCustomRole && <span className="badge">+{r.targetCustomRole.name}</span>}
                        {r.targetProject && (
                          <span className="badge">
                            {r.targetProject.name}: {r.targetProjectRole}
                          </span>
                        )}
                      </div>
                    </div>
                    {canManageRoles && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ padding: '0.25rem 0.45rem', color: '#fda4af' }}
                        onClick={async () => {
                          if (!accessToken) return;
                          await api.deleteRoleMapping(accessToken, effectiveOrgId, r.id);
                          addToast('Rule deleted');
                          await loadAll();
                        }}
                      >
                        <IconTrash size={13} />
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="card">
            <h4 style={{ margin: '0 0 0.25rem' }}>🧪 Dry-Run Claim &amp; Group Simulator</h4>
            <p style={{ margin: '0 0 0.85rem', fontSize: '0.77rem', color: 'var(--outline)' }}>
              Test raw OIDC / LDAP claims and groups before enabling SSO or SCIM provisioning in production.
            </p>
            <form onSubmit={handleSimulate} style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
              <div>
                <label className="form-label">Simulated Source</label>
                <SmoothSelect
                  ariaLabel="Simulated Source"
                  value={simSource}
                  onChange={v => setSimSource(v as typeof simSource)}
                  options={[
                    { value: 'OIDC', label: 'OIDC Token Login' },
                    { value: 'LDAP', label: 'LDAP / Active Directory Bind' },
                    { value: 'SCIM', label: 'SCIM 2.0 Group Push' },
                  ]}
                />
              </div>
              <div>
                <label className="form-label">Groups (comma separated)</label>
                <input className="form-input" value={simGroups} onChange={e => setSimGroups(e.target.value)} />
              </div>
              <div>
                <label className="form-label">Extra Claims JSON</label>
                <textarea
                  className="form-input"
                  rows={3}
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}
                  value={simClaimsJson}
                  onChange={e => setSimClaimsJson(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-ghost" disabled={simulating || !canManageRoles}>
                {simulating ? 'Evaluating…' : '▶ Evaluate Effective Access'}
              </button>
            </form>

            {simResult && (
              <div
                style={{
                  marginTop: '0.8rem',
                  padding: '0.75rem',
                  borderRadius: 10,
                  background: 'rgba(45, 212, 191, 0.06)',
                  border: '1px solid rgba(45, 212, 191, 0.25)',
                  fontSize: '0.78rem',
                }}
              >
                <div>
                  <strong>Resolved Org Role:</strong>{' '}
                  <span className="badge badge-primary">{simResult.resolvedOrgRole}</span>
                  {simResult.resolvedCustomRoleId && <span className="badge" style={{ marginLeft: 6 }}>Custom Role Attached</span>}
                </div>
                <div style={{ marginTop: 6, color: 'var(--on-surface-variant)' }}>
                  Matched Rules: <strong>{simResult.matchedRules.length}</strong> | Project Grants:{' '}
                  <strong>{simResult.resolvedProjects.length}</strong>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 2. SCIM 2.0 Provisioning Tokens */}
      {subTab === 'scim' && (
        <div className="card">
          <h4 style={{ margin: '0 0 0.25rem' }}>🔁 SCIM 2.0 Provisioning Endpoint &amp; Bearer Tokens</h4>
          <p style={{ margin: '0 0 0.8rem', fontSize: '0.77rem', color: 'var(--outline)' }}>
            Connect Okta, Microsoft Entra ID, Authentik, or Keycloak SCIM push directly to automatically create, group-sync, and deprovision users + active sessions + micro-shares.
          </p>

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.5rem',
              padding: '0.6rem 0.85rem',
              borderRadius: 8,
              background: 'var(--surface-container-low)',
              border: '1px solid var(--border-subtle)',
              marginBottom: '0.9rem',
              flexWrap: 'wrap',
            }}
          >
            <span style={{ fontSize: '0.78rem' }}>
              <strong>SCIM Base URL:</strong> <code style={{ color: 'var(--primary)' }}>{scimEndpointUrl}</code>
            </span>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ fontSize: '0.74rem' }}
              onClick={() => {
                navigator.clipboard?.writeText(scimEndpointUrl).catch(() => {});
                addToast('Copied SCIM 2.0 Base URL');
              }}
            >
              <IconCopy size={13} /> Copy SCIM URL
            </button>
          </div>

          {revealedScimToken && (
            <div
              style={{
                padding: '0.85rem',
                borderRadius: 10,
                background: 'rgba(16, 185, 129, 0.1)',
                border: '1px solid rgba(52, 211, 153, 0.4)',
                marginBottom: '0.9rem',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <strong style={{ color: '#6ee7b7', fontSize: '0.84rem' }}>✅ SCIM Bearer Token Generated (Shown Once)</strong>
                <CloseButton onClick={() => setRevealedScimToken(null)} />
              </div>
              <code style={{ display: 'block', wordBreak: 'break-all', fontSize: '0.78rem', padding: '0.5rem', borderRadius: 6, background: '#0b121c' }}>
                {revealedScimToken}
              </code>
              <button
                type="button"
                className="btn btn-primary"
                style={{ marginTop: 8, fontSize: '0.76rem' }}
                onClick={() => {
                  navigator.clipboard?.writeText(revealedScimToken).catch(() => {});
                  addToast('SCIM Bearer token copied');
                }}
              >
                <IconCopy size={13} /> Copy Secret Token
              </button>
            </div>
          )}

          {canManageIdentities && (
            <form onSubmit={handleCreateScimToken} style={{ display: 'grid', gridTemplateColumns: '1.2fr 1.4fr 0.6fr auto', gap: '0.55rem', alignItems: 'end', marginBottom: '0.9rem' }}>
              <div>
                <label className="form-label">Token Name *</label>
                <input className="form-input" placeholder="Okta Prod SCIM" value={scimName} onChange={e => setScimName(e.target.value)} required />
              </div>
              <div>
                <label className="form-label">Allowed IdP IPs / CIDRs (Recommended)</label>
                <input className="form-input" placeholder="52.23.0.0/16, 192.168.1.0/24" value={scimAllowedIps} onChange={e => setScimAllowedIps(e.target.value)} />
              </div>
              <div>
                <label className="form-label">Valid Days</label>
                <input className="form-input" type="number" min={1} max={3650} value={scimDays} onChange={e => setScimDays(Number(e.target.value))} />
              </div>
              <button type="submit" className="btn btn-primary" disabled={creatingScim || !scimName.trim()}>
                <IconPlus size={14} /> {creatingScim ? 'Generating…' : 'Issue Token'}
              </button>
            </form>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
            {scimTokens.length === 0 ? (
              <div style={{ fontSize: '0.78rem', color: 'var(--outline)' }}>No SCIM bearer tokens issued for this organization yet.</div>
            ) : (
              scimTokens.map(tok => (
                <div
                  key={tok.id}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '0.6rem',
                    padding: '0.55rem 0.75rem',
                    borderRadius: 8,
                    background: 'var(--surface-container-low)',
                    border: '1px solid var(--border-subtle)',
                    fontSize: '0.77rem',
                  }}
                >
                  <div>
                    <strong>{tok.name}</strong> · <code>{tok.tokenPrefix}…</code>{' '}
                    <span className={`badge ${tok.isActive ? 'badge-primary' : 'badge-danger'}`}>
                      {tok.isActive ? 'ACTIVE' : 'REVOKED'}
                    </span>
                    {tok.allowedIps.length > 0 && <span className="badge" style={{ marginLeft: 6 }}>IPs: {tok.allowedIps.join(', ')}</span>}
                    {tok.lastUsedAt && (
                      <span style={{ marginLeft: 8, color: 'var(--outline)', fontSize: '0.72rem' }}>
                        Last used {new Date(tok.lastUsedAt).toLocaleString()}
                      </span>
                    )}
                  </div>
                  {tok.isActive && canManageIdentities && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ color: '#fda4af', fontSize: '0.74rem' }}
                      onClick={async () => {
                        if (!accessToken) return;
                        await api.revokeScimToken(accessToken, effectiveOrgId, tok.id);
                        addToast('SCIM token revoked');
                        await loadAll();
                      }}
                    >
                      Revoke
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* 3. Federated Workload Credentials */}
      {subTab === 'workloads' && (
        <div className="card">
          <h4 style={{ margin: '0 0 0.25rem' }}>🤖 Federated Workload Credentials (Secretless CI/CD &amp; Kubernetes)</h4>
          <p style={{ margin: '0 0 0.85rem', fontSize: '0.77rem', color: 'var(--outline)' }}>
            Exchange signed OIDC ID tokens from GitHub Actions, GitLab CI, or Kubernetes ServiceAccounts at <code>POST /api/v1/auth/federated-login</code> for ephemeral project-scoped Vault JWTs — zero static Machine Passports stored in CI!
          </p>

          {canManageIdentities && (
            <form onSubmit={handleCreateFederatedPolicy} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '0.6rem', marginBottom: '1rem' }}>
              <div>
                <label className="form-label">Workload Preset</label>
                <SmoothSelect
                  ariaLabel="Workload Preset"
                  value={fedPreset}
                  onChange={v => applyFederatedPreset(v as api.FederatedPreset)}
                  options={[
                    { value: 'GITHUB_ACTIONS', label: 'GitHub Actions OIDC' },
                    { value: 'GITLAB_CI', label: 'GitLab CI/CD ID Token' },
                    { value: 'KUBERNETES', label: 'Kubernetes ServiceAccount' },
                    { value: 'CUSTOM_OIDC', label: 'Custom OIDC Issuer' },
                  ]}
                />
              </div>
              <div>
                <label className="form-label">Policy Name *</label>
                <input className="form-input" placeholder="payments-prod-deploy" value={fedName} onChange={e => setFedName(e.target.value)} required />
              </div>
              <div>
                <label className="form-label">Target Project *</label>
                <SmoothSelect
                  ariaLabel="Target Project"
                  value={fedProjectId}
                  onChange={setFedProjectId}
                  options={orgProjects.map(p => ({ value: p.id, label: p.name }))}
                />
              </div>
              <div>
                <label className="form-label">OIDC Issuer URL *</label>
                <input className="form-input" value={fedIssuer} onChange={e => setFedIssuer(e.target.value)} required />
              </div>
              <div>
                <label className="form-label">Expected Audience (aud) *</label>
                <input className="form-input" value={fedAudience} onChange={e => setFedAudience(e.target.value)} required />
              </div>
              <div>
                <label className="form-label">Subject Pattern (sub glob) *</label>
                <input className="form-input" value={fedSubject} onChange={e => setFedSubject(e.target.value)} required />
              </div>
              <div>
                <label className="form-label">Custom JWKS URI (Optional)</label>
                <input className="form-input" placeholder="Auto-discovered via .well-known" value={fedJwks} onChange={e => setFedJwks(e.target.value)} />
              </div>
              <div>
                <label className="form-label">Allowed Runner CIDRs</label>
                <input className="form-input" placeholder="Any allowed global IP" value={fedAllowedIps} onChange={e => setFedAllowedIps(e.target.value)} />
              </div>
              <div>
                <label className="form-label">Max Token TTL</label>
                <input className="form-input" value={fedMaxTtl} onChange={e => setFedMaxTtl(e.target.value)} placeholder="15m" />
              </div>
              <div style={{ gridColumn: '1 / -1' }}>
                <label className="form-label">Claim Conditions (key=glob, one per line)</label>
                <textarea
                  className="form-input"
                  rows={2}
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}
                  value={fedClaimsText}
                  onChange={e => setFedClaimsText(e.target.value)}
                />
              </div>
              <div style={{ gridColumn: '1 / -1' }}>
                <label className="form-label">Granted Environment Scopes</label>
                <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                  {DEFAULT_SCOPE_CHOICES.map(sc => {
                    const active = fedScopes.includes(sc);
                    return (
                      <button
                        key={sc}
                        type="button"
                        className={`vault-scope-btn ${active ? 'accent' : ''}`}
                        onClick={() =>
                          setFedScopes(prev => (prev.includes(sc) ? prev.filter(x => x !== sc) : [...prev, sc]))
                        }
                      >
                        {sc}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end' }}>
                <button type="submit" className="btn btn-primary" disabled={creatingFed || !fedName.trim() || !fedProjectId}>
                  <IconPlus size={14} /> {creatingFed ? 'Creating…' : 'Create Federated Policy'}
                </button>
              </div>
            </form>
          )}

          {snippetPolicy && (
            <div
              style={{
                padding: '0.85rem',
                borderRadius: 10,
                background: 'var(--surface-container-low)',
                border: '1px solid rgba(45, 212, 191, 0.35)',
                marginBottom: '0.9rem',
                fontSize: '0.75rem',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <strong>🚀 CI/CD Token Exchange Snippet — {snippetPolicy.name}</strong>
                <CloseButton onClick={() => setSnippetPolicy(null)} />
              </div>
              <pre style={{ margin: 0, overflowX: 'auto', fontSize: '0.73rem', color: 'var(--primary)' }}>
{`VAULT_JWT=$(curl -sS -X POST "${originBase}/api/v1/auth/federated-login" \\
  -H "Content-Type: application/json" \\
  -d '{"policyId":"${snippetPolicy.id}","token":"'"$OIDC_ID_TOKEN"'"}' | jq -r .accessToken)

curl -sS -H "Authorization: Bearer $VAULT_JWT" \\
  "${originBase}/api/v1/secrets/${snippetPolicy.projectId}/export?environment=production"`}
              </pre>
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            {policies.length === 0 ? (
              <div style={{ fontSize: '0.78rem', color: 'var(--outline)' }}>No federated workload policies configured yet.</div>
            ) : (
              policies.map(pol => (
                <div
                  key={pol.id}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '0.6rem',
                    padding: '0.6rem 0.75rem',
                    borderRadius: 8,
                    background: 'var(--surface-container-low)',
                    border: '1px solid var(--border-subtle)',
                    fontSize: '0.76rem',
                    flexWrap: 'wrap',
                  }}
                >
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                      <span className="badge">{pol.providerPreset}</span>
                      <strong>{pol.name}</strong>
                      {pol.project && <span className="badge">{pol.project.name}</span>}
                      <span className={`badge ${pol.isActive ? 'badge-primary' : 'badge-danger'}`}>
                        {pol.isActive ? 'ACTIVE' : 'DISABLED'}
                      </span>
                      <span style={{ color: 'var(--outline)' }}>Exchanges: {pol.exchangeCount}</span>
                    </div>
                    <div style={{ marginTop: 4, color: 'var(--outline)', fontSize: '0.72rem' }}>
                      sub: <code>{pol.subjectPattern}</code> · scopes: <code>{pol.scopes.join(', ')}</code> · ttl: <code>{pol.maxTokenTtl}</code>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: '0.4rem' }}>
                    <button type="button" className="btn btn-ghost" style={{ fontSize: '0.73rem' }} onClick={() => setSnippetPolicy(pol)}>
                      Snippet
                    </button>
                    {canManageIdentities && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ color: '#fda4af', padding: '0.25rem 0.45rem' }}
                        onClick={async () => {
                          if (!accessToken) return;
                          await api.deleteFederatedPolicy(accessToken, effectiveOrgId, pol.id);
                          addToast('Policy deleted');
                          await loadAll();
                        }}
                      >
                        <IconTrash size={13} />
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
