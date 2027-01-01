'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import * as api from '@/lib/api';
import { useAuth } from '@/lib/auth-context';
import { listScopeOptions, parseCustomScope } from '@/lib/scope-options';
import { useToast } from '@/lib/toast-context';
import { useLatestRequest } from '@/lib/use-latest-request';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import { useSecretClipboard } from '@/lib/use-secret-clipboard';
import { buildWorkloadSnippet, parseClaimConditions } from '@/lib/workload-snippet';
import ConfirmActionModal, { type ConfirmDetailItem } from '@/components/ConfirmActionModal';
import SmoothMultiSelect from '@/components/SmoothMultiSelect';
import SmoothSelect from '@/components/SmoothSelect';
import CloseButton from '@/components/CloseButton';
import { IconCopy, IconPlus, IconRefresh, IconShield, IconTrash } from '@/components/kv-icons';

interface Props {
  compact?: boolean;
}

/** Something that cannot be undone and waits for a confirmation. */
interface Removal {
  title: string;
  itemTitle: string;
  details: ConfirmDetailItem[];
  message: string;
  confirmLabel: string;
  doneMessage: string;
  run: (token: string) => Promise<unknown>;
}

const TOKEN_LIFETIMES = [
  { value: '5m', label: '5 minutes' },
  { value: '15m', label: '15 minutes' },
  { value: '30m', label: '30 minutes' },
  { value: '1h', label: '1 hour' },
  { value: '4h', label: '4 hours' },
];

const FORM_GRID = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(210px, 100%), 1fr))', gap: '0.6rem' };
const DANGER_ICON_BUTTON = { padding: '0.25rem 0.45rem', color: '#fda4af' };

const isExpired = (token: api.ScimTokenItem) => Boolean(token.expiresAt && new Date(token.expiresAt) <= new Date());

export default function FederationWorkspacePanel({ compact = false }: Props) {
  const { accessToken, activeOrganization, hasPermission } = useAuth();
  const { addToast } = useToast();
  const { copySecret } = useSecretClipboard();

  // The API manages the organization the session works in, and no other
  const effectiveOrgId = activeOrganization?.id || '';
  const canManageRoles = hasPermission('manage_roles');
  const canManageIdentities = hasPermission('manage_identities');

  const [chosenTab, setSubTab] = useState<'mapping' | 'scim' | 'workloads'>('mapping');
  // Rules need one permission, tokens and policies the other. Nobody gets a tab that stays empty for them
  const subTab = !canManageRoles && chosenTab === 'mapping' ? 'scim' : canManageIdentities ? chosenTab : 'mapping';
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [removal, setRemoval] = useState<Removal | null>(null);

  const [orgProjects, setOrgProjects] = useState<api.ProjectSummary[]>([]);
  const [customRoles, setCustomRoles] = useState<api.RoleDefinition[]>([]);
  const [presets, setPresets] = useState<api.FederationPresetsResponse | null>(null);

  // Role mapping state
  const [rules, setRules] = useState<api.RoleMappingRuleItem[]>([]);
  const [autoJoin, setAutoJoin] = useState(false);
  const [ruleSource, setRuleSource] = useState<'ANY' | 'OIDC' | 'LDAP' | 'SCIM'>('ANY');
  const [ruleClaim, setRuleClaim] = useState('groups');
  const [ruleMatch, setRuleMatch] = useState<'EXACT' | 'PREFIX' | 'CONTAINS' | 'REGEX'>('EXACT');
  const [ruleValue, setRuleValue] = useState('');
  const [ruleTargetRole, setRuleTargetRole] = useState<'USER' | 'AUDITOR' | 'ADMIN' | 'OWNER'>('USER');
  const [ruleCustomRoleId, setRuleCustomRoleId] = useState('');
  const [ruleProjectId, setRuleProjectId] = useState('');
  const [ruleProjectRole, setRuleProjectRole] = useState<'VIEWER' | 'EDITOR' | 'ADMIN'>('VIEWER');
  const [rulePriority, setRulePriority] = useState(100);
  const [creatingRule, setCreatingRule] = useState(false);

  // Role mapping simulator state
  const [simSource, setSimSource] = useState<'OIDC' | 'LDAP' | 'SCIM'>('OIDC');
  const [simGroups, setSimGroups] = useState('');
  const [simClaimsJson, setSimClaimsJson] = useState('');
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
  // Examples only appear as placeholders: a policy for somebody else's repository would let them in
  const [fedSubject, setFedSubject] = useState('');
  const [fedClaimsText, setFedClaimsText] = useState('');
  const [fedScopes, setFedScopes] = useState<string[]>([]);
  const [fedEnvironments, setFedEnvironments] = useState<api.VaultEnvironmentItem[]>([]);
  const [fedAllowedIps, setFedAllowedIps] = useState('');
  const [fedMaxTtl, setFedMaxTtl] = useState('15m');
  const [creatingFed, setCreatingFed] = useState(false);
  const [snippetPolicy, setSnippetPolicy] = useState<api.FederatedPolicyItem | null>(null);

  const startLoading = useLatestRequest();
  const startEnvironments = useLatestRequest();

  useResetOnChange(effectiveOrgId, () => {
    setRules([]);
    setScimTokens([]);
    setPolicies([]);
    setOrgProjects([]);
    setCustomRoles([]);
    setRuleCustomRoleId('');
    setRuleProjectId('');
    setFedProjectId('');
    setSimResult(null);
    setRevealedScimToken(null);
    setSnippetPolicy(null);
    setRemoval(null);
  });
  // The environments belong to the project, and a scope for one that does not exist opens nothing
  useResetOnChange(fedProjectId, () => {
    setFedScopes([]);
    setFedEnvironments([]);
  });

  const loadAll = useCallback(async () => {
    if (!accessToken || !effectiveOrgId) return;
    await Promise.resolve();
    const isLatest = startLoading();
    setLoading(true);
    try {
      const [presetRes, projRes, rolesRes] = await Promise.all([
        api.getFederationPresets(accessToken),
        api.listOrgProjects(accessToken, effectiveOrgId),
        api.listOrgRoles(accessToken, effectiveOrgId).catch(() => ({ customRoles: [], builtinRoles: [], permissionCatalog: [] })),
      ]);
      const [mappings, tokens, federated] = await Promise.all([
        canManageRoles ? api.listRoleMappings(accessToken, effectiveOrgId) : null,
        canManageIdentities ? api.listScimTokens(accessToken, effectiveOrgId) : null,
        canManageIdentities ? api.listFederatedPolicies(accessToken, effectiveOrgId) : null,
      ]);
      if (!isLatest()) return;

      setPresets(presetRes);
      const projs = [...(projRes.data || [])].sort((a, b) =>
        a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true }),
      );
      setOrgProjects(projs);
      setFedProjectId(current => (projs.some(p => p.id === current) ? current : projs[0]?.id || ''));
      setCustomRoles(rolesRes.customRoles || []);
      setRules(mappings?.rules || []);
      setAutoJoin(mappings?.autoJoin ?? false);
      setScimTokens(tokens?.tokens || []);
      setPolicies(federated?.policies || []);
    } catch (err: unknown) {
      if (isLatest()) addToast((err as Error).message, 'error');
    } finally {
      if (isLatest()) setLoading(false);
    }
  }, [accessToken, effectiveOrgId, canManageRoles, canManageIdentities, addToast, startLoading]);

  useEffect(() => {
    let active = true;
    void Promise.resolve().then(() => {
      if (active) void loadAll();
    });
    return () => {
      active = false;
    };
  }, [loadAll]);

  useEffect(() => {
    if (!accessToken || !fedProjectId || !canManageIdentities) return;
    const isLatest = startEnvironments();
    // Without access to the project the list stays empty, and a scope can still be typed
    api
      .listVaultEnvironments(accessToken, fedProjectId)
      .then(r => {
        if (isLatest()) setFedEnvironments(r.data || []);
      })
      .catch(() => undefined);
  }, [accessToken, fedProjectId, canManageIdentities, startEnvironments]);

  const scopeOptions = useMemo(() => listScopeOptions(fedEnvironments, fedScopes), [fedEnvironments, fedScopes]);
  const presetInfo = presets?.federatedPresets?.[fedPreset];
  const claimExamples = Object.entries(presetInfo?.sampleClaims || {}).map(([k, v]) => `${k}=${v}`);
  const projectName = (id: string) => orgProjects.find(p => p.id === id)?.name || 'Project';

  function applyFederatedPreset(preset: api.FederatedPreset) {
    setFedPreset(preset);
    const info = presets?.federatedPresets?.[preset];
    if (!info) return;
    setFedIssuer(info.issuerUrl);
    setFedAudience(info.audience);
  }

  /** Runs a change of one entry and shows the result, or why it was refused. */
  async function change(id: string, run: (token: string) => Promise<unknown>, doneMessage: string): Promise<boolean> {
    if (!accessToken) return false;
    setBusyId(id);
    try {
      await run(accessToken);
      addToast(doneMessage);
      await loadAll();
      return true;
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
      return false;
    } finally {
      setBusyId(null);
    }
  }

  async function handleConfirmRemoval() {
    if (removal && (await change('removal', removal.run, removal.doneMessage))) setRemoval(null);
  }

  function askToDeleteRule(rule: api.RoleMappingRuleItem) {
    setRemoval({
      title: 'Delete Role Mapping Rule',
      itemTitle: `${rule.claimName} ${rule.matchType} "${rule.claimValue}"`,
      details: [
        { label: 'Source', value: rule.sourceType },
        { label: 'Role', value: rule.targetCustomRole?.name || rule.targetRole },
        ...(rule.targetProject ? [{ label: 'Project', value: `${rule.targetProject.name}: ${rule.targetProjectRole}` }] : []),
      ],
      message:
        'People who have a role only because of this rule lose it the next time they sign in through the directory, or the next time it updates their groups. Roles you gave by hand stay.',
      confirmLabel: 'Delete Rule',
      doneMessage: 'Rule deleted',
      run: token => api.deleteRoleMapping(token, effectiveOrgId, rule.id),
    });
  }

  function askToRevokeScimToken(token: api.ScimTokenItem) {
    setRemoval({
      title: 'Revoke SCIM Token',
      itemTitle: token.name,
      details: [
        { label: 'Token', value: `${token.tokenPrefix}…`, mono: true },
        { label: 'Last used', value: token.lastUsedAt ? new Date(token.lastUsedAt).toLocaleString() : 'Never' },
      ],
      message:
        'The directory can no longer create, change or deactivate members with this token. People who leave are not signed out automatically until the directory has a new one. A revoked token cannot be activated again.',
      confirmLabel: 'Revoke Token',
      doneMessage: 'SCIM token revoked',
      run: accessKey => api.revokeScimToken(accessKey, effectiveOrgId, token.id),
    });
  }

  function askToDeletePolicy(policy: api.FederatedPolicyItem) {
    setRemoval({
      title: 'Delete Federated Policy',
      itemTitle: policy.name,
      details: [
        { label: 'Project', value: policy.project?.name || projectName(policy.projectId) },
        { label: 'Scopes', value: policy.scopes.join(', '), mono: true },
        { label: 'Used', value: `${policy.exchangeCount} times` },
      ],
      message:
        'Pipelines and workloads that sign in with this policy stop working at once, and so do the tokens they have now. To stop them for a while, switch the policy off instead.',
      confirmLabel: 'Delete Policy',
      doneMessage: 'Policy deleted',
      run: token => api.deleteFederatedPolicy(token, effectiveOrgId, policy.id),
    });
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
    let claims: Record<string, unknown> = {};
    if (simClaimsJson.trim()) {
      try {
        claims = JSON.parse(simClaimsJson);
      } catch {
        addToast('The extra claims are not valid JSON', 'error');
        return;
      }
    }
    setSimulating(true);
    try {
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
      addToast((err as Error).message, 'error');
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
    if (fedScopes.length === 0) {
      addToast('Select at least one environment scope', 'error');
      return;
    }
    setCreatingFed(true);
    try {
      const claimConditions = parseClaimConditions(fedClaimsText);
      const res = await api.createFederatedPolicy(accessToken, effectiveOrgId, {
        projectId: fedProjectId,
        name: fedName.trim(),
        providerPreset: fedPreset,
        issuerUrl: fedIssuer.trim(),
        jwksUri: fedJwks.trim() || null,
        audience: fedAudience.trim() || 'infra-vault',
        subjectPattern: fedSubject.trim(),
        claimConditions: Object.keys(claimConditions).length > 0 ? claimConditions : null,
        scopes: fedScopes,
        allowedIps: fedAllowedIps.trim() || undefined,
        maxTokenTtl: fedMaxTtl,
      });
      setFedName('');
      setFedSubject('');
      setFedClaimsText('');
      setFedScopes([]);
      setSnippetPolicy(res.policy);
      addToast('Federated Workload Credential Policy created');
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setCreatingFed(false);
    }
  }

  const scimEndpointUrl = `${api.getApiBase()}/api/v1/scim/v2`;

  if (!effectiveOrgId) {
    return (
      <div className="card" style={{ padding: '1rem' }}>
        <p style={{ margin: 0, fontSize: '0.84rem', color: 'var(--outline)' }}>
          Select or create an organization first to manage Role Mappings, SCIM Tokens, and Federated Workload Policies.
        </p>
      </div>
    );
  }

  if (!canManageRoles && !canManageIdentities) {
    return (
      <div className="card" style={{ padding: '1rem' }}>
        <p style={{ margin: 0, fontSize: '0.84rem', color: 'var(--outline)' }}>
          Role mapping rules need the permission <code>manage_roles</code> in <strong>{activeOrganization?.name}</strong>; SCIM tokens and
          federated workloads need <code>manage_identities</code>.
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
          <span className="badge badge-primary" title="Switch the organization in the menu to manage another one">
            {activeOrganization?.name}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
          {canManageRoles && (
            <button
              type="button"
              className={`tab-pill ${subTab === 'mapping' ? 'active' : ''}`}
              onClick={() => setSubTab('mapping')}
            >
              🎭 Role Mapping ({rules.filter(r => r.isActive).length})
            </button>
          )}
          {canManageIdentities && (
            <>
              <button
                type="button"
                className={`tab-pill ${subTab === 'scim' ? 'active' : ''}`}
                onClick={() => setSubTab('scim')}
              >
                🔁 SCIM 2.0 Tokens ({scimTokens.filter(t => t.isActive && !isExpired(t)).length})
              </button>
              <button
                type="button"
                className={`tab-pill ${subTab === 'workloads' ? 'active' : ''}`}
                onClick={() => setSubTab('workloads')}
              >
                🤖 Federated Workloads ({policies.filter(p => p.isActive && !p.problem).length})
              </button>
            </>
          )}
          <button
            type="button"
            className="btn btn-ghost"
            style={{ fontSize: '0.75rem' }}
            onClick={() => void loadAll()}
            disabled={loading}
            aria-label="Reload"
          >
            <IconRefresh size={13} />
          </button>
        </div>
      </div>

      {/* 1. Role Mapping Rules + Live Simulator */}
      {subTab === 'mapping' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(340px, 100%), 1fr))', gap: 'var(--space-md)' }}>
          <div className="card">
            <h4 style={{ margin: '0 0 0.25rem' }}>🎭 Claim / Group → Vault Role Mapping Rules</h4>
            <p style={{ margin: '0 0 0.85rem', fontSize: '0.77rem', color: 'var(--outline)' }}>
              Give roles on OIDC login, LDAP bind, or SCIM group push based on claim patterns. If several rules match, the strongest role counts; among equal ones the lowest priority number decides.
            </p>
            {canManageRoles && (
              <p style={{ margin: '0 0 0.85rem', fontSize: '0.77rem', color: 'var(--outline)' }}>
                {autoJoin
                  ? '✅ People who are not members of this organization yet join it when they sign in and a rule matches.'
                  : 'ℹ️ Rules only change the roles of people who are members already. A platform administrator can let this organization add people at sign-in with the setting SSO_AUTO_JOIN_ORGANIZATIONS.'}
              </p>
            )}
            {canManageRoles ? (
              <form onSubmit={handleCreateRule} style={{ ...FORM_GRID, gridTemplateColumns: 'repeat(auto-fit, minmax(min(190px, 100%), 1fr))' }}>
                <div>
                  <label htmlFor="rule-source-idp" className="form-label">Source IdP</label>
                  <SmoothSelect id="rule-source-idp"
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
                  <label htmlFor="rule-match-operator" className="form-label">Match Operator</label>
                  <SmoothSelect id="rule-match-operator"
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
                  <label htmlFor="rule-claim-path-attr" className="form-label">Claim Path / Attr</label>
                  <input id="rule-claim-path-attr" className="form-input" value={ruleClaim} onChange={e => setRuleClaim(e.target.value)} placeholder="groups or department" required />
                </div>
                <div>
                  <label htmlFor="rule-expected-value-pattern" className="form-label">Expected Value / Pattern *</label>
                  <input id="rule-expected-value-pattern" className="form-input" value={ruleValue} onChange={e => setRuleValue(e.target.value)} placeholder="platform-admins" required />
                </div>
                <div>
                  <label htmlFor="rule-target-org-role" className="form-label">Target Org Role</label>
                  <SmoothSelect id="rule-target-org-role"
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
                  <label htmlFor="rule-custom-rbac-role" className="form-label">Custom RBAC Role (Optional)</label>
                  <SmoothSelect id="rule-custom-rbac-role"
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
                  <label htmlFor="rule-target-project" className="form-label">Target Project (Optional)</label>
                  <SmoothSelect id="rule-target-project"
                    ariaLabel="Target Project"
                    value={ruleProjectId}
                    onChange={setRuleProjectId}
                    options={[
                      { value: '', label: 'Organization-level only' },
                      ...orgProjects.map(p => ({ value: p.id, label: p.name })),
                    ]}
                  />
                </div>
                {ruleProjectId && (
                  <div>
                    <label htmlFor="rule-project-role" className="form-label">Project Role</label>
                    <SmoothSelect id="rule-project-role"
                      ariaLabel="Project Role"
                      value={ruleProjectRole}
                      onChange={v => setRuleProjectRole(v as typeof ruleProjectRole)}
                      options={[
                        { value: 'VIEWER', label: 'Project VIEWER' },
                        { value: 'EDITOR', label: 'Project EDITOR' },
                        { value: 'ADMIN', label: 'Project ADMIN' },
                      ]}
                    />
                  </div>
                )}
                <div>
                  <label className="form-label" htmlFor="rule-priority">Priority (lowest first)</label>
                  <input
                    id="rule-priority"
                    className="form-input"
                    type="number"
                    min={1}
                    max={10000}
                    value={rulePriority}
                    onChange={e => setRulePriority(Number(e.target.value))}
                  />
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
                      flexWrap: 'wrap',
                    }}
                  >
                    <div style={{ flex: '1 1 220px', minWidth: 0, opacity: r.isActive ? 1 : 0.6 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                        {!r.isActive && <span className="badge badge-warning">Off</span>}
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
                      <div style={{ display: 'flex', gap: '0.4rem' }}>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ fontSize: '0.73rem' }}
                          disabled={busyId === r.id}
                          onClick={() =>
                            void change(
                              r.id,
                              token => api.updateRoleMapping(token, effectiveOrgId, r.id, { isActive: !r.isActive }),
                              r.isActive ? 'Rule switched off' : 'Rule switched on',
                            )
                          }
                        >
                          {r.isActive ? 'Switch off' : 'Switch on'}
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={DANGER_ICON_BUTTON}
                          aria-label={`Delete the rule for ${r.claimValue}`}
                          onClick={() => askToDeleteRule(r)}
                        >
                          <IconTrash size={13} />
                        </button>
                      </div>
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
                <label htmlFor="simulation-simulated-source" className="form-label">Simulated Source</label>
                <SmoothSelect id="simulation-simulated-source"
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
                <label htmlFor="simulation-groups" className="form-label">Groups (comma separated)</label>
                <input id="simulation-groups" className="form-input" value={simGroups} onChange={e => setSimGroups(e.target.value)} placeholder="platform-admins, payments-prod-ro" />
              </div>
              <div>
                <label htmlFor="simulation-extra-claims-json" className="form-label">Extra Claims JSON</label>
                <textarea id="simulation-extra-claims-json"
                  className="form-input"
                  rows={3}
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}
                  value={simClaimsJson}
                  placeholder='{"department":"Platform Security"}'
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
                  {simResult.resolvedCustomRoleId && (
                    <span className="badge" style={{ marginLeft: 6 }}>
                      {customRoles.find(cr => cr.id === simResult.resolvedCustomRoleId)?.name || 'Custom Role'}
                    </span>
                  )}
                </div>
                <div style={{ marginTop: 6, color: 'var(--on-surface-variant)' }}>
                  <strong>Matched Rules:</strong>{' '}
                  {simResult.matchedRules.length === 0
                    ? 'none. Everybody without a matching rule is a plain USER'
                    : simResult.matchedRules.map(r => `${r.claimName} ${r.matchType} "${r.claimValue}"`).join(' · ')}
                </div>
                {simResult.resolvedProjects.length > 0 && (
                  <div style={{ marginTop: 6, color: 'var(--on-surface-variant)' }}>
                    <strong>Project Roles:</strong>{' '}
                    {simResult.resolvedProjects.map(p => `${projectName(p.projectId)}: ${p.role}`).join(' · ')}
                  </div>
                )}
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
                onClick={() => copySecret(revealedScimToken, 'SCIM token')}
              >
                <IconCopy size={13} /> Copy Secret Token
              </button>
            </div>
          )}

          {canManageIdentities && (
            <form onSubmit={handleCreateScimToken} style={{ ...FORM_GRID, alignItems: 'end', marginBottom: '0.9rem' }}>
              <div>
                <label htmlFor="scim-token-token-name" className="form-label">Token Name *</label>
                <input id="scim-token-token-name" className="form-input" placeholder="Okta Prod SCIM" value={scimName} onChange={e => setScimName(e.target.value)} required />
              </div>
              <div>
                <label htmlFor="scim-token-allowed-idp-ips-cidrs" className="form-label">Allowed IdP IPs / CIDRs (Recommended)</label>
                <input id="scim-token-allowed-idp-ips-cidrs" className="form-input" placeholder="52.23.0.0/16, 192.168.1.0/24" value={scimAllowedIps} onChange={e => setScimAllowedIps(e.target.value)} />
              </div>
              <div>
                <label htmlFor="scim-token-valid-days" className="form-label">Valid Days</label>
                <input id="scim-token-valid-days" className="form-input" type="number" min={1} max={3650} value={scimDays} onChange={e => setScimDays(Number(e.target.value))} />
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
                    flexWrap: 'wrap',
                  }}
                >
                  <div style={{ flex: '1 1 240px', minWidth: 0 }}>
                    <strong>{tok.name}</strong> · <code>{tok.tokenPrefix}…</code>{' '}
                    <span className={`badge ${tok.isActive && !isExpired(tok) ? 'badge-primary' : 'badge-error'}`}>
                      {!tok.isActive ? 'REVOKED' : isExpired(tok) ? 'EXPIRED' : 'ACTIVE'}
                    </span>
                    {tok.allowedIps.length > 0 && (
                      <span style={{ marginLeft: 8, color: 'var(--outline)', fontSize: '0.72rem' }}>
                        IPs: <code>{tok.allowedIps.join(', ')}</code>
                      </span>
                    )}
                    {tok.isActive && (
                      <span style={{ marginLeft: 8, color: 'var(--outline)', fontSize: '0.72rem' }}>
                        {tok.expiresAt
                          ? `${isExpired(tok) ? 'Expired' : 'Expires'} ${new Date(tok.expiresAt).toLocaleDateString()}`
                          : 'Never expires'}
                      </span>
                    )}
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
                      onClick={() => askToRevokeScimToken(tok)}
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
            <form onSubmit={handleCreateFederatedPolicy} style={{ ...FORM_GRID, marginBottom: '1rem' }}>
              <div>
                <label htmlFor="policy-workload-preset" className="form-label">Workload Preset</label>
                <SmoothSelect id="policy-workload-preset"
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
                <label htmlFor="policy-name" className="form-label">Policy Name *</label>
                <input id="policy-name" className="form-input" placeholder="payments-prod-deploy" value={fedName} onChange={e => setFedName(e.target.value)} required />
              </div>
              <div>
                <label htmlFor="policy-target-project" className="form-label">Target Project *</label>
                <SmoothSelect id="policy-target-project"
                  ariaLabel="Target Project"
                  value={fedProjectId}
                  onChange={setFedProjectId}
                  options={orgProjects.map(p => ({ value: p.id, label: p.name }))}
                />
              </div>
              <div>
                <label htmlFor="policy-oidc-issuer-url" className="form-label">OIDC Issuer URL *</label>
                <input id="policy-oidc-issuer-url" className="form-input" type="url" value={fedIssuer} onChange={e => setFedIssuer(e.target.value)} placeholder="https://issuer.example.com" required />
              </div>
              <div>
                <label htmlFor="policy-expected-audience" className="form-label">Expected Audience (aud) *</label>
                <input id="policy-expected-audience" className="form-input" value={fedAudience} onChange={e => setFedAudience(e.target.value)} required />
              </div>
              <div>
                <label htmlFor="policy-subject-pattern" className="form-label">Subject Pattern (sub glob) *</label>
                <input id="policy-subject-pattern" className="form-input" value={fedSubject} onChange={e => setFedSubject(e.target.value)} placeholder={presetInfo?.subjectHint} required />
              </div>
              <div>
                <label htmlFor="policy-custom-jwks-uri" className="form-label">Custom JWKS URI (Optional)</label>
                <input id="policy-custom-jwks-uri" className="form-input" placeholder="Auto-discovered via .well-known" value={fedJwks} onChange={e => setFedJwks(e.target.value)} />
              </div>
              <div>
                <label htmlFor="policy-allowed-runner-cidrs" className="form-label">Allowed Runner CIDRs</label>
                <input id="policy-allowed-runner-cidrs" className="form-input" placeholder="Any allowed global IP" value={fedAllowedIps} onChange={e => setFedAllowedIps(e.target.value)} />
              </div>
              <div>
                <label htmlFor="policy-max-token-lifetime" className="form-label">Max Token Lifetime</label>
                <SmoothSelect id="policy-max-token-lifetime" ariaLabel="Max Token Lifetime" value={fedMaxTtl} onChange={setFedMaxTtl} options={TOKEN_LIFETIMES} />
              </div>
              <div style={{ gridColumn: '1 / -1' }}>
                <label htmlFor="policy-claim-conditions" className="form-label">Claim Conditions (name=glob, one per line; all of them have to match)</label>
                <textarea id="policy-claim-conditions"
                  className="form-input"
                  rows={2}
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem' }}
                  value={fedClaimsText}
                  placeholder={claimExamples.join('\n')}
                  onChange={e => setFedClaimsText(e.target.value)}
                />
              </div>
              <div style={{ gridColumn: '1 / -1' }}>
                <div className="form-label">Granted Environment Scopes *</div>
                <SmoothMultiSelect
                  ariaLabel="Granted Environment Scopes"
                  values={fedScopes}
                  onChange={setFedScopes}
                  options={scopeOptions}
                  placeholder="Select what the workload may do…"
                  searchPlaceholder="Search or type custom env:action (e.g. uat:read)…"
                  customOptionValidator={parseCustomScope}
                />
              </div>
              <div style={{ gridColumn: '1 / -1', display: 'flex', justifyContent: 'flex-end' }}>
                <button type="submit" className="btn btn-primary" disabled={creatingFed || !fedName.trim() || !fedProjectId || fedScopes.length === 0}>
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
                {buildWorkloadSnippet(snippetPolicy, api.getApiBase())}
              </pre>
              <button
                type="button"
                className="btn btn-ghost"
                style={{ marginTop: 8, fontSize: '0.74rem' }}
                onClick={() => {
                  navigator.clipboard?.writeText(buildWorkloadSnippet(snippetPolicy, api.getApiBase())).catch(() => {});
                  addToast('Commands copied');
                }}
              >
                <IconCopy size={13} /> Copy Commands
              </button>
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
                  <div style={{ flex: '1 1 260px', minWidth: 0, opacity: pol.isActive ? 1 : 0.6 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                      <span className="badge">{pol.providerPreset}</span>
                      <strong>{pol.name}</strong>
                      {pol.project && <span className="badge">{pol.project.name}</span>}
                      <span
                        className={`badge ${!pol.isActive ? 'badge-warning' : pol.problem ? 'badge-error' : 'badge-primary'}`}
                      >
                        {!pol.isActive ? 'OFF' : pol.problem ? 'REFUSED' : 'ACTIVE'}
                      </span>
                      <span style={{ color: 'var(--outline)' }}>Exchanges: {pol.exchangeCount}</span>
                    </div>
                    <div style={{ marginTop: 4, color: 'var(--outline)', fontSize: '0.72rem' }}>
                      sub: <code>{pol.subjectPattern}</code> · scopes: <code>{pol.scopes.join(', ')}</code> · ttl: <code>{pol.maxTokenTtl}</code>
                    </div>
                    {pol.problem && (
                      <div style={{ marginTop: 4, color: 'var(--error)', fontSize: '0.72rem', overflowWrap: 'anywhere' }}>
                        No token is accepted with this policy. {pol.problem} Create a new policy and delete this one.
                      </div>
                    )}
                  </div>
                  <div style={{ display: 'flex', gap: '0.4rem' }}>
                    <button type="button" className="btn btn-ghost" style={{ fontSize: '0.73rem' }} onClick={() => setSnippetPolicy(pol)}>
                      Snippet
                    </button>
                    {canManageIdentities && (
                      <>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ fontSize: '0.73rem' }}
                          disabled={busyId === pol.id}
                          onClick={() =>
                            void change(
                              pol.id,
                              token => api.updateFederatedPolicy(token, effectiveOrgId, pol.id, { isActive: !pol.isActive }),
                              pol.isActive ? 'Policy switched off' : 'Policy switched on',
                            )
                          }
                        >
                          {pol.isActive ? 'Switch off' : 'Switch on'}
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={DANGER_ICON_BUTTON}
                          aria-label={`Delete the policy ${pol.name}`}
                          onClick={() => askToDeletePolicy(pol)}
                        >
                          <IconTrash size={13} />
                        </button>
                      </>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      <ConfirmActionModal
        open={removal !== null}
        title={removal?.title ?? ''}
        itemTitle={removal?.itemTitle}
        details={removal?.details}
        message={removal?.message ?? ''}
        confirmLabel={removal?.confirmLabel}
        busy={busyId === 'removal'}
        onCancel={() => setRemoval(null)}
        onConfirm={handleConfirmRemoval}
      />
    </div>
  );
}
