'use client';

import AppPageHeader from '@/components/AppPageHeader';
import CloseButton from '@/components/CloseButton';
import Modal, { ModalOverlay } from '@/components/Modal';
import ConfirmActionModal from '@/components/ConfirmActionModal';
import FederationWorkspacePanel from '@/components/FederationWorkspacePanel';
import PasswordInput from '@/components/PasswordInput';
import RoutePermissionGuard from '@/components/RoutePermissionGuard';
import { AccessPageDashboard } from '@/components/dashboards/SecurityOpsDashboards';
import { PageModeTabs, usePageModeTab, useViewMode, ViewModeToggle } from '@/components/PageViewChrome';
import SmoothMultiSelect, { type SmoothMultiSelectOption } from '@/components/SmoothMultiSelect';
import SmoothSelect, { type SmoothSelectOption } from '@/components/SmoothSelect';
import SessionKickModal, { type SessionKickTarget } from '@/components/SessionKickModal';
import UserAvatar from '@/components/UserAvatar';
import {
  IconBuilding,
  IconClock,
  IconCopy,
  IconEye,
  IconFolder,
  IconFolderOpen,
  IconKey,
  IconLink,
  IconPencil,
  IconPlus,
  IconRefresh,
  IconShield,
  IconSliders,
  IconTrash,
  VaultFolderIcon,
} from '@/components/kv-icons';
import {
  canVisitHref,
  CLIENT_PERMISSION_CATALOG,
  computeEffectivePermissionsClient,
  describePermissionsGuiAccess,
  evaluateUiAccess,
} from '@/lib/access-control';
import { useAuth } from '@/lib/auth-context';
import { describeAuthMethod } from '@/lib/auth-method';
import { listScopeOptions, parseCustomScope } from '@/lib/scope-options';
import { summarizeUserAgent } from '@/lib/format-ua';
import { useToast } from '@/lib/toast-context';
import { useLatestRequest } from '@/lib/use-latest-request';
import { useNow } from '@/lib/use-now';
import { useResetOnChange } from '@/lib/use-reset-on-change';
import { useSecretClipboard } from '@/lib/use-secret-clipboard';
import { useMinPasswordLength } from '@/lib/use-min-password-length';
import * as api from '@/lib/api';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { Suspense, useCallback, useEffect, useMemo, useState } from 'react';

function PassportProject({ passport }: { passport: api.MachineIdentity }) {
  if (passport.project) {
    return (
      <span style={{ fontSize: '0.76rem', display: 'inline-flex', alignItems: 'center', gap: 5 }}>
        <VaultFolderIcon size="xs" open />
        <span>{passport.project.name}</span>
      </span>
    );
  }
  return (
    <span className="badge badge-warning" title="This passport is refused until it belongs to a project. Use Edit to choose one.">
      ⚠️ No project
    </span>
  );
}

/** Whether a directory decides about this member: it gave the role, or it deactivated the account. */
function DirectoryState({ member }: { member: api.OrgMember }) {
  if (member.suspendedAt) {
    return (
      <span
        className="badge badge-error"
        style={{ fontSize: '0.64rem' }}
        title={`Deactivated by the directory on ${new Date(member.suspendedAt).toLocaleString()}. The member has no access until the directory activates the account again.`}
      >
        Deactivated
      </span>
    );
  }
  if (!member.roleSource || member.roleSource === 'MANUAL') return null;
  return (
    <span
      className="badge"
      style={{ fontSize: '0.64rem' }}
      title={`A role mapping rule gave this role (${member.roleSource}) and can change it again. If you set the role here, it stays as you set it.`}
    >
      🔁 {member.roleSource}
    </span>
  );
}

/** What a role in a project gives to a plain USER on top of the organization role, and a revocation takes away again. */
const PROJECT_ROLE_PERMISSIONS = ['manage_secrets', 'rotate_secrets', 'delete_secrets', 'export_secrets', 'share_secrets'];

/** Enough to tell a finished address from a half-typed one; the server checks it properly */
const looksLikeEmail = (text: string) => /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/.test(text);

const ACCESS_TABS = ['org', 'roles', 'project', 'jit', 'passports', 'sessions', 'federation'] as const;
type AccessTab = (typeof ACCESS_TABS)[number];

export default function AccessManagementPage() {
  // useSearchParams needs a Suspense boundary
  return (
    <Suspense fallback={null}>
      <AccessManagement />
    </Suspense>
  );
}

function AccessManagement() {
  const minPasswordLength = useMinPasswordLength();
  const { accessToken, activeOrganization, activeProject, projects, user, hasPermission, refreshOrganizations } = useAuth();
  const { addToast } = useToast();
  const { copySecret } = useSecretClipboard();
  const now = useNow();
  const orgId = activeOrganization?.id;
  const projectId = activeProject?.id;

  // Deep link: /access?tab=…&requestId=… (a request id without a tab opens the JIT tab)
  const searchParams = useSearchParams();
  const linkedJitId = searchParams.get('requestId') || null;
  const linkedTab = ACCESS_TABS.find(t => t === searchParams.get('tab')) ?? (linkedJitId ? 'jit' : null);

  const [tab, setTab] = useState<AccessTab>(linkedTab ?? 'org');
  const [accessConfirm, setAccessConfirm] = useState<
    | { kind: 'reset-role'; role: api.RoleDefinition }
    | { kind: 'delete-role'; role: api.RoleDefinition }
    | { kind: 'remove-member'; userId: string; email: string }
    | { kind: 'remove-project-member'; userId: string; email: string }
    | { kind: 'revoke-member-shares'; userId: string; email: string }
    | { kind: 'revoke-passport'; identityId: string }
    | null
  >(null);
  const [accessConfirmBusy, setAccessConfirmBusy] = useState(false);
  const { mode: pageMode, setMode: setPageMode, observer: pageTabObserver } = usePageModeTab('workspace');
  const [accessViewMode, setAccessViewMode] = useViewMode('infravault_view_access_list', 'row');

  // Organization members
  const [orgMembers, setOrgMembers] = useState<api.OrgMember[]>([]);
  const [orgMemberCandidates, setOrgMemberCandidates] = useState<api.OrgMemberCandidate[]>([]);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRoleSelection, setInviteRoleSelection] = useState('builtin:USER');
  const [invitePassword, setInvitePassword] = useState('');
  const [inviting, setInviting] = useState(false);

  // Role Manager (Built-in + Custom Roles)
  const [builtinRoles, setBuiltinRoles] = useState<api.RoleDefinition[]>([]);
  const [customRoles, setCustomRoles] = useState<api.RoleDefinition[]>([]);
  const [permissionCatalog, setPermissionCatalog] = useState<api.PermissionCatalogItem[]>([]);
  const [roleModalOpen, setRoleModalOpen] = useState(false);
  const [viewingRole, setViewingRole] = useState<api.RoleDefinition | null>(null);
  const [editingRole, setEditingRole] = useState<api.RoleDefinition | null>(null);
  const [resettingBuiltin, setResettingBuiltin] = useState(false);
  const [roleName, setRoleName] = useState('');
  const [roleDesc, setRoleDesc] = useState('');
  const [roleBase, setRoleBase] = useState<'USER' | 'AUDITOR' | 'ADMIN'>('USER');
  const [roleColor, setRoleColor] = useState('#2dd4bf');
  const [rolePermissions, setRolePermissions] = useState<string[]>(['read_secrets']);
  const [savingRole, setSavingRole] = useState(false);

  // Per-user micro-permission overrides modal
  const [permTarget, setPermTarget] = useState<api.OrgMember | null>(null);
  const [draftGranted, setDraftGranted] = useState<string[]>([]);
  const [draftRevoked, setDraftRevoked] = useState<string[]>([]);
  const [permSearch, setPermSearch] = useState('');
  const [savingPerms, setSavingPerms] = useState(false);

  // Project members
  const [projMembers, setProjMembers] = useState<api.ProjectMember[]>([]);
  const [projEmail, setProjEmail] = useState('');
  const [projRole, setProjRole] = useState<'ADMIN' | 'EDITOR' | 'VIEWER'>('VIEWER');
  const [projEnvironments, setProjEnvironments] = useState<string[]>([]);
  const [assigningProj, setAssigningProj] = useState(false);

  // JIT Access Requests
  const [accessRequests, setAccessRequests] = useState<api.AccessRequestItem[]>([]);
  const [jitProjectId, setJitProjectId] = useState('');
  const [jitRole, setJitRole] = useState<'VIEWER' | 'EDITOR' | 'ADMIN'>('EDITOR');
  const [jitHours, setJitHours] = useState(4);
  const [jitReason, setJitReason] = useState('');
  const [submittingJit, setSubmittingJit] = useState(false);
  const [lastCreatedJit, setLastCreatedJit] = useState<api.AccessRequestItem | null>(null);
  const [highlightedJitId, setHighlightedJitId] = useState<string | null>(linkedJitId);

  // Admin temporary password reset modal
  const [resetTarget, setResetTarget] = useState<api.OrgMember | null>(null);
  const [resetTempPass, setResetTempPass] = useState('');
  const [resettingPass, setResettingPass] = useState(false);

  // Machine Identities
  const [passports, setPassports] = useState<api.MachineIdentity[]>([]);

  // Active Session Manager
  const [sessions, setSessions] = useState<api.OrgActiveSession[]>([]);
  const [sessionScope, setSessionScope] = useState<'organization' | 'self'>('self');
  const [canKickAnySession, setCanKickAnySession] = useState(false);
  const [sessionSearch, setSessionSearch] = useState('');
  const [loadingSessions, setLoadingSessions] = useState(Boolean(accessToken && orgId));
  const [kickingSessionId, setKickingSessionId] = useState<string | null>(null);
  const [kickConfirmTarget, setKickConfirmTarget] = useState<SessionKickTarget | null>(null);
  const [vaultEnvs, setVaultEnvs] = useState<api.VaultEnvironmentItem[]>([]);
  const [passportName, setPassportName] = useState('');
  const [passportProjectId, setPassportProjectId] = useState('');
  const [passportScopes, setPassportScopes] = useState<string[]>([]);
  const [passportEnvs, setPassportEnvs] = useState<api.VaultEnvironmentItem[]>([]);
  const [passportAllowedIps, setPassportAllowedIps] = useState('');
  const [currentClientIp, setCurrentClientIp] = useState('');
  const [maxJitDurationHours, setMaxJitDurationHours] = useState(168);
  const [allowSelfJitApproval, setAllowSelfJitApproval] = useState(false);
  const [requirePassportIpAllowlist, setRequirePassportIpAllowlist] = useState(false);
  const [maxPassportTokenTtl, setMaxPassportTokenTtl] = useState('24h');
  const [editingPassportIps, setEditingPassportIps] = useState<api.MachineIdentity | null>(null);
  const [editPassportIpDraft, setEditPassportIpDraft] = useState('');
  const [editPassportProjectId, setEditPassportProjectId] = useState('');
  const [savingPassportIps, setSavingPassportIps] = useState(false);
  const [createdPassport, setCreatedPassport] = useState<{
    token: string;
    name: string;
    scopes: string[];
    allowedIps?: string[];
    apiUrl: string;
  } | null>(null);

  const uiAccess = useMemo(
    () => evaluateUiAccess({ user, activeOrganization, projects }),
    [user, activeOrganization, projects],
  );
  const allowedTabs = useMemo(
    () => ACCESS_TABS.filter(t => uiAccess.accessTabs[t]),
    [uiAccess],
  );
  const activeTab: AccessTab = allowedTabs.includes(tab) ? tab : (allowedTabs[0] || 'org');

  const isOwner = uiAccess.isUnrestrictedOwner;
  const isOrgAdmin = uiAccess.accessTabs.org;
  /** Without rights of an administrator the page is only the form to ask for temporary access */
  const onlyRequestsAccess = !uiAccess.canAccessAccessRoles;
  const canManageRoles = isOwner || hasPermission('manage_roles');
  const canManageProjectMembers = uiAccess.accessTabs.project;
  const canManagePassports = uiAccess.accessTabs.passports;

  const startRequest = useLatestRequest();

  const fetchAll = useCallback(() => {
    const isLatest = startRequest();
    if (!accessToken || !orgId) {
      void Promise.resolve().then(() => {
        if (isLatest()) setLoadingSessions(false);
      });
      return;
    }
    const ifLatest = (apply: () => void) => {
      if (isLatest()) apply();
    };
    if (uiAccess.accessTabs.org || uiAccess.accessTabs.roles || uiAccess.accessTabs.project) {
      api
        .listOrgMembers(accessToken, orgId)
        .then(r => ifLatest(() => setOrgMembers(r.data || [])))
        .catch(() => ifLatest(() => setOrgMembers([])));
    }
    if (uiAccess.accessTabs.org) {
      api
        .listOrgMemberCandidates(accessToken, orgId)
        .then(r => ifLatest(() => setOrgMemberCandidates(r.data || [])))
        .catch(() => ifLatest(() => setOrgMemberCandidates([])));
    }
    if (uiAccess.accessTabs.roles || uiAccess.accessTabs.org || uiAccess.accessTabs.federation) {
      api
        .listOrgRoles(accessToken, orgId)
        .then(r =>
          ifLatest(() => {
            setBuiltinRoles(r.builtinRoles || []);
            setCustomRoles(r.customRoles || []);
            setPermissionCatalog(r.permissionCatalog || []);
          }),
        )
        .catch(() =>
          ifLatest(() => {
            setBuiltinRoles([]);
            setCustomRoles([]);
          }),
        );
    }
    if (uiAccess.accessTabs.passports) {
      api
        .listPassports(accessToken, orgId)
        .then(r => ifLatest(() => setPassports(r.data || [])))
        .catch(() => ifLatest(() => setPassports([])));
    }
    if (uiAccess.accessTabs.jit) {
      api
        .listAccessRequests(accessToken, orgId)
        .then(r => ifLatest(() => setAccessRequests(r.data || [])))
        .catch(() => ifLatest(() => setAccessRequests([])));
    }
    if (uiAccess.accessTabs.sessions) {
      api
        .listOrgSessions(accessToken, orgId)
        .then(r =>
          ifLatest(() => {
            setSessions(r.sessions || []);
            setSessionScope(r.scope || 'self');
            setCanKickAnySession(Boolean(r.canKickAny));
          }),
        )
        .catch(() => ifLatest(() => setSessions([])))
        .finally(() => ifLatest(() => setLoadingSessions(false)));
    } else {
      void Promise.resolve().then(() => ifLatest(() => setLoadingSessions(false)));
    }
    if (!projectId || !uiAccess.accessTabs.project) return;
    api
      .listProjectMembers(accessToken, orgId, projectId)
      .then(r => ifLatest(() => setProjMembers(r.data || [])))
      .catch(() => ifLatest(() => setProjMembers([])));
    api
      .listVaultEnvironments(accessToken, projectId)
      .then(r => ifLatest(() => setVaultEnvs(r.data || [])))
      .catch(() => ifLatest(() => setVaultEnvs([])));
  }, [accessToken, orgId, projectId, startRequest, uiAccess]);

  async function loadAll() {
    if (!accessToken || !orgId) return;
    setLoadingSessions(true);
    fetchAll();
  }

  const projectEnvOptions = useMemo<SmoothMultiSelectOption[]>(() => {
    const map = new Map<string, SmoothMultiSelectOption>();
    for (const ve of vaultEnvs) {
      map.set(ve.slug.toLowerCase(), {
        value: ve.slug.toLowerCase(),
        label: `${ve.icon ? `${ve.icon} ` : ''}${ve.name} (${ve.slug})`,
        description: ve.isProtected ? 'Protected environment' : 'Project environment',
        group: 'Project Environments',
      });
    }
    for (const slug of activeProject?.environmentDefaults || []) {
      const clean = slug.trim().toLowerCase();
      if (clean && !map.has(clean)) {
        map.set(clean, {
          value: clean,
          label: clean,
          description: 'Default environment',
          group: 'Project Environments',
        });
      }
    }
    return Array.from(map.values());
  }, [vaultEnvs, activeProject?.environmentDefaults]);

  const projectEnvQuickActions = useMemo(
    () => [
      { label: '🌐 All Environments', values: [] as string[] },
      ...projectEnvOptions
        .filter(o => ['development', 'quality', 'staging', 'production'].includes(o.value))
        .map(o => ({ label: `Only ${o.value}`, values: [o.value] })),
    ],
    [projectEnvOptions],
  );

  const orgInviteEmailOptions = useMemo<SmoothSelectOption[]>(() => {
    const compare = (a: string, b: string) => a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true });
    const sortedCandidates = [...orgMemberCandidates].sort((a, b) =>
      compare(a.displayName || a.email, b.displayName || b.email),
    );
    const sortedMembers = [...orgMembers].sort((a, b) =>
      compare(a.displayName || a.email, b.displayName || b.email),
    );
    return [
      ...sortedCandidates.map(c => ({
        value: c.email,
        label: c.displayName ? `${c.avatarIcon || '👤'} ${c.displayName} (${c.email})` : `${c.avatarIcon || '👤'} ${c.email}`,
        description: c.jobTitle ? `Existing user · ${c.jobTitle}` : 'Existing platform/managed-org user (add to org)',
        group: '➕ Available Users to Add',
      })),
      ...sortedMembers.map(m => ({
        value: m.email,
        label: m.displayName ? `🏢 ${m.displayName} (${m.email})` : `🏢 ${m.email}`,
        description: `Already in ${activeOrganization?.name || 'organization'} · Role: ${m.customRoleName || m.role}`,
        group: '🏢 Current Organization Members (Already Added)',
        disabled: true,
      })),
    ];
  }, [orgMemberCandidates, orgMembers, activeOrganization?.name]);

  const projectMemberEmailOptions = useMemo<SmoothSelectOption[]>(() => {
    const compare = (a: string, b: string) => a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true });
    const assignedMap = new Map(projMembers.map(pm => [pm.email.toLowerCase(), pm]));
    const sortedMembers = [...orgMembers].sort((a, b) =>
      compare(a.displayName || a.email, b.displayName || b.email),
    );
    const available: SmoothSelectOption[] = [];
    const assigned: SmoothSelectOption[] = [];
    for (const m of sortedMembers) {
      const existing = assignedMap.get(m.email.toLowerCase());
      const label = m.displayName ? `${m.avatarIcon || '👤'} ${m.displayName} (${m.email})` : `${m.avatarIcon || '👤'} ${m.email}`;
      if (existing) {
        const envText = existing.allowedEnvironments && existing.allowedEnvironments.length > 0
          ? existing.allowedEnvironments.join(', ')
          : 'All Envs';
        assigned.push({
          value: m.email,
          label,
          description: `Current: ${existing.role} · ${envText} (Org: ${m.customRoleName || m.role})`,
          group: `📁 Already Assigned to ${activeProject?.name || 'Project'}`,
        });
      } else {
        available.push({
          value: m.email,
          label,
          description: `Org Role: ${m.customRoleName || m.role}${m.jobTitle ? ` · ${m.jobTitle}` : ''}`,
          group: '👤 Organization Members',
        });
      }
    }
    return [...available, ...assigned];
  }, [orgMembers, projMembers, activeProject?.name]);

  // A passport belongs to one project, so only the environments of that project are offered
  useResetOnChange(passportProjectId, () => {
    setPassportScopes([]);
    setPassportEnvs([]);
  });
  const startPassportEnvs = useLatestRequest();
  useEffect(() => {
    if (!accessToken || !passportProjectId || !canManagePassports) return;
    const isLatest = startPassportEnvs();
    api
      .listVaultEnvironments(accessToken, passportProjectId)
      .then(r => {
        if (isLatest()) setPassportEnvs(r.data || []);
      })
      .catch(() => undefined);
  }, [accessToken, passportProjectId, canManagePassports, startPassportEnvs]);

  const passportScopeOptions = useMemo<SmoothMultiSelectOption[]>(() => {
    const defaults = projects.find(p => p.id === passportProjectId)?.environmentDefaults || [];
    return listScopeOptions([...passportEnvs, ...defaults.map(slug => ({ slug }))], passportScopes);
  }, [passportEnvs, projects, passportProjectId, passportScopes]);

  const passportScopeQuickActions = useMemo(() => {
    const knownReadScopes = passportScopeOptions
      .filter(o => o.value.endsWith(':read') && !o.value.startsWith('*'))
      .map(o => o.value);
    return [
      { label: '*:read (All Envs)', values: ['*:read'] },
      ...(knownReadScopes.length > 0 ? [{ label: 'All Env :read', values: knownReadScopes }] : []),
    ];
  }, [passportScopeOptions]);

  // The deep link applies again when the token changes (switching organization)
  useResetOnChange(accessToken, () => {
    if (linkedTab) setTab(linkedTab);
    if (linkedJitId) setHighlightedJitId(linkedJitId);
    // These belong to the previous organization
    setJitProjectId(projectId || '');
    setPassportProjectId(projectId || '');
  });

  useEffect(() => {
    if (!accessToken) return;
    api.getPublicSystemSettings(accessToken).then(pub => {
      if (pub.clientIp) setCurrentClientIp(pub.clientIp);
      if (typeof pub.maxJitDurationHours === 'number' && pub.maxJitDurationHours > 0) {
        setMaxJitDurationHours(pub.maxJitDurationHours);
      }
      setAllowSelfJitApproval(Boolean(pub.allowSelfJitApproval));
      if (pub.requirePassportIpAllowlist) {
        setRequirePassportIpAllowlist(true);
      }
      if (pub.maxPassportTokenTtl) {
        setMaxPassportTokenTtl(pub.maxPassportTokenTtl);
      }
    }).catch(() => {});
  }, [accessToken]);

  // The JIT form starts with the active project and keeps it when another project becomes active
  if (projectId && !jitProjectId) setJitProjectId(projectId);
  if (projectId && !passportProjectId) setPassportProjectId(projectId);

  useResetOnChange(JSON.stringify([accessToken, orgId, projectId]), () => {
    setLoadingSessions(Boolean(accessToken && orgId));
    if (!projectId) {
      setProjMembers([]);
      setVaultEnvs([]);
    }
  });

  useEffect(() => {
    fetchAll();
  }, [fetchAll]);

  function openCreateRoleModal() {
    setEditingRole(null);
    setRoleName('');
    setRoleDesc('');
    setRoleBase('USER');
    setRoleColor('#2dd4bf');
    setRolePermissions(['read_secrets']);
    setRoleModalOpen(true);
  }

  function openEditRoleModal(role: api.RoleDefinition) {
    setEditingRole(role);
    setRoleName(role.name);
    setRoleDesc(role.description || '');
    setRoleBase((role.baseRole === 'ADMIN' || role.baseRole === 'AUDITOR' ? role.baseRole : 'USER'));
    setRoleColor(role.color || '#2dd4bf');
    setRolePermissions(role.permissions || []);
    setRoleModalOpen(true);
  }

  const OWNER_LOCKED_PERMS = ['manage_roles', 'invite_users', 'manage_tenant', 'manage_system_settings'];

  function toggleRolePermission(key: string) {
    if (editingRole?.isSystem && editingRole.id === 'OWNER' && OWNER_LOCKED_PERMS.includes(key)) {
      return;
    }
    setRolePermissions(prev =>
      prev.includes(key) ? prev.filter(p => p !== key) : [...prev, key],
    );
  }

  async function handleSaveCustomRole(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !roleName.trim() || rolePermissions.length === 0) return;
    setSavingRole(true);
    try {
      if (editingRole?.isSystem) {
        await api.updateBuiltinRole(accessToken, activeOrganization.id, editingRole.id, {
          name: roleName.trim(),
          description: roleDesc.trim() || null,
          color: roleColor,
          permissions: rolePermissions,
        });
        addToast(`Updated built-in role "${editingRole.id}"`);
        await refreshOrganizations();
      } else if (editingRole) {
        await api.updateCustomRole(accessToken, activeOrganization.id, editingRole.id, {
          name: roleName.trim(),
          description: roleDesc.trim() || null,
          baseRole: roleBase,
          color: roleColor,
          permissions: rolePermissions,
        });
        addToast(`Updated custom role "${roleName.trim()}"`);
      } else {
        await api.createCustomRole(accessToken, activeOrganization.id, {
          name: roleName.trim(),
          description: roleDesc.trim() || undefined,
          baseRole: roleBase,
          color: roleColor,
          permissions: rolePermissions,
        });
        addToast(`Created custom role "${roleName.trim()}"`);
      }
      setRoleModalOpen(false);
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingRole(false);
    }
  }

  function handleResetBuiltinRole(role: api.RoleDefinition) {
    if (!accessToken || !activeOrganization?.id || !role.isSystem) return;
    setAccessConfirm({ kind: 'reset-role', role });
  }

  function handleDeleteCustomRole(role: api.RoleDefinition) {
    if (!accessToken || !activeOrganization?.id) return;
    setAccessConfirm({ kind: 'delete-role', role });
  }

  async function handleInviteOrgMember(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !inviteEmail.trim()) return;
    const isCustom = inviteRoleSelection.startsWith('custom:');
    const customRoleId = isCustom ? inviteRoleSelection.slice(7) : null;
    const roleVal = isCustom ? 'USER' : inviteRoleSelection.replace('builtin:', '');
    setInviting(true);
    try {
      const res = await api.addOrgMember(
        accessToken,
        activeOrganization.id,
        inviteEmail.trim(),
        roleVal,
        invitePassword.trim() || undefined,
        customRoleId,
      );
      addToast(res.message);
      setInviteEmail('');
      setInvitePassword('');
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setInviting(false);
    }
  }

  function openMemberPermModal(member: api.OrgMember) {
    setPermTarget(member);
    setDraftGranted([...(member.grantedPermissions || [])]);
    setDraftRevoked([...(member.revokedPermissions || [])]);
    setPermSearch('');
  }

  function setMemberPermState(permKey: string, mode: 'default' | 'grant' | 'revoke') {
    const basePerms = permTarget?.basePermissions || [];
    const inBase = basePerms.includes(permKey);
    if (mode === 'default') {
      setDraftGranted(prev => prev.filter(p => p !== permKey));
      setDraftRevoked(prev => prev.filter(p => p !== permKey));
    } else if (mode === 'grant') {
      setDraftRevoked(prev => prev.filter(p => p !== permKey));
      setDraftGranted(prev => (inBase ? prev.filter(p => p !== permKey) : prev.includes(permKey) ? prev : [...prev, permKey]));
    } else {
      setDraftGranted(prev => prev.filter(p => p !== permKey));
      setDraftRevoked(prev => (prev.includes(permKey) ? prev : [...prev, permKey]));
    }
  }

  async function handleSaveMemberPermissions(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !permTarget) return;
    setSavingPerms(true);
    try {
      await api.updateOrgMemberPermissions(accessToken, activeOrganization.id, permTarget.userId, {
        grantedPermissions: draftGranted,
        revokedPermissions: draftRevoked,
      });
      addToast(`Updated per-user permissions for ${permTarget.email}`);
      setPermTarget(null);
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingPerms(false);
    }
  }

  async function handleOrgRoleChange(userId: string, selection: string) {
    if (!accessToken || !activeOrganization?.id) return;
    const isCustom = selection.startsWith('custom:');
    const customRoleId = isCustom ? selection.slice(7) : null;
    const roleVal = isCustom ? 'USER' : selection.replace('builtin:', '');
    try {
      await api.updateOrgMemberRole(accessToken, activeOrganization.id, userId, roleVal, customRoleId);
      addToast('Organization role updated');
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  function handleRemoveOrgMember(userId: string, email: string) {
    if (!accessToken || !activeOrganization?.id) return;
    setAccessConfirm({ kind: 'remove-member', userId, email });
  }

  function handleRevokeMemberShares(userId: string, email: string) {
    if (!accessToken || !activeOrganization?.id) return;
    setAccessConfirm({ kind: 'revoke-member-shares', userId, email });
  }

  async function handleAssignProjectMember(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !activeProject?.id || !projEmail.trim()) return;
    setAssigningProj(true);
    try {
      await api.upsertProjectMember(
        accessToken,
        activeOrganization.id,
        activeProject.id,
        projEmail.trim(),
        projRole,
        projEnvironments,
      );
      const envSummary = projEnvironments.length > 0 ? projEnvironments.join(', ') : 'All Environments';
      addToast(`Assigned ${projEmail.trim()} to ${activeProject.name} (${projRole} · ${envSummary})`);
      setProjEmail('');
      setProjEnvironments([]);
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setAssigningProj(false);
    }
  }

  function handleRemoveProjectMember(userId: string, email: string) {
    if (!accessToken || !activeOrganization?.id || !activeProject?.id) return;
    setAccessConfirm({ kind: 'remove-project-member', userId, email });
  }

  async function handleUpdateProjectMemberRole(
    userId: string,
    patch: { role?: 'ADMIN' | 'EDITOR' | 'VIEWER'; allowedEnvironments?: string[] },
  ) {
    if (!accessToken || !activeOrganization?.id || !activeProject?.id) return;
    try {
      await api.updateProjectMemberRole(accessToken, activeOrganization.id, activeProject.id, userId, patch);
      if (patch.role && patch.allowedEnvironments !== undefined) {
        addToast('Updated project & environment role');
      } else if (patch.role) {
        addToast(`Updated project role to ${patch.role}`);
      } else {
        const list = patch.allowedEnvironments || [];
        addToast(`Updated environment role to ${list.length > 0 ? list.join(', ') : 'All Environments'}`);
      }
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleResetMemberPassword(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !resetTarget || resetTempPass.length < minPasswordLength) return;
    setResettingPass(true);
    try {
      const res = await api.resetOrgMemberPassword(accessToken, activeOrganization.id, resetTarget.userId, resetTempPass);
      addToast(res.message);
      setResetTarget(null);
      setResetTempPass('');
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setResettingPass(false);
    }
  }

  function buildJitReviewUrl(requestId: string, full = true): string {
    const path = `/access?tab=jit&requestId=${encodeURIComponent(requestId)}`;
    if (!full || typeof window === 'undefined') return path;
    return `${window.location.origin}${path}`;
  }

  function buildJitVaultPath(req: api.AccessRequestItem): string {
    const params = new URLSearchParams();
    if (activeOrganization?.id) params.set('orgId', activeOrganization.id);
    params.set('projectId', req.project.id);
    params.set('jitRequestId', req.id);
    return `/vault?${params.toString()}`;
  }

  function buildJitVaultUrl(req: api.AccessRequestItem): string {
    const path = buildJitVaultPath(req);
    if (typeof window === 'undefined') return path;
    return `${window.location.origin}${path}`;
  }

  async function handleCreateJitRequest(e: React.FormEvent) {
    e.preventDefault();
    const targetProj = jitProjectId || activeProject?.id || projects[0]?.id;
    if (!accessToken || !activeOrganization?.id || !targetProj || !jitReason.trim()) return;
    setSubmittingJit(true);
    try {
      const res = await api.createAccessRequest(accessToken, activeOrganization.id, targetProj, {
        requestedRole: jitRole,
        durationHours: jitHours,
        reason: jitReason.trim(),
      });
      setLastCreatedJit(res.request);
      setHighlightedJitId(res.request.id);
      addToast('JIT access request submitted — copy the review URL for admin approval');
      setJitReason('');
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSubmittingJit(false);
    }
  }

  async function handleReviewJit(requestId: string, decision: 'APPROVED' | 'DENIED') {
    if (!accessToken || !activeOrganization?.id) return;
    try {
      await api.reviewAccessRequest(accessToken, activeOrganization.id, requestId, decision);
      addToast(`Access request ${decision.toLowerCase()}`);
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  async function handleCreatePassport(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !passportName.trim()) return;
    if (passportScopes.length === 0) {
      addToast('Please select at least one passport scope from the dropdown', 'error');
      return;
    }
    if (!passportProjectId) {
      addToast('Select the project this passport may work in', 'error');
      return;
    }
    try {
      const allowedIps = passportAllowedIps
        .split(/[\n,;]+/)
        .map(s => s.trim())
        .filter(Boolean);
      if (requirePassportIpAllowlist && allowedIps.length === 0) {
        addToast('System policy requires at least one allowed IP or CIDR subnet for Machine Passports', 'error');
        return;
      }
      const res = await api.createPassport(accessToken, activeOrganization.id, {
        name: passportName.trim(),
        projectId: passportProjectId,
        scopes: passportScopes,
        ...(allowedIps.length > 0 ? { allowedIps } : {}),
      });
      setCreatedPassport(res.passport);
      setPassportName('');
      setPassportAllowedIps('');
      addToast('Machine Identity created');
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    }
  }

  function openPassportEditor(passport: api.MachineIdentity) {
    setEditingPassportIps(passport);
    setEditPassportIpDraft((passport.allowedIps || []).join(', '));
    setEditPassportProjectId(passport.projectId || '');
  }

  async function handleSavePassportIps(e: React.FormEvent) {
    e.preventDefault();
    if (!accessToken || !activeOrganization?.id || !editingPassportIps) return;
    setSavingPassportIps(true);
    try {
      const allowedIps = editPassportIpDraft
        .split(/[\n,;]+/)
        .map(s => s.trim())
        .filter(Boolean);
      await api.updatePassport(accessToken, activeOrganization.id, editingPassportIps.id, {
        allowedIps,
        ...(editPassportProjectId ? { projectId: editPassportProjectId } : {}),
      });
      addToast('Machine Passport updated');
      setEditingPassportIps(null);
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setSavingPassportIps(false);
    }
  }

  function handleRevokePassport(identityId: string) {
    if (!accessToken || !activeOrganization?.id) return;
    setAccessConfirm({ kind: 'revoke-passport', identityId });
  }

  async function executeAccessConfirm() {
    if (!accessToken || !activeOrganization?.id || !accessConfirm) return;
    setAccessConfirmBusy(true);
    try {
      if (accessConfirm.kind === 'reset-role') {
        setResettingBuiltin(true);
        try {
          await api.resetBuiltinRole(accessToken, activeOrganization.id, accessConfirm.role.id);
          addToast(`Reset built-in role "${accessConfirm.role.id}" to defaults`);
          setRoleModalOpen(false);
          setAccessConfirm(null);
          await refreshOrganizations();
          await loadAll();
        } finally {
          setResettingBuiltin(false);
        }
      } else if (accessConfirm.kind === 'delete-role') {
        await api.deleteCustomRole(accessToken, activeOrganization.id, accessConfirm.role.id);
        addToast(`Deleted custom role "${accessConfirm.role.name}" (moved to Recycle Bin)`);
        window.dispatchEvent(new Event('infravault:recycle-bin-updated'));
        setAccessConfirm(null);
        await loadAll();
      } else if (accessConfirm.kind === 'remove-member') {
        await api.removeOrgMember(accessToken, activeOrganization.id, accessConfirm.userId);
        addToast('Member moved to Recycle Bin and active organization shares revoked');
        window.dispatchEvent(new Event('infravault:recycle-bin-updated'));
        setAccessConfirm(null);
        await loadAll();
      } else if (accessConfirm.kind === 'remove-project-member' && activeProject?.id) {
        await api.removeProjectMember(accessToken, activeOrganization.id, activeProject.id, accessConfirm.userId);
        addToast(`Removed ${accessConfirm.email} from ${activeProject.name}`);
        setAccessConfirm(null);
        await loadAll();
      } else if (accessConfirm.kind === 'revoke-member-shares') {
        const res = await api.revokeAllSharesForUser(accessToken, {
          userId: accessConfirm.userId,
          reason: 'Admin offboarding share kill-switch',
        });
        addToast(`Revoked ${res.totalRevoked} share(s) for ${accessConfirm.email}`);
        setAccessConfirm(null);
      } else if (accessConfirm.kind === 'revoke-passport') {
        await api.revokePassport(accessToken, activeOrganization.id, accessConfirm.identityId);
        addToast('Machine Identity revoked');
        setAccessConfirm(null);
        await loadAll();
      }
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setAccessConfirmBusy(false);
    }
  }

  function requestKickSingleSession(session: api.OrgActiveSession) {
    setKickConfirmTarget({ mode: 'single', session });
  }

  function requestKickAllUserSessions(session: api.OrgActiveSession) {
    const activeCountForUser = sessions.filter(item => item.userId === session.userId).length;
    setKickConfirmTarget({ mode: 'all', session, activeCountForUser });
  }

  async function executeKickConfirm() {
    if (!accessToken || !activeOrganization?.id || !kickConfirmTarget) return;
    const target = kickConfirmTarget;
    if (target.mode === 'single') {
      setKickingSessionId(target.session.id);
      try {
        await api.kickOrgSession(accessToken, activeOrganization.id, target.session.id);
        addToast(`Kicked out session for ${target.session.email} (${target.session.ipAddress})`);
        setKickConfirmTarget(null);
        await loadAll();
      } catch (err: unknown) {
        addToast((err as Error).message, 'error');
      } finally {
        setKickingSessionId(null);
      }
      return;
    }

    setKickingSessionId(`user:${target.session.userId}`);
    try {
      const res = await api.kickOrgUserAllSessions(accessToken, activeOrganization.id, target.session.userId);
      addToast(`Terminated ${res.revokedCount} active session(s) for ${target.session.email}`);
      setKickConfirmTarget(null);
      await loadAll();
    } catch (err: unknown) {
      addToast((err as Error).message, 'error');
    } finally {
      setKickingSessionId(null);
    }
  }

  const filteredSessions = useMemo(() => {
    const q = sessionSearch.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter(
      s =>
        s.email.toLowerCase().includes(q) ||
        (s.displayName || '').toLowerCase().includes(q) ||
        s.ipAddress.toLowerCase().includes(q) ||
        s.orgRole.toLowerCase().includes(q) ||
        (s.customRoleName || '').toLowerCase().includes(q) ||
        `${s.authMethod} ${describeAuthMethod(s.authMethod)}`.toLowerCase().includes(q) ||
        s.userAgent.toLowerCase().includes(q),
    );
  }, [sessions, sessionSearch]);

  const pendingJitCount = accessRequests.filter(r => r.status === 'PENDING').length;

  return (
    <RoutePermissionGuard
      allowed={canVisitHref('/access', uiAccess)}
      pageTitle="Users, Roles, JIT & Passports"
      requiredHint="invite_users, manage_roles, manage_projects, or manage_identities"
    >
      {onlyRequestsAccess ? (
        <AppPageHeader
          kicker="Just-In-Time Access"
          title="Temporary Access"
          icon={<IconClock size={20} />}
          description="Ask for a higher role in one of your projects for a limited time. An administrator decides, and the role ends by itself."
        />
      ) : (
        <>
          <AppPageHeader
            kicker="Access Control & RBAC"
            title="Users, Roles, JIT & Passports"
            icon={<IconShield size={20} />}
            description="Manage organization members, per-project roles, Just-In-Time access approvals, and machine identity passports."
          />

          <PageModeTabs
            mode={pageMode}
            onChange={setPageMode}
            observer={pageTabObserver}
            primaryLabel="Access & Roles"
            primaryIcon={<IconShield size={15} />}
            rightSlot={
              pageMode === 'workspace' && (activeTab === 'org' || activeTab === 'passports' || activeTab === 'sessions') ? (
                <ViewModeToggle value={accessViewMode} onChange={setAccessViewMode} />
              ) : undefined
            }
          />
        </>
      )}

      {pageMode === 'dashboard' && !onlyRequestsAccess ? (
        <AccessPageDashboard
          accessToken={accessToken}
          activeOrganization={activeOrganization}
          orgMembers={orgMembers}
          customRoles={customRoles}
          accessRequests={accessRequests}
          passports={passports}
        />
      ) : (
        <>

      {!onlyRequestsAccess && (
      <div className="tab-strip" role="tablist" aria-label="Access sections">
        {uiAccess.accessTabs.org && (
          <button type="button" role="tab" aria-selected={activeTab === 'org'} className={`tab-pill ${activeTab === 'org' ? 'active' : ''}`} onClick={() => setTab('org')}>
            <IconBuilding size={14} />
            <span>Organization Members</span>
            <span className="tab-count">{orgMembers.length}</span>
          </button>
        )}
        {uiAccess.accessTabs.roles && (
          <button type="button" role="tab" aria-selected={activeTab === 'roles'} className={`tab-pill ${activeTab === 'roles' ? 'active' : ''}`} onClick={() => setTab('roles')}>
            <IconSliders size={14} />
            <span>Role Manager</span>
            <span className="tab-count">{builtinRoles.length + customRoles.length}</span>
          </button>
        )}
        {uiAccess.accessTabs.project && (
          <button type="button" role="tab" aria-selected={activeTab === 'project'} className={`tab-pill ${activeTab === 'project' ? 'active' : ''}`} onClick={() => setTab('project')}>
            <VaultFolderIcon size="xs" open={activeTab === 'project'} active={activeTab === 'project'} />
            <span>Project Roles</span>
            <span className="tab-count">{projMembers.length}</span>
          </button>
        )}
        {uiAccess.accessTabs.jit && (
          <button type="button" role="tab" aria-selected={activeTab === 'jit'} className={`tab-pill ${activeTab === 'jit' ? 'active' : ''}`} onClick={() => setTab('jit')}>
            <IconClock size={14} />
            <span>JIT Requests</span>
            <span className="tab-count">{pendingJitCount}</span>
          </button>
        )}
        {uiAccess.accessTabs.passports && (
          <button type="button" role="tab" aria-selected={activeTab === 'passports'} className={`tab-pill ${activeTab === 'passports' ? 'active' : ''}`} onClick={() => setTab('passports')}>
            <IconKey size={14} />
            <span>Machine Passports</span>
            <span className="tab-count">{passports.filter(p => p.isActive).length}</span>
          </button>
        )}
        {uiAccess.accessTabs.sessions && (
          <button type="button" role="tab" aria-selected={activeTab === 'sessions'} className={`tab-pill ${activeTab === 'sessions' ? 'active' : ''}`} onClick={() => setTab('sessions')}>
            <span>🖥️ Session Manager</span>
            <span className="tab-count">{sessions.length}</span>
          </button>
        )}
        {uiAccess.accessTabs.federation && (
          <button type="button" role="tab" aria-selected={activeTab === 'federation'} className={`tab-pill ${activeTab === 'federation' ? 'active' : ''}`} onClick={() => setTab('federation')}>
            <span>🧬 Federation &amp; SCIM</span>
          </button>
        )}
      </div>
      )}

      {activeTab === 'roles' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          <div className="card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 'var(--space-md)', flexWrap: 'wrap' }}>
            <div>
              <h3 style={{ margin: 0, fontSize: '1rem' }}>Role Manager — Built-In &amp; Custom RBAC Roles</h3>
              <p style={{ margin: '0.25rem 0 0', fontSize: '0.8rem', color: 'var(--outline)' }}>
                Create custom permission sets (e.g. DevOps Lead, SRE On-Call, Security Reviewer) and assign them to members across {activeOrganization?.name}.
              </p>
            </div>
            {canManageRoles && (
              <button type="button" className="btn btn-primary" style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }} onClick={openCreateRoleModal}>
                <IconPlus size={15} />
                <span>Create Custom Role</span>
              </button>
            )}
          </div>

          {/* Custom Roles */}
          <div className="card">
            <h4 style={{ margin: '0 0 var(--space-md)', fontSize: '0.94rem' }}>Custom Roles ({customRoles.length})</h4>
            {customRoles.length === 0 ? (
              <div className="empty-state" style={{ padding: 'var(--space-lg)' }}>
                <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--outline)' }}>
                  No custom roles defined yet. Click &ldquo;Create Custom Role&rdquo; to tailor granular permissions.
                </p>
              </div>
            ) : (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(min(310px, 100%), 1fr))', gap: 'var(--space-md)' }}>
                {customRoles.map(role => (
                  <div
                    key={role.id}
                    className="surface-item"
                    style={{
                      padding: 'var(--space-md)',
                      borderColor: `${role.color}55`,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.5rem',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.5rem' }}>
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                          <span style={{ width: 10, height: 10, borderRadius: '50%', background: role.color, display: 'inline-block' }} />
                          <strong style={{ fontSize: '0.94rem' }}>{role.name}</strong>
                        </div>
                        <div style={{ fontSize: '0.72rem', color: 'var(--outline)', marginTop: 2 }}>
                          Base tier: {role.baseRole} · {role.memberCount} member(s)
                        </div>
                      </div>
                      {canManageRoles && (
                        <div style={{ display: 'flex', gap: '0.25rem' }}>
                          <button type="button" className="vault-scope-btn" onClick={() => openEditRoleModal(role)}>
                            <IconPencil size={13} />
                            <span>Edit</span>
                          </button>
                          <button type="button" className="vault-scope-btn danger" onClick={() => void handleDeleteCustomRole(role)} aria-label={`Delete ${role.name}`}>
                            <IconTrash size={13} />
                          </button>
                        </div>
                      )}
                    </div>
                    {role.description && (
                      <div style={{ fontSize: '0.78rem', color: 'var(--on-surface-variant)' }}>{role.description}</div>
                    )}
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem', marginTop: 2 }}>
                      {role.permissions.map(p => (
                        <span key={p} className="badge" style={{ fontSize: '0.66rem', fontFamily: 'var(--font-mono)' }}>{p}</span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Built-in System Roles Reference */}
          <div className="card">
            <div className="section-header">
              <div>
                <h4 style={{ margin: 0, fontSize: '0.94rem' }}>🏛️ Built-In Organization Roles ({builtinRoles.length})</h4>
                <p style={{ margin: '0.2rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                  Inspect granted permissions or customize built-in role labels and capabilities for {activeOrganization?.name}.
                </p>
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(min(300px, 100%), 1fr))', gap: 'var(--space-md)' }}>
              {builtinRoles.map(role => {
                const canEditThisBuiltin = canManageRoles && (role.id !== 'OWNER' || isOwner);
                return (
                  <div
                    key={role.id}
                    className="surface-item"
                    style={{
                      padding: 'var(--space-md)',
                      borderColor: role.isCustomized ? `${role.color}55` : undefined,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.5rem',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.5rem' }}>
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                          <span style={{ width: 10, height: 10, borderRadius: '50%', background: role.color, display: 'inline-block' }} />
                          <strong>{role.name}</strong>
                          <span style={{ fontSize: '0.68rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)' }}>
                            {role.id}
                          </span>
                          {role.isCustomized && (
                            <span className="badge badge-primary" style={{ fontSize: '0.64rem', padding: '1px 6px' }}>
                              Customized
                            </span>
                          )}
                        </div>
                        <div style={{ fontSize: '0.72rem', color: 'var(--outline)', marginTop: 2 }}>
                          {role.memberCount} member(s) · {role.permissions.length} permission(s)
                        </div>
                      </div>
                      <div style={{ display: 'flex', gap: '0.25rem', flexShrink: 0 }}>
                        <button
                          type="button"
                          className="vault-scope-btn"
                          onClick={() => setViewingRole(role)}
                          title={`View ${role.name} permissions`}
                        >
                          <IconEye size={13} />
                          <span>View</span>
                        </button>
                        {canEditThisBuiltin && (
                          <button
                            type="button"
                            className="vault-scope-btn accent"
                            onClick={() => openEditRoleModal(role)}
                            title={`Edit ${role.name} role`}
                          >
                            <IconPencil size={13} />
                            <span>Edit</span>
                          </button>
                        )}
                      </div>
                    </div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--on-surface-variant)' }}>{role.description}</div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.28rem' }}>
                      {role.permissions.slice(0, 8).map(p => (
                        <span key={p} className="badge" style={{ fontSize: '0.64rem', fontFamily: 'var(--font-mono)' }}>{p}</span>
                      ))}
                      {role.permissions.length > 8 && (
                        <button
                          type="button"
                          className="badge"
                          style={{ fontSize: '0.64rem', cursor: 'pointer', color: 'var(--primary)', borderColor: 'rgba(45, 212, 191, 0.35)' }}
                          onClick={() => setViewingRole(role)}
                        >
                          +{role.permissions.length - 8} more (view all)
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Complete Micro-Level Role Permission Matrix */}
          {(builtinRoles.length > 0 || customRoles.length > 0) && (
            <div className="card">
              <div className="section-header" style={{ marginBottom: 'var(--space-md)' }}>
                <div>
                  <h4 style={{ margin: 0, fontSize: '0.94rem' }}>📊 Micro-Level Role Permission &amp; GUI Access Matrix</h4>
                  <p style={{ margin: '0.2rem 0 0', fontSize: '0.76rem', color: 'var(--outline)' }}>
                    Full permission breakdown across all Built-In Roles and Custom Roles in {activeOrganization?.name}. Click any role header to inspect its GUI visibility.
                  </p>
                </div>
              </div>
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table" style={{ fontSize: '0.76rem' }}>
                  <thead>
                    <tr>
                      <th style={{ minWidth: 230 }}>Permission Capability</th>
                      <th>Group</th>
                      {[...builtinRoles, ...customRoles].map(r => (
                        <th key={r.id} style={{ textAlign: 'center', whiteSpace: 'nowrap' }}>
                          <button
                            type="button"
                            onClick={() => setViewingRole(r)}
                            style={{
                              background: 'transparent',
                              border: 'none',
                              color: 'inherit',
                              cursor: 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: 5,
                              fontWeight: 700,
                            }}
                            title={`Inspect ${r.name} GUI pages & permissions`}
                          >
                            <span style={{ width: 8, height: 8, borderRadius: '50%', background: r.color, display: 'inline-block' }} />
                            <span>{r.name}</span>
                          </button>
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {(permissionCatalog.length > 0 ? permissionCatalog : CLIENT_PERMISSION_CATALOG).map(perm => (
                      <tr key={perm.key}>
                        <td>
                          <div style={{ fontWeight: 600, color: '#f8fafc' }}>{perm.label}</div>
                          <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.66rem', color: 'var(--outline)' }}>{perm.key}</div>
                        </td>
                        <td>
                          <span className="badge" style={{ fontSize: '0.64rem' }}>{perm.group}</span>
                        </td>
                        {[...builtinRoles, ...customRoles].map(r => {
                          const hasPerm = r.permissions.includes(perm.key);
                          return (
                            <td key={`${perm.key}:${r.id}`} style={{ textAlign: 'center' }}>
                              <span
                                style={{
                                  display: 'inline-block',
                                  minWidth: 22,
                                  padding: '1px 6px',
                                  borderRadius: 6,
                                  fontFamily: 'var(--font-mono)',
                                  fontSize: '0.72rem',
                                  fontWeight: 700,
                                  background: hasPerm ? 'rgba(45, 212, 191, 0.14)' : 'transparent',
                                  color: hasPerm ? '#5eead4' : 'var(--outline)',
                                  border: hasPerm ? '1px solid rgba(45, 212, 191, 0.35)' : '1px solid transparent',
                                }}
                              >
                                {hasPerm ? '✓' : '—'}
                              </span>
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'org' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          <div className="card" style={{ padding: '0.85rem var(--space-lg)', background: 'var(--surface-container-low)' }}>
            <div style={{ fontSize: '0.78rem', color: 'var(--on-surface-variant)', display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
              <span><strong>OWNER:</strong> Full org lifecycle, delete org, manage OWNERs, audit &amp; shares</span>
              <span><strong>ADMIN:</strong> Manage members, projects, shares &amp; webhooks</span>
              <span><strong>AUDITOR:</strong> Read-only audit verification &amp; export (cannot modify/share secrets)</span>
              <span><strong>USER:</strong> Scoped to assigned Project roles or micro-shared credentials only</span>
            </div>
          </div>

          <div className="card">
            <h3 style={{ fontSize: '1rem', marginBottom: 'var(--space-md)' }}>
              Add or Provision User into {activeOrganization?.name}
            </h3>
            <form onSubmit={handleInviteOrgMember} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(220px, 100%), 1fr))', gap: 'var(--space-sm)', alignItems: 'end' }}>
              <div>
                <label htmlFor="org-member-user-email" className="form-label">User Email *</label>
                <SmoothSelect id="org-member-user-email"
                  ariaLabel="Organization Member Email"
                  value={inviteEmail}
                  onChange={setInviteEmail}
                  options={orgInviteEmailOptions}
                  searchable
                  allowCustomValue
                  customValueLabel={q => `➕ Provision / Add "${q}"`}
                  isCustomValue={looksLikeEmail}
                  customValueHint="Nobody found. Type the complete email address to add a new user."
                  placeholder="Select user or type new email…"
                  searchPlaceholder="Search existing users or type new email…"
                />
              </div>
              <div>
                <label htmlFor="org-member-organization-role" className="form-label">Organization Role *</label>
                <SmoothSelect id="org-member-organization-role"
                  value={inviteRoleSelection}
                  onChange={setInviteRoleSelection}
                  options={[
                    { value: 'builtin:USER', label: 'USER (Project-scoped)', group: 'Built-In Roles' },
                    { value: 'builtin:AUDITOR', label: 'AUDITOR (Read Audit & Meta)', group: 'Built-In Roles' },
                    { value: 'builtin:ADMIN', label: 'ADMIN (Manage Org)', group: 'Built-In Roles' },
                    ...(isOwner ? [{ value: 'builtin:OWNER', label: 'OWNER (Full Control)', group: 'Built-In Roles' }] : []),
                    ...customRoles.map(cr => ({
                      value: `custom:${cr.id}`,
                      label: `🎭 ${cr.name}`,
                      description: `${cr.permissions.length} perms`,
                      group: 'Custom Roles',
                    })),
                  ]}
                />
              </div>
              <div>
                <label htmlFor="org-member-initial-password" className="form-label">Initial Password (if new user)</label>
                <PasswordInput id="org-member-initial-password" placeholder={`Min ${minPasswordLength} chars (optional)`} value={invitePassword} onChange={e => setInvitePassword(e.target.value)} />
              </div>
              <button type="submit" className="btn btn-primary" disabled={inviting || !inviteEmail.trim()}>
                {inviting ? 'Adding…' : '+ Add / Create User'}
              </button>
            </form>
          </div>

          <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
            {accessViewMode === 'card' ? (
              <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
                {orgMembers.map(m => {
                  const isSelf = m.userId === user?.id;
                  const targetIsOwner = m.role === 'OWNER';
                  const canEditRole = isOrgAdmin && !isSelf && (!targetIsOwner || isOwner);
                  const canResetPass = isOrgAdmin && !isSelf && (!targetIsOwner || isOwner);
                  const canRemove = isOrgAdmin && !isSelf && (!targetIsOwner || isOwner);

                  return (
                    <div key={m.membershipId} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                        <UserAvatar
                          name={m.displayName}
                          email={m.email}
                          avatarIcon={m.avatarIcon}
                          avatarUrl={m.avatarUrl}
                          size={34}
                        />
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ fontWeight: 700, fontSize: '0.86rem', color: '#fff', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {m.displayName || m.email}
                          </div>
                          <div style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--outline)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {m.email}
                          </div>
                        </div>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                        {isSelf && <span className="badge">You</span>}
                        <span className="badge badge-primary">{m.customRoleName || m.role}</span>
                        <DirectoryState member={m} />
                        <span className="badge" style={{ fontSize: '0.64rem', fontFamily: 'var(--font-mono)' }}>
                          {(m.effectivePermissions || m.permissions || []).length}/{CLIENT_PERMISSION_CATALOG.length} perms
                        </span>
                        {(m.grantedPermissions?.length || 0) > 0 && (
                          <span className="badge badge-success" style={{ fontSize: '0.64rem' }}>
                            +{m.grantedPermissions?.length}
                          </span>
                        )}
                        {(m.revokedPermissions?.length || 0) > 0 && (
                          <span className="badge badge-error" style={{ fontSize: '0.64rem' }}>
                            -{m.revokedPermissions?.length}
                          </span>
                        )}
                        <span style={{ fontSize: '0.71rem', color: 'var(--outline)', marginLeft: 'auto' }}>
                          Joined {new Date(m.joinedAt).toLocaleDateString()}
                        </span>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem', marginTop: 'auto' }}>
                        <SmoothSelect ariaLabel={`Role of ${m.email}`}
                          compact
                          value={m.customRoleId ? `custom:${m.customRoleId}` : `builtin:${m.role}`}
                          disabled={!canEditRole}
                          onChange={val => void handleOrgRoleChange(m.userId, val)}
                          options={[
                            ...((targetIsOwner || isOwner) ? [{ value: 'builtin:OWNER', label: 'OWNER', group: 'Built-In Roles' }] : []),
                            { value: 'builtin:ADMIN', label: 'ADMIN', group: 'Built-In Roles' },
                            { value: 'builtin:AUDITOR', label: 'AUDITOR', group: 'Built-In Roles' },
                            { value: 'builtin:USER', label: 'USER', group: 'Built-In Roles' },
                            ...customRoles.map(cr => ({
                              value: `custom:${cr.id}`,
                              label: `🎭 ${cr.name}`,
                              group: 'Custom Roles',
                            })),
                          ]}
                        />
                        {(canEditRole || canResetPass || canRemove) && (
                          <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                            <button
                              type="button"
                              className="vault-scope-btn accent"
                              style={{ flex: 1 }}
                              title="Inspect or assign user-specific micro permissions & GUI pages"
                              onClick={() => openMemberPermModal(m)}
                            >
                              <IconSliders size={13} />
                              <span>{canEditRole && !(m.role === 'OWNER' && !m.customRoleId) ? 'Micro Perms' : 'View Perms'}</span>
                            </button>
                            {canResetPass && (
                              <button
                                type="button"
                                className="vault-scope-btn"
                                style={{ flex: 1 }}
                                onClick={() => {
                                  setResetTarget(m);
                                  setResetTempPass('');
                                }}
                              >
                                <IconKey size={13} />
                                <span>Reset Password</span>
                              </button>
                            )}
                            {isOrgAdmin && !isSelf && (
                              <button
                                type="button"
                                className="vault-scope-btn"
                                title="Revoke all Credential, Folder & Scope shares for this user"
                                onClick={() => void handleRevokeMemberShares(m.userId, m.email)}
                              >
                                🧹 Revoke Shares
                              </button>
                            )}
                            {canRemove && (
                              <button type="button" className="vault-scope-btn danger" onClick={() => handleRemoveOrgMember(m.userId, m.email)}>
                                Remove
                              </button>
                            )}
                          </div>
                        )}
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
                  <th>User Email</th>
                  <th>Organization Role</th>
                  <th>Effective Permissions</th>
                  <th>Joined</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {orgMembers.map(m => {
                  const isSelf = m.userId === user?.id;
                  const targetIsOwner = m.role === 'OWNER';
                  const canEditRole = isOrgAdmin && !isSelf && (!targetIsOwner || isOwner);
                  const canResetPass = isOrgAdmin && !isSelf && (!targetIsOwner || isOwner);
                  const canRemove = isOrgAdmin && !isSelf && (!targetIsOwner || isOwner);

                  return (
                    <tr key={m.membershipId}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                          <UserAvatar
                            name={m.displayName}
                            email={m.email}
                            avatarIcon={m.avatarIcon}
                            avatarUrl={m.avatarUrl}
                            size={28}
                          />
                          <div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                              <span style={{ fontWeight: m.displayName ? 600 : 400, fontSize: '0.84rem' }}>
                                {m.displayName || m.email}
                              </span>
                              {isSelf && <span className="badge" style={{ fontSize: '0.66rem' }}>You</span>}
                              <DirectoryState member={m} />
                              {m.customRoleName && (
                                <span
                                  className="badge"
                                  style={{
                                    fontSize: '0.66rem',
                                    borderColor: `${m.customRoleColor || '#2dd4bf'}66`,
                                    color: m.customRoleColor || 'var(--primary)',
                                  }}
                                >
                                  🎭 {m.customRoleName}
                                </span>
                              )}
                            </div>
                            {(m.displayName || m.jobTitle) && (
                              <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)' }}>
                                {m.displayName ? m.email : ''}
                                {m.displayName && m.jobTitle ? ' · ' : ''}
                                {m.jobTitle || ''}
                              </div>
                            )}
                          </div>
                        </div>
                      </td>
                      <td>
                        <SmoothSelect ariaLabel={`Role of ${m.email}`}
                          compact
                          value={m.customRoleId ? `custom:${m.customRoleId}` : `builtin:${m.role}`}
                          disabled={!canEditRole}
                          onChange={val => void handleOrgRoleChange(m.userId, val)}
                          options={[
                            ...((targetIsOwner || isOwner) ? [{ value: 'builtin:OWNER', label: 'OWNER', group: 'Built-In Roles' }] : []),
                            { value: 'builtin:ADMIN', label: 'ADMIN', group: 'Built-In Roles' },
                            { value: 'builtin:AUDITOR', label: 'AUDITOR', group: 'Built-In Roles' },
                            { value: 'builtin:USER', label: 'USER', group: 'Built-In Roles' },
                            ...customRoles.map(cr => ({
                              value: `custom:${cr.id}`,
                              label: `🎭 ${cr.name}`,
                              group: 'Custom Roles',
                            })),
                          ]}
                          style={{ width: 'auto', minWidth: 145 }}
                        />
                      </td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.3rem', flexWrap: 'wrap' }}>
                          <span className="badge" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.68rem' }}>
                            {(m.effectivePermissions || m.permissions || []).length}/{CLIENT_PERMISSION_CATALOG.length}
                          </span>
                          {(m.grantedPermissions?.length || 0) > 0 && (
                            <span className="badge badge-success" style={{ fontSize: '0.64rem' }} title={`Extra granted: ${m.grantedPermissions?.join(', ')}`}>
                              +{m.grantedPermissions?.length}
                            </span>
                          )}
                          {(m.revokedPermissions?.length || 0) > 0 && (
                            <span className="badge badge-error" style={{ fontSize: '0.64rem' }} title={`Revoked: ${m.revokedPermissions?.join(', ')}`}>
                              -{m.revokedPermissions?.length}
                            </span>
                          )}
                          <button
                            type="button"
                            className="vault-scope-btn accent"
                            onClick={() => openMemberPermModal(m)}
                            title="Inspect or assign user-specific micro permissions & GUI visibility"
                          >
                            <IconSliders size={12} />
                            <span>{canEditRole && !(m.role === 'OWNER' && !m.customRoleId) ? 'Micro Perms' : 'Inspect'}</span>
                          </button>
                        </div>
                      </td>
                      <td style={{ fontSize: '0.78rem', color: 'var(--outline)' }}>
                        {new Date(m.joinedAt).toLocaleDateString()}
                      </td>
                      <td style={{ textAlign: 'right', display: 'flex', justifyContent: 'flex-end', gap: '0.35rem' }}>
                        {canResetPass && (
                          <button
                            type="button"
                            className="vault-scope-btn"
                            onClick={() => {
                              setResetTarget(m);
                              setResetTempPass('');
                            }}
                          >
                            <IconKey size={13} />
                            <span>Reset Password</span>
                          </button>
                        )}
                        {isOrgAdmin && !isSelf && (
                          <button
                            type="button"
                            className="vault-scope-btn"
                            title="Revoke all Credential, Folder & Scope shares for this user"
                            onClick={() => void handleRevokeMemberShares(m.userId, m.email)}
                          >
                            🧹 Revoke Shares
                          </button>
                        )}
                        {canRemove && (
                          <button type="button" className="vault-scope-btn danger" onClick={() => handleRemoveOrgMember(m.userId, m.email)}>
                            Remove
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'project' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          {!activeProject ? (
            <div className="card">Select a Project from the top bar or Workspace Picker first.</div>
          ) : (
            <>
              {canManageProjectMembers && (
                <div className="card">
                  <h3 style={{ fontSize: '1rem', marginBottom: 'var(--space-md)', display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <span>Assign Project Role for</span>
                    <VaultFolderIcon size="xs" open />
                    <span>{activeProject.name}</span>
                  </h3>
                  <form onSubmit={handleAssignProjectMember} style={{ display: 'flex', gap: 'var(--space-sm)', flexWrap: 'wrap', alignItems: 'flex-end' }}>
                    <div style={{ flex: '1 1 260px', minWidth: 240 }}>
                      <label htmlFor="project-member-user-email" className="form-label">User Email *</label>
                      <SmoothSelect id="project-member-user-email"
                        ariaLabel="Project Member Email"
                        value={projEmail}
                        onChange={setProjEmail}
                        options={projectMemberEmailOptions}
                        searchable
                        allowCustomValue
                        customValueLabel={q => `➕ Assign "${q}"`}
                        isCustomValue={looksLikeEmail}
                        customValueHint="Nobody found. Type the complete email address."
                        placeholder="Select organization member or type email…"
                        searchPlaceholder="Search user by email, name, or role…"
                      />
                    </div>
                    <div style={{ minWidth: 195 }}>
                      <label htmlFor="project-member-project-role" className="form-label">Project Role</label>
                      <SmoothSelect id="project-member-project-role"
                        value={projRole}
                        onChange={val => setProjRole(val as 'ADMIN' | 'EDITOR' | 'VIEWER')}
                        options={[
                          { value: 'VIEWER', label: 'VIEWER (Read Secrets)' },
                          { value: 'EDITOR', label: 'EDITOR (Create / Edit)' },
                          { value: 'ADMIN', label: 'ADMIN (Full + Delete)' },
                        ]}
                      />
                    </div>
                    <div style={{ minWidth: 250, flex: '1 1 250px' }}>
                      <div className="form-label">Environment Role</div>
                      <SmoothMultiSelect
                        ariaLabel="Environment Role"
                        values={projEnvironments}
                        onChange={setProjEnvironments}
                        options={projectEnvOptions}
                        quickActions={projectEnvQuickActions}
                        placeholder="🌐 All Environments (Unrestricted)"
                        searchPlaceholder="Filter environments…"
                        noun="environment"
                      />
                    </div>
                    <button type="submit" className="btn btn-primary" disabled={assigningProj || !projEmail.trim()}>
                      {assigningProj ? 'Saving…' : 'Assign Role'}
                    </button>
                  </form>
                  <p style={{ margin: '0.55rem 0 0', fontSize: '0.74rem', color: 'var(--outline)' }}>
                    Leave Environment Role empty for <strong>🌐 All Environments</strong>, or select specific environments (e.g. <code>development</code> only for devs, <code>quality</code> only for QA).
                  </p>
                </div>
              )}

              <div className="card" style={{ padding: 0, overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Member Email</th>
                      <th>Project Role</th>
                      <th>Environment Role</th>
                      <th style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {projMembers.map(pm => {
                      const envs = pm.allowedEnvironments || [];
                      return (
                        <tr key={pm.id}>
                          <td>
                            <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.82rem' }}>{pm.email}</div>
                            {pm.jitExpiresAt && (
                              <div style={{ fontSize: '0.7rem', color: 'var(--tertiary)', marginTop: 2 }}>
                                ⏳ Temporary JIT elevation · Expires {new Date(pm.jitExpiresAt).toLocaleString()}
                              </div>
                            )}
                            {pm.elevatedRole && pm.elevatedUntil && (
                              <div style={{ fontSize: '0.7rem', color: 'var(--tertiary)', marginTop: 2 }}>
                                ⏳ Temporarily {pm.elevatedRole} until {new Date(pm.elevatedUntil).toLocaleString()}, then {pm.role} again
                              </div>
                            )}
                            {pm.source && pm.source !== 'MANUAL' && (
                              <div style={{ fontSize: '0.7rem', color: 'var(--outline)', marginTop: 2 }}>
                                🔁 Given by a role mapping rule ({pm.source})
                              </div>
                            )}
                          </td>
                          <td>
                            <SmoothSelect ariaLabel={`Project role of ${pm.email}`}
                              compact
                              value={pm.role}
                              disabled={!canManageProjectMembers}
                              onChange={val => void handleUpdateProjectMemberRole(pm.userId, { role: val as 'ADMIN' | 'EDITOR' | 'VIEWER' })}
                              options={[
                                { value: 'VIEWER', label: 'VIEWER (Read Secrets)' },
                                { value: 'EDITOR', label: 'EDITOR (Write Secrets)' },
                                { value: 'ADMIN', label: 'ADMIN (Manage + Share)' },
                              ]}
                              style={{ width: 'auto', minWidth: 175 }}
                            />
                          </td>
                          <td style={{ minWidth: 230 }}>
                            {canManageProjectMembers ? (
                              <SmoothMultiSelect
                                ariaLabel={`Environment role for ${pm.email}`}
                                values={envs}
                                onChange={nextEnvs => void handleUpdateProjectMemberRole(pm.userId, { allowedEnvironments: nextEnvs })}
                                options={projectEnvOptions}
                                quickActions={projectEnvQuickActions}
                                placeholder="🌐 All Environments"
                                searchPlaceholder="Filter environments…"
                                noun="environment"
                              />
                            ) : envs.length === 0 ? (
                              <span className="badge badge-primary">🌐 All Environments</span>
                            ) : (
                              <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                                {envs.map(e => (
                                  <span key={e} className="badge">{e}</span>
                                ))}
                              </div>
                            )}
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            {canManageProjectMembers && (
                              <button
                                type="button"
                                className="vault-scope-btn danger"
                                onClick={() => handleRemoveProjectMember(pm.userId, pm.email)}
                              >
                                <IconTrash size={13} /> Remove
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {activeTab === 'jit' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          {/* How to Use JIT Access Description Card */}
          <div
            className="card"
            style={{
              background: 'linear-gradient(135deg, rgba(45, 212, 191, 0.08), rgba(15, 23, 42, 0.72))',
              borderColor: 'rgba(45, 212, 191, 0.28)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.75rem', flexWrap: 'wrap' }}>
              <span className="section-icon" style={{ marginTop: 2 }}>
                <IconClock size={16} />
              </span>
              <div style={{ flex: 1, minWidth: 260 }}>
                <h3 style={{ fontSize: '1rem', margin: 0, marginBottom: '0.3rem' }}>
                  ⏳ How to Use Just-In-Time (JIT) Access
                </h3>
                <p style={{ fontSize: '0.82rem', color: 'var(--on-surface-variant)', margin: 0, lineHeight: 1.55 }}>
                  JIT Access grants temporary, time-boxed project permissions (<code>VIEWER</code>, <code>EDITOR</code>, or <code>ADMIN</code> for 1–{maxJitDurationHours} hours) instead of standing access.
                </p>
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                    gap: '0.6rem',
                    marginTop: '0.75rem',
                  }}
                >
                  <div className="surface-item" style={{ padding: '0.6rem 0.75rem' }}>
                    <div style={{ fontSize: '0.76rem', fontWeight: 700, color: 'var(--primary)', marginBottom: 3 }}>
                      1. Submit &amp; Share Review URL
                    </div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--on-surface-variant)', lineHeight: 1.45 }}>
                      Submit a request below and copy its <strong>Review URL</strong> (<code>/access?tab=jit&amp;requestId=...</code>) to share with an Organization Owner or Admin.
                    </div>
                  </div>
                  <div className="surface-item" style={{ padding: '0.6rem 0.75rem' }}>
                    <div style={{ fontSize: '0.76rem', fontWeight: 700, color: 'var(--primary)', marginBottom: 3 }}>
                      2. Owner / Admin Approval
                    </div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--on-surface-variant)', lineHeight: 1.45 }}>
                      Reviewers open the Review URL and click <strong>Approve</strong>, which grants the temporary project role and starts the expiry timer.
                    </div>
                  </div>
                  <div className="surface-item" style={{ padding: '0.6rem 0.75rem' }}>
                    <div style={{ fontSize: '0.76rem', fontWeight: 700, color: 'var(--primary)', marginBottom: 3 }}>
                      3. Open JIT Access URL
                    </div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--on-surface-variant)', lineHeight: 1.45 }}>
                      Once <code>APPROVED</code>, click <strong>Open Vault →</strong> or copy the <strong>JIT Access URL</strong> (<code>/vault?orgId=...&amp;projectId=...</code>) from the table below.
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <div className="card">
            <h3 style={{ fontSize: '1rem', marginBottom: 'var(--space-md)' }}>Request Temporary Project Access (JIT)</h3>
            {projects.length === 0 && (
              <p style={{ margin: '0 0 var(--space-md)', fontSize: '0.82rem', color: 'var(--outline)' }}>
                You are not in a project of {activeOrganization?.name || 'this organization'} yet. Ask an administrator to add you to one first.
              </p>
            )}
            <form onSubmit={handleCreateJitRequest} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 'var(--space-sm)', alignItems: 'end' }}>
              <div>
                <label htmlFor="access-request-project" className="form-label">Project</label>
                <SmoothSelect id="access-request-project"
                  value={jitProjectId || activeProject?.id || ''}
                  onChange={setJitProjectId}
                  options={projects.map(p => ({
                    value: p.id,
                    label: p.name,
                    icon: (
                      <span className="vault-folder-icon-wrap" style={{ width: 20, height: 20, borderRadius: 5 }} aria-hidden="true">
                        {p.id === (jitProjectId || activeProject?.id) ? <IconFolderOpen size={12} /> : <IconFolder size={12} />}
                      </span>
                    ),
                  }))}
                />
              </div>
              <div>
                <label htmlFor="access-request-requested-role" className="form-label">Requested Role</label>
                <SmoothSelect id="access-request-requested-role"
                  value={jitRole}
                  onChange={val => setJitRole(val as 'VIEWER' | 'EDITOR' | 'ADMIN')}
                  options={[
                    { value: 'VIEWER', label: 'VIEWER (Read Only)' },
                    { value: 'EDITOR', label: 'EDITOR (Read / Write)' },
                    { value: 'ADMIN', label: 'ADMIN (Full Project)' },
                  ]}
                />
              </div>
              <div>
                <label htmlFor="access-request-duration" className="form-label">Duration (hours, max {maxJitDurationHours}h)</label>
                <input id="access-request-duration" className="form-input" type="number" min={1} max={maxJitDurationHours} value={jitHours} onChange={e => setJitHours(Number(e.target.value) || 4)} />
              </div>
              <div style={{ gridColumn: '1 / -1', display: 'flex', gap: 'var(--space-sm)', alignItems: 'flex-end', flexWrap: 'wrap' }}>
                <div style={{ flex: '1 1 260px' }}>
                  <label htmlFor="access-request-reason-incident-ticket" className="form-label">Reason / Incident Ticket *</label>
                  <input id="access-request-reason-incident-ticket" className="form-input" placeholder="Need prod DB access for INC-402 hotfix" value={jitReason} onChange={e => setJitReason(e.target.value)} required />
                </div>
                <button type="submit" className="btn btn-primary" disabled={submittingJit || projects.length === 0}>
                  {submittingJit ? 'Submitting…' : 'Submit Request'}
                </button>
              </div>
            </form>

            {lastCreatedJit && (
              <div
                style={{
                  marginTop: 'var(--space-md)',
                  padding: '0.75rem 0.9rem',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid rgba(45, 212, 191, 0.35)',
                  background: 'rgba(45, 212, 191, 0.08)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '0.75rem',
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--primary)' }}>
                    🔗 JIT Approval URL Created (Share with Owner/Admin)
                  </div>
                  <div
                    style={{
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.74rem',
                      color: 'var(--on-surface)',
                      marginTop: 3,
                      overflowWrap: 'anywhere',
                    }}
                  >
                    {buildJitReviewUrl(lastCreatedJit.id)}
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                  <button
                    type="button"
                    className="btn btn-primary"
                    style={{ padding: '0.32rem 0.72rem', fontSize: '0.75rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
                    onClick={() => {
                      navigator.clipboard.writeText(buildJitReviewUrl(lastCreatedJit.id));
                      addToast('JIT Approval URL copied');
                    }}
                  >
                    <IconCopy size={13} />
                    <span>Copy Review URL</span>
                  </button>
                  <CloseButton onClick={() => setLastCreatedJit(null)} label="Dismiss review URL banner" />
                </div>
              </div>
            )}
          </div>

          <div className="card" style={{ padding: 0, overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Requester</th>
                  <th>Project / Role</th>
                  <th>Reason</th>
                  <th>Status &amp; Expiry</th>
                  <th style={{ textAlign: 'right' }}>JIT Access URL &amp; Actions</th>
                </tr>
              </thead>
              <tbody>
                {accessRequests.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', color: 'var(--outline)' }}>No JIT requests yet.</td>
                  </tr>
                ) : (
                  accessRequests.map(req => {
                    const isExpired = req.status === 'APPROVED' && !!req.expiresAt && new Date(req.expiresAt).getTime() <= now;
                    const reviewUrl = buildJitReviewUrl(req.id);
                    const vaultPath = buildJitVaultPath(req);
                    const vaultUrl = buildJitVaultUrl(req);
                    const isHighlighted = highlightedJitId === req.id;
                    return (
                      <tr
                        key={req.id}
                        style={isHighlighted ? { background: 'rgba(45, 212, 191, 0.08)' } : undefined}
                      >
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>{req.requesterUser.email}</td>
                        <td>
                          <div style={{ fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                            <VaultFolderIcon size="xs" open />
                            <span>{req.project.name}</span>
                          </div>
                          <div style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>{req.requestedRole} · {req.durationHours}h</div>
                        </td>
                        <td style={{ fontSize: '0.8rem' }}>{req.reason}</td>
                        <td>
                          <span
                            className={`badge ${
                              req.status === 'APPROVED'
                                ? isExpired
                                  ? 'badge-error'
                                  : 'badge-success'
                                : req.status === 'DENIED'
                                  ? 'badge-error'
                                  : 'badge-warning'
                            }`}
                          >
                            {isExpired ? 'EXPIRED' : req.status}
                          </span>
                          {req.expiresAt && (
                            <div style={{ fontSize: '0.7rem', color: 'var(--outline)', marginTop: 4, fontFamily: 'var(--font-mono)' }}>
                              {isExpired ? 'Ended' : 'Expires'}: {new Date(req.expiresAt).toLocaleString()}
                            </div>
                          )}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          {req.status === 'PENDING' && (
                            <div style={{ display: 'inline-flex', flexWrap: 'wrap', gap: '0.35rem', justifyContent: 'flex-end', alignItems: 'center' }}>
                              <button
                                type="button"
                                className="vault-scope-btn"
                                title={reviewUrl}
                                onClick={() => {
                                  navigator.clipboard.writeText(reviewUrl);
                                  addToast('JIT Review URL copied');
                                }}
                              >
                                <IconCopy size={12} />
                                <span>Copy Review URL</span>
                              </button>
                              {isOrgAdmin && (
                                <>
                                  {req.requesterUser.id === user?.id && !allowSelfJitApproval ? (
                                    <span style={{ fontSize: '0.72rem', color: 'var(--outline)' }} title="ALLOW_SELF_JIT_APPROVAL is off: nobody approves their own request">
                                      Another administrator approves
                                    </span>
                                  ) : (
                                    <button type="button" className="btn btn-primary" style={{ padding: '0.25rem 0.65rem', fontSize: '0.74rem' }} onClick={() => handleReviewJit(req.id, 'APPROVED')}>
                                      Approve
                                    </button>
                                  )}
                                  <button type="button" className="vault-scope-btn danger" onClick={() => handleReviewJit(req.id, 'DENIED')}>
                                    Deny
                                  </button>
                                </>
                              )}
                            </div>
                          )}
                          {req.status === 'APPROVED' && (
                            <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.3rem' }}>
                              <div style={{ display: 'inline-flex', gap: '0.35rem', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                                <Link
                                  href={vaultPath}
                                  className="btn btn-primary"
                                  style={{ padding: '0.25rem 0.68rem', fontSize: '0.74rem', textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}
                                >
                                  <IconLink size={12} />
                                  <span>{isExpired ? 'Open Project Vault' : 'Open JIT Vault →'}</span>
                                </Link>
                                <button
                                  type="button"
                                  className="vault-scope-btn"
                                  title={vaultUrl}
                                  onClick={() => {
                                    navigator.clipboard.writeText(vaultUrl);
                                    addToast('JIT Vault Access URL copied');
                                  }}
                                >
                                  <IconCopy size={12} />
                                  <span>Copy Access URL</span>
                                </button>
                              </div>
                              <div
                                style={{
                                  fontFamily: 'var(--font-mono)',
                                  fontSize: '0.67rem',
                                  color: 'var(--outline)',
                                  maxWidth: 310,
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  whiteSpace: 'nowrap',
                                }}
                                title={vaultUrl}
                              >
                                {vaultPath}
                              </div>
                            </div>
                          )}
                          {req.status === 'DENIED' && (
                            <span style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>Request denied</span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {activeTab === 'passports' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          {canManagePassports ? (
            <div className="card">
              <h3 style={{ fontSize: '1rem', marginBottom: 'var(--space-md)' }}>Create Machine Identity Passport</h3>
              <form onSubmit={handleCreatePassport} style={{ display: 'flex', gap: 'var(--space-sm)', flexWrap: 'wrap', alignItems: 'flex-end' }}>
                <div style={{ flex: '1 1 200px' }}>
                  <label htmlFor="passport-service-name" className="form-label">Service Name *</label>
                  <input id="passport-service-name" className="form-input" placeholder="k8s-prod-worker" value={passportName} onChange={e => setPassportName(e.target.value)} required />
                </div>
                <div style={{ flex: '1 1 200px' }}>
                  <label htmlFor="passport-project" className="form-label">Project *</label>
                  <SmoothSelect id="passport-project"
                    ariaLabel="Passport Project"
                    value={passportProjectId}
                    onChange={setPassportProjectId}
                    options={projects.map(p => ({ value: p.id, label: p.name }))}
                  />
                </div>
                <div style={{ flex: '1.5 1 260px' }}>
                  <div className="form-label">Scopes *</div>
                  <SmoothMultiSelect
                    ariaLabel="Passport Scopes"
                    values={passportScopes}
                    onChange={setPassportScopes}
                    options={passportScopeOptions}
                    placeholder="Select environment scopes…"
                    searchPlaceholder="Search or type custom env:action (e.g. uat:read)…"
                    quickActions={passportScopeQuickActions}
                    customOptionValidator={parseCustomScope}
                  />
                </div>
                <div style={{ flex: '1.4 1 250px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                    <label htmlFor="passport-allowed-ips" className="form-label" style={{ margin: 0 }}>
                      {requirePassportIpAllowlist
                        ? `Allowed IPs / Subnets * (Required · JWT ≤ ${maxPassportTokenTtl})`
                        : `Allowed IPs / Subnets (Optional · JWT ≤ ${maxPassportTokenTtl})`}
                    </label>
                    {currentClientIp && (
                      <button
                        type="button"
                        className="calendar-preset-btn"
                        onClick={() => {
                          const cur = passportAllowedIps.split(/[\n,;]+/).map(s => s.trim()).filter(Boolean);
                          if (!cur.includes(currentClientIp)) {
                            setPassportAllowedIps([...cur, currentClientIp].join(', '));
                          }
                        }}
                      >
                        + My IP ({currentClientIp})
                      </button>
                    )}
                  </div>
                  <input id="passport-allowed-ips"
                    className="form-input"
                    style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}
                    placeholder={requirePassportIpAllowlist ? '192.168.1.0/24, 10.0.0.5' : '192.168.1.0/24, 10.0.0.5 (blank = any allowed IP)'}
                    value={passportAllowedIps}
                    onChange={e => setPassportAllowedIps(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary">Generate Passport</button>
              </form>
            </div>
          ) : (
            <div className="card" style={{ borderColor: 'var(--border-strong)' }}>
              <p style={{ margin: 0, fontSize: '0.84rem', color: 'var(--on-surface-variant)' }}>
                🔒 Creating, editing, or revoking Machine Passports requires the <code>manage_identities</code> permission.
              </p>
            </div>
          )}

          <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
            {accessViewMode === 'card' ? (
              <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
                {passports.map(p => (
                  <div key={p.id} className="surface-item" style={{ padding: '0.9rem', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                      <span style={{ fontWeight: 700, color: '#fff' }}>🤖 {p.name}</span>
                      <span className={`status-led ${p.isActive ? 'active' : 'revoked'}`}>{p.isActive ? 'Active' : 'Revoked'}</span>
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.28rem' }}>
                      {p.scopes.map(scope => (
                        <span key={scope} className="badge badge-primary" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.68rem' }}>{scope}</span>
                      ))}
                    </div>
                    <PassportProject passport={p} />
                    <div style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>
                      {p.allowedIps?.length ? `🔒 ${p.allowedIps.join(', ')}` : '🌐 Any allowed IP'}
                    </div>
                    {p.isActive && canManagePassports && (
                      <div style={{ display: 'flex', gap: '0.35rem', marginTop: 'auto', paddingTop: 4 }}>
                        <button
                          type="button"
                          className="vault-scope-btn"
                          style={{ flex: 1 }}
                          onClick={() => openPassportEditor(p)}
                        >
                          <IconPencil size={12} />
                          <span>Edit</span>
                        </button>
                        <button type="button" className="vault-scope-btn danger" onClick={() => handleRevokePassport(p.id)}>
                          Revoke
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ) : (
            <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Identity</th>
                  <th>Project</th>
                  <th>Scopes</th>
                  <th>Allowed IPs / Subnets</th>
                  <th>Status</th>
                  <th style={{ textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {passports.map(p => (
                  <tr key={p.id}>
                    <td style={{ fontWeight: 600 }}>{p.name}</td>
                    <td><PassportProject passport={p} /></td>
                    <td>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.32rem' }}>
                        {p.scopes.map(scope => (
                          <span key={scope} className="badge badge-primary" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem' }}>
                            {scope}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      {p.allowedIps && p.allowedIps.length > 0 ? (
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem' }}>
                          {p.allowedIps.map(ip => (
                            <span key={ip} className="badge badge-warning" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem' }}>
                              🔒 {ip}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span style={{ fontSize: '0.74rem', color: 'var(--outline)' }}>🌐 Any allowed IP</span>
                      )}
                    </td>
                    <td>
                      <span className={`status-led ${p.isActive ? 'active' : 'revoked'}`}>
                        {p.isActive ? 'Active' : 'Revoked'}
                      </span>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div style={{ display: 'inline-flex', gap: '0.35rem', alignItems: 'center' }}>
                        {p.isActive && canManagePassports && (
                          <button
                            type="button"
                            className="vault-scope-btn"
                            onClick={() => openPassportEditor(p)}
                          >
                            <IconPencil size={12} />
                            <span>Edit</span>
                          </button>
                        )}
                        {p.isActive && canManagePassports && (
                          <button type="button" className="vault-scope-btn danger" onClick={() => handleRevokePassport(p.id)}>
                            Revoke
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'sessions' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
          <div className="card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 'var(--space-md)', flexWrap: 'wrap' }}>
            <div style={{ flex: '1 1 340px' }}>
              <h3 style={{ margin: 0, fontSize: '1rem' }}>
                🖥️ Live Logged-In Sessions — {activeOrganization?.name}
              </h3>
              <p style={{ margin: '0.25rem 0 0', fontSize: '0.8rem', color: 'var(--outline)' }}>
                {sessionScope === 'organization'
                  ? canKickAnySession
                    ? 'Inspect active operators, source IP addresses, devices, and auth methods. Kickout obeys RBAC hierarchy: ADMIN can terminate USER/AUDITOR/ADMIN sessions; only OWNER can kick OWNER sessions.'
                    : 'Read-only auditor visibility of logged-in member sessions and source IPs. Session kickout requires ADMIN or OWNER role.'
                  : 'Least-privilege view: Only your own active sessions are displayed. Administrators (ADMIN / OWNER) can inspect all members and terminate sessions.'}
              </p>
            </div>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
              <input
                className="form-input"
                style={{ width: 250, fontSize: '0.8rem' }}
                placeholder="Search email, IP, role, browser…"
                value={sessionSearch}
                onChange={e => setSessionSearch(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-ghost"
                disabled={loadingSessions}
                onClick={() => void loadAll()}
                style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}
              >
                <IconRefresh size={14} />
                <span>{loadingSessions ? 'Refreshing…' : 'Refresh'}</span>
              </button>
            </div>
          </div>

          <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
            {filteredSessions.length === 0 ? (
              <div className="empty-state" style={{ padding: 'var(--space-xl)', textAlign: 'center' }}>
                <p style={{ margin: 0, color: 'var(--outline)', fontSize: '0.84rem' }}>
                  {loadingSessions ? 'Loading active sessions…' : 'No matching active sessions found.'}
                </p>
              </div>
            ) : accessViewMode === 'card' ? (
              <div className="entity-cards-grid" style={{ padding: 'var(--space-lg)' }}>
                {filteredSessions.map(s => (
                  <div
                    key={s.id}
                    className="surface-item"
                    style={{
                      padding: '0.95rem',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.55rem',
                      borderColor: s.isCurrent ? 'rgba(45, 212, 191, 0.45)' : undefined,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', minWidth: 0 }}>
                        <UserAvatar
                          name={s.displayName}
                          email={s.email}
                          avatarIcon={s.avatarIcon}
                          avatarUrl={s.avatarUrl}
                          size={30}
                        />
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontWeight: 600, fontSize: '0.85rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {s.displayName || s.email}
                          </div>
                          {s.displayName && (
                            <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--outline)' }}>{s.email}</div>
                          )}
                        </div>
                      </div>
                      <span
                        className={`badge ${s.orgRole === 'OWNER' ? 'badge-warning' : s.orgRole === 'ADMIN' ? 'badge-primary' : ''}`}
                        style={s.customRoleColor ? { borderColor: `${s.customRoleColor}66`, color: s.customRoleColor } : undefined}
                      >
                        {s.customRoleName ? `🎭 ${s.customRoleName}` : s.orgRole}
                      </span>
                    </div>

                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', alignItems: 'center' }}>
                      <span className="badge badge-primary" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.71rem' }}>
                        🌐 {s.ipAddress}
                      </span>
                      <span className="badge" style={{ fontSize: '0.68rem' }} title={s.authMethod}>
                        {describeAuthMethod(s.authMethod)}
                      </span>
                      {s.isCurrent && (
                        <span className="badge badge-success" style={{ fontSize: '0.68rem' }}>
                          ✓ This Browser
                        </span>
                      )}
                    </div>

                    <div style={{ fontSize: '0.74rem', color: 'var(--on-surface-variant)' }} title={s.userAgent}>
                      💻 {summarizeUserAgent(s.userAgent)}
                      {s.activeTenantName ? ` · 🏢 ${s.activeTenantName}` : ''}
                    </div>

                    <div style={{ fontSize: '0.7rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)' }}>
                      Signed in: {new Date(s.createdAt).toLocaleString()} · Active: {new Date(s.lastActiveAt).toLocaleString()}
                    </div>

                    {canKickAnySession && (
                      <div style={{ display: 'flex', gap: '0.4rem', marginTop: 'auto', paddingTop: 4 }}>
                        <button
                          type="button"
                          className="vault-scope-btn danger"
                          style={{ flex: 1, opacity: s.canKick ? 1 : 0.45 }}
                          disabled={!s.canKick || kickingSessionId === s.id}
                          title={s.kickBlockedReason || `Kick session ${s.id}`}
                          onClick={() => requestKickSingleSession(s)}
                        >
                          {kickingSessionId === s.id ? 'Kicking…' : s.isCurrent ? 'Current Session' : !s.canKick ? '🔒 Protected Role' : '👢 Kick Out'}
                        </button>
                        {!s.isCurrent && s.canKick && (
                          <button
                            type="button"
                            className="vault-scope-btn"
                            disabled={kickingSessionId === `user:${s.userId}`}
                            title={`Kick all active sessions for ${s.email}`}
                            onClick={() => requestKickAllUserSessions(s)}
                          >
                            🧹 Kick All
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Operator &amp; Role</th>
                      <th>IP Address</th>
                      <th>Device / Client</th>
                      <th>Auth Method</th>
                      <th>Last Active / Signed In</th>
                      <th style={{ textAlign: 'right' }}>Session Control</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredSessions.map(s => (
                      <tr key={s.id} style={s.isCurrent ? { background: 'rgba(45, 212, 191, 0.05)' } : undefined}>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem' }}>
                            <UserAvatar
                              name={s.displayName}
                              email={s.email}
                              avatarIcon={s.avatarIcon}
                              avatarUrl={s.avatarUrl}
                              size={28}
                            />
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                                <span style={{ fontWeight: 600, fontSize: '0.84rem' }}>{s.displayName || s.email}</span>
                                <span
                                  className={`badge ${s.orgRole === 'OWNER' ? 'badge-warning' : s.orgRole === 'ADMIN' ? 'badge-primary' : ''}`}
                                  style={{
                                    fontSize: '0.66rem',
                                    ...(s.customRoleColor ? { borderColor: `${s.customRoleColor}66`, color: s.customRoleColor } : {}),
                                  }}
                                >
                                  {s.customRoleName ? `🎭 ${s.customRoleName}` : s.orgRole}
                                </span>
                                {s.isCurrent && (
                                  <span className="badge badge-success" style={{ fontSize: '0.65rem' }}>
                                    Current Session
                                  </span>
                                )}
                              </div>
                              <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--outline)' }}>
                                {s.email}
                                {s.activeTenantName ? ` · 🏢 ${s.activeTenantName}` : ''}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td>
                          <span className="badge badge-primary" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>
                            🌐 {s.ipAddress}
                          </span>
                        </td>
                        <td>
                          <div style={{ fontSize: '0.8rem', fontWeight: 500 }}>{summarizeUserAgent(s.userAgent)}</div>
                          <div
                            style={{
                              fontSize: '0.69rem',
                              color: 'var(--outline)',
                              fontFamily: 'var(--font-mono)',
                              maxWidth: 230,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                            title={s.userAgent}
                          >
                            {s.userAgent}
                          </div>
                        </td>
                        <td>
                          <span className="badge" style={{ fontSize: '0.7rem' }} title={s.authMethod}>
                            {describeAuthMethod(s.authMethod)}
                          </span>
                          {s.totpEnabled && (
                            <div style={{ fontSize: '0.68rem', color: 'var(--primary)', marginTop: 2 }}>📱 TOTP 2FA</div>
                          )}
                        </td>
                        <td style={{ fontSize: '0.74rem', fontFamily: 'var(--font-mono)', color: 'var(--on-surface-variant)' }}>
                          <div>Active: {new Date(s.lastActiveAt).toLocaleString()}</div>
                          <div style={{ fontSize: '0.69rem', color: 'var(--outline)' }}>
                            In: {new Date(s.createdAt).toLocaleString()}
                          </div>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          {canKickAnySession ? (
                            <div style={{ display: 'inline-flex', gap: '0.35rem', alignItems: 'center' }}>
                              <button
                                type="button"
                                className="vault-scope-btn danger"
                                style={{ opacity: s.canKick ? 1 : 0.45 }}
                                disabled={!s.canKick || kickingSessionId === s.id}
                                title={s.kickBlockedReason || `Kick session (${s.ipAddress})`}
                                onClick={() => requestKickSingleSession(s)}
                              >
                                {kickingSessionId === s.id
                                  ? 'Kicking…'
                                  : s.isCurrent
                                    ? 'This Device'
                                    : !s.canKick
                                      ? '🔒 Higher Role'
                                      : '👢 Kick Out'}
                              </button>
                              {!s.isCurrent && s.canKick && (
                                <button
                                  type="button"
                                  className="vault-scope-btn"
                                  disabled={kickingSessionId === `user:${s.userId}`}
                                  title={`Kick all sessions for ${s.email}`}
                                  onClick={() => requestKickAllUserSessions(s)}
                                >
                                  🧹 Kick All
                                </button>
                              )}
                            </div>
                          ) : (
                            <span style={{ fontSize: '0.72rem', color: 'var(--outline)' }}>Read-only</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'federation' && <FederationWorkspacePanel />}

      {editingPassportIps && (
        <ModalOverlay onClose={() => setEditingPassportIps(null)}>
          <Modal style={{ maxWidth: 480 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 6 }}>
              <h3 style={{ margin: 0 }}>🌐 Passport Project &amp; IP Binding</h3>
              <CloseButton onClick={() => setEditingPassportIps(null)} />
            </div>
            <p style={{ fontSize: '0.8rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Restrict <strong>{editingPassportIps.name}</strong> to specific IP addresses or CIDR ranges (e.g. <code>192.168.1.0/24, 10.20.30.40</code>). Leave empty to allow any globally permitted network IP.
            </p>
            <form onSubmit={handleSavePassportIps} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label htmlFor="edit-passport-project" className="form-label">Project</label>
                <SmoothSelect id="edit-passport-project"
                  ariaLabel="Passport Project"
                  value={editPassportProjectId}
                  onChange={setEditPassportProjectId}
                  options={projects.map(p => ({ value: p.id, label: p.name }))}
                />
              </div>
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                  <label htmlFor="edit-passport-allowed-ips-cidr-subnets" className="form-label" style={{ margin: 0 }}>Allowed IPs / CIDR Subnets</label>
                  {currentClientIp && (
                    <button
                      type="button"
                      className="calendar-preset-btn"
                      onClick={() => {
                        const cur = editPassportIpDraft.split(/[\n,;]+/).map(s => s.trim()).filter(Boolean);
                        if (!cur.includes(currentClientIp)) {
                          setEditPassportIpDraft([...cur, currentClientIp].join(', '));
                        }
                      }}
                    >
                      + My IP ({currentClientIp})
                    </button>
                  )}
                </div>
                <textarea id="edit-passport-allowed-ips-cidr-subnets"
                  className="form-input"
                  rows={3}
                  style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem', resize: 'vertical' }}
                  placeholder="192.168.1.0/24, 10.0.0.5"
                  value={editPassportIpDraft}
                  onChange={e => setEditPassportIpDraft(e.target.value)}
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-sm)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setEditingPassportIps(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={savingPassportIps}>
                  {savingPassportIps ? 'Saving…' : 'Save Binding'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {createdPassport && (
        // Not closed by a click beside it: the token cannot be shown again
        <ModalOverlay>
          <Modal style={{ maxWidth: 540 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 6 }}>
              <h3 style={{ margin: 0 }}>🔑 Passport Token (Shown Once)</h3>
              <CloseButton onClick={() => setCreatedPassport(null)} />
            </div>
            <p style={{ fontSize: '0.8rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Store this in your workload secret manager and pass it via <code>X-Passport-Token</code> or exchange it via <code>POST /api/v1/auth/passport-login</code>.
            </p>
            {createdPassport.allowedIps && createdPassport.allowedIps.length > 0 && (
              <div style={{ fontSize: '0.76rem', color: 'var(--on-surface-variant)', marginBottom: '0.5rem' }}>
                Bound to IPs/Subnets: <code>{createdPassport.allowedIps.join(', ')}</code>
              </div>
            )}
            <pre style={{ padding: '0.75rem', borderRadius: 'var(--radius-md)', background: 'var(--surface-container-low)', fontFamily: 'var(--font-mono)', fontSize: '0.78rem', color: 'var(--primary-fixed)', wordBreak: 'break-all', whiteSpace: 'pre-wrap' }}>
              {createdPassport.token}
            </pre>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-md)' }}>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => copySecret(createdPassport.token, 'Passport')}
              >
                Copy Token
              </button>
              <button type="button" className="btn btn-primary" onClick={() => setCreatedPassport(null)}>
                Done
              </button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {resetTarget && (
        <ModalOverlay onClose={() => setResetTarget(null)}>
          <Modal style={{ maxWidth: 460 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', marginBottom: 6 }}>
              <h3 style={{ margin: 0 }}>🔑 Reset Temporary Password</h3>
              <CloseButton onClick={() => setResetTarget(null)} />
            </div>
            <p style={{ fontSize: '0.8rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              Set a temporary password for <code>{resetTarget.email}</code>. They will be forced to change it on next login.
            </p>
            <form onSubmit={handleResetMemberPassword} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div>
                <label htmlFor="reset-new-temporary-password" className="form-label">New Temporary Password (min {minPasswordLength} chars)</label>
                <PasswordInput id="reset-new-temporary-password"
                  minLength={minPasswordLength}
                  value={resetTempPass}
                  onChange={e => setResetTempPass(e.target.value)}
                  required
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-md)' }}>
                <button type="button" className="btn btn-ghost" onClick={() => setResetTarget(null)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={resettingPass}>
                  {resettingPass ? 'Resetting…' : 'Set Temp Password'}
                </button>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {viewingRole && (
        <ModalOverlay onClose={() => setViewingRole(null)}>
          <Modal style={{ maxWidth: 660, maxHeight: '88vh', overflowY: 'auto' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 'var(--space-md)' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                  <span style={{ width: 12, height: 12, borderRadius: '50%', background: viewingRole.color, display: 'inline-block' }} />
                  <h3 style={{ margin: 0 }}>{viewingRole.name}</h3>
                  <span className="badge" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.68rem' }}>
                    {viewingRole.isSystem ? `BUILT-IN (${viewingRole.id})` : `CUSTOM (${viewingRole.baseRole})`}
                  </span>
                  {viewingRole.isCustomized && (
                    <span className="badge badge-primary" style={{ fontSize: '0.66rem' }}>Customized</span>
                  )}
                </div>
                <p style={{ fontSize: '0.8rem', color: 'var(--on-surface-variant)', margin: '0.35rem 0 0' }}>
                  {viewingRole.description || 'No description provided.'}
                </p>
              </div>
              <CloseButton onClick={() => setViewingRole(null)} />
            </div>

            <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', marginBottom: 'var(--space-md)' }}>
              <div className="surface-item" style={{ flex: '1 1 160px', padding: '0.55rem 0.75rem' }}>
                <div className="form-label" style={{ marginBottom: 2 }}>Role Key</div>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', fontWeight: 600 }}>{viewingRole.id}</div>
              </div>
              <div className="surface-item" style={{ flex: '1 1 160px', padding: '0.55rem 0.75rem' }}>
                <div className="form-label" style={{ marginBottom: 2 }}>Assigned Members</div>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', fontWeight: 600 }}>{viewingRole.memberCount}</div>
              </div>
              <div className="surface-item" style={{ flex: '1 1 160px', padding: '0.55rem 0.75rem' }}>
                <div className="form-label" style={{ marginBottom: 2 }}>Granted Permissions</div>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', fontWeight: 600, color: 'var(--primary)' }}>
                  {viewingRole.permissions.length} / {permissionCatalog.length}
                </div>
              </div>
            </div>

            <div style={{ marginBottom: 'var(--space-md)' }}>
              <div className="form-label" style={{ marginBottom: '0.4rem' }}>
                Visible GUI Pages &amp; Access Tabs for This Role
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                {describePermissionsGuiAccess(viewingRole.permissions, {
                  role: viewingRole.isSystem ? viewingRole.id : viewingRole.baseRole,
                  customRoleId: viewingRole.isSystem ? null : viewingRole.id,
                }).map(page => (
                  <span key={page.href} className="badge badge-primary" style={{ fontSize: '0.7rem' }}>
                    {page.emoji} {page.label}
                    {page.scope ? ` (${page.scope})` : ''}
                  </span>
                ))}
              </div>
            </div>

            <div>
              <div className="form-label" style={{ marginBottom: '0.5rem' }}>
                Effective Permission Matrix
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(260px, 100%), 1fr))', gap: '0.45rem' }}>
                {permissionCatalog.map(perm => {
                  const granted = viewingRole.permissions.includes(perm.key);
                  return (
                    <div
                      key={perm.key}
                      style={{
                        padding: '0.5rem 0.65rem',
                        borderRadius: 8,
                        border: granted ? '1px solid rgba(45, 212, 191, 0.35)' : '1px solid var(--border-subtle)',
                        background: granted ? 'rgba(45, 212, 191, 0.08)' : 'var(--surface-container-low)',
                        opacity: granted ? 1 : 0.45,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                        <span style={{ fontSize: '0.78rem', fontWeight: 600 }}>{perm.label}</span>
                        <span style={{ fontSize: '0.68rem', fontFamily: 'var(--font-mono)', color: granted ? 'var(--primary)' : 'var(--outline)' }}>
                          {granted ? '✓ Granted' : '—'}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.68rem', color: 'var(--outline)', fontFamily: 'var(--font-mono)', marginTop: 2 }}>
                        {perm.key} · {perm.group}
                      </div>
                      <div style={{ fontSize: '0.7rem', color: 'var(--on-surface-variant)', marginTop: 2 }}>
                        {perm.description}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: 'var(--space-md)' }}>
              {canManageRoles && (!viewingRole.isSystem || viewingRole.id !== 'OWNER' || isOwner) && (
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    const target = viewingRole;
                    setViewingRole(null);
                    openEditRoleModal(target);
                  }}
                >
                  Edit Role
                </button>
              )}
              <button type="button" className="btn btn-ghost" onClick={() => setViewingRole(null)}>Close</button>
            </div>
          </Modal>
        </ModalOverlay>
      )}

      {roleModalOpen && (
        <ModalOverlay onClose={() => setRoleModalOpen(false)}>
          <Modal style={{ maxWidth: 660, maxHeight: '88vh', overflowY: 'auto' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 6 }}>
              <h3 style={{ margin: 0 }}>
                {editingRole?.isSystem
                  ? `Edit Built-In Role: ${editingRole.id} (${editingRole.name})`
                  : editingRole
                    ? `Edit Custom Role: ${editingRole.name}`
                    : 'Create Custom Role'}
              </h3>
              <CloseButton onClick={() => setRoleModalOpen(false)} />
            </div>
            <p style={{ fontSize: '0.8rem', color: 'var(--outline)', marginBottom: 'var(--space-md)' }}>
              {editingRole?.isSystem
                ? `Customize display label, description, color, and effective permissions for built-in ${editingRole.id} members in ${activeOrganization?.name}.`
                : 'Define granular permissions across projects, vault credentials, sharing, audit logs, and administration.'}
            </p>
            <form onSubmit={handleSaveCustomRole} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-sm)' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 1fr 90px', gap: '0.5rem' }}>
                <div>
                  <label htmlFor="role-name" className="form-label">Role Name *</label>
                  <input id="role-name" className="form-input" placeholder="e.g. DevOps Lead" value={roleName} onChange={e => setRoleName(e.target.value)} required />
                </div>
                <div>
                  <label htmlFor="role-base-role-tier" className="form-label">Base Role Tier</label>
                  <SmoothSelect id="role-base-role-tier"
                    value={editingRole?.isSystem ? editingRole.id : roleBase}
                    disabled={!!editingRole?.isSystem}
                    onChange={val => setRoleBase(val as 'USER' | 'AUDITOR' | 'ADMIN')}
                    options={[
                      ...(editingRole?.isSystem && editingRole.id === 'OWNER' ? [{ value: 'OWNER', label: 'OWNER' }] : []),
                      { value: 'USER', label: 'USER' },
                      { value: 'AUDITOR', label: 'AUDITOR' },
                      { value: 'ADMIN', label: 'ADMIN' },
                    ]}
                  />
                </div>
                <div>
                  <label htmlFor="role-color" className="form-label">Color</label>
                  <input id="role-color" className="form-input" type="color" value={roleColor} onChange={e => setRoleColor(e.target.value)} style={{ height: 38, padding: 4 }} />
                </div>
              </div>

              <div>
                <label htmlFor="role-description" className="form-label">Description</label>
                <input id="role-description" className="form-input" placeholder="What this role owns and can manage" value={roleDesc} onChange={e => setRoleDesc(e.target.value)} />
              </div>

              {editingRole?.isSystem && editingRole.id === 'OWNER' && (
                <div className="surface-item" style={{ padding: '0.55rem 0.75rem', borderColor: 'rgba(245, 158, 11, 0.35)', fontSize: '0.75rem', color: 'var(--on-surface-variant)' }}>
                  Core organization governance permissions (<code>manage_roles</code>, <code>invite_users</code>, <code>manage_tenant</code>, <code>manage_system_settings</code>) remain enabled on <strong>OWNER</strong> to prevent accidental lockout.
                </div>
              )}

              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                  <div className="form-label" id="role-permissions" style={{ margin: 0 }}>Granular Permissions ({rolePermissions.length} selected)</div>
                  <div style={{ display: 'flex', gap: '0.35rem' }}>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: '0.7rem', padding: '0.15rem 0.5rem' }}
                      onClick={() => setRolePermissions(permissionCatalog.map(p => p.key))}
                    >
                      Select All
                    </button>
                    {!(editingRole?.isSystem && editingRole.id === 'OWNER') && (
                      <button
                        type="button"
                        className="btn btn-ghost"
                        style={{ fontSize: '0.7rem', padding: '0.15rem 0.5rem' }}
                        onClick={() => setRolePermissions(['read_secrets'])}
                      >
                        Minimal
                      </button>
                    )}
                  </div>
                </div>

                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', padding: '0.5rem 0.65rem', borderRadius: 8, background: 'var(--surface-container-low)', border: '1px solid var(--border-subtle)', marginBottom: 8 }}>
                  <span style={{ fontSize: '0.7rem', fontWeight: 600, color: 'var(--outline)', marginRight: 4 }}>Resulting GUI:</span>
                  {describePermissionsGuiAccess(rolePermissions, {
                    role: editingRole?.isSystem ? editingRole.id : roleBase,
                    customRoleId: editingRole?.isSystem ? null : editingRole?.id || 'custom-preview',
                  }).map(page => (
                    <span key={page.href} className="badge badge-primary" style={{ fontSize: '0.66rem' }}>
                      {page.emoji} {page.label}
                    </span>
                  ))}
                </div>

                <div role="group" aria-labelledby="role-permissions" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(260px, 100%), 1fr))', gap: '0.45rem' }}>
                  {permissionCatalog.map(perm => {
                    const lockedOwnerPerm = Boolean(editingRole?.isSystem && editingRole.id === 'OWNER' && OWNER_LOCKED_PERMS.includes(perm.key));
                    const checked = lockedOwnerPerm || rolePermissions.includes(perm.key);
                    return (
                      <label
                        key={perm.key}
                        style={{
                          display: 'flex',
                          gap: '0.5rem',
                          alignItems: 'flex-start',
                          padding: '0.45rem 0.6rem',
                          borderRadius: 8,
                          border: checked ? '1px solid rgba(45, 212, 191, 0.45)' : '1px solid var(--border-subtle)',
                          background: checked ? 'rgba(45, 212, 191, 0.08)' : 'var(--surface-container-low)',
                          cursor: lockedOwnerPerm ? 'not-allowed' : 'pointer',
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={lockedOwnerPerm}
                          onChange={() => toggleRolePermission(perm.key)}
                          style={{ marginTop: 3 }}
                        />
                        <div>
                          <div style={{ fontSize: '0.78rem', fontWeight: 600 }}>
                            {perm.label}{' '}
                            <span style={{ fontSize: '0.65rem', color: 'var(--outline)', fontWeight: 400 }}>({perm.group})</span>
                          </div>
                          <div style={{ fontSize: '0.7rem', color: 'var(--on-surface-variant)' }}>{perm.description}</div>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', marginTop: 'var(--space-md)', flexWrap: 'wrap' }}>
                <div>
                  {editingRole?.isSystem && editingRole.isCustomized && (
                    <button
                      type="button"
                      className="vault-scope-btn"
                      onClick={() => void handleResetBuiltinRole(editingRole)}
                      disabled={resettingBuiltin}
                    >
                      <IconRefresh size={13} />
                      <span>{resettingBuiltin ? 'Resetting…' : 'Reset to System Default'}</span>
                    </button>
                  )}
                </div>
                <div style={{ display: 'flex', gap: '0.5rem' }}>
                  <button type="button" className="btn btn-ghost" onClick={() => setRoleModalOpen(false)}>Cancel</button>
                  <button type="submit" className="btn btn-primary" disabled={savingRole || rolePermissions.length === 0}>
                    {savingRole ? 'Saving…' : editingRole ? 'Save Role Changes' : 'Create Custom Role'}
                  </button>
                </div>
              </div>
            </form>
          </Modal>
        </ModalOverlay>
      )}

      {permTarget && (() => {
        const catalog = permissionCatalog.length > 0 ? permissionCatalog : CLIENT_PERMISSION_CATALOG;
        const basePerms = permTarget.basePermissions || permTarget.permissions || [];
        const isTargetOwner = permTarget.role === 'OWNER' && !permTarget.customRoleId;
        const isTargetSelf = permTarget.userId === user?.id;
        const canEditTargetPerms = isOrgAdmin && !isTargetSelf && !isTargetOwner;
        const previewEffective = isTargetOwner
          ? [...basePerms]
          : computeEffectivePermissionsClient(basePerms, draftGranted, draftRevoked);
        const previewGui = describePermissionsGuiAccess(previewEffective, {
          role: permTarget.role,
          customRoleId: permTarget.customRoleId,
        });
        const q = permSearch.trim().toLowerCase();
        const filteredCatalog = q
          ? catalog.filter(p => `${p.label} ${p.key} ${p.group} ${p.description}`.toLowerCase().includes(q))
          : catalog;

        return (
          <ModalOverlay onClose={() => setPermTarget(null)}>
            <Modal style={{ maxWidth: 780, maxHeight: '90vh', overflowY: 'auto' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.75rem', marginBottom: 8 }}>
                <div>
                  <h3 style={{ margin: 0 }}>🛡️ User Micro-Level Permissions &amp; GUI Access</h3>
                  <p style={{ fontSize: '0.8rem', color: 'var(--outline)', margin: '0.25rem 0 0' }}>
                    <code>{permTarget.email}</code> · Base Role:{' '}
                    <strong>{permTarget.customRoleName || permTarget.role}</strong> · Effective:{' '}
                    <strong style={{ color: 'var(--primary)' }}>{previewEffective.length}/{catalog.length}</strong>
                  </p>
                </div>
                <CloseButton onClick={() => setPermTarget(null)} />
              </div>

              {isTargetOwner && (
                <div className="surface-item" style={{ padding: '0.55rem 0.75rem', marginBottom: '0.75rem', borderColor: 'rgba(245, 158, 11, 0.4)', fontSize: '0.76rem' }}>
                  Unrestricted <strong>OWNER</strong> retains full organization control. To scope this user&apos;s permissions, assign a non-OWNER or Custom Role first.
                </div>
              )}
              {isTargetSelf && !isTargetOwner && (
                <div className="surface-item" style={{ padding: '0.55rem 0.75rem', marginBottom: '0.75rem', borderColor: 'rgba(245, 158, 11, 0.4)', fontSize: '0.76rem' }}>
                  Read-only preview: for zero-trust safety you cannot modify your own per-user permission overrides.
                </div>
              )}

              {/* Live GUI Access Preview */}
              <div className="surface-item" style={{ padding: '0.75rem', marginBottom: '0.85rem', borderColor: 'rgba(45, 212, 191, 0.35)' }}>
                <div className="form-label" style={{ marginBottom: '0.45rem' }}>
                  Resulting Sidebar Pages &amp; Tabs Visible to This User ({previewGui.length})
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                  {previewGui.map(page => (
                    <span key={page.href} className="badge badge-primary" style={{ fontSize: '0.7rem' }}>
                      {page.emoji} {page.label}
                      {page.scope ? ` · tabs: ${page.scope}` : ''}
                    </span>
                  ))}
                </div>
                {permTarget.role === 'USER' && !permTarget.customRoleId && (
                  <p style={{ fontSize: '0.74rem', color: 'var(--outline)', margin: '0.5rem 0 0' }}>
                    A role in a project adds the Vault Explorer for it. EDITOR and ADMIN also add the Recycle Bin and Runtime CLI.
                  </p>
                )}
              </div>

              <form onSubmit={handleSaveMemberPermissions}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', marginBottom: '0.65rem', flexWrap: 'wrap' }}>
                  <input
                    className="form-input"
                    style={{ flex: '1 1 220px' }}
                    placeholder="Filter permissions by name, key, or group…"
                    value={permSearch}
                    onChange={e => setPermSearch(e.target.value)}
                  />
                  {canEditTargetPerms && (draftGranted.length > 0 || draftRevoked.length > 0) && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => {
                        setDraftGranted([]);
                        setDraftRevoked([]);
                      }}
                    >
                      ↩️ Reset All to Role Defaults
                    </button>
                  )}
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', marginBottom: 'var(--space-md)' }}>
                  {filteredCatalog.map(perm => {
                    const inBase = basePerms.includes(perm.key);
                    const isGranted = draftGranted.includes(perm.key);
                    const isRevoked = draftRevoked.includes(perm.key);
                    const mode: 'default' | 'grant' | 'revoke' = isGranted ? 'grant' : isRevoked ? 'revoke' : 'default';
                    const isEffective = !isRevoked && (inBase || isGranted);
                    const actorHolds = isOwner || hasPermission(perm.key);
                    const comesWithProjects =
                      !inBase && permTarget.role === 'USER' && !permTarget.customRoleId && PROJECT_ROLE_PERMISSIONS.includes(perm.key);

                    return (
                      <div
                        key={perm.key}
                        className="surface-item"
                        style={{
                          padding: '0.55rem 0.75rem',
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: '0.75rem',
                          flexWrap: 'wrap',
                          borderColor: isGranted
                            ? 'rgba(16, 185, 129, 0.45)'
                            : isRevoked
                              ? 'rgba(244, 63, 94, 0.45)'
                              : isEffective
                                ? 'rgba(45, 212, 191, 0.25)'
                                : undefined,
                        }}
                      >
                        <div style={{ flex: '1 1 280px', minWidth: 0 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                            <strong style={{ fontSize: '0.8rem' }}>{perm.label}</strong>
                            <span className="badge" style={{ fontSize: '0.62rem' }}>{perm.group}</span>
                            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.66rem', color: 'var(--outline)' }}>
                              {perm.key}
                            </span>
                            {isGranted && <span className="badge badge-success" style={{ fontSize: '0.62rem' }}>+ User Grant</span>}
                            {isRevoked && <span className="badge badge-error" style={{ fontSize: '0.62rem' }}>- User Revoked</span>}
                          </div>
                          <div style={{ fontSize: '0.72rem', color: 'var(--on-surface-variant)', marginTop: 2 }}>
                            {perm.description} ·{' '}
                            <span style={{ color: 'var(--outline)' }}>
                              Role default: {inBase ? 'Allowed' : comesWithProjects ? 'Only through a project role' : 'Denied'}
                            </span>
                          </div>
                        </div>

                        {canEditTargetPerms ? (
                          <div style={{ display: 'inline-flex', gap: 4, flexShrink: 0 }}>
                            <button
                              type="button"
                              className={`vault-scope-btn ${mode === 'default' ? 'accent' : ''}`}
                              disabled={!actorHolds && inBase}
                              onClick={() => setMemberPermState(perm.key, 'default')}
                              title="Use inherited Role permission"
                            >
                              Role Default
                            </button>
                            {!inBase && (
                              <button
                                type="button"
                                className={`vault-scope-btn ${mode === 'grant' ? 'accent' : ''}`}
                                disabled={!actorHolds}
                                title={actorHolds ? 'Grant explicitly to this user' : 'You do not hold this permission'}
                                onClick={() => setMemberPermState(perm.key, 'grant')}
                              >
                                + Grant
                              </button>
                            )}
                            {(inBase || comesWithProjects) && (
                              <button
                                type="button"
                                className={`vault-scope-btn ${mode === 'revoke' ? 'danger' : ''}`}
                                onClick={() => setMemberPermState(perm.key, 'revoke')}
                                title={inBase ? 'Explicitly revoke from this user' : 'Take it away in every project, whatever role the user has there'}
                              >
                                - Revoke
                              </button>
                            )}
                          </div>
                        ) : (
                          <span className={`badge ${isEffective ? 'badge-success' : ''}`} style={{ fontSize: '0.68rem' }}>
                            {isEffective ? '✓ Active' : '— Denied'}
                          </span>
                        )}
                      </div>
                    );
                  })}
                </div>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                  <button type="button" className="btn btn-ghost" onClick={() => setPermTarget(null)}>
                    Close
                  </button>
                  {canEditTargetPerms && (
                    <button type="submit" className="btn btn-primary" disabled={savingPerms}>
                      {savingPerms ? 'Saving Permissions…' : 'Save User Permissions'}
                    </button>
                  )}
                </div>
              </form>
            </Modal>
          </ModalOverlay>
        );
      })()}

      <SessionKickModal
        target={kickConfirmTarget}
        busy={Boolean(kickingSessionId)}
        onCancel={() => setKickConfirmTarget(null)}
        onConfirm={() => void executeKickConfirm()}
      />

      <ConfirmActionModal
        open={Boolean(accessConfirm)}
        tone={accessConfirm?.kind === 'reset-role' || accessConfirm?.kind === 'revoke-member-shares' ? 'warning' : 'danger'}
        icon={
          accessConfirm?.kind === 'reset-role'
            ? '↩️'
            : accessConfirm?.kind === 'revoke-passport'
              ? '🤖'
              : accessConfirm?.kind === 'revoke-member-shares'
                ? '🔗'
              : accessConfirm?.kind === 'remove-member' || accessConfirm?.kind === 'remove-project-member'
                ? '👤'
                : '🗑️'
        }
        title={
          accessConfirm?.kind === 'reset-role'
            ? 'Reset Built-In Role to Defaults'
            : accessConfirm?.kind === 'delete-role'
              ? 'Delete Custom Role'
              : accessConfirm?.kind === 'remove-member'
                ? 'Remove Organization Member'
                : accessConfirm?.kind === 'remove-project-member'
                  ? 'Remove Project Access Binding'
                  : accessConfirm?.kind === 'revoke-member-shares'
                    ? 'Revoke All Active Member Shares'
                    : 'Revoke Machine Passport'
        }
        subtitle={
          accessConfirm?.kind === 'revoke-passport'
            ? 'Immediate service-account credential denial'
            : `Zero-trust RBAC action in ${activeOrganization?.name || 'organization'}`
        }
        itemTitle={
          accessConfirm?.kind === 'reset-role'
            ? accessConfirm.role.id
            : accessConfirm?.kind === 'delete-role'
              ? accessConfirm.role.name
              : accessConfirm?.kind === 'remove-member' ||
                  accessConfirm?.kind === 'remove-project-member' ||
                  accessConfirm?.kind === 'revoke-member-shares'
                ? accessConfirm.email
                : accessConfirm?.kind === 'revoke-passport'
                  ? accessConfirm.identityId
                  : undefined
        }
        badge={
          accessConfirm?.kind === 'reset-role'
            ? 'SYSTEM DEFAULT'
            : accessConfirm?.kind === 'delete-role'
              ? 'CUSTOM ROLE'
              : accessConfirm?.kind === 'revoke-passport'
                ? 'SERVICE IDENTITY'
                : accessConfirm?.kind === 'remove-project-member'
                  ? activeProject?.name
                  : activeOrganization?.name
        }
        message={
          accessConfirm?.kind === 'reset-role' ? (
            <>
              Resets built-in role <strong>{accessConfirm.role.id}</strong> back to platform default permissions and description for <strong>{activeOrganization?.name}</strong>.
            </>
          ) : accessConfirm?.kind === 'delete-role' ? (
            <>
              Deletes custom role <strong>{accessConfirm.role.name}</strong>. All organization members currently assigned this role will automatically fall back to <code>USER</code>.
            </>
          ) : accessConfirm?.kind === 'remove-member' ? (
            <>
              Moves <strong>{accessConfirm.email}</strong> to <strong>Recycle Bin</strong>, revokes active sessions, and immediately revokes all active Credential, Folder, and Scope micro-shares held in <strong>{activeOrganization?.name}</strong>.
            </>
          ) : accessConfirm?.kind === 'remove-project-member' ? (
            <>
              Removes <strong>{accessConfirm.email}</strong>&apos;s direct project role assignment in <strong>{activeProject?.name}</strong> (organization membership remains unchanged).
            </>
          ) : accessConfirm?.kind === 'revoke-member-shares' ? (
            <>
              Immediately revokes all active Credential, Folder, and Scope micro-shares held by <strong>{accessConfirm.email}</strong> inside <strong>{activeOrganization?.name}</strong>.
            </>
          ) : accessConfirm?.kind === 'revoke-passport' ? (
            <>
              Revokes Machine Passport <code>{accessConfirm.identityId}</code>. Any CI/CD runner or automated service authenticating with this identity will fail immediately.
            </>
          ) : null
        }
        requireCheckboxLabel={
          accessConfirm?.kind === 'delete-role'
            ? 'I understand assigned members will immediately fall back to USER.'
            : accessConfirm?.kind === 'remove-member'
              ? 'I understand this removes organization access and revokes all active shares for this user.'
              : accessConfirm?.kind === 'revoke-passport'
                ? 'I understand services using this Machine Passport will lose Vault access immediately.'
                : undefined
        }
        confirmLabel={
          accessConfirm?.kind === 'reset-role'
            ? '↩️ Reset to Default'
            : accessConfirm?.kind === 'delete-role'
              ? '🗑️ Delete Custom Role'
              : accessConfirm?.kind === 'remove-member' || accessConfirm?.kind === 'remove-project-member'
                ? '👤 Remove Member'
                : accessConfirm?.kind === 'revoke-member-shares'
                  ? '🔗 Revoke All Shares'
                  : '🔒 Revoke Passport'
        }
        confirmBusyLabel="Applying…"
        busy={accessConfirmBusy}
        onCancel={() => setAccessConfirm(null)}
        onConfirm={executeAccessConfirm}
      />
        </>
      )}
    </RoutePermissionGuard>
  );
}
