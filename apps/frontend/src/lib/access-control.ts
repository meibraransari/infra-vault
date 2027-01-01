'use client';

import type * as api from './api';

export interface AccessContextInput {
  user?: {
    id?: string;
    role?: string;
    orgRole?: string;
    customRoleId?: string | null;
    permissions?: string[];
    isPlatformAdmin?: boolean;
  } | null;
  activeOrganization?: api.OrganizationSummary | null;
  projects?: api.ProjectSummary[];
}

export interface UiAccessMap {
  isPlatformAdmin: boolean;
  isUnrestrictedOwner: boolean;
  effectiveOrgRole: string;
  permissions: Set<string>;
  canAccessDashboard: boolean;
  canAccessWorkspace: boolean;
  canAccessVault: boolean;
  canAccessShares: boolean;
  canAccessGrantedShares: boolean;
  canAccessRecycleBin: boolean;
  canAccessProjects: boolean;
  canManageTenant: boolean;
  canManageProjects: boolean;
  /** Whether the person manages something on "Access & Roles". Everybody else finds only the request for temporary access there. */
  canAccessAccessRoles: boolean;
  accessTabs: {
    org: boolean;
    roles: boolean;
    project: boolean;
    jit: boolean;
    passports: boolean;
    sessions: boolean;
    federation: boolean;
  };
  canAccessAudit: boolean;
  /** Browse the entries. With `verify_audit` alone the page only checks the chain and exports. */
  canReadAudit: boolean;
  canVerifyAudit: boolean;
  canAccessAlerts: boolean;
  canAccessRuntimeCli: boolean;
  canAccessSystemInfo: boolean;
  canAccessSettings: boolean;
  settingsSections: {
    platform: boolean;
    sessions: boolean;
    guardrails: boolean;
    federation: boolean;
  };
}

export const ALL_PERMISSION_KEYS = [
  'access_all_projects',
  'manage_projects',
  'read_secrets',
  'manage_secrets',
  'rotate_secrets',
  'export_secrets',
  'delete_secrets',
  'share_secrets',
  'read_audit',
  'verify_audit',
  'manage_identities',
  'invite_users',
  'manage_roles',
  'manage_webhooks',
  'manage_tenant',
  'manage_system_settings',
] as const;

export const CLIENT_PERMISSION_CATALOG: ReadonlyArray<{
  key: string;
  group: string;
  label: string;
  description: string;
}> = [
  {
    key: 'access_all_projects',
    group: 'Projects',
    label: 'Access All Org Projects',
    description: 'View and access every project inside the organization without explicit per-project membership.',
  },
  {
    key: 'manage_projects',
    group: 'Projects',
    label: 'Manage Projects & Project Members',
    description: 'Create, rename, edit metadata, delete projects, and assign project members.',
  },
  {
    key: 'read_secrets',
    group: 'Vault',
    label: 'Read & Decrypt Credentials',
    description: 'List and decrypt stored credentials inside accessible projects.',
  },
  {
    key: 'manage_secrets',
    group: 'Vault',
    label: 'Create & Edit Credentials',
    description: 'Create new credentials and update values, payloads, or metadata.',
  },
  {
    key: 'rotate_secrets',
    group: 'Vault',
    label: 'Rotate & Rollback Versions',
    description: 'Rotate credential values and roll back to prior SecretVersion snapshots.',
  },
  {
    key: 'export_secrets',
    group: 'Vault',
    label: 'Export Credentials to a File',
    description: 'Take the credentials of accessible projects out of Infra Vault as a file. Also needs Read & Decrypt.',
  },
  {
    key: 'delete_secrets',
    group: 'Vault',
    label: 'Delete Credentials',
    description: 'Soft-delete secrets and environment entries.',
  },
  {
    key: 'share_secrets',
    group: 'Sharing',
    label: 'Manage Credential & Folder Shares',
    description: 'Grant/revoke time-bound micro-shares, folder shares, and burn-after-reading external links.',
  },
  {
    key: 'read_audit',
    group: 'Audit',
    label: 'View Audit Logs',
    description: 'Inspect organization and project HMAC audit trail entries.',
  },
  {
    key: 'verify_audit',
    group: 'Audit',
    label: 'Verify Chain & Export Audit',
    description: 'Run cryptographic HMAC chain verification and export audit logs (CSV/JSON).',
  },
  {
    key: 'manage_identities',
    group: 'Administration',
    label: 'Manage Machine Passports',
    description: 'Provision and revoke CLI / runtime Machine Identity Passports.',
  },
  {
    key: 'invite_users',
    group: 'Administration',
    label: 'Manage Users & Passwords',
    description: 'Add/remove organization members, assign roles & per-user permissions, and reset temporary passwords.',
  },
  {
    key: 'manage_roles',
    group: 'Administration',
    label: 'Role Manager (Custom Roles)',
    description: 'Create, edit permissions, and delete custom roles within the organization.',
  },
  {
    key: 'manage_webhooks',
    group: 'Administration',
    label: 'Manage Security Webhooks',
    description: 'Configure, ping, and delete SIEM / Slack alert webhooks.',
  },
  {
    key: 'manage_tenant',
    group: 'Administration',
    label: 'Manage Organization & Guardrails',
    description: 'Edit organization name, icon/image, and secret guardrails policy.',
  },
  {
    key: 'manage_system_settings',
    group: 'Administration',
    label: 'System Settings Engine',
    description: 'Toggle Swagger UI, configure SMTP delivery, and hot-reload system_setting.',
  },
];

export function computeEffectivePermissionsClient(
  basePermissions: readonly string[],
  grantedPermissions?: readonly string[] | null,
  revokedPermissions?: readonly string[] | null,
): string[] {
  const revoked = new Set(revokedPermissions || []);
  const effective = new Set((basePermissions || []).filter(p => !revoked.has(p)));
  for (const perm of grantedPermissions || []) {
    if (!revoked.has(perm)) effective.add(perm);
  }
  return ALL_PERMISSION_KEYS.filter(k => effective.has(k));
}

export function evaluateUiAccess({ user, activeOrganization, projects = [] }: AccessContextInput): UiAccessMap {
  const isPlatformAdmin = Boolean(user?.isPlatformAdmin);
  const customRoleId = user?.customRoleId ?? activeOrganization?.customRoleId ?? null;
  const rawRole = String(activeOrganization?.role || user?.orgRole || user?.role || 'USER').toUpperCase();
  const isUnrestrictedOwner = rawRole === 'OWNER' && !customRoleId;
  const permList = user?.permissions || activeOrganization?.permissions || [];
  const permissions = new Set<string>(isUnrestrictedOwner ? ALL_PERMISSION_KEYS : permList);

  const has = (perm: string) => isUnrestrictedOwner || permissions.has(perm);
  const hasAny = (perms: string[]) => isUnrestrictedOwner || perms.some(p => permissions.has(p));

  const isPlainUser = !customRoleId && rawRole === 'USER';
  const isPlainAuditor = !customRoleId && rawRole === 'AUDITOR';
  const editsProject = isPlainUser && projects.some(p => p.canEdit);

  const canAccessVault =
    isUnrestrictedOwner ||
    hasAny([
      'read_secrets',
      'manage_secrets',
      'rotate_secrets',
      'export_secrets',
      'delete_secrets',
      'share_secrets',
      'access_all_projects',
      'manage_projects',
    ]) ||
    projects.length > 0;

  const canAccessGrantedShares =
    isUnrestrictedOwner || has('share_secrets') || Boolean(activeOrganization?.canShare) || projects.some(p => p.canShare);

  const canAccessRecycleBin =
    isUnrestrictedOwner ||
    isPlainAuditor ||
    hasAny([
      'delete_secrets',
      'manage_secrets',
      'manage_projects',
      'manage_roles',
      'manage_webhooks',
      'invite_users',
      'manage_tenant',
    ]) ||
    editsProject;

  const canManageProjects = isUnrestrictedOwner || has('manage_projects');
  const canManageTenant = isUnrestrictedOwner || has('manage_tenant');
  const canAccessProjects = canManageProjects || canManageTenant;

  const accessTabs = {
    org: isUnrestrictedOwner || has('invite_users'),
    roles: isUnrestrictedOwner || hasAny(['manage_roles', 'invite_users']),
    project: isUnrestrictedOwner || has('manage_projects'),
    // Asking for temporary access is for every member; the server shows them only their own requests
    jit: true,
    passports: isUnrestrictedOwner || has('manage_identities'),
    sessions: isUnrestrictedOwner || hasAny(['invite_users', 'manage_tenant']),
    federation: isUnrestrictedOwner || hasAny(['manage_identities', 'manage_roles']),
  };
  const canAccessAccessRoles =
    isUnrestrictedOwner ||
    hasAny(['invite_users', 'manage_roles', 'manage_projects', 'manage_identities']);

  const canAccessAudit = isUnrestrictedOwner || hasAny(['read_audit', 'verify_audit']);
  const canReadAudit = isUnrestrictedOwner || has('read_audit');
  const canVerifyAudit = isUnrestrictedOwner || has('verify_audit');
  const canAccessAlerts = isUnrestrictedOwner || has('manage_webhooks');
  const canAccessRuntimeCli =
    isUnrestrictedOwner ||
    hasAny(['manage_identities', 'manage_secrets', 'rotate_secrets', 'export_secrets', 'manage_projects']) ||
    editsProject;
  const canAccessSystemInfo = isPlatformAdmin;

  const settingsSections = {
    platform: isPlatformAdmin,
    sessions: isPlatformAdmin || isUnrestrictedOwner || hasAny(['invite_users', 'manage_tenant']),
    // Belongs to the organization: a platform administrator needs the right there as well
    guardrails: isUnrestrictedOwner || has('manage_tenant'),
    federation: isPlatformAdmin || isUnrestrictedOwner || hasAny(['manage_identities', 'manage_roles']),
  };
  const canAccessSettings =
    isPlatformAdmin ||
    isUnrestrictedOwner ||
    hasAny(['manage_tenant', 'manage_identities', 'manage_roles', 'invite_users']);

  return {
    isPlatformAdmin,
    isUnrestrictedOwner,
    effectiveOrgRole: rawRole,
    permissions,
    canAccessDashboard: true,
    canAccessWorkspace: true,
    canAccessVault,
    canAccessShares: true,
    canAccessGrantedShares,
    canAccessRecycleBin,
    canAccessProjects,
    canManageTenant,
    canManageProjects,
    canAccessAccessRoles,
    accessTabs,
    canAccessAudit,
    canReadAudit,
    canVerifyAudit,
    canAccessAlerts,
    canAccessRuntimeCli,
    canAccessSystemInfo,
    canAccessSettings,
    settingsSections,
  };
}

export function canVisitHref(href: string, access: UiAccessMap): boolean {
  const path = href.split('?')[0];
  switch (path) {
    case '/dashboard':
      return access.canAccessDashboard;
    case '/workspace':
      return access.canAccessWorkspace;
    case '/vault':
      return access.canAccessVault;
    case '/shares':
      return access.canAccessShares;
    case '/projects':
      return access.canAccessProjects;
    case '/access':
      return access.canAccessAccessRoles || access.accessTabs.jit;
    case '/identities':
      return access.canAccessAccessRoles;
    case '/audit':
      return access.canAccessAudit;
    case '/alerts':
      return access.canAccessAlerts;
    case '/runtime-cli':
      return access.canAccessRuntimeCli;
    case '/system-info':
      return access.canAccessSystemInfo;
    case '/recycle-bin':
      return access.canAccessRecycleBin;
    case '/settings':
      return access.canAccessSettings;
    case '/profile':
      return true;
    default:
      return true;
  }
}

export function describePermissionsGuiAccess(
  permissions: readonly string[],
  opts?: { role?: string; customRoleId?: string | null; isPlatformAdmin?: boolean },
): Array<{ href: string; label: string; emoji: string; scope?: string }> {
  const access = evaluateUiAccess({
    user: {
      role: opts?.role === 'OWNER' ? 'owner' : 'admin',
      orgRole: opts?.role || 'USER',
      customRoleId: opts?.customRoleId ?? null,
      permissions: [...permissions],
      isPlatformAdmin: opts?.isPlatformAdmin ?? false,
    },
    activeOrganization: {
      id: 'preview',
      name: 'Preview',
      slug: 'preview',
      role: opts?.role || 'USER',
      customRoleId: opts?.customRoleId ?? null,
      permissions: [...permissions],
      projects: [],
    },
    projects: [],
  });

  const pages: Array<{ href: string; label: string; emoji: string; scope?: string }> = [
    { href: '/dashboard', label: 'Dashboard', emoji: '📊' },
    { href: '/workspace', label: 'Org & Project', emoji: '🧭' },
    { href: '/shares', label: 'Shared With Me', emoji: '🔗' },
    { href: '/profile', label: 'My Profile & Sessions', emoji: '👤' },
  ];
  if (access.canAccessVault) pages.push({ href: '/vault', label: 'Vault Explorer', emoji: '🔐' });
  if (access.canAccessRecycleBin) pages.push({ href: '/recycle-bin', label: 'Recycle Bin', emoji: '🗑️' });
  if (access.canAccessProjects) pages.push({ href: '/projects', label: 'Manage Orgs', emoji: '🏢' });
  if (access.canAccessAccessRoles) {
    const enabledTabs = Object.entries(access.accessTabs)
      .filter(([, on]) => on)
      .map(([k]) => k);
    pages.push({
      href: '/access',
      label: 'Access & Roles',
      emoji: '🛡️',
      scope: enabledTabs.join(', '),
    });
  } else {
    pages.push({ href: '/access?tab=jit', label: 'Temporary Access (request)', emoji: '⏳' });
  }
  if (access.canAccessAudit) pages.push({ href: '/audit', label: 'Audit Logs', emoji: '📜' });
  if (access.canAccessAlerts) pages.push({ href: '/alerts', label: 'Alerts', emoji: '🔔' });
  if (access.canAccessRuntimeCli) pages.push({ href: '/runtime-cli', label: 'Runtime CLI', emoji: '🔑' });
  if (access.canAccessSettings) pages.push({ href: '/settings', label: 'Settings', emoji: '⚙️' });
  return pages;
}
