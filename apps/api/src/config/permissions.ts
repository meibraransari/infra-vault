export const PERMISSION_CATALOG = [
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
    description: 'Add/remove organization members, assign roles, and reset temporary passwords.',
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
] as const;

export type PermissionKey = (typeof PERMISSION_CATALOG)[number]['key'];

export const VALID_PERMISSION_KEYS = new Set<string>(PERMISSION_CATALOG.map(p => p.key));
const CATALOG_ORDER = PERMISSION_CATALOG.map(p => p.key);

export function normalizePermissionList(values?: readonly string[] | null): PermissionKey[] {
  if (!values || values.length === 0) return [];
  const valid = new Set(values.filter(v => VALID_PERMISSION_KEYS.has(v)));
  return CATALOG_ORDER.filter(key => valid.has(key));
}

export function normalizePermissionOverrides(
  granted?: readonly string[] | null,
  revoked?: readonly string[] | null,
): { grantedPermissions: PermissionKey[]; revokedPermissions: PermissionKey[] } {
  const revokedSet = new Set(normalizePermissionList(revoked));
  const grantedSet = new Set(normalizePermissionList(granted).filter(p => !revokedSet.has(p)));
  return {
    grantedPermissions: CATALOG_ORDER.filter(key => grantedSet.has(key)),
    revokedPermissions: CATALOG_ORDER.filter(key => revokedSet.has(key)),
  };
}

export function computeEffectivePermissions(
  basePermissions: readonly string[],
  grantedPermissions?: readonly string[] | null,
  revokedPermissions?: readonly string[] | null,
): PermissionKey[] {
  const revoked = new Set(normalizePermissionList(revokedPermissions));
  const effective = new Set<string>(
    normalizePermissionList(basePermissions).filter(p => !revoked.has(p)),
  );
  for (const perm of normalizePermissionList(grantedPermissions)) {
    if (!revoked.has(perm)) effective.add(perm);
  }
  return CATALOG_ORDER.filter(key => effective.has(key));
}

export const BUILTIN_ROLE_PERMISSIONS: Record<string, PermissionKey[]> = {
  OWNER: PERMISSION_CATALOG.map(p => p.key),
  ADMIN: PERMISSION_CATALOG.map(p => p.key),
  AUDITOR: ['access_all_projects', 'read_audit', 'verify_audit'],
  USER: ['read_secrets'],
};

export const BUILTIN_ROLE_DESCRIPTIONS: Record<string, { label: string; summary: string; color: string }> = {
  OWNER: {
    label: 'Owner',
    summary: 'Unrestricted organization control including deleting the organization and managing Owners.',
    color: '#f59e0b',
  },
  ADMIN: {
    label: 'Admin',
    summary: 'Full organization, project, member, role, webhook, sharing, audit, and system settings administration.',
    color: '#2dd4bf',
  },
  AUDITOR: {
    label: 'Auditor',
    summary: 'Read-only compliance auditor with org-wide audit verification/export access; cannot modify or share secrets.',
    color: '#38bdf8',
  },
  USER: {
    label: 'User (Project-Scoped)',
    summary: 'Accesses only assigned Projects (by Project Role) or time-bound credentials shared directly with them.',
    color: '#94a3b8',
  },
};
