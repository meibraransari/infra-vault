import { Role } from '@prisma/client';
import prisma from '../lib/prisma';
import {
  BUILTIN_ROLE_DESCRIPTIONS,
  BUILTIN_ROLE_PERMISSIONS,
  PermissionKey,
  VALID_PERMISSION_KEYS,
} from '../config/permissions';

export const EDITABLE_BUILTIN_ROLE_KEYS = ['OWNER', 'ADMIN', 'AUDITOR', 'USER'] as const;
export type BuiltinRoleKey = (typeof EDITABLE_BUILTIN_ROLE_KEYS)[number];

export const OWNER_PROTECTED_PERMISSIONS: PermissionKey[] = [
  'manage_roles',
  'invite_users',
  'manage_tenant',
  'manage_system_settings',
];

export function isBuiltinRoleKey(value: string): value is BuiltinRoleKey {
  return (EDITABLE_BUILTIN_ROLE_KEYS as readonly string[]).includes(value);
}

export class BuiltinRolesService {
  async getOverridesMap(tenantId: string) {
    const rows = await prisma.builtinRoleOverride.findMany({
      where: { tenantId },
    });
    return new Map(rows.map(r => [String(r.roleKey), r]));
  }

  async getEffectiveRolePermissions(tenantId: string, roleKey: string): Promise<string[]> {
    const key = roleKey.toUpperCase();
    const override = await prisma.builtinRoleOverride.findUnique({
      where: { tenantId_roleKey: { tenantId, roleKey: key as Role } },
      select: { permissions: true },
    });
    if (override && override.permissions.length > 0) {
      return override.permissions;
    }
    return [...(BUILTIN_ROLE_PERMISSIONS[key] || BUILTIN_ROLE_PERMISSIONS.USER)];
  }

  async getEffectiveBuiltinRoles(tenantId: string, memberCounts?: Map<string, number>) {
    const overrides = await this.getOverridesMap(tenantId);
    return EDITABLE_BUILTIN_ROLE_KEYS.map(key => {
      const defaults = BUILTIN_ROLE_DESCRIPTIONS[key];
      const defaultPerms = BUILTIN_ROLE_PERMISSIONS[key] || [];
      const ov = overrides.get(key);
      return {
        id: key,
        name: ov?.name?.trim() || defaults.label,
        slug: key.toLowerCase(),
        description: ov?.description !== undefined && ov?.description !== null ? ov.description : defaults.summary,
        baseRole: key,
        color: ov?.color || defaults.color,
        permissions: ov && ov.permissions.length > 0 ? ov.permissions : [...defaultPerms],
        isSystem: true,
        isCustomized: Boolean(ov),
        memberCount: memberCounts?.get(key) || 0,
        updatedAt: ov?.updatedAt,
      };
    });
  }

  async upsertOverride(
    tenantId: string,
    roleKey: BuiltinRoleKey,
    input: {
      name?: string;
      description?: string | null;
      color?: string;
      permissions?: string[];
    },
  ) {
    const defaults = BUILTIN_ROLE_DESCRIPTIONS[roleKey];
    const defaultPerms = BUILTIN_ROLE_PERMISSIONS[roleKey] || [];
    const existing = await prisma.builtinRoleOverride.findUnique({
      where: { tenantId_roleKey: { tenantId, roleKey: roleKey as Role } },
    });

    let nextPermissions = input.permissions
      ? Array.from(new Set(input.permissions.filter(p => VALID_PERMISSION_KEYS.has(p))))
      : existing?.permissions?.length
        ? existing.permissions
        : [...defaultPerms];

    if (roleKey === 'OWNER') {
      nextPermissions = Array.from(new Set([...nextPermissions, ...OWNER_PROTECTED_PERMISSIONS]));
    }

    const nextName = input.name !== undefined ? input.name.trim() : existing?.name ?? defaults.label;
    const nextDesc =
      input.description !== undefined
        ? input.description
        : existing?.description ?? defaults.summary;
    const nextColor = input.color !== undefined ? input.color : existing?.color ?? defaults.color;

    return prisma.builtinRoleOverride.upsert({
      where: { tenantId_roleKey: { tenantId, roleKey: roleKey as Role } },
      create: {
        tenantId,
        roleKey: roleKey as Role,
        name: nextName,
        description: nextDesc,
        color: nextColor,
        permissions: nextPermissions,
      },
      update: {
        name: nextName,
        description: nextDesc,
        color: nextColor,
        permissions: nextPermissions,
      },
    });
  }

  async resetOverride(tenantId: string, roleKey: BuiltinRoleKey) {
    await prisma.builtinRoleOverride.deleteMany({
      where: { tenantId, roleKey: roleKey as Role },
    });
  }
}

export const builtinRolesService = new BuiltinRolesService();
