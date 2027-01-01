import { z } from 'zod';

export const tenantIdSchema = z.string().uuid('tenantId must be a valid UUID');
export const uuidSchema = z.string().uuid('ID must be a valid UUID');

export const environmentSchema = z
  .string()
  .trim()
  .min(1, 'environment is required')
  .max(64, 'environment is too long')
  .regex(/^[a-z0-9][a-z0-9-_]*$/i, 'environment must contain only letters, numbers, hyphens, or underscores');

export const secretNameSchema = z
  .string()
  .trim()
  .min(1, 'secretName is required')
  .max(128, 'secretName is too long')
  .regex(/^[A-Z0-9._:-]+$/i, 'secretName contains invalid characters');

export const folderPathSchema = z
  .string()
  .trim()
  .max(240, 'folderPath is too long')
  .transform(val =>
    val
      .replace(/\\/g, '/')
      .split('/')
      .map(s => s.trim())
      .filter(Boolean)
      .join('/'),
  )
  .refine(
    val =>
      val === '' ||
      val
        .split('/')
        .every(seg => seg !== '.' && seg !== '..' && /^[a-zA-Z0-9._ -]+$/.test(seg)),
    'folderPath must be slash-separated folder names like "server-9/db" without "." or ".."',
  );

export const identityIdSchema = z.string().uuid('identityId must be a valid UUID');

const MAX_PASSPORT_LIFETIME_MS = 366 * 24 * 60 * 60 * 1000;

const passportScopeSchema = z
  .string()
  .trim()
  .max(80)
  .regex(
    /^(\*|[a-zA-Z0-9][\w-]*):(read|write|\*)$/,
    'Expected "env:action", for example "dev:read", "prod:write" or "*:read"',
  );

const passportFields = {
  name: z.string().trim().min(1, 'name is required').max(100),
  scopes: z.array(passportScopeSchema).min(1, 'Choose at least one scope').max(50).transform(v => Array.from(new Set(v))),
  // Accepts a list or a comma separated string; every entry is validated by the controller
  allowedIps: z.union([z.string().max(4000), z.array(z.string().max(64)).max(200)]),
  projectId: uuidSchema,
};

export const createPassportSchema = z.object({
  name: passportFields.name,
  scopes: passportFields.scopes,
  projectId: passportFields.projectId,
  allowedIps: passportFields.allowedIps.nullable().optional(),
  expiresAt: z
    .string()
    .datetime({ message: 'expiresAt must be a valid ISO datetime', offset: true })
    .refine(v => new Date(v).getTime() > Date.now(), 'expiresAt must be in the future')
    .refine(v => new Date(v).getTime() <= Date.now() + MAX_PASSPORT_LIFETIME_MS, 'expiresAt must be within one year')
    .nullable()
    .optional(),
});

export const updatePassportSchema = z.object({
  name: passportFields.name.optional(),
  scopes: passportFields.scopes.optional(),
  projectId: passportFields.projectId.optional(),
  allowedIps: passportFields.allowedIps.nullable().optional(),
});

export const emailSchema = z.string().trim().email('email must be valid');

const totpCodeSchema = z.string().trim().regex(/^\d{6}$/, 'TOTP code must be 6 digits');

export const registerRequestSchema = z.object({
  email: emailSchema,
  password: z.string().min(8, 'password must be at least 8 characters').max(128),
  // One-time token printed by "npm run setup:token" on the server
  setupToken: z.string().trim().min(20, 'This is not a complete setup token. Create one on the server and copy the whole line after "Setup token:"').max(200),
  tenantName: z.string().trim().min(2).max(80).optional(),
  organizationName: z.string().trim().min(2).max(80).optional(),
});

export const otpSendRequestSchema = z.object({
  email: emailSchema,
});

export const loginRequestSchema = z
  .object({
    email: emailSchema,
    otp: z.string().trim().min(6).max(64).optional(),
    password: z.string().min(1).max(256).optional(),
    totpCode: totpCodeSchema.optional(),
  })
  .refine(data => Boolean(data.otp || data.password), {
    message: 'Either password or otp is required',
  });

export const totpVerifySchema = z.object({
  code: totpCodeSchema,
});

export const totpForcedEnrollSchema = z.object({
  enrollToken: z.string().trim().min(20).max(2000),
  code: totpCodeSchema,
});

export const totpDisableSchema = z.object({
  /** Accounts without a password here confirm their identity beforehand. */
  password: z.string().min(1).max(256).optional(),
  code: totpCodeSchema,
});

/** What somebody can use depends on how they sign in, see listIdentityProofs(). */
export const reauthenticateSchema = z
  .object({
    /** The password of this account, or the one in the company directory. */
    password: z.string().min(1).max(1024).optional(),
    emailCode: z.string().trim().regex(/^\d{6}$/, 'must be 6 digits').optional(),
    totpCode: totpCodeSchema.optional(),
  })
  .refine(({ password, emailCode, totpCode }) => password || emailCode || totpCode, 'Nothing to confirm');

export const directoryLoginSchema = z.object({
  username: z.string().trim().min(1).max(256),
  password: z.string().min(1).max(1024),
  totpCode: totpCodeSchema.optional(),
});

export const ssoExchangeSchema = z.object({
  ssoCode: z.string().trim().min(20).max(200),
  totpCode: totpCodeSchema.optional(),
});

export const switchTenantRequestSchema = z.object({
  tenantId: tenantIdSchema,
});

export const refreshRequestSchema = z.object({
  /** The organization this browser tab works in */
  tenantId: tenantIdSchema.optional(),
});

export const inviteUserRequestSchema = z.object({
  email: emailSchema,
  role: z.enum(['USER', 'ADMIN', 'OWNER', 'AUDITOR']).optional(),
  customRoleId: z.string().uuid().nullable().optional(),
  grantedPermissions: z.array(z.string().trim().min(1)).max(32).optional(),
  revokedPermissions: z.array(z.string().trim().min(1)).max(32).optional(),
  password: z.string().min(8).max(128).optional(),
  confirmExistingAccount: z.boolean().optional(),
});

export const updateOrgMemberRoleSchema = z.object({
  role: z.enum(['USER', 'ADMIN', 'OWNER', 'AUDITOR']),
  customRoleId: z.string().uuid().nullable().optional(),
  clearPermissionOverrides: z.boolean().optional(),
});

export const updateMemberPermissionsSchema = z.object({
  grantedPermissions: z.array(z.string().trim().min(1)).max(32).default([]),
  revokedPermissions: z.array(z.string().trim().min(1)).max(32).default([]),
});

export const createCustomRoleSchema = z.object({
  name: z.string().trim().min(2, 'Role name must be at least 2 characters').max(64),
  description: z.string().trim().max(240).optional(),
  baseRole: z.enum(['USER', 'AUDITOR', 'ADMIN']).default('USER'),
  color: z.string().trim().regex(/^#[0-9a-fA-F]{6}$/).optional(),
  permissions: z.array(z.string().trim().min(1)).min(1, 'Select at least one permission'),
});

export const updateCustomRoleSchema = z.object({
  name: z.string().trim().min(2, 'Role name must be at least 2 characters').max(64).optional(),
  description: z.string().trim().max(240).nullable().optional(),
  baseRole: z.enum(['USER', 'AUDITOR', 'ADMIN']).optional(),
  color: z.string().trim().regex(/^#[0-9a-fA-F]{6}$/).optional(),
  permissions: z.array(z.string().trim().min(1)).min(1).optional(),
});

export const updateBuiltinRoleSchema = z.object({
  name: z.string().trim().min(2, 'Role name must be at least 2 characters').max(64).optional(),
  description: z.string().trim().max(240).nullable().optional(),
  color: z.string().trim().regex(/^#[0-9a-fA-F]{6}$/).optional(),
  permissions: z.array(z.string().trim().min(1)).min(1, 'Select at least one permission').optional(),
});

const orgIconSchema = z.string().trim().min(1).max(16);
const orgImageUrlSchema = z
  .string()
  .trim()
  .max(350000, 'Organization image must be under 350 KB')
  .refine(
    val => val === '' || /^https?:\/\/.+/i.test(val) || /^data:image\/(png|jpeg|jpg|webp|svg\+xml);base64,[A-Za-z0-9+/=]+$/.test(val),
    'imageUrl must be an http(s) URL or PNG/JPEG/WEBP/SVG base64 data URI',
  );

export const createOrganizationSchema = z.object({
  name: z.string().trim().min(2, 'name must be at least 2 characters').max(80),
  description: z.string().trim().max(300).optional(),
  icon: orgIconSchema.optional(),
  imageUrl: orgImageUrlSchema.optional(),
  defaultProjectName: z.string().trim().min(2).max(80).optional(),
});

export const updateOrganizationSchema = z.object({
  name: z.string().trim().min(2, 'name must be at least 2 characters').max(80).optional(),
  description: z.string().trim().max(300).nullable().optional(),
  icon: orgIconSchema.optional(),
  imageUrl: orgImageUrlSchema.nullable().optional(),
});

export const projectMetadataSchema = z.object({
  ownerTeam: z.string().trim().max(80).optional(),
  stack: z.string().trim().max(120).optional(),
  region: z.string().trim().max(64).optional(),
  repoUrl: z.string().trim().max(240).optional(),
  criticality: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
});

export const createProjectSchema = z.object({
  name: z.string().trim().min(2, 'name must be at least 2 characters').max(80),
  description: z.string().trim().max(300).optional(),
  environmentDefaults: z.array(environmentSchema).min(1).max(12).optional(),
  metadata: projectMetadataSchema.optional(),
});

export const updateProjectSchema = z.object({
  name: z.string().trim().min(2, 'name must be at least 2 characters').max(80).optional(),
  description: z.string().trim().max(300).nullable().optional(),
  environmentDefaults: z.array(environmentSchema).min(1).max(12).optional(),
  metadata: projectMetadataSchema.optional(),
});

export const resetMemberPasswordSchema = z.object({
  password: z.string().min(8, 'Temporary password must be at least 8 characters').max(128),
});

export const environmentMetadataSchema = z.object({
  region: z.string().trim().max(64).optional(),
  cluster: z.string().trim().max(80).optional(),
  deploymentUrl: z.string().trim().max(240).optional(),
  ownerTeam: z.string().trim().max(80).optional(),
});

export const createVaultEnvironmentSchema = z.object({
  name: z.string().trim().min(1, 'Environment name is required').max(64).refine(v => /[a-z0-9]/i.test(v), 'Environment name must contain at least one letter or digit'),
  description: z.string().trim().max(300).optional(),
  icon: z.string().trim().min(1).max(16).optional(),
  color: z.string().trim().regex(/^#[0-9a-fA-F]{6}$/).optional(),
  isProtected: z.boolean().optional(),
  metadata: environmentMetadataSchema.optional(),
});

export const updateVaultEnvironmentSchema = z.object({
  name: z.string().trim().min(1, 'Environment name is required').max(64).refine(v => /[a-z0-9]/i.test(v), 'Environment name must contain at least one letter or digit').optional(),
  description: z.string().trim().max(300).nullable().optional(),
  icon: z.string().trim().min(1).max(16).optional(),
  color: z.string().trim().regex(/^#[0-9a-fA-F]{6}$/).optional(),
  isProtected: z.boolean().optional(),
  metadata: environmentMetadataSchema.optional(),
});

export const folderMetadataSchema = z.object({
  serverHost: z.string().trim().max(120).optional(),
  serviceType: z.string().trim().max(80).optional(),
  ownerTeam: z.string().trim().max(80).optional(),
  notes: z.string().trim().max(300).optional(),
});

export const createVaultFolderSchema = z.object({
  path: folderPathSchema.refine(v => v.length > 0, 'Folder path is required'),
  description: z.string().trim().max(300).optional(),
  metadata: folderMetadataSchema.optional(),
});

export const updateVaultFolderSchema = z.object({
  path: folderPathSchema.refine(v => v.length > 0, 'Current folder path is required'),
  newPath: folderPathSchema.refine(v => v.length > 0, 'New folder path cannot be empty').optional(),
  description: z.string().trim().max(300).nullable().optional(),
  metadata: folderMetadataSchema.optional(),
});

const allowedEnvironmentsSchema = z
  .array(environmentSchema.transform(v => v.toLowerCase()))
  .max(50, 'Select at most 50 environments')
  .transform(v => Array.from(new Set(v)));

export const projectMemberSchema = z.object({
  email: emailSchema,
  confirmExistingAccount: z.boolean().optional(),
  role: z.enum(['ADMIN', 'EDITOR', 'VIEWER']).default('VIEWER'),
  allowedEnvironments: allowedEnvironmentsSchema.optional(),
});

export const updateProjectMemberRoleSchema = z.object({
  role: z.enum(['ADMIN', 'EDITOR', 'VIEWER']).optional(),
  allowedEnvironments: allowedEnvironmentsSchema.optional(),
}).refine(
  data => data.role !== undefined || data.allowedEnvironments !== undefined,
  'Provide role or allowedEnvironments to update',
);

export const createShareSchema = z.object({
  email: emailSchema,
  confirmExistingAccount: z.boolean().optional(),
  permission: z.enum(['READ', 'WRITE']).default('READ'),
  expiresAt: z
    .string()
    .datetime({ message: 'expiresAt must be a valid ISO datetime' })
    .refine(v => new Date(v).getTime() > Date.now(), 'expiresAt must be in the future'),
  note: z.string().trim().max(300).optional(),
});

export const createFolderShareSchema = z.object({
  environment: environmentSchema,
  folderPath: folderPathSchema.refine(v => v.length > 0, 'folderPath is required'),
  email: emailSchema,
  confirmExistingAccount: z.boolean().optional(),
  permission: z.enum(['READ', 'WRITE']).default('READ'),
  expiresAt: z
    .string()
    .datetime({ message: 'expiresAt must be a valid ISO datetime' })
    .refine(v => new Date(v).getTime() > Date.now(), 'expiresAt must be in the future'),
  note: z.string().trim().max(300).optional(),
});

export const createScopeShareSchema = z.object({
  scopeLevel: z.enum(['TENANT', 'PROJECT', 'ENVIRONMENT']),
  projectId: uuidSchema.optional(),
  environment: environmentSchema.optional(),
  email: emailSchema,
  confirmExistingAccount: z.boolean().optional(),
  permission: z.enum(['READ', 'WRITE']).default('READ'),
  expiresAt: z
    .string()
    .datetime({ message: 'expiresAt must be a valid ISO datetime' })
    .refine(v => new Date(v).getTime() > Date.now(), 'expiresAt must be in the future'),
  note: z.string().trim().max(300).optional(),
});

/** For shares of every kind. An empty note removes it. */
export const updateShareSchema = z.object({
  permission: z.enum(['READ', 'WRITE']).optional(),
  expiresAt: z
    .string()
    .datetime({ message: 'expiresAt must be a valid ISO datetime' })
    .refine(v => new Date(v).getTime() > Date.now(), 'expiresAt must be in the future')
    .optional(),
  note: z.string().trim().max(300).transform(note => note || null).nullable().optional(),
});

export const createExternalLinkSchema = z.object({
  expiresAt: z
    .string()
    .datetime({ message: 'expiresAt must be a valid ISO datetime' })
    .refine(v => new Date(v).getTime() > Date.now(), 'expiresAt must be in the future'),
  maxViews: z.number().int().min(1).max(100).default(1),
  pin: z.string().trim().min(4).max(32).optional(),
  note: z.string().trim().max(300).optional(),
});

export const revealExternalLinkSchema = z.object({
  pin: z.string().trim().max(32).optional(),
});

export const changePasswordSchema = z.object({
  currentPassword: z.string().min(1, 'currentPassword is required').max(256),
  newPassword: z.string().min(8, 'newPassword must be at least 8 characters').max(128),
});

export const updateProfileSchema = z.object({
  displayName: z.string().trim().max(80).nullable().optional(),
  jobTitle: z.string().trim().max(80).nullable().optional(),
  department: z.string().trim().max(80).nullable().optional(),
  phone: z.string().trim().max(40).nullable().optional(),
  timezone: z.string().trim().max(64).nullable().optional(),
  bio: z.string().trim().max(400).nullable().optional(),
  avatarIcon: z.string().trim().max(16).nullable().optional(),
  avatarUrl: z
    .string()
    .trim()
    .max(400_000, 'Avatar image is too large (max ~300KB)')
    .refine(
      val => val === '' || /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(val),
      'Avatar must be an uploaded raster image (PNG, JPEG, or WebP base64)',
    )
    .nullable()
    .optional(),
});

export const createAccessRequestSchema = z.object({
  requestedRole: z.enum(['VIEWER', 'EDITOR', 'ADMIN']).default('EDITOR'),
  durationHours: z.number().int().min(1).max(720).default(4),
  reason: z.string().trim().min(4, 'Provide a brief reason').max(400),
});

export const reviewAccessRequestSchema = z.object({
  decision: z.enum(['APPROVED', 'DENIED']),
});

export const webhookChannelTypeSchema = z.enum([
  'SLACK',
  'GOOGLE_CHAT',
  'DISCORD',
  'MICROSOFT_TEAMS',
  'PAGERDUTY',
  'DATADOG',
  'MATTERMOST',
  'TELEGRAM',
  'CUSTOM',
]);

/** Names of audit events, or "*" for all of them. */
const webhookEventsSchema = z
  .array(z.string().trim().regex(/^(\*|[A-Z][A-Z0-9_]{2,63})$/, 'Events are written like LOGIN_FAILED, or "*" for all'))
  .min(1)
  .max(250);

export const createWebhookSchema = z.object({
  name: z.string().trim().min(2).max(80),
  url: z.string().trim().url('url must be a valid URL'),
  channelType: webhookChannelTypeSchema.optional(),
  events: webhookEventsSchema,
  isActive: z.boolean().optional(),
});

export const updateWebhookSchema = z.object({
  name: z.string().trim().min(2).max(80).optional(),
  url: z.string().trim().url('url must be a valid URL').optional(),
  channelType: webhookChannelTypeSchema.optional(),
  events: webhookEventsSchema.optional(),
  isActive: z.boolean().optional(),
});

export const tenantSettingsSchema = z
  .object({
    defaultRegion: z.string().trim().min(2).max(50).optional(),
    mfaRequired: z.boolean().optional(),
    sessionTimeoutMinutes: z.number().int().min(5).max(1440).optional(),
    allowMachineIdentities: z.boolean().optional(),
    auditRetentionDays: z.number().int().min(1).max(3650).optional(),
    secretGuardrails: z
      .object({
        requireOwnerMetadata: z.boolean().optional(),
        requireRotationDaysMetadata: z.boolean().optional(),
        requireClassificationMetadata: z.boolean().optional(),
        enforceProdCreateConfirmation: z.boolean().optional(),
        enforceProdRotateConfirmation: z.boolean().optional(),
        enforceProdDeleteTypedConfirmation: z.boolean().optional(),
      })
      .optional(),
  })
  .strict();
