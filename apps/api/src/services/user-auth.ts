/**
 * Auth Service — accounts, sign-in, second factor and organization membership
 *
 * - Passwords are hashed with bcrypt (12 rounds).
 * - A sign-in creates a server-side session. Access tokens only name that session, so roles and
 *   permissions are always read live. Refresh tokens never leave the HttpOnly cookie.
 * - An enrolled authenticator is required for every way of signing in; recovery codes replace it.
 *   Only OIDC_SKIP_LOCAL_TOTP leaves it to the identity provider.
 * - All authentication events are recorded in the HMAC-chained audit log.
 */

import bcrypt from 'bcryptjs';
import { createHash, randomInt, randomBytes, randomUUID, timingSafeEqual } from 'crypto';
import { Prisma, Role, UserSession } from '@prisma/client';
import prisma from '../lib/prisma';
import { config } from '../config/env';
import { getRedisClient } from '../config/redis';
import { BUILTIN_ROLE_PERMISSIONS, computeEffectivePermissions } from '../config/permissions';
import { logger } from '../utils/logger';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';
import {
  ClientInfo,
  SESSION_PROBLEM_MESSAGES,
  sessionManagerService,
} from './session-manager.service';
import {
  canGrantAccess,
  canResetMemberPassword,
  loadMemberAuthority,
  outsideAccountWarning,
  resolveRoleGrant,
} from './access-policy';
import { encryptionContext, encryptionService } from './encryption';
import { ldapDirectory } from './ldap-directory';
import {
  buildOtpAuthUri,
  generateOfflineQrDataUrl,
  generateTotpSecret,
  matchTotpStep,
} from '../utils/totp';
import { hasLocalPassword } from '../utils/account-password';
import {
  describeProjectAccess,
  isEnvironmentAllowed,
  listSharingRoles,
  PROJECT_MEMBERSHIP_FIELDS,
} from '../utils/project-access';
import { countProjectContents, NO_FIGURES } from '../utils/project-figures';
import { signToken, verifyToken } from '../utils/tokens';

// ─── Types ───────────────────────────────────────────────────────────────────

/** Credentials of a session. The refresh token belongs into the cookie, never into a response body. */
export interface IssuedTokens {
  accessToken: string;
  expiresIn: number;
  refreshToken: string;
  sessionExpiresAt: Date;
}

export interface SessionMeta extends ClientInfo {
  sessionId?: string;
}

// ─── Email Service (SMTP via nodemailer when configured) ─────────────────────

export class EmailService {
  async send(
    data: { to: string; subject: string; text: string; html: string },
    options?: { otp?: string },
  ): Promise<{ sentViaSmtp: boolean; printedInLog: boolean }> {
    const smtp = systemSettingsService.buildSmtpTransport();
    if (smtp.configured && smtp.transporter) {
      await smtp.transporter.sendMail({
        from: smtp.from,
        to: data.to,
        subject: data.subject,
        text: data.text,
        html: data.html,
      });
      logger.info('[EmailService] Email dispatched', { to: data.to, provider: smtp.provider, host: smtp.host });
      return { sentViaSmtp: true, printedInLog: false };
    }

    // Login codes reach the log only on a developer machine without SMTP, never in production.
    const mayPrint =
      !config.IS_PRODUCTION &&
      (config.PRINT_OTP_IN_LOG || systemSettingsService.getBoolean('OTP_CONSOLE_FALLBACK'));
    if (options?.otp && mayPrint) {
      logger.info(`[DEV OTP] Verification OTP for ${data.to}: ${options.otp}`);
      return { sentViaSmtp: false, printedInLog: true };
    }
    logger.warn('[EmailService] SMTP is not configured; the message was not delivered', { subject: data.subject });
    return { sentViaSmtp: false, printedInLog: false };
  }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

const ROLE_PERMISSIONS: Record<string, string[]> = BUILTIN_ROLE_PERMISSIONS;
const BCRYPT_ROUNDS = 12;
const BCRYPT_MAX_BYTES = 72;
const RECOVERY_CODE_COUNT = 8;
const RECOVERY_CODE_ROUNDS = 10;
const TOTP_SETUP_MINUTES = 10;

// Compared against when an account does not exist, so the answer takes equally long.
const UNKNOWN_USER_PASSWORD_HASH = bcrypt.hashSync(randomBytes(16).toString('hex'), BCRYPT_ROUNDS);
const UNKNOWN_USER_CODE_HASHES = Array<string>(RECOVERY_CODE_COUNT).fill(
  bcrypt.hashSync(randomBytes(16).toString('hex'), RECOVERY_CODE_ROUNDS),
);

function slugifyName(name: string, fallback: string): string {
  return (
    name
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || fallback
  );
}

function sameText(a: string, b: string): boolean {
  const left = createHash('sha256').update(a).digest();
  const right = createHash('sha256').update(b).digest();
  return timingSafeEqual(left, right);
}

export function hashSetupToken(token: string): string {
  return createHash('sha256').update(token.trim()).digest('hex');
}

/** Codes are shown grouped ("A1B2-C3D4-…"); spaces, dashes and case do not matter when typing them. */
function normalizeRecoveryCode(code: string): string {
  return code.replace(/[\s-]/g, '').toUpperCase();
}

async function createRecoveryCodes(): Promise<{ codes: string[]; hashes: string[] }> {
  const raw = Array.from({ length: RECOVERY_CODE_COUNT }, () => randomBytes(8).toString('hex').toUpperCase());
  const hashes = await Promise.all(raw.map(code => bcrypt.hash(code, RECOVERY_CODE_ROUNDS)));
  return { codes: raw.map(code => (code.match(/.{4}/g) || []).join('-')), hashes };
}

const LOGIN_USER_FIELDS = {
  id: true,
  email: true,
  displayName: true,
  jobTitle: true,
  department: true,
  phone: true,
  timezone: true,
  bio: true,
  avatarIcon: true,
  avatarUrl: true,
  tokenEpoch: true,
  totpEnabled: true,
  mustChangePassword: true,
  isPlatformAdmin: true,
  scimActive: true,
  memberships: { select: { tenantId: true, suspendedAt: true }, orderBy: { createdAt: 'asc' } },
} satisfies Prisma.UserSelect;

type LoginUser = Prisma.UserGetPayload<{ select: typeof LOGIN_USER_FIELDS }>;

const DEACTIVATED_MESSAGE =
  'Account has been deactivated via directory provisioning (SCIM). Contact your administrator.';

/** Switched off by the directory that manages it, or suspended in every organization it belongs to. */
export const isDeactivated = (account: Pick<LoginUser, 'scimActive' | 'memberships'>): boolean =>
  !account.scimActive || (account.memberships.length > 0 && account.memberships.every(m => m.suspendedAt !== null));

/** What somebody can use to prove again who they are, besides the authenticator code if enrolled. */
export type IdentityProof = 'password' | 'directory' | 'provider' | 'email_code' | 'authenticator';

const PROOF_FIELDS = {
  id: true,
  email: true,
  password: true,
  totpEnabled: true,
  totpSecretEncrypted: true,
  externalProvider: true,
  externalSubject: true,
} satisfies Prisma.UserSelect;

/** The ways to confirm an identity that this account has right now. */
export function listIdentityProofs(
  account: Pick<Prisma.UserGetPayload<{ select: typeof PROOF_FIELDS }>, 'password' | 'totpEnabled' | 'externalProvider'>,
): IdentityProof[] {
  const isOn = (key: string) => systemSettingsService.getBoolean(key);
  const proofs: IdentityProof[] = [];
  if (hasLocalPassword(account.password)) proofs.push('password');
  if (account.externalProvider === 'LDAP' && isOn('LDAP_ENABLED')) proofs.push('directory');
  if (account.externalProvider === 'OIDC' && isOn('OIDC_ENABLED')) proofs.push('provider');
  if (proofs.length === 0 && isOn('ALLOW_OTP_LOGIN')) proofs.push('email_code');
  // Where no password can be asked for, the code alone shows that the owner is there
  if (account.totpEnabled && !proofs.includes('password') && !proofs.includes('directory')) proofs.push('authenticator');
  return proofs;
}

class SetupRefusedError extends Error {}

// ─── Auth Service ────────────────────────────────────────────────────────────

export class AuthService {
  private otpStore: Map<string, { otp: string; expires: Date }> = new Map();
  private failedLoginStore: Map<string, { count: number; lockedUntil?: number }> = new Map();

  constructor(private readonly emailService: EmailService = new EmailService()) {}

  // ─── Brute-force protection ────────────────────────────────────────────────

  /** `key` is the email address for passwords. Other ways to sign in count under a key of their own. */
  async getLockoutRemainingSeconds(key: string): Promise<number> {
    if (systemSettingsService.getNumber('MAX_FAILED_LOGIN_ATTEMPTS') <= 0) return 0;

    const local = this.failedLoginStore.get(key);
    const localSeconds =
      local?.lockedUntil && local.lockedUntil > Date.now() ? Math.ceil((local.lockedUntil - Date.now()) / 1000) : 0;
    try {
      const client = await getRedisClient();
      if (client) return Math.max(localSeconds, await client.ttl(`auth:lock:${key}`));
    } catch {
      // Redis is an extra; the in-memory count still applies
    }
    return localSeconds;
  }

  async recordFailedLogin(key: string): Promise<{ lockedNow: boolean; lockMinutes: number }> {
    const maxAttempts = systemSettingsService.getNumber('MAX_FAILED_LOGIN_ATTEMPTS');
    const lockMinutes = Math.max(1, systemSettingsService.getNumber('LOCKOUT_MINUTES'));
    if (maxAttempts <= 0) return { lockedNow: false, lockMinutes };

    try {
      const client = await getRedisClient();
      if (client) {
        const failKey = `auth:fail:${key}`;
        const count = await client.incr(failKey);
        await client.expire(failKey, lockMinutes * 60);
        if (count >= maxAttempts) {
          await client.set(`auth:lock:${key}`, '1', { EX: lockMinutes * 60 });
          await client.del(failKey);
          return { lockedNow: true, lockMinutes };
        }
        return { lockedNow: false, lockMinutes };
      }
    } catch {
      // Fallback to in-memory store
    }

    if (this.failedLoginStore.size > 10_000) this.forgetFailuresWithoutLock();
    const current = this.failedLoginStore.get(key) || { count: 0 };
    current.count += 1;
    if (current.count >= maxAttempts) {
      this.failedLoginStore.set(key, {
        count: 0,
        lockedUntil: Date.now() + lockMinutes * 60 * 1000,
      });
      return { lockedNow: true, lockMinutes };
    }
    this.failedLoginStore.set(key, current);
    return { lockedNow: false, lockMinutes };
  }

  /** Makes room, but attempts with many invented names must not open the accounts that are locked. */
  private forgetFailuresWithoutLock(): void {
    for (const [key, { lockedUntil = 0 }] of this.failedLoginStore) {
      if (lockedUntil <= Date.now()) this.failedLoginStore.delete(key);
    }
  }

  async clearFailedLogins(key: string): Promise<void> {
    this.failedLoginStore.delete(key);
    try {
      const client = await getRedisClient();
      if (client) {
        await client.del(`auth:fail:${key}`);
        await client.del(`auth:lock:${key}`);
      }
    } catch {
      // ignore
    }
  }

  // ─── First-run setup ───────────────────────────────────────────────────────

  /** Whether the first administrator exists. Recorded in the database, so it survives restarts. */
  async isInitialized(): Promise<boolean> {
    const setup = await prisma.platformSetup.findUnique({ where: { id: 1 }, select: { completedAt: true } });
    return setup?.completedAt != null || (await prisma.user.count()) > 0;
  }

  /**
   * Create the first administrator. Needs the one-time token an operator issued on the server
   * (`npm run setup:token`). Claiming the token, creating the account and closing the setup are one
   * transaction, so only one of several simultaneous attempts can succeed.
   */
  async register(input: {
    email: string;
    password: string;
    setupToken: string;
    organizationName?: string;
  }): Promise<{
    success: boolean;
    alreadyInitialized?: boolean;
    message: string;
    userId?: string;
    tenantId?: string;
    projectId?: string;
    recoveryCodes?: string[];
  }> {
    const closed = {
      success: false,
      alreadyInitialized: true,
      message: 'Initial registration is already complete. Contact an administrator to provision your account.',
    };
    if (await this.isInitialized()) return closed;

    const claimable = () => ({
      id: 1,
      completedAt: null,
      setupTokenHash: hashSetupToken(input.setupToken),
      setupTokenExpires: { gt: new Date() },
    });
    const refused = async () => {
      await safeLogAuditEvent({
        tenantId: null,
        actorId: 'anonymous',
        actorType: 'USER',
        action: 'SETUP_DENIED',
        resourceType: 'PLATFORM_SETUP',
        resourceId: 'first-run',
        metadata: { reason: 'invalid or expired setup token' },
      });
      return {
        success: false,
        message: 'The setup token is wrong, used or expired. Create a new one on the server with "npm run setup:token".',
      };
    };
    if (!(await prisma.platformSetup.findFirst({ where: claimable(), select: { id: true } }))) return refused();

    const email = input.email.toLowerCase().trim();
    const pwdErr = this.validatePasswordPolicy(input.password, 'Password');
    if (pwdErr) return { success: false, message: pwdErr };

    const [password, recovery] = await Promise.all([
      bcrypt.hash(input.password, BCRYPT_ROUNDS),
      createRecoveryCodes(),
    ]);
    const orgLabel = (input.organizationName || '').trim() || 'Organization A';

    let created: { userId: string; tenantId: string; projectId: string };
    try {
      created = await prisma.$transaction(async tx => {
        const claimed = await tx.platformSetup.updateMany({
          where: claimable(),
          data: { completedAt: new Date(), setupTokenHash: null, setupTokenExpires: null },
        });
        if (claimed.count !== 1 || (await tx.user.count()) > 0) throw new SetupRefusedError();

        const tenant = await tx.tenant.create({
          data: {
            name: orgLabel,
            slug: `${slugifyName(orgLabel, 'organization-a')}-${randomBytes(3).toString('hex')}`,
            settings: { defaultRegion: 'us-east-1' },
          },
        });
        const user = await tx.user.create({
          data: {
            email,
            password,
            recoveryCodes: recovery.hashes,
            isPlatformAdmin: true,
            homeTenantId: tenant.id,
            memberships: { create: { tenantId: tenant.id, role: 'OWNER' } },
          },
        });
        const project = await tx.project.create({
          data: {
            name: 'Project A',
            slug: 'project-a',
            description: 'Default project',
            environmentDefaults: ['development', 'quality', 'staging', 'production'],
            tenantId: tenant.id,
            memberships: { create: { userId: user.id, role: 'ADMIN' } },
          },
        });
        await tx.platformSetup.update({ where: { id: 1 }, data: { completedByUserId: user.id } });
        return { userId: user.id, tenantId: tenant.id, projectId: project.id };
      });
    } catch (err) {
      if (err instanceof SetupRefusedError) return (await this.isInitialized()) ? closed : refused();
      throw err;
    }

    await safeLogAuditEvent({
      tenantId: created.tenantId,
      projectId: created.projectId,
      actorId: created.userId,
      actorType: 'USER',
      action: 'REGISTER',
      resourceType: 'USER',
      resourceId: created.userId,
      metadata: { email, organizationName: orgLabel, platformAdmin: true },
    });
    logger.audit('First administrator registered', { userId: created.userId, tenantId: created.tenantId });

    return {
      success: true,
      message: 'User registered successfully. Save your recovery codes — they will NOT be shown again.',
      ...created,
      recoveryCodes: recovery.codes,
    };
  }

  /**
   * The organizations somebody can work in, with the projects they can see there. What is said about
   * a project follows the same rules as the requests to it. Suspended memberships are left out.
   */
  async getUserOrganizations(userId: string) {
    const memberships = await prisma.userTenant.findMany({
      where: { userId, suspendedAt: null },
      select: {
        role: true,
        grantedPermissions: true,
        revokedPermissions: true,
        customRole: {
          select: { id: true, name: true, baseRole: true, permissions: true },
        },
        tenant: {
          select: {
            id: true,
            name: true,
            slug: true,
            description: true,
            icon: true,
            imageUrl: true,
            createdAt: true,
            updatedAt: true,
            projects: {
              where: { isDeleted: false },
              select: {
                id: true,
                name: true,
                slug: true,
                description: true,
                environmentDefaults: true,
                metadata: true,
                createdAt: true,
                updatedAt: true,
                _count: { select: { memberships: true } },
                memberships: { where: { userId }, select: PROJECT_MEMBERSHIP_FIELDS },
              },
              orderBy: { name: 'asc' },
            },
          },
        },
      },
      orderBy: { createdAt: 'asc' },
    });

    const compareNamesAsc = (a: string, b: string) =>
      a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true });

    const overrideMap = await prisma.builtinRoleOverride
      .findMany({
        where: { tenantId: { in: memberships.map(m => m.tenant.id) } },
      })
      .then(rows => new Map(rows.map(r => [`${r.tenantId}:${r.roleKey}`, r.permissions])))
      .catch(() => new Map<string, string[]>());

    const exportsAllowed = systemSettingsService.get('CREDENTIAL_EXPORT_MODE') !== 'DISABLED';
    const organizations = memberships.map(m => {
      const customPerms = m.customRole?.permissions || [];
      const builtinPerms = overrideMap.get(`${m.tenant.id}:${m.role}`);
      const effectiveBuiltinPerms =
        builtinPerms && builtinPerms.length > 0
          ? builtinPerms
          : ROLE_PERMISSIONS[m.role] || ROLE_PERMISSIONS.USER;
      const basePerms = m.customRole ? customPerms : effectiveBuiltinPerms;
      const isUnrestrictedOwner = m.role === 'OWNER' && !m.customRole;
      const effectivePerms = isUnrestrictedOwner
        ? basePerms
        : computeEffectivePermissions(basePerms, m.grantedPermissions, m.revokedPermissions);
      const effectiveOrgRole = m.customRole ? m.customRole.baseRole : m.role;
      const visibleProjects = m.tenant.projects.flatMap(project => {
        const access = describeProjectAccess(m, effectivePerms, project.memberships[0]);
        return access ? [{ project, access }] : [];
      });
      return { m, effectiveOrgRole, effectivePerms, visibleProjects };
    });

    const figures = await countProjectContents(
      organizations.flatMap(({ visibleProjects }) =>
        visibleProjects.map(({ project, access }) => ({
          projectId: project.id,
          environments: access.allowedEnvironments,
        })),
      ),
    );

    return organizations.map(({ m, effectiveOrgRole, effectivePerms, visibleProjects }) => {
      const projects = visibleProjects
        .map(({ project: p, access }) => ({
          id: p.id,
          name: p.name,
          slug: p.slug,
          description: p.description,
          environmentDefaults: p.environmentDefaults.filter(name => isEnvironmentAllowed(access.allowedEnvironments, name)),
          metadata: p.metadata,
          secretCount: (figures.get(p.id) ?? NO_FIGURES).secrets,
          memberCount: p._count.memberships,
          role: access.role,
          // Empty means every environment
          allowedEnvironments: access.allowedEnvironments ?? [],
          ...access.rights,
          canExport: exportsAllowed && access.rights.canExport,
          createdAt: p.createdAt,
          updatedAt: p.updatedAt,
        }))
        .sort((a, b) => compareNamesAsc(a.name, b.name));

      return {
        id: m.tenant.id,
        name: m.tenant.name,
        slug: m.tenant.slug,
        description: m.tenant.description,
        icon: m.tenant.icon,
        imageUrl: m.tenant.imageUrl,
        role: effectiveOrgRole,
        customRoleId: m.customRole?.id || null,
        customRoleName: m.customRole?.name || null,
        permissions: effectivePerms,
        // The whole organization at once; the projects below say it for themselves
        canShare: listSharingRoles(m, effectivePerms) === null,
        createdAt: m.tenant.createdAt,
        updatedAt: m.tenant.updatedAt,
        projects,
      };
    }).sort((a, b) => compareNamesAsc(a.name, b.name));
  }

  // ─── Sign-in ───────────────────────────────────────────────────────────────

  /** Sign in with a password, an emailed code or a recovery code, plus the authenticator if enrolled. */
  async login(
    email: string,
    creds: { otp?: string; password?: string; totpCode?: string; ipAddress?: string; userAgent?: string },
  ): Promise<{
    success: boolean;
    forbidden?: boolean;
    requiresTotp?: boolean;
    requiresTotpSetup?: boolean;
    totpSetup?: { secret: string; otpauthUrl: string; qrDataUrl: string; enrollToken: string };
    message: string;
  } & Partial<Awaited<ReturnType<AuthService['startSession']>>>> {
    const emailLower = email.toLowerCase().trim();

    const lockoutSecs = await this.getLockoutRemainingSeconds(emailLower);
    if (lockoutSecs > 0) {
      const minsLeft = Math.max(1, Math.ceil(lockoutSecs / 60));
      return {
        success: false,
        message: `Account temporarily locked due to repeated failed attempts. Try again in ${minsLeft} minute(s).`,
      };
    }

    const user = await prisma.user.findUnique({
      where: { email: emailLower },
      select: {
        ...LOGIN_USER_FIELDS,
        password: true,
        recoveryCodes: true,
        totpSecretEncrypted: true,
      },
    });
    const auditTarget = {
      tenantId: user?.memberships[0]?.tenantId || null,
      actorId: user?.id || 'unknown',
      actorType: 'USER',
      resourceType: 'AUTH',
      resourceId: emailLower,
      ipAddress: creds.ipAddress,
    };

    const usesPassword = Boolean(creds.password);
    const methodSetting = usesPassword ? 'ALLOW_PASSWORD_LOGIN' : 'ALLOW_OTP_LOGIN';
    if (!systemSettingsService.getBoolean(methodSetting)) {
      if (!usesPassword) this.otpStore.delete(emailLower);
      await safeLogAuditEvent({
        ...auditTarget,
        action: usesPassword ? 'PASSWORD_LOGIN_BLOCKED' : 'OTP_LOGIN_BLOCKED',
        metadata: { reason: `${methodSetting} is disabled` },
      });
      const alternatives: string[] = [];
      if (usesPassword && systemSettingsService.getBoolean('ALLOW_OTP_LOGIN')) alternatives.push('Email OTP login');
      if (!usesPassword && systemSettingsService.getBoolean('ALLOW_PASSWORD_LOGIN')) alternatives.push('Password login');
      if (systemSettingsService.getBoolean('OIDC_ENABLED')) alternatives.push('OIDC Single Sign-On');
      if (systemSettingsService.getBoolean('LDAP_ENABLED')) alternatives.push('LDAP / AD');
      const hint = alternatives.length > 0 ? ` Use ${alternatives.join(' or ')} instead.` : '';
      return {
        success: false,
        forbidden: true,
        message: usesPassword
          ? `Password login is disabled by System Settings.${hint}`
          : `OTP / Code login is disabled by System Settings.${hint}`,
      };
    }

    let firstFactor = false;
    let recoveryCodeHash: string | null = null;
    if (creds.password) {
      const stored = hasLocalPassword(user?.password) ? user.password : UNKNOWN_USER_PASSWORD_HASH;
      firstFactor = (await bcrypt.compare(creds.password, stored)) && stored !== UNKNOWN_USER_PASSWORD_HASH;
    } else if (creds.otp) {
      if (this.matchesEmailedOtp(emailLower, creds.otp)) {
        firstFactor = user !== null;
      } else {
        recoveryCodeHash = await this.findRecoveryCode(user?.recoveryCodes, creds.otp);
        firstFactor = recoveryCodeHash !== null;
        if (!firstFactor) this.otpStore.delete(emailLower);
      }
    }

    // Said only after the first factor, so nobody can find out the state of somebody else's account
    if (user && firstFactor && isDeactivated(user)) {
      return this.refuseDeactivated(user, usesPassword ? 'PASSWORD' : 'OTP_OR_RECOVERY', creds.ipAddress);
    }

    // An enrolled authenticator is always asked for. Only a recovery code can stand in for it.
    const needsTotp = Boolean(user?.totpEnabled) && !recoveryCodeHash;
    if (user && firstFactor && needsTotp && !creds.totpCode) {
      return {
        success: false,
        requiresTotp: true,
        message: 'Enter your 6-digit Authenticator TOTP code to finish signing in.',
      };
    }
    const verified =
      user !== null &&
      firstFactor &&
      (!needsTotp || (await this.useTotpCode(user.id, user.totpSecretEncrypted, creds.totpCode))) &&
      (!recoveryCodeHash || (await this.consumeRecoveryCode(user.id, recoveryCodeHash)));

    const authMethod = usesPassword
      ? needsTotp ? 'PASSWORD_TOTP' : 'PASSWORD'
      : recoveryCodeHash ? 'RECOVERY_CODE' : needsTotp ? 'OTP_TOTP' : 'OTP';

    if (!user || !verified) {
      const lockState = await this.recordFailedLogin(emailLower);
      await safeLogAuditEvent({
        ...auditTarget,
        action: lockState.lockedNow ? 'LOGIN_LOCKED' : 'LOGIN_FAILED',
        metadata: {
          method: usesPassword ? 'PASSWORD' : 'OTP_OR_RECOVERY',
          ...(lockState.lockedNow ? { lockoutMinutes: lockState.lockMinutes } : {}),
        },
      });
      if (lockState.lockedNow) {
        return {
          success: false,
          message: `Too many failed attempts. Account locked for ${lockState.lockMinutes} minute(s).`,
        };
      }
      // Only somebody who already passed the first factor learns that a second one is involved.
      if (firstFactor && needsTotp) {
        return { success: false, requiresTotp: true, message: 'Invalid or already used 6-digit TOTP code.' };
      }
      return {
        success: false,
        message: usesPassword
          ? 'Invalid email or password.'
          : 'Invalid or expired OTP. Request a new one or use a recovery code.',
      };
    }

    this.otpStore.delete(emailLower);
    await this.clearFailedLogins(emailLower);

    let account: LoginUser = user;
    if (recoveryCodeHash) {
      await sessionManagerService.revokeAllActiveForUser(user.id, user.id, 'Emergency recovery code used');
      const { tokenEpoch } = await prisma.user.update({
        where: { id: user.id },
        data: { tokenEpoch: { increment: 1 }, tokensValidAfter: new Date() },
        select: { tokenEpoch: true },
      });
      account = { ...user, tokenEpoch };
      await this.notifyUser(user, auditTarget.tenantId, {
        kind: 'RECOVERY_CODE_USED',
        subject: 'A recovery code was used to sign in',
        text: 'A recovery code was used to sign in to your account. All other sessions were signed out. If this was not you, contact your administrator right away.',
      });
    }

    if (systemSettingsService.getBoolean('REQUIRE_TOTP_2FA') && !user.totpEnabled) {
      return this.requireEnrollment(user, usesPassword ? 'PASSWORD' : 'OTP');
    }

    return this.startSession(account, authMethod, creds);
  }

  /**
   * Second half of a sign-in through an identity provider or a directory, which has already said who
   * this is. An enrolled authenticator is asked for here as well.
   */
  async startExternalSession(
    userId: string,
    authMethod: 'OIDC' | 'LDAP',
    client: ClientInfo,
    options: {
      totpCode?: string;
      /** The provider is trusted with the second factor (OIDC_SKIP_LOCAL_TOTP). */
      skipTotp?: boolean;
      /** The account is not connected with the outside identity yet. Then its authenticator is asked for in any case. */
      isLinking?: boolean;
      /** Runs once the person has proven everything: connects the account and applies the roles of the directory. */
      onProven?: () => Promise<void>;
      /** When the provider last saw the credentials. Null when it did not say. */
      provenAt?: Date | null;
    } = {},
  ): Promise<{
    success: boolean;
    forbidden?: boolean;
    requiresTotp?: boolean;
    requiresTotpSetup?: boolean;
    totpSetup?: { secret: string; otpauthUrl: string; qrDataUrl: string; enrollToken: string };
    message: string;
  } & Partial<Awaited<ReturnType<AuthService['startSession']>>>> {
    const load = () =>
      prisma.user.findUnique({ where: { id: userId }, select: { ...LOGIN_USER_FIELDS, totpSecretEncrypted: true } });
    let account = await load();
    if (!account) return { success: false, message: 'User account not found.' };
    if (isDeactivated(account)) return this.refuseDeactivated(account, authMethod, client.ipAddress);

    const needsTotp = account.totpEnabled && (!options.skipTotp || options.isLinking === true);
    if (needsTotp) {
      // Counted apart from passwords, so that wrong passwords of a stranger never block this way in
      const lockKey = `external:${account.id}`;
      const lockoutSecs = await this.getLockoutRemainingSeconds(lockKey);
      if (lockoutSecs > 0) {
        return {
          success: false,
          message: `Too many wrong codes. Try again in ${Math.ceil(lockoutSecs / 60)} minute(s).`,
        };
      }
      if (!options.totpCode) {
        return {
          success: false,
          requiresTotp: true,
          message: 'Enter your 6-digit Authenticator TOTP code to finish signing in.',
        };
      }
      if (!(await this.useTotpCode(account.id, account.totpSecretEncrypted, options.totpCode))) {
        const { lockedNow, lockMinutes } = await this.recordFailedLogin(lockKey);
        await safeLogAuditEvent({
          tenantId: account.memberships[0]?.tenantId ?? null,
          actorId: account.id,
          actorType: 'USER',
          action: lockedNow ? 'LOGIN_LOCKED' : 'LOGIN_FAILED',
          resourceType: 'AUTH',
          resourceId: account.email,
          ipAddress: client.ipAddress,
          metadata: { method: authMethod, reason: 'wrong authenticator code', ...(lockedNow ? { lockoutMinutes: lockMinutes } : {}) },
        });
        return lockedNow
          ? { success: false, message: `Too many wrong codes. Try again in ${lockMinutes} minute(s).` }
          : { success: false, requiresTotp: true, message: 'Invalid or already used 6-digit TOTP code.' };
      }
      await this.clearFailedLogins(lockKey);
    }

    if (options.onProven) {
      await options.onProven();
      account = await load();
      if (!account) return { success: false, message: 'User account not found.' };
    }
    if (systemSettingsService.getBoolean('REQUIRE_TOTP_2FA') && !account.totpEnabled && !options.skipTotp) {
      return this.requireEnrollment(account, authMethod);
    }

    return this.startSession(
      account,
      needsTotp ? `${authMethod}_TOTP` : authMethod,
      client,
      needsTotp || options.provenAt === undefined ? new Date() : options.provenAt,
    );
  }

  private async refuseDeactivated(account: LoginUser, method: string, ipAddress?: string | null) {
    await safeLogAuditEvent({
      tenantId: account.memberships[0]?.tenantId ?? null,
      actorId: account.id,
      actorType: 'USER',
      action: 'LOGIN_BLOCKED_DEPROVISIONED',
      resourceType: 'AUTH',
      resourceId: account.email,
      ipAddress,
      metadata: { method, reason: account.scimActive ? 'suspended in every organization' : 'account deactivated' },
    });
    return { success: false as const, forbidden: true, message: DEACTIVATED_MESSAGE };
  }

  private async requireEnrollment(account: LoginUser, method: string) {
    const tenantId = account.memberships[0]?.tenantId ?? null;
    return {
      success: false as const,
      requiresTotpSetup: true,
      totpSetup: await this.startForcedEnrollment(account.id, tenantId, method),
      message: 'Administrator policy requires 📱 Authenticator App 2FA. Scan the QR code and verify your 6-digit code to continue.',
    };
  }

  /** Every caller has refused deactivated accounts before it gets here. */
  private async startSession(
    user: LoginUser,
    authMethod: string,
    client: ClientInfo,
    provenAt: Date | null = new Date(),
  ) {
    let orgs = await this.getUserOrganizations(user.id);
    if (orgs.length === 0) {
      const name = user.email.split('@')[0];
      await prisma.tenant.create({
        data: {
          name: `${name} Workspace`,
          slug: `${slugifyName(name, 'workspace')}-${randomBytes(3).toString('hex')}`,
          settings: { defaultRegion: 'us-east-1' },
          memberships: { create: { userId: user.id, role: 'OWNER' } },
        },
      });
      orgs = await this.getUserOrganizations(user.id);
    }

    // The oldest organization that is open to them
    const oldest = user.memberships.find(membership => orgs.some(org => org.id === membership.tenantId));
    const primaryOrg = orgs.find(org => org.id === oldest?.tenantId) ?? orgs[0];
    const { session, refreshJti } = await sessionManagerService.createSession({
      userId: user.id,
      tenantId: primaryOrg.id,
      authMethod,
      epoch: user.tokenEpoch,
      reauthenticatedAt: provenAt,
      ipAddress: client.ipAddress,
      userAgent: client.userAgent,
    });

    await safeLogAuditEvent({
      tenantId: primaryOrg.id,
      actorId: user.id,
      actorType: 'USER',
      action: 'LOGIN',
      resourceType: 'AUTH',
      resourceId: user.id,
      ipAddress: client.ipAddress,
      metadata: { method: authMethod, email: user.email, recoveryCodeUsed: authMethod === 'RECOVERY_CODE' },
    });
    logger.audit('User logged in', { userId: user.id, tenantId: primaryOrg.id, method: authMethod });

    return {
      success: true,
      message: 'Login successful',
      ...this.issueTokens(session, refreshJti, primaryOrg.id),
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        jobTitle: user.jobTitle,
        department: user.department,
        phone: user.phone,
        timezone: user.timezone || 'UTC',
        bio: user.bio,
        avatarIcon: user.avatarIcon,
        avatarUrl: user.avatarUrl,
        totpEnabled: user.totpEnabled,
        mustSetupTotp: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA') && !user.totpEnabled,
        isPlatformAdmin: user.isPlatformAdmin,
        role: primaryOrg.role.toLowerCase(),
        customRoleId: primaryOrg.customRoleId,
        customRoleName: primaryOrg.customRoleName,
        permissions: primaryOrg.permissions,
        tenantId: primaryOrg.id,
        mustChangePassword: user.mustChangePassword,
      },
      tenants: orgs,
    };
  }

  /** Sign tokens for a session. Neither can outlive the session itself. */
  private issueTokens(session: UserSession, refreshJti: string, tenantId: string): IssuedTokens {
    return {
      ...this.issueAccessToken(session, tenantId),
      refreshToken: signToken(
        'refresh',
        { sub: session.userId, sid: session.id, jti: refreshJti },
        (session.expiresAt.getTime() - Date.now()) / 1000,
      ).token,
      sessionExpiresAt: session.expiresAt,
    };
  }

  private issueAccessToken(session: UserSession, tenantId: string): { accessToken: string; expiresIn: number } {
    const ttlMinutes = Math.min(1440, Math.max(5, systemSettingsService.getNumber('ACCESS_TOKEN_TTL_MINUTES')));
    const sessionSeconds = Math.floor((session.expiresAt.getTime() - Date.now()) / 1000);
    const expiresIn = Math.max(1, Math.min(ttlMinutes * 60, sessionSeconds));
    const { token } = signToken(
      'access',
      { sub: session.userId, sid: session.id, tenantId, epoch: session.epoch },
      expiresIn,
    );
    return { accessToken: token, expiresIn };
  }

  async refreshAccessToken(
    refreshToken: string,
    client?: ClientInfo,
    preferredTenantId?: string,
  ): Promise<
    | ({ success: true; tenantId: string; message: string } & IssuedTokens)
    | { success: false; retry: boolean; message: string }
  > {
    const failed = (message: string, retry = false) => ({ success: false as const, retry, message });

    const claims = verifyToken('refresh', refreshToken);
    if (!claims) return failed('Invalid or expired refresh token');

    const outcome = await sessionManagerService.rotateRefreshToken({
      sessionId: claims.sid,
      userId: claims.sub,
      refreshJti: claims.jti,
      ipAddress: client?.ipAddress,
      userAgent: client?.userAgent,
    });
    if (!outcome.ok) {
      if (outcome.reason === 'superseded') return failed('This session was just renewed by another request.', true);
      if (outcome.reason === 'reused') return failed('Session ended for security reasons. Please sign in again.');
      return failed(SESSION_PROBLEM_MESSAGES[outcome.reason]);
    }

    const { session, refreshJti } = outcome;
    const user = await prisma.user.findUnique({
      where: { id: session.userId },
      select: {
        tokenEpoch: true,
        scimActive: true,
        memberships: { where: { suspendedAt: null }, select: { tenantId: true }, orderBy: { createdAt: 'asc' } },
      },
    });
    if (!user || !user.scimActive || session.epoch !== user.tokenEpoch) {
      const reason = user && !user.scimActive ? 'Account deactivated' : 'Security update';
      await sessionManagerService.revokeSession(session.id, session.userId, 'system', reason);
      return failed('Session invalidated after security update. Please sign in again.');
    }

    // Stay in the active organization; if that membership is gone, continue in another one.
    const isMember = (id?: string | null) => user.memberships.some(m => m.tenantId === id);
    const activeTenantId = isMember(session.tenantId) ? session.tenantId : user.memberships[0]?.tenantId;
    if (!activeTenantId) {
      await sessionManagerService.revokeSession(session.id, session.userId, 'system', 'No organization left');
      return failed('You are no longer a member of any organization. Please sign in again.');
    }
    if (activeTenantId !== session.tenantId) {
      await sessionManagerService.setActiveTenant(session.id, session.userId, activeTenantId);
    }
    // Browser tabs share the session but may each work in a different organization.
    const tenantId = preferredTenantId && isMember(preferredTenantId) ? preferredTenantId : activeTenantId;

    return {
      success: true,
      message: 'Token refreshed successfully',
      tenantId,
      ...this.issueTokens(session, refreshJti, tenantId),
    };
  }

  async logout(refreshToken: string | undefined, actor?: { userId: string; sessionId: string; tenantId?: string }): Promise<void> {
    const claims = verifyToken('refresh', refreshToken);
    const session = actor ?? (claims ? { userId: claims.sub, sessionId: claims.sid, tenantId: undefined } : null);
    if (!session) return;
    const ended = await sessionManagerService.revokeSession(
      session.sessionId,
      session.userId,
      session.userId,
      'User signed out',
    );
    if (!ended) return;
    await safeLogAuditEvent({
      tenantId: session.tenantId || null,
      actorId: session.userId,
      actorType: 'USER',
      action: 'LOGOUT',
      resourceType: 'AUTH',
      resourceId: session.userId,
      metadata: { revoked: true },
    });
  }

  /**
   * Prove again who is sitting at this session. Needed before actions for the whole installation
   * and before changing the ways to sign in. People who sign in through an identity provider do it
   * there instead, which starts a new session.
   */
  async reauthenticate(
    params: { userId: string; sessionId: string; tenantId?: string },
    input: { password?: string; emailCode?: string; totpCode?: string },
  ): Promise<{ success: boolean; message: string }> {
    const user = await prisma.user.findUnique({ where: { id: params.userId }, select: PROOF_FIELDS });
    if (!user) return { success: false, message: 'User not found' };

    const lockoutSecs = await this.getLockoutRemainingSeconds(user.email);
    if (lockoutSecs > 0) {
      return { success: false, message: `Too many failed attempts. Try again in ${Math.ceil(lockoutSecs / 60)} minute(s).` };
    }

    const proofs = listIdentityProofs(user);
    const provesFirstFactor = async (): Promise<IdentityProof | null> => {
      if (input.password) {
        if (proofs.includes('password') && (await bcrypt.compare(input.password, user.password))) return 'password';
        if (proofs.includes('directory') && (await ldapDirectory.verifyPassword(user.externalSubject, input.password))) {
          return 'directory';
        }
        return null;
      }
      if (input.emailCode && proofs.includes('email_code') && this.matchesEmailedOtp(user.email, input.emailCode)) {
        this.otpStore.delete(user.email);
        return 'email_code';
      }
      return proofs.includes('authenticator') ? 'authenticator' : null;
    };
    const method = await provesFirstFactor();
    const verified =
      method !== null &&
      (!user.totpEnabled || (await this.useTotpCode(user.id, user.totpSecretEncrypted, input.totpCode)));
    const provenAt = verified
      ? await sessionManagerService.markReauthenticated(params.sessionId, user.id)
      : null;

    await safeLogAuditEvent({
      tenantId: params.tenantId || null,
      actorId: user.id,
      actorType: 'USER',
      action: provenAt ? 'REAUTHENTICATED' : 'REAUTHENTICATION_FAILED',
      resourceType: 'AUTH',
      resourceId: user.id,
      metadata: { withTotp: user.totpEnabled, ...(method ? { method } : {}) },
    });
    if (!provenAt) {
      await this.recordFailedLogin(user.email);
      const wrong = input.password || proofs.includes('password') ? 'Wrong password' : 'Wrong code';
      return {
        success: false,
        message: user.totpEnabled ? `${wrong}, or the 6-digit code is invalid or was already used.` : `${wrong}.`,
      };
    }
    await this.clearFailedLogins(user.email);
    return { success: true, message: 'Identity confirmed' };
  }

  // ─── Organizations and members ─────────────────────────────────────────────

  /**
   * Create a new Organization for the authenticated user.
   */
  async createOrganization(
    userId: string,
    name: string,
    defaultProjectName?: string,
    opts?: { description?: string; icon?: string; imageUrl?: string },
  ) {
    const projName = defaultProjectName?.trim() || 'Project A';
    const { org, project } = await prisma.$transaction(async tx => {
      const org = await tx.tenant.create({
        data: {
          name: name.trim(),
          slug: `${slugifyName(name, 'org')}-${randomBytes(3).toString('hex')}`,
          description: opts?.description?.trim() || null,
          icon: opts?.icon?.trim() || '🏢',
          imageUrl: opts?.imageUrl?.trim() || null,
          settings: { defaultRegion: 'us-east-1' },
          memberships: { create: { userId, role: 'OWNER' } },
        },
      });
      const project = await tx.project.create({
        data: {
          name: projName,
          slug: `${slugifyName(projName, 'project')}-${randomBytes(2).toString('hex')}`,
          description: 'Default project',
          environmentDefaults: ['development', 'quality', 'staging', 'production'],
          tenantId: org.id,
          memberships: { create: { userId, role: 'ADMIN' } },
        },
      });
      return { org, project };
    });

    await safeLogAuditEvent({
      tenantId: org.id,
      projectId: project.id,
      actorId: userId,
      actorType: 'USER',
      action: 'ORG_CREATE',
      resourceType: 'ORGANIZATION',
      resourceId: org.id,
      metadata: { name: org.name, defaultProject: project.name },
    });

    return {
      id: org.id,
      name: org.name,
      slug: org.slug,
      description: org.description,
      icon: org.icon,
      imageUrl: org.imageUrl,
      role: 'OWNER',
      projects: [
        {
          id: project.id,
          name: project.name,
          slug: project.slug,
          description: project.description,
          environmentDefaults: project.environmentDefaults,
          metadata: project.metadata,
          secretCount: 0,
          memberCount: 1,
          role: 'ADMIN',
        },
      ],
    };
  }

  /** Make another organization the active one of this session and issue an access token for it. */
  async switchTenant(
    userId: string,
    sessionId: string,
    targetTenantId: string,
  ): Promise<{
    success: boolean;
    message: string;
    accessToken?: string;
    expiresIn?: number;
    organization?: Awaited<ReturnType<AuthService['getUserOrganizations']>>[number];
  }> {
    const organization = (await this.getUserOrganizations(userId)).find(org => org.id === targetTenantId);
    if (!organization) {
      return { success: false, message: 'You are not a member of this organization.' };
    }
    const session = await sessionManagerService.setActiveTenant(sessionId, userId, targetTenantId);
    if (!session) {
      return { success: false, message: SESSION_PROBLEM_MESSAGES.revoked };
    }

    await safeLogAuditEvent({
      tenantId: targetTenantId,
      actorId: userId,
      actorType: 'USER',
      action: 'ORG_SWITCH',
      resourceType: 'ORGANIZATION',
      resourceId: targetTenantId,
      metadata: { role: organization.role },
    });
    logger.audit('Organization switched', { userId, tenantId: targetTenantId });
    return {
      success: true,
      message: 'Switched organization context successfully',
      ...this.issueAccessToken(session, targetTenantId),
      organization,
    };
  }

  /**
   * Add somebody to an organization, creating the account if needed. The grant is checked before
   * anything is written; account and membership are created together or not at all.
   */
  async inviteUserToTenant(
    inviterUserId: string,
    tenantId: string,
    invite: {
      email: string;
      role?: string;
      customRoleId?: string | null;
      grantedPermissions?: string[];
      revokedPermissions?: string[];
      password?: string;
      confirmExistingAccount?: boolean;
    },
  ): Promise<{ success: boolean; forbidden?: boolean; code?: 'EXISTING_ACCOUNT'; message: string; userId?: string }> {
    const emailLower = invite.email.toLowerCase().trim();

    const grant = await resolveRoleGrant(tenantId, invite);
    if (!grant) {
      return { success: false, message: 'Selected custom role was not found in this organization.' };
    }
    const decision = canGrantAccess(await loadMemberAuthority(inviterUserId, tenantId), grant);
    if (!decision.allowed) {
      await safeLogAuditEvent({
        tenantId,
        actorId: inviterUserId,
        actorType: 'USER',
        action: 'MEMBER_INVITE_DENIED',
        resourceType: 'ORGANIZATION_MEMBER',
        resourceId: emailLower,
        metadata: { role: grant.role, customRoleName: grant.customRoleName, reason: decision.reason },
      });
      return { success: false, forbidden: true, message: decision.reason };
    }

    const existingUser = await prisma.user.findUnique({ where: { email: emailLower }, select: { id: true } });
    if (existingUser) {
      const membership = await prisma.userTenant.findUnique({
        where: { userId_tenantId: { userId: existingUser.id, tenantId } },
        select: { id: true },
      });
      if (membership) return { success: false, message: 'User is already a member of this organization.' };
      const warning = invite.confirmExistingAccount ? null : await outsideAccountWarning(emailLower, tenantId);
      if (warning) return { success: false, code: 'EXISTING_ACCOUNT', message: warning };
    } else if (!invite.password) {
      return {
        success: false,
        message: `No registered user found with email ${emailLower}. Provide a temporary password to create the account.`,
      };
    }

    let passwordHash = '';
    if (!existingUser) {
      const pwdErr = this.validatePasswordPolicy(invite.password, 'Password');
      if (pwdErr) return { success: false, message: pwdErr };
      passwordHash = await bcrypt.hash(invite.password as string, BCRYPT_ROUNDS);
    }

    const userId = await prisma.$transaction(async tx => {
      const id =
        existingUser?.id ??
        (
          await tx.user.create({
            // Recovery codes are created by the new member, who is the only one to see them
            data: { email: emailLower, password: passwordHash, mustChangePassword: true, homeTenantId: tenantId },
            select: { id: true },
          })
        ).id;
      await tx.userTenant.create({
        data: {
          userId: id,
          tenantId,
          role: grant.role as Role,
          customRoleId: grant.customRoleId,
          grantedPermissions: grant.grantedPermissions,
          revokedPermissions: grant.revokedPermissions,
        },
      });
      return id;
    });

    await safeLogAuditEvent({
      tenantId,
      actorId: inviterUserId,
      actorType: 'USER',
      action: 'MEMBER_INVITE',
      resourceType: 'ORGANIZATION_MEMBER',
      resourceId: userId,
      metadata: {
        email: emailLower,
        role: grant.role,
        ...(grant.customRoleName ? { customRoleName: grant.customRoleName } : {}),
        ...(grant.grantedPermissions.length > 0 ? { grantedPermissions: grant.grantedPermissions } : {}),
        ...(grant.revokedPermissions.length > 0 ? { revokedPermissions: grant.revokedPermissions } : {}),
      },
    });
    logger.audit('User invited to organization', {
      invitedBy: inviterUserId,
      inviteeId: userId,
      tenantId,
      role: grant.role,
    });

    return {
      success: true,
      message: `User ${emailLower} added to organization with role ${grant.customRoleName || grant.role}.`,
      userId,
    };
  }

  // ─── Emailed login codes ───────────────────────────────────────────────────

  /**
   * Send OTP via email (or API log strictly in development mode).
   */
  async sendOTP(
    email: string,
    meta?: { ipAddress?: string },
  ): Promise<{ success: boolean; forbidden?: boolean; message: string }> {
    const emailLower = email.toLowerCase().trim();
    if (!systemSettingsService.getBoolean('ALLOW_OTP_LOGIN')) {
      this.otpStore.delete(emailLower);
      await safeLogAuditEvent({
        tenantId: null,
        actorId: 'anonymous',
        actorType: 'USER',
        action: 'OTP_LOGIN_BLOCKED',
        resourceType: 'AUTH',
        resourceId: emailLower,
        ipAddress: meta?.ipAddress,
        metadata: { endpoint: '/api/v1/auth/otp/send', reason: 'ALLOW_OTP_LOGIN is disabled' },
      });
      return { success: false, forbidden: true, message: 'Email OTP login is disabled by System Settings.' };
    }

    const smtpConfigured = systemSettingsService.buildSmtpTransport().configured;
    if (config.IS_PRODUCTION && !smtpConfigured) {
      return {
        success: false,
        message: 'Production mode sends login OTP via email only, and SMTP is not configured yet. Sign in with password or recovery code and configure SMTP in Settings.',
      };
    }

    const user = await prisma.user.findUnique({
      where: { email: emailLower },
      select: LOGIN_USER_FIELDS,
    });
    // Neither the answer nor its timing tells whether the account exists or is switched off.
    if (user && !isDeactivated(user)) {
      void this.deliverOtp(user.id, emailLower, user.memberships[0]?.tenantId || null);
    }

    return {
      success: true,
      message: smtpConfigured
        ? `If an account exists for ${emailLower}, an OTP has been sent to that email.`
        : `Development mode: if an account exists for ${emailLower}, an OTP was generated (check API logs).`,
    };
  }

  private async deliverOtp(userId: string, emailLower: string, tenantId: string | null): Promise<void> {
    const otpMinutes = Math.max(1, systemSettingsService.getNumber('OTP_EXPIRY_MINUTES'));
    const otp = randomInt(0, 1_000_000).toString().padStart(6, '0');
    this.pruneExpiredOtps();
    this.otpStore.set(emailLower, { otp, expires: new Date(Date.now() + otpMinutes * 60 * 1000) });

    const appName = systemSettingsService.get('APP_NAME');
    let delivery: string;
    try {
      const result = await this.emailService.send(
        {
          to: emailLower,
          subject: `Your ${appName} login code`,
          text: `Your ${appName} OTP is: ${otp}. Valid for ${otpMinutes} minutes.`,
          html: `<p>Your ${appName} OTP is: <strong>${otp}</strong></p><p>Valid for ${otpMinutes} minutes.</p>`,
        },
        { otp },
      );
      delivery = result.sentViaSmtp ? 'smtp' : result.printedInLog ? 'dev_log' : 'not_delivered';
    } catch (err) {
      delivery = 'failed';
      logger.error('[Auth] Login code could not be delivered', {
        error: err instanceof Error ? err.message : 'unknown',
      });
    }
    await safeLogAuditEvent({
      tenantId,
      actorId: userId,
      actorType: 'USER',
      action: 'OTP_SEND',
      resourceType: 'AUTH',
      resourceId: userId,
      metadata: { email: emailLower, delivery },
    });
  }

  private matchesEmailedOtp(emailLower: string, code: string): boolean {
    const pending = this.otpStore.get(emailLower);
    if (!pending) return false;
    if (pending.expires.getTime() < Date.now()) {
      this.otpStore.delete(emailLower);
      return false;
    }
    return sameText(pending.otp, code.trim());
  }

  private pruneExpiredOtps(): void {
    const now = Date.now();
    for (const [email, value] of this.otpStore.entries()) {
      if (value.expires.getTime() <= now) this.otpStore.delete(email);
    }
  }

  // ─── Recovery codes ────────────────────────────────────────────────────────

  private async findRecoveryCode(hashes: string[] | undefined, code: string): Promise<string | null> {
    const normalized = normalizeRecoveryCode(code);
    // 16 characters, or 8 for codes issued by earlier versions
    if (!/^([0-9A-F]{16}|[0-9A-F]{8})$/.test(normalized)) return null;
    // Always the same number of comparisons, whether the account exists and however many codes are left
    const stored = hashes ?? [];
    let match: string | null = null;
    for (const hash of [...stored, ...UNKNOWN_USER_CODE_HASHES.slice(stored.length)]) {
      if ((await bcrypt.compare(normalized, hash)) && stored.includes(hash)) match = hash;
    }
    return match;
  }

  /** Removes the code in one statement, so it works once even if two requests arrive together. */
  private async consumeRecoveryCode(userId: string, hash: string): Promise<boolean> {
    const removed = await prisma.$executeRaw`
      UPDATE "User" SET "recoveryCodes" = array_remove("recoveryCodes", ${hash})
      WHERE "id" = ${userId} AND ${hash} = ANY("recoveryCodes")`;
    if (removed === 1) logger.audit('Recovery code used', { userId });
    return removed === 1;
  }

  async regenerateRecoveryCodes(userId: string, tenantId?: string): Promise<string[]> {
    const recovery = await createRecoveryCodes();
    const user = await prisma.user.update({
      where: { id: userId },
      data: { recoveryCodes: recovery.hashes },
      select: { id: true, email: true },
    });

    await safeLogAuditEvent({
      tenantId: tenantId || null,
      actorId: userId,
      actorType: 'USER',
      action: 'RECOVERY_CODES_REGENERATE',
      resourceType: 'USER',
      resourceId: userId,
      metadata: {},
    });
    await this.notifyUser(user, tenantId || null, {
      kind: 'RECOVERY_CODES_REGENERATED',
      subject: 'New recovery codes were created',
      text: 'New recovery codes were created for your account. The previous codes no longer work.',
    });
    return recovery.codes;
  }

  // ─── Authenticator (TOTP) ──────────────────────────────────────────────────

  private encryptTotpSecret(userId: string, secretBase32: string): string {
    return JSON.stringify(encryptionService.encrypt(secretBase32, encryptionContext.totp(userId)));
  }

  private decryptStoredTotpSecret(userId: string, raw: string | null | undefined): string | null {
    if (!raw) return null;
    try {
      const res = encryptionService.decrypt(JSON.parse(raw), encryptionContext.totp(userId));
      return res.keyValid ? res.decryptedData : null;
    } catch {
      return null;
    }
  }

  /** Check a code against the active authenticator. Each code is accepted once. */
  private async useTotpCode(userId: string, stored: string | null, code: string | undefined): Promise<boolean> {
    const secret = this.decryptStoredTotpSecret(userId, stored);
    const step = secret && code ? matchTotpStep(secret, code) : null;
    if (step === null) return false;
    const accepted = await prisma.user.updateMany({
      where: {
        id: userId,
        totpEnabled: true,
        totpSecretEncrypted: stored,
        OR: [{ totpLastUsedStep: null }, { totpLastUsedStep: { lt: step } }],
      },
      data: { totpLastUsedStep: step },
    });
    return accepted.count === 1;
  }

  /**
   * Prepare a new authenticator. It is stored next to the active one, which keeps working until the
   * new one has been verified.
   */
  async initiateTotpSetup(userId: string, tenantId?: string | null, enrollJti: string | null = null) {
    const user = await prisma.user.findUniqueOrThrow({
      where: { id: userId },
      select: { id: true, email: true, totpEnabled: true },
    });

    const secret = generateTotpSecret();
    const issuer = systemSettingsService.get('APP_NAME');
    const otpauthUrl = buildOtpAuthUri(user.email, issuer, secret);
    const qrDataUrl = await generateOfflineQrDataUrl(otpauthUrl);

    await prisma.user.update({
      where: { id: user.id },
      data: {
        totpPendingSecretEncrypted: this.encryptTotpSecret(user.id, secret),
        totpPendingExpiresAt: new Date(Date.now() + TOTP_SETUP_MINUTES * 60 * 1000),
        totpEnrollJti: enrollJti,
      },
    });

    await safeLogAuditEvent({
      tenantId: tenantId || null,
      actorId: user.id,
      actorType: 'USER',
      action: 'TOTP_SETUP_INITIATED',
      resourceType: 'USER',
      resourceId: user.id,
      metadata: { email: user.email, replacesActive: user.totpEnabled },
    });

    return { secret, otpauthUrl, qrDataUrl };
  }

  async cancelTotpSetup(userId: string): Promise<void> {
    await prisma.user.update({
      where: { id: userId },
      data: { totpPendingSecretEncrypted: null, totpPendingExpiresAt: null, totpEnrollJti: null },
    });
  }

  /** Verify the pending authenticator and make it the active one in a single update. */
  private async activatePendingTotp(
    userId: string,
    code: string,
    enrollJti?: string,
  ): Promise<{ ok: true; tokenEpoch: number; replaced: boolean; email: string } | { ok: false; message: string }> {
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        email: true,
        totpEnabled: true,
        totpPendingSecretEncrypted: true,
        totpPendingExpiresAt: true,
        totpEnrollJti: true,
      },
    });
    const pending = user?.totpPendingSecretEncrypted;
    const now = new Date();
    if (
      !user ||
      !pending ||
      !user.totpPendingExpiresAt ||
      user.totpPendingExpiresAt <= now ||
      (enrollJti !== undefined && user.totpEnrollJti !== enrollJti)
    ) {
      return { ok: false, message: 'This authenticator setup has expired or was already used. Start it again.' };
    }

    const secret = this.decryptStoredTotpSecret(user.id, pending);
    const step = secret ? matchTotpStep(secret, code) : null;
    if (step === null) {
      return { ok: false, message: 'Invalid 6-digit verification code. Check your authenticator clock.' };
    }

    const swapped = await prisma.user.updateMany({
      where: {
        id: user.id,
        totpPendingSecretEncrypted: pending,
        totpPendingExpiresAt: { gt: now },
        ...(enrollJti !== undefined ? { totpEnrollJti: enrollJti } : {}),
      },
      data: {
        totpSecretEncrypted: pending,
        totpEnabled: true,
        totpLastUsedStep: step,
        totpPendingSecretEncrypted: null,
        totpPendingExpiresAt: null,
        totpEnrollJti: null,
        tokenEpoch: { increment: 1 },
        tokensValidAfter: now,
      },
    });
    if (swapped.count !== 1) {
      return { ok: false, message: 'This authenticator setup has expired or was already used. Start it again.' };
    }
    const { tokenEpoch } = await prisma.user.findUniqueOrThrow({
      where: { id: user.id },
      select: { tokenEpoch: true },
    });
    return { ok: true, tokenEpoch, replaced: user.totpEnabled, email: user.email };
  }

  private async afterTotpActivation(
    userId: string,
    activation: { replaced: boolean; email: string },
    tenantId: string | null,
    metadata: Record<string, unknown> = {},
  ): Promise<void> {
    await safeLogAuditEvent({
      tenantId,
      actorId: userId,
      actorType: 'USER',
      action: activation.replaced ? 'TOTP_REPLACED' : 'TOTP_ENABLED',
      resourceType: 'USER',
      resourceId: userId,
      metadata: { email: activation.email, ...metadata },
    });
    await this.notifyUser({ id: userId, email: activation.email }, tenantId, {
      kind: activation.replaced ? 'TOTP_REPLACED' : 'TOTP_ENABLED',
      subject: activation.replaced ? 'Your authenticator app was replaced' : 'An authenticator app was added',
      text: activation.replaced
        ? 'The authenticator app of your account was replaced. The previous one no longer works and all other sessions were signed out. If this was not you, contact your administrator right away.'
        : 'An authenticator app was added to your account and all other sessions were signed out. If this was not you, contact your administrator right away.',
    });
  }

  /** Finish a setup from a signed-in session. Every other session is signed out. */
  async enableTotp(
    userId: string,
    code: string,
    tenantId: string,
    meta: SessionMeta,
  ): Promise<{ success: boolean; message: string } & Partial<IssuedTokens>> {
    const activation = await this.activatePendingTotp(userId, code);
    if (!activation.ok) return { success: false, message: activation.message };

    await sessionManagerService.revokeAllActiveForUser(userId, userId, 'Authenticator changed', {
      exceptSessionId: meta.sessionId,
    });
    await this.afterTotpActivation(userId, activation, tenantId);
    return {
      success: true,
      message: activation.replaced
        ? 'Authenticator replaced. The previous one no longer works and other sessions were signed out.'
        : 'Authenticator 2FA enabled and other sessions signed out.',
      ...(await this.renewSessionTokens(userId, tenantId, activation.tokenEpoch, meta)),
    };
  }

  private async startForcedEnrollment(userId: string, tenantId: string | null, method: string) {
    const jti = randomUUID();
    const setup = await this.initiateTotpSetup(userId, tenantId, jti);
    const { token } = signToken('totp_enroll', { sub: userId, jti, method }, TOTP_SETUP_MINUTES * 60);
    return { ...setup, enrollToken: token };
  }

  /** Finish the enrollment required at sign-in. The enrollment token is good for this once and nothing else. */
  async completeForcedTotpEnrollment(enrollToken: string, code: string, client?: ClientInfo) {
    const claims = verifyToken('totp_enroll', enrollToken);
    if (!claims) {
      return { success: false, message: 'Enrollment session expired. Please sign in again.' };
    }

    // The account may have been switched off since the first factor was checked
    const account = await prisma.user.findUnique({ where: { id: claims.sub }, select: LOGIN_USER_FIELDS });
    if (account && isDeactivated(account)) {
      return this.refuseDeactivated(account, claims.method ?? 'PASSWORD', client?.ipAddress);
    }

    const activation = await this.activatePendingTotp(claims.sub, code, claims.jti);
    if (!activation.ok) return { success: false, message: activation.message };

    const user = await prisma.user.findUniqueOrThrow({ where: { id: claims.sub }, select: LOGIN_USER_FIELDS });
    await sessionManagerService.revokeAllActiveForUser(user.id, user.id, 'Authenticator changed');
    await this.afterTotpActivation(user.id, activation, user.memberships[0]?.tenantId || null, {
      enforcedPolicy: true,
    });
    return this.startSession(user, `${claims.method ?? 'PASSWORD'}_TOTP_ENROLL`, client || {});
  }

  /**
   * Turning the second factor off takes both factors. Accounts without a password here prove the first
   * one like for every other sensitive change, which the caller has checked (`confirmed`).
   */
  async disableTotp(
    userId: string,
    input: { password?: string; code: string; confirmed?: boolean },
    tenantId: string,
    meta: SessionMeta,
  ): Promise<{ success: boolean; needsConfirmation?: boolean; message: string } & Partial<IssuedTokens>> {
    if (systemSettingsService.getBoolean('REQUIRE_TOTP_2FA')) {
      return {
        success: false,
        message: 'Cannot disable Authenticator App 2FA while System Settings enforces REQUIRE_TOTP_2FA for all users.',
      };
    }

    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, password: true, totpEnabled: true, totpSecretEncrypted: true },
    });
    if (!user) return { success: false, message: 'User not found' };
    if (!user.totpEnabled) return { success: false, message: 'Authenticator 2FA is not enabled.' };
    // Without a password here, signing in once more with the directory or provider takes its place
    const usesPassword = hasLocalPassword(user.password);
    if (!usesPassword && !input.confirmed) {
      return { success: false, needsConfirmation: true, message: 'Confirm your identity to continue' };
    }

    const lockoutSecs = await this.getLockoutRemainingSeconds(user.email);
    if (lockoutSecs > 0) {
      return { success: false, message: `Too many failed attempts. Try again in ${Math.ceil(lockoutSecs / 60)} minute(s).` };
    }

    const verified =
      (!usesPassword || (await bcrypt.compare(input.password || '', user.password))) &&
      (await this.useTotpCode(user.id, user.totpSecretEncrypted, input.code));
    if (!verified) {
      await this.recordFailedLogin(user.email);
      return {
        success: false,
        message: `Verification failed: ${usesPassword ? 'wrong password, or ' : ''}invalid or already used TOTP code.`,
      };
    }

    await sessionManagerService.revokeAllActiveForUser(user.id, user.id, 'Authenticator 2FA disabled', {
      exceptSessionId: meta.sessionId,
    });
    const updated = await prisma.user.update({
      where: { id: user.id },
      data: {
        totpEnabled: false,
        totpSecretEncrypted: null,
        totpPendingSecretEncrypted: null,
        totpPendingExpiresAt: null,
        totpEnrollJti: null,
        totpLastUsedStep: null,
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
      select: { tokenEpoch: true },
    });

    await safeLogAuditEvent({
      tenantId,
      actorId: user.id,
      actorType: 'USER',
      action: 'TOTP_DISABLED',
      resourceType: 'USER',
      resourceId: user.id,
      ipAddress: meta.ipAddress,
      metadata: { email: user.email },
    });
    await this.notifyUser(user, tenantId, {
      kind: 'TOTP_DISABLED',
      subject: 'Your authenticator app was turned off',
      text: 'Two-factor authentication was turned off for your account. If this was not you, contact your administrator right away.',
    });

    return {
      success: true,
      message: 'Authenticator 2FA disabled and other sessions invalidated.',
      ...(await this.renewSessionTokens(userId, tenantId, updated.tokenEpoch, meta)),
    };
  }

  // ─── Sessions and passwords ────────────────────────────────────────────────

  /** New credentials for the session that made a security change. Empty when it is no longer active. */
  private async renewSessionTokens(
    userId: string,
    tenantId: string,
    epoch: number,
    meta: SessionMeta,
  ): Promise<Partial<IssuedTokens>> {
    if (!meta.sessionId) return {};
    const renewed = await sessionManagerService.renewCurrentSession({
      sessionId: meta.sessionId,
      userId,
      tenantId,
      epoch,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
    });
    return renewed ? this.issueTokens(renewed.session, renewed.refreshJti, tenantId) : {};
  }

  async revokeAllSessions(
    userId: string,
    tenantId: string,
    meta: SessionMeta,
  ): Promise<{ success: boolean; revokedOtherCount: number; message: string } & Partial<IssuedTokens>> {
    const revokedOtherCount = await sessionManagerService.revokeAllActiveForUser(
      userId,
      userId,
      'User invoked Sign Out All Other Sessions (this account only)',
      { exceptSessionId: meta.sessionId },
    );

    const user = await prisma.user.update({
      where: { id: userId },
      data: {
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
      select: { id: true, email: true, tokenEpoch: true },
    });

    await safeLogAuditEvent({
      tenantId,
      actorId: user.id,
      actorType: 'USER',
      action: 'SESSIONS_REVOKED_ALL',
      resourceType: 'AUTH',
      resourceId: user.id,
      ipAddress: meta.ipAddress,
      metadata: {
        scope: 'SELF_USER_ONLY',
        email: user.email,
        revokedOtherSessions: revokedOtherCount,
        newEpoch: user.tokenEpoch,
      },
    });

    return {
      success: true,
      revokedOtherCount,
      message: revokedOtherCount > 0
        ? `Signed out ${revokedOtherCount} other session(s) for your account. This browser remains active.`
        : 'All prior tokens for your account were invalidated. This browser remains active.',
      ...(await this.renewSessionTokens(userId, tenantId, user.tokenEpoch, meta)),
    };
  }

  validatePasswordPolicy(password: string | undefined | null, label = 'Password'): string | null {
    const minPwdLen = Math.max(8, systemSettingsService.getNumber('MIN_PASSWORD_LENGTH'));
    if (!password || password.length < minPwdLen) {
      return `${label} must be at least ${minPwdLen} characters (configured by System Settings).`;
    }
    // bcrypt ignores everything after 72 bytes
    if (Buffer.byteLength(password, 'utf8') > BCRYPT_MAX_BYTES) {
      return `${label} must not be longer than ${BCRYPT_MAX_BYTES} bytes.`;
    }
    if (systemSettingsService.getBoolean('REQUIRE_STRONG_PASSWORD')) {
      const hasUpper = /[A-Z]/.test(password);
      const hasLower = /[a-z]/.test(password);
      const hasDigit = /\d/.test(password);
      const hasSymbol = /[^A-Za-z0-9]/.test(password);
      if (!hasUpper || !hasLower || !hasDigit || !hasSymbol) {
        return `${label} must include uppercase, lowercase, a numeric digit, and a special character (enforced by REQUIRE_STRONG_PASSWORD).`;
      }
    }
    return null;
  }

  async changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    tenantId: string,
    meta: SessionMeta,
  ): Promise<{ success: boolean; message: string } & Partial<IssuedTokens>> {
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, password: true },
    });
    if (!user) return { success: false, message: 'User not found' };
    if (!hasLocalPassword(user.password)) {
      return {
        success: false,
        message: 'Your account signs in through your organization’s identity provider and has no password here. Change it there.',
      };
    }

    const lockoutSecs = await this.getLockoutRemainingSeconds(user.email);
    if (lockoutSecs > 0) {
      return { success: false, message: `Too many failed attempts. Try again in ${Math.ceil(lockoutSecs / 60)} minute(s).` };
    }
    if (!(await bcrypt.compare(currentPassword, user.password))) {
      await this.recordFailedLogin(user.email);
      return { success: false, message: 'Current password is incorrect' };
    }
    const pwdErr = this.validatePasswordPolicy(newPassword, 'New password');
    if (pwdErr) return { success: false, message: pwdErr };
    if (newPassword === currentPassword) {
      return { success: false, message: 'The new password must differ from the current one.' };
    }

    await sessionManagerService.revokeAllActiveForUser(user.id, user.id, 'User password changed', {
      exceptSessionId: meta.sessionId,
    });
    const updated = await prisma.user.update({
      where: { id: user.id },
      data: {
        password: await bcrypt.hash(newPassword, BCRYPT_ROUNDS),
        mustChangePassword: false,
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
      select: { tokenEpoch: true },
    });

    await safeLogAuditEvent({
      tenantId,
      actorId: user.id,
      actorType: 'USER',
      action: 'PASSWORD_CHANGE',
      resourceType: 'USER',
      resourceId: user.id,
      ipAddress: meta.ipAddress,
      metadata: { email: user.email, invalidatedPriorSessions: true },
    });
    await this.notifyUser(user, tenantId, {
      kind: 'PASSWORD_CHANGED',
      subject: 'Your password was changed',
      text: 'The password of your account was changed and all other sessions were signed out. If this was not you, contact your administrator right away.',
    });

    return {
      success: true,
      message: 'Password updated and all previous sessions invalidated.',
      ...(await this.renewSessionTokens(userId, tenantId, updated.tokenEpoch, meta)),
    };
  }

  /** Set a temporary password for a member, if this organization is responsible for the account. */
  async resetUserPasswordByAdmin(
    actor: { userId: string; isPlatformAdmin: boolean },
    tenantId: string,
    targetUserId: string,
    tempPassword: string,
  ): Promise<{ success: boolean; status: number; message: string }> {
    const decision = await canResetMemberPassword(actor, tenantId, targetUserId);
    if (!decision.allowed) {
      await safeLogAuditEvent({
        tenantId,
        actorId: actor.userId,
        actorType: 'USER',
        action: 'MEMBER_PASSWORD_RESET_DENIED',
        resourceType: 'ORGANIZATION_MEMBER',
        resourceId: targetUserId,
        metadata: { reason: decision.reason },
      });
      return { success: false, status: decision.status, message: decision.reason };
    }
    const pwdErr = this.validatePasswordPolicy(tempPassword, 'Temporary password');
    if (pwdErr) return { success: false, status: 400, message: pwdErr };

    const targetUser = await prisma.user.update({
      where: { id: targetUserId },
      data: {
        password: await bcrypt.hash(tempPassword, BCRYPT_ROUNDS),
        mustChangePassword: true,
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
      select: { id: true, email: true },
    });
    await sessionManagerService.revokeAllActiveForUser(
      targetUserId,
      actor.userId,
      'Administrator reset temporary password',
    );

    await safeLogAuditEvent({
      tenantId,
      actorId: actor.userId,
      actorType: 'USER',
      action: 'MEMBER_PASSWORD_RESET',
      resourceType: 'ORGANIZATION_MEMBER',
      resourceId: targetUserId,
      metadata: { email: targetUser.email, invalidatedPriorSessions: true, byPlatformAdmin: actor.isPlatformAdmin },
    });
    await this.notifyUser(targetUser, tenantId, {
      kind: 'PASSWORD_RESET_BY_ADMIN',
      subject: 'An administrator reset your password',
      text: 'An administrator set a temporary password for your account and signed out all sessions. You have to choose a new password at your next sign-in.',
    });

    return {
      success: true,
      status: 200,
      message: `Temporary password set for ${targetUser.email}. Prior sessions invalidated; must change password on next login.`,
    };
  }

  /** Tell the account owner about a security change, and record whether the message could be delivered. */
  async notifyUser(
    user: { id: string; email: string },
    tenantId: string | null,
    notice: { kind: string; subject: string; text: string },
  ): Promise<void> {
    const appName = systemSettingsService.get('APP_NAME');
    let delivery: 'smtp' | 'not_configured' | 'failed';
    try {
      const result = await this.emailService.send({
        to: user.email,
        subject: `${appName}: ${notice.subject}`,
        text: notice.text,
        html: `<p>${notice.text}</p>`,
      });
      delivery = result.sentViaSmtp ? 'smtp' : 'not_configured';
    } catch (err) {
      delivery = 'failed';
      logger.error('[Auth] Security notice could not be delivered', {
        kind: notice.kind,
        error: err instanceof Error ? err.message : 'unknown',
      });
    }
    await safeLogAuditEvent({
      tenantId,
      actorId: 'system',
      actorType: 'SYSTEM',
      action: 'SECURITY_NOTICE',
      resourceType: 'USER',
      resourceId: user.id,
      metadata: { kind: notice.kind, delivery },
    });
  }
}

export const authService = new AuthService();
