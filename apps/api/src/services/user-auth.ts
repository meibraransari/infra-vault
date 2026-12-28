/**
 * Auth Service — Multi-Organization Authentication & Workspace Provisioning
 *
 * Security Rules:
 * 1. Passwords hashed with bcrypt (12 rounds)
 * 2. JWTs include tenantId (Organization) + role from UserTenant for downstream RLS
 * 3. Refresh tokens are signed JWTs
 * 4. Supports Password login as well as OTP + Backup Recovery Codes
 * 5. All authentication events are recorded in the HMAC-chained AuditLog
 */

import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import nodemailer from 'nodemailer';
import { randomInt, randomBytes, randomUUID } from 'crypto';
import prisma from '../lib/prisma';
import { config } from '../config/env';
import { getRedisClient } from '../config/redis';
import { BUILTIN_ROLE_PERMISSIONS } from '../config/permissions';
import { logger } from '../utils/logger';
import { safeLogAuditEvent } from './audit.service';
import { systemSettingsService } from './system-settings.service';
import { builtinRolesService } from './builtin-roles.service';
import { sessionManagerService } from './session-manager.service';
import { encryptionService } from './encryption';
import {
  buildOtpAuthUri,
  generateOfflineQrDataUrl,
  generateTotpSecret,
  verifyTotpCode,
} from '../utils/totp';

// ─── Types ───────────────────────────────────────────────────────────────────

export interface UserCredentials {
  email: string;
  password: string;
}

export interface JWTPayload {
  sub: string;
  email: string;
  role: string;
  tenantId: string;
  permissions: string[];
  epoch?: number;
  exp?: number;
  iat?: number;
}

export interface AuthResponse {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
}

export interface OTPService {
  sendOTP(email: string): Promise<{ success: boolean; message: string; expiresAt?: Date }>;
  verifyOTP(email: string, otp: string): Promise<boolean>;
}

// ─── Email Service (SMTP via nodemailer when configured, else console fallback) ──

export class EmailService {
  async send(
    data: { to: string; subject: string; text: string; html: string },
    options?: { isSignup?: boolean },
  ): Promise<{ sentViaSmtp: boolean; printedInLog: boolean }> {
    const smtpHost = systemSettingsService.get('SMTP_HOST', '').trim();
    const isDev = !config.IS_PRODUCTION;
    const isSignup = Boolean(options?.isSignup);
    const consoleAllowedBySetting =
      config.PRINT_OTP_IN_LOG || systemSettingsService.getBoolean('OTP_CONSOLE_FALLBACK', true);

    let sentViaSmtp = false;
    if (smtpHost) {
      const port = systemSettingsService.getNumber('SMTP_PORT', 587);
      const secure = systemSettingsService.getBoolean('SMTP_SECURE', port === 465);
      const user = systemSettingsService.get('SMTP_USER', '').trim();
      const pass = systemSettingsService.get('SMTP_PASS', '');
      const from = systemSettingsService.get('SMTP_FROM', 'noreply@infravault.local').trim();

      const transporter = nodemailer.createTransport({
        host: smtpHost,
        port,
        secure,
        ...(user && pass ? { auth: { user, pass } } : {}),
      });

      await transporter.sendMail({
        from,
        to: data.to,
        subject: data.subject,
        text: data.text,
        html: data.html,
      });
      sentViaSmtp = true;
      logger.info('[EmailService] SMTP email sent', { to: data.to, host: smtpHost });
    }

    // Strict Security Policy:
    // OTP codes may ONLY be printed to API logs in `development` mode or during initial `signup`.
    // In `production`, login OTPs must NEVER be logged and must be delivered via SMTP mail only.
    const canPrintOtp = isDev || isSignup;
    let printedInLog = false;

    if (canPrintOtp && (!sentViaSmtp || isDev) && consoleAllowedBySetting) {
      const match = data.text.match(/OTP is: (\d{6})/);
      const code = match ? match[1] : 'unknown';
      const prefix = isSignup ? '[SIGNUP OTP]' : '[DEV OTP]';
      logger.info(`${prefix} Verification OTP for ${data.to}: ${code}`, {
        to: data.to,
        code,
        environment: config.NODE_ENV,
        context: isSignup ? 'signup' : 'login',
      });
      printedInLog = true;
    } else if (!sentViaSmtp && config.IS_PRODUCTION && !isSignup) {
      logger.warn('[EmailService] SMTP_HOST is not configured in production; login OTP was not printed to logs', {
        to: data.to,
      });
    }

    return { sentViaSmtp, printedInLog };
  }
}

// ─── Permission Matrix ──────────────────────────────────────────────────────

const ROLE_PERMISSIONS: Record<string, string[]> = BUILTIN_ROLE_PERMISSIONS;

function mapOrgRoleToJwtRole(orgRole: string): string {
  const upper = orgRole.toUpperCase();
  if (upper === 'OWNER') return 'owner';
  if (upper === 'ADMIN') return 'admin';
  if (upper === 'AUDITOR') return 'auditor';
  return 'viewer';
}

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

// ─── Auth Service ────────────────────────────────────────────────────────────

export class AuthService {
  private jwtSecret: string;
  private refreshSecret: string;
  private emailService: EmailService;
  private otpStore: Map<string, { otp: string; expires: Date }> = new Map();
  private signupOtpStore: Map<string, { otp: string; expires: Date }> = new Map();
  private failedLoginStore: Map<string, { count: number; lockedUntil?: number }> = new Map();
  private revokedJtiFallback: Map<string, number> = new Map();

  async revokeJti(jti: string, expUnix?: number): Promise<void> {
    if (!jti) return;
    const nowSec = Math.floor(Date.now() / 1000);
    const ttlSec = expUnix && expUnix > nowSec ? expUnix - nowSec : 7 * 24 * 3600;
    this.revokedJtiFallback.set(jti, (nowSec + ttlSec) * 1000);

    try {
      const client = await getRedisClient();
      if (client) {
        await client.set(`auth:revoked:jti:${jti}`, '1', { EX: ttlSec });
      }
    } catch {
      // in-memory fallback remains populated
    }
  }

  async isJtiRevoked(jti?: string): Promise<boolean> {
    if (!jti) return false;
    const memExp = this.revokedJtiFallback.get(jti);
    if (memExp) {
      if (memExp > Date.now()) return true;
      this.revokedJtiFallback.delete(jti);
    }

    try {
      const client = await getRedisClient();
      if (client) {
        const hit = await client.get(`auth:revoked:jti:${jti}`);
        if (hit) return true;
      }
    } catch {
      // ignore
    }
    return false;
  }

  async logoutSession(params: {
    accessToken?: string;
    refreshToken?: string;
    actorId: string;
    tenantId?: string | null;
  }): Promise<void> {
    const tokens: Array<{ raw?: string; secret: string }> = [
      { raw: params.accessToken, secret: this.jwtSecret },
      { raw: params.refreshToken, secret: this.refreshSecret },
    ];
    const revokedJtis: string[] = [];

    for (const item of tokens) {
      if (!item.raw) continue;
      try {
        const decoded = jwt.verify(item.raw, item.secret) as jwt.JwtPayload;
        if (decoded?.jti) {
          const jtiStr = String(decoded.jti);
          revokedJtis.push(jtiStr);
          await this.revokeJti(jtiStr, decoded.exp);
        }
      } catch {
        // Ignore already-expired or malformed token during logout
      }
    }

    await sessionManagerService.markRevokedByTokenJtis(revokedJtis, params.actorId, 'User signed out');

    await safeLogAuditEvent({
      tenantId: params.tenantId || null,
      actorId: params.actorId,
      actorType: 'USER',
      action: 'LOGOUT',
      resourceType: 'AUTH',
      resourceId: params.actorId,
      metadata: { revoked: true },
    });
  }

  private async getLockoutRemainingSeconds(emailLower: string): Promise<number> {
    const maxAttempts = systemSettingsService.getNumber('MAX_FAILED_LOGIN_ATTEMPTS', 5);
    if (maxAttempts <= 0) return 0;

    try {
      const client = await getRedisClient();
      if (client) {
        const lockKey = `auth:lock:${emailLower}`;
        const ttl = await client.ttl(lockKey);
        if (ttl > 0) return ttl;
        return 0;
      }
    } catch {
      // Fallback to in-memory store
    }

    const mem = this.failedLoginStore.get(emailLower);
    if (mem?.lockedUntil && mem.lockedUntil > Date.now()) {
      return Math.ceil((mem.lockedUntil - Date.now()) / 1000);
    }
    return 0;
  }

  private async recordFailedLogin(emailLower: string): Promise<{ lockedNow: boolean; lockMinutes: number }> {
    const maxAttempts = systemSettingsService.getNumber('MAX_FAILED_LOGIN_ATTEMPTS', 5);
    const lockMinutes = Math.max(1, systemSettingsService.getNumber('LOCKOUT_MINUTES', 15));
    if (maxAttempts <= 0) return { lockedNow: false, lockMinutes };

    try {
      const client = await getRedisClient();
      if (client) {
        const failKey = `auth:fail:${emailLower}`;
        const count = await client.incr(failKey);
        await client.expire(failKey, lockMinutes * 60);
        if (count >= maxAttempts) {
          await client.set(`auth:lock:${emailLower}`, '1', { EX: lockMinutes * 60 });
          await client.del(failKey);
          return { lockedNow: true, lockMinutes };
        }
        return { lockedNow: false, lockMinutes };
      }
    } catch {
      // Fallback to in-memory store
    }

    const current = this.failedLoginStore.get(emailLower) || { count: 0 };
    current.count += 1;
    if (current.count >= maxAttempts) {
      this.failedLoginStore.set(emailLower, {
        count: 0,
        lockedUntil: Date.now() + lockMinutes * 60 * 1000,
      });
      return { lockedNow: true, lockMinutes };
    }
    this.failedLoginStore.set(emailLower, current);
    return { lockedNow: false, lockMinutes };
  }

  private async clearFailedLogins(emailLower: string): Promise<void> {
    this.failedLoginStore.delete(emailLower);
    try {
      const client = await getRedisClient();
      if (client) {
        await client.del(`auth:fail:${emailLower}`);
        await client.del(`auth:lock:${emailLower}`);
      }
    } catch {
      // ignore
    }
  }

  constructor() {
    this.jwtSecret = config.JWT_SECRET;
    this.refreshSecret = config.JWT_REFRESH_SECRET;
    this.emailService = new EmailService();
  }

  /**
   * Check whether initial admin registration has been completed.
   */
  async isInitialized(): Promise<boolean> {
    const count = await prisma.user.count();
    return count > 0;
  }

  /**
   * Register the initial operator account (only allowed when no users exist yet).
   * Additional users are provisioned by an organization admin via Access & Roles.
   */
  async register(user: {
    email: string;
    password: string;
    otp?: string;
    tenantName?: string;
    organizationName?: string;
  }): Promise<{
    success: boolean;
    alreadyInitialized?: boolean;
    message: string;
    userId: string;
    tenantId?: string;
    projectId?: string;
    recoveryCodes?: string[];
  }> {
    const existingCount = await prisma.user.count();
    if (existingCount > 0) {
      return {
        success: false,
        alreadyInitialized: true,
        message: 'Initial registration is already complete. Contact an administrator to provision your account.',
        userId: '',
      };
    }

    const email = user.email.toLowerCase().trim();
    const pwdErr = this.validatePasswordPolicy(user.password, 'Password');
    if (pwdErr) {
      return {
        success: false,
        message: pwdErr,
        userId: '',
      };
    }

    // If a signup OTP was generated for this email or supplied by the user, verify it
    const pendingSignupOtp = this.signupOtpStore.get(email);
    if (pendingSignupOtp || user.otp) {
      if (!user.otp) {
        return {
          success: false,
          message: 'Please enter the 6-digit signup verification OTP sent for this email.',
          userId: '',
        };
      }
      if (!pendingSignupOtp || pendingSignupOtp.expires.getTime() < Date.now() || pendingSignupOtp.otp !== user.otp.trim()) {
        return {
          success: false,
          message: 'Invalid or expired signup verification OTP. Request a new signup code.',
          userId: '',
        };
      }
      this.signupOtpStore.delete(email);
    }

    const existing = await prisma.user.findUnique({ where: { email } });
    if (existing) {
      return {
        success: false,
        message: 'A user with this email already exists',
        userId: '',
      };
    }

    const hashedPassword = await bcrypt.hash(user.password, 12);

    const rawRecoveryCodes = Array.from({ length: 8 }, () =>
      randomBytes(4).toString('hex').toUpperCase(),
    );
    const hashedRecoveryCodes = await Promise.all(
      rawRecoveryCodes.map(code => bcrypt.hash(code, 10)),
    );

    const orgLabel = (user.organizationName || user.tenantName || '').trim() || 'Organization A';
    const orgSlugBase = slugifyName(orgLabel, 'organization-a');
    const uniqueSlug = `${orgSlugBase}-${Date.now().toString(36)}`;

    const tenant = await prisma.tenant.create({
      data: {
        name: orgLabel,
        slug: uniqueSlug,
        settings: { defaultRegion: 'us-east-1' },
      },
    });

    const newUser = await prisma.user.create({
      data: {
        email,
        password: hashedPassword,
        recoveryCodes: hashedRecoveryCodes,
      },
    });

    await prisma.userTenant.create({
      data: {
        userId: newUser.id,
        tenantId: tenant.id,
        role: 'OWNER',
      },
    });

    const defaultProject = await prisma.project.create({
      data: {
        name: 'Project A',
        slug: 'project-a',
        description: 'Default project',
        environmentDefaults: ['development', 'quality', 'staging', 'production'],
        tenantId: tenant.id,
      },
    });

    await prisma.projectMember.create({
      data: {
        userId: newUser.id,
        projectId: defaultProject.id,
        role: 'ADMIN',
      },
    });

    await safeLogAuditEvent({
      tenantId: tenant.id,
      projectId: defaultProject.id,
      actorId: newUser.id,
      actorType: 'USER',
      action: 'REGISTER',
      resourceType: 'USER',
      resourceId: newUser.id,
      metadata: { email, organizationName: tenant.name },
    });

    logger.audit('User registered', { userId: newUser.id, tenantId: tenant.id });

    return {
      success: true,
      message: 'User registered successfully. Save your recovery codes — they will NOT be shown again.',
      userId: newUser.id,
      tenantId: tenant.id,
      projectId: defaultProject.id,
      recoveryCodes: rawRecoveryCodes,
    };
  }

  /**
   * Fetch all organizations and accessible projects for a user.
   */
  async getUserOrganizations(userId: string) {
    const memberships = await prisma.userTenant.findMany({
      where: { userId },
      select: {
        role: true,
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
              select: {
                id: true,
                name: true,
                slug: true,
                description: true,
                environmentDefaults: true,
                metadata: true,
                createdAt: true,
                updatedAt: true,
                _count: {
                  select: {
                    secrets: { where: { isDeleted: false } },
                    memberships: true,
                  },
                },
                memberships: {
                  where: {
                    userId,
                    OR: [{ jitExpiresAt: null }, { jitExpiresAt: { gt: new Date() } }],
                  },
                  select: { role: true },
                },
              },
              orderBy: { createdAt: 'asc' },
            },
          },
        },
      },
      orderBy: { createdAt: 'asc' },
    });

    const overrideMap = await prisma.builtinRoleOverride
      .findMany({
        where: { tenantId: { in: memberships.map(m => m.tenant.id) } },
      })
      .then(rows => new Map(rows.map(r => [`${r.tenantId}:${r.roleKey}`, r.permissions])))
      .catch(() => new Map<string, string[]>());

    return memberships.map(m => {
      const customPerms = m.customRole?.permissions || [];
      const builtinPerms = overrideMap.get(`${m.tenant.id}:${m.role}`);
      const effectiveBuiltinPerms =
        builtinPerms && builtinPerms.length > 0
          ? builtinPerms
          : ROLE_PERMISSIONS[m.role] || ROLE_PERMISSIONS.USER;
      const effectivePerms = m.customRole ? customPerms : effectiveBuiltinPerms;
      const effectiveOrgRole = m.customRole ? m.customRole.baseRole : m.role;
      const isOrgAdmin =
        effectiveOrgRole === 'OWNER' ||
        effectiveOrgRole === 'ADMIN' ||
        effectiveOrgRole === 'AUDITOR' ||
        effectivePerms.includes('access_all_projects') ||
        effectivePerms.includes('manage_projects');
      const visibleProjects = m.tenant.projects
        .filter(p => isOrgAdmin || p.memberships.length > 0)
        .map(p => ({
          id: p.id,
          name: p.name,
          slug: p.slug,
          description: p.description,
          environmentDefaults: p.environmentDefaults,
          metadata: p.metadata,
          secretCount: p._count.secrets,
          memberCount: p._count.memberships,
          role:
            effectiveOrgRole === 'OWNER' || effectiveOrgRole === 'ADMIN' || effectivePerms.includes('manage_projects')
              ? 'ADMIN'
              : p.memberships[0]?.role || 'VIEWER',
          createdAt: p.createdAt,
          updatedAt: p.updatedAt,
        }));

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
        createdAt: m.tenant.createdAt,
        updatedAt: m.tenant.updatedAt,
        projects: visibleProjects,
      };
    });
  }

  /**
   * Login with Email + Password OR Email + OTP / Recovery Code.
   */
  async login(
    email: string,
    otpOrCredentials: string | { otp?: string; password?: string; totpCode?: string; ipAddress?: string; userAgent?: string },
  ): Promise<{
    success: boolean;
    forbidden?: boolean;
    requiresTotp?: boolean;
    requiresTotpSetup?: boolean;
    totpSetup?: { secret: string; otpauthUrl: string; qrDataUrl: string; enrollToken: string };
    accessToken?: string;
    refreshToken?: string;
    message: string;
    user?: {
      id: string;
      email: string;
      displayName?: string | null;
      jobTitle?: string | null;
      department?: string | null;
      phone?: string | null;
      timezone?: string | null;
      bio?: string | null;
      avatarIcon?: string | null;
      avatarUrl?: string | null;
      totpEnabled?: boolean;
      mustSetupTotp?: boolean;
      role: string;
      customRoleId?: string | null;
      customRoleName?: string | null;
      permissions?: string[];
      tenantId: string;
      mustChangePassword?: boolean;
    };
    tenants?: Awaited<ReturnType<AuthService['getUserOrganizations']>>;
  }> {
    const emailLower = email.toLowerCase().trim();
    const creds = typeof otpOrCredentials === 'string' ? { otp: otpOrCredentials } : otpOrCredentials;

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
        id: true,
        email: true,
        password: true,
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
        totpSecretEncrypted: true,
        mustChangePassword: true,
        memberships: {
          select: {
            tenantId: true,
            role: true,
            tenant: { select: { id: true, name: true, slug: true } },
          },
          orderBy: { createdAt: 'asc' },
        },
      },
    });

    if (!user) {
      return { success: false, message: 'Invalid credentials or user not found.' };
    }

    const requireTotpPolicy = systemSettingsService.getBoolean('REQUIRE_TOTP_2FA', false);
    let verified = false;
    let usedRecoveryCode = false;
    let authMethod: 'PASSWORD' | 'PASSWORD_TOTP' | 'OTP_OR_RECOVERY' | 'OTP_TOTP' = 'OTP_OR_RECOVERY';

    if (creds.password) {
      if (!systemSettingsService.getBoolean('ALLOW_PASSWORD_LOGIN', true)) {
        await safeLogAuditEvent({
          tenantId: user.memberships[0]?.tenantId || null,
          actorId: user.id,
          actorType: 'USER',
          action: 'PASSWORD_LOGIN_BLOCKED',
          resourceType: 'AUTH',
          resourceId: emailLower,
          ipAddress: creds.ipAddress,
          metadata: { reason: 'ALLOW_PASSWORD_LOGIN is disabled' },
        });
        return {
          success: false,
          forbidden: true,
          message: 'Password login is disabled by System Settings. Use OTP login instead.',
        };
      }
      authMethod = user.totpEnabled ? 'PASSWORD_TOTP' : 'PASSWORD';
      verified = await bcrypt.compare(creds.password, user.password);
      if (verified && user.totpEnabled && user.totpSecretEncrypted) {
        if (!creds.totpCode) {
          return {
            success: false,
            requiresTotp: true,
            message: 'Enter your 6-digit Authenticator TOTP code to finish signing in.',
          };
        }
        const totpSecret = this.decryptStoredTotpSecret(user.totpSecretEncrypted);
        if (!totpSecret || !verifyTotpCode(totpSecret, creds.totpCode)) {
          verified = false;
        }
      }
    } else if (creds.otp) {
      if (!systemSettingsService.getBoolean('ALLOW_OTP_LOGIN', true)) {
        this.otpStore.delete(emailLower);
        await safeLogAuditEvent({
          tenantId: user.memberships[0]?.tenantId || null,
          actorId: user.id,
          actorType: 'USER',
          action: 'OTP_LOGIN_BLOCKED',
          resourceType: 'AUTH',
          resourceId: emailLower,
          ipAddress: creds.ipAddress,
          metadata: { endpoint: '/api/v1/auth/login', reason: 'ALLOW_OTP_LOGIN is disabled' },
        });
        return {
          success: false,
          forbidden: true,
          message: 'OTP / Code login is disabled by System Settings. Sign in with Password.',
        };
      }
      authMethod = requireTotpPolicy && user.totpEnabled ? 'OTP_TOTP' : 'OTP_OR_RECOVERY';
      const otpCheck = await this.verifyOTPOrRecoveryCodeDetailed(emailLower, creds.otp);
      verified = otpCheck.valid;
      usedRecoveryCode = otpCheck.usedRecoveryCode;
      if (verified && !usedRecoveryCode && requireTotpPolicy && user.totpEnabled && user.totpSecretEncrypted) {
        if (!creds.totpCode) {
          return {
            success: false,
            requiresTotp: true,
            message: 'Authenticator App 2FA policy is active. Enter your 6-digit TOTP code to finish signing in.',
          };
        }
        const totpSecret = this.decryptStoredTotpSecret(user.totpSecretEncrypted);
        if (!totpSecret || !verifyTotpCode(totpSecret, creds.totpCode)) {
          verified = false;
        }
      }
    }

    if (!verified) {
      const lockState = await this.recordFailedLogin(emailLower);
      const primaryTenantId = user.memberships[0]?.tenantId || null;
      await safeLogAuditEvent({
        tenantId: primaryTenantId,
        actorId: user.id,
        actorType: 'USER',
        action: lockState.lockedNow ? 'LOGIN_LOCKED' : 'LOGIN_FAILED',
        resourceType: 'AUTH',
        resourceId: emailLower,
        ipAddress: creds.ipAddress,
        metadata: {
          method: authMethod,
          ...(creds.ipAddress ? { ipAddress: creds.ipAddress } : {}),
          ...(lockState.lockedNow ? { lockoutMinutes: lockState.lockMinutes } : {}),
        },
      });
      if (lockState.lockedNow) {
        return {
          success: false,
          message: `Too many failed attempts. Account locked for ${lockState.lockMinutes} minute(s).`,
        };
      }
      return {
        success: false,
        requiresTotp: authMethod === 'PASSWORD_TOTP' || authMethod === 'OTP_TOTP',
        message: authMethod === 'PASSWORD'
          ? 'Invalid email or password.'
          : authMethod === 'PASSWORD_TOTP' || authMethod === 'OTP_TOTP'
            ? 'Invalid credentials or 6-digit TOTP code.'
            : 'Invalid or expired OTP. Request a new one or use a recovery code.',
      };
    }

    await this.clearFailedLogins(emailLower);

    // If System Settings enforces TOTP 2FA globally and user is not enrolled yet (and did not use emergency recovery code),
    // initiate mandatory offline QR enrollment before issuing access tokens.
    if (requireTotpPolicy && !user.totpEnabled && !usedRecoveryCode) {
      const primaryTenantId = user.memberships[0]?.tenantId || undefined;
      const setup = await this.initiateTotpSetup(user.id, primaryTenantId);
      const enrollToken = jwt.sign(
        { sub: user.id, email: user.email, purpose: 'totp_enroll' },
        this.jwtSecret,
        { expiresIn: '10m' },
      );
      return {
        success: false,
        requiresTotpSetup: true,
        totpSetup: { ...setup, enrollToken },
        message: 'Administrator policy requires 📱 Authenticator App 2FA. Scan the QR code and verify your 6-digit code to continue.',
      };
    }

    let effectiveEpoch = user.tokenEpoch;
    if (usedRecoveryCode) {
      const priorJtis = await sessionManagerService.revokeAllActiveForUser(
        user.id,
        user.id,
        'Emergency recovery code used',
      );
      for (const pj of priorJtis) await this.revokeJti(pj);
      const bumped = await prisma.user.update({
        where: { id: user.id },
        data: { tokenEpoch: { increment: 1 }, tokensValidAfter: new Date() },
        select: { tokenEpoch: true },
      });
      effectiveEpoch = bumped.tokenEpoch;
    }

    return this.finalizeUserLoginSession({
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        jobTitle: user.jobTitle,
        department: user.department,
        phone: user.phone,
        timezone: user.timezone,
        bio: user.bio,
        avatarIcon: user.avatarIcon,
        avatarUrl: user.avatarUrl,
        totpEnabled: user.totpEnabled,
        mustChangePassword: user.mustChangePassword,
      },
      emailLower,
      authMethod: usedRecoveryCode ? 'RECOVERY_CODE' : authMethod,
      usedRecoveryCode,
      effectiveEpoch,
      ipAddress: creds.ipAddress,
      userAgent: creds.userAgent,
    });
  }

  private async finalizeUserLoginSession(params: {
    user: {
      id: string;
      email: string;
      displayName?: string | null;
      jobTitle?: string | null;
      department?: string | null;
      phone?: string | null;
      timezone?: string | null;
      bio?: string | null;
      avatarIcon?: string | null;
      avatarUrl?: string | null;
      totpEnabled: boolean;
      mustChangePassword: boolean;
    };
    emailLower: string;
    authMethod: string;
    usedRecoveryCode: boolean;
    effectiveEpoch: number;
    ipAddress?: string;
    userAgent?: string;
  }) {
    const { user, emailLower, authMethod, usedRecoveryCode, effectiveEpoch, ipAddress, userAgent } = params;

    let orgs = await this.getUserOrganizations(user.id);
    if (orgs.length === 0) {
      const slugBase = slugifyName(emailLower.split('@')[0], 'workspace');
      const personalOrg = await prisma.tenant.create({
        data: {
          name: `${emailLower.split('@')[0]} Workspace`,
          slug: `${slugBase}-${Date.now().toString(36)}`,
          settings: { defaultRegion: 'us-east-1' },
        },
      });
      await prisma.userTenant.create({
        data: { userId: user.id, tenantId: personalOrg.id, role: 'OWNER' },
      });
      orgs = await this.getUserOrganizations(user.id);
    }

    const primaryOrg = orgs[0];
    const orgRole = primaryOrg.role;
    const jwtRole = mapOrgRoleToJwtRole(orgRole);
    const permissions = primaryOrg.permissions || ROLE_PERMISSIONS[orgRole] || ROLE_PERMISSIONS.USER;

    const accessJti = randomUUID();
    const refreshJti = randomUUID();

    const accessToken = this.generateAccessToken({
      userId: user.id,
      email: user.email,
      role: jwtRole,
      tenantId: primaryOrg.id,
      permissions,
      epoch: effectiveEpoch,
      jti: accessJti,
    });

    const refreshToken = this.generateRefreshToken(user.id, primaryOrg.id, effectiveEpoch, refreshJti);

    await sessionManagerService.recordSession({
      userId: user.id,
      tenantId: primaryOrg.id,
      jti: accessJti,
      refreshJti,
      ipAddress,
      userAgent,
      authMethod,
      epoch: effectiveEpoch,
    });

    await safeLogAuditEvent({
      tenantId: primaryOrg.id,
      actorId: user.id,
      actorType: 'USER',
      action: 'LOGIN',
      resourceType: 'AUTH',
      resourceId: user.id,
      ipAddress,
      metadata: {
        method: authMethod,
        email: user.email,
        recoveryCodeUsed: usedRecoveryCode,
        ...(ipAddress ? { ipAddress } : {}),
      },
    });

    logger.audit('User logged in', { userId: user.id, tenantId: primaryOrg.id, method: authMethod, ipAddress });

    return {
      success: true,
      accessToken,
      refreshToken,
      message: 'Login successful',
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName || null,
        jobTitle: user.jobTitle || null,
        department: user.department || null,
        phone: user.phone || null,
        timezone: user.timezone || 'UTC',
        bio: user.bio || null,
        avatarIcon: user.avatarIcon || null,
        avatarUrl: user.avatarUrl || null,
        totpEnabled: user.totpEnabled,
        mustSetupTotp: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA', false) && !user.totpEnabled,
        role: orgRole.toLowerCase(),
        customRoleId: primaryOrg.customRoleId || null,
        customRoleName: primaryOrg.customRoleName || null,
        permissions,
        tenantId: primaryOrg.id,
        mustChangePassword: user.mustChangePassword,
      },
      tenants: orgs,
    };
  }

  async completeForcedTotpEnrollment(
    enrollToken: string,
    code: string,
    meta?: { ipAddress?: string; userAgent?: string },
  ) {
    let decoded: jwt.JwtPayload;
    try {
      decoded = jwt.verify(enrollToken, this.jwtSecret) as jwt.JwtPayload;
    } catch {
      return { success: false, message: 'Enrollment session expired. Please sign in again.' };
    }

    if (decoded?.purpose !== 'totp_enroll' || !decoded.sub) {
      return { success: false, message: 'Invalid TOTP enrollment token.' };
    }

    const user = await prisma.user.findUnique({
      where: { id: String(decoded.sub) },
      select: {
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
        totpSecretEncrypted: true,
        mustChangePassword: true,
        memberships: { select: { tenantId: true }, take: 1, orderBy: { createdAt: 'asc' } },
      },
    });

    if (!user || !user.totpSecretEncrypted) {
      return { success: false, message: 'TOTP setup was not found. Please sign in again.' };
    }

    const secret = this.decryptStoredTotpSecret(user.totpSecretEncrypted);
    if (!secret || !verifyTotpCode(secret, code)) {
      return { success: false, message: 'Invalid 6-digit verification code. Check your authenticator clock.' };
    }

    await prisma.user.update({
      where: { id: user.id },
      data: { totpEnabled: true },
    });

    await safeLogAuditEvent({
      tenantId: user.memberships[0]?.tenantId || null,
      actorId: user.id,
      actorType: 'USER',
      action: 'TOTP_ENABLED',
      resourceType: 'USER',
      resourceId: user.id,
      ipAddress: meta?.ipAddress,
      metadata: { email: user.email, enforcedPolicy: true },
    });

    return this.finalizeUserLoginSession({
      user: { ...user, totpEnabled: true },
      emailLower: user.email,
      authMethod: 'PASSWORD_TOTP_ENROLL',
      usedRecoveryCode: false,
      effectiveEpoch: user.tokenEpoch,
      ipAddress: meta?.ipAddress,
      userAgent: meta?.userAgent,
    });
  }

  /**
   * Create a new Organization for the authenticated user.
   */
  async createOrganization(
    userId: string,
    name: string,
    defaultProjectName?: string,
    opts?: { description?: string; icon?: string; imageUrl?: string },
  ) {
    const base = slugifyName(name, 'org');
    const org = await prisma.tenant.create({
      data: {
        name: name.trim(),
        slug: `${base}-${randomBytes(3).toString('hex')}`,
        description: opts?.description?.trim() || null,
        icon: opts?.icon?.trim() || '🏢',
        imageUrl: opts?.imageUrl?.trim() || null,
        settings: { defaultRegion: 'us-east-1' },
      },
    });

    await prisma.userTenant.create({
      data: {
        userId,
        tenantId: org.id,
        role: 'OWNER',
      },
    });

    const projName = defaultProjectName?.trim() || 'Project A';
    const project = await prisma.project.create({
      data: {
        name: projName,
        slug: `${slugifyName(projName, 'project')}-${randomBytes(2).toString('hex')}`,
        description: 'Default project',
        environmentDefaults: ['development', 'quality', 'staging', 'production'],
        tenantId: org.id,
      },
    });

    await prisma.projectMember.create({
      data: {
        userId,
        projectId: project.id,
        role: 'ADMIN',
      },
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

  /**
   * Switch active organization context — issue a new JWT scoped to the target organization.
   */
  async switchTenant(
    userId: string,
    targetTenantId: string,
    meta?: { currentJti?: string; ipAddress?: string; userAgent?: string },
  ): Promise<{
    success: boolean;
    accessToken?: string;
    refreshToken?: string;
    message: string;
    organization?: Awaited<ReturnType<AuthService['getUserOrganizations']>>[number];
  }> {
    const membership = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId, tenantId: targetTenantId } },
      include: {
        user: { select: { email: true, tokenEpoch: true } },
        customRole: { select: { id: true, name: true, baseRole: true, permissions: true } },
      },
    });

    if (!membership) {
      return { success: false, message: 'You are not a member of this organization.' };
    }

    const effectiveOrgRole = membership.customRole ? membership.customRole.baseRole : membership.role;
    const permissions = membership.customRole
      ? membership.customRole.permissions
      : await builtinRolesService.getEffectiveRolePermissions(targetTenantId, membership.role);

    const newAccessJti = randomUUID();
    const newRefreshJti = randomUUID();

    const accessToken = this.generateAccessToken({
      userId,
      email: membership.user.email,
      role: mapOrgRoleToJwtRole(effectiveOrgRole),
      tenantId: targetTenantId,
      permissions,
      epoch: membership.user.tokenEpoch,
      jti: newAccessJti,
    });

    const refreshToken = this.generateRefreshToken(userId, targetTenantId, membership.user.tokenEpoch, newRefreshJti);

    await sessionManagerService.updateOnTenantSwitch({
      currentJti: meta?.currentJti,
      userId,
      newTenantId: targetTenantId,
      newAccessJti,
      newRefreshJti,
      ipAddress: meta?.ipAddress,
      userAgent: meta?.userAgent,
      epoch: membership.user.tokenEpoch,
    });

    await safeLogAuditEvent({
      tenantId: targetTenantId,
      actorId: userId,
      actorType: 'USER',
      action: 'ORG_SWITCH',
      resourceType: 'ORGANIZATION',
      resourceId: targetTenantId,
      metadata: { role: membership.role },
    });

    const orgs = await this.getUserOrganizations(userId);
    const organization = orgs.find(o => o.id === targetTenantId);

    logger.audit('Organization switched', { userId, tenantId: targetTenantId });

    return {
      success: true,
      accessToken,
      refreshToken,
      message: 'Switched organization context successfully',
      organization,
    };
  }

  /**
   * Invite or provision a user into an organization.
   */
  async inviteUserToTenant(
    inviterUserId: string,
    tenantId: string,
    inviteeEmail: string,
    role: string = 'USER',
    password?: string,
    customRoleId?: string | null,
  ): Promise<{ success: boolean; message: string; userId?: string }> {
    const emailLower = inviteeEmail.toLowerCase().trim();

    let targetUser = await prisma.user.findUnique({ where: { email: emailLower } });

    if (!targetUser) {
      if (!password) {
        return {
          success: false,
          message: `No registered user found with email ${emailLower}. Provide a temporary password to create the account or ask them to register first.`,
        };
      }
      const pwdErr = this.validatePasswordPolicy(password, 'Password');
      if (pwdErr) {
        return {
          success: false,
          message: pwdErr,
        };
      }
      const hashedPassword = await bcrypt.hash(password, 12);
      const rawRecoveryCodes = Array.from({ length: 8 }, () =>
        randomBytes(4).toString('hex').toUpperCase(),
      );
      const hashedRecoveryCodes = await Promise.all(
        rawRecoveryCodes.map(code => bcrypt.hash(code, 10)),
      );
      targetUser = await prisma.user.create({
        data: {
          email: emailLower,
          password: hashedPassword,
          mustChangePassword: true,
          recoveryCodes: hashedRecoveryCodes,
        },
      });
    }

    const existingMembership = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId: targetUser.id, tenantId } },
    });

    if (existingMembership) {
      return { success: false, message: 'User is already a member of this organization.' };
    }

    const validRoles = ['USER', 'ADMIN', 'OWNER', 'AUDITOR'];
    let assignedRole = validRoles.includes(role.toUpperCase()) ? role.toUpperCase() : 'USER';
    let resolvedCustomRoleId: string | null = null;
    let resolvedCustomRoleName: string | null = null;

    if (customRoleId) {
      const cr = await prisma.customRole.findFirst({
        where: { id: customRoleId, tenantId },
        select: { id: true, name: true, baseRole: true },
      });
      if (!cr) {
        return { success: false, message: 'Selected custom role was not found in this organization.' };
      }
      resolvedCustomRoleId = cr.id;
      resolvedCustomRoleName = cr.name;
      assignedRole = cr.baseRole;
    }

    await prisma.userTenant.create({
      data: {
        userId: targetUser.id,
        tenantId,
        role: assignedRole as any,
        customRoleId: resolvedCustomRoleId,
      },
    });

    await safeLogAuditEvent({
      tenantId,
      actorId: inviterUserId,
      actorType: 'USER',
      action: 'MEMBER_INVITE',
      resourceType: 'ORGANIZATION_MEMBER',
      resourceId: targetUser.id,
      metadata: {
        email: emailLower,
        role: assignedRole,
        ...(resolvedCustomRoleName ? { customRoleName: resolvedCustomRoleName } : {}),
      },
    });

    logger.audit('User invited to organization', {
      invitedBy: inviterUserId,
      inviteeId: targetUser.id,
      tenantId,
      role: assignedRole,
    });

    return {
      success: true,
      message: `User ${emailLower} added to organization with role ${assignedRole}.`,
      userId: targetUser.id,
    };
  }

  /**
   * Send initial signup verification OTP (only available before initial admin setup is complete).
   * In `development` mode or during initial signup bootstrap, OTP is printed to API logs.
   * If SMTP is configured, it is also delivered via email.
   */
  async sendSignupOTP(email: string): Promise<{
    success: boolean;
    alreadyInitialized?: boolean;
    message: string;
    expiresAt?: Date;
  }> {
    const existingCount = await prisma.user.count();
    if (existingCount > 0) {
      return {
        success: false,
        alreadyInitialized: true,
        message: 'Initial registration is already complete. Please sign in instead.',
      };
    }

    const emailLower = email.toLowerCase().trim();
    const otpMinutes = Math.max(1, systemSettingsService.getNumber('OTP_EXPIRY_MINUTES', 5));
    const otp = this.generateOTP();
    const expiresAt = new Date(Date.now() + otpMinutes * 60 * 1000);

    this.pruneExpiredOtps();
    this.signupOtpStore.set(emailLower, { otp, expires: expiresAt });

    const appName = systemSettingsService.get('APP_NAME', 'Infra Vault');
    const delivery = await this.emailService.send(
      {
        to: emailLower,
        subject: `Your ${appName} signup verification code`,
        text: `Your ${appName} signup OTP is: ${otp}. Valid for ${otpMinutes} minutes.`,
        html: `<p>Your ${appName} initial admin signup OTP is: <strong>${otp}</strong></p><p>Valid for ${otpMinutes} minutes.</p>`,
      },
      { isSignup: true },
    );

    const deliveryNote = delivery.sentViaSmtp
      ? `Signup verification OTP sent via email to ${emailLower}.`
      : `Signup verification OTP generated and printed in API server logs.`;

    await safeLogAuditEvent({
      tenantId: null,
      actorId: emailLower,
      actorType: 'USER',
      action: 'SIGNUP_OTP_SEND',
      resourceType: 'AUTH',
      resourceId: emailLower,
      metadata: {
        email: emailLower,
        delivery: delivery.sentViaSmtp ? 'smtp' : 'dev_log',
      },
    });

    return {
      success: true,
      message: deliveryNote,
      expiresAt,
    };
  }

  /**
   * Send OTP via email (or API log strictly in development mode).
   */
  async sendOTP(
    email: string,
    meta?: { ipAddress?: string },
  ): Promise<{
    success: boolean;
    forbidden?: boolean;
    message: string;
    expiresAt: Date;
  }> {
    const emailLower = email.toLowerCase().trim();
    if (!systemSettingsService.getBoolean('ALLOW_OTP_LOGIN', true)) {
      this.otpStore.delete(emailLower);
      await safeLogAuditEvent({
        tenantId: null,
        actorId: emailLower || 'anonymous',
        actorType: 'USER',
        action: 'OTP_LOGIN_BLOCKED',
        resourceType: 'AUTH',
        resourceId: emailLower,
        ipAddress: meta?.ipAddress,
        metadata: { endpoint: '/api/v1/auth/otp/send', reason: 'ALLOW_OTP_LOGIN is disabled' },
      });
      return {
        success: false,
        forbidden: true,
        message: 'Email OTP login is disabled by System Settings.',
        expiresAt: new Date(),
      };
    }

    const smtpConfigured = Boolean(systemSettingsService.get('SMTP_HOST', '').trim());

    if (config.IS_PRODUCTION && !smtpConfigured) {
      return {
        success: false,
        message: 'Production mode sends login OTP via email only, and SMTP is not configured yet. Sign in with password or recovery code and configure SMTP in Settings.',
        expiresAt: new Date(),
      };
    }

    const user = await prisma.user.findUnique({
      where: { email: emailLower },
      include: { memberships: { take: 1, select: { tenantId: true } } },
    });
    if (!user) {
      return {
        success: true,
        message: `If an account exists for ${emailLower}, an OTP has been sent.`,
        expiresAt: new Date(Date.now() + 5 * 60 * 1000),
      };
    }

    const otpMinutes = Math.max(1, systemSettingsService.getNumber('OTP_EXPIRY_MINUTES', 5));
    const otp = this.generateOTP();
    const expiresAt = new Date(Date.now() + otpMinutes * 60 * 1000);

    this.pruneExpiredOtps();
    this.otpStore.set(emailLower, { otp, expires: expiresAt });

    const appName = systemSettingsService.get('APP_NAME', 'Infra Vault');
    await this.emailService.send(
      {
        to: emailLower,
        subject: `Your ${appName} login code`,
        text: `Your ${appName} OTP is: ${otp}. Valid for ${otpMinutes} minutes.`,
        html: `<p>Your ${appName} OTP is: <strong>${otp}</strong></p><p>Valid for ${otpMinutes} minutes.</p>`,
      },
      { isSignup: false },
    );

    await safeLogAuditEvent({
      tenantId: user.memberships[0]?.tenantId || null,
      actorId: user.id,
      actorType: 'USER',
      action: 'OTP_SEND',
      resourceType: 'AUTH',
      resourceId: user.id,
      metadata: {
        email: emailLower,
        delivery: smtpConfigured ? 'smtp' : 'dev_log',
      },
    });

    return {
      success: true,
      message: smtpConfigured
        ? `If an account exists for ${emailLower}, an OTP has been sent to that email.`
        : `Development mode: OTP generated for ${emailLower} (check API logs).`,
      expiresAt,
    };
  }

  private encryptTotpSecret(secretBase32: string): string {
    return JSON.stringify(encryptionService.encrypt(secretBase32));
  }

  private decryptStoredTotpSecret(raw: string | null | undefined): string | null {
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      const res = encryptionService.decrypt(
        parsed.encryptedData,
        parsed.encryptedDek,
        parsed.iv,
        parsed.authTag,
        parsed.dekIv,
        parsed.dekAuthTag,
      );
      return res.keyValid ? res.decryptedData : null;
    } catch {
      return null;
    }
  }

  private validatePasswordPolicy(password: string | undefined | null, label = 'Password'): string | null {
    const minPwdLen = Math.max(6, systemSettingsService.getNumber('MIN_PASSWORD_LENGTH', 8));
    if (!password || password.length < minPwdLen) {
      return `${label} must be at least ${minPwdLen} characters (configured by System Settings).`;
    }
    if (systemSettingsService.getBoolean('REQUIRE_STRONG_PASSWORD', false)) {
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

  private generateAccessToken(ctx: {
    userId: string;
    email: string;
    role: string;
    tenantId: string;
    permissions: string[];
    epoch?: number;
    jti?: string;
  }): string {
    const payload: JWTPayload = {
      sub: ctx.userId,
      email: ctx.email,
      role: ctx.role,
      tenantId: ctx.tenantId,
      permissions: ctx.permissions,
      ...(ctx.epoch !== undefined ? { epoch: ctx.epoch } : {}),
    };

    const ttlMinutes = Math.min(10080, Math.max(5, systemSettingsService.getNumber('ACCESS_TOKEN_TTL_MINUTES', 1440)));
    return jwt.sign(payload, this.jwtSecret, { expiresIn: `${ttlMinutes}m`, jwtid: ctx.jti || randomUUID() });
  }

  private generateRefreshToken(userId: string, tenantId: string, epoch?: number, jti?: string): string {
    return jwt.sign(
      { sub: userId, tenantId, type: 'refresh', ...(epoch !== undefined ? { epoch } : {}) },
      this.refreshSecret,
      { expiresIn: '7d', jwtid: jti || randomUUID() },
    );
  }

  async refreshAccessToken(
    refreshToken: string,
    meta?: { ipAddress?: string; userAgent?: string },
  ): Promise<{
    success: boolean;
    accessToken?: string;
    refreshToken?: string;
    message?: string;
  }> {
    try {
      const decoded = jwt.verify(refreshToken, this.refreshSecret) as {
        sub: string;
        tenantId: string;
        type: string;
        jti?: string;
        epoch?: number;
        iat?: number;
        exp?: number;
      };

      if (decoded.type !== 'refresh') {
        return { success: false, message: 'Invalid token type' };
      }

      if (decoded.jti && (await this.isJtiRevoked(decoded.jti))) {
        return { success: false, message: 'Session revoked. Please sign in again.' };
      }

      const membership = await prisma.userTenant.findUnique({
        where: { userId_tenantId: { userId: decoded.sub, tenantId: decoded.tenantId } },
        include: {
          user: { select: { id: true, email: true, tokenEpoch: true, tokensValidAfter: true } },
          customRole: { select: { permissions: true, baseRole: true } },
        },
      });

      if (!membership) {
        return { success: false, message: 'User not found or no longer a member of this organization' };
      }

      if (decoded.epoch !== undefined) {
        if (Number(decoded.epoch) !== membership.user.tokenEpoch) {
          return { success: false, message: 'Session invalidated after security update. Please sign in again.' };
        }
      } else if (
        membership.user.tokensValidAfter &&
        decoded.iat &&
        decoded.iat * 1000 < membership.user.tokensValidAfter.getTime()
      ) {
        return { success: false, message: 'Session invalidated after security update. Please sign in again.' };
      }

      const newAccessJti = randomUUID();
      const newRefreshJti = randomUUID();

      const sessionStatus = await sessionManagerService.rotateOrCreateOnRefresh({
        oldRefreshJti: decoded.jti,
        userId: membership.user.id,
        tenantId: decoded.tenantId,
        newAccessJti,
        newRefreshJti,
        ipAddress: meta?.ipAddress,
        userAgent: meta?.userAgent,
        epoch: membership.user.tokenEpoch,
      });

      if (sessionStatus.revoked) {
        return { success: false, message: 'Session was terminated by an administrator. Please sign in again.' };
      }

      if (decoded.jti) {
        await this.revokeJti(decoded.jti, decoded.exp);
      }

      const effectiveOrgRole = membership.customRole ? membership.customRole.baseRole : membership.role;
      const permissions = membership.customRole
        ? membership.customRole.permissions
        : await builtinRolesService.getEffectiveRolePermissions(String(decoded.tenantId), membership.role);

      const newAccessToken = this.generateAccessToken({
        userId: membership.user.id,
        email: membership.user.email,
        role: mapOrgRoleToJwtRole(effectiveOrgRole),
        tenantId: decoded.tenantId,
        permissions,
        epoch: membership.user.tokenEpoch,
        jti: newAccessJti,
      });

      const newRefreshToken = this.generateRefreshToken(
        membership.user.id,
        decoded.tenantId,
        membership.user.tokenEpoch,
        newRefreshJti,
      );

      return {
        success: true,
        accessToken: newAccessToken,
        refreshToken: newRefreshToken,
        message: 'Token refreshed successfully',
      };
    } catch {
      return { success: false, message: 'Invalid or expired refresh token' };
    }
  }

  private async verifyOTPOrRecoveryCode(email: string, code: string): Promise<boolean> {
    const res = await this.verifyOTPOrRecoveryCodeDetailed(email, code);
    return res.valid;
  }

  private async verifyOTPOrRecoveryCodeDetailed(
    email: string,
    code: string,
  ): Promise<{ valid: boolean; usedRecoveryCode: boolean }> {
    const userOtp = this.otpStore.get(email);
    if (userOtp) {
      if (userOtp.expires.getTime() < Date.now()) {
        this.otpStore.delete(email);
        return { valid: false, usedRecoveryCode: false };
      }
      if (userOtp.otp === code) {
        this.otpStore.delete(email);
        return { valid: true, usedRecoveryCode: false };
      }
    }

    const user = await prisma.user.findUnique({
      where: { email },
      select: { id: true, recoveryCodes: true },
    });

    if (user && user.recoveryCodes.length > 0) {
      for (let i = 0; i < user.recoveryCodes.length; i++) {
        const match = await bcrypt.compare(code, user.recoveryCodes[i]);
        if (match) {
          const updatedCodes = [...user.recoveryCodes];
          updatedCodes.splice(i, 1);
          await prisma.user.update({
            where: { id: user.id },
            data: { recoveryCodes: updatedCodes },
          });
          logger.audit('Recovery code used', { userId: user.id });
          return { valid: true, usedRecoveryCode: true };
        }
      }
    }

    this.otpStore.delete(email);
    return { valid: false, usedRecoveryCode: false };
  }

  async initiateTotpSetup(userId: string, tenantId?: string) {
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, totpEnabled: true },
    });
    if (!user) throw new Error('User not found');

    const secret = generateTotpSecret();
    const issuer = systemSettingsService.get('APP_NAME', 'Infra Vault');
    const otpauthUrl = buildOtpAuthUri(user.email, issuer, secret);
    const qrDataUrl = await generateOfflineQrDataUrl(otpauthUrl);
    const encrypted = this.encryptTotpSecret(secret);

    await prisma.user.update({
      where: { id: user.id },
      data: { totpSecretEncrypted: encrypted, totpEnabled: false },
    });

    await safeLogAuditEvent({
      tenantId: tenantId || null,
      actorId: user.id,
      actorType: 'USER',
      action: 'TOTP_SETUP_INITIATED',
      resourceType: 'USER',
      resourceId: user.id,
      metadata: { email: user.email },
    });

    return { secret, otpauthUrl, qrDataUrl };
  }

  async enableTotp(userId: string, code: string, tenantId?: string): Promise<{ success: boolean; message: string }> {
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, totpSecretEncrypted: true },
    });
    if (!user || !user.totpSecretEncrypted) {
      return { success: false, message: 'Initiate TOTP setup first before verifying.' };
    }

    const secret = this.decryptStoredTotpSecret(user.totpSecretEncrypted);
    if (!secret || !verifyTotpCode(secret, code)) {
      return { success: false, message: 'Invalid 6-digit authenticator code.' };
    }

    await prisma.user.update({
      where: { id: user.id },
      data: { totpEnabled: true },
    });

    await safeLogAuditEvent({
      tenantId: tenantId || null,
      actorId: user.id,
      actorType: 'USER',
      action: 'TOTP_ENABLED',
      resourceType: 'USER',
      resourceId: user.id,
      metadata: { email: user.email },
    });

    return { success: true, message: 'Authenticator 2FA enabled.' };
  }

  async disableTotp(
    userId: string,
    input: { password?: string; code?: string },
    tenantId?: string,
    meta?: { currentJti?: string; ipAddress?: string; userAgent?: string },
  ): Promise<{ success: boolean; message: string; accessToken?: string; refreshToken?: string }> {
    if (systemSettingsService.getBoolean('REQUIRE_TOTP_2FA', false)) {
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

    let verified = false;
    if (input.password) {
      verified = await bcrypt.compare(input.password, user.password);
    } else if (input.code && user.totpSecretEncrypted) {
      const secret = this.decryptStoredTotpSecret(user.totpSecretEncrypted);
      verified = Boolean(secret && verifyTotpCode(secret, input.code));
    }

    if (!verified) {
      return { success: false, message: 'Verification failed: invalid password or TOTP code.' };
    }

    const revokedJtis = await sessionManagerService.revokeAllActiveForUser(
      user.id,
      user.id,
      'Authenticator 2FA disabled',
      meta?.currentJti,
    );
    for (const rj of revokedJtis) await this.revokeJti(rj);

    const updated = await prisma.user.update({
      where: { id: user.id },
      data: {
        totpEnabled: false,
        totpSecretEncrypted: null,
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
      select: { tokenEpoch: true },
    });

    await safeLogAuditEvent({
      tenantId: tenantId || null,
      actorId: user.id,
      actorType: 'USER',
      action: 'TOTP_DISABLED',
      resourceType: 'USER',
      resourceId: user.id,
      ipAddress: meta?.ipAddress,
      metadata: { email: user.email },
    });

    const tokens = tenantId
      ? await this.issueCurrentOrgTokens(user.id, user.email, tenantId, updated.tokenEpoch, {
          currentJti: meta?.currentJti,
          ipAddress: meta?.ipAddress,
          userAgent: meta?.userAgent,
          authMethod: 'TOTP_DISABLED_ROTATION',
        })
      : undefined;

    return {
      success: true,
      message: 'Authenticator 2FA disabled and other sessions invalidated.',
      ...(tokens || {}),
    };
  }

  async revokeAllSessions(
    userId: string,
    tenantId?: string,
    meta?: { currentJti?: string; ipAddress?: string; userAgent?: string },
  ): Promise<{ success: boolean; revokedOtherCount: number; message: string; accessToken?: string; refreshToken?: string }> {
    const revokedJtis = await sessionManagerService.revokeAllActiveForUser(
      userId,
      userId,
      'User invoked Sign Out All Other Sessions (this account only)',
      meta?.currentJti,
    );
    for (const rj of revokedJtis) await this.revokeJti(rj);

    const revokedOtherCount = Math.ceil(revokedJtis.length / 2);

    const user = await prisma.user.update({
      where: { id: userId },
      data: {
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
      select: { id: true, email: true, tokenEpoch: true },
    });

    await safeLogAuditEvent({
      tenantId: tenantId || null,
      actorId: user.id,
      actorType: 'USER',
      action: 'SESSIONS_REVOKED_ALL',
      resourceType: 'AUTH',
      resourceId: user.id,
      ipAddress: meta?.ipAddress,
      metadata: {
        scope: 'SELF_USER_ONLY',
        email: user.email,
        revokedOtherSessions: revokedOtherCount,
        newEpoch: user.tokenEpoch,
      },
    });

    const tokens = tenantId
      ? await this.issueCurrentOrgTokens(user.id, user.email, tenantId, user.tokenEpoch, {
          currentJti: meta?.currentJti,
          ipAddress: meta?.ipAddress,
          userAgent: meta?.userAgent,
          authMethod: 'SESSION_ROTATION',
        })
      : undefined;

    return {
      success: true,
      revokedOtherCount,
      message: revokedOtherCount > 0
        ? `Signed out ${revokedOtherCount} other session(s) for your account. This browser remains active.`
        : 'All prior tokens for your account were invalidated. This browser remains active.',
      ...(tokens || {}),
    };
  }

  private async issueCurrentOrgTokens(
    userId: string,
    email: string,
    tenantId: string,
    epoch: number,
    meta?: { currentJti?: string; ipAddress?: string; userAgent?: string; authMethod?: string },
  ) {
    const membership = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId, tenantId } },
      include: { customRole: { select: { baseRole: true, permissions: true } } },
    });
    if (!membership) return undefined;
    const effectiveOrgRole = membership.customRole ? membership.customRole.baseRole : membership.role;
    const permissions = membership.customRole
      ? membership.customRole.permissions
      : await builtinRolesService.getEffectiveRolePermissions(tenantId, membership.role);

    const accessJti = randomUUID();
    const refreshJti = randomUUID();

    await sessionManagerService.rotateCurrentSessionOnEpochBump({
      userId,
      tenantId,
      currentJti: meta?.currentJti,
      newAccessJti: accessJti,
      newRefreshJti: refreshJti,
      epoch,
      ipAddress: meta?.ipAddress,
      userAgent: meta?.userAgent,
      authMethod: meta?.authMethod || 'SESSION_ROTATION',
    });

    return {
      accessToken: this.generateAccessToken({
        userId,
        email,
        role: mapOrgRoleToJwtRole(effectiveOrgRole),
        tenantId,
        permissions,
        epoch,
        jti: accessJti,
      }),
      refreshToken: this.generateRefreshToken(userId, tenantId, epoch, refreshJti),
    };
  }

  async changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    tenantId?: string,
    meta?: { currentJti?: string; ipAddress?: string; userAgent?: string },
  ): Promise<{ success: boolean; message: string; accessToken?: string; refreshToken?: string }> {
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, password: true },
    });
    if (!user) return { success: false, message: 'User not found' };

    const valid = await bcrypt.compare(currentPassword, user.password);
    if (!valid) return { success: false, message: 'Current password is incorrect' };

    const pwdErr = this.validatePasswordPolicy(newPassword, 'New password');
    if (pwdErr) {
      return { success: false, message: pwdErr };
    }

    const revokedJtis = await sessionManagerService.revokeAllActiveForUser(
      user.id,
      user.id,
      'User password changed',
      meta?.currentJti,
    );
    for (const rj of revokedJtis) await this.revokeJti(rj);

    const hashedPassword = await bcrypt.hash(newPassword, 12);
    const updated = await prisma.user.update({
      where: { id: user.id },
      data: {
        password: hashedPassword,
        mustChangePassword: false,
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
      select: { tokenEpoch: true },
    });

    await safeLogAuditEvent({
      tenantId: tenantId || null,
      actorId: user.id,
      actorType: 'USER',
      action: 'PASSWORD_CHANGE',
      resourceType: 'USER',
      resourceId: user.id,
      ipAddress: meta?.ipAddress,
      metadata: { email: user.email, invalidatedPriorSessions: true },
    });

    const tokens = tenantId
      ? await this.issueCurrentOrgTokens(user.id, user.email, tenantId, updated.tokenEpoch, {
          currentJti: meta?.currentJti,
          ipAddress: meta?.ipAddress,
          userAgent: meta?.userAgent,
          authMethod: 'PASSWORD_CHANGE_ROTATION',
        })
      : undefined;

    return {
      success: true,
      message: 'Password updated and all previous sessions invalidated.',
      ...(tokens || {}),
    };
  }

  async regenerateRecoveryCodes(userId: string, tenantId?: string): Promise<string[]> {
    const rawRecoveryCodes = Array.from({ length: 8 }, () =>
      randomBytes(4).toString('hex').toUpperCase(),
    );
    const hashedRecoveryCodes = await Promise.all(
      rawRecoveryCodes.map(code => bcrypt.hash(code, 10)),
    );

    await prisma.user.update({
      where: { id: userId },
      data: { recoveryCodes: hashedRecoveryCodes },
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

    return rawRecoveryCodes;
  }

  async resetUserPasswordByAdmin(
    actorId: string,
    tenantId: string,
    targetUserId: string,
    tempPassword: string,
  ): Promise<{ success: boolean; message: string }> {
    const pwdErr = this.validatePasswordPolicy(tempPassword, 'Temporary password');
    if (pwdErr) {
      return { success: false, message: pwdErr };
    }

    const targetUser = await prisma.user.findUnique({
      where: { id: targetUserId },
      select: { id: true, email: true },
    });
    if (!targetUser) {
      return { success: false, message: 'User not found' };
    }

    const revokedJtis = await sessionManagerService.revokeAllActiveForUser(
      targetUserId,
      actorId,
      'Administrator reset temporary password',
    );
    for (const rj of revokedJtis) await this.revokeJti(rj);

    const hashedPassword = await bcrypt.hash(tempPassword, 12);
    await prisma.user.update({
      where: { id: targetUserId },
      data: {
        password: hashedPassword,
        mustChangePassword: true,
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
    });

    await safeLogAuditEvent({
      tenantId,
      actorId,
      actorType: 'USER',
      action: 'MEMBER_PASSWORD_RESET',
      resourceType: 'ORGANIZATION_MEMBER',
      resourceId: targetUserId,
      metadata: { email: targetUser.email, invalidatedPriorSessions: true },
    });

    return {
      success: true,
      message: `Temporary password set for ${targetUser.email}. Prior sessions invalidated; must change password on next login.`,
    };
  }

  async verifyCredentials(
    email: string,
    password: string,
  ): Promise<{ valid: boolean; userId?: string }> {
    const user = await prisma.user.findUnique({
      where: { email: email.toLowerCase().trim() },
      select: { id: true, password: true },
    });

    if (!user) {
      return { valid: false };
    }

    const isValid = await bcrypt.compare(password, user.password);
    return { valid: isValid, userId: isValid ? user.id : undefined };
  }

  private generateOTP(): string {
    return randomInt(100000, 999999).toString();
  }

  private pruneExpiredOtps(): void {
    const now = Date.now();
    for (const [email, value] of this.otpStore.entries()) {
      if (value.expires.getTime() <= now) {
        this.otpStore.delete(email);
      }
    }
    for (const [email, value] of this.signupOtpStore.entries()) {
      if (value.expires.getTime() <= now) {
        this.signupOtpStore.delete(email);
      }
    }
  }

  validateToken(token: string): JWTPayload | null {
    try {
      return jwt.verify(token, this.jwtSecret, {
        clockTolerance: 300,
      }) as JWTPayload;
    } catch {
      return null;
    }
  }

  async verifyOTP(email: string, otp: string): Promise<boolean> {
    const userOtp = this.otpStore.get(email.toLowerCase());
    if (!userOtp || userOtp.expires.getTime() < Date.now()) return false;
    if (userOtp.otp === otp) {
      this.otpStore.delete(email.toLowerCase());
      return true;
    }
    return false;
  }
}

export const authService = new AuthService();
export const otpService: OTPService = authService;
