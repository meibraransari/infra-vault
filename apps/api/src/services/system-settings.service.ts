/**
 * System Settings Service — PostgreSQL (`system_setting`) backed runtime settings
 * with in-memory hot reload (zero container restart required).
 */

import nodemailer from 'nodemailer';
import prisma from '../lib/prisma';
import { config } from '../config/env';
import { encryptionService } from './encryption';
import { parseAllowlistEntries, validateAllowlist, validateTrustedProxyList } from '../utils/ip-allowlist';
import { logger, setDynamicLogLevel } from '../utils/logger';
import { safeLogAuditEvent } from './audit.service';

export type SettingValueType = 'string' | 'number' | 'boolean' | 'secret' | 'select';
export type SettingCategory = 'general' | 'swagger' | 'smtp' | 'security' | 'sessions' | 'network';

export interface SystemSettingDefinition {
  key: string;
  category: SettingCategory;
  label: string;
  description: string;
  valueType: SettingValueType;
  isSecret?: boolean;
  options?: string[];
  sortOrder: number;
  defaultValue: () => string;
}

export const MASKED_SECRET_VALUE = '__MASKED__';
const ENC_PREFIX = 'enc:';

export const SYSTEM_SETTING_DEFINITIONS: SystemSettingDefinition[] = [
  // ─── General & Hub Configuration ────────────────────────────────────────
  {
    key: 'APP_NAME',
    category: 'general',
    label: 'Platform Display Name',
    description: 'Human-readable platform name displayed in headers, emails, and health payloads.',
    valueType: 'string',
    sortOrder: 10,
    defaultValue: () => process.env.APP_NAME || config.APP_NAME || 'Infra Vault',
  },
  {
    key: 'APP_BASE_URL',
    category: 'general',
    label: 'API / Hub Base URL',
    description: 'Public URL of the Infra Vault API service used for links and OpenAPI server listings.',
    valueType: 'string',
    sortOrder: 20,
    defaultValue: () => process.env.API_URL || 'http://localhost:8081',
  },
  {
    key: 'CORS_ORIGINS',
    category: 'general',
    label: 'Allowed CORS Origins',
    description: 'Comma-separated browser origins permitted to call the API (applied immediately in RAM).',
    valueType: 'string',
    sortOrder: 30,
    defaultValue: () => process.env.CORS_ORIGINS || 'http://localhost:8081,http://localhost:8082',
  },
  {
    key: 'ENABLE_CONSOLE_LOG',
    category: 'general',
    label: 'Console HTTP Request Logging',
    description: 'Log incoming HTTP method, path, status, and latency to stdout for both API and Web containers.',
    valueType: 'boolean',
    sortOrder: 40,
    defaultValue: () => 'true',
  },
  {
    key: 'LOG_LEVEL',
    category: 'general',
    label: 'Console Log Level',
    description: 'Stdout logger verbosity threshold (DEBUG, INFO, WARN, ERROR) applied live across API and Web containers.',
    valueType: 'select',
    options: ['DEBUG', 'INFO', 'WARN', 'ERROR'],
    sortOrder: 50,
    defaultValue: () => 'INFO',
  },
  {
    key: 'MAINTENANCE_BANNER_TEXT',
    category: 'general',
    label: 'Global Maintenance / Announcement Banner',
    description: 'Optional notice banner displayed across the top of the UI for all operators (leave blank to hide).',
    valueType: 'string',
    sortOrder: 60,
    defaultValue: () => '',
  },

  // ─── Swagger / OpenAPI Documentation UI ─────────────────────────────────
  {
    key: 'ENABLE_SWAGGER',
    category: 'swagger',
    label: 'Swagger OpenAPI Documentation UI',
    description: 'Enable interactive API documentation at /api-docs, /docs, and /api-docs/swagger.json (toggle off to harden production).',
    valueType: 'boolean',
    sortOrder: 100,
    defaultValue: () => 'true',
  },

  // ─── Email Delivery (SMTP — Single Active Provider) ──────────────────────
  {
    key: 'SMTP_PROVIDER',
    category: 'smtp',
    label: 'Active Mail Provider',
    description: 'Select the single active outbound mail transport (Custom SMTP, AWS SES, SendGrid, Mailgun, Postmark, Gmail, or Microsoft 365).',
    valueType: 'select',
    options: ['CUSTOM', 'AWS_SES', 'SENDGRID', 'MAILGUN', 'POSTMARK', 'GMAIL', 'MICROSOFT_365'],
    sortOrder: 195,
    defaultValue: () => 'CUSTOM',
  },
  {
    key: 'SMTP_HOST',
    category: 'smtp',
    label: 'SMTP Server Host',
    description: 'Hostname or IP of your SMTP relay (e.g. smtp.gmail.com, smtp.sendgrid.net, email-smtp.us-east-1.amazonaws.com).',
    valueType: 'string',
    sortOrder: 200,
    defaultValue: () => '',
  },
  {
    key: 'SMTP_PORT',
    category: 'smtp',
    label: 'SMTP Port',
    description: 'SMTP TCP port (587 for STARTTLS, 465 for implicit TLS, 25/2525 for internal relays).',
    valueType: 'number',
    sortOrder: 210,
    defaultValue: () => '587',
  },
  {
    key: 'SMTP_SECURE',
    category: 'smtp',
    label: 'Force TLS / SMTPS (Port 465)',
    description: 'Use implicit TLS on connect. Recommended OFF for STARTTLS on port 587 and ON for port 465.',
    valueType: 'boolean',
    sortOrder: 220,
    defaultValue: () => 'false',
  },
  {
    key: 'SMTP_USER',
    category: 'smtp',
    label: 'SMTP Username',
    description: 'Authentication username for the SMTP server.',
    valueType: 'string',
    sortOrder: 230,
    defaultValue: () => '',
  },
  {
    key: 'SMTP_PASS',
    category: 'smtp',
    label: 'SMTP Password / App Token',
    description: 'Encrypted at rest with AES-256-GCM inside system_setting.',
    valueType: 'secret',
    isSecret: true,
    sortOrder: 240,
    defaultValue: () => '',
  },
  {
    key: 'SMTP_FROM',
    category: 'smtp',
    label: 'Sender From Address',
    description: 'From header used when dispatching login OTP codes and alerts.',
    valueType: 'string',
    sortOrder: 250,
    defaultValue: () => 'noreply@infravault.local',
  },
  {
    key: 'OTP_CONSOLE_FALLBACK',
    category: 'smtp',
    label: 'OTP Console Log Fallback (Dev & Signup)',
    description: 'In development mode (or during initial signup), print generated OTP codes in API logs. Ignored for login OTPs in production (mail only).',
    valueType: 'boolean',
    sortOrder: 260,
    defaultValue: () => 'true',
  },

  // ─── Security, Auth & Retention ─────────────────────────────────────────
  {
    key: 'ALLOW_PASSWORD_LOGIN',
    category: 'security',
    label: 'Allow Password Authentication',
    description: 'Permit email + password sign-in alongside OTP authentication.',
    valueType: 'boolean',
    sortOrder: 300,
    defaultValue: () => 'true',
  },
  {
    key: 'ALLOW_OTP_LOGIN',
    category: 'security',
    label: 'Allow Email OTP / Code Login',
    description: 'Permit OTP sign-in via /api/v1/auth/otp/send & OTP login tab. Disable to block OTP endpoints across both Web UI and REST API.',
    valueType: 'boolean',
    sortOrder: 301,
    defaultValue: () => 'true',
  },
  {
    key: 'REQUIRE_TOTP_2FA',
    category: 'security',
    label: 'Enforce Authenticator App 2FA (Offline TOTP)',
    description: 'Force every user to verify logins with an offline RFC 6238 Authenticator App TOTP code (un-enrolled users must scan and verify QR at login).',
    valueType: 'boolean',
    sortOrder: 302,
    defaultValue: () => 'false',
  },
  {
    key: 'OTP_EXPIRY_MINUTES',
    category: 'security',
    label: 'OTP Code Lifetime (Minutes)',
    description: 'Validity window before a generated email OTP expires.',
    valueType: 'number',
    sortOrder: 310,
    defaultValue: () => '5',
  },
  {
    key: 'CLIPBOARD_CLEAR_SECONDS',
    category: 'security',
    label: 'Clipboard Auto-Clear (Seconds)',
    description: 'Seconds before copied secrets are wiped from the browser clipboard (0 disables auto-clear).',
    valueType: 'number',
    sortOrder: 320,
    defaultValue: () => '30',
  },
  {
    key: 'AUDIT_RETENTION_DAYS',
    category: 'security',
    label: 'Audit Retention Policy (Days)',
    description: 'Target retention window for immutable HMAC-chained audit logs.',
    valueType: 'number',
    sortOrder: 330,
    defaultValue: () => '365',
  },
  {
    key: 'AUDIT_AUTO_PRUNE_ENABLED',
    category: 'security',
    label: 'Auto-Prune Expired Audit Entries',
    description: 'When enabled, a daily background task prunes non-latest audit records older than AUDIT_RETENTION_DAYS (off = Keep Forever).',
    valueType: 'boolean',
    sortOrder: 332,
    defaultValue: () => 'false',
  },
  {
    key: 'TRASH_RETENTION_DAYS',
    category: 'security',
    label: 'Vault Trash Auto-Purge Retention (Days)',
    description: 'Automatically purge soft-deleted credentials in Vault Trash after N days (0 keeps deleted secrets in Trash indefinitely).',
    valueType: 'number',
    sortOrder: 333,
    defaultValue: () => '30',
  },
  {
    key: 'DEFAULT_ROTATION_DAYS',
    category: 'security',
    label: 'Default Secret Rotation Cadence (Days)',
    description: 'Fallback rotation threshold (days) for secrets without explicit rotationDays metadata (0 disables default alerts).',
    valueType: 'number',
    sortOrder: 335,
    defaultValue: () => '90',
  },
  {
    key: 'ALLOW_EXTERNAL_SHARE_LINKS',
    category: 'security',
    label: 'Allow External Burn-After-Reading Links',
    description: 'Master switch to permit or block creating and revealing unauthenticated /share/:token links while keeping authenticated micro-shares active.',
    valueType: 'boolean',
    sortOrder: 336,
    defaultValue: () => 'true',
  },
  {
    key: 'REQUIRE_EXTERNAL_SHARE_PIN',
    category: 'security',
    label: 'Require PIN on External Share Links',
    description: 'Require every newly created external burn-after-reading share link to be protected by a PIN code (minimum 4 characters).',
    valueType: 'boolean',
    sortOrder: 337,
    defaultValue: () => 'false',
  },
  {
    key: 'MAX_EXTERNAL_SHARE_VIEWS',
    category: 'security',
    label: 'Max External Share View Count',
    description: 'Upper view-count cap allowed when creating one-time/multi-view external share links (1 to 100).',
    valueType: 'number',
    sortOrder: 338,
    defaultValue: () => '10',
  },
  {
    key: 'MAX_EXTERNAL_SHARE_HOURS',
    category: 'security',
    label: 'Max External Share TTL (Hours)',
    description: 'Upper lifetime limit allowed when generating burn-after-reading links.',
    valueType: 'number',
    sortOrder: 340,
    defaultValue: () => '168',
  },
  {
    key: 'MAX_INTERNAL_SHARE_DAYS',
    category: 'security',
    label: 'Max Internal Micro-Share TTL (Days)',
    description: 'Maximum duration (days) allowed when creating or extending Credential, Folder, or Scope shares (0 = unlimited).',
    valueType: 'number',
    sortOrder: 341,
    defaultValue: () => '365',
  },
  {
    key: 'MIN_PASSWORD_LENGTH',
    category: 'security',
    label: 'Minimum Password Length',
    description: 'Minimum character length enforced on account registration, member provisioning, and password changes.',
    valueType: 'number',
    sortOrder: 342,
    defaultValue: () => '8',
  },
  {
    key: 'REQUIRE_STRONG_PASSWORD',
    category: 'security',
    label: 'Enforce Password Complexity',
    description: 'Require uppercase, lowercase, numeric digit, and special character on new or updated operator passwords.',
    valueType: 'boolean',
    sortOrder: 343,
    defaultValue: () => 'false',
  },
  {
    key: 'MAX_FAILED_LOGIN_ATTEMPTS',
    category: 'security',
    label: 'Max Failed Login Attempts',
    description: 'Temporary brute-force lockout threshold before suspending login attempts (0 disables lockout).',
    valueType: 'number',
    sortOrder: 344,
    defaultValue: () => '5',
  },
  {
    key: 'LOCKOUT_MINUTES',
    category: 'security',
    label: 'Brute-Force Lockout Window (Minutes)',
    description: 'Duration in minutes an account stays locked after exceeding max failed login attempts.',
    valueType: 'number',
    sortOrder: 346,
    defaultValue: () => '15',
  },
  // ─── Session Management & Timeouts ───────────────────────────────────────
  {
    key: 'ACCESS_TOKEN_TTL_MINUTES',
    category: 'sessions',
    label: 'JWT Access Token Lifetime (Minutes)',
    description: 'Access token expiry in minutes for new logins & refreshes (min 5, default 1440 = 24h).',
    valueType: 'number',
    sortOrder: 347,
    defaultValue: () => '1440',
  },
  {
    key: 'SESSION_IDLE_TIMEOUT_MINUTES',
    category: 'sessions',
    label: 'Idle Session Auto-Logout (Minutes)',
    description: 'Automatically sign out inactive web operators after N minutes of no interaction (0 disables).',
    valueType: 'number',
    sortOrder: 348,
    defaultValue: () => '60',
  },
  {
    key: 'INVALIDATE_SESSIONS_ON_RESTART',
    category: 'sessions',
    label: 'Invalidate Active Sessions on Server Restart',
    description: 'When enabled, restarting or recreating the API container revokes prior browser/API sessions so operators must authenticate again.',
    valueType: 'boolean',
    sortOrder: 349,
    defaultValue: () => 'true',
  },
  {
    key: 'MAX_ACTIVE_SESSIONS_PER_USER',
    category: 'sessions',
    label: 'Max Concurrent Active Sessions per User',
    description: 'Maximum active concurrent sessions allowed per operator across browsers/IPs; oldest sessions are automatically evicted (0 = unlimited).',
    valueType: 'number',
    sortOrder: 350,
    defaultValue: () => '0',
  },
  {
    key: 'ALLOW_SELF_JIT_APPROVAL',
    category: 'security',
    label: 'Allow Self-Approval of JIT Requests',
    description: 'Disable to enforce dual-control (four-eyes): admins/owners cannot approve their own JIT elevation requests.',
    valueType: 'boolean',
    sortOrder: 349,
    defaultValue: () => 'true',
  },
  {
    key: 'MAX_JIT_DURATION_HOURS',
    category: 'security',
    label: 'Max JIT Elevation Duration (Hours)',
    description: 'Upper duration cap in hours allowed when submitting temporary JIT privilege elevation requests (1 to 720 hours).',
    valueType: 'number',
    sortOrder: 351,
    defaultValue: () => '168',
  },
  {
    key: 'REQUIRE_PASSPORT_IP_ALLOWLIST',
    category: 'security',
    label: 'Require IP Allowlist on Machine Passports',
    description: 'Force newly created or updated Machine Identity Passports to declare at least one allowed IP address or CIDR subnet.',
    valueType: 'boolean',
    sortOrder: 352,
    defaultValue: () => 'false',
  },
  {
    key: 'MAX_PASSPORT_TOKEN_TTL',
    category: 'security',
    label: 'Max Machine Passport JWT TTL',
    description: 'Maximum bearer JWT lifetime allowed when exchanging a Machine Passport token via /api/v1/auth/passport-login.',
    valueType: 'select',
    options: ['15m', '1h', '4h', '12h', '24h'],
    sortOrder: 353,
    defaultValue: () => '24h',
  },
  {
    key: 'VAULT_READ_ONLY_MODE',
    category: 'security',
    label: 'Incident Read-Only Freeze Mode',
    description: 'Emergency freeze switch: blocks secret creation/edits/deletes, share grants, JIT & passports while keeping reads and audit logs online.',
    valueType: 'boolean',
    sortOrder: 355,
    defaultValue: () => 'false',
  },
  {
    key: 'ENABLE_SCHEDULED_SECURITY_DIGEST',
    category: 'security',
    label: 'Enable Scheduled Daily Security Digest',
    description: 'Automatically dispatch daily overdue-rotation and expiring-share digests to active webhooks subscribed to SECURITY_DIGEST.',
    valueType: 'boolean',
    sortOrder: 356,
    defaultValue: () => 'true',
  },

  // ─── Network & Global IP / Subnet Access Control ────────────────────────
  {
    key: 'ENABLE_GLOBAL_IP_RESTRICTION',
    category: 'network',
    label: 'Enforce Global IP / Subnet Restriction',
    description: 'Restrict web console & API access exclusively to IPs and CIDR subnets listed below.',
    valueType: 'boolean',
    sortOrder: 360,
    defaultValue: () => 'false',
  },
  {
    key: 'GLOBAL_ALLOWED_IPS',
    category: 'network',
    label: 'Allowed Global IPs / CIDR Subnets',
    description: 'Comma-separated IPs or CIDR ranges permitted to access Infra Vault (e.g. 192.168.1.0/24, 10.0.0.0/8, 127.0.0.1).',
    valueType: 'string',
    sortOrder: 370,
    defaultValue: () => '',
  },
  {
    key: 'TRUSTED_PROXIES',
    category: 'network',
    label: 'Trusted Reverse-Proxy IPs / Presets',
    description: 'Proxy IPs/CIDRs or presets (loopback, uniquelocal, linklocal) trusted for X-Forwarded-For client IP headers.',
    valueType: 'string',
    sortOrder: 375,
    defaultValue: () => process.env.TRUST_PROXY || 'loopback',
  },
  {
    key: 'ALLOW_INTERNAL_WEBHOOK_URLS',
    category: 'network',
    label: 'Allow Internal / LAN Webhook Targets',
    description: 'When disabled (recommended), RFC1918 private IPs are blocked to prevent SSRF. Enable only for self-hosted internal SIEM relays.',
    valueType: 'boolean',
    sortOrder: 380,
    defaultValue: () => 'false',
  },
];

const DEFINITION_MAP = new Map(SYSTEM_SETTING_DEFINITIONS.map(d => [d.key, d]));

function encryptStoredSecret(plain: string): string {
  if (!plain) return '';
  const enc = encryptionService.encrypt(plain);
  return ENC_PREFIX + JSON.stringify(enc);
}

function decryptStoredValue(raw: string, isSecret: boolean): string {
  if (!raw) return '';
  if (!isSecret || !raw.startsWith(ENC_PREFIX)) return raw;
  try {
    const parsed = JSON.parse(raw.slice(ENC_PREFIX.length));
    const res = encryptionService.decrypt(
      parsed.encryptedData,
      parsed.encryptedDek,
      parsed.iv,
      parsed.authTag,
      parsed.dekIv,
      parsed.dekAuthTag,
    );
    return res.keyValid ? res.decryptedData : '';
  } catch {
    return '';
  }
}

class SystemSettingsService {
  private cache = new Map<string, string>();
  private initialized = false;

  constructor() {
    // Seed RAM defaults immediately so synchronous reads work even before init() resolves
    for (const def of SYSTEM_SETTING_DEFINITIONS) {
      this.cache.set(def.key, def.defaultValue());
    }
  }

  async init(): Promise<void> {
    try {
      const existingRows = await prisma.systemSetting.findMany({
        select: {
          key: true,
          category: true,
          label: true,
          description: true,
          valueType: true,
          isSecret: true,
          options: true,
          sortOrder: true,
        },
      });
      const existingMap = new Map(existingRows.map(r => [r.key, r]));

      const missing = SYSTEM_SETTING_DEFINITIONS.filter(d => !existingMap.has(d.key));
      if (missing.length > 0) {
        await prisma.systemSetting.createMany({
          data: missing.map(def => {
            const defaultPlain = def.defaultValue();
            return {
              key: def.key,
              category: def.category,
              label: def.label,
              description: def.description,
              value: def.isSecret ? encryptStoredSecret(defaultPlain) : defaultPlain,
              valueType: def.valueType,
              isSecret: Boolean(def.isSecret),
              options: def.options || [],
              sortOrder: def.sortOrder,
            };
          }),
          skipDuplicates: true,
        });
      }

      // Sync definition metadata (e.g., category moves or updated descriptions) without overwriting values
      for (const def of SYSTEM_SETTING_DEFINITIONS) {
        const cur = existingMap.get(def.key);
        if (!cur) continue;
        const nextOpts = def.options || [];
        const optsChanged =
          cur.options.length !== nextOpts.length || cur.options.some((o, i) => o !== nextOpts[i]);
        if (
          cur.category !== def.category ||
          cur.label !== def.label ||
          (cur.description || '') !== def.description ||
          cur.valueType !== def.valueType ||
          cur.isSecret !== Boolean(def.isSecret) ||
          cur.sortOrder !== def.sortOrder ||
          optsChanged
        ) {
          await prisma.systemSetting.update({
            where: { key: def.key },
            data: {
              category: def.category,
              label: def.label,
              description: def.description,
              valueType: def.valueType,
              isSecret: Boolean(def.isSecret),
              options: nextOpts,
              sortOrder: def.sortOrder,
            },
          });
        }
      }

      await this.reloadFromDb();
      this.initialized = true;
      logger.info('[SystemSettings] Loaded settings from system_setting table', {
        count: this.cache.size,
        swaggerEnabled: this.getBoolean('ENABLE_SWAGGER', true),
      });
    } catch (err) {
      logger.warn('[SystemSettings] Using env defaults (database unavailable during boot)', {
        error: err instanceof Error ? err.message : 'unknown',
      });
    }
  }

  async reloadFromDb(): Promise<void> {
    const rows = await prisma.systemSetting.findMany();
    for (const row of rows) {
      const def = DEFINITION_MAP.get(row.key);
      const isSecret = row.isSecret || Boolean(def?.isSecret);
      const plain = decryptStoredValue(row.value, isSecret);
      this.cache.set(row.key, plain);
    }
    setDynamicLogLevel(this.get('LOG_LEVEL', 'INFO'));
  }

  get(key: string, fallback = ''): string {
    const val = this.cache.get(key);
    return val !== undefined ? val : fallback;
  }

  getBoolean(key: string, fallback = false): boolean {
    const val = this.cache.get(key);
    if (val === undefined || val === '') return fallback;
    return val.toLowerCase() === 'true' || val === '1';
  }

  getNumber(key: string, fallback = 0): number {
    const val = Number(this.cache.get(key));
    return Number.isFinite(val) ? val : fallback;
  }

  isInitialized(): boolean {
    return this.initialized;
  }

  async listForAdmin() {
    if (!this.initialized) {
      await this.init();
    }
    const rows = await prisma.systemSetting.findMany({
      orderBy: [{ sortOrder: 'asc' }, { key: 'asc' }],
    });

    return rows.map(row => {
      const plain = decryptStoredValue(row.value, row.isSecret);
      return {
        key: row.key,
        category: row.category,
        label: row.label,
        description: row.description,
        valueType: row.valueType,
        isSecret: row.isSecret,
        options: row.options,
        sortOrder: row.sortOrder,
        hasValue: plain.length > 0,
        value: row.isSecret ? (plain.length > 0 ? MASKED_SECRET_VALUE : '') : plain,
        updatedBy: row.updatedBy,
        updatedAt: row.updatedAt,
      };
    });
  }

  async revealSecret(key: string, actorId: string, tenantId?: string): Promise<string | null> {
    const def = DEFINITION_MAP.get(key);
    if (!def || !def.isSecret) return null;

    if (!this.initialized) {
      await this.init();
    }
    const row = await prisma.systemSetting.findUnique({ where: { key } });
    const plain = row ? decryptStoredValue(row.value, true) : this.get(key, '');

    await safeLogAuditEvent({
      tenantId: tenantId || null,
      actorId,
      actorType: 'USER',
      action: 'SYSTEM_SETTING_REVEAL',
      resourceType: 'SYSTEM_SETTING',
      resourceId: key,
      metadata: { key },
    });

    return plain;
  }

  async updateSettings(
    updates: Record<string, unknown>,
    actorId: string,
    tenantId?: string,
  ): Promise<{ updatedKeys: string[] }> {
    if (!this.initialized) {
      await this.init();
    }

    const updatedKeys: string[] = [];

    // Pre-validate global IP restriction settings before persisting any change
    const nextAllowlistRaw =
      updates.GLOBAL_ALLOWED_IPS !== undefined
        ? String(updates.GLOBAL_ALLOWED_IPS ?? '')
        : this.get('GLOBAL_ALLOWED_IPS', '');
    const parsedAllowlist = parseAllowlistEntries(nextAllowlistRaw);
    if (updates.GLOBAL_ALLOWED_IPS !== undefined && parsedAllowlist.length > 0) {
      const check = validateAllowlist(parsedAllowlist);
      if (!check.valid) {
        throw new Error(`Invalid IP/CIDR entry in GLOBAL_ALLOWED_IPS: ${check.invalid.join('; ')}`);
      }
      updates = { ...updates, GLOBAL_ALLOWED_IPS: check.normalized.join(', ') };
    }

    if (updates.TRUSTED_PROXIES !== undefined) {
      const rawProxies = String(updates.TRUSTED_PROXIES ?? '').trim();
      if (rawProxies.length > 0) {
        const proxyCheck = validateTrustedProxyList(rawProxies);
        if (!proxyCheck.valid) {
          throw new Error(`Invalid entry in TRUSTED_PROXIES: ${proxyCheck.invalid.join('; ')}`);
        }
        updates = { ...updates, TRUSTED_PROXIES: proxyCheck.normalized.join(', ') };
      }
    }

    const nextIpEnabled =
      updates.ENABLE_GLOBAL_IP_RESTRICTION !== undefined
        ? updates.ENABLE_GLOBAL_IP_RESTRICTION === true ||
          String(updates.ENABLE_GLOBAL_IP_RESTRICTION).toLowerCase() === 'true' ||
          String(updates.ENABLE_GLOBAL_IP_RESTRICTION) === '1'
        : this.getBoolean('ENABLE_GLOBAL_IP_RESTRICTION', false);

    if (nextIpEnabled && parsedAllowlist.length === 0) {
      throw new Error(
        'Cannot enable Global IP Restriction while GLOBAL_ALLOWED_IPS is empty — add your IP or subnet first to prevent lockout.',
      );
    }

    const nextPasswordLogin =
      updates.ALLOW_PASSWORD_LOGIN !== undefined
        ? updates.ALLOW_PASSWORD_LOGIN === true ||
          String(updates.ALLOW_PASSWORD_LOGIN).toLowerCase() === 'true' ||
          String(updates.ALLOW_PASSWORD_LOGIN) === '1'
        : this.getBoolean('ALLOW_PASSWORD_LOGIN', true);

    const nextOtpLogin =
      updates.ALLOW_OTP_LOGIN !== undefined
        ? updates.ALLOW_OTP_LOGIN === true ||
          String(updates.ALLOW_OTP_LOGIN).toLowerCase() === 'true' ||
          String(updates.ALLOW_OTP_LOGIN) === '1'
        : this.getBoolean('ALLOW_OTP_LOGIN', true);

    if (!nextPasswordLogin && !nextOtpLogin) {
      throw new Error(
        'Cannot disable both Password Authentication and Email OTP Login at the same time — keep at least one login method enabled to prevent lockout.',
      );
    }

    for (const [key, rawVal] of Object.entries(updates)) {
      const def = DEFINITION_MAP.get(key);
      if (!def) continue;

      let strVal = typeof rawVal === 'boolean' ? String(rawVal) : String(rawVal ?? '').trim();

      if (def.valueType === 'boolean') {
        strVal = rawVal === true || strVal.toLowerCase() === 'true' || strVal === '1' ? 'true' : 'false';
      } else if (def.valueType === 'number') {
        const parsed = Number(strVal);
        if (!Number.isFinite(parsed) || parsed < 0) {
          throw new Error(`Invalid numeric value for ${key}`);
        }
        const intVal = Math.floor(parsed);
        if (key === 'ACCESS_TOKEN_TTL_MINUTES' && (intVal < 5 || intVal > 10080)) {
          throw new Error('ACCESS_TOKEN_TTL_MINUTES must be between 5 and 10080 minutes');
        }
        if (key === 'MAX_ACTIVE_SESSIONS_PER_USER' && intVal > 100) {
          throw new Error('MAX_ACTIVE_SESSIONS_PER_USER must be between 0 (unlimited) and 100');
        }
        if (key === 'MAX_EXTERNAL_SHARE_VIEWS' && (intVal < 1 || intVal > 100)) {
          throw new Error('MAX_EXTERNAL_SHARE_VIEWS must be between 1 and 100');
        }
        if (key === 'MAX_JIT_DURATION_HOURS' && (intVal < 1 || intVal > 720)) {
          throw new Error('MAX_JIT_DURATION_HOURS must be between 1 and 720 hours');
        }
        if (key === 'TRASH_RETENTION_DAYS' && intVal > 3650) {
          throw new Error('TRASH_RETENTION_DAYS must be between 0 (keep forever) and 3650 days');
        }
        strVal = String(intVal);
      } else if (def.valueType === 'select' && def.options && def.options.length > 0) {
        if (!def.options.includes(strVal)) {
          throw new Error(`Invalid option for ${key}: expected one of ${def.options.join(', ')}`);
        }
      }

      if (def.isSecret && strVal === MASKED_SECRET_VALUE) {
        continue;
      }

      const dbValue = def.isSecret ? encryptStoredSecret(strVal) : strVal;

      await prisma.systemSetting.upsert({
        where: { key },
        update: {
          value: dbValue,
          updatedBy: actorId,
        },
        create: {
          key: def.key,
          category: def.category,
          label: def.label,
          description: def.description,
          value: dbValue,
          valueType: def.valueType,
          isSecret: Boolean(def.isSecret),
          options: def.options || [],
          sortOrder: def.sortOrder,
          updatedBy: actorId,
        },
      });

      this.cache.set(key, strVal);
      updatedKeys.push(key);
    }

    setDynamicLogLevel(this.get('LOG_LEVEL', 'INFO'));

    if (updatedKeys.length > 0) {
      await safeLogAuditEvent({
        tenantId: tenantId || null,
        actorId,
        actorType: 'USER',
        action: 'SYSTEM_SETTINGS_UPDATE',
        resourceType: 'SYSTEM_SETTING',
        resourceId: 'global',
        metadata: { updatedKeys },
      });
    }

    return { updatedKeys };
  }

  getPublicConfig(options?: { includeAuthenticated?: boolean; includeWebLogger?: boolean }) {
    const includeAuth = Boolean(options?.includeAuthenticated);
    const includeLogger = includeAuth || Boolean(options?.includeWebLogger);

    const basePublic = {
      appName: this.get('APP_NAME', 'Infra Vault'),
      appBaseUrl: this.get('APP_BASE_URL', ''),
      maintenanceBannerText: this.get('MAINTENANCE_BANNER_TEXT', '').trim(),
      enableSwagger: this.getBoolean('ENABLE_SWAGGER', true),
      allowPasswordLogin: this.getBoolean('ALLOW_PASSWORD_LOGIN', true),
      allowOtpLogin: this.getBoolean('ALLOW_OTP_LOGIN', true),
      requireTotp2fa: this.getBoolean('REQUIRE_TOTP_2FA', false),
      requireStrongPassword: this.getBoolean('REQUIRE_STRONG_PASSWORD', false),
      minPasswordLength: this.getNumber('MIN_PASSWORD_LENGTH', 8),
      globalIpRestrictionEnabled: this.getBoolean('ENABLE_GLOBAL_IP_RESTRICTION', false),
      invalidateSessionsOnRestart: this.getBoolean('INVALIDATE_SESSIONS_ON_RESTART', true),
      allowExternalShareLinks: this.getBoolean('ALLOW_EXTERNAL_SHARE_LINKS', true),
      isProduction: config.IS_PRODUCTION,
      smtpConfigured: this.buildSmtpTransport().configured,
    };

    if (!includeAuth && !includeLogger) {
      return basePublic;
    }

    if (!includeAuth && includeLogger) {
      return {
        ...basePublic,
        enableConsoleLog: this.getBoolean('ENABLE_CONSOLE_LOG', true),
        logLevel: this.get('LOG_LEVEL', 'INFO'),
      };
    }

    return {
      ...basePublic,
      enableConsoleLog: this.getBoolean('ENABLE_CONSOLE_LOG', true),
      logLevel: this.get('LOG_LEVEL', 'INFO'),
      allowSelfJitApproval: this.getBoolean('ALLOW_SELF_JIT_APPROVAL', true),
      maxJitDurationHours: this.getNumber('MAX_JIT_DURATION_HOURS', 168),
      requirePassportIpAllowlist: this.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST', false),
      maxPassportTokenTtl: this.get('MAX_PASSPORT_TOKEN_TTL', '24h'),
      vaultReadOnlyMode: this.getBoolean('VAULT_READ_ONLY_MODE', false),
      auditAutoPruneEnabled: this.getBoolean('AUDIT_AUTO_PRUNE_ENABLED', false),
      trashRetentionDays: this.getNumber('TRASH_RETENTION_DAYS', 30),
      enableScheduledSecurityDigest: this.getBoolean('ENABLE_SCHEDULED_SECURITY_DIGEST', true),
      clipboardClearSeconds: this.getNumber('CLIPBOARD_CLEAR_SECONDS', 30),
      maxExternalShareHours: this.getNumber('MAX_EXTERNAL_SHARE_HOURS', 168),
      requireExternalSharePin: this.getBoolean('REQUIRE_EXTERNAL_SHARE_PIN', false),
      maxExternalShareViews: this.getNumber('MAX_EXTERNAL_SHARE_VIEWS', 10),
      maxInternalShareDays: this.getNumber('MAX_INTERNAL_SHARE_DAYS', 365),
      defaultRotationDays: this.getNumber('DEFAULT_ROTATION_DAYS', 90),
      accessTokenTtlMinutes: this.getNumber('ACCESS_TOKEN_TTL_MINUTES', 1440),
      sessionIdleTimeoutMinutes: this.getNumber('SESSION_IDLE_TIMEOUT_MINUTES', 60),
      maxActiveSessionsPerUser: this.getNumber('MAX_ACTIVE_SESSIONS_PER_USER', 0),
      environment: config.NODE_ENV,
    };
  }

  buildSmtpTransport(): {
    configured: boolean;
    provider: string;
    host: string;
    port: number;
    secure: boolean;
    user: string;
    from: string;
    transporter: ReturnType<typeof nodemailer.createTransport> | null;
  } {
    const provider = (this.get('SMTP_PROVIDER', 'CUSTOM').trim().toUpperCase() || 'CUSTOM');
    const rawHost = this.get('SMTP_HOST', '').trim();
    const rawPort = this.getNumber('SMTP_PORT', 587);
    const rawSecure = this.getBoolean('SMTP_SECURE', rawPort === 465);
    const rawUser = this.get('SMTP_USER', '').trim();
    const pass = this.get('SMTP_PASS', '');
    const from = this.get('SMTP_FROM', 'noreply@infravault.local').trim() || 'noreply@infravault.local';

    const providerDefaults: Record<string, { host: string; port: number; secure: boolean; defaultUser?: string }> = {
      CUSTOM: { host: '', port: 587, secure: false },
      AWS_SES: { host: 'email-smtp.us-east-1.amazonaws.com', port: 587, secure: false },
      SENDGRID: { host: 'smtp.sendgrid.net', port: 587, secure: false, defaultUser: 'apikey' },
      MAILGUN: { host: 'smtp.mailgun.org', port: 587, secure: false },
      POSTMARK: { host: 'smtp.postmarkapp.com', port: 587, secure: false },
      GMAIL: { host: 'smtp.gmail.com', port: 587, secure: false },
      MICROSOFT_365: { host: 'smtp.office365.com', port: 587, secure: false },
    };

    const preset = providerDefaults[provider] || providerDefaults.CUSTOM;
    const host = rawHost || preset.host;
    const port = rawPort > 0 ? rawPort : preset.port;
    const secure = rawHost ? rawSecure : preset.secure;
    const user = rawUser || preset.defaultUser || '';

    const requiresAuth = provider !== 'CUSTOM';
    const configured = Boolean(host) && (!requiresAuth || Boolean(user && pass));

    if (!host) {
      return { configured: false, provider, host: '', port, secure, user, from, transporter: null };
    }

    const transporter = nodemailer.createTransport({
      host,
      port,
      secure,
      ...(user && pass ? { auth: { user, pass } } : {}),
      ...(!secure && port === 587 ? { requireTLS: true } : {}),
      connectionTimeout: 6000,
      greetingTimeout: 6000,
      socketTimeout: 8000,
    });

    return { configured, provider, host, port, secure, user, from, transporter };
  }

  async testSmtp(recipientEmail?: string): Promise<{ ok: boolean; provider: string; messageId?: string; message: string }> {
    const smtp = this.buildSmtpTransport();
    if (!smtp.host || !smtp.transporter) {
      return { ok: false, provider: smtp.provider, message: 'SMTP Server Host is not configured.' };
    }
    if (smtp.provider !== 'CUSTOM' && !smtp.configured) {
      return {
        ok: false,
        provider: smtp.provider,
        message: `Credentials missing for ${smtp.provider}: enter SMTP Username and Password / API Key first.`,
      };
    }

    await smtp.transporter.verify();

    if (recipientEmail) {
      const appName = this.get('APP_NAME', 'Infra Vault');
      const info = await smtp.transporter.sendMail({
        from: smtp.from,
        to: recipientEmail,
        subject: `${appName} Email Delivery Test (${smtp.provider})`,
        text: `Success! ${appName} verified outbound delivery via ${smtp.provider} (${smtp.host}:${smtp.port}) at ${new Date().toISOString()}.`,
        html: `<div style="font-family:sans-serif;line-height:1.5"><h3>${appName} Email Delivery Test</h3><p>Outbound email delivery via <strong>${smtp.provider}</strong> (<code>${smtp.host}:${smtp.port}</code>) is verified and working.</p><p style="color:#64748b;font-size:12px">Sent at ${new Date().toISOString()}</p></div>`,
      });
      return {
        ok: true,
        provider: smtp.provider,
        messageId: info.messageId,
        message: `Verified ${smtp.provider} (${smtp.host}:${smtp.port}) and sent test email to ${recipientEmail}.`,
      };
    }

    return {
      ok: true,
      provider: smtp.provider,
      message: `Verified ${smtp.provider} SMTP connection against ${smtp.host}:${smtp.port}.`,
    };
  }
}

export const systemSettingsService = new SystemSettingsService();
