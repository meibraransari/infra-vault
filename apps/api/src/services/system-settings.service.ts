/**
 * System Settings Service — PostgreSQL (`system_setting`) backed runtime settings
 * with in-memory hot reload (zero container restart required).
 */

import nodemailer from 'nodemailer';
import prisma from '../lib/prisma';
import { config } from '../config/env';
import { encryptionContext, encryptionService } from './encryption';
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
  /** Accepted range for numbers. */
  min?: number;
  max?: number;
  /** The approved security baseline. Any other value is an exception with an owner and a review date. */
  baseline?: { expected: string; isMet: (value: string) => boolean };
}

const BASELINE_ON = { expected: 'on', isMet: (value: string) => value === 'true' };
const BASELINE_OFF = { expected: 'off', isMet: (value: string) => value === 'false' };
const baselineRange = (expected: string, min: number, max = Infinity) => ({
  expected,
  isMet: (value: string) => value !== '' && Number(value) >= min && Number(value) <= max,
});

/** An approved exception has to be looked at again after this time. */
const EXCEPTION_REVIEW_DAYS = 90;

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
    description: 'Print generated OTP codes in the API log when no mail server is configured. Works in development only and is ignored in production.',
    valueType: 'boolean',
    sortOrder: 260,
    defaultValue: () => 'false',
    baseline: BASELINE_OFF,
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
    defaultValue: () => 'true',
    baseline: BASELINE_ON,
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
    max: 3650,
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
    defaultValue: () => 'false',
    baseline: BASELINE_OFF,
  },
  {
    key: 'REQUIRE_EXTERNAL_SHARE_PIN',
    category: 'security',
    label: 'Require PIN on External Share Links',
    description: 'Require every newly created external burn-after-reading share link to be protected by a PIN code (minimum 4 characters).',
    valueType: 'boolean',
    sortOrder: 337,
    defaultValue: () => 'true',
    baseline: BASELINE_ON,
  },
  {
    key: 'MAX_EXTERNAL_SHARE_VIEWS',
    category: 'security',
    label: 'Max External Share View Count',
    description: 'Upper view-count cap allowed when creating one-time/multi-view external share links (1 to 100).',
    valueType: 'number',
    sortOrder: 338,
    defaultValue: () => '10',
    min: 1,
    max: 100,
  },
  {
    key: 'CREDENTIAL_EXPORT_MODE',
    category: 'security',
    label: 'Credential Export Files',
    description:
      'Encrypted files open only with their passphrase. Readable CSV, JSON and .env files can be used by anybody who gets hold of them. Without exports, no credentials leave the vault as a file.',
    valueType: 'select',
    options: ['ENCRYPTED_ONLY', 'ALLOW_PLAINTEXT', 'DISABLED'],
    sortOrder: 339,
    defaultValue: () => 'ENCRYPTED_ONLY',
    baseline: { expected: 'ENCRYPTED_ONLY or DISABLED', isMet: value => value !== 'ALLOW_PLAINTEXT' },
  },
  {
    key: 'MAX_EXTERNAL_SHARE_HOURS',
    category: 'security',
    label: 'Max External Share TTL (Hours)',
    description: 'Upper lifetime limit allowed when generating burn-after-reading links.',
    valueType: 'number',
    sortOrder: 340,
    defaultValue: () => '168',
    min: 1,
    baseline: baselineRange('168 or less', 1, 168),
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
    defaultValue: () => '12',
    min: 8,
    max: 72,
    baseline: baselineRange('12 or more', 12),
  },
  {
    key: 'REQUIRE_STRONG_PASSWORD',
    category: 'security',
    label: 'Enforce Password Complexity',
    description: 'Require uppercase, lowercase, numeric digit, and special character on new or updated operator passwords.',
    valueType: 'boolean',
    sortOrder: 343,
    defaultValue: () => 'true',
    baseline: BASELINE_ON,
  },
  {
    key: 'MAX_FAILED_LOGIN_ATTEMPTS',
    category: 'security',
    label: 'Max Failed Login Attempts',
    description: 'Temporary brute-force lockout threshold before suspending login attempts (0 disables lockout).',
    valueType: 'number',
    sortOrder: 344,
    defaultValue: () => '5',
    baseline: baselineRange('1 to 10', 1, 10),
  },
  {
    key: 'LOCKOUT_MINUTES',
    category: 'security',
    label: 'Brute-Force Lockout Window (Minutes)',
    description: 'Duration in minutes an account stays locked after exceeding max failed login attempts.',
    valueType: 'number',
    sortOrder: 346,
    defaultValue: () => '15',
    baseline: baselineRange('5 or more', 5),
  },
  // ─── Session Management & Timeouts ───────────────────────────────────────
  {
    key: 'ACCESS_TOKEN_TTL_MINUTES',
    category: 'sessions',
    label: 'JWT Access Token Lifetime (Minutes)',
    description: 'Lifetime of an access token in minutes (5 to 1440). The browser renews it in the background while the session is valid.',
    valueType: 'number',
    sortOrder: 347,
    defaultValue: () => '15',
    min: 5,
    max: 1440,
    baseline: baselineRange('15 or less', 5, 15),
  },
  {
    key: 'SESSION_IDLE_TIMEOUT_MINUTES',
    category: 'sessions',
    label: 'Idle Session Auto-Logout (Minutes)',
    description: 'Sign out after this many minutes without user activity. Enforced on the server (0 disables).',
    valueType: 'number',
    sortOrder: 348,
    defaultValue: () => '60',
    baseline: baselineRange('1 to 60', 1, 60),
  },
  {
    key: 'SESSION_ABSOLUTE_TIMEOUT_HOURS',
    category: 'sessions',
    label: 'Maximum Session Length (Hours)',
    description: 'A session ends this many hours after sign-in, even when it is in use (1 to 168). Applies to new sign-ins.',
    valueType: 'number',
    sortOrder: 348,
    defaultValue: () => '12',
    min: 1,
    max: 168,
    baseline: baselineRange('24 or less', 1, 24),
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
    max: 100,
  },
  {
    key: 'ALLOW_SELF_JIT_APPROVAL',
    category: 'security',
    label: 'Allow Self-Approval of JIT Requests',
    description: 'Disable to enforce dual-control (four-eyes): admins/owners cannot approve their own JIT elevation requests.',
    valueType: 'boolean',
    sortOrder: 349,
    defaultValue: () => 'false',
    baseline: BASELINE_OFF,
  },
  {
    key: 'MAX_JIT_DURATION_HOURS',
    category: 'security',
    label: 'Max JIT Elevation Duration (Hours)',
    description: 'Upper duration cap in hours allowed when submitting temporary JIT privilege elevation requests (1 to 720 hours).',
    valueType: 'number',
    sortOrder: 351,
    defaultValue: () => '168',
    min: 1,
    max: 720,
  },
  {
    key: 'REQUIRE_PASSPORT_IP_ALLOWLIST',
    category: 'security',
    label: 'Require IP Allowlist on Machine Passports',
    description: 'Force newly created or updated Machine Identity Passports to declare at least one allowed IP address or CIDR subnet.',
    valueType: 'boolean',
    sortOrder: 352,
    defaultValue: () => 'true',
    baseline: BASELINE_ON,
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
    description: 'Emergency freeze switch: blocks secret creation/edits/deletes, imports & exports, share grants, JIT & passports while keeping reads and audit logs online.',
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
    baseline: { expected: 'named proxies, not all', isMet: value => !/(^|[\s,;])(all|\*|0\.0\.0\.0\/0|::\/0)($|[\s,;])/i.test(value) },
  },
  {
    key: 'ALLOW_INTERNAL_WEBHOOK_URLS',
    category: 'network',
    label: 'Allow Internal / LAN Webhook Targets',
    description: 'When disabled (recommended), RFC1918 private IPs are blocked to prevent SSRF. Enable only for self-hosted internal SIEM relays.',
    valueType: 'boolean',
    sortOrder: 380,
    defaultValue: () => 'false',
    baseline: BASELINE_OFF,
  },
];

const DEFINITION_MAP = new Map(SYSTEM_SETTING_DEFINITIONS.map(d => [d.key, d]));

export function encryptStoredSecret(key: string, plain: string): string {
  if (!plain) return '';
  return ENC_PREFIX + JSON.stringify(encryptionService.encrypt(plain, encryptionContext.systemSetting(key)));
}

export function decryptStoredValue(key: string, raw: string, isSecret: boolean): string {
  if (!raw || !isSecret || !raw.startsWith(ENC_PREFIX)) return raw || '';
  try {
    const result = encryptionService.decrypt(
      JSON.parse(raw.slice(ENC_PREFIX.length)),
      encryptionContext.systemSetting(key),
    );
    if (result.keyValid) return result.decryptedData;
  } catch {
    // reported below
  }
  logger.error('[SystemSettings] A stored secret could not be decrypted', { key });
  return '';
}

function normalizeValue(def: SystemSettingDefinition, raw: unknown): string {
  const text = String(raw ?? '').trim();
  if (def.valueType === 'boolean') return text.toLowerCase() === 'true' || text === '1' ? 'true' : 'false';
  if (def.valueType === 'number') {
    const value = Math.floor(Number(text));
    if (text === '' || !Number.isFinite(value) || value < 0) throw new Error(`Invalid numeric value for ${def.key}`);
    const min = def.min ?? 0;
    const max = def.max ?? 2_147_483_647;
    if (value < min || value > max) throw new Error(`${def.key} must be between ${min} and ${max}`);
    return String(value);
  }
  if (def.valueType === 'select' && def.options?.length && !def.options.includes(text)) {
    throw new Error(`Invalid option for ${def.key}: expected one of ${def.options.join(', ')}`);
  }
  return text;
}

/** A setting from a backup, checked like one entered by hand. Null for settings that no longer exist. */
export function prepareRestoredSetting(key: unknown, plainValue: unknown) {
  const def = DEFINITION_MAP.get(String(key));
  if (!def) return null;
  const value = normalizeValue(def, plainValue);
  return {
    key: def.key,
    category: def.category,
    label: def.label,
    description: def.description,
    value: def.isSecret ? encryptStoredSecret(def.key, value) : value,
    valueType: def.valueType,
    isSecret: Boolean(def.isSecret),
    options: def.options || [],
    sortOrder: def.sortOrder,
  };
}

export interface BaselineException {
  key: string;
  expected: string;
  current: string;
  owner: string | null;
  approvedAt: Date | null;
  reviewBy: Date | null;
  needsReview: boolean;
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
          updatedAt: true,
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
              value: def.isSecret ? encryptStoredSecret(def.key, defaultPlain) : defaultPlain,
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
              // The date of the last change by a person: it is the approval date of an exception
              updatedAt: cur.updatedAt,
            },
          });
        }
      }

      await this.reloadFromDb();
      this.initialized = true;
      logger.info('[SystemSettings] Loaded settings from system_setting table', {
        count: this.cache.size,
        swaggerEnabled: this.getBoolean('ENABLE_SWAGGER'),
      });
    } catch (err) {
      logger.error('[SystemSettings] Settings could not be loaded', {
        error: err instanceof Error ? err.message : 'unknown',
      });
      throw err;
    }
  }

  async reloadFromDb(): Promise<void> {
    const rows = await prisma.systemSetting.findMany();
    for (const row of rows) {
      const def = DEFINITION_MAP.get(row.key);
      const isSecret = row.isSecret || Boolean(def?.isSecret);
      const plain = decryptStoredValue(row.key, row.value, isSecret);
      this.cache.set(row.key, plain);
    }
    setDynamicLogLevel(this.get('LOG_LEVEL'));
  }

  get(key: string): string {
    return this.cache.get(key) ?? DEFINITION_MAP.get(key)?.defaultValue() ?? '';
  }

  /** An empty or unusable stored value counts as the default, never as "off" or "no limit". */
  getBoolean(key: string): boolean {
    const value = this.get(key) || DEFINITION_MAP.get(key)?.defaultValue() || '';
    return value.toLowerCase() === 'true' || value === '1';
  }

  getNumber(key: string): number {
    const stored = this.get(key).trim();
    const value = stored === '' ? NaN : Number(stored);
    return Number.isFinite(value) ? value : Number(DEFINITION_MAP.get(key)?.defaultValue() ?? 0);
  }

  isInitialized(): boolean {
    return this.initialized;
  }

  async listBaselineExceptions(): Promise<BaselineException[]> {
    const rows = await prisma.systemSetting.findMany({
      where: { key: { in: SYSTEM_SETTING_DEFINITIONS.filter(d => d.baseline).map(d => d.key) } },
      select: { key: true, value: true, updatedBy: true, updatedAt: true },
    });
    const deviating = rows.filter(row => !DEFINITION_MAP.get(row.key)?.baseline?.isMet(row.value));
    const ownerIds = deviating.map(row => row.updatedBy).filter((id): id is string => Boolean(id));
    const owners = ownerIds.length
      ? await prisma.user.findMany({ where: { id: { in: ownerIds } }, select: { id: true, email: true } })
      : [];
    return deviating.map(row => {
      const owner = owners.find(user => user.id === row.updatedBy)?.email ?? null;
      const reviewBy = owner ? new Date(row.updatedAt.getTime() + EXCEPTION_REVIEW_DAYS * 86_400_000) : null;
      return {
        key: row.key,
        expected: DEFINITION_MAP.get(row.key)!.baseline!.expected,
        current: row.value,
        owner,
        approvedAt: owner ? row.updatedAt : null,
        reviewBy,
        needsReview: !reviewBy || reviewBy.getTime() <= Date.now(),
      };
    });
  }

  async reportBaselineExceptions(): Promise<void> {
    for (const exception of await this.listBaselineExceptions()) {
      logger.warn('[Security] Setting differs from the security baseline', { ...exception });
    }
  }

  /** Confirm an exception for another review period. Returns false when the setting is not one. */
  async approveException(key: string, actorId: string, tenantId?: string): Promise<boolean> {
    const exception = (await this.listBaselineExceptions()).find(e => e.key === key);
    if (!exception) return false;
    await prisma.systemSetting.update({ where: { key }, data: { updatedBy: actorId, updatedAt: new Date() } });
    await safeLogAuditEvent({
      tenantId: tenantId || null,
      actorId,
      actorType: 'USER',
      action: 'BASELINE_EXCEPTION_APPROVED',
      resourceType: 'SYSTEM_SETTING',
      resourceId: key,
      metadata: { expected: exception.expected, current: exception.current },
    });
    return true;
  }

  async listForAdmin() {
    if (!this.initialized) {
      await this.init();
    }
    const rows = await prisma.systemSetting.findMany({
      orderBy: [{ sortOrder: 'asc' }, { key: 'asc' }],
    });

    const exceptions = new Map((await this.listBaselineExceptions()).map(e => [e.key, e]));
    return rows.map(row => {
      const plain = decryptStoredValue(row.key, row.value, row.isSecret);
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
        baseline: DEFINITION_MAP.get(row.key)?.baseline?.expected ?? null,
        exception: exceptions.get(row.key) ?? null,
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
    const plain = row ? decryptStoredValue(key, row.value, true) : this.get(key);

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

    // Pre-validate global IP restriction settings before persisting any change
    const nextAllowlistRaw =
      updates.GLOBAL_ALLOWED_IPS !== undefined
        ? String(updates.GLOBAL_ALLOWED_IPS ?? '')
        : this.get('GLOBAL_ALLOWED_IPS');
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
        : this.getBoolean('ENABLE_GLOBAL_IP_RESTRICTION');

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
        : this.getBoolean('ALLOW_PASSWORD_LOGIN');

    const nextOtpLogin =
      updates.ALLOW_OTP_LOGIN !== undefined
        ? updates.ALLOW_OTP_LOGIN === true ||
          String(updates.ALLOW_OTP_LOGIN).toLowerCase() === 'true' ||
          String(updates.ALLOW_OTP_LOGIN) === '1'
        : this.getBoolean('ALLOW_OTP_LOGIN');

    if (!nextPasswordLogin && !nextOtpLogin) {
      throw new Error(
        'Cannot disable both Password Authentication and Email OTP Login at the same time — keep at least one login method enabled to prevent lockout.',
      );
    }

    // Check everything first, so an invalid value leaves all settings as they were. Unchanged
    // values are skipped: saving the page must not renew the approval of an exception.
    const changes: Array<{ def: SystemSettingDefinition; value: string }> = [];
    for (const [key, raw] of Object.entries(updates)) {
      const def = DEFINITION_MAP.get(key);
      if (!def) continue;
      const value = normalizeValue(def, raw);
      if ((def.isSecret && value === MASKED_SECRET_VALUE) || value === this.get(key)) continue;
      changes.push({ def, value });
    }

    const enforcesTotp = changes.some(c => c.def.key === 'REQUIRE_TOTP_2FA' && c.value === 'true');
    if (enforcesTotp) {
      const actor = await prisma.user.findUnique({ where: { id: actorId }, select: { totpEnabled: true } });
      if (!actor?.totpEnabled) {
        throw new Error('Set up an authenticator app for your own account before you make it mandatory for everyone.');
      }
    }

    await prisma.$transaction(async tx => {
      for (const { def, value } of changes) {
        const stored = def.isSecret ? encryptStoredSecret(def.key, value) : value;
        await tx.systemSetting.upsert({
          where: { key: def.key },
          update: { value: stored, updatedBy: actorId },
          create: {
            key: def.key,
            category: def.category,
            label: def.label,
            description: def.description,
            value: stored,
            valueType: def.valueType,
            isSecret: Boolean(def.isSecret),
            options: def.options || [],
            sortOrder: def.sortOrder,
            updatedBy: actorId,
          },
        });
      }
      if (enforcesTotp) {
        await tx.userSession.updateMany({
          where: { revokedAt: null, user: { totpEnabled: false } },
          data: { revokedAt: new Date(), revokedBy: actorId, revokeReason: 'Authenticator app became mandatory' },
        });
      }
    });

    const previous = new Map(changes.map(c => [c.def.key, this.get(c.def.key)]));
    for (const { def, value } of changes) this.cache.set(def.key, value);
    const updatedKeys = changes.map(c => c.def.key);
    const policyChanges = Object.fromEntries(
      changes
        .filter(c => ['boolean', 'number', 'select'].includes(c.def.valueType))
        .map(c => [c.def.key, { from: previous.get(c.def.key), to: c.value }]),
    );

    setDynamicLogLevel(this.get('LOG_LEVEL'));

    if (updatedKeys.length > 0) {
      await safeLogAuditEvent({
        tenantId: tenantId || null,
        actorId,
        actorType: 'USER',
        action: 'SYSTEM_SETTINGS_UPDATE',
        resourceType: 'SYSTEM_SETTING',
        resourceId: 'global',
        metadata: { updatedKeys, changes: policyChanges },
      });
    }

    return { updatedKeys };
  }

  getPublicConfig(options?: { includeAuthenticated?: boolean; includeWebLogger?: boolean }) {
    const includeAuth = Boolean(options?.includeAuthenticated);
    const includeLogger = includeAuth || Boolean(options?.includeWebLogger);

    const basePublic = {
      appName: this.get('APP_NAME'),
      appBaseUrl: this.get('APP_BASE_URL'),
      maintenanceBannerText: this.get('MAINTENANCE_BANNER_TEXT').trim(),
      enableSwagger: this.getBoolean('ENABLE_SWAGGER'),
      allowPasswordLogin: this.getBoolean('ALLOW_PASSWORD_LOGIN'),
      allowOtpLogin: this.getBoolean('ALLOW_OTP_LOGIN'),
      requireTotp2fa: this.getBoolean('REQUIRE_TOTP_2FA'),
      requireStrongPassword: this.getBoolean('REQUIRE_STRONG_PASSWORD'),
      minPasswordLength: this.getNumber('MIN_PASSWORD_LENGTH'),
      allowExternalShareLinks: this.getBoolean('ALLOW_EXTERNAL_SHARE_LINKS'),
      isProduction: config.IS_PRODUCTION,
      smtpConfigured: this.buildSmtpTransport().configured,
    };

    if (!includeAuth && !includeLogger) {
      return basePublic;
    }

    if (!includeAuth && includeLogger) {
      return {
        ...basePublic,
        enableConsoleLog: this.getBoolean('ENABLE_CONSOLE_LOG'),
        logLevel: this.get('LOG_LEVEL'),
      };
    }

    return {
      ...basePublic,
      enableConsoleLog: this.getBoolean('ENABLE_CONSOLE_LOG'),
      logLevel: this.get('LOG_LEVEL'),
      allowSelfJitApproval: this.getBoolean('ALLOW_SELF_JIT_APPROVAL'),
      maxJitDurationHours: this.getNumber('MAX_JIT_DURATION_HOURS'),
      requirePassportIpAllowlist: this.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST'),
      maxPassportTokenTtl: this.get('MAX_PASSPORT_TOKEN_TTL'),
      globalIpRestrictionEnabled: this.getBoolean('ENABLE_GLOBAL_IP_RESTRICTION'),
      invalidateSessionsOnRestart: this.getBoolean('INVALIDATE_SESSIONS_ON_RESTART'),
      vaultReadOnlyMode: this.getBoolean('VAULT_READ_ONLY_MODE'),
      auditAutoPruneEnabled: this.getBoolean('AUDIT_AUTO_PRUNE_ENABLED'),
      trashRetentionDays: this.getNumber('TRASH_RETENTION_DAYS'),
      enableScheduledSecurityDigest: this.getBoolean('ENABLE_SCHEDULED_SECURITY_DIGEST'),
      clipboardClearSeconds: this.getNumber('CLIPBOARD_CLEAR_SECONDS'),
      maxExternalShareHours: this.getNumber('MAX_EXTERNAL_SHARE_HOURS'),
      requireExternalSharePin: this.getBoolean('REQUIRE_EXTERNAL_SHARE_PIN'),
      maxExternalShareViews: this.getNumber('MAX_EXTERNAL_SHARE_VIEWS'),
      maxInternalShareDays: this.getNumber('MAX_INTERNAL_SHARE_DAYS'),
      defaultRotationDays: this.getNumber('DEFAULT_ROTATION_DAYS'),
      sessionAbsoluteTimeoutHours: this.getNumber('SESSION_ABSOLUTE_TIMEOUT_HOURS'),
      accessTokenTtlMinutes: this.getNumber('ACCESS_TOKEN_TTL_MINUTES'),
      sessionIdleTimeoutMinutes: this.getNumber('SESSION_IDLE_TIMEOUT_MINUTES'),
      maxActiveSessionsPerUser: this.getNumber('MAX_ACTIVE_SESSIONS_PER_USER'),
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
    const provider = (this.get('SMTP_PROVIDER').trim().toUpperCase() || 'CUSTOM');
    const rawHost = this.get('SMTP_HOST').trim();
    const rawPort = this.getNumber('SMTP_PORT');
    const rawSecure = this.getBoolean('SMTP_SECURE') || rawPort === 465;
    const rawUser = this.get('SMTP_USER').trim();
    const pass = this.get('SMTP_PASS');
    const from = this.get('SMTP_FROM').trim() || 'noreply@infravault.local';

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
      const appName = this.get('APP_NAME');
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
