import { Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import prisma from '../lib/prisma';
import { config } from '../config/env';
import { getRedisClient, isRedisConnected } from '../config/redis';
import { encryptionService } from '../services/encryption';
import { backupService } from '../services/backup.service';
import { demoSeedService } from '../services/demo-seed.service';
import { authService } from '../services/user-auth';
import { maintenanceService } from '../services/maintenance.service';
import { sessionManagerService } from '../services/session-manager.service';
import { systemSettingsService } from '../services/system-settings.service';
import { safeLogAuditEvent } from '../services/audit.service';
import { extractRequestClientIp, parseAllowlistEntries } from '../utils/ip-allowlist';
import { getAuthContext } from '../utils/request';

/** GET /api/v1/system-settings/public */
export async function getPublicSystemSettings(req: Request, res: Response): Promise<void> {
  let includeAuthenticated = false;
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) {
      try {
        const decoded = jwt.verify(token, config.JWT_SECRET) as {
          sub?: string;
          epoch?: number;
          jti?: string;
        };
        const jtiBlocked = decoded?.jti ? await authService.isJtiRevoked(String(decoded.jti)) : false;
        if (!jtiBlocked && decoded?.sub) {
          const dbUser = await prisma.user.findUnique({
            where: { id: String(decoded.sub) },
            select: { id: true, tokenEpoch: true },
          });
          if (dbUser && (decoded.epoch === undefined || Number(decoded.epoch) === dbUser.tokenEpoch)) {
            if (decoded.jti) {
              const sess = await prisma.userSession.findUnique({
                where: { jti: String(decoded.jti) },
                select: { revokedAt: true, expiresAt: true },
              });
              if (sess && !sess.revokedAt && sess.expiresAt > new Date()) {
                includeAuthenticated = true;
              }
            } else {
              includeAuthenticated = true;
            }
          }
        }
      } catch {
        includeAuthenticated = false;
      }
    }
  }

  const clientIp = extractRequestClientIp(req);
  const isInternalContainerRequest =
    clientIp === '127.0.0.1' ||
    clientIp === '::1' ||
    clientIp.startsWith('172.') ||
    clientIp.startsWith('10.');
  const hostHeader = typeof req.headers.host === 'string' ? req.headers.host.toLowerCase() : '';
  const includeWebLogger =
    isInternalContainerRequest &&
    (hostHeader.startsWith('api:') || req.headers['x-infravault-web-logger'] === '1');

  res.json({
    ...systemSettingsService.getPublicConfig({ includeAuthenticated, includeWebLogger }),
    ...(includeAuthenticated ? { clientIp } : {}),
  });
}

/** GET /api/v1/system-settings/info — Full stack service health & version diagnostics */
export async function getSystemInfo(_req: Request, res: Response): Promise<void> {
  const mem = process.memoryUsage();

  // Probe PostgreSQL version & aggregate row counts
  let pgStatus: 'HEALTHY' | 'DEGRADED' = 'DEGRADED';
  let pgVersion = 'unknown';
  let pgLatencyMs: number | null = null;
  let counts = {
    organizations: 0,
    projects: 0,
    users: 0,
    totpEnrolledUsers: 0,
    activeSessions: 0,
    secrets: 0,
    customRoles: 0,
    auditLogs: 0,
    systemSettings: 0,
  };

  try {
    const t0 = Date.now();
    const verRows = await prisma.$queryRawUnsafe<Array<{ version: string }>>('SELECT version()');
    pgLatencyMs = Date.now() - t0;
    pgVersion = verRows?.[0]?.version?.split(',')[0] || 'PostgreSQL';
    pgStatus = 'HEALTHY';

    const now = new Date();
    const [orgs, projects, users, totpEnrolledUsers, activeSessions, secrets, customRoles, auditLogs, sysSettings] = await Promise.all([
      prisma.tenant.count(),
      prisma.project.count(),
      prisma.user.count(),
      prisma.user.count({ where: { totpEnabled: true } }),
      prisma.userSession.count({ where: { revokedAt: null, expiresAt: { gt: now } } }),
      prisma.secret.count({ where: { isDeleted: false } }),
      prisma.customRole.count(),
      prisma.auditLog.count(),
      prisma.systemSetting.count(),
    ]);
    counts = {
      organizations: orgs,
      projects,
      users,
      totpEnrolledUsers,
      activeSessions,
      secrets,
      customRoles,
      auditLogs,
      systemSettings: sysSettings,
    };
  } catch {
    pgStatus = 'DEGRADED';
  }

  // Probe Redis ping & latency
  let redisStatus: 'HEALTHY' | 'DEGRADED' = isRedisConnected() ? 'HEALTHY' : 'DEGRADED';
  let redisLatencyMs: number | null = null;
  try {
    const client = await getRedisClient();
    if (client) {
      const r0 = Date.now();
      await client.ping();
      redisLatencyMs = Date.now() - r0;
      redisStatus = 'HEALTHY';
    } else {
      redisStatus = 'DEGRADED';
    }
  } catch {
    redisStatus = 'DEGRADED';
  }

  // Probe Web Frontend container health
  let webStatus: 'HEALTHY' | 'DEGRADED' = 'DEGRADED';
  let webLatencyMs: number | null = null;
  const webInternalUrl = (process.env.WEB_INTERNAL_URL || 'http://frontend:8082').trim().replace(/\/+$/, '');
  try {
    const w0 = Date.now();
    const webRes = await fetch(`${webInternalUrl}/login`, {
      method: 'GET',
      signal: AbortSignal.timeout(1500),
    });
    webLatencyMs = Date.now() - w0;
    webStatus = webRes.ok ? 'HEALTHY' : 'DEGRADED';
  } catch {
    webStatus = 'DEGRADED';
  }

  res.json({
    timestamp: new Date().toISOString(),
    overallStatus: pgStatus === 'HEALTHY' && redisStatus === 'HEALTHY' ? 'HEALTHY' : 'DEGRADED',
    services: {
      api: {
        status: 'HEALTHY',
        name: systemSettingsService.get('APP_NAME', config.APP_NAME),
        version: '2.0.0',
        nodeVersion: process.version,
        platform: `${process.platform}/${process.arch}`,
        environment: config.NODE_ENV,
        uptimeSeconds: Math.floor(process.uptime()),
        memoryMb: {
          rss: Math.round(mem.rss / (1024 * 1024)),
          heapUsed: Math.round(mem.heapUsed / (1024 * 1024)),
          heapTotal: Math.round(mem.heapTotal / (1024 * 1024)),
        },
        baseUrl: systemSettingsService.get('APP_BASE_URL', config.API_URL || ''),
      },
      web: {
        status: webStatus,
        latencyMs: webLatencyMs,
        url: webInternalUrl,
        port: Number(process.env.FRONTEND_PORT || 8082),
        consoleLogEnabled: systemSettingsService.getBoolean('ENABLE_CONSOLE_LOG', true),
        logLevel: systemSettingsService.get('LOG_LEVEL', 'INFO'),
      },
      database: {
        status: pgStatus,
        engine: pgVersion,
        latencyMs: pgLatencyMs,
        counts,
      },
      redis: {
        status: redisStatus,
        latencyMs: redisLatencyMs,
      },
      security: {
        encryptionAlgorithm: 'AES-256-GCM (Envelope DEK/KEK)',
        kekConfigured: encryptionService.validateConfig(),
        hmacAuditChain: Boolean(config.AUDIT_HMAC_SECRET || config.ENCRYPTION_MASTER_KEY),
        dedicatedAuditHmacSecret: Boolean(config.AUDIT_HMAC_SECRET),
        swaggerEnabled: systemSettingsService.getBoolean('ENABLE_SWAGGER', true),
        allowPasswordLogin: systemSettingsService.getBoolean('ALLOW_PASSWORD_LOGIN', true),
        allowOtpLogin: systemSettingsService.getBoolean('ALLOW_OTP_LOGIN', true),
        requireTotp2fa: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA', false),
        requireStrongPassword: systemSettingsService.getBoolean('REQUIRE_STRONG_PASSWORD', false),
        allowSelfJitApproval: systemSettingsService.getBoolean('ALLOW_SELF_JIT_APPROVAL', true),
        maxJitDurationHours: systemSettingsService.getNumber('MAX_JIT_DURATION_HOURS', 168),
        requirePassportIpAllowlist: systemSettingsService.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST', false),
        maxPassportTokenTtl: systemSettingsService.get('MAX_PASSPORT_TOKEN_TTL', '24h'),
        vaultReadOnlyMode: systemSettingsService.getBoolean('VAULT_READ_ONLY_MODE', false),
        auditAutoPruneEnabled: systemSettingsService.getBoolean('AUDIT_AUTO_PRUNE_ENABLED', false),
        trashRetentionDays: systemSettingsService.getNumber('TRASH_RETENTION_DAYS', 30),
        enableScheduledSecurityDigest: systemSettingsService.getBoolean('ENABLE_SCHEDULED_SECURITY_DIGEST', true),
        maxInternalShareDays: systemSettingsService.getNumber('MAX_INTERNAL_SHARE_DAYS', 365),
        allowExternalShareLinks: systemSettingsService.getBoolean('ALLOW_EXTERNAL_SHARE_LINKS', true),
        requireExternalSharePin: systemSettingsService.getBoolean('REQUIRE_EXTERNAL_SHARE_PIN', false),
        maxExternalShareViews: systemSettingsService.getNumber('MAX_EXTERNAL_SHARE_VIEWS', 10),
        maintenanceBannerActive: systemSettingsService.get('MAINTENANCE_BANNER_TEXT', '').trim().length > 0,
        defaultRotationDays: systemSettingsService.getNumber('DEFAULT_ROTATION_DAYS', 90),
        accessTokenTtlMinutes: systemSettingsService.getNumber('ACCESS_TOKEN_TTL_MINUTES', 1440),
        trustedProxies: systemSettingsService.get('TRUSTED_PROXIES', config.TRUST_PROXY),
        smtpProvider: systemSettingsService.get('SMTP_PROVIDER', 'CUSTOM'),
        smtpConfigured: systemSettingsService.buildSmtpTransport().configured,
        otpConsoleFallback: systemSettingsService.getBoolean('OTP_CONSOLE_FALLBACK', true),
        enableConsoleLog: systemSettingsService.getBoolean('ENABLE_CONSOLE_LOG', true),
        logLevel: systemSettingsService.get('LOG_LEVEL', 'INFO'),
        globalIpRestrictionEnabled: systemSettingsService.getBoolean('ENABLE_GLOBAL_IP_RESTRICTION', false),
        globalAllowedIpCount: parseAllowlistEntries(systemSettingsService.get('GLOBAL_ALLOWED_IPS', '')).length,
        minPasswordLength: systemSettingsService.getNumber('MIN_PASSWORD_LENGTH', 8),
        maxFailedLoginAttempts: systemSettingsService.getNumber('MAX_FAILED_LOGIN_ATTEMPTS', 5),
        lockoutMinutes: systemSettingsService.getNumber('LOCKOUT_MINUTES', 15),
        sessionIdleTimeoutMinutes: systemSettingsService.getNumber('SESSION_IDLE_TIMEOUT_MINUTES', 60),
        invalidateSessionsOnRestart: systemSettingsService.getBoolean('INVALIDATE_SESSIONS_ON_RESTART', true),
        maxActiveSessionsPerUser: systemSettingsService.getNumber('MAX_ACTIVE_SESSIONS_PER_USER', 0),
      },
    },
  });
}

/** GET /api/v1/system-settings */
export async function listSystemSettings(req: Request, res: Response): Promise<void> {
  try {
    const user = (req as any).user;
    const data = await systemSettingsService.listForAdmin();
    await safeLogAuditEvent({
      tenantId: user?.tenantId || null,
      actorId: user?.sub || 'unknown',
      actorType: 'USER',
      action: 'SYSTEM_SETTINGS_LIST',
      resourceType: 'SYSTEM_SETTING',
      resourceId: 'ALL',
      metadata: { count: data.length },
    });
    res.json({ data });
  } catch {
    res.status(500).json({ error: 'Failed to load system settings' });
  }
}

/** PUT /api/v1/system-settings */
export async function updateSystemSettings(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const payload = req.body?.settings && typeof req.body.settings === 'object' ? req.body.settings : req.body;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    res.status(400).json({ error: 'Expected { settings: { KEY: value } }' });
    return;
  }

  try {
    const result = await systemSettingsService.updateSettings(payload, user.sub, user.tenantId);
    const data = await systemSettingsService.listForAdmin();
    res.json({ success: true, updatedKeys: result.updatedKeys, data });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to update system settings' });
  }
}

/** POST /api/v1/system-settings/:key/reveal */
export async function revealSystemSetting(req: Request, res: Response): Promise<void> {
  const user = (req as any).user;
  const key = String(req.params.key || '').trim();
  const value = await systemSettingsService.revealSecret(key, user.sub, user.tenantId);
  if (value === null) {
    res.status(404).json({ error: 'Revealable secret setting not found' });
    return;
  }
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.json({ key, value });
}

async function assertCallerIsSuperadmin(userId: string): Promise<boolean> {
  const ownerMembership = await prisma.userTenant.findFirst({
    where: { userId, role: 'OWNER' },
    select: { id: true },
  });
  return Boolean(ownerMembership);
}

/** POST /api/v1/system-settings/demo-data — Load multi-org demo dataset (Superadmin OWNER only) */
export async function loadDemoDataEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || authCtx.role !== 'owner') {
    res.status(403).json({ error: 'Forbidden: Only a Superadmin (OWNER) can load demo data.' });
    return;
  }

  const isSuperadmin = await assertCallerIsSuperadmin(authCtx.actorId);
  if (!isSuperadmin) {
    res.status(403).json({ error: 'Forbidden: Live Superadmin (OWNER) membership required.' });
    return;
  }

  const confirmDemoLoad = req.body?.confirmDemoLoad === true;
  const confirmPhrase = typeof req.body?.confirmPhrase === 'string' ? req.body.confirmPhrase.trim() : '';
  if (!confirmDemoLoad || confirmPhrase !== 'LOAD DEMO DATA') {
    res.status(400).json({
      error: 'Explicit confirmation required: confirmDemoLoad=true and confirmPhrase="LOAD DEMO DATA".',
    });
    return;
  }

  try {
    const summary = await demoSeedService.loadDemoData(authCtx.actorId);
    res.status(201).json({
      success: true,
      message: 'Demo dataset loaded across multiple organizations, projects, environments, folders, and shares.',
      summary,
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load demo data' });
  }
}

/** POST /api/v1/system-settings/danger/clean-all-data — Permanently wipe all data (2-step confirmation, Superadmin OWNER only) */
export async function cleanAllDataEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || authCtx.role !== 'owner') {
    res.status(403).json({ error: 'Forbidden: Only a Superadmin (OWNER) can clean all data.' });
    return;
  }

  const isSuperadmin = await assertCallerIsSuperadmin(authCtx.actorId);
  if (!isSuperadmin) {
    res.status(403).json({ error: 'Forbidden: Live Superadmin (OWNER) membership required.' });
    return;
  }

  const confirmStepOne = req.body?.confirmStepOne === true;
  const confirmPhrase = typeof req.body?.confirmPhrase === 'string' ? req.body.confirmPhrase.trim() : '';
  const resetToFactory = req.body?.resetToFactory === true;

  if (!confirmStepOne || confirmPhrase !== 'DELETE ALL DATA') {
    res.status(400).json({
      error: 'Two-step confirmation required: confirmStepOne=true and confirmPhrase="DELETE ALL DATA".',
    });
    return;
  }

  try {
    const result = await demoSeedService.cleanAllData(authCtx.actorId, resetToFactory);
    res.json({
      success: true,
      message: resetToFactory
        ? 'Full factory reset completed. All data and accounts were deleted.'
        : 'All organizations, projects, credentials, shares, and audit data wiped cleanly.',
      ...result,
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to clean data' });
  }
}

/** POST /api/v1/system-settings/test-smtp */
export async function testSystemSmtp(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const recipient = typeof req.body?.to === 'string' && req.body.to.trim() ? req.body.to.trim() : undefined;
  const activeProvider = systemSettingsService.get('SMTP_PROVIDER', 'CUSTOM');
  try {
    const result = await systemSettingsService.testSmtp(recipient);
    await safeLogAuditEvent({
      tenantId: authCtx.tenantId || null,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'SMTP_TEST',
      resourceType: 'SYSTEM_SETTING',
      resourceId: 'SMTP_CONFIG',
      metadata: {
        provider: result.provider,
        mode: recipient ? 'send_test_email' : 'verify_connection',
        recipient: recipient || null,
        ok: result.ok,
        ...(result.messageId ? { messageId: result.messageId } : {}),
      },
    });
    res.status(result.ok ? 200 : 400).json(result);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'SMTP verification failed';
    await safeLogAuditEvent({
      tenantId: authCtx.tenantId || null,
      actorId: authCtx.actorId,
      actorType: authCtx.actorType,
      action: 'SMTP_TEST',
      resourceType: 'SYSTEM_SETTING',
      resourceId: 'SMTP_CONFIG',
      metadata: {
        provider: activeProvider,
        mode: recipient ? 'send_test_email' : 'verify_connection',
        recipient: recipient || null,
        ok: false,
        error: errMsg,
      },
    });
    res.status(400).json({
      ok: false,
      provider: activeProvider,
      message: errMsg,
    });
  }
}

/** POST /api/v1/system-settings/backup/export — Export encrypted .ivbackup snapshot (Superadmin OWNER only) */
export async function exportBackupEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || authCtx.role !== 'owner' || !(await assertCallerIsSuperadmin(authCtx.actorId))) {
    res.status(403).json({ error: 'Forbidden: Only a Superadmin (OWNER) can export encrypted backups.' });
    return;
  }

  const passphrase = typeof req.body?.passphrase === 'string' ? req.body.passphrase : '';
  try {
    const bundle = await backupService.exportEncryptedSnapshot(authCtx.actorId, authCtx.tenantId || null, passphrase);
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.json(bundle);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Backup export failed' });
  }
}

/** POST /api/v1/system-settings/backup/restore — Restore encrypted .ivbackup snapshot (Superadmin OWNER only) */
export async function restoreBackupEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || authCtx.role !== 'owner' || !(await assertCallerIsSuperadmin(authCtx.actorId))) {
    res.status(403).json({ error: 'Forbidden: Only a Superadmin (OWNER) can restore encrypted backups.' });
    return;
  }

  const passphrase = typeof req.body?.passphrase === 'string' ? req.body.passphrase : '';
  const confirmPhrase = typeof req.body?.confirmPhrase === 'string' ? req.body.confirmPhrase.trim() : '';
  if (confirmPhrase !== 'RESTORE BACKUP') {
    res.status(400).json({ error: 'Confirmation phrase "RESTORE BACKUP" is required.' });
    return;
  }

  try {
    const summary = await backupService.restoreEncryptedSnapshot(
      authCtx.actorId,
      authCtx.tenantId || null,
      passphrase,
      req.body?.bundle,
    );
    res.json({ success: true, summary });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Backup restore failed' });
  }
}

/** POST /api/v1/system-settings/kek/rewrap — Migrate older Master KEK ciphertexts onto live KEK (Superadmin OWNER only) */
export async function rewrapMasterKeyEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || authCtx.role !== 'owner' || !(await assertCallerIsSuperadmin(authCtx.actorId))) {
    res.status(403).json({ error: 'Forbidden: Only a Superadmin (OWNER) can re-wrap Master KEK records.' });
    return;
  }

  const previousMasterKeyHex = typeof req.body?.previousMasterKeyHex === 'string' ? req.body.previousMasterKeyHex : '';
  try {
    const summary = await backupService.rewrapMasterKey(authCtx.actorId, authCtx.tenantId || null, previousMasterKeyHex);
    res.json({ success: true, summary });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'KEK re-wrap failed' });
  }
}

/** POST /api/v1/system-settings/sessions/revoke-all-global — Emergency global session purge (Superadmin OWNER only) */
export async function revokeGlobalSessionsEndpoint(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || authCtx.role !== 'owner' || !(await assertCallerIsSuperadmin(authCtx.actorId))) {
    res.status(403).json({ error: 'Forbidden: Only a Superadmin (OWNER) can trigger a global emergency session purge.' });
    return;
  }

  const confirmPhrase = typeof req.body?.confirmPhrase === 'string' ? req.body.confirmPhrase.trim() : '';
  if (confirmPhrase !== 'REVOKE ALL SESSIONS') {
    res.status(400).json({ error: 'Confirmation phrase "REVOKE ALL SESSIONS" is required.' });
    return;
  }

  const keepCurrentSession = req.body?.keepCurrentSession !== false;
  const userPayload = (req as any).user;
  const currentJti = userPayload?.jti ? String(userPayload.jti) : undefined;
  const clientIp = extractRequestClientIp(req);
  const userAgent = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined;

  try {
    const globalSummary = await sessionManagerService.revokeAllActiveGlobally(
      authCtx.actorId,
      jti => authService.revokeJti(jti),
      { keepCurrentJti: keepCurrentSession ? currentJti : undefined },
    );

    let rotatedSession: { accessToken?: string; refreshToken?: string; revokedOtherCount?: number } | null = null;
    if (keepCurrentSession) {
      rotatedSession = await authService.revokeAllSessions(authCtx.actorId, authCtx.tenantId, {
        currentJti,
        ipAddress: clientIp,
        userAgent,
      });
      if (rotatedSession.refreshToken) {
        const proto = typeof req.headers['x-forwarded-proto'] === 'string' ? req.headers['x-forwarded-proto'] : '';
        const isHttps = req.secure || proto.split(',')[0].trim().toLowerCase() === 'https' || (config.API_URL || '').startsWith('https://');
        res.cookie('iv_refresh_token', rotatedSession.refreshToken, {
          httpOnly: true,
          sameSite: 'strict',
          secure: isHttps,
          path: '/api/v1/auth',
          maxAge: 7 * 24 * 60 * 60 * 1000,
        });
      }
    } else {
      res.clearCookie('iv_refresh_token', { httpOnly: true, sameSite: 'strict', path: '/api/v1/auth' });
    }

    await safeLogAuditEvent({
      tenantId: authCtx.tenantId || null,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'SESSIONS_REVOKED_GLOBAL',
      resourceType: 'SYSTEM_SETTING',
      resourceId: 'global-sessions',
      ipAddress: clientIp || null,
      metadata: {
        revokedSessionsCount: globalSummary.revokedSessionsCount + (rotatedSession?.revokedOtherCount || 0),
        affectedUsersCount: globalSummary.affectedUsersCount,
        keepCurrentSession,
      },
    });

    res.json({
      success: true,
      revokedSessionsCount: globalSummary.revokedSessionsCount + (rotatedSession?.revokedOtherCount || 0),
      affectedUsersCount: globalSummary.affectedUsersCount,
      keepCurrentSession,
      ...(rotatedSession?.accessToken ? { accessToken: rotatedSession.accessToken } : {}),
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Global session purge failed' });
  }
}

/** POST /api/v1/system-settings/maintenance/run — Execute scheduled trash & audit retention cleanup on demand (Superadmin OWNER only) */
export async function runMaintenanceNowEndpoint(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  if (authCtx.actorType !== 'USER' || authCtx.role !== 'owner' || !(await assertCallerIsSuperadmin(authCtx.actorId))) {
    res.status(403).json({ error: 'Forbidden: Only a Superadmin (OWNER) can trigger manual retention maintenance.' });
    return;
  }

  try {
    const [purgedTrashCount, prunedAuditCount] = await Promise.all([
      maintenanceService.runScheduledTrashPurge(),
      maintenanceService.runScheduledAuditRetentionPrune(),
    ]);

    await safeLogAuditEvent({
      tenantId: authCtx.tenantId || null,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'MAINTENANCE_RUN_MANUAL',
      resourceType: 'SYSTEM_SETTING',
      resourceId: 'maintenance',
      ipAddress: extractRequestClientIp(req) || null,
      metadata: {
        purgedTrashCount,
        prunedAuditCount,
        trashRetentionDays: systemSettingsService.getNumber('TRASH_RETENTION_DAYS', 30),
        auditAutoPruneEnabled: systemSettingsService.getBoolean('AUDIT_AUTO_PRUNE_ENABLED', false),
      },
    });

    res.json({
      success: true,
      purgedTrashCount,
      prunedAuditCount,
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Maintenance execution failed' });
  }
}
