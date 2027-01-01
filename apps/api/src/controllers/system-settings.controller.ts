import { Request, Response } from 'express';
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
import { resolveSession } from '../middlewares/auth';
import { extractRequestClientIp, isTrustedProxyIp, parseAllowlistEntries } from '../utils/ip-allowlist';
import { clearSessionCookies } from '../utils/cookies';
import { getAuthContext } from '../utils/request';
import { sendFailure } from '../utils/client-error';
import { verifyToken } from '../utils/tokens';
import { sendSession } from './auth.controller';

/** GET /api/v1/system-settings/public */
export async function getPublicSystemSettings(req: Request, res: Response): Promise<void> {
  const header = req.headers.authorization || '';
  const claims = header.startsWith('Bearer ') ? verifyToken('access', header.slice(7).trim()) : null;
  const includeAuthenticated = claims ? (await resolveSession(claims)).ok : false;

  // The web container asks for its log settings directly. Anything that came through a proxy did not.
  const clientIp = extractRequestClientIp(req);
  const includeWebLogger =
    !req.headers['x-forwarded-for'] && isTrustedProxyIp(req.socket.remoteAddress, 'loopback,uniquelocal');

  res.json({
    ...systemSettingsService.getPublicConfig({ includeAuthenticated, includeWebLogger }),
    ...(includeAuthenticated ? { clientIp } : {}),
  });
}

/** GET /api/v1/system-settings/info — Full stack service health & version diagnostics */
export async function getSystemInfo(_req: Request, res: Response): Promise<void> {
  const mem = process.memoryUsage();

  // Probe PostgreSQL version & aggregate row counts
  let pgStatus: 'HEALTHY' | 'DEGRADED';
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
  let redisStatus: 'HEALTHY' | 'DEGRADED';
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
  let webStatus: 'HEALTHY' | 'DEGRADED';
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
        name: systemSettingsService.get('APP_NAME'),
        version: '2.2.0',
        nodeVersion: process.version,
        platform: `${process.platform}/${process.arch}`,
        environment: config.NODE_ENV,
        uptimeSeconds: Math.floor(process.uptime()),
        memoryMb: {
          rss: Math.round(mem.rss / (1024 * 1024)),
          heapUsed: Math.round(mem.heapUsed / (1024 * 1024)),
          heapTotal: Math.round(mem.heapTotal / (1024 * 1024)),
        },
        baseUrl: systemSettingsService.get('APP_BASE_URL'),
      },
      web: {
        status: webStatus,
        latencyMs: webLatencyMs,
        url: webInternalUrl,
        port: Number(process.env.FRONTEND_PORT || 8082),
        consoleLogEnabled: systemSettingsService.getBoolean('ENABLE_CONSOLE_LOG'),
        logLevel: systemSettingsService.get('LOG_LEVEL'),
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
        baselineExceptions: await systemSettingsService.listBaselineExceptions(),
        hmacAuditChain: Boolean(config.AUDIT_HMAC_SECRET || config.ENCRYPTION_MASTER_KEY),
        dedicatedAuditHmacSecret: Boolean(config.AUDIT_HMAC_SECRET),
        swaggerEnabled: systemSettingsService.getBoolean('ENABLE_SWAGGER'),
        allowPasswordLogin: systemSettingsService.getBoolean('ALLOW_PASSWORD_LOGIN'),
        allowOtpLogin: systemSettingsService.getBoolean('ALLOW_OTP_LOGIN'),
        oidcEnabled: systemSettingsService.getBoolean('OIDC_ENABLED'),
        ldapEnabled: systemSettingsService.getBoolean('LDAP_ENABLED'),
        requireTotp2fa: systemSettingsService.getBoolean('REQUIRE_TOTP_2FA'),
        requireStrongPassword: systemSettingsService.getBoolean('REQUIRE_STRONG_PASSWORD'),
        allowSelfJitApproval: systemSettingsService.getBoolean('ALLOW_SELF_JIT_APPROVAL'),
        maxJitDurationHours: systemSettingsService.getNumber('MAX_JIT_DURATION_HOURS'),
        requirePassportIpAllowlist: systemSettingsService.getBoolean('REQUIRE_PASSPORT_IP_ALLOWLIST'),
        maxPassportTokenTtl: systemSettingsService.get('MAX_PASSPORT_TOKEN_TTL'),
        vaultReadOnlyMode: systemSettingsService.getBoolean('VAULT_READ_ONLY_MODE'),
        auditAutoPruneEnabled: systemSettingsService.getBoolean('AUDIT_AUTO_PRUNE_ENABLED'),
        trashRetentionDays: systemSettingsService.getNumber('TRASH_RETENTION_DAYS'),
        enableScheduledSecurityDigest: systemSettingsService.getBoolean('ENABLE_SCHEDULED_SECURITY_DIGEST'),
        maxInternalShareDays: systemSettingsService.getNumber('MAX_INTERNAL_SHARE_DAYS'),
        allowExternalShareLinks: systemSettingsService.getBoolean('ALLOW_EXTERNAL_SHARE_LINKS'),
        requireExternalSharePin: systemSettingsService.getBoolean('REQUIRE_EXTERNAL_SHARE_PIN'),
        maxExternalShareViews: systemSettingsService.getNumber('MAX_EXTERNAL_SHARE_VIEWS'),
        credentialExportMode: systemSettingsService.get('CREDENTIAL_EXPORT_MODE'),
        maintenanceBannerActive: systemSettingsService.get('MAINTENANCE_BANNER_TEXT').trim().length > 0,
        defaultRotationDays: systemSettingsService.getNumber('DEFAULT_ROTATION_DAYS'),
        accessTokenTtlMinutes: systemSettingsService.getNumber('ACCESS_TOKEN_TTL_MINUTES'),
        trustedProxies: systemSettingsService.get('TRUSTED_PROXIES'),
        smtpProvider: systemSettingsService.get('SMTP_PROVIDER'),
        smtpConfigured: systemSettingsService.buildSmtpTransport().configured,
        otpConsoleFallback: systemSettingsService.getBoolean('OTP_CONSOLE_FALLBACK'),
        enableConsoleLog: systemSettingsService.getBoolean('ENABLE_CONSOLE_LOG'),
        logLevel: systemSettingsService.get('LOG_LEVEL'),
        globalIpRestrictionEnabled: systemSettingsService.getBoolean('ENABLE_GLOBAL_IP_RESTRICTION'),
        globalAllowedIpCount: parseAllowlistEntries(systemSettingsService.get('GLOBAL_ALLOWED_IPS')).length,
        minPasswordLength: systemSettingsService.getNumber('MIN_PASSWORD_LENGTH'),
        maxFailedLoginAttempts: systemSettingsService.getNumber('MAX_FAILED_LOGIN_ATTEMPTS'),
        lockoutMinutes: systemSettingsService.getNumber('LOCKOUT_MINUTES'),
        sessionIdleTimeoutMinutes: systemSettingsService.getNumber('SESSION_IDLE_TIMEOUT_MINUTES'),
        invalidateSessionsOnRestart: systemSettingsService.getBoolean('INVALIDATE_SESSIONS_ON_RESTART'),
        maxActiveSessionsPerUser: systemSettingsService.getNumber('MAX_ACTIVE_SESSIONS_PER_USER'),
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
    sendFailure(res, err, 'Failed to update system settings');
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

/** POST /api/v1/system-settings/:key/approve-exception */
export async function approveSettingException(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const approved = await systemSettingsService.approveException(
    String(req.params.key || ''),
    authCtx.actorId,
    authCtx.tenantId,
  );
  if (!approved) {
    res.status(404).json({ error: 'This setting does not differ from the security baseline' });
    return;
  }
  res.json({ success: true, data: await systemSettingsService.listForAdmin() });
}

/** POST /api/v1/system-settings/demo-data — Load multi-org demo dataset (platform administrators only) */
export async function loadDemoDataEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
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
    sendFailure(res, err, 'Failed to load demo data');
  }
}

/** POST /api/v1/system-settings/danger/clean-all-data — Permanently wipe all data (2-step confirmation, platform administrators only) */
export async function cleanAllDataEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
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
    const result = await demoSeedService.cleanAllData(authCtx.actorId, authCtx.sessionId as string, resetToFactory);
    if (resetToFactory) clearSessionCookies(req, res);
    res.json({
      success: true,
      message: resetToFactory
        ? 'Full factory reset completed. All data and accounts were deleted. Create a setup token on the server to register the first administrator.'
        : 'All organizations, projects, credentials, shares, and audit data wiped cleanly.',
      ...result,
    });
  } catch (err) {
    sendFailure(res, err, 'Failed to clean data');
  }
}

/** POST /api/v1/system-settings/test-smtp */
export async function testSystemSmtp(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const recipient = typeof req.body?.to === 'string' && req.body.to.trim() ? req.body.to.trim() : undefined;
  const activeProvider = systemSettingsService.get('SMTP_PROVIDER');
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

/** POST /api/v1/system-settings/backup/export — Export encrypted .ivbackup snapshot (platform administrators only) */
export async function exportBackupEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
  const passphrase = typeof req.body?.passphrase === 'string' ? req.body.passphrase : '';
  try {
    // Owners get their own organization. Only a platform administrator can export everything.
    const wholeInstallation = Boolean(authCtx.isPlatformAdmin) && req.body?.scope !== 'organization';
    if (!wholeInstallation && (authCtx.orgRole !== 'OWNER' || !authCtx.tenantId)) {
      res.status(403).json({ error: 'Forbidden: Only an organization OWNER or a platform administrator can export backups.' });
      return;
    }
    const bundle = await backupService.exportEncryptedSnapshot(authCtx.actorId, authCtx.tenantId || null, passphrase, {
      onlyTenantId: wholeInstallation ? undefined : authCtx.tenantId,
    });
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.json(bundle);
  } catch (err) {
    sendFailure(res, err, 'Backup export failed');
  }
}

/** POST /api/v1/system-settings/backup/restore — Restore encrypted .ivbackup snapshot (platform administrators only) */
export async function restoreBackupEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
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
    sendFailure(res, err, 'Backup restore failed');
  }
}

/** POST /api/v1/system-settings/kek/rewrap — Migrate older Master KEK ciphertexts onto live KEK (platform administrators only) */
export async function rewrapMasterKeyEndpoint(req: Request, res: Response): Promise<void> {
  req.setTimeout(120_000);
  res.setTimeout(120_000);
  const authCtx = getAuthContext(req);
  const previousMasterKeyHex = typeof req.body?.previousMasterKeyHex === 'string' ? req.body.previousMasterKeyHex : '';
  try {
    const summary = await backupService.rewrapMasterKey(authCtx.actorId, authCtx.tenantId || null, previousMasterKeyHex);
    res.json({ success: true, summary });
  } catch (err) {
    sendFailure(res, err, 'KEK re-wrap failed');
  }
}

/** POST /api/v1/system-settings/sessions/revoke-all-global — Emergency global session purge (platform administrators only) */
export async function revokeGlobalSessionsEndpoint(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
  const confirmPhrase = typeof req.body?.confirmPhrase === 'string' ? req.body.confirmPhrase.trim() : '';
  if (confirmPhrase !== 'REVOKE ALL SESSIONS') {
    res.status(400).json({ error: 'Confirmation phrase "REVOKE ALL SESSIONS" is required.' });
    return;
  }

  const keepCurrentSession = req.body?.keepCurrentSession !== false;
  const clientIp = extractRequestClientIp(req);
  const userAgent = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined;

  try {
    const globalSummary = await sessionManagerService.revokeAllActiveGlobally(authCtx.actorId, {
      keepSessionId: keepCurrentSession ? authCtx.sessionId : undefined,
    });

    await safeLogAuditEvent({
      tenantId: authCtx.tenantId || null,
      actorId: authCtx.actorId,
      actorType: 'USER',
      action: 'SESSIONS_REVOKED_GLOBAL',
      resourceType: 'SYSTEM_SETTING',
      resourceId: 'global-sessions',
      ipAddress: clientIp || null,
      metadata: {
        revokedSessionsCount: globalSummary.revokedSessionsCount,
        affectedUsersCount: globalSummary.affectedUsersCount,
        keepCurrentSession,
      },
    });

    const summary = {
      success: true,
      revokedSessionsCount: globalSummary.revokedSessionsCount,
      affectedUsersCount: globalSummary.affectedUsersCount,
      keepCurrentSession,
    };
    if (!keepCurrentSession) {
      clearSessionCookies(req, res);
      res.json(summary);
      return;
    }
    const renewed = await authService.revokeAllSessions(authCtx.actorId, authCtx.tenantId as string, {
      sessionId: authCtx.sessionId as string,
      ipAddress: clientIp,
      userAgent,
    });
    sendSession(req, res, { ...renewed, ...summary });
  } catch (err) {
    sendFailure(res, err, 'Global session purge failed');
  }
}

/** POST /api/v1/system-settings/maintenance/run — Execute scheduled trash & audit retention cleanup on demand (platform administrators only) */
export async function runMaintenanceNowEndpoint(req: Request, res: Response): Promise<void> {
  const authCtx = getAuthContext(req);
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
        trashRetentionDays: systemSettingsService.getNumber('TRASH_RETENTION_DAYS'),
        auditAutoPruneEnabled: systemSettingsService.getBoolean('AUDIT_AUTO_PRUNE_ENABLED'),
      },
    });

    res.json({
      success: true,
      purgedTrashCount,
      prunedAuditCount,
    });
  } catch (err) {
    sendFailure(res, err, 'Maintenance execution failed');
  }
}
