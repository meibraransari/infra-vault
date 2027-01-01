import './config/startup-check';
import app from './app';
import prisma from './lib/prisma';
import { config } from './config/env';
import { assertSchemaIsCurrent } from './config/schema-check';
import { disconnectRedis } from './config/redis';
import { systemSettingsService } from './services/system-settings.service';
import { backupService } from './services/backup.service';
import { sessionManagerService } from './services/session-manager.service';
import { maintenanceService } from './services/maintenance.service';
import { logger } from './utils/logger';

if (!config.AUDIT_HMAC_SECRET) {
  logger.warn(
    '[Security] Dedicated AUDIT_HMAC_SECRET is not set — using domain-separated HMAC subkey derived from ENCRYPTION_MASTER_KEY (recommended: set separate 64-hex AUDIT_HMAC_SECRET in .env)',
  );
}

let server: ReturnType<typeof app.listen> | undefined;

const errorText = (err: unknown) => (err instanceof Error ? err.message : 'unknown');

/** The settings contain access rules, so the API does not open its port before it has read them. */
async function loadSettings(attempts = 10): Promise<void> {
  for (let attempt = 1; ; attempt++) {
    try {
      await systemSettingsService.init();
      return;
    } catch (err) {
      if (attempt >= attempts) throw err;
      logger.warn('[Startup] System settings are not available yet, retrying', { attempt, error: errorText(err) });
      await new Promise(resolve => setTimeout(resolve, 3000));
    }
  }
}

async function start() {
  await assertSchemaIsCurrent();
  await loadSettings();
  await backupService.assertMasterKeyFits();
  if (systemSettingsService.getBoolean('INVALIDATE_SESSIONS_ON_RESTART')) {
    const revokedOnBoot = await sessionManagerService.revokeAllActiveOnServerRestart();
    if (revokedOnBoot > 0) {
      logger.info('[SessionManager] Invalidated prior active sessions on server restart', { revokedOnBoot });
    }
  }
  await systemSettingsService.reportBaselineExceptions();
  maintenanceService.startSchedulers();
  server = app.listen(config.PORT, config.HOST, () => {
    logger.info(`${systemSettingsService.get('APP_NAME')} API running`, {
      host: config.HOST,
      port: config.PORT,
      environment: config.NODE_ENV,
      swaggerEnabled: systemSettingsService.getBoolean('ENABLE_SWAGGER'),
    });
  });
}

start().catch(err => {
  logger.error('[Startup] The API could not start', { error: errorText(err) });
  process.exit(1);
});

// A background task nobody waits for must not take the whole service down.
process.on('unhandledRejection', reason => {
  logger.error('Unhandled rejection', { error: errorText(reason) });
});

async function shutdown(signal: string) {
  logger.warn('Shutdown signal received', { signal });

  if (!server) {
    await disconnectRedis();
    await prisma.$disconnect();
    process.exit(0);
    return;
  }

  server.close(async () => {
    try {
      await disconnectRedis();
      await prisma.$disconnect();
      logger.info('Shutdown complete');
      process.exit(0);
    } catch (error) {
      logger.error('Shutdown failed', { error: errorText(error) });
      process.exit(1);
    }
  });

  setTimeout(() => {
    logger.error('Forced shutdown timeout exceeded');
    process.exit(1);
  }, 10000).unref();
}

process.on('SIGINT', () => {
  void shutdown('SIGINT');
});

process.on('SIGTERM', () => {
  void shutdown('SIGTERM');
});

export default server;
