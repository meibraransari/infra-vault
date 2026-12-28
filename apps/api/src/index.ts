import app from './app';
import prisma from './lib/prisma';
import { config, assertRuntimeConfig } from './config/env';
import { disconnectRedis } from './config/redis';
import { systemSettingsService } from './services/system-settings.service';
import { sessionManagerService } from './services/session-manager.service';
import { maintenanceService } from './services/maintenance.service';
import { logger } from './utils/logger';

assertRuntimeConfig();

if (!config.AUDIT_HMAC_SECRET) {
  logger.warn(
    '[Security] Dedicated AUDIT_HMAC_SECRET is not set — using domain-separated HMAC subkey derived from ENCRYPTION_MASTER_KEY (recommended: set separate 64-hex AUDIT_HMAC_SECRET in .env)',
  );
}

let server: ReturnType<typeof app.listen> | undefined;

async function start() {
  await systemSettingsService.init();
  if (systemSettingsService.getBoolean('INVALIDATE_SESSIONS_ON_RESTART', true)) {
    const revokedOnBoot = await sessionManagerService.revokeAllActiveOnServerRestart().catch(() => 0);
    if (revokedOnBoot > 0) {
      logger.info('[SessionManager] Invalidated prior active sessions on server restart', { revokedOnBoot });
    }
  }
  maintenanceService.startSchedulers();
  server = app.listen(config.PORT, config.HOST, () => {
    logger.info(`${systemSettingsService.get('APP_NAME', config.APP_NAME)} API running`, {
      host: config.HOST,
      port: config.PORT,
      environment: config.NODE_ENV,
      swaggerEnabled: systemSettingsService.getBoolean('ENABLE_SWAGGER', true),
    });
  });
}

void start();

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
      logger.error('Shutdown failed', { error: error instanceof Error ? error.message : 'unknown' });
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
