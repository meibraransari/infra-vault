/**
 * Structured Application Logger
 *
 * Automatically redacts sensitive fields and known token formats from log output, and adds the
 * id of the current request so operators can follow one request without seeing its credentials.
 * NEVER logs: secret values, tokens, passwords, encryption keys.
 *
 * Usage:
 *   import { logger } from '../utils/logger';
 *   logger.info('Secret created', { secretId, tenantId });
 *   logger.error('Decryption failed', { code: err.code });
 */

import { sanitizeForLog, scrubText } from './redact';
import { getRequestContext } from './request-context';

function formatMessage(level: string, message: string, meta?: unknown): string {
  const timestamp = new Date().toISOString();
  const requestId = getRequestContext()?.requestId;
  const fields = {
    ...(requestId ? { requestId } : {}),
    ...(meta && typeof meta === 'object' && !Array.isArray(meta) ? (sanitizeForLog(meta) as object) : {}),
  };
  const suffix = Object.keys(fields).length > 0 ? ` ${JSON.stringify(fields)}` : '';
  // Line breaks in user-supplied text must not be able to forge extra log lines.
  return `[${timestamp}] [${level}] ${scrubText(message).replace(/[\r\n]+/g, ' ')}${suffix}`;
}

type LogLevel = 'DEBUG' | 'INFO' | 'WARN' | 'ERROR';
const LEVEL_WEIGHT: Record<LogLevel, number> = {
  DEBUG: 10,
  INFO: 20,
  WARN: 30,
  ERROR: 40,
};

let activeLogLevel: LogLevel = process.env.NODE_ENV === 'production' ? 'INFO' : 'DEBUG';

export function setDynamicLogLevel(level: string): void {
  const upper = level.toUpperCase();
  if (upper === 'DEBUG' || upper === 'INFO' || upper === 'WARN' || upper === 'ERROR') {
    activeLogLevel = upper;
  }
}

export function getDynamicLogLevel(): LogLevel {
  return activeLogLevel;
}

export const logger = {
  info(message: string, meta?: any): void {
    if (LEVEL_WEIGHT[activeLogLevel] <= LEVEL_WEIGHT.INFO) {
      console.log(formatMessage('INFO', message, meta));
    }
  },

  warn(message: string, meta?: any): void {
    if (LEVEL_WEIGHT[activeLogLevel] <= LEVEL_WEIGHT.WARN) {
      console.warn(formatMessage('WARN', message, meta));
    }
  },

  error(message: string, meta?: any): void {
    console.error(formatMessage('ERROR', message, meta));
  },

  debug(message: string, meta?: any): void {
    if (LEVEL_WEIGHT[activeLogLevel] <= LEVEL_WEIGHT.DEBUG) {
      console.debug(formatMessage('DEBUG', message, meta));
    }
  },

  /**
   * Log an audit-grade event. These are always logged regardless of level.
   */
  audit(message: string, meta?: any): void {
    console.log(formatMessage('AUDIT', message, meta));
  },
};
