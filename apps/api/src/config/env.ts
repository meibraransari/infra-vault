import dotenv from 'dotenv';
import fs from 'fs';
import path from 'path';

dotenv.config();

// Fallback to monorepo root .env when running directly from apps/api
const rootEnvPath = path.resolve(__dirname, '../../../.env');
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath, override: false });
}

function readNumber(value: string | undefined, fallback: number): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

export const config = {
  // App Settings
  NODE_ENV: process.env.NODE_ENV || 'development',
  HOST: process.env.HOST || '0.0.0.0',
  PORT: readNumber(process.env.PORT, 8081),
  API_URL: process.env.API_URL || '',
  APP_NAME: 'Infra Vault',
  IS_PRODUCTION: (process.env.NODE_ENV || 'development') === 'production',
  TRUST_PROXY: process.env.TRUST_PROXY || 'loopback',
  
  // Database (PostgreSQL)
  DATABASE_URL: 
    process.env.DATABASE_URL || 
    'postgresql://postgres:password@localhost:5432/infravault',
  
  // Database Pool
  DATABASE_POOL: {
    max: parseInt(process.env.DATABASE_POOL_MAX || '20'),
    min: parseInt(process.env.DATABASE_POOL_MIN || '0'),
    idleTimeoutMillis: parseInt(process.env.DATABASE_IDLE_TIMEOUT || '30000'),
    retryAttempts: parseInt(process.env.DATABASE_RETRY_ATTEMPTS || '5'),
    retryDelayMillis: parseInt(process.env.DATABASE_RETRY_DELAY || '3000'),
  },

  // TimescaleDB Audit Logs
  AUDIT_LOG_TABLE: 'audit_logs',

  // Redis Cache (Rate Limiting)
  REDIS_URL: process.env.REDIS_URL || 'redis://localhost:6379',
  REDIS_HOST: process.env.REDIS_HOST || 'localhost',
  REDIS_PORT: Number(process.env.REDIS_PORT) || 6379,
  REDIS_DB: parseInt(process.env.REDIS_DB || '0'),
  
  // Security & Auth
  JWT_SECRET: process.env.JWT_SECRET || (((process.env.NODE_ENV || 'development') === 'production') ? '' : 'dev-jwt-secret-change-me'),
  JWT_REFRESH_SECRET: process.env.JWT_REFRESH_SECRET || (((process.env.NODE_ENV || 'development') === 'production') ? '' : 'dev-refresh-secret-change-me'),
  JWT_EXPIRY: process.env.JWT_EXPIRY || '24h',
  
  // Encryption (Envelope Encryption Keys) — accepts ENCRYPTION_MASTER_KEY or KEK_KEY alias
  ENCRYPTION_MASTER_KEY:
    process.env.ENCRYPTION_MASTER_KEY ||
    process.env.KEK_KEY ||
    (((process.env.NODE_ENV || 'development') === 'production')
      ? ''
      : '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'),

  // Optional dedicated HMAC signing secret for immutable audit log chain (falls back to ENCRYPTION_MASTER_KEY)
  AUDIT_HMAC_SECRET: process.env.AUDIT_HMAC_SECRET || '',
  
  // Org/Tenant Context
  DEFAULT_ORG_SLUG: process.env.DEFAULT_ORG_SLUG || 'default',

  // Development Helpers
  PRINT_OTP_IN_LOG: ['true', '1', 'yes', 'on'].includes(
    (process.env.PRINT_OTP_IN_LOG || '').trim().toLowerCase(),
  ),
};

// Backward compat
export const env = config;

export function assertRuntimeConfig(): void {
  const missing: string[] = [];

  if (!config.DATABASE_URL) missing.push('DATABASE_URL');

  if (config.IS_PRODUCTION) {
    if (!config.JWT_SECRET) missing.push('JWT_SECRET');
    if (!config.JWT_REFRESH_SECRET) missing.push('JWT_REFRESH_SECRET');
    if (!config.ENCRYPTION_MASTER_KEY) missing.push('ENCRYPTION_MASTER_KEY');
  }

  if (config.ENCRYPTION_MASTER_KEY && !/^[a-fA-F0-9]{64}$/.test(config.ENCRYPTION_MASTER_KEY)) {
    throw new Error('ENCRYPTION_MASTER_KEY must be 64 hex characters');
  }

  if (missing.length > 0) {
    throw new Error(`Missing required environment variables: ${missing.join(', ')}`);
  }
}
