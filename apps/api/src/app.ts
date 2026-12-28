import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import compression from 'compression';
import dotenv from 'dotenv';
import swaggerUi from 'swagger-ui-express';
import { swaggerSpec } from './config/swagger';
import { config } from './config/env';
import { isRedisConnected } from './config/redis';
import { systemSettingsService } from './services/system-settings.service';
import { globalIpRestrictionMiddleware } from './middlewares/ip-restriction';
import { authenticate } from './middlewares/auth';
import { extractRequestClientIp, isTrustedProxyIp } from './utils/ip-allowlist';
import { runWithRequestContext } from './utils/request-context';
import { getDynamicLogLevel, logger } from './utils/logger';
import routes from './routes';
import { errorHandler } from './middlewares/error-handler';

// Load environment variables
dotenv.config();

const app = express();
app.set('trust proxy', (ip: string) =>
  isTrustedProxyIp(ip, systemSettingsService.get('TRUSTED_PROXIES', config.TRUST_PROXY)),
);

app.use((req, _res, next) => {
  runWithRequestContext(
    {
      ipAddress: extractRequestClientIp(req),
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
    },
    () => next(),
  );
});

// ─── TIMEOUTS (basic DoS protection) ───────────────────────────────────────
app.use((req, res, next) => {
  req.setTimeout(10_000);
  res.setTimeout(10_000);
  next();
});

const isHttps = (process.env.API_URL || '').startsWith('https://');

// ─── SECURITY HEADERS (helmet — strict on API routes, relaxed only on Swagger UI) ─
const strictApiHelmet = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'none'"],
      scriptSrc: ["'none'"],
      styleSrc: ["'none'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameSrc: ["'none'"],
      baseUri: ["'none'"],
      formAction: ["'none'"],
      upgradeInsecureRequests: isHttps ? [] : null,
    },
  },
  crossOriginEmbedderPolicy: false,
  crossOriginOpenerPolicy: isHttps ? { policy: 'same-origin' } : false,
  crossOriginResourcePolicy: { policy: 'same-origin' },
  dnsPrefetchControl: { allow: false },
  frameguard: { action: 'deny' },
  hsts: isHttps ? { maxAge: 31536000, includeSubDomains: true, preload: true } : false,
  ieNoOpen: true,
  noSniff: true,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  xssFilter: true,
});

const swaggerHelmet = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      upgradeInsecureRequests: isHttps ? [] : null,
    },
  },
  crossOriginEmbedderPolicy: false,
  crossOriginOpenerPolicy: isHttps ? { policy: 'same-origin' } : false,
  crossOriginResourcePolicy: { policy: 'same-origin' },
  dnsPrefetchControl: { allow: false },
  frameguard: { action: 'deny' },
  hsts: isHttps ? { maxAge: 31536000, includeSubDomains: true, preload: true } : false,
  ieNoOpen: true,
  noSniff: true,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  xssFilter: true,
});

app.use((req, res, next) => {
  if (req.path.startsWith('/api-docs') || req.path.startsWith('/docs')) {
    return swaggerHelmet(req, res, next);
  }
  return strictApiHelmet(req, res, next);
});

// ─── RESPONSE COMPRESSION ───────────────────────────────────────────────
app.use(compression({
  threshold: 1024,
  level: 6,
}));

// ─── CORS CONFIGURATION ──────────────────────────────────────────────────
const INITIAL_ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || 'http://localhost:8081,http://localhost:8082')
  .split(',')
  .map(origin => origin.trim().replace(/\/+$/, ''))
  .filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin) return callback(null, true);
    const dynamicOrigins = (systemSettingsService.get('CORS_ORIGINS', '') || '')
      .split(',')
      .map(o => o.trim().replace(/\/+$/, ''))
      .filter(Boolean);
    const combined = new Set([...INITIAL_ALLOWED_ORIGINS, ...dynamicOrigins]);
    if (combined.has(origin)) {
      return callback(null, true);
    }
    return callback(new Error('CORS: Origin not allowed'), false);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-Tenant-Id',
    'X-Passport-Token', // Machine Identity authentication vector
    'If-None-Match',
  ],
  exposedHeaders: ['ETag', 'X-RateLimit-Limit', 'X-RateLimit-Remaining', 'X-RateLimit-Reset'],
  maxAge: 600,
}));

// ─── ADDITIONAL SECURITY HEADERS ─────────────────────────────────────────
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '0');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  // Ensure response headers strictly prevent proxy/browser caching constraints
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  next();
});

// ─── BODY PARSER WITH SIZE LIMIT ─────────────────────────────────────────
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

// ─── HOT-RELOAD CONSOLE REQUEST LOGGING ───────────────────────────────────
app.use((req, res, next) => {
  if (!systemSettingsService.getBoolean('ENABLE_CONSOLE_LOG', true)) {
    next();
    return;
  }
  const started = Date.now();
  res.on('finish', () => {
    const status = res.statusCode;
    const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
    const isInternalProbe =
      status < 400 &&
      (req.path === '/health' || (req.path === '/api/v1/system-settings/public' && ua === 'node'));
    const meta = {
      method: req.method,
      path: req.originalUrl,
      status,
      ms: Date.now() - started,
      ...(getDynamicLogLevel() === 'DEBUG'
        ? {
            ip: extractRequestClientIp(req),
            ua: ua || undefined,
          }
        : {}),
    };
    if (status >= 500) {
      logger.error('[HTTP]', meta);
    } else if (status >= 400) {
      logger.warn('[HTTP]', meta);
    } else if (isInternalProbe) {
      logger.debug('[HTTP]', meta);
    } else {
      logger.info('[HTTP]', meta);
    }
  });
  next();
});

// ─── GLOBAL IP / SUBNET ACCESS CONTROL (hot-reloaded from system_setting) ─
app.use(globalIpRestrictionMiddleware);

// Swagger API Documentation (gated live by ENABLE_SWAGGER + mandatory authentication)
const DOCS_COOKIE_NAME = 'infra_vault_docs_token';

function extractCookieToken(req: express.Request, name: string): string | undefined {
  const raw = req.headers.cookie;
  if (!raw) return undefined;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return undefined;
}

const swaggerGate = (_req: express.Request, res: express.Response, next: express.NextFunction) => {
  if (!systemSettingsService.getBoolean('ENABLE_SWAGGER', true)) {
    res.status(404).json({ error: 'Swagger OpenAPI documentation is disabled in System Settings' });
    return;
  }
  next();
};

const requireSwaggerAuth: express.RequestHandler = (req, res, next) => {
  if (!req.headers.authorization && !req.headers['x-passport-token']) {
    const cookieToken = extractCookieToken(req, DOCS_COOKIE_NAME);
    if (cookieToken) {
      req.headers.authorization = `Bearer ${cookieToken}`;
    }
  }
  return authenticate(req, res, () => {
    if (!(req as any).authContext) {
      res.status(401).json({
        error: 'Unauthorized: Sign in to Infra Vault or provide a Bearer token to access Swagger API docs.',
      });
      return;
    }
    next();
  });
};

app.get('/api-docs/swagger.json', swaggerGate, requireSwaggerAuth, (_req, res) => {
  const baseUrl = systemSettingsService.get('APP_BASE_URL', '').trim();
  const dynamicSpec = baseUrl
    ? {
        ...swaggerSpec,
        servers: [
          { url: '/', description: 'Current host' },
          { url: baseUrl, description: 'System Settings API URL' },
        ],
      }
    : swaggerSpec;
  res.json(dynamicSpec);
});
app.use('/api-docs', swaggerGate, requireSwaggerAuth, swaggerUi.serve, swaggerUi.setup(undefined, {
  customCss: '.swagger-ui .topbar { display: none }',
  customSiteTitle: 'Infra Vault API Docs',
  swaggerOptions: {
    url: '/api-docs/swagger.json',
    validatorUrl: null,
  },
}));
app.get('/docs', swaggerGate, requireSwaggerAuth, (_req, res) => {
  res.redirect('/api-docs/');
});

/**
 * @openapi
 * /health:
 *   get:
 *     tags: [Health]
 *     summary: Health check endpoint
 *     security: []
 *     responses:
 *       200:
 *         description: API is healthy
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 status:
 *                   type: string
 *                   example: OK
 *                 version:
 *                   type: string
 *                   example: 1.0.0
 *                 uptime:
 *                   type: number
 */
app.get('/health', (_req, res) => {
  res.status(200).json({
    status: 'OK',
    version: '1.0.0',
    uptime: process.uptime(),
    service: systemSettingsService.get('APP_NAME', config.APP_NAME),
    redis: isRedisConnected() ? 'connected' : 'degraded',
    environment: config.NODE_ENV,
    swaggerEnabled: systemSettingsService.getBoolean('ENABLE_SWAGGER', true),
  });
});

// Routes
app.use('/api/v1', routes);

// Error handling
app.use(errorHandler);

export default app;
