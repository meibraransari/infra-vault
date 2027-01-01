import express from 'express';
import { randomUUID } from 'crypto';
import cors from 'cors';
import helmet from 'helmet';
import compression from 'compression';
import swaggerUi from 'swagger-ui-express';
import { swaggerSpec } from './config/swagger';
import { config } from './config/env';
import { systemSettingsService } from './services/system-settings.service';
import { globalIpRestrictionMiddleware } from './middlewares/ip-restriction';
import { authenticate, resolveSession } from './middlewares/auth';
import { requireHttps } from './middlewares/transport';
import { requireUser } from './middlewares/rbac';
import { asyncRoute } from './utils/async-route';
import { DOCS_COOKIE, readCookie } from './utils/cookies';
import { extractRequestClientIp, isTrustedProxyIp } from './utils/ip-allowlist';
import { safeRequestPath } from './utils/redact';
import { getRequestContext, runWithRequestContext } from './utils/request-context';
import { verifyToken } from './utils/tokens';
import { getDynamicLogLevel, logger } from './utils/logger';
import routes from './routes';
import { MAX_BODY, limitBodyMemory } from './middlewares/body-memory';
import { assertFewValues, assertStorable, errorHandler } from './middlewares/error-handler';
import { usualTimeLimit } from './middlewares/time-limit';

const app = express();

// Proxies named by the deployment (TRUST_PROXY) plus those added in System Settings
const isTrustedProxy = (ip: string | undefined) =>
  isTrustedProxyIp(ip, `${config.TRUST_PROXY},${systemSettingsService.get('TRUSTED_PROXIES')}`);
app.set('trust proxy', (ip: string) => isTrustedProxy(ip));

// Every request gets an id that appears in the response, the log and the audit trail. An id sent
// by our own gateway is kept, so its log can be matched as well.
function requestIdFor(req: express.Request): string {
  const forwarded = req.headers['x-request-id'];
  if (typeof forwarded === 'string' && /^[A-Za-z0-9-]{8,64}$/.test(forwarded) && isTrustedProxy(req.socket.remoteAddress)) {
    return forwarded;
  }
  return randomUUID();
}

app.use((req, res, next) => {
  const requestId = requestIdFor(req);
  res.setHeader('X-Request-Id', requestId);
  runWithRequestContext(
    {
      requestId,
      ipAddress: extractRequestClientIp(req),
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
    },
    () => next(),
  );
});

// ─── TIMEOUTS (basic DoS protection) ───────────────────────────────────────
app.use(usualTimeLimit);

const isHttps = config.REQUIRE_HTTPS || config.API_URL.startsWith('https://');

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
  hsts: false, // sent below, on HTTPS responses only
  ieNoOpen: true,
  noSniff: true,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  xssFilter: true,
});

const swaggerHelmet = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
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
  hsts: false, // sent below, on HTTPS responses only
  ieNoOpen: true,
  noSniff: true,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  xssFilter: true,
});

app.use((req, res, next) => {
  // Browsers apply this to every port of a host, which on localhost would break other local sites.
  if (req.secure && req.hostname !== 'localhost') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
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
const DEVELOPMENT_ORIGINS = 'http://localhost:8081,http://localhost:8082';
const INITIAL_ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || (config.IS_PRODUCTION ? '' : DEVELOPMENT_ORIGINS))
  .split(',')
  .map(origin => origin.trim().replace(/\/+$/, ''))
  .filter(Boolean);

// A page that was itself loaded over plain HTTP could have been altered on the way.
const isAcceptableScheme = (origin: string) =>
  !config.REQUIRE_HTTPS || origin.startsWith('https://') || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin) return callback(null, true);
    const dynamicOrigins = (systemSettingsService.get('CORS_ORIGINS') || '')
      .split(',')
      .map(o => o.trim().replace(/\/+$/, ''))
      .filter(Boolean);
    const combined = new Set([...INITIAL_ALLOWED_ORIGINS, ...dynamicOrigins]);
    if (combined.has(origin) && isAcceptableScheme(origin)) {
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
    'X-InfraVault-CSRF', // required on cookie-authenticated routes
    'X-InfraVault-Background', // marks requests that are not user activity
  ],
  exposedHeaders: [
    'Content-Disposition', // the name of a downloaded file
    'X-Left-Out', // how many audit entries did not fit into it
    'ETag',
    'X-Request-Id',
    'X-RateLimit-Limit',
    'X-RateLimit-Remaining',
    'X-RateLimit-Reset',
  ],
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

// ─── HOT-RELOAD CONSOLE REQUEST LOGGING ───────────────────────────────────
app.use((req, res, next) => {
  if (!systemSettingsService.getBoolean('ENABLE_CONSOLE_LOG')) {
    next();
    return;
  }
  const started = Date.now();
  const { path } = req; // routers change req.path while they handle the request
  const context = getRequestContext() || {};
  // Also comes when the connection ends early, for example because of the time limit
  res.on('close', () => {
    const isBrokenOff = !res.writableFinished;
    const status = res.statusCode;
    const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
    const isInternalProbe =
      !isBrokenOff &&
      status < 400 &&
      (path === '/health' || (path === '/api/v1/system-settings/public' && ua === 'node'));
    const meta = {
      method: req.method,
      path: safeRequestPath(req),
      ...(isBrokenOff ? { brokenOff: true } : { status }),
      ms: Date.now() - started,
      ...(getDynamicLogLevel() === 'DEBUG'
        ? {
            ip: extractRequestClientIp(req),
            ua: ua || undefined,
          }
        : {}),
    };
    const level =
      status >= 500 ? 'error' : status >= 400 || isBrokenOff ? 'warn' : isInternalProbe ? 'debug' : 'info';
    // 'close' can fire outside the request's async context, which carries the request id
    runWithRequestContext(context, () => logger[level]('[HTTP]', meta));
  });
  next();
});

// ─── TRANSPORT & GLOBAL IP / SUBNET ACCESS CONTROL ────────────────────────
app.use(requireHttps);
app.use(globalIpRestrictionMiddleware);

// ─── BODY PARSER WITH SIZE LIMIT ─────────────────────────────────────────
// Backups and credential files can be much larger. Their routes read the body themselves, after
// checking who is asking.
const LARGE_BODY_PATHS = new Set([
  '/api/v1/system-settings/backup/restore',
  '/api/v1/transfers/import',
  '/api/v1/transfers/import/preview',
]);
// Anybody can send these. Compressed ones are refused, because a kilobyte can contain a megabyte.
const bodyLimits = { limit: MAX_BODY, inflate: false };
const jsonParser = express.json({
  ...bodyLimits,
  type: ['application/json', 'application/scim+json', 'application/*+json'],
  verify: (_req, _res, body, charset) => assertFewValues(body, charset),
});
const readBody = express.Router().use(limitBodyMemory, jsonParser, express.urlencoded({ ...bodyLimits, extended: false }));
app.use((req, res, next) => (LARGE_BODY_PATHS.has(req.path) ? next() : readBody(req, res, next)));
app.use((req, _res, next) => {
  assertStorable(req, req.body);
  next();
});

// Swagger API Documentation (gated live by ENABLE_SWAGGER + mandatory authentication)
const swaggerGate = (_req: express.Request, res: express.Response, next: express.NextFunction) => {
  if (!systemSettingsService.getBoolean('ENABLE_SWAGGER')) {
    res.status(404).json({ error: 'Swagger OpenAPI documentation is disabled in System Settings' });
    return;
  }
  next();
};

/**
 * The documentation page is opened as a normal browser navigation, which cannot send a Bearer
 * header. It uses a cookie holding a token that is valid for these pages only.
 */
const requireSwaggerAuth = asyncRoute(async (req, res, next) => {
  if (req.headers.authorization || req.headers['x-passport-token']) {
    await authenticate(req, res, err => (err ? next(err) : void requireUser(req, res, next)));
    return;
  }
  const claims = verifyToken('docs', readCookie(req, DOCS_COOKIE));
  if (!claims || !(await resolveSession(claims)).ok) {
    res.status(401).json({
      error: 'Unauthorized: Sign in to Infra Vault or provide a Bearer token to access Swagger API docs.',
    });
    return;
  }
  next();
});

app.get('/api-docs/swagger.json', swaggerGate, requireSwaggerAuth, (_req, res) => {
  const baseUrl = systemSettingsService.get('APP_BASE_URL').trim();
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
app.get('/docs', swaggerGate, (_req, res) => {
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
 */
app.get('/health', (_req, res) => {
  // Anybody can call this, so it says no more than that the service is up. Platform administrators
  // find versions and component states under GET /api/v1/system-settings/info.
  res.status(200).json({ status: 'OK' });
});

// Routes
app.use('/api/v1', routes);

// The answer of the framework would name it and quote the address
app.use((_req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Error handling
app.use(errorHandler);

export default app;
