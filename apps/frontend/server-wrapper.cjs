/**
 * Infra Vault Web Server Wrapper
 *
 * Wraps Next.js standalone server.js so all incoming web requests are logged
 * to stdout using the live ENABLE_CONSOLE_LOG and LOG_LEVEL (DEBUG, INFO, WARN, ERROR)
 * configured in PostgreSQL system_setting (hot-reloaded from API public config).
 */

const http = require('http');
const { randomUUID } = require('crypto');
const { safePath } = require('./safe-path.cjs');

const LEVEL_WEIGHT = {
  DEBUG: 10,
  INFO: 20,
  WARN: 30,
  ERROR: 40,
};

const STATIC_EXT_RE = /\.(css|js|map|png|jpe?g|webp|svg|ico|woff2?|ttf|eot)(\?|$)/i;

const runtimeConfig = {
  enableConsoleLog: true,
  logLevel: 'INFO',
};

function getInternalApiBase() {
  const raw = (process.env.INTERNAL_API_URL || 'http://127.0.0.1:8081').trim().replace(/\/+$/, '');
  return raw || 'http://127.0.0.1:8081';
}

function normalizeIp(raw) {
  if (!raw) return 'unknown';
  let ip = String(raw).split(',')[0].trim();
  if (ip.toLowerCase().startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  return ip || 'unknown';
}

function formatLog(level, message, meta) {
  const ts = new Date().toISOString();
  return `[${ts}] [${level}] ${message}${meta ? ' ' + JSON.stringify(meta) : ''}`;
}

function shouldEmit(level) {
  if (!runtimeConfig.enableConsoleLog && level !== 'ERROR') return false;
  const active = LEVEL_WEIGHT[runtimeConfig.logLevel] ?? LEVEL_WEIGHT.INFO;
  const target = LEVEL_WEIGHT[level] ?? LEVEL_WEIGHT.INFO;
  return active <= target;
}

function emitLog(level, message, meta) {
  if (!shouldEmit(level)) return;
  const line = formatLog(level, message, meta);
  if (level === 'ERROR') console.error(line);
  else if (level === 'WARN') console.warn(line);
  else if (level === 'DEBUG') console.debug(line);
  else console.log(line);
}

async function syncSettingsFromApi(isInitial = false) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2000);
  try {
    const res = await fetch(`${getInternalApiBase()}/api/v1/system-settings/public`, {
      signal: controller.signal,
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) return;
    const data = await res.json();
    const prevEnabled = runtimeConfig.enableConsoleLog;
    const prevLevel = runtimeConfig.logLevel;

    if (typeof data.enableConsoleLog === 'boolean') {
      runtimeConfig.enableConsoleLog = data.enableConsoleLog;
    }
    if (typeof data.logLevel === 'string') {
      const upper = data.logLevel.trim().toUpperCase();
      if (LEVEL_WEIGHT[upper] !== undefined) {
        runtimeConfig.logLevel = upper;
      }
    }

    if (isInitial || prevEnabled !== runtimeConfig.enableConsoleLog || prevLevel !== runtimeConfig.logLevel) {
      console.log(
        formatLog('INFO', '[WebServer] Log policy synced from System Settings', {
          enableConsoleLog: runtimeConfig.enableConsoleLog,
          logLevel: runtimeConfig.logLevel,
        }),
      );
    }
  } catch {
    // API may still be starting; retry on next poll interval without crashing Next.js
  } finally {
    clearTimeout(timeout);
  }
}

function logWebRequest(req, res, ms) {
  const url = req.url || '/';
  const status = res.statusCode || 200;
  const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
  const ip = normalizeIp(req.headers['x-forwarded-for'] || req.socket?.remoteAddress);

  const path = safePath(url);
  const isStatic = url.startsWith('/_next/') || STATIC_EXT_RE.test(url);
  const isHealthProbe = url === '/' && ua === 'node' && status < 400;

  let level = 'INFO';
  if (status >= 500) level = 'ERROR';
  else if (status >= 400) level = 'WARN';
  else if (isStatic || isHealthProbe) level = 'DEBUG';

  const meta = {
    requestId: res.getHeader('X-Request-Id'),
    method: req.method || 'GET',
    path,
    status,
    ms,
    ip,
    ...(runtimeConfig.logLevel === 'DEBUG' && ua ? { ua } : {}),
  };

  emitLog(level, '[WEB-HTTP]', meta);
}

const origCreateServer = http.createServer.bind(http);
http.createServer = function patchedCreateServer(...args) {
  const server = origCreateServer(...args);
  server.on('request', (req, res) => {
    const started = Date.now();
    // The gateway sends an id that the API logs as well
    const forwardedId = req.headers['x-request-id'];
    const hasValidId = typeof forwardedId === 'string' && /^[A-Za-z0-9-]{8,64}$/.test(forwardedId);
    res.setHeader('X-Request-Id', hasValidId ? forwardedId : randomUUID());
    res.on('finish', () => {
      logWebRequest(req, res, Date.now() - started);
    });
  });
  return server;
};

void syncSettingsFromApi(true);
const syncTimer = setInterval(() => {
  void syncSettingsFromApi(false);
}, 5000);
if (typeof syncTimer.unref === 'function') {
  syncTimer.unref();
}

require('./server.js');
