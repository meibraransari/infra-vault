#!/usr/bin/env bash
# ==============================================================================
# Infra Vault — Production Runtime Secret CLI (Infisical-Style Memory Injector)
# ==============================================================================
# Zero-disk runtime injector & exporter backed by Infra Vault's single atomic
# `POST /api/v1/projects/:projectId/environments/:env/runtime-bundle` endpoint
# with ETag (`If-None-Match` 304) hot-reload watching, `--api-login` Bearer
# exchange, retries, and `.infravault.json` repository config auto-discovery.
#
# Subcommands:
#   run     Inject secrets into child process RAM (default when omitted)
#   export  Print resolved secrets to stdout (--format dotenv|json|shell)
#   get     Fetch a single decrypted credential or JSON field (--field <KEY>)
#
# Examples:
#   bash scripts/iv-run.sh run --url https://vault.company.com \
#     --project <PROJECT_ID> --env production --token bv_xxxx --api-login \
#     --watch --interval 60 -- node server.js
#
#   bash scripts/iv-run.sh export --env production --token "$INFRA_VAULT_TOKEN" --format dotenv
#   bash scripts/iv-run.sh get POSTGRES_PRIMARY --field password --env production
# ==============================================================================

set -euo pipefail

SUBCOMMAND="run"
TARGET_SECRET=""
if [[ $# -gt 0 ]]; then
  case "$1" in
    run|export|get)
      SUBCOMMAND="$1"
      shift
      if [[ "$SUBCOMMAND" == "get" && $# -gt 0 && "$1" != --* ]]; then
        TARGET_SECRET="$1"
        shift
      fi
      ;;
  esac
fi

API_URL="${INFRA_VAULT_URL:-}"
PROJECT_ID="${INFRA_VAULT_PROJECT_ID:-}"
ENV_NAME="${INFRA_VAULT_ENV:-}"
FOLDER_PATH="${INFRA_VAULT_FOLDER:-}"
PASSPORT_TOKEN="${INFRA_VAULT_TOKEN:-}"
USE_API_LOGIN="${INFRA_VAULT_API_LOGIN:-false}"
CONFIG_FILE="${INFRA_VAULT_CONFIG:-}"
EXPORT_FORMAT="dotenv"
GET_FORMAT="raw"
GET_FIELD=""
WATCH_MODE="false"
WATCH_INTERVAL="60"
RETRY_COUNT="3"
RESOLVE_REFS="true"
EXPIRES_IN="1h"

print_help() {
  cat <<'EOF'
Infra Vault Production Runtime CLI (scripts/iv-run.sh)

Usage:
  bash scripts/iv-run.sh [run]    [options] -- <command...>
  bash scripts/iv-run.sh export   [options] [--format dotenv|json|shell]
  bash scripts/iv-run.sh get      <SECRET_NAME> [options] [--field <KEY>] [--format raw|json]

Options:
  --url <URL>           Infra Vault API base URL (or env INFRA_VAULT_URL / .infravault.json)
  --project <UUID>      Project UUID (or env INFRA_VAULT_PROJECT_ID / .infravault.json)
  --env <SLUG>          Environment slug (default: production or .infravault.json)
  --folder <PATH>       Optional nested folder filter (e.g. server-9/db)
  --token <PASSPORT>    Machine Passport bv_... (or env INFRA_VAULT_TOKEN)
  --api-login           Exchange bv_... for short-lived Bearer JWT via /auth/passport-login
  --expires-in <TTL>    Bearer TTL for --api-login (default: 1h)
  --config <PATH>       Explicit path to .infravault.json
  --watch               Poll bundle ETag and restart child process cleanly when secrets change
  --interval <SEC>      Poll interval in seconds for --watch (default: 60)
  --retry <N>           Retries on transient network/5xx errors (default: 3)
  --no-resolve          Disable ${VAR} reference substitution
  --format <FMT>        For export: dotenv|json|shell; for get: raw|json
  --field <KEY>         For get: extract a single field from structured JSON payload
  -h, --help            Show help
EOF
}

require_opt_arg() {
  if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == --* ]]; then
    echo "Error: Option $1 requires a non-empty value" >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) require_opt_arg "$1" "${2:-}"; API_URL="$2"; shift 2 ;;
    --project) require_opt_arg "$1" "${2:-}"; PROJECT_ID="$2"; shift 2 ;;
    --env) require_opt_arg "$1" "${2:-}"; ENV_NAME="$2"; shift 2 ;;
    --folder) require_opt_arg "$1" "${2:-}"; FOLDER_PATH="$2"; shift 2 ;;
    --token) require_opt_arg "$1" "${2:-}"; PASSPORT_TOKEN="$2"; shift 2 ;;
    --api-login) USE_API_LOGIN="true"; shift 1 ;;
    --expires-in) require_opt_arg "$1" "${2:-}"; EXPIRES_IN="$2"; shift 2 ;;
    --config) require_opt_arg "$1" "${2:-}"; CONFIG_FILE="$2"; shift 2 ;;
    --format)
      require_opt_arg "$1" "${2:-}"
      if [[ "$SUBCOMMAND" == "get" ]]; then GET_FORMAT="$2"; else EXPORT_FORMAT="$2"; fi
      shift 2
      ;;
    --field) require_opt_arg "$1" "${2:-}"; GET_FIELD="$2"; shift 2 ;;
    --watch) WATCH_MODE="true"; shift 1 ;;
    --interval) require_opt_arg "$1" "${2:-}"; WATCH_INTERVAL="$2"; shift 2 ;;
    --retry) require_opt_arg "$1" "${2:-}"; RETRY_COUNT="$2"; shift 2 ;;
    --no-resolve) RESOLVE_REFS="false"; shift 1 ;;
    -h|--help) print_help; exit 0 ;;
    --) shift; break ;;
    *)
      if [[ "$SUBCOMMAND" == "get" && -z "$TARGET_SECRET" && "$1" != --* ]]; then
        TARGET_SECRET="$1"; shift 1
      else
        echo "Unknown option: $1" >&2
        print_help >&2
        exit 1
      fi
      ;;
  esac
done

command -v node >/dev/null 2>&1 || { echo "Error: Node.js 18+ is required to run iv-run.sh" >&2; exit 1; }

if [[ "$SUBCOMMAND" == "run" && $# -eq 0 ]]; then
  echo "Error: Missing target command after --" >&2
  print_help >&2
  exit 1
fi

if [[ "$SUBCOMMAND" == "get" && -z "$TARGET_SECRET" ]]; then
  echo "Error: Secret name required for 'get' subcommand" >&2
  print_help >&2
  exit 1
fi

exec node -e '
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

const cfg = {
  subcommand: process.argv[1],
  apiUrl: process.argv[2],
  projectId: process.argv[3],
  envName: process.argv[4],
  folderPath: process.argv[5],
  passportToken: process.argv[6],
  useApiLogin: process.argv[7] === "true",
  expiresIn: process.argv[8] || "1h",
  configFile: process.argv[9],
  exportFormat: process.argv[10] || "dotenv",
  getFormat: process.argv[11] || "raw",
  getField: process.argv[12] || "",
  targetSecret: process.argv[13] || "",
  watchMode: process.argv[14] === "true",
  watchIntervalSec: Math.max(5, Number(process.argv[15]) || 60),
  retries: Math.max(0, Number(process.argv[16]) || 3),
  resolveRefs: process.argv[17] !== "false",
  cmd: process.argv.slice(18),
};

function findRepoConfig(explicitPath) {
  if (explicitPath) {
    if (!fs.existsSync(explicitPath)) {
      throw new Error(`Config file not found: ${explicitPath}`);
    }
    return JSON.parse(fs.readFileSync(explicitPath, "utf8"));
  }
  let dir = process.cwd();
  for (let i = 0; i < 8; i++) {
    const candidate = path.join(dir, ".infravault.json");
    if (fs.existsSync(candidate)) {
      return JSON.parse(fs.readFileSync(candidate, "utf8"));
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return {};
}

function escapeDotenv(val) {
  const s = String(val ?? "");
  if (/[\n\r"'\''$#`]/.test(s) || /^\s|\s$/.test(s)) {
    return JSON.stringify(s);
  }
  return s;
}

function escapeShellSingle(val) {
  return `'\''${String(val ?? "").replace(/'\''/g, "'\''\\'\'''\''")}'\''`;
}

async function fetchWithRetry(url, init, retries) {
  let lastErr = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, init);
      if (res.status >= 500 && attempt < retries) {
        await new Promise(r => setTimeout(r, 300 * Math.pow(2, attempt)));
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (attempt < retries) {
        await new Promise(r => setTimeout(r, 300 * Math.pow(2, attempt)));
      }
    }
  }
  throw lastErr || new Error("Network request failed");
}

(async () => {
  const fileCfg = findRepoConfig(cfg.configFile);
  const apiUrl = (cfg.apiUrl || fileCfg.apiUrl || "http://localhost:8081").replace(/\/+$/, "");
  const projectId = cfg.projectId || fileCfg.projectId || "";
  const envName = cfg.envName || fileCfg.defaultEnvironment || "production";
  const folderPath = cfg.folderPath || fileCfg.folderPath || "";
  const token = cfg.passportToken || "";

  if (!projectId) {
    console.error("[iv-run] Missing --project (or INFRA_VAULT_PROJECT_ID / .infravault.json projectId)");
    process.exit(1);
  }
  if (!token) {
    console.error("[iv-run] Missing --token (or INFRA_VAULT_TOKEN)");
    process.exit(1);
  }

  let bearerJwt = null;
  async function authenticateHeaders(forceRelogin = false) {
    if (!cfg.useApiLogin) {
      return { "X-Passport-Token": token };
    }
    if (!bearerJwt || forceRelogin) {
      const loginRes = await fetchWithRetry(
        `${apiUrl}/api/v1/auth/passport-login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token, expiresIn: cfg.expiresIn }),
        },
        cfg.retries,
      );
      if (!loginRes.ok) {
        throw new Error(`Passport API login failed (${loginRes.status}): ${await loginRes.text()}`);
      }
      const loginJson = await loginRes.json();
      if (!loginJson.accessToken) {
        throw new Error("Passport API login returned no accessToken");
      }
      bearerJwt = loginJson.accessToken;
    }
    return { Authorization: `Bearer ${bearerJwt}` };
  }

  async function fetchRuntimeBundle(ifNoneMatchEtag) {
    const body = JSON.stringify({
      ...(folderPath ? { folderPath } : {}),
      resolve: cfg.resolveRefs,
    });
    const buildHeaders = async (forceRelogin) => ({
      "Content-Type": "application/json",
      ...(await authenticateHeaders(forceRelogin)),
      ...(ifNoneMatchEtag ? { "If-None-Match": `"${ifNoneMatchEtag}"` } : {}),
    });

    const url = `${apiUrl}/api/v1/projects/${encodeURIComponent(projectId)}/environments/${encodeURIComponent(envName)}/runtime-bundle`;
    let res = await fetchWithRetry(url, { method: "POST", headers: await buildHeaders(false), body }, cfg.retries);
    if (res.status === 401 && cfg.useApiLogin) {
      res = await fetchWithRetry(url, { method: "POST", headers: await buildHeaders(true), body }, cfg.retries);
    }
    if (res.status === 304) {
      return { notModified: true, etag: ifNoneMatchEtag };
    }
    if (!res.ok) {
      throw new Error(`Runtime bundle fetch failed (${res.status}): ${await res.text()}`);
    }
    const data = await res.json();
    return { notModified: false, data };
  }

  if (cfg.subcommand === "get") {
    const qs = new URLSearchParams();
    if (folderPath) qs.set("folderPath", folderPath);
    if (cfg.resolveRefs) qs.set("resolve", "true");
    const headers = await authenticateHeaders(false);
    const url = `${apiUrl}/api/v1/projects/${encodeURIComponent(projectId)}/environments/${encodeURIComponent(envName)}/secrets/${encodeURIComponent(cfg.targetSecret)}/value?${qs.toString()}`;
    const res = await fetchWithRetry(url, { method: "GET", headers }, cfg.retries);
    if (!res.ok) {
      throw new Error(`Get credential failed (${res.status}): ${await res.text()}`);
    }
    const detail = await res.json();
    if (cfg.getField) {
      const payload = detail.payload && typeof detail.payload === "object" ? detail.payload : null;
      if (!payload || !(cfg.getField in payload)) {
        throw new Error(`Field "${cfg.getField}" not found on credential ${cfg.targetSecret}`);
      }
      const fieldVal = payload[cfg.getField];
      process.stdout.write(typeof fieldVal === "object" ? JSON.stringify(fieldVal) : String(fieldVal ?? ""));
    } else if (cfg.getFormat === "json") {
      process.stdout.write(JSON.stringify(detail, null, 2) + "\n");
    } else {
      process.stdout.write(typeof detail.value === "string" ? detail.value : JSON.stringify(detail.payload ?? ""));
    }
    process.exit(0);
  }

  const initial = await fetchRuntimeBundle(null);
  const bundle = initial.data;
  const vars = bundle.variables || {};

  if (cfg.subcommand === "export") {
    if (cfg.exportFormat === "json") {
      process.stdout.write(JSON.stringify(vars, null, 2) + "\n");
    } else if (cfg.exportFormat === "shell") {
      for (const [k, v] of Object.entries(vars)) {
        process.stdout.write(`export ${k}=${escapeShellSingle(v)}\n`);
      }
    } else {
      for (const [k, v] of Object.entries(vars)) {
        process.stdout.write(`${k}=${escapeDotenv(v)}\n`);
      }
    }
    process.exit(0);
  }

  // subcommand === "run" (Memory-only injection + optional --watch live rotation reload)
  let currentEtag = bundle.etag || null;
  let activeVars = vars;
  let child = null;
  let shuttingDown = false;
  let restarting = false;

  function launchChild(injectedVars) {
    const mergedEnv = { ...process.env, ...injectedVars };
    const spawned = spawn(cfg.cmd[0], cfg.cmd.slice(1), { stdio: "inherit", env: mergedEnv });
    spawned.on("exit", (code, signal) => {
      if (restarting) {
        restarting = false;
        child = launchChild(activeVars);
        return;
      }
      if (shuttingDown) {
        process.exit(code ?? (signal ? 1 : 0));
      }
      if (!cfg.watchMode) {
        process.exit(code ?? 0);
      }
      // In watch mode, if the app itself exited cleanly/non-zero unexpectedly, propagate its exit code
      process.exit(code ?? 0);
    });
    return spawned;
  }

  for (const sig of ["SIGINT", "SIGTERM"]) {
    process.on(sig, () => {
      shuttingDown = true;
      if (child && !child.killed) {
        child.kill(sig);
      } else {
        process.exit(0);
      }
    });
  }

  child = launchChild(activeVars);

  if (cfg.watchMode) {
    const pollTimer = setInterval(async () => {
      if (shuttingDown || restarting) return;
      try {
        const next = await fetchRuntimeBundle(currentEtag);
        if (!next.notModified && next.data) {
          currentEtag = next.data.etag || currentEtag;
          activeVars = next.data.variables || {};
          console.error(`[iv-run] Secret change detected (ETag ${String(currentEtag).slice(0, 12)}). Reloading process in RAM...`);
          restarting = true;
          if (child && !child.killed) {
            child.kill("SIGTERM");
            setTimeout(() => {
              if (restarting && child && !child.killed) {
                child.kill("SIGKILL");
              }
            }, 5000).unref();
          } else {
            restarting = false;
            child = launchChild(activeVars);
          }
        }
      } catch (err) {
        console.error(`[iv-run] Watch poll warning: ${err instanceof Error ? err.message : String(err)}`);
      }
    }, cfg.watchIntervalSec * 1000);
    pollTimer.unref();
  }
})();
' "$SUBCOMMAND" "$API_URL" "$PROJECT_ID" "$ENV_NAME" "$FOLDER_PATH" "$PASSPORT_TOKEN" "$USE_API_LOGIN" "$EXPIRES_IN" "$CONFIG_FILE" "$EXPORT_FORMAT" "$GET_FORMAT" "$GET_FIELD" "$TARGET_SECRET" "$WATCH_MODE" "$WATCH_INTERVAL" "$RETRY_COUNT" "$RESOLVE_REFS" "$@"
