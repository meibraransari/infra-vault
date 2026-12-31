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
# The passport is read from INFRA_VAULT_TOKEN, a file or standard input. It is never accepted as
# an argument: other users of a machine can read the arguments of every process.
#
# Examples:
#   export INFRA_VAULT_TOKEN    # set by your CI system or secret store
#   bash scripts/iv-run.sh run --url https://vault.company.com \
#     --project <PROJECT_ID> --env production --api-login \
#     --watch --interval 60 -- node server.js
#
#   bash scripts/iv-run.sh export --env production --token-file /run/secrets/passport --format dotenv
#   bash scripts/iv-run.sh get POSTGRES_PRIMARY --field password --env production
# ==============================================================================

# A caller's "bash -x" would write everything this script touches to the log
set +x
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
TOKEN_SOURCE="env"
USE_API_LOGIN="${INFRA_VAULT_API_LOGIN:-false}"
CONFIG_FILE="${INFRA_VAULT_CONFIG:-}"
CA_FILE="${INFRA_VAULT_CA_FILE:-}"
ALLOW_ENV="${INFRA_VAULT_ALLOW_ENV:-}"
EXPORT_FORMAT="dotenv"
GET_FORMAT="raw"
GET_FIELD=""
WATCH_MODE="false"
WATCH_INTERVAL="60"
RETRY_COUNT="3"
RESOLVE_REFS="true"
EXPIRES_IN="1h"

if [[ -n "${INFRA_VAULT_TOKEN_FILE:-}" ]]; then
  TOKEN_SOURCE="file:${INFRA_VAULT_TOKEN_FILE}"
fi

print_help() {
  cat <<'EOF'
Infra Vault Production Runtime CLI (scripts/iv-run.sh)

Usage:
  bash scripts/iv-run.sh [run]    [options] -- <command...>
  bash scripts/iv-run.sh export   [options] [--format dotenv|json|shell]
  bash scripts/iv-run.sh get      <SECRET_NAME> [options] [--field <KEY>] [--format raw|json]

Machine Passport (bv_...), one of:
  INFRA_VAULT_TOKEN     Environment variable (default)
  --token-file <PATH>   Read it from a file, e.g. a Docker secret (or env INFRA_VAULT_TOKEN_FILE)
  --token-stdin         Read it from standard input

Options:
  --url <URL>           Infra Vault base URL, https:// (or env INFRA_VAULT_URL / .infravault.json)
  --ca-file <PATH>      Certificate authority of the server, if it is not a public one
                        (or env INFRA_VAULT_CA_FILE)
  --project <UUID>      Project UUID (or env INFRA_VAULT_PROJECT_ID / .infravault.json)
  --env <SLUG>          Environment slug (default: production or .infravault.json)
  --folder <PATH>       Optional nested folder filter (e.g. server-9/db)
  --api-login           Exchange bv_... for short-lived Bearer JWT via /auth/passport-login
  --expires-in <TTL>    Bearer TTL for --api-login (default: 1h)
  --config <PATH>       Explicit path to .infravault.json
  --watch               Poll bundle ETag and restart child process cleanly when secrets change
  --interval <SEC>      Poll interval in seconds for --watch (default: 60)
  --retry <N>           Retries on transient network/5xx errors (default: 3)
  --no-resolve          Disable ${VAR} reference substitution
  --allow-env <NAMES>   Comma-separated variables such as PATH or NODE_OPTIONS that may be set from
                        the vault. They change what a program executes and are skipped otherwise.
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
    --ca-file) require_opt_arg "$1" "${2:-}"; CA_FILE="$2"; shift 2 ;;
    --project) require_opt_arg "$1" "${2:-}"; PROJECT_ID="$2"; shift 2 ;;
    --env) require_opt_arg "$1" "${2:-}"; ENV_NAME="$2"; shift 2 ;;
    --folder) require_opt_arg "$1" "${2:-}"; FOLDER_PATH="$2"; shift 2 ;;
    --token|--token=*)
      echo "Error: --token is no longer accepted: arguments are visible to other users of this machine." >&2
      echo "Set INFRA_VAULT_TOKEN, or use --token-file <PATH> or --token-stdin. Replace a passport that was passed this way." >&2
      exit 1
      ;;
    --token-file) require_opt_arg "$1" "${2:-}"; TOKEN_SOURCE="file:$2"; shift 2 ;;
    --token-stdin) TOKEN_SOURCE="stdin"; shift 1 ;;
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
    --allow-env) require_opt_arg "$1" "${2:-}"; ALLOW_ENV="$2"; shift 2 ;;
    -h|--help) print_help; exit 0 ;;
    --) shift; break ;;
    *)
      if [[ "$SUBCOMMAND" == "get" && -z "$TARGET_SECRET" && "$1" != --* ]]; then
        TARGET_SECRET="$1"; shift 1
      else
        echo "Unknown option: ${1%%=*}" >&2
        print_help >&2
        exit 1
      fi
      ;;
  esac
done

command -v node >/dev/null 2>&1 || { echo "Error: Node.js 18+ is required to run iv-run.sh (24 LTS recommended)" >&2; exit 1; }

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

# Node reads this variable only when it starts. The original value is handed back to the child.
if [[ -n "$CA_FILE" ]]; then
  [[ -r "$CA_FILE" ]] || { echo "Error: Cannot read the CA file $CA_FILE" >&2; exit 1; }
  export IV_RUN_ORIGINAL_CA="${NODE_EXTRA_CA_CERTS:-}"
  export NODE_EXTRA_CA_CERTS="$CA_FILE"
fi

IFS= read -r -d '' PROGRAM <<'JS' || true
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

const args = process.argv.slice(1);
const cfg = {
  subcommand: args[0],
  apiUrl: args[1],
  projectId: args[2],
  envName: args[3],
  folderPath: args[4],
  tokenSource: args[5],
  useApiLogin: args[6] === "true",
  expiresIn: args[7] || "1h",
  configFile: args[8],
  exportFormat: args[9] || "dotenv",
  getFormat: args[10] || "raw",
  getField: args[11] || "",
  targetSecret: args[12] || "",
  watchMode: args[13] === "true",
  watchIntervalSec: Math.max(5, Number(args[14]) || 60),
  retries: Number.isInteger(Number(args[15])) ? Math.max(0, Number(args[15])) : 3,
  resolveRefs: args[16] !== "false",
  allowedNames: new Set((args[17] || "").split(",").map(s => s.trim().toUpperCase()).filter(Boolean)),
  cmd: args.slice(18),
};

class CliError extends Error {}

function readToken() {
  if (cfg.tokenSource === "env") return (process.env.INFRA_VAULT_TOKEN || "").trim();
  if (cfg.tokenSource === "stdin") return fs.readFileSync(0, "utf8").trim();
  const file = cfg.tokenSource.slice("file:".length);
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (err) {
    throw new CliError(`Cannot read the token file ${file} (${err.code || "error"})`);
  }
  if (process.platform !== "win32" && (fs.statSync(file).mode & 0o004) !== 0) {
    console.error(`[iv-run] Warning: every user of this machine can read ${file}. Run: chmod 600 ${file}`);
  }
  return text.trim();
}

/** The environment for the target program: without the passport and this script's own variables. */
function baseEnvironment() {
  const env = { ...process.env };
  if (env.IV_RUN_ORIGINAL_CA !== undefined) {
    if (env.IV_RUN_ORIGINAL_CA) env.NODE_EXTRA_CA_CERTS = env.IV_RUN_ORIGINAL_CA;
    else delete env.NODE_EXTRA_CA_CERTS;
  }
  delete env.IV_RUN_ORIGINAL_CA;
  delete env.INFRA_VAULT_TOKEN;
  return env;
}

// Variables that make a shell, an interpreter or the system loader run or load something else
const EXECUTION_VARIABLES = new RegExp(
  "^(PATH|PATHEXT|COMSPEC|SHELL|IFS|ENV|BASH_ENV|BASH_FUNC_.*|BASHOPTS|SHELLOPTS|PROMPT_COMMAND|PS4|ZDOTDIR|" +
    "LD_.*|DYLD_.*|GCONV_PATH|NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|" +
    "PYTHONPATH|PYTHONHOME|PYTHONSTARTUP|PERL5OPT|PERL5LIB|PERL5DB|RUBYOPT|RUBYLIB|PHPRC|PHP_INI_SCAN_DIR|" +
    "JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|CLASSPATH|DOTNET_STARTUP_HOOKS|" +
    "GIT_SSH|GIT_SSH_COMMAND|GIT_EXEC_PATH|GIT_CONFIG.*|EDITOR|VISUAL|PAGER|INFRA_VAULT_TOKEN)$",
);

function safeVariables(variables) {
  const result = {};
  for (const [name, value] of Object.entries(variables || {})) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      console.error(`[iv-run] Skipped a secret whose name is not a valid variable name: ${JSON.stringify(name)}`);
    } else if (EXECUTION_VARIABLES.test(name.toUpperCase()) && !cfg.allowedNames.has(name.toUpperCase())) {
      console.error(`[iv-run] Skipped ${name}: it can change which code a program runs. Use --allow-env ${name} if that is intended.`);
    } else {
      result[name] = value;
    }
  }
  return result;
}

function findRepoConfig(explicitPath) {
  const load = file => {
    try {
      return { file, values: JSON.parse(fs.readFileSync(file, "utf8")) };
    } catch {
      throw new CliError(`Cannot read ${file} as JSON`);
    }
  };
  if (explicitPath) {
    if (!fs.existsSync(explicitPath)) throw new CliError(`Config file not found: ${explicitPath}`);
    return load(explicitPath);
  }
  let dir = process.cwd();
  for (let i = 0; i < 8; i++) {
    const candidate = path.join(dir, ".infravault.json");
    if (fs.existsSync(candidate)) return load(candidate);
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return { file: null, values: {} };
}

function checkedBaseUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new CliError("The Infra Vault URL is not valid");
  }
  const isLoopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopback)) {
    throw new CliError(`Refusing to send a passport to ${url.protocol}//${url.host}: use the https:// address`);
  }
  return raw.replace(/\/+$/, "");
}

function escapeDotenv(val) {
  const s = String(val ?? "");
  return /[\n\r"'$#`\\]/.test(s) || /^\s|\s$/.test(s) ? JSON.stringify(s) : s;
}

function escapeShellSingle(val) {
  return `'${String(val ?? "").replace(/'/g, `'\\''`)}'`;
}

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

async function fetchWithRetry(url, init) {
  for (let attempt = 0; ; attempt++) {
    const isLast = attempt >= cfg.retries;
    try {
      // A redirect could lead the passport to another server
      const res = await fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(30_000) });
      if (res.status < 500 || isLast) return res;
    } catch (err) {
      if (isLast) throw new CliError(`Cannot reach Infra Vault: ${err.cause?.code || err.cause?.message || err.message}`);
    }
    await pause(300 * 2 ** attempt);
  }
}

/** Only the parts of an error answer that are meant for people, never the whole body. */
async function describeFailure(what, res) {
  let message = "";
  try {
    const body = await res.json();
    const text = [body.error, body.message].find(v => typeof v === "string");
    if (text) message = `: ${text.replace(/[^\x20-\x7e]/g, "?").slice(0, 300)}`;
  } catch {
    // not JSON
  }
  const id = res.headers.get("x-request-id");
  return new CliError(`${what} failed (${res.status})${message}${id ? ` [request ${id}]` : ""}`);
}

async function main() {
  const repo = findRepoConfig(cfg.configFile);
  const apiUrl = checkedBaseUrl(cfg.apiUrl || repo.values.apiUrl || "https://localhost:8443");
  if (!cfg.apiUrl && repo.values.apiUrl) console.error(`[iv-run] Using ${apiUrl} from ${repo.file}`);
  const projectId = cfg.projectId || repo.values.projectId || "";
  const envName = cfg.envName || repo.values.defaultEnvironment || "production";
  const folderPath = cfg.folderPath || repo.values.folderPath || "";
  const environmentUrl = `${apiUrl}/api/v1/projects/${encodeURIComponent(projectId)}/environments/${encodeURIComponent(envName)}`;

  if (!projectId) {
    throw new CliError("Missing --project (or INFRA_VAULT_PROJECT_ID / .infravault.json projectId)");
  }
  const token = readToken();
  if (!token) throw new CliError("Missing passport: set INFRA_VAULT_TOKEN or use --token-file / --token-stdin");

  let bearerJwt = null;
  async function authHeaders(renew) {
    if (!cfg.useApiLogin) return { "X-Passport-Token": token };
    if (!bearerJwt || renew) {
      const res = await fetchWithRetry(`${apiUrl}/api/v1/auth/passport-login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, expiresIn: cfg.expiresIn }),
      });
      if (!res.ok) throw await describeFailure("Passport API login", res);
      bearerJwt = (await res.json()).accessToken;
      if (!bearerJwt) throw new CliError("Passport API login returned no accessToken");
    }
    return { Authorization: `Bearer ${bearerJwt}` };
  }

  async function send(url, init) {
    const attempt = async renew =>
      fetchWithRetry(url, { ...init, headers: { ...init.headers, ...(await authHeaders(renew)) } });
    const res = await attempt(false);
    return res.status === 401 && cfg.useApiLogin ? attempt(true) : res;
  }

  /** The current bundle, or null if it still is the one with this ETag. */
  async function fetchBundle(knownEtag) {
    const res = await send(`${environmentUrl}/runtime-bundle`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(knownEtag ? { "If-None-Match": `"${knownEtag}"` } : {}),
      },
      body: JSON.stringify({ ...(folderPath ? { folderPath } : {}), resolve: cfg.resolveRefs }),
    });
    if (res.status === 304) return null;
    if (!res.ok) throw await describeFailure("Runtime bundle fetch", res);
    return res.json();
  }

  if (cfg.subcommand === "get") {
    const query = new URLSearchParams();
    if (folderPath) query.set("folderPath", folderPath);
    if (cfg.resolveRefs) query.set("resolve", "true");
    const res = await send(`${environmentUrl}/secrets/${encodeURIComponent(cfg.targetSecret)}/value?${query}`, { method: "GET" });
    if (!res.ok) throw await describeFailure("Get credential", res);
    const detail = await res.json();
    if (cfg.getField) {
      const payload = detail.payload && typeof detail.payload === "object" ? detail.payload : null;
      if (!payload || !Object.hasOwn(payload, cfg.getField)) {
        throw new CliError(`Field "${cfg.getField}" not found on credential ${cfg.targetSecret}`);
      }
      const value = payload[cfg.getField];
      process.stdout.write(typeof value === "object" ? JSON.stringify(value) : String(value ?? ""));
    } else if (cfg.getFormat === "json") {
      process.stdout.write(JSON.stringify(detail, null, 2) + "\n");
    } else {
      process.stdout.write(typeof detail.value === "string" ? detail.value : JSON.stringify(detail.payload ?? ""));
    }
    return;
  }

  const bundle = await fetchBundle(null);
  const vars = safeVariables(bundle.variables);

  if (cfg.subcommand === "export") {
    if (cfg.exportFormat === "json") {
      process.stdout.write(JSON.stringify(vars, null, 2) + "\n");
      return;
    }
    const line =
      cfg.exportFormat === "shell"
        ? ([k, v]) => `export ${k}=${escapeShellSingle(v)}\n`
        : ([k, v]) => `${k}=${escapeDotenv(v)}\n`;
    process.stdout.write(Object.entries(vars).map(line).join(""));
    return;
  }

  // subcommand === "run" (Memory-only injection + optional --watch live rotation reload)
  let currentEtag = bundle.etag || null;
  let activeVars = vars;
  let child = null;
  let restarting = false;
  let shuttingDown = false;
  let isPolling = false;

  function launchChild() {
    const started = spawn(cfg.cmd[0], cfg.cmd.slice(1), { stdio: "inherit", env: { ...baseEnvironment(), ...activeVars } });
    started.on("error", err => {
      console.error(`[iv-run] Cannot start ${cfg.cmd[0]}: ${err.code || err.message}`);
      process.exit(127);
    });
    started.on("exit", (code, signal) => {
      if (restarting && !shuttingDown) {
        restarting = false;
        child = launchChild();
        return;
      }
      process.exit(code ?? (signal ? 1 : 0));
    });
    return started;
  }

  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.on(signal, () => {
      shuttingDown = true;
      if (child) child.kill(signal);
      else process.exit(0);
    });
  }

  child = launchChild();
  if (!cfg.watchMode) return;

  setInterval(async () => {
    if (shuttingDown || restarting || isPolling) return;
    isPolling = true;
    try {
      const next = await fetchBundle(currentEtag);
      if (next && !shuttingDown) {
        currentEtag = next.etag || currentEtag;
        activeVars = safeVariables(next.variables);
        console.error(`[iv-run] Secret change detected (ETag ${String(currentEtag).slice(0, 12)}). Reloading process in RAM...`);
        restarting = true;
        const stopping = child;
        stopping.kill("SIGTERM");
        setTimeout(() => {
          if (restarting && child === stopping) stopping.kill("SIGKILL");
        }, 5000).unref();
      }
    } catch (err) {
      console.error(`[iv-run] Watch poll warning: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      isPolling = false;
    }
  }, cfg.watchIntervalSec * 1000).unref();
}

main().catch(err => {
  console.error(`[iv-run] ${err instanceof CliError ? err.message : `Unexpected error: ${err?.message || err}`}`);
  process.exitCode = 1;
});
JS

exec node -e "$PROGRAM" -- "$SUBCOMMAND" "$API_URL" "$PROJECT_ID" "$ENV_NAME" "$FOLDER_PATH" "$TOKEN_SOURCE" "$USE_API_LOGIN" "$EXPIRES_IN" "$CONFIG_FILE" "$EXPORT_FORMAT" "$GET_FORMAT" "$GET_FIELD" "$TARGET_SECRET" "$WATCH_MODE" "$WATCH_INTERVAL" "$RETRY_COUNT" "$RESOLVE_REFS" "$ALLOW_ENV" "$@"
