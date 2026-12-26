#!/usr/bin/env bash
# ============================================================
# Infra Vault — Runtime Secret Injector CLI (Memory-Only)
# ============================================================
# Fetches credentials from Infra Vault via either:
#   1) Direct X-Passport-Token header (default)
#   2) API Login (--api-login): exchanges bv_... at POST /api/v1/auth/passport-login
#      for a short-lived Bearer JWT, then fetches credentials cleanly via REST.
# Decrypted credentials live strictly in child process memory (never written to disk).
#
# Usage:
#   bash scripts/iv-run.sh \
#     --url http://192.168.1.11:8081 \
#     --project <PROJECT_ID> \
#     --env production \
#     --token bv_xxxxxxxx \
#     [--folder server-9/db] \
#     [--api-login] \
#     -- node server.js
# ============================================================

set -euo pipefail

API_URL="${INFRA_VAULT_URL:-http://localhost:8081}"
PROJECT_ID="${INFRA_VAULT_PROJECT_ID:-}"
ENV_NAME="${INFRA_VAULT_ENV:-production}"
FOLDER_PATH="${INFRA_VAULT_FOLDER:-}"
PASSPORT_TOKEN="${INFRA_VAULT_TOKEN:-}"
USE_API_LOGIN="${INFRA_VAULT_API_LOGIN:-false}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) API_URL="${2:-}"; shift 2 ;;
    --project) PROJECT_ID="${2:-}"; shift 2 ;;
    --env) ENV_NAME="${2:-}"; shift 2 ;;
    --folder) FOLDER_PATH="${2:-}"; shift 2 ;;
    --token) PASSPORT_TOKEN="${2:-}"; shift 2 ;;
    --api-login) USE_API_LOGIN="true"; shift 1 ;;
    -h|--help)
      echo "Usage: bash scripts/iv-run.sh --url <API_URL> --project <PROJECT_ID> --env <ENV> [--folder <PATH>] --token <PASSPORT> [--api-login] -- <CMD...>"
      exit 0
      ;;
    --) shift; break ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

if [[ -z "$PROJECT_ID" || -z "$PASSPORT_TOKEN" || $# -eq 0 ]]; then
  echo "Usage: bash scripts/iv-run.sh --url <API_URL> --project <PROJECT_ID> --env <ENV> [--folder <PATH>] --token <PASSPORT> [--api-login] -- <CMD...>"
  exit 1
fi

command -v node >/dev/null 2>&1 || { echo "Node.js is required"; exit 1; }

# Fetch list + decrypt each credential strictly in child environment (never written to disk)
exec node -e '
const [apiUrlRaw, projectId, envName, folderPath, passportToken, useApiLogin, ...cmd] = process.argv.slice(1);
const apiUrl = apiUrlRaw.replace(/\/+$/, "");

function sanitizeEnvKey(raw) {
  return String(raw || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

(async () => {
  let headers = { "X-Passport-Token": passportToken };

  if (useApiLogin === "true") {
    const loginRes = await fetch(`${apiUrl}/api/v1/auth/passport-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: passportToken, expiresIn: "1h" }),
    });
    if (!loginRes.ok) {
      console.error("Passport API login failed:", loginRes.status, await loginRes.text());
      process.exit(1);
    }
    const loginData = await loginRes.json();
    if (!loginData.accessToken) {
      console.error("Passport API login returned no accessToken");
      process.exit(1);
    }
    headers = { Authorization: `Bearer ${loginData.accessToken}` };
  }

  const folderQs = folderPath ? `?folderPath=${encodeURIComponent(folderPath)}` : "";
  const listRes = await fetch(
    `${apiUrl}/api/v1/projects/${encodeURIComponent(projectId)}/environments/${encodeURIComponent(envName)}/secrets${folderQs}`,
    { headers },
  );
  if (!listRes.ok) {
    console.error("Failed to list credentials:", listRes.status, await listRes.text());
    process.exit(1);
  }

  const { data } = await listRes.json();
  const injected = { ...process.env };

  for (const item of data || []) {
    const valRes = await fetch(
      `${apiUrl}/api/v1/vault/${encodeURIComponent(projectId)}/secrets/${encodeURIComponent(item.id)}/value?resolve=true`,
      { headers },
    );
    if (!valRes.ok) {
      console.error(`Warning: could not decrypt ${item.name}:`, valRes.status);
      continue;
    }
    const detail = await valRes.json();

    if (detail.credentialType === "ENV_VAR" && detail.payload && typeof detail.payload === "object") {
      for (const [k, v] of Object.entries(detail.payload)) {
        if (k) injected[k] = v === null || v === undefined ? "" : String(v);
      }
    } else {
      const envKey = sanitizeEnvKey(detail.name) || detail.name;
      if (typeof detail.value === "string") {
        injected[envKey] = detail.value;
      }
      if (detail.payload && typeof detail.payload === "object") {
        injected[`${envKey}__JSON`] = JSON.stringify(detail.payload);
        for (const [fieldKey, fieldVal] of Object.entries(detail.payload)) {
          if (fieldVal !== null && fieldVal !== undefined && fieldVal !== "") {
            injected[`${envKey}__${sanitizeEnvKey(fieldKey)}`] = String(fieldVal);
          }
        }
      }
    }
  }

  const { spawn } = require("child_process");
  const child = spawn(cmd[0], cmd.slice(1), { stdio: "inherit", env: injected });
  child.on("exit", code => process.exit(code ?? 0));
})();
' "$API_URL" "$PROJECT_ID" "$ENV_NAME" "$FOLDER_PATH" "$PASSPORT_TOKEN" "$USE_API_LOGIN" "$@"
