#!/usr/bin/env bash
# ============================================================
# Infra Vault — Runtime Secret Injector CLI (Memory-Only)
# ============================================================
# Fetches secrets from Infra Vault via X-Passport-Token into
# memory and executes a target command without writing .env to disk.
#
# Usage:
#   bash scripts/iv-run.sh \
#     --url http://192.168.1.11:3000 \
#     --project <PROJECT_OR_TENANT_ID> \
#     --env prod \
#     --token bv_xxxxxxxx \
#     -- node server.js
# ============================================================

set -euo pipefail

API_URL="${INFRA_VAULT_URL:-http://localhost:3000}"
PROJECT_ID="${INFRA_VAULT_PROJECT_ID:-}"
ENV_NAME="${INFRA_VAULT_ENV:-prod}"
PASSPORT_TOKEN="${INFRA_VAULT_TOKEN:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) API_URL="${2:-}"; shift 2 ;;
    --project) PROJECT_ID="${2:-}"; shift 2 ;;
    --env) ENV_NAME="${2:-}"; shift 2 ;;
    --token) PASSPORT_TOKEN="${2:-}"; shift 2 ;;
    --) shift; break ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

if [[ -z "$PROJECT_ID" || -z "$PASSPORT_TOKEN" || $# -eq 0 ]]; then
  echo "Usage: bash scripts/iv-run.sh --url <API_URL> --project <ID> --env <ENV> --token <PASSPORT> -- <CMD...>"
  exit 1
fi

command -v node >/dev/null 2>&1 || { echo "Node.js is required"; exit 1; }

# Fetch list + decrypt each secret strictly in child environment (never written to disk)
exec node -e '
const [apiUrl, projectId, envName, token, ...cmd] = process.argv.slice(1);
(async () => {
  const headers = { "X-Passport-Token": token };
  const listRes = await fetch(`${apiUrl.replace(/\/+$/, "")}/api/v1/projects/${projectId}/environments/${encodeURIComponent(envName)}/secrets`, { headers });
  if (!listRes.ok) {
    console.error("Failed to list secrets:", listRes.status, await listRes.text());
    process.exit(1);
  }
  const { data } = await listRes.json();
  const injected = { ...process.env };
  for (const item of data || []) {
    const valRes = await fetch(`${apiUrl.replace(/\/+$/, "")}/api/v1/projects/${projectId}/environments/${encodeURIComponent(envName)}/secrets/${encodeURIComponent(item.name)}/value`, { headers });
    if (valRes.ok) {
      const { value } = await valRes.json();
      injected[item.name] = value;
    }
  }
  const { spawn } = require("child_process");
  const child = spawn(cmd[0], cmd.slice(1), { stdio: "inherit", env: injected });
  child.on("exit", code => process.exit(code ?? 0));
})();
' "$API_URL" "$PROJECT_ID" "$ENV_NAME" "$PASSPORT_TOKEN" "$@"
