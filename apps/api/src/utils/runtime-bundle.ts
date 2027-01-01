import crypto from 'crypto';

export function sanitizeEnvVarKey(raw: string): string {
  return String(raw || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

/** Variables that make a shell, an interpreter or the system loader run something else. The same as in scripts/iv-run.sh. */
export const EXECUTION_VARIABLES = new RegExp(
  '^(PATH|PATHEXT|COMSPEC|SHELL|IFS|ENV|BASH_ENV|BASH_FUNC_.*|BASHOPTS|SHELLOPTS|PROMPT_COMMAND|PS4|ZDOTDIR|' +
    'LD_.*|DYLD_.*|GCONV_PATH|NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|' +
    'PYTHONPATH|PYTHONHOME|PYTHONSTARTUP|PERL5OPT|PERL5LIB|PERL5DB|RUBYOPT|RUBYLIB|PHPRC|PHP_INI_SCAN_DIR|' +
    'JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|CLASSPATH|DOTNET_STARTUP_HOOKS|' +
    'GIT_SSH|GIT_SSH_COMMAND|GIT_EXEC_PATH|GIT_CONFIG.*|EDITOR|VISUAL|PAGER|INFRA_VAULT_TOKEN)$',
);

export interface RuntimeBundleMeta {
  id: string;
  name: string;
  version: number;
  folderPath: string;
  updatedAt: Date;
}

/**
 * Compute a deterministic SHA-256 checksum across active secret versions in scope
 * so CLI `--watch` clients can poll with `If-None-Match` (`304 Not Modified`) cleanly
 * without triggering unnecessary DEK decryption or audit spam.
 */
export function computeRuntimeBundleEtag(
  metas: RuntimeBundleMeta[],
  options: { folderPath?: string; shouldResolve: boolean },
): string {
  const hash = crypto.createHash('sha256');
  hash.update(`folder=${options.folderPath || ''};resolve=${String(options.shouldResolve)};count=${metas.length}\n`);
  const sorted = [...metas].sort((a, b) => a.id.localeCompare(b.id));
  for (const m of sorted) {
    hash.update(`${m.id}:${m.version}:${m.folderPath}:${m.name}:${m.updatedAt.toISOString()}\n`);
  }
  return hash.digest('hex');
}

const asText = (field: unknown): string => (typeof field === 'object' ? JSON.stringify(field) : String(field));

/**
 * Flatten any credential (ENV_VAR or structured 35-type infra credential) into environment variables.
 * Preserves `NAME__JSON` and `NAME__FIELD` naming for backward-compatible consumption by `iv-run.sh`.
 */
export function flattenCredentialToEnvVars(
  detail: {
    name: string;
    credentialType: string;
    value: string;
    payload: Record<string, unknown> | null;
  },
  target: Record<string, string>,
): void {
  if (detail.credentialType === 'ENV_VAR' && detail.payload && typeof detail.payload === 'object') {
    for (const [k, v] of Object.entries(detail.payload)) {
      if (k) target[k] = v === null || v === undefined ? '' : asText(v);
    }
    return;
  }

  const envKey = sanitizeEnvVarKey(detail.name) || detail.name;
  if (typeof detail.value === 'string') {
    target[envKey] = detail.value;
  }
  if (detail.payload && typeof detail.payload === 'object') {
    target[`${envKey}__JSON`] = JSON.stringify(detail.payload);
    for (const [fieldKey, fieldVal] of Object.entries(detail.payload)) {
      if (fieldVal !== null && fieldVal !== undefined && String(fieldVal) !== '') {
        const subKey = `${envKey}__${sanitizeEnvVarKey(fieldKey)}`;
        if (subKey) target[subKey] = asText(fieldVal);
      }
    }
  }
}
