import type { FederatedPreset } from './api';

/** `key=pattern`, one per line. A line that is not understood must not be skipped: it is a restriction that would be missing. */
export function parseClaimConditions(text: string): Record<string, string> {
  const conditions: Record<string, string> = {};
  for (const line of text.split(/[\n;]+/).map(part => part.trim())) {
    if (!line) continue;
    const equals = line.indexOf('=');
    const claim = line.slice(0, Math.max(equals, 0)).trim();
    const pattern = line.slice(equals + 1).trim();
    if (!claim || !pattern) throw new Error(`The claim condition "${line}" has to look like name=pattern`);
    if (Object.hasOwn(conditions, claim)) throw new Error(`There are two conditions for the claim "${claim}"`);
    conditions[claim] = pattern;
  }
  return conditions;
}

// How a job gets its signed token. The audience comes from whoever wrote the policy, so it is encoded:
// it must not be able to end the string it stands in.
const GET_ID_TOKEN: Record<FederatedPreset, (audience: string) => string> = {
  GITHUB_ACTIONS: audience => `# The job needs "permissions: id-token: write"
OIDC_ID_TOKEN=$(curl -fsS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \\
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=${encodeURIComponent(audience)}" | jq -r .value)`,
  GITLAB_CI: audience => `# .gitlab-ci.yml gives the job its token:  id_tokens: { OIDC_ID_TOKEN: { aud: ${JSON.stringify(audience)} } }`,
  KUBERNETES: audience => `# A projected service account token with the audience ${JSON.stringify(audience)}
OIDC_ID_TOKEN=$(cat /var/run/secrets/tokens/infra-vault)`,
  CUSTOM_OIDC: audience => `# $OIDC_ID_TOKEN is the signed token of the workload with the audience ${JSON.stringify(audience)}`,
};

/** Shell commands that turn the token of a workload into the credentials of the policy's environment. */
export function buildWorkloadSnippet(
  policy: { id: string; projectId: string; providerPreset: FederatedPreset; audience: string; scopes: string[] },
  apiBase: string,
): string {
  const environment = policy.scopes.map(scope => scope.split(':')[0]).find(name => name !== '*') ?? 'production';
  return `${GET_ID_TOKEN[policy.providerPreset](policy.audience)}

VAULT_JWT=$(curl -fsS -X POST "${apiBase}/api/v1/auth/federated-login" \\
  -H "Content-Type: application/json" \\
  -d '{"policyId":"${policy.id}","token":"'"$OIDC_ID_TOKEN"'"}' | jq -r .accessToken)

# Into a file only this user can read. Do not print it: job logs are kept.
umask 077
curl -fsS -X POST -H "Authorization: Bearer $VAULT_JWT" -o vault.json \\
  "${apiBase}/api/v1/projects/${policy.projectId}/environments/${encodeURIComponent(environment)}/runtime-bundle"
DB_PASSWORD=$(jq -r .variables.DB_PASSWORD vault.json) && rm -f vault.json`;
}
