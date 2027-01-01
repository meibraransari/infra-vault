import assert from 'node:assert/strict';
import test from 'node:test';
import { listScopeOptions, parseCustomScope } from './scope-options.ts';
import { buildWorkloadSnippet, parseClaimConditions } from './workload-snippet.ts';

const policy = {
  id: '7c1f8f1e-0000-4000-8000-000000000001',
  projectId: '7c1f8f1e-0000-4000-8000-000000000002',
  providerPreset: 'GITHUB_ACTIONS' as const,
  audience: 'infra-vault',
  scopes: ['*:read', 'staging:read'],
};

test('a claim condition that is not understood is refused instead of being left out', () => {
  assert.deepEqual(parseClaimConditions('repository_owner=my-org\n ref = refs/heads/main ;'), {
    repository_owner: 'my-org',
    ref: 'refs/heads/main',
  });
  assert.deepEqual(parseClaimConditions('  \n'), {});
  for (const text of ['repository_owner: my-org', 'repository_owner=', '=my-org', 'a=1\na=2']) {
    assert.throws(() => parseClaimConditions(text), text);
  }
});

test('the commands use addresses the API has, and the environment of the policy', () => {
  const snippet = buildWorkloadSnippet(policy, 'https://vault.example.com');
  assert.match(snippet, /https:\/\/vault\.example\.com\/api\/v1\/auth\/federated-login/);
  assert.match(snippet, new RegExp(`/api/v1/projects/${policy.projectId}/environments/staging/runtime-bundle`));
  assert.doesNotMatch(snippet, /\/api\/v1\/secrets\//);
});

test('the audience of a policy cannot add commands of its own', () => {
  const audience = 'x"; $(touch /tmp/a) `id`\nrm -rf ~ #';
  for (const providerPreset of ['GITHUB_ACTIONS', 'GITLAB_CI', 'KUBERNETES', 'CUSTOM_OIDC'] as const) {
    const lines = buildWorkloadSnippet({ ...policy, providerPreset, audience }, 'https://vault.example.com').split('\n');
    assert.ok(!lines.some(line => line.startsWith('rm -rf')), providerPreset);
    const active = lines.filter(line => !line.startsWith('#')).join('\n');
    assert.ok(!active.includes('$(touch') && !active.includes('`id`'), providerPreset);
  }
});

test('scopes are offered for the environments that exist', () => {
  const values = listScopeOptions([{ slug: 'uat', name: 'UAT' }, { slug: 'uat' }], ['old:read']).map(option => option.value);
  assert.deepEqual(values, ['*:read', '*:write', '*:*', 'uat:read', 'uat:write', 'uat:*', 'old:read']);
  assert.equal(parseCustomScope(' uat:read ')?.value, 'uat:read');
  for (const typed of ['uat', 'uat:delete', '-uat:read', 'u at:read']) assert.equal(parseCustomScope(typed), null, typed);
});
