import { readdirSync, readFileSync } from 'fs';
import path from 'path';
import { expect, it } from 'vitest';

/** Every test file of this package. Adding or removing one is a deliberate change of this list. */
const EXPECTED = `
src/__tests__/01-bola-tenant-isolation.test.ts
src/__tests__/02-crypto-tampering.test.ts
src/__tests__/03-auth-scoping.test.ts
src/__tests__/04-concurrency-race.test.ts
src/__tests__/audit-integrity.test.ts
src/__tests__/audit.test.ts
src/__tests__/auth-security.test.ts
src/__tests__/auth.test.ts
src/__tests__/benchmarks.test.ts
src/__tests__/data-exposure.test.ts
src/__tests__/database.test.ts
src/__tests__/edge-cases.test.ts
src/__tests__/performance.test.ts
src/__tests__/rate-limiting.test.ts
src/__tests__/rbac.test.ts
src/__tests__/secrets-crud.test.ts
src/__tests__/security.test.ts
src/__tests__/sql-injection.test.ts
src/config/schema-check.test.ts
src/services/credential-merge.test.ts
src/utils/credential-file.test.ts
test/meta/audit-events.test.ts
test/meta/test-inventory.test.ts
test/security/access-control.test.ts
test/security/alert-providers.test.ts
test/security/credential-export.test.ts
test/security/credential-import.test.ts
test/security/data-protection.test.ts
test/security/delegation.test.ts
test/security/environment-roles.test.ts
test/security/external-sign-in-vapt.test.ts
test/security/folder-boundaries.test.ts
test/security/identity-federation-vapt.test.ts
test/security/identity-provisioning-vapt.test.ts
test/security/input-hardening.test.ts
test/security/large-vaults.test.ts
test/security/micro-sharing-and-audit.test.ts
test/security/permission-limits-vapt.test.ts
test/security/rate-limit-ddos.test.ts
test/security/session-manager.test.ts
test/security/share-management.test.ts
test/security/share-recipients.test.ts
test/security/sign-in.test.ts
test/security/tenant-isolation.test.ts
test/security/totp-and-hardening.test.ts
test/security/user-role-permissions-vapt.test.ts
test/security/workload-federation-vapt.test.ts
`.trim().split('\n');

const ROOT = path.resolve(__dirname, '../..');
const found = ['src', 'test']
  .flatMap(folder => readdirSync(path.join(ROOT, folder), { recursive: true }).map(file => `${folder}/${String(file).replace(/\\/g, '/')}`))
  .filter(file => /\.(test|spec)\.[cm]?[jt]s$/.test(file))
  .sort();

it('runs exactly the expected test files', () => {
  expect(found).toEqual([...EXPECTED].sort());
});

it('contains no skipped or exclusive tests', () => {
  const marker = /\b(it|test|describe)\.(only|skip|todo)\b/;
  const marked = found.filter(file => file !== 'test/meta/test-inventory.test.ts' && marker.test(readFileSync(path.join(ROOT, file), 'utf8')));
  expect(marked).toEqual([]);
});
