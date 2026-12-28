import { describe, it, expect } from 'vitest';
import {
  base32Decode,
  base32Encode,
  buildOtpAuthUri,
  generateOfflineQrDataUrl,
  generateTotpCode,
  generateTotpSecret,
  verifyTotpCode,
} from '../../src/utils/totp';
import { assertSafeWebhookTarget } from '../../src/services/webhook.service';
import {
  isIpAllowed,
  isTrustedProxyIp,
  normalizeClientIp,
  validateAllowlist,
  validateTrustedProxyList,
} from '../../src/utils/ip-allowlist';
import { EncryptionService } from '../../src/services/encryption';
import { computeRuntimeBundleEtag, flattenCredentialToEnvVars } from '../../src/utils/runtime-bundle';
import { updateProfileSchema } from '../../src/schemas/common-schema';

describe('Security: Offline TOTP, SSRF Guard & IP Allowlists', () => {
  it('generates and verifies RFC 6238 TOTP codes across base32 round-trip and QR data URL offline', async () => {
    const secret = generateTotpSecret();
    expect(secret).toMatch(/^[A-Z2-7]+$/);
    const decoded = base32Decode(secret);
    expect(base32Encode(decoded)).toBe(secret);

    const nowMs = 1_750_000_000_000;
    const validCode = generateTotpCode(secret, nowMs);
    expect(validCode).toMatch(/^\d{6}$/);
    expect(verifyTotpCode(secret, validCode, 1, nowMs)).toBe(true);
    expect(verifyTotpCode(secret, validCode, 1, nowMs + 30_000)).toBe(true);
    expect(verifyTotpCode(secret, validCode === '000000' ? '111111' : '000000', 0, nowMs)).toBe(false);

    const uri = buildOtpAuthUri('ops@infravault.local', 'Infra Vault', secret);
    expect(uri.startsWith('otpauth://totp/')).toBe(true);

    const dataUrl = await generateOfflineQrDataUrl(uri);
    expect(dataUrl.startsWith('data:image/png;base64,')).toBe(true);
  });

  it('blocks loopback and private IP/metadata webhook targets to mitigate SSRF', async () => {
    expect(await assertSafeWebhookTarget('http://127.0.0.1:8080/hook')).toBe(false);
    expect(await assertSafeWebhookTarget('http://169.254.169.254/latest/meta-data')).toBe(false);
    expect(await assertSafeWebhookTarget('http://192.168.1.50/webhook')).toBe(false);
    expect(await assertSafeWebhookTarget('ftp://example.com/hook')).toBe(false);
  });

  it('normalizes IPv4-mapped IPv6 and matches CIDR allowlists strictly', () => {
    expect(normalizeClientIp('::ffff:192.168.1.25')).toBe('192.168.1.25');
    const check = validateAllowlist(['192.168.1.0/24', '10.0.0.5']);
    expect(check.valid).toBe(true);
    expect(isIpAllowed('::ffff:192.168.1.44', check.normalized)).toBe(true);
    expect(isIpAllowed('10.0.0.5', check.normalized)).toBe(true);
    expect(isIpAllowed('172.16.0.10', check.normalized)).toBe(false);
  });

  it('validates and evaluates TRUSTED_PROXIES presets and CIDRs', () => {
    const validCheck = validateTrustedProxyList('loopback, 172.18.0.0/16, 10.1.0.5');
    expect(validCheck.valid).toBe(true);
    expect(isTrustedProxyIp('127.0.0.1', 'loopback')).toBe(true);
    expect(isTrustedProxyIp('172.18.0.2', 'loopback, 172.18.0.0/16')).toBe(true);
    expect(isTrustedProxyIp('203.0.113.9', 'loopback, 172.18.0.0/16')).toBe(false);
  });

  it('supports KEK re-wrapping between previous and current 256-bit Master Keys', () => {
    const oldKey = 'a'.repeat(64);
    const newKey = 'b'.repeat(64);
    const oldEnc = new EncryptionService(oldKey);
    const newEnc = new EncryptionService(newKey);

    const wrappedOld = oldEnc.encrypt('SUPER_SECRET_DB_PASS');
    expect(
      newEnc.decrypt(
        wrappedOld.encryptedData,
        wrappedOld.encryptedDek,
        wrappedOld.iv,
        wrappedOld.authTag,
        wrappedOld.dekIv,
        wrappedOld.dekAuthTag,
      ).keyValid,
    ).toBe(false);

    const decryptedOld = oldEnc.decrypt(
      wrappedOld.encryptedData,
      wrappedOld.encryptedDek,
      wrappedOld.iv,
      wrappedOld.authTag,
      wrappedOld.dekIv,
      wrappedOld.dekAuthTag,
    );
    expect(decryptedOld.keyValid).toBe(true);
    expect(decryptedOld.decryptedData).toBe('SUPER_SECRET_DB_PASS');
  });

  it('computes deterministic runtime-bundle ETags and flattens ENV_VAR + structured credentials', () => {
    const t = new Date('2026-12-27T10:00:00.000Z');
    const etagA = computeRuntimeBundleEtag(
      [{ id: '1', name: 'PG_MAIN', version: 2, folderPath: 'db', updatedAt: t }],
      { folderPath: 'db', shouldResolve: true },
    );
    const etagB = computeRuntimeBundleEtag(
      [{ id: '1', name: 'PG_MAIN', version: 3, folderPath: 'db', updatedAt: t }],
      { folderPath: 'db', shouldResolve: true },
    );
    expect(etagA).not.toBe(etagB);

    const out: Record<string, string> = {};
    flattenCredentialToEnvVars(
      { name: 'APP_ENV', credentialType: 'ENV_VAR', value: '{}', payload: { PORT: '8080', NODE_ENV: 'production' } },
      out,
    );
    flattenCredentialToEnvVars(
      { name: 'pg-primary', credentialType: 'POSTGRESQL', value: 'postgres://...', payload: { host: '10.0.0.4', port: 5432 } },
      out,
    );
    expect(out.PORT).toBe('8080');
    expect(out.PG_PRIMARY).toBe('postgres://...');
    expect(out.PG_PRIMARY__HOST).toBe('10.0.0.4');
    expect(out.PG_PRIMARY__PORT).toBe('5432');
    expect(JSON.parse(out.PG_PRIMARY__JSON).host).toBe('10.0.0.4');
  });

  it('rejects malformed or short KEK keys instead of zero-padding them', () => {
    expect(() => new EncryptionService('short-weak-key')).toThrow(/64 hexadecimal/);
    expect(() => new EncryptionService('a'.repeat(32))).toThrow(/64 hexadecimal/);
    expect(() => new EncryptionService('z'.repeat(64))).toThrow(/64 hexadecimal/);
    expect(() => new EncryptionService('a'.repeat(64))).not.toThrow();
  });

  it('enforces air-gapped raster-only avatars (blocks SVG XSS and remote HTTP URLs)', () => {
    expect(
      updateProfileSchema.safeParse({
        avatarUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
      }).success,
    ).toBe(true);

    expect(
      updateProfileSchema.safeParse({
        avatarUrl: 'data:image/svg+xml;base64,PHN2Zy8+',
      }).success,
    ).toBe(false);

    expect(
      updateProfileSchema.safeParse({
        avatarUrl: 'https://evil.example/tracker.png',
      }).success,
    ).toBe(false);
  });
});
