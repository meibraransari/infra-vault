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
import { isIpAllowed, normalizeClientIp, validateAllowlist } from '../../src/utils/ip-allowlist';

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
});
