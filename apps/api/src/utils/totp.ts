import crypto from 'crypto';
import QRCode from 'qrcode';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(encoded: string): Buffer {
  const clean = encoded.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

export function generateTotpSecret(byteLength = 20): string {
  return base32Encode(crypto.randomBytes(byteLength));
}

export function generateTotpCode(secretBase32: string, timeMs = Date.now(), periodSec = 30, digits = 6): string {
  const counter = Math.floor(timeMs / 1000 / periodSec);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  counterBuf.writeUInt32BE(counter >>> 0, 4);

  const key = base32Decode(secretBase32);
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const otp = binary % Math.pow(10, digits);
  return String(otp).padStart(digits, '0');
}

const TOTP_PERIOD_MS = 30_000;

/** Returns the time step a code belongs to, or null when it matches none in the window. */
export function matchTotpStep(
  secretBase32: string,
  candidateCode: string,
  windowSteps = 1,
  timeMs = Date.now(),
): number | null {
  const normalized = candidateCode.trim().replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) return null;

  for (let offset = -windowSteps; offset <= windowSteps; offset++) {
    const stepTime = timeMs + offset * TOTP_PERIOD_MS;
    const expected = generateTotpCode(secretBase32, stepTime);
    if (
      expected.length === normalized.length &&
      crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(normalized))
    ) {
      return Math.floor(stepTime / TOTP_PERIOD_MS);
    }
  }
  return null;
}

export function verifyTotpCode(
  secretBase32: string,
  candidateCode: string,
  windowSteps = 1,
  timeMs = Date.now(),
): boolean {
  return matchTotpStep(secretBase32, candidateCode, windowSteps, timeMs) !== null;
}

export function buildOtpAuthUri(email: string, issuer: string, secretBase32: string): string {
  const encodedIssuer = encodeURIComponent(issuer);
  const encodedAccount = encodeURIComponent(email);
  return `otpauth://totp/${encodedIssuer}:${encodedAccount}?secret=${secretBase32}&issuer=${encodedIssuer}&algorithm=SHA1&digits=6&period=30`;
}

export async function generateOfflineQrDataUrl(otpauthUrl: string): Promise<string> {
  return QRCode.toDataURL(otpauthUrl, {
    width: 220,
    margin: 2,
    color: {
      dark: '#0f172a',
      light: '#f8fafc',
    },
  });
}
