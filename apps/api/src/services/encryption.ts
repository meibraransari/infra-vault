/**
 * Encryption Service — AES-256-GCM Envelope Encryption
 *
 * 1. Each record gets a unique DEK (Data Encryption Key), which encrypts the plaintext.
 * 2. The DEK is encrypted by the KEK (Master Key).
 * 3. Both layers authenticate the record's context (purpose, organization, record id and format
 *    version) as additional data. Ciphertext copied to another record, organization or column
 *    therefore fails to decrypt.
 *
 * Records written before the context was added carry the algorithm label "AES-256-GCM". They stay
 * readable until `npm run crypto:upgrade` has rewritten them.
 *
 * Decrypted values must never be persisted or logged.
 */

import { randomBytes, createCipheriv, createDecipheriv } from 'crypto';
import { config } from '../config/env';

// ─── Types ───────────────────────────────────────────────────────────────────

export type EncryptionPurpose = 'secret' | 'system-setting' | 'totp' | 'webhook-signing';

/** Everything here must be immutable for the lifetime of the record. */
export interface EncryptionContext {
  purpose: EncryptionPurpose;
  /** Organization id, or PLATFORM_SCOPE for records that belong to the installation. */
  tenantId: string;
  recordId: string;
}

export const PLATFORM_SCOPE = 'platform';

export interface StoredCiphertext {
  encryptedData: string; // hex — plaintext encrypted with the DEK
  encryptedDek: string;  // hex — DEK encrypted with the KEK
  iv: string;            // hex — IV for data encryption
  authTag: string;       // hex — GCM auth tag for data encryption
  dekIv: string;         // hex — IV for DEK encryption
  dekAuthTag: string;    // hex — GCM auth tag for DEK encryption
  algorithm?: string | null;
}

export interface EncryptionResult extends StoredCiphertext {
  algorithm: string;
}

export interface DecryptionResult {
  decryptedData: string;
  keyValid: boolean;
}

// ─── Constants ───────────────────────────────────────────────────────────────

const CIPHER = 'aes-256-gcm' as const;
const KEY_LENGTH = 32;      // 256 bits
const IV_LENGTH = 12;       // 96 bits (GCM recommended)
const AUTH_TAG_LENGTH = 16; // 128 bits
const FORMAT_VERSION = 2;

export const LEGACY_ALGORITHM = 'AES-256-GCM';
export const BOUND_ALGORITHM = 'AES-256-GCM:v2';

export function isLegacyCiphertext(record: Pick<StoredCiphertext, 'algorithm'>): boolean {
  return !record.algorithm || record.algorithm === LEGACY_ALGORITHM;
}

function additionalData(context: EncryptionContext, layer: 'data' | 'dek'): Buffer {
  if (!context.purpose || !context.tenantId || !context.recordId) {
    throw new Error('[EncryptionService] Incomplete encryption context');
  }
  // A JSON array keeps the field boundaries unambiguous.
  return Buffer.from(
    JSON.stringify(['infra-vault', FORMAT_VERSION, layer, context.purpose, context.tenantId, context.recordId]),
    'utf8',
  );
}

function seal(key: Buffer, plaintext: Buffer, aad: Buffer) {
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(CIPHER, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  cipher.setAAD(aad);
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { data: data.toString('hex'), iv: iv.toString('hex'), tag: cipher.getAuthTag().toString('hex') };
}

function open(key: Buffer, data: string, iv: string, tag: string, aad: Buffer | null): Buffer {
  // authTagLength makes Node reject shortened tags, which would weaken authentication.
  const decipher = createDecipheriv(CIPHER, key, Buffer.from(iv, 'hex'), { authTagLength: AUTH_TAG_LENGTH });
  if (aad) decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(tag, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(data, 'hex')), decipher.final()]);
}

// ─── Service ─────────────────────────────────────────────────────────────────

export class EncryptionService {
  private kek: Buffer; // Key Encryption Key (Master Key)

  constructor(customKekHex?: string) {
    const kekHex = customKekHex || config.ENCRYPTION_MASTER_KEY;
    if (!/^[a-fA-F0-9]{64}$/.test(kekHex)) {
      throw new Error(
        '[EncryptionService] FATAL: ENCRYPTION_MASTER_KEY must be set to exactly 64 hexadecimal characters (256-bit).',
      );
    }
    this.kek = Buffer.from(kekHex, 'hex');
  }

  /** Encrypt plaintext with a fresh DEK, bound to the given record. */
  encrypt(plaintext: string, context: EncryptionContext): EncryptionResult {
    const dek = randomBytes(KEY_LENGTH);
    try {
      const data = seal(dek, Buffer.from(plaintext, 'utf8'), additionalData(context, 'data'));
      const wrapped = seal(this.kek, dek, additionalData(context, 'dek'));
      return {
        encryptedData: data.data,
        encryptedDek: wrapped.data,
        iv: data.iv,
        authTag: data.tag,
        dekIv: wrapped.iv,
        dekAuthTag: wrapped.tag,
        algorithm: BOUND_ALGORITHM,
      };
    } finally {
      dek.fill(0);
    }
  }

  /**
   * Decrypt a stored record. `keyValid` is false when the key, the ciphertext or the context does
   * not match; the reason is deliberately not distinguished.
   */
  decrypt(record: StoredCiphertext, context: EncryptionContext): DecryptionResult {
    let dek: Buffer | null = null;
    try {
      const legacy = isLegacyCiphertext(record);
      if (!legacy && record.algorithm !== BOUND_ALGORITHM) return { decryptedData: '', keyValid: false };
      if (legacy && config.REQUIRE_BOUND_CIPHERTEXT) return { decryptedData: '', keyValid: false };

      dek = open(
        this.kek,
        record.encryptedDek,
        record.dekIv,
        record.dekAuthTag,
        legacy ? null : additionalData(context, 'dek'),
      );
      const plaintext = open(
        dek,
        record.encryptedData,
        record.iv,
        record.authTag,
        legacy ? null : additionalData(context, 'data'),
      );
      return { decryptedData: plaintext.toString('utf8'), keyValid: true };
    } catch {
      return { decryptedData: '', keyValid: false };
    } finally {
      if (dek) dek.fill(0);
    }
  }

  /** Validate that encryption subsystem is properly configured. */
  validateConfig(): boolean {
    return this.kek.length === KEY_LENGTH;
  }
}

// Singleton
export const encryptionService = new EncryptionService();

// ─── Contexts ────────────────────────────────────────────────────────────────

export const encryptionContext = {
  /** Shared by a credential and its version snapshots, which store copies of the same ciphertext. */
  secret: (tenantId: string, secretId: string): EncryptionContext => ({ purpose: 'secret', tenantId, recordId: secretId }),
  systemSetting: (key: string): EncryptionContext => ({
    purpose: 'system-setting',
    tenantId: PLATFORM_SCOPE,
    recordId: key,
  }),
  totp: (userId: string): EncryptionContext => ({ purpose: 'totp', tenantId: PLATFORM_SCOPE, recordId: userId }),
  webhookSigning: (tenantId: string, webhookId: string): EncryptionContext => ({
    purpose: 'webhook-signing',
    tenantId,
    recordId: webhookId,
  }),
};
