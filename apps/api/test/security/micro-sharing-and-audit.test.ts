import { beforeEach, describe, expect, it, vi } from 'vitest';
import bcrypt from 'bcryptjs';
import prisma from '../../src/lib/prisma';
import * as auditService from '../../src/services/audit.service';
import { encryptionService } from '../../src/services/encryption';
import { systemSettingsService } from '../../src/services/system-settings.service';
import {
  assertInternalShareExpiryWithinLimit,
  buildFolderScopeWhere,
  hasValidScopeShareBounds,
  shareService,
} from '../../src/services/share.service';

describe('Security: 6-Tier Micro-Sharing Boundaries & Audit Logging', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('prevents empty/slash-only folder paths from escalating to full-environment scope', () => {
    expect(buildFolderScopeWhere('')).toBeNull();
    expect(buildFolderScopeWhere('/')).toBeNull();
    expect(buildFolderScopeWhere('///')).toBeNull();

    expect(buildFolderScopeWhere('/prod//server-9/db/')).toEqual({
      OR: [
        { folderPath: 'prod/server-9/db' },
        { folderPath: { startsWith: 'prod/server-9/db/' } },
      ],
    });
  });

  it('rejects folder share creation when normalized folderPath is empty', async () => {
    vi.spyOn(prisma.user, 'findUnique').mockResolvedValueOnce({
      id: 'user-target',
      email: 'target@company.com',
    } as any);
    vi.spyOn(prisma.project, 'findFirst').mockResolvedValueOnce({
      id: 'proj-1',
      name: 'Project A',
    } as any);

    await expect(
      shareService.createOrUpdateFolderShare({
        tenantId: 'tenant-1',
        projectId: 'proj-1',
        environment: 'production',
        folderPath: '///',
        sharedByUserId: 'user-owner',
        targetEmail: 'target@company.com',
        permission: 'READ',
        expiresAt: new Date(Date.now() + 3600_000),
      }),
    ).rejects.toThrow('Folder path cannot be empty (use ENVIRONMENT scope share instead)');
  });

  it('enforces scope bounds integrity for TENANT, PROJECT, and ENVIRONMENT tiers', () => {
    expect(hasValidScopeShareBounds({ scopeLevel: 'TENANT', projectId: null, environment: null })).toBe(true);
    expect(hasValidScopeShareBounds({ scopeLevel: 'PROJECT', projectId: 'proj-1', environment: null })).toBe(true);
    expect(hasValidScopeShareBounds({ scopeLevel: 'PROJECT', projectId: null, environment: null })).toBe(false);
    expect(
      hasValidScopeShareBounds({ scopeLevel: 'ENVIRONMENT', projectId: 'proj-1', environment: 'production' }),
    ).toBe(true);
    expect(hasValidScopeShareBounds({ scopeLevel: 'ENVIRONMENT', projectId: 'proj-1', environment: '' })).toBe(false);
    expect(hasValidScopeShareBounds({ scopeLevel: 'ENVIRONMENT', projectId: null, environment: 'production' })).toBe(
      false,
    );
  });

  it('validates share expiry against future time and MAX_INTERNAL_SHARE_DAYS', () => {
    vi.spyOn(systemSettingsService, 'getNumber').mockReturnValue(30);

    expect(() => assertInternalShareExpiryWithinLimit(new Date('invalid'))).toThrow('Invalid expiration date');
    expect(() => assertInternalShareExpiryWithinLimit(new Date(Date.now() - 10_000))).toThrow(
      'Share expiry must be in the future',
    );
    expect(() => assertInternalShareExpiryWithinLimit(new Date(Date.now() + 45 * 86400_000))).toThrow(
      'Share expiry exceeds MAX_INTERNAL_SHARE_DAYS (30 days configured in System Settings).',
    );
    expect(() => assertInternalShareExpiryWithinLimit(new Date(Date.now() + 7 * 86400_000))).not.toThrow();
  });

  it('updates full ciphertext fields in SecretVersion.upsert for folder WRITE shares and logs FOLDER_SHARE_WRITE', async () => {
    const future = new Date(Date.now() + 3600_000);
    vi.spyOn(prisma.folderShare, 'findFirst').mockResolvedValueOnce({
      id: 'fs-1',
      tenantId: 'tenant-1',
      projectId: 'proj-1',
      environment: 'production',
      folderPath: 'server-9/db',
      permission: 'WRITE',
      revokedAt: null,
      expiresAt: future,
    } as any);
    vi.spyOn(prisma.secret, 'findFirst').mockResolvedValueOnce({
      id: 'sec-1',
      name: 'DB_PASSWORD',
      version: 2,
      credentialType: 'RAW',
      folderPath: 'server-9/db',
      environment: 'production',
    } as any);
    vi.spyOn(encryptionService, 'encrypt').mockReturnValue({
      encryptedData: 'new-cipher-data',
      encryptedDek: 'new-dek',
      algorithm: 'aes-256-gcm',
      iv: 'new-iv',
      authTag: 'new-tag',
      dekIv: 'new-dek-iv',
      dekAuthTag: 'new-dek-tag',
    } as any);

    const upsertSpy = vi.fn().mockResolvedValueOnce({});
    const txMock = {
      secretVersion: {
        updateMany: vi.fn().mockResolvedValueOnce({ count: 1 }),
        findFirst: vi.fn().mockResolvedValueOnce({ version: 2 }),
        upsert: upsertSpy,
      },
      secret: {
        update: vi.fn().mockResolvedValueOnce({
          id: 'sec-1',
          name: 'DB_PASSWORD',
          credentialType: 'RAW',
          version: 3,
          updatedAt: new Date(),
        }),
      },
    };
    vi.spyOn(prisma, '$transaction').mockImplementationOnce(async (cb: any) => cb(txMock));
    vi.spyOn(prisma.folderShare, 'update').mockResolvedValueOnce({} as any);
    const auditSpy = vi.spyOn(auditService, 'safeLogAuditEvent').mockResolvedValueOnce(undefined as any);

    const result = await shareService.updateFolderShareSecretValue('user-2', 'fs-1', 'sec-1', {
      value: 'rotated-secret-value',
    });

    expect(result.version).toBe(3);
    expect(upsertSpy).toHaveBeenCalledTimes(1);
    const upsertArg = upsertSpy.mock.calls[0]?.[0];
    expect(upsertArg.update).toMatchObject({
      isActive: true,
      encryptedData: 'new-cipher-data',
      encryptedDek: 'new-dek',
      iv: 'new-iv',
      authTag: 'new-tag',
      dekIv: 'new-dek-iv',
      dekAuthTag: 'new-dek-tag',
      changeNote: 'Updated via folder micro-share',
    });
    expect(auditSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        tenantId: 'tenant-1',
        projectId: 'proj-1',
        actorId: 'user-2',
        action: 'FOLDER_SHARE_WRITE',
        resourceType: 'FOLDER_SHARE',
        resourceId: 'fs-1',
      }),
    );
  });

  it('logs EXTERNAL_LINK_PIN_FAILED in AuditLog when an invalid external share PIN is submitted', async () => {
    const pinHash = await bcrypt.hash('4821', 4);
    vi.spyOn(prisma.externalShareLink, 'findUnique').mockResolvedValueOnce({
      id: 'ext-1',
      tenantId: 'tenant-1',
      projectId: 'proj-1',
      pinHash,
      revokedAt: null,
      expiresAt: new Date(Date.now() + 3600_000),
      viewCount: 0,
      maxViews: 1,
      secret: {
        name: 'API_KEY',
        isDeleted: false,
      },
    } as any);
    vi.spyOn(systemSettingsService, 'getBoolean').mockReturnValue(true);
    const attempts = vi
      .spyOn(prisma.externalShareLink, 'updateMany')
      .mockResolvedValueOnce({ count: 1 }) // the attempt is counted
      .mockResolvedValueOnce({ count: 0 }); // the limit is not reached yet
    const auditSpy = vi.spyOn(auditService, 'safeLogAuditEvent').mockResolvedValueOnce(undefined as any);

    await expect(shareService.revealExternalShareLink('ext_token_sample', '9999')).rejects.toThrow(
      'Invalid PIN code',
    );
    expect(attempts).toHaveBeenCalledTimes(2);

    expect(auditSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        tenantId: 'tenant-1',
        projectId: 'proj-1',
        actorId: 'external-link',
        actorType: 'EXTERNAL_LINK',
        action: 'EXTERNAL_LINK_PIN_FAILED',
        resourceType: 'EXTERNAL_SHARE_LINK',
        resourceId: 'ext-1',
      }),
    );
  });

  it('mirrors cross-org SHARE_ACCESS into both source tenant and actor active tenant', async () => {
    vi.spyOn(prisma.credentialShare, 'findFirst').mockResolvedValueOnce({
      id: 'share-x',
      tenantId: 'org-source',
      projectId: 'proj-source',
      permission: 'READ',
      revokedAt: null,
      expiresAt: new Date(Date.now() + 3600_000),
      tenant: { id: 'org-source', name: 'Source Org' },
      project: { id: 'proj-source', name: 'Source Project' },
      secret: {
        id: 'sec-x',
        name: 'SHARED_API_TOKEN',
        credentialType: 'RAW',
        folderPath: '',
        environment: 'production',
        isDeleted: false,
        encryptedData: 'cipher',
        encryptedDek: 'dek',
        iv: 'iv',
        authTag: 'tag',
        dekIv: 'dekIv',
        dekAuthTag: 'dekTag',
      },
    } as any);
    vi.spyOn(encryptionService, 'decrypt').mockReturnValueOnce({
      decryptedData: 'super-secret-value',
      keyValid: true,
    } as any);
    vi.spyOn(prisma.credentialShare, 'update').mockResolvedValueOnce({} as any);
    const auditSpy = vi.spyOn(auditService, 'safeLogAuditEvent').mockResolvedValue(undefined as any);

    const res = await shareService.accessReceivedShareValue('user-2', 'share-x', 'org-actor');
    expect(res.value).toBe('super-secret-value');
    expect(auditSpy).toHaveBeenCalledTimes(2);
    expect(auditSpy).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({
        tenantId: 'org-source',
        projectId: 'proj-source',
        actorId: 'user-2',
        action: 'SHARE_ACCESS',
        resourceId: 'share-x',
      }),
    );
    expect(auditSpy).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({
        tenantId: 'org-actor',
        actorId: 'user-2',
        action: 'SHARE_ACCESS',
        resourceId: 'share-x',
        metadata: expect.objectContaining({
          crossOrgMirrored: true,
          sourceTenantId: 'org-source',
          sourceOrganization: 'Source Org',
        }),
      }),
    );
  });
});
