import { beforeEach, describe, expect, it, vi } from 'vitest';
import prisma from '../../src/lib/prisma';
import * as auditService from '../../src/services/audit.service';
import { shareService } from '../../src/services/share.service';

describe('Security: Searchable Share Recipients Directory', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('lists recipients excluding actor, sorts active org members first, and writes audit log', async () => {
    const findManySpy = vi.spyOn(prisma.user, 'findMany').mockResolvedValueOnce([
      {
        id: 'u-ext',
        email: 'alpha-ext@vendor.io',
        displayName: 'External Consultant',
        jobTitle: 'Contractor',
        department: 'Security',
        avatarIcon: '🌐',
        memberships: [],
      } as any,
      {
        id: 'u-org',
        email: 'zulu-member@company.com',
        displayName: 'Zulu Member',
        jobTitle: 'SRE',
        department: 'Platform',
        avatarIcon: '🛡️',
        memberships: [{ role: 'USER', customRole: null }],
      } as any,
    ]);

    const auditSpy = vi.spyOn(auditService, 'safeLogAuditEvent').mockResolvedValueOnce(undefined as any);

    const results = await shareService.listShareRecipients({
      tenantId: 'tenant-1',
      actorId: 'actor-owner',
      query: 'sre',
      limit: 100,
    });

    expect(findManySpy).toHaveBeenCalledTimes(1);
    const callArg = findManySpy.mock.calls[0]?.[0] as any;
    expect(callArg.where.id).toEqual({ not: 'actor-owner' });
    expect(callArg.where.OR).toHaveLength(4);
    expect(callArg.take).toBe(100);

    // Org member should sort ahead of cross-org user even if email sorts later alphabetically
    expect(results).toHaveLength(2);
    expect(results[0]).toMatchObject({
      email: 'zulu-member@company.com',
      inOrganization: true,
      orgRole: 'USER',
    });
    expect(results[1]).toMatchObject({
      email: 'alpha-ext@vendor.io',
      inOrganization: false,
      orgRole: null,
    });

    expect(auditSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        tenantId: 'tenant-1',
        actorId: 'actor-owner',
        action: 'SHARE_RECIPIENTS_QUERY',
        resourceType: 'USER_DIRECTORY',
        metadata: { query: 'sre', resultCount: 2 },
      }),
    );
  });
});
