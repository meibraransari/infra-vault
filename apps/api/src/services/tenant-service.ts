/**
 * Tenant Service — Multi-Organization Lifecycle & Membership Queries
 */

import prisma from '../lib/prisma';

export class TenantService {
  /**
   * Create a new Tenant (Organization).
   */
  async createTenant(data: { name: string; slug: string }) {
    return prisma.tenant.create({
      data: {
        name: data.name,
        slug: data.slug,
        settings: { defaultRegion: 'us-east-1' },
      },
    });
  }

  /**
   * Row-Level Security query — secrets for a specific organization (metadata only).
   */
  async getSecretsForTenant(tenantId: string) {
    return prisma.secret.findMany({
      where: { tenantId, isDeleted: false },
      select: {
        id: true,
        name: true,
        version: true,
        environment: true,
        createdAt: true,
        updatedAt: true,
      },
      orderBy: { createdAt: 'desc' },
    });
  }

  /**
   * Check if a user belongs to an organization (via UserTenant junction) and was not deactivated in it.
   */
  async canUserAccessTenant(userId: string, tenantId: string): Promise<boolean> {
    const membership = await prisma.userTenant.findUnique({
      where: { userId_tenantId: { userId, tenantId } },
    });
    return membership !== null && membership.suspendedAt === null;
  }

  /**
   * Get all organizations a user belongs to.
   */
  async getUserTenants(userId: string) {
    return prisma.userTenant.findMany({
      where: { userId, suspendedAt: null },
      include: {
        tenant: {
          select: {
            id: true,
            name: true,
            slug: true,
          },
        },
      },
      orderBy: { createdAt: 'asc' },
    });
  }

  /**
   * Add a user to an organization with a specific role.
   */
  async addUserToTenant(userId: string, tenantId: string, role: string = 'USER') {
    return prisma.userTenant.create({
      data: {
        userId,
        tenantId,
        role: role as any,
      },
    });
  }
}

export const tenantService = new TenantService();
