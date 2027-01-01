/**
 * Ending somebody's membership, by hand or through a directory. Both ways do the same: access,
 * sessions and shares stop, and the recycle bin keeps what is needed to bring the person back.
 */

import { Prisma } from '@prisma/client';
import prisma from '../lib/prisma';
import { sessionManagerService } from './session-manager.service';
import { shareService } from './share.service';

/** Changes to who owns an organization run one after the other, so two of them cannot remove the last owner. */
export async function withOwnerLock<T>(
  tenantId: string,
  change: (tx: Prisma.TransactionClient) => Promise<T>,
): Promise<T> {
  return prisma.$transaction(async tx => {
    await tx.$queryRaw`SELECT id FROM "Tenant" WHERE id = ${tenantId} FOR UPDATE`;
    return change(tx);
  });
}

/** Whether nobody else could still administer the organization: a deactivated owner cannot sign in. */
export async function isLastOwner(tx: Prisma.TransactionClient, tenantId: string, userId: string): Promise<boolean> {
  const owners = await tx.userTenant.findMany({
    where: { tenantId, role: 'OWNER', customRoleId: null, suspendedAt: null },
    select: { userId: true },
    take: 2,
  });
  return owners.length === 1 && owners[0].userId === userId;
}

/** Returns null when the person is the last owner, who has to stay. */
export async function removeMember(params: {
  tenantId: string;
  userId: string;
  removedBy: { id: string; email: string | null };
  reason: string;
  keepShares?: boolean;
}): Promise<{ email: string; role: string; revokedShares: number } | null> {
  const { tenantId, userId, removedBy } = params;
  const removed = await withOwnerLock(tenantId, async tx => {
    if (await isLastOwner(tx, tenantId, userId)) return null;
    const projects = await tx.projectMember.findMany({
      where: { userId, project: { tenantId } },
      include: { project: { select: { name: true, isDeleted: true } } },
    });
    await tx.projectMember.deleteMany({ where: { userId, project: { tenantId } } });
    const membership = await tx.userTenant.delete({
      where: { userId_tenantId: { userId, tenantId } },
      include: {
        user: { select: { email: true, displayName: true } },
        customRole: { select: { name: true } },
      },
    });
    return { membership, projects };
  });
  if (!removed) return null;

  // Membership is checked on every request, so access to this organization has ended already. Sessions
  // in other organizations are none of its business and stay as they are.
  await sessionManagerService.revokeAllActiveForUser(userId, removedBy.id, params.reason, { tenantId });
  const { totalRevoked } = params.keepShares
    ? { totalRevoked: 0 }
    : await shareService.revokeAllSharesForUserInTenant(tenantId, userId, removedBy.id, params.reason);

  const { membership } = removed;
  const { email, displayName } = membership.user;
  const customRoleName = membership.customRole?.name ?? null;
  const projectMemberships = removed.projects
    // Temporary access is not brought back by restoring the member
    .filter(({ project, jitExpiresAt }) => !project.isDeleted && !jitExpiresAt)
    .map(({ projectId, project, role, allowedEnvironments, source }) => ({
      projectId,
      projectName: project.name,
      role,
      allowedEnvironments,
      source,
    }));

  await prisma.recycleBinEntry.create({
    data: {
      tenantId,
      projectId: null,
      entityType: 'ORG_MEMBER',
      entityId: userId,
      title: displayName ? `${displayName} (${email})` : email,
      subtitle: `Role: ${customRoleName || membership.role} · ${projectMemberships.length} project(s) · ${totalRevoked} share(s) revoked`,
      deletedById: removedBy.id,
      deletedByEmail: removedBy.email,
      snapshot: {
        userId,
        email,
        displayName,
        role: membership.role,
        customRoleId: membership.customRoleId,
        customRoleName,
        grantedPermissions: membership.grantedPermissions,
        revokedPermissions: membership.revokedPermissions,
        roleSource: membership.roleSource,
        projectMemberships,
        revokedSharesCount: totalRevoked,
      },
      metadata: {
        email,
        role: membership.role,
        customRoleName,
        projectsCount: projectMemberships.length,
        revokedSharesCount: totalRevoked,
      },
    },
  });
  return { email, role: membership.role, revokedShares: totalRevoked };
}
