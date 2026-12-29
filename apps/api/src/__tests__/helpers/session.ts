import type { PrismaClient } from '@prisma/client';
import { randomUUID } from 'crypto';
import { signToken } from '../../utils/tokens';

/** Open a real session for a user, as signing in would, and return its access token. */
export async function signInAs(prisma: PrismaClient, userId: string, tenantId: string): Promise<string> {
  const user = await prisma.user.findUniqueOrThrow({ where: { id: userId }, select: { tokenEpoch: true } });
  const now = new Date();
  const session = await prisma.userSession.create({
    data: {
      userId,
      tenantId,
      jti: randomUUID(),
      refreshJti: randomUUID(),
      authMethod: 'PASSWORD',
      epoch: user.tokenEpoch,
      refreshedAt: now,
      reauthenticatedAt: now,
      lastActiveAt: now,
      expiresAt: new Date(now.getTime() + 3600_000),
    },
  });
  return signToken('access', { sub: userId, sid: session.id, tenantId, epoch: user.tokenEpoch }, 3600).token;
}
