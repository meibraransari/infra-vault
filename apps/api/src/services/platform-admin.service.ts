/**
 * Actions for whoever operates the server. They are reachable only from the command line on the
 * server (see src/cli/admin.ts), never over HTTP.
 */

import { randomBytes } from 'crypto';
import prisma from '../lib/prisma';
import { safeLogAuditEvent } from './audit.service';
import { sessionManagerService } from './session-manager.service';
import { hashSetupToken } from './user-auth';

const SETUP_TOKEN_MINUTES = 30;
const ACTOR = 'server-cli';

async function audit(action: string, userId: string, metadata: Record<string, unknown>): Promise<void> {
  await safeLogAuditEvent({
    tenantId: null,
    actorId: ACTOR,
    actorType: 'SYSTEM',
    action,
    resourceType: 'USER',
    resourceId: userId,
    metadata,
  });
}

async function findUser(email: string) {
  const user = await prisma.user.findUnique({
    where: { email: email.toLowerCase().trim() },
    select: { id: true, email: true, isPlatformAdmin: true, totpEnabled: true },
  });
  if (!user) throw new Error('There is no account with this email address.');
  return user;
}

/** Create the one-time proof for registering the first administrator. An earlier token stops working. */
export async function createSetupToken(): Promise<{ token: string; expiresAt: Date }> {
  if ((await prisma.user.count()) > 0) {
    throw new Error('Setup is already complete: this installation has accounts.');
  }
  const token = randomBytes(24).toString('base64url');
  const data = {
    setupTokenHash: hashSetupToken(token),
    setupTokenExpires: new Date(Date.now() + SETUP_TOKEN_MINUTES * 60_000),
  };
  const updated = await prisma.platformSetup.updateMany({ where: { id: 1, completedAt: null }, data });
  if (updated.count !== 1) throw new Error('Setup is already complete.');
  return { token, expiresAt: data.setupTokenExpires };
}

export async function listPlatformAdmins(): Promise<string[]> {
  const admins = await prisma.user.findMany({
    where: { isPlatformAdmin: true },
    select: { email: true },
    orderBy: { email: 'asc' },
  });
  return admins.map(a => a.email);
}

export async function grantPlatformAdmin(email: string): Promise<void> {
  const user = await findUser(email);
  if (user.isPlatformAdmin) return;
  await prisma.user.update({ where: { id: user.id }, data: { isPlatformAdmin: true } });
  await audit('PLATFORM_ADMIN_GRANTED', user.id, { email: user.email });
}

export async function revokePlatformAdmin(email: string): Promise<void> {
  const user = await findUser(email);
  if (!user.isPlatformAdmin) return;
  await prisma.$transaction(
    async tx => {
      if ((await tx.user.count({ where: { isPlatformAdmin: true } })) <= 1) {
        throw new Error('This is the last platform administrator. Grant the role to somebody else first.');
      }
      await tx.user.update({ where: { id: user.id }, data: { isPlatformAdmin: false } });
    },
    { isolationLevel: 'Serializable' },
  );
  await audit('PLATFORM_ADMIN_REVOKED', user.id, { email: user.email });
}

/** The way back in when the identity provider or the directory does not work. Needs a restart of the API. */
export async function allowPasswordLogin(): Promise<void> {
  const key = 'ALLOW_PASSWORD_LOGIN';
  const updated = await prisma.systemSetting.updateMany({ where: { key }, data: { value: 'true', updatedBy: null } });
  if (updated.count === 0) throw new Error('The settings do not exist yet. Start the API once.');
  await safeLogAuditEvent({
    tenantId: null,
    actorId: ACTOR,
    actorType: 'SYSTEM',
    action: 'SYSTEM_SETTINGS_UPDATE',
    resourceType: 'SYSTEM_SETTING',
    resourceId: 'global',
    metadata: { updatedKeys: [key], changes: { [key]: { to: 'true' } } },
  });
}

/** For somebody whom a directory has deactivated and cannot bring back, for example because SCIM was switched off. */
export async function activateUser(email: string): Promise<void> {
  const user = await findUser(email);
  await prisma.$transaction([
    prisma.user.update({ where: { id: user.id }, data: { scimActive: true } }),
    prisma.userTenant.updateMany({ where: { userId: user.id }, data: { suspendedAt: null } }),
  ]);
  await audit('USER_REACTIVATED', user.id, { email: user.email });
}

/**
 * For somebody who has a new identity at the provider. The account is connected again at the next
 * sign-in with the same address. Sessions end, because they belong to the old identity.
 */
export async function unlinkIdentity(email: string): Promise<void> {
  const user = await findUser(email);
  const { externalProvider, externalSubject } = await prisma.user.findUniqueOrThrow({
    where: { id: user.id },
    select: { externalProvider: true, externalSubject: true },
  });
  if (!externalSubject) throw new Error('This account is not connected with an identity provider or directory.');
  await prisma.user.update({
    where: { id: user.id },
    data: {
      externalProvider: null,
      externalSubject: null,
      authProviderId: null,
      externalGroups: [],
      tokenEpoch: { increment: 1 },
      tokensValidAfter: new Date(),
    },
  });
  await sessionManagerService.revokeAllActiveForUser(user.id, ACTOR, 'Identity disconnected on the server');
  await audit('IDENTITY_UNLINKED', user.id, { email: user.email, provider: externalProvider, subject: externalSubject });
}

/** For somebody who lost both the authenticator and the recovery codes. The password stays as it is. */
export async function resetAuthenticator(email: string): Promise<void> {
  const user = await findUser(email);
  await prisma.user.update({
    where: { id: user.id },
    data: {
      totpEnabled: false,
      totpSecretEncrypted: null,
      totpPendingSecretEncrypted: null,
      totpPendingExpiresAt: null,
      totpEnrollJti: null,
      totpLastUsedStep: null,
      tokenEpoch: { increment: 1 },
      tokensValidAfter: new Date(),
    },
  });
  await sessionManagerService.revokeAllActiveForUser(user.id, ACTOR, 'Authenticator reset on the server');
  await audit('TOTP_RESET', user.id, { email: user.email, wasEnabled: user.totpEnabled });
}
