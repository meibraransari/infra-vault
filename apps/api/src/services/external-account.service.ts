/**
 * Connects people who were identified by an identity provider or a directory with an account here.
 *
 * The provider's own id for the person decides, never the email address: addresses are given to
 * somebody else, and accounts here can be created by others for any address. Only an administrator's
 * setting lets a verified address connect to an existing account, and then whoever used the account
 * until now loses every way back into it.
 */

import { Prisma } from '@prisma/client';
import { z } from 'zod';
import prisma from '../lib/prisma';
import { hasLocalPassword, NO_LOCAL_PASSWORD } from '../utils/account-password';
import { ExternalAuthError } from '../utils/safe-http';
import { safeLogAuditEvent } from './audit.service';
import { sessionManagerService } from './session-manager.service';
import { systemSettingsService } from './system-settings.service';
import { authService, isDeactivated } from './user-auth';

export type SignInProvider = 'OIDC' | 'LDAP';

export interface OutsideIdentity {
  provider: SignInProvider;
  /** Issuer URL, or address of the directory. */
  source: string;
  /** The provider's id for the person, which never changes. */
  subject: string;
  /** Ids under which earlier versions stored the same person. */
  legacySubjects?: string[];
  email: string;
  /** Whether the provider vouches for the address. */
  emailVerified: boolean;
  displayName: string | null;
  groups: string[];
}

/** Why a sign-in was refused. The login page has a text for each of them. */
export type SignInRefusal =
  | 'account_exists'
  | 'account_deactivated'
  | 'link_needs_authenticator'
  | 'no_account'
  | 'unverified_email'
  | 'not_allowed'
  | 'state_invalid'
  | 'provider_error';

export interface ConnectedAccount {
  userId: string;
  isNew: boolean;
  /** Connects the account for the first time. To be called when the person has proven everything else. */
  link?: () => Promise<void>;
}

const emailSchema = z.string().trim().toLowerCase().max(254).email();

/** The address in the form accounts are stored with, or null when it is none. */
export function normalizeEmail(raw: unknown): string | null {
  const parsed = emailSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

const PROVIDER_NAME: Record<SignInProvider, string> = { OIDC: 'single sign-on', LDAP: 'the company directory' };

const CANDIDATE_FIELDS = {
  id: true,
  email: true,
  password: true,
  displayName: true,
  isPlatformAdmin: true,
  totpEnabled: true,
  scimActive: true,
  externalProvider: true,
  authProviderId: true,
  externalSubject: true,
  memberships: { select: { tenantId: true, suspendedAt: true }, orderBy: { createdAt: 'asc' } },
} satisfies Prisma.UserSelect;

type Candidate = Prisma.UserGetPayload<{ select: typeof CANDIDATE_FIELDS }>;

const lastSeen = (identity: OutsideIdentity) => ({
  externalProvider: identity.provider,
  authProviderId: identity.source,
  externalSubject: identity.subject,
  externalGroups: identity.groups,
  lastSyncedAt: new Date(),
});

/** Whether the account belongs to somebody else in a provider that is still in use. */
function belongsToAnotherIdentity(account: Candidate, identity: OutsideIdentity): boolean {
  if (!account.externalSubject || !account.externalProvider) return false;
  if (account.externalProvider === identity.provider) {
    // Another person of the same provider now has this address. A provider that was replaced does not count.
    return identity.provider === 'LDAP' || account.authProviderId === identity.source;
  }
  return systemSettingsService.getBoolean(account.externalProvider === 'OIDC' ? 'OIDC_ENABLED' : 'LDAP_ENABLED');
}

class ExternalAccountService {
  /** Finds or creates the account of somebody a provider has identified. */
  async connect(
    identity: OutsideIdentity,
    policy: { autoProvision: boolean; mergeExisting: boolean },
    client: { ipAddress?: string | null },
  ): Promise<ConnectedAccount> {
    const linked = await this.findLinked(identity);
    if (linked) return { userId: linked.id, isNew: false };

    const account = await prisma.user.findUnique({ where: { email: identity.email }, select: CANDIDATE_FIELDS });
    if (!account) {
      if (!policy.autoProvision) {
        return this.refuse(identity, null, client, 'no_account', 'There is no account for you yet. Ask an administrator to create one.');
      }
      return { userId: await this.create(identity, client), isNew: true };
    }

    if (isDeactivated(account)) {
      return this.refuse(identity, account, client, 'account_deactivated', 'Your account has been deactivated. Contact your administrator.');
    }
    // Nobody can know the password of an account that a directory created through SCIM
    const isUnclaimed = !hasLocalPassword(account.password) && !account.externalSubject;
    if (
      !identity.emailVerified ||
      belongsToAnotherIdentity(account, identity) ||
      !(isUnclaimed || policy.mergeExisting)
    ) {
      return this.refuse(
        identity,
        account,
        client,
        'account_exists',
        `There already is an account with your email address that is not connected with ${PROVIDER_NAME[identity.provider]}. Ask an administrator to connect it.`,
      );
    }
    if (account.isPlatformAdmin && !account.totpEnabled) {
      return this.refuse(
        identity,
        account,
        client,
        'link_needs_authenticator',
        'Your account administers this installation. Set up an authenticator app for it before you connect it.',
      );
    }
    return { userId: account.id, isNew: false, link: () => this.link(account, identity, client) };
  }

  private async findLinked(identity: OutsideIdentity): Promise<{ id: string } | null> {
    const { provider, source, subject, legacySubjects = [] } = identity;
    const accounts = await prisma.user.findMany({
      where: {
        externalProvider: provider,
        externalSubject: { in: [subject, ...legacySubjects] },
        // The ids of a directory are unique everywhere. Those of an identity provider only there.
        ...(provider === 'OIDC' ? { authProviderId: source } : {}),
      },
      select: { id: true, email: true, externalSubject: true },
    });
    const found =
      accounts.find(account => account.externalSubject === subject) ??
      // An old id such as the DN can have been given to somebody else in the meantime
      accounts.find(account => account.email === identity.email);
    if (!found) return null;
    await prisma.user.update({ where: { id: found.id }, data: lastSeen(identity) });
    return found;
  }

  private async create(identity: OutsideIdentity, client: { ipAddress?: string | null }): Promise<string> {
    const { id } = await prisma.user
      .create({
        data: {
          email: identity.email,
          password: NO_LOCAL_PASSWORD,
          displayName: identity.displayName || identity.email.split('@')[0],
          ...lastSeen(identity),
        },
        select: { id: true },
      })
      .catch(err => {
        if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') {
          // The same person signed in twice at the same moment
          throw new ExternalAuthError('Your account was just created. Please sign in again.', 409);
        }
        throw err;
      });
    await safeLogAuditEvent({
      tenantId: null,
      actorId: id,
      actorType: 'USER',
      action: `${identity.provider}_USER_PROVISIONED`,
      resourceType: 'USER',
      resourceId: id,
      ipAddress: client.ipAddress,
      metadata: { email: identity.email, emailVerified: identity.emailVerified, source: identity.source, subject: identity.subject },
    });
    return id;
  }

  /**
   * From now on the account belongs to the person the provider has identified. Somebody else may have
   * created it for this address, so passwords, recovery codes and sessions from before are void. The
   * authenticator stays: it was just asked for. Platform administrators keep their password, because
   * they need a way in when the provider does not work.
   */
  private async link(account: Candidate, identity: OutsideIdentity, client: { ipAddress?: string | null }): Promise<void> {
    const keepsPassword = account.isPlatformAdmin && hasLocalPassword(account.password);
    await prisma.user.update({
      where: { id: account.id },
      data: {
        ...lastSeen(identity),
        ...(identity.displayName && !account.displayName ? { displayName: identity.displayName } : {}),
        ...(keepsPassword ? {} : { password: NO_LOCAL_PASSWORD, mustChangePassword: false, recoveryCodes: [] }),
        totpPendingSecretEncrypted: null,
        totpPendingExpiresAt: null,
        totpEnrollJti: null,
        tokenEpoch: { increment: 1 },
        tokensValidAfter: new Date(),
      },
    });
    const endedSessions = await sessionManagerService.revokeAllActiveForUser(
      account.id,
      account.id,
      `Account connected with ${PROVIDER_NAME[identity.provider]}`,
    );
    const tenantId = account.memberships[0]?.tenantId ?? null;
    await safeLogAuditEvent({
      tenantId,
      actorId: account.id,
      actorType: 'USER',
      action: `${identity.provider}_ACCOUNT_LINKED`,
      resourceType: 'USER',
      resourceId: account.id,
      ipAddress: client.ipAddress,
      metadata: {
        email: account.email,
        source: identity.source,
        subject: identity.subject,
        previousProvider: account.externalSubject ? account.externalProvider : null,
        passwordRemoved: hasLocalPassword(account.password) && !keepsPassword,
        endedSessions,
      },
    });
    await authService.notifyUser(account, tenantId, {
      kind: 'ACCOUNT_LINKED',
      subject: `Your account was connected with ${PROVIDER_NAME[identity.provider]}`,
      text:
        `Your account was connected with ${PROVIDER_NAME[identity.provider]} and all sessions were signed out.` +
        `${keepsPassword ? '' : ' Your previous password and recovery codes no longer work.'} If this was not you, contact your administrator right away.`,
    });
  }

  private async refuse(
    identity: OutsideIdentity,
    account: Candidate | null,
    client: { ipAddress?: string | null },
    refusal: SignInRefusal,
    message: string,
  ): Promise<never> {
    await safeLogAuditEvent({
      tenantId: account?.memberships[0]?.tenantId ?? null,
      actorId: account?.id ?? 'unknown',
      actorType: 'USER',
      action: refusal === 'account_exists' ? `${identity.provider}_PREHIJACK_BLOCKED` : `${identity.provider}_LOGIN_FAILED`,
      resourceType: 'AUTH',
      resourceId: identity.email,
      ipAddress: client.ipAddress,
      metadata: { reason: refusal, source: identity.source, subject: identity.subject, emailVerified: identity.emailVerified },
    });
    throw new ExternalAuthError(message, 403, refusal);
  }
}

export const externalAccountService = new ExternalAccountService();
