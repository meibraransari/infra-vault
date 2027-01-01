/**
 * Sign-in with the company directory. The directory checks the password; this file decides which
 * account it opens, counts wrong attempts and brings the roles up to date.
 */

import prisma from '../lib/prisma';
import { ExternalAuthError } from '../utils/safe-http';
import { safeLogAuditEvent } from './audit.service';
import { externalAccountService, normalizeEmail, OutsideIdentity } from './external-account.service';
import { ldapDirectory, readLdapSettings } from './ldap-directory';
import { roleMappingService } from './role-mapping.service';
import type { ClientInfo } from './session-manager.service';
import { authService } from './user-auth';

export { escapeLdapFilterValue } from '../utils/ldap-protocol';

const MAX_NAME_LENGTH = 256;
const MAX_PASSWORD_LENGTH = 1024;

const wrongCredentials = () => new ExternalAuthError('Invalid directory username or password', 401);

export class LdapService {
  async testConnection(testUsername?: string) {
    const { bindDn, baseDn, sampleUser } = await ldapDirectory.test(testUsername?.trim() || undefined);
    return {
      ok: true,
      bindDn,
      baseDn,
      sampleUser: sampleUser && {
        dn: sampleUser.dn,
        email: sampleUser.email ?? undefined,
        displayName: sampleUser.displayName ?? undefined,
        groups: sampleUser.groups,
      },
    };
  }

  async authenticateAndSignIn(nameRaw: string, password: string, client: ClientInfo, totpCode?: string) {
    const settings = readLdapSettings();
    if (!settings.enabled) throw new ExternalAuthError('LDAP authentication is disabled in System Settings', 403);

    const name = nameRaw.trim();
    // Servers accept a name without a password as an anonymous bind, so it never gets that far
    if (!name || !password || name.length > MAX_NAME_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
      throw wrongCredentials();
    }

    // Counted apart from local passwords: the two can belong to different people
    const attempts = `ldap:${name.toLowerCase()}`;
    const lockedFor = await authService.getLockoutRemainingSeconds(attempts);
    if (lockedFor > 0) {
      throw new ExternalAuthError(
        `Too many failed attempts. Try again in ${Math.ceil(lockedFor / 60)} minute(s).`,
        429,
        'LOGIN_LOCKED',
      );
    }
    const refuse = async (reason: string, extra: { lockedNow?: boolean; lockMinutes?: number } = {}) => {
      // Like a wrong password: an attempt on a known account is a matter for its organization
      const account = await prisma.user.findUnique({
        where: { email: name.toLowerCase() },
        select: { id: true, memberships: { select: { tenantId: true }, orderBy: { createdAt: 'asc' }, take: 1 } },
      });
      await safeLogAuditEvent({
        tenantId: account?.memberships[0]?.tenantId ?? null,
        actorId: account?.id ?? 'unknown',
        actorType: 'USER',
        action: extra.lockedNow ? 'LOGIN_LOCKED' : 'LDAP_LOGIN_FAILED',
        resourceType: 'AUTH',
        resourceId: name,
        ipAddress: client.ipAddress,
        metadata: { method: 'LDAP', reason, ...(extra.lockedNow ? { lockoutMinutes: extra.lockMinutes } : {}) },
      });
    };

    const answer = await ldapDirectory.authenticate(name, password);
    if (!answer.ok && answer.reason === 'entry is disabled') {
      await refuse(answer.reason);
      throw new ExternalAuthError('Your directory account is disabled. Contact your administrator.', 403);
    }
    if (!answer.ok) {
      const lock = await authService.recordFailedLogin(attempts);
      await refuse(answer.reason, lock);
      if (lock.lockedNow) {
        throw new ExternalAuthError(`Too many failed attempts. Try again in ${lock.lockMinutes} minute(s).`, 429, 'LOGIN_LOCKED');
      }
      throw wrongCredentials();
    }
    await authService.clearFailedLogins(attempts);

    const { person } = answer;
    const email = normalizeEmail(person.email);
    if (!email) {
      await refuse('the directory entry has no email address');
      throw new ExternalAuthError('Your directory entry has no email address. Contact your administrator.', 403);
    }
    const identity: OutsideIdentity = {
      provider: 'LDAP',
      source: settings.serverUrl,
      subject: person.subject,
      legacySubjects: person.legacySubjects,
      email,
      emailVerified: true,
      displayName: person.displayName?.slice(0, 120) ?? null,
      groups: person.groups,
    };
    const account = await externalAccountService.connect(identity, settings, client);

    return authService.startExternalSession(account.userId, 'LDAP', client, {
      totpCode,
      isLinking: account.link !== undefined,
      onProven: async () => {
        await account.link?.();
        if (!settings.syncGroupsOnLogin && !account.isNew && !account.link) return;
        const claims = { email, dn: person.dn, memberOf: person.groups, groups: person.groups, displayName: person.displayName };
        await roleMappingService.applyAtSignIn(account.userId, 'LDAP', claims, person.groups);
      },
    });
  }
}

export const ldapService = new LdapService();
