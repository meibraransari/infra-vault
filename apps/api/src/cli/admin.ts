/**
 * Administration on the server itself: npm run admin -- <command>
 * In Docker: docker compose exec api npm run admin -- <command>
 */

import '../config/startup-check';
import { text } from 'node:stream/consumers';
import { config } from '../config/env';
import { disconnectRedis } from '../config/redis';
import prisma from '../lib/prisma';
import { deriveAuditSigningKey } from '../services/audit.service';
import { backupService } from '../services/backup.service';
import {
  activateUser,
  allowPasswordLogin,
  createSetupToken,
  grantPlatformAdmin,
  listPlatformAdmins,
  resetAuthenticator,
  revokePlatformAdmin,
  unlinkIdentity,
} from '../services/platform-admin.service';
import { systemSettingsService } from '../services/system-settings.service';

const USAGE = `Usage: npm run admin -- <command>

  setup-token              Create the one-time token for registering the first administrator
  list-admins              Show the platform administrators
  grant-admin <email>      Make an existing account a platform administrator
  revoke-admin <email>     Take that role away again (not from the last one)
  reset-mfa <email>        Remove a lost authenticator and sign the account out everywhere
  allow-password-login     Switch password login on again when single sign-on or LDAP does not work
                           (restart the API afterwards)
  activate-user <email>    Let somebody in again whom a directory has deactivated through SCIM
  unlink-identity <email>  Forget the identity of an account at the identity provider or directory, for
                           somebody who got a new one there. The next sign-in connects it again.
  crypto-upgrade           Tie every stored secret to its record (repeatable; back up first)
  rotate-key               Move every stored secret from the previous ENCRYPTION_MASTER_KEY, given on
                           standard input, to the one now in .env (repeatable; back up first)
  audit-key                Print the audit signing key in use, to keep it as AUDIT_HMAC_SECRET
                           before you change ENCRYPTION_MASTER_KEY. Treat the output as a secret.`;

class UsageError extends Error {}

function requireEmail(value: string | undefined): string {
  if (!value) throw new UsageError('This command needs an email address.');
  return value;
}

/** Shared by crypto-upgrade and rotate-key. Throws when a record could not be read. */
async function rewrapRecords(previousKey: string): Promise<void> {
  await systemSettingsService.init();
  const { warnings, ...summary } = await backupService.rewrapMasterKey('server-cli', null, previousKey);
  console.log(JSON.stringify(summary, null, 2));
  for (const warning of warnings) console.warn(warning);
  if (summary.unreadable > 0) {
    const keys = previousKey ? 'the current or the previous' : 'the current';
    throw new Error(`${summary.unreadable} record(s) cannot be read with ${keys} ENCRYPTION_MASTER_KEY. They were not changed.`);
  }
}

async function run(command: string | undefined, argument: string | undefined): Promise<void> {
  switch (command) {
    case 'setup-token': {
      const { token, expiresAt } = await createSetupToken();
      console.log(`Setup token: ${token}`);
      console.log(`Enter it in the web app to register the first administrator. Valid until ${expiresAt.toISOString()}.`);
      return;
    }
    case 'list-admins': {
      const admins = await listPlatformAdmins();
      console.log(admins.length > 0 ? admins.join('\n') : 'There is no platform administrator.');
      return;
    }
    case 'grant-admin': {
      const email = requireEmail(argument);
      await grantPlatformAdmin(email);
      console.log(`${email} is a platform administrator.`);
      return;
    }
    case 'revoke-admin': {
      const email = requireEmail(argument);
      await revokePlatformAdmin(email);
      console.log(`${email} is not a platform administrator.`);
      return;
    }
    case 'reset-mfa': {
      const email = requireEmail(argument);
      await resetAuthenticator(email);
      console.log(`Removed the authenticator of ${email} and ended all of its sessions.`);
      return;
    }
    case 'allow-password-login':
      await allowPasswordLogin();
      console.log('Password login is on again. Restart the API to apply it: docker compose restart api');
      return;
    case 'activate-user': {
      const email = requireEmail(argument);
      await activateUser(email);
      console.log(`${email} can sign in again.`);
      return;
    }
    case 'unlink-identity': {
      const email = requireEmail(argument);
      await unlinkIdentity(email);
      console.log(`${email} is not connected with an outside identity any more. All of its sessions have ended.`);
      return;
    }
    case 'crypto-upgrade': {
      await rewrapRecords('');
      console.log('Every record is tied to its place. You can now set REQUIRE_BOUND_CIPHERTEXT=true.');
      return;
    }
    case 'rotate-key': {
      // Never an argument: other users of the server can read the arguments of every process
      const previousKey = process.stdin.isTTY ? '' : (await text(process.stdin)).trim();
      if (!previousKey) throw new UsageError('This command needs the previous key on standard input.');
      await rewrapRecords(previousKey);
      console.log('Every record uses the current ENCRYPTION_MASTER_KEY.');
      return;
    }
    case 'audit-key':
      console.log(config.AUDIT_HMAC_SECRET || deriveAuditSigningKey(config.ENCRYPTION_MASTER_KEY));
      return;
    default:
      throw new UsageError(command ? `Unknown command: ${command}` : 'Which command?');
  }
}

async function main(): Promise<void> {
  try {
    await run(process.argv[2], process.argv[3]);
  } catch (err) {
    console.error(err instanceof Error ? err.message : 'The command failed.');
    if (err instanceof UsageError) console.error(`\n${USAGE}`);
    process.exitCode = 1;
  } finally {
    await disconnectRedis().catch(() => {});
    await prisma.$disconnect();
  }
}

void main();
