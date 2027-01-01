/**
 * The company directory (LDAP or Active Directory): finds a person, checks their password and reads
 * their groups. What this means for an account here is decided in ldap.service.ts.
 */

import { logger } from '../utils/logger';
import {
  escapeLdapFilterBytes,
  escapeLdapFilterValue,
  LdapConnection,
  LdapEntry,
  LdapError,
  LdapServer,
  LDAP_SUCCESS,
} from '../utils/ldap-protocol';
import { ExternalAuthError } from '../utils/safe-http';
import { systemSettingsService } from './system-settings.service';

const TIMEOUT_MS = 8_000;
const MAX_GROUPS = 1_000;
const OBJECT_GUID = 'objectGUID:';
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const ACCOUNT_DISABLED = 0x0002;

export interface DirectoryPerson {
  /** The id the directory never changes, or the DN when it has none. */
  subject: string;
  /** How earlier versions stored the same person. */
  legacySubjects: string[];
  dn: string;
  email: string | null;
  displayName: string | null;
  groups: string[];
}

export type DirectoryAnswer =
  | { ok: true; person: DirectoryPerson }
  | { ok: false; reason: 'unknown name' | 'name matches several entries' | 'wrong password' | 'entry is disabled' };

export function readLdapSettings() {
  const text = (key: string): string => systemSettingsService.get(key).trim();
  const isOn = (key: string): boolean => systemSettingsService.getBoolean(key);
  return {
    enabled: isOn('LDAP_ENABLED'),
    serverUrl: text('LDAP_SERVER_URL'),
    startTls: isOn('LDAP_STARTTLS'),
    verifyCertificate: isOn('LDAP_TLS_REJECT_UNAUTHORIZED'),
    bindDn: text('LDAP_BIND_DN'),
    bindPassword: systemSettingsService.get('LDAP_BIND_PASSWORD'),
    baseDn: text('LDAP_BASE_DN'),
    userFilter: text('LDAP_USER_FILTER') || '(|(mail={{username}})(uid={{username}})(sAMAccountName={{username}}))',
    emailAttribute: text('LDAP_EMAIL_ATTR') || 'mail',
    nameAttribute: text('LDAP_NAME_ATTR') || 'displayName',
    groupAttribute: text('LDAP_GROUP_ATTR') || 'memberOf',
    groupBaseDn: text('LDAP_GROUP_BASE_DN'),
    autoProvision: isOn('LDAP_AUTO_PROVISION'),
    mergeExisting: isOn('LDAP_AUTO_MERGE_EXISTING'),
    syncGroupsOnLogin: isOn('LDAP_SYNC_GROUPS_ON_LOGIN'),
  };
}

export type LdapSettings = ReturnType<typeof readLdapSettings>;

function toServer(settings: LdapSettings): LdapServer {
  if (!settings.serverUrl || !settings.baseDn || !settings.bindDn || !settings.bindPassword) {
    throw new LdapError('The server URL, base DN, bind DN and bind password are all needed');
  }
  let url: URL;
  try {
    url = new URL(settings.serverUrl);
  } catch {
    throw new LdapError('The server URL is not valid. Example: ldaps://dc1.example.com:636');
  }
  if ((url.protocol !== 'ldap:' && url.protocol !== 'ldaps:') || !url.hostname) {
    throw new LdapError('The server URL must start with ldaps:// or ldap://');
  }
  const isTls = url.protocol === 'ldaps:';
  return {
    host: url.hostname.replace(/^\[|\]$/g, ''),
    port: Number(url.port) || (isTls ? 636 : 389),
    tls: isTls,
    startTls: settings.startTls,
    verifyCertificate: settings.verifyCertificate,
    timeoutMs: TIMEOUT_MS,
  };
}

const readText = (entry: LdapEntry, attribute: string): string | null =>
  entry.attributes.get(attribute.toLowerCase())?.[0]?.toString('utf8').trim() || null;

const readTexts = (entry: LdapEntry, attribute: string): string[] =>
  (entry.attributes.get(attribute.toLowerCase()) ?? []).map(value => value.toString('utf8').trim()).filter(Boolean);

function readIds(entry: LdapEntry): Pick<DirectoryPerson, 'subject' | 'legacySubjects'> {
  const uuid = readText(entry, 'entryUUID');
  if (uuid) return { subject: uuid, legacySubjects: [entry.dn] };
  const guid = entry.attributes.get('objectguid')?.[0];
  if (guid?.length) return { subject: `${OBJECT_GUID}${guid.toString('hex')}`, legacySubjects: [entry.dn] };
  return { subject: entry.dn, legacySubjects: [] };
}

function readEmail(entry: LdapEntry, settings: LdapSettings): string | null {
  const isAddress = (value: string | null): value is string => value !== null && value.includes('@');
  // Without a mail attribute, a login name that is an address does as well
  return [readText(entry, settings.emailAttribute), readText(entry, 'uid')].find(isAddress) ?? null;
}

const personAttributes = (settings: LdapSettings): string[] => [
  settings.emailAttribute,
  settings.nameAttribute,
  settings.groupAttribute,
  'cn',
  'uid',
  'userAccountControl',
  'entryUUID',
  'objectGUID',
];

async function bindService(connection: LdapConnection, settings: LdapSettings): Promise<void> {
  const code = await connection.bind(settings.bindDn, settings.bindPassword);
  if (code !== LDAP_SUCCESS) {
    throw new LdapError(`The directory did not accept the bind DN and its password (result code ${code})`);
  }
}

const findByName = (connection: LdapConnection, settings: LdapSettings, name: string): Promise<LdapEntry[]> =>
  connection.search({
    base: settings.baseDn,
    scope: 'subtree',
    filter: settings.userFilter.replace(/\{\{username\}\}/g, () => escapeLdapFilterValue(name)),
    attributes: personAttributes(settings),
    // More than one is already too many
    sizeLimit: 2,
  });

async function readGroups(connection: LdapConnection, settings: LdapSettings, entry: LdapEntry): Promise<string[]> {
  const groups = readTexts(entry, settings.groupAttribute);
  if (settings.groupBaseDn) {
    // The login name comes from the entry, never from what was typed: that could be somebody else's
    const uid = readText(entry, 'uid');
    const byUid = uid ? `(memberUid=${escapeLdapFilterValue(uid)})` : '';
    const found = await connection.search({
      base: settings.groupBaseDn,
      scope: 'subtree',
      filter: `(|(member=${escapeLdapFilterValue(entry.dn)})${byUid})`,
      attributes: ['cn'],
      sizeLimit: MAX_GROUPS,
    });
    groups.push(...found.flatMap(group => [group.dn, readText(group, 'cn') ?? group.dn]));
  }
  return Array.from(new Set(groups)).slice(0, MAX_GROUPS);
}

const describe = async (connection: LdapConnection, settings: LdapSettings, entry: LdapEntry): Promise<DirectoryPerson> => ({
  ...readIds(entry),
  dn: entry.dn,
  email: readEmail(entry, settings),
  displayName: readText(entry, settings.nameAttribute) ?? readText(entry, 'cn'),
  groups: await readGroups(connection, settings, entry),
});

/** Runs a conversation with the directory. What went wrong is for the log, not for the caller. */
async function converse<T>(settings: LdapSettings, conversation: (connection: LdapConnection) => Promise<T>): Promise<T> {
  try {
    return await LdapConnection.run(toServer(settings), conversation);
  } catch (err) {
    if (!(err instanceof LdapError)) throw err;
    logger.error('[LDAP] The directory could not be asked', { error: err.message });
    throw new ExternalAuthError(
      'The company directory is not available right now. Try again later or contact your administrator.',
      503,
      'LDAP_UNAVAILABLE',
      err.message,
    );
  }
}

class LdapDirectory {
  /** Checks a name and password. The person is only described when both are right. */
  async authenticate(name: string, password: string): Promise<DirectoryAnswer> {
    const settings = readLdapSettings();
    return converse(settings, async connection => {
      await bindService(connection, settings);
      const entries = await findByName(connection, settings, name);
      if (entries.length !== 1) {
        // Takes as many steps as a wrong password, so the time does not tell which names exist
        await connection.bind(`cn=unknown,${settings.baseDn}`, password);
        return { ok: false, reason: entries.length === 0 ? 'unknown name' : 'name matches several entries' };
      }
      const [entry] = entries;
      if ((await connection.bind(entry.dn, password)) !== LDAP_SUCCESS) return { ok: false, reason: 'wrong password' };
      if (Number(readText(entry, 'userAccountControl') ?? 0) & ACCOUNT_DISABLED) {
        return { ok: false, reason: 'entry is disabled' };
      }
      await bindService(connection, settings);
      return { ok: true, person: await describe(connection, settings, entry) };
    });
  }

  /** Whether this is the current directory password of somebody who signed in with it before. */
  async verifyPassword(subject: string | null, password: string): Promise<boolean> {
    const settings = readLdapSettings();
    if (!subject || !password || !settings.enabled) return false;
    return converse(settings, async connection => {
      await bindService(connection, settings);
      const guid = subject.startsWith(OBJECT_GUID) ? Buffer.from(subject.slice(OBJECT_GUID.length), 'hex') : null;
      const byId = guid
        ? `(objectGUID=${escapeLdapFilterBytes(guid)})`
        : UUID.test(subject)
          ? `(entryUUID=${escapeLdapFilterValue(subject)})`
          : null;
      const entries = await connection.search({
        base: byId ? settings.baseDn : subject,
        scope: byId ? 'subtree' : 'entry',
        filter: byId ?? '(objectClass=*)',
        attributes: ['userAccountControl'],
        sizeLimit: 2,
      });
      if (entries.length !== 1) return false;
      const isDisabled = (Number(readText(entries[0], 'userAccountControl') ?? 0) & ACCOUNT_DISABLED) !== 0;
      return !isDisabled && (await connection.bind(entries[0].dn, password)) === LDAP_SUCCESS;
    });
  }

  /** For the administrator who sets up the connection. */
  async test(name?: string): Promise<{ bindDn: string; baseDn: string; sampleUser: DirectoryPerson | null }> {
    const settings = readLdapSettings();
    return converse(settings, async connection => {
      await bindService(connection, settings);
      const [entry] = name ? await findByName(connection, settings, name) : [];
      return {
        bindDn: settings.bindDn,
        baseDn: settings.baseDn,
        sampleUser: entry ? await describe(connection, settings, entry) : null,
      };
    });
  }
}

export const ldapDirectory = new LdapDirectory();
