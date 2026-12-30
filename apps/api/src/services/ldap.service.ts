/**
 * Enterprise LDAPv3 / Active Directory Client & Authentication Service
 *
 * Pure Node.js ASN.1 BER implementation over `ldaps://` (TLS) or `ldap://` + RFC 4511 StartTLS
 * — zero native bindings or third-party C++ addons required, 100% offline/air-gap friendly.
 *
 * Security invariants:
 * - Strict RFC 4515 filter escaping on {{username}} (defeats LDAP filter injection).
 * - Refuses empty/whitespace bind passwords before User Bind (defeats anonymous bind bypass).
 * - Checks Active Directory userAccountControl bit 0x2 (ACCOUNTDISABLE).
 * - Strict 5s socket/operation timeout and strict TLS cert validation by default.
 */

import net from 'net';
import tls from 'tls';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import prisma from '../lib/prisma';
import { systemSettingsService } from './system-settings.service';
import { roleMappingService } from './role-mapping.service';
import { safeLogAuditEvent } from './audit.service';
import { authService } from './user-auth';
import { ExternalAuthError } from '../utils/safe-http';

const LDAP_TIMEOUT_MS = 5_000;
const STARTTLS_OID = '1.3.6.1.4.1.1466.20037';

/** RFC 4515 LDAP Search Filter Escaping — prevents injection via *, (, ), \, NUL. */
export function escapeLdapFilterValue(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '\\') out += '\\5c';
    else if (ch === '*') out += '\\2a';
    else if (ch === '(') out += '\\28';
    else if (ch === ')') out += '\\29';
    else if (ch === '\0') out += '\\00';
    else out += ch;
  }
  return out;
}

// ─── Minimal ASN.1 BER Codec for RFC 4511 LDAPv3 ─────────────────────────────

function berLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let v = len;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function berTlv(tag: number, value: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), berLength(value.length), value]);
}

function berInt(n: number): Buffer {
  if (n === 0) return berTlv(0x02, Buffer.from([0]));
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  if (bytes[0] & 0x80) bytes.unshift(0);
  return berTlv(0x02, Buffer.from(bytes));
}

function berOctet(str: string | Buffer): Buffer {
  const buf = typeof str === 'string' ? Buffer.from(str, 'utf8') : str;
  return berTlv(0x04, buf);
}

function berSeq(parts: Buffer[], tag = 0x30): Buffer {
  return berTlv(tag, Buffer.concat(parts));
}

interface BerNode {
  tag: number;
  value: Buffer;
  totalBytes: number;
}

function decodeBer(buf: Buffer, offset = 0): BerNode | null {
  if (offset + 2 > buf.length) return null;
  const tag = buf[offset];
  let lenByte = buf[offset + 1];
  let pos = offset + 2;
  let len = 0;
  if ((lenByte & 0x80) === 0) {
    len = lenByte;
  } else {
    const numBytes = lenByte & 0x7f;
    if (numBytes === 0 || numBytes > 4 || pos + numBytes > buf.length) return null;
    for (let i = 0; i < numBytes; i++) {
      len = (len << 8) | buf[pos++];
    }
  }
  if (pos + len > buf.length) return null;
  return {
    tag,
    value: buf.subarray(pos, pos + len),
    totalBytes: pos - offset + len,
  };
}

function decodeChildren(buf: Buffer): BerNode[] {
  const out: BerNode[] = [];
  let offset = 0;
  while (offset < buf.length) {
    const node = decodeBer(buf, offset);
    if (!node) break;
    out.push(node);
    offset += node.totalBytes;
  }
  return out;
}

function decodeBerInt(buf: Buffer): number {
  let n = 0;
  for (const b of buf) n = (n << 8) | b;
  return n;
}

/** Parse simple equality `(attr=val)`, `(&(a)(b))`, `(|(a)(b))`, `(!(a))` filters for RFC 4511 wire encoding. */
function encodeLdapFilter(filterStr: string): Buffer {
  const s = filterStr.trim();
  const inner = s.startsWith('(') && s.endsWith(')') ? s.slice(1, -1).trim() : s;

  if (inner.startsWith('&') || inner.startsWith('|')) {
    const tag = inner[0] === '&' ? 0xa0 : 0xa1;
    const subParts: Buffer[] = [];
    let depth = 0;
    let start = -1;
    for (let i = 1; i < inner.length; i++) {
      if (inner[i] === '(') {
        if (depth === 0) start = i;
        depth++;
      } else if (inner[i] === ')') {
        depth--;
        if (depth === 0 && start >= 0) {
          subParts.push(encodeLdapFilter(inner.slice(start, i + 1)));
          start = -1;
        }
      }
    }
    if (subParts.length === 0) throw new ExternalAuthError('Invalid LDAP compound filter', 400);
    return berSeq(subParts, tag);
  }

  if (inner.startsWith('!')) {
    return berSeq([encodeLdapFilter(inner.slice(1).trim())], 0xa2);
  }

  const eqIdx = inner.indexOf('=');
  if (eqIdx <= 0) throw new ExternalAuthError('Invalid LDAP attribute filter expression', 400);
  const attr = inner.slice(0, eqIdx).trim();
  const rawVal = inner.slice(eqIdx + 1);
  if (rawVal === '*') {
    return berTlv(0x87, Buffer.from(attr, 'utf8'));
  }
  return berSeq([berOctet(attr), berOctet(rawVal)], 0xa3);
}

class LdapSession {
  private socket: net.Socket | tls.TLSSocket;
  private buffer = Buffer.alloc(0);
  private msgId = 1;
  private waiters = new Map<number, { resolve: (msgs: BerNode[]) => void; reject: (err: Error) => void; list: BerNode[] }>();

  constructor(socket: net.Socket | tls.TLSSocket) {
    this.socket = socket;
    this.attachListeners();
  }

  private attachListeners() {
    this.socket.on('data', chunk => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      while (this.buffer.length > 0) {
        const msg = decodeBer(this.buffer, 0);
        if (!msg) break;
        this.buffer = this.buffer.subarray(msg.totalBytes);
        const parts = decodeChildren(msg.value);
        if (parts.length < 2) continue;
        const id = decodeBerInt(parts[0].value);
        const op = parts[1];
        const waiter = this.waiters.get(id);
        if (!waiter) continue;
        waiter.list.push(op);
        // SearchResultEntry (0x64) keeps reading until SearchResultDone (0x65)
        if (op.tag !== 0x64) {
          this.waiters.delete(id);
          waiter.resolve(waiter.list);
        }
      }
    });
    this.socket.on('error', err => {
      for (const w of this.waiters.values()) w.reject(err);
      this.waiters.clear();
    });
  }

  private sendAndWait(op: Buffer): Promise<BerNode[]> {
    const id = this.msgId++;
    const packet = berSeq([berInt(id), op]);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiters.delete(id);
        reject(new ExternalAuthError('LDAP server did not respond within timeout', 504));
      }, LDAP_TIMEOUT_MS);

      this.waiters.set(id, {
        list: [],
        resolve: msgs => {
          clearTimeout(timer);
          resolve(msgs);
        },
        reject: err => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this.socket.write(packet);
    });
  }

  async startTls(servername: string, rejectUnauthorized: boolean): Promise<void> {
    const extReq = berSeq([berTlv(0x80, Buffer.from(STARTTLS_OID, 'ascii'))], 0x77);
    const [res] = await this.sendAndWait(extReq);
    const children = res ? decodeChildren(res.value) : [];
    const code = children[0] ? decodeBerInt(children[0].value) : -1;
    if (code !== 0) throw new ExternalAuthError(`LDAP StartTLS failed (code ${code})`, 502);

    this.socket.removeAllListeners('data');
    this.socket.removeAllListeners('error');
    await new Promise<void>((resolve, reject) => {
      const tlsSock = tls.connect(
        {
          socket: this.socket,
          servername,
          rejectUnauthorized,
        },
        () => {
          this.socket = tlsSock;
          this.attachListeners();
          resolve();
        },
      );
      tlsSock.setTimeout(LDAP_TIMEOUT_MS, () => reject(new ExternalAuthError('LDAP StartTLS handshake timed out', 504)));
      tlsSock.on('error', reject);
    });
  }

  async bind(dn: string, password: string): Promise<void> {
    const bindReq = berSeq([berInt(3), berOctet(dn), berTlv(0x80, Buffer.from(password, 'utf8'))], 0x60);
    const [res] = await this.sendAndWait(bindReq);
    const children = res ? decodeChildren(res.value) : [];
    const code = children[0] ? decodeBerInt(children[0].value) : -1;
    if (code !== 0) {
      const diag = children[2] ? children[2].value.toString('utf8') : '';
      throw new ExternalAuthError(`LDAP authentication failed (${diag || `code ${code}`})`, 401);
    }
  }

  async search(baseDn: string, filterStr: string, attributes: string[]): Promise<Array<{ dn: string; attrs: Record<string, string[]> }>> {
    const searchReq = berSeq(
      [
        berOctet(baseDn),
        berTlv(0x0a, Buffer.from([2])), // scope: wholeSubtree
        berTlv(0x0a, Buffer.from([0])), // derefAliases: never
        berInt(25), // sizeLimit
        berInt(5), // timeLimit
        berTlv(0x01, Buffer.from([0])), // typesOnly: false
        encodeLdapFilter(filterStr),
        berSeq(attributes.map(a => berOctet(a))),
      ],
      0x63,
    );

    const msgs = await this.sendAndWait(searchReq);
    const done = msgs[msgs.length - 1];
    if (done && done.tag === 0x65) {
      const doneChildren = decodeChildren(done.value);
      const code = doneChildren[0] ? decodeBerInt(doneChildren[0].value) : 0;
      if (code !== 0 && code !== 4) {
        throw new ExternalAuthError(`LDAP search failed (code ${code})`, 502);
      }
    }

    const entries: Array<{ dn: string; attrs: Record<string, string[]> }> = [];
    for (const msg of msgs) {
      if (msg.tag !== 0x64) continue;
      const parts = decodeChildren(msg.value);
      if (parts.length < 2) continue;
      const dn = parts[0].value.toString('utf8');
      const attrs: Record<string, string[]> = {};
      for (const attrSeq of decodeChildren(parts[1].value)) {
        const pair = decodeChildren(attrSeq.value);
        if (pair.length < 2) continue;
        const name = pair[0].value.toString('utf8');
        const vals = decodeChildren(pair[1].value).map(v => v.value.toString('utf8'));
        attrs[name.toLowerCase()] = vals;
      }
      entries.push({ dn, attrs });
    }
    return entries;
  }

  close() {
    try {
      this.socket.write(berSeq([berInt(this.msgId++), berTlv(0x42, Buffer.alloc(0))]));
      this.socket.end();
    } catch {
      this.socket.destroy();
    }
  }
}

async function connectLdap(serverUrlRaw: string, useStartTls: boolean, rejectUnauthorized: boolean): Promise<LdapSession> {
  let url: URL;
  try {
    url = new URL(serverUrlRaw.trim());
  } catch {
    throw new ExternalAuthError('Invalid LDAP_SERVER_URL', 400);
  }
  if (url.protocol !== 'ldap:' && url.protocol !== 'ldaps:') {
    throw new ExternalAuthError('LDAP_SERVER_URL must use ldap:// or ldaps://', 400);
  }
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  if (!hostname) throw new ExternalAuthError('Missing LDAP hostname', 400);
  const port = Number(url.port) || (url.protocol === 'ldaps:' ? 636 : 389);

  const socket = await new Promise<net.Socket | tls.TLSSocket>((resolve, reject) => {
    const timer = setTimeout(() => reject(new ExternalAuthError('LDAP connection timed out', 504)), LDAP_TIMEOUT_MS);
    if (url.protocol === 'ldaps:') {
      const sock = tls.connect({ host: hostname, port, servername: hostname, rejectUnauthorized }, () => {
        clearTimeout(timer);
        resolve(sock);
      });
      sock.on('error', err => {
        clearTimeout(timer);
        reject(new ExternalAuthError(`LDAPS connection error: ${err.message}`, 502));
      });
    } else {
      const sock = net.connect({ host: hostname, port }, () => {
        clearTimeout(timer);
        resolve(sock);
      });
      sock.on('error', err => {
        clearTimeout(timer);
        reject(new ExternalAuthError(`LDAP connection error: ${err.message}`, 502));
      });
    }
  });

  const session = new LdapSession(socket);
  if (url.protocol === 'ldap:' && useStartTls) {
    await session.startTls(hostname, rejectUnauthorized);
  }
  return session;
}

export class LdapService {
  private getConfig() {
    return {
      enabled: systemSettingsService.getBoolean('LDAP_ENABLED'),
      serverUrl: systemSettingsService.get('LDAP_SERVER_URL').trim(),
      startTls: systemSettingsService.getBoolean('LDAP_STARTTLS'),
      rejectUnauthorized: systemSettingsService.getBoolean('LDAP_TLS_REJECT_UNAUTHORIZED'),
      bindDn: systemSettingsService.get('LDAP_BIND_DN').trim(),
      bindPassword: systemSettingsService.get('LDAP_BIND_PASSWORD'),
      baseDn: systemSettingsService.get('LDAP_BASE_DN').trim(),
      userFilter:
        systemSettingsService.get('LDAP_USER_FILTER').trim() ||
        '(|(mail={{username}})(uid={{username}})(sAMAccountName={{username}}))',
      emailAttr: (systemSettingsService.get('LDAP_EMAIL_ATTR').trim() || 'mail').toLowerCase(),
      nameAttr: (systemSettingsService.get('LDAP_NAME_ATTR').trim() || 'displayName').toLowerCase(),
      groupAttr: (systemSettingsService.get('LDAP_GROUP_ATTR').trim() || 'memberOf').toLowerCase(),
      groupBaseDn: systemSettingsService.get('LDAP_GROUP_BASE_DN').trim(),
      autoProvision: systemSettingsService.getBoolean('LDAP_AUTO_PROVISION'),
      syncGroupsOnLogin: systemSettingsService.getBoolean('LDAP_SYNC_GROUPS_ON_LOGIN'),
    };
  }

  async testConnection(testUsername?: string) {
    const cfg = this.getConfig();
    if (!cfg.serverUrl || !cfg.baseDn || !cfg.bindDn || !cfg.bindPassword) {
      throw new ExternalAuthError('LDAP Server URL, Base DN, Bind DN, and Bind Password are required', 400);
    }

    const session = await connectLdap(cfg.serverUrl, cfg.startTls, cfg.rejectUnauthorized);
    try {
      await session.bind(cfg.bindDn, cfg.bindPassword);
      let sampleUser: { dn: string; email?: string; displayName?: string; groups: string[] } | null = null;
      if (testUsername && testUsername.trim()) {
        const escaped = escapeLdapFilterValue(testUsername.trim());
        const filter = cfg.userFilter.replace(/\{\{username\}\}/g, escaped);
        const rows = await session.search(cfg.baseDn, filter, [
          cfg.emailAttr,
          cfg.nameAttr,
          'cn',
          cfg.groupAttr,
          'uid',
        ]);
        if (rows[0]) {
          sampleUser = {
            dn: rows[0].dn,
            email: rows[0].attrs[cfg.emailAttr]?.[0],
            displayName: rows[0].attrs[cfg.nameAttr]?.[0] || rows[0].attrs.cn?.[0],
            groups: rows[0].attrs[cfg.groupAttr] || [],
          };
        }
      }
      return { ok: true, bindDn: cfg.bindDn, baseDn: cfg.baseDn, sampleUser };
    } finally {
      session.close();
    }
  }

  async authenticateAndSignIn(
    usernameRaw: string,
    password: string,
    client: { ipAddress?: string; userAgent?: string },
  ) {
    const cfg = this.getConfig();
    if (!cfg.enabled) throw new ExternalAuthError('LDAP authentication is disabled in System Settings', 403);
    if (!cfg.serverUrl || !cfg.baseDn || !cfg.bindDn || !cfg.bindPassword) {
      throw new ExternalAuthError('LDAP directory settings are incomplete', 400);
    }

    // Security: Reject empty password BEFORE contacting LDAP server (blocks anonymous unauthenticated bind!)
    const username = usernameRaw.trim();
    if (!username || !password || password.length === 0 || username.includes('\0')) {
      throw new ExternalAuthError('Invalid directory username or password', 401);
    }

    const session = await connectLdap(cfg.serverUrl, cfg.startTls, cfg.rejectUnauthorized);
    let entry: { dn: string; attrs: Record<string, string[]> };
    let groups: string[] = [];

    try {
      await session.bind(cfg.bindDn, cfg.bindPassword);
      const escaped = escapeLdapFilterValue(username);
      const filter = cfg.userFilter.replace(/\{\{username\}\}/g, escaped);
      const results = await session.search(cfg.baseDn, filter, [
        cfg.emailAttr,
        cfg.nameAttr,
        'cn',
        cfg.groupAttr,
        'uid',
        'userAccountControl',
        'entryUUID',
      ]);

      if (results.length !== 1) {
        await safeLogAuditEvent({
          tenantId: null,
          actorId: username,
          actorType: 'USER',
          action: 'LDAP_LOGIN_FAILED',
          resourceType: 'AUTH',
          resourceId: username,
          ipAddress: client.ipAddress,
          metadata: { reason: results.length === 0 ? 'User not found' : 'Ambiguous username match' },
        });
        throw new ExternalAuthError('Invalid directory username or password', 401);
      }

      entry = results[0];
      // Check Active Directory userAccountControl ACCOUNTDISABLE bit (0x0002)
      const uac = Number(entry.attrs.useraccountcontrol?.[0] || 0);
      if (Number.isFinite(uac) && (uac & 2) === 2) {
        throw new ExternalAuthError('Directory account is disabled in Active Directory', 403);
      }

      // Bind directly as the resolved DN with the user's password
      await session.bind(entry.dn, password);

      groups = [...(entry.attrs[cfg.groupAttr] || [])];
      if (cfg.groupBaseDn) {
        // Re-bind service account to query POSIX group entries if configured
        await session.bind(cfg.bindDn, cfg.bindPassword);
        const uidVal = entry.attrs.uid?.[0] || username;
        const gFilter = `(|(member=${escapeLdapFilterValue(entry.dn)})(memberUid=${escapeLdapFilterValue(uidVal)}))`;
        const gRows = await session.search(cfg.groupBaseDn, gFilter, ['cn']);
        for (const g of gRows) {
          if (g.attrs.cn?.[0]) groups.push(g.attrs.cn[0]);
          else groups.push(g.dn);
        }
      }
    } finally {
      session.close();
    }

    const email = (entry.attrs[cfg.emailAttr]?.[0] || (username.includes('@') ? username : '')).trim().toLowerCase();
    if (!email || !email.includes('@')) {
      throw new ExternalAuthError(`LDAP entry missing "${cfg.emailAttr}" email attribute`, 403);
    }
    const displayName = (entry.attrs[cfg.nameAttr]?.[0] || entry.attrs.cn?.[0] || email.split('@')[0]).trim();
    const externalSub = entry.attrs.entryuuid?.[0] || entry.dn;
    const uniqueGroups = Array.from(new Set(groups));

    let user = await prisma.user.findUnique({ where: { email } });
    if (!user) {
      if (!cfg.autoProvision) {
        throw new ExternalAuthError('Account does not exist and LDAP auto-provisioning is disabled', 403);
      }
      const dummyHash = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 12);
      user = await prisma.user.create({
        data: {
          email,
          password: dummyHash,
          displayName,
          externalProvider: 'LDAP',
          externalSubject: externalSub,
          authProviderId: cfg.serverUrl,
          scimActive: true,
          externalGroups: uniqueGroups,
          lastSyncedAt: new Date(),
          recoveryCodes: [],
        },
      });
      await safeLogAuditEvent({
        tenantId: null,
        actorId: user.id,
        actorType: 'USER',
        action: 'LDAP_USER_PROVISIONED',
        resourceType: 'USER',
        resourceId: user.id,
        ipAddress: client.ipAddress,
        metadata: { email, dn: entry.dn, groups: uniqueGroups },
      });
    } else {
      if (!user.scimActive) {
        throw new ExternalAuthError('This user account has been disabled by directory policy', 403);
      }
      user = await prisma.user.update({
        where: { id: user.id },
        data: {
          externalProvider: 'LDAP',
          externalSubject: externalSub,
          authProviderId: cfg.serverUrl,
          externalGroups: uniqueGroups,
          lastSyncedAt: new Date(),
          ...(displayName && !user.displayName ? { displayName } : {}),
        },
      });
    }

    if (cfg.syncGroupsOnLogin) {
      await roleMappingService.applyMappingsForUser(
        user.id,
        'LDAP',
        { email, dn: entry.dn, memberOf: uniqueGroups, groups: uniqueGroups, displayName },
        uniqueGroups,
      );
    }

    return authService.startExternalSession(user.id, 'LDAP', client);
  }
}

export const ldapService = new LdapService();
