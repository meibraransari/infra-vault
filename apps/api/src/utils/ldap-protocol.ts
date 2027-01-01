/**
 * The part of LDAPv3 (RFC 4511) needed to sign people in: simple bind, search and StartTLS.
 *
 * Whatever the server sends is untrusted input: lengths are checked before they are used, messages
 * and the complete conversation are limited in size, and one deadline covers everything.
 */

import dns from 'dns';
import net from 'net';
import tls from 'tls';
import { classifyAddress, ResolvedAddress } from './address-rules';

const MAX_MESSAGE_BYTES = 4 * 1024 * 1024;
const MAX_CONVERSATION_BYTES = 16 * 1024 * 1024;
const MAX_FILTER_DEPTH = 20;
const START_TLS_OID = '1.3.6.1.4.1.1466.20037';

export const LDAP_SUCCESS = 0;
export const LDAP_SIZE_LIMIT_EXCEEDED = 4;
export const LDAP_INVALID_CREDENTIALS = 49;

export class LdapError extends Error {}

// ─── BER ─────────────────────────────────────────────────────────────────────

interface Element {
  tag: number;
  value: Buffer;
  end: number;
}

function encode(tag: number, ...parts: Buffer[]): Buffer {
  const value = Buffer.concat(parts);
  const length: number[] = [];
  if (value.length < 0x80) {
    length.push(value.length);
  } else {
    for (let rest = value.length; rest > 0; rest = Math.floor(rest / 256)) length.unshift(rest % 256);
    length.unshift(0x80 | length.length);
  }
  return Buffer.concat([Buffer.from([tag, ...length]), value]);
}

const sequence = (...parts: Buffer[]): Buffer => encode(0x30, ...parts);
const octets = (value: string | Buffer, tag = 0x04): Buffer =>
  encode(tag, typeof value === 'string' ? Buffer.from(value, 'utf8') : value);
const bool = (value: boolean, tag = 0x01): Buffer => encode(tag, Buffer.from([value ? 0xff : 0]));

/** Only used for small numbers that are not negative. */
function integer(value: number, tag = 0x02): Buffer {
  const bytes: number[] = [];
  let rest = value;
  do {
    bytes.unshift(rest % 256);
    rest = Math.floor(rest / 256);
  } while (rest > 0);
  if (bytes[0] >= 0x80) bytes.unshift(0);
  return encode(tag, Buffer.from(bytes));
}

/** Reads one element. Null while it is incomplete; throws when more data cannot make it valid. */
function readElement(buffer: Buffer, offset: number): Element | null {
  if (offset + 2 > buffer.length) return null;
  const tag = buffer[offset];
  let length = buffer[offset + 1];
  let start = offset + 2;
  if (length >= 0x80) {
    const size = length - 0x80;
    if (size === 0 || size > 4) throw new LdapError('The directory sent a message in an unknown format');
    if (start + size > buffer.length) return null;
    length = 0;
    for (let i = 0; i < size; i++) length = length * 256 + buffer[start + i];
    start += size;
  }
  if (length > MAX_MESSAGE_BYTES) throw new LdapError('The directory sent a message that is too large');
  const end = start + length;
  return end > buffer.length ? null : { tag, value: buffer.subarray(start, end), end };
}

function readElements(buffer: Buffer): Element[] {
  const elements: Element[] = [];
  for (let offset = 0; offset < buffer.length; ) {
    const element = readElement(buffer, offset);
    if (!element) throw new LdapError('The directory sent an incomplete message');
    elements.push(element);
    offset = element.end;
  }
  return elements;
}

function readNumber(element: Element | undefined): number {
  if (!element || element.value.length === 0 || element.value.length > 5) {
    throw new LdapError('The directory sent a message in an unknown format');
  }
  return element.value.reduce((sum, byte) => sum * 256 + byte, 0);
}

// ─── Filters (RFC 4515) ──────────────────────────────────────────────────────

/** Characters with a meaning in a filter, so that a typed name is only ever compared as text. */
export function escapeLdapFilterValue(value: string): string {
  return value.replace(/[\\*()\0]/g, char => `\\${char.charCodeAt(0).toString(16).padStart(2, '0')}`);
}

export const escapeLdapFilterBytes = (value: Buffer): string =>
  Array.from(value, byte => `\\${byte.toString(16).padStart(2, '0')}`).join('');

function decodeFilterValue(text: string): Buffer {
  const parts: Buffer[] = [];
  let plain = '';
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== '\\') {
      plain += text[i];
      continue;
    }
    const hex = text.slice(i + 1, i + 3);
    if (!/^[0-9a-f]{2}$/i.test(hex)) throw new LdapError('The search filter contains a wrong \\ sequence');
    parts.push(Buffer.from(plain, 'utf8'), Buffer.from(hex, 'hex'));
    plain = '';
    i += 2;
  }
  return Buffer.concat([...parts, Buffer.from(plain, 'utf8')]);
}

const COMPARISON_TAGS: Record<string, number> = { '=': 0xa3, '>=': 0xa5, '<=': 0xa6, '~=': 0xa8 };

function encodeComparison(text: string): Buffer {
  const match = /^([\w.;-]*)(:dn)?(?::([\w.-]+))?(:=|>=|<=|~=|=)([\s\S]*)$/i.exec(text);
  if (!match) throw new LdapError('The search filter is not valid');
  const [, attribute, dn, rule, operator, value] = match;

  if (operator === ':=') {
    if (!attribute && !rule) throw new LdapError('The search filter is not valid');
    return encode(
      0xa9,
      ...(rule ? [octets(rule, 0x81)] : []),
      ...(attribute ? [octets(attribute, 0x82)] : []),
      octets(decodeFilterValue(value), 0x83),
      ...(dn ? [bool(true, 0x84)] : []),
    );
  }
  if (!attribute || dn || rule) throw new LdapError('The search filter is not valid');
  if (operator !== '=' || !value.includes('*')) {
    return encode(COMPARISON_TAGS[operator], octets(attribute), octets(decodeFilterValue(value)));
  }
  if (value === '*') return octets(attribute, 0x87);

  const pieces = value.split('*');
  const substrings = pieces.flatMap((piece, index) => {
    if (piece === '') return [];
    const tag = index === 0 ? 0x80 : index === pieces.length - 1 ? 0x82 : 0x81;
    return [octets(decodeFilterValue(piece), tag)];
  });
  return encode(0xa4, octets(attribute), sequence(...substrings));
}

export function encodeFilter(filter: string): Buffer {
  let position = 0;
  const parse = (depth: number): Buffer => {
    if (depth > MAX_FILTER_DEPTH || filter[position] !== '(') throw new LdapError('The search filter is not valid');
    position++;
    const operator = filter[position];
    let encoded: Buffer;
    if (operator === '&' || operator === '|' || operator === '!') {
      position++;
      const parts: Buffer[] = [];
      while (filter[position] === '(') parts.push(parse(depth + 1));
      if (operator === '!' && parts.length !== 1) throw new LdapError('The search filter is not valid');
      encoded = encode({ '&': 0xa0, '|': 0xa1, '!': 0xa2 }[operator], ...parts);
    } else {
      const end = filter.indexOf(')', position);
      const nested = filter.indexOf('(', position);
      if (end < 0 || (nested >= 0 && nested < end)) throw new LdapError('The search filter is not valid');
      encoded = encodeComparison(filter.slice(position, end));
      position = end;
    }
    if (filter[position] !== ')') throw new LdapError('The search filter is not valid');
    position++;
    return encoded;
  };
  const encoded = parse(0);
  if (position !== filter.length) throw new LdapError('The search filter is not valid');
  return encoded;
}

// ─── Address ─────────────────────────────────────────────────────────────────

const NEVER_A_DIRECTORY = 'No directory can have this address: it belongs to cloud metadata or to a reserved range';

/** Directories are inside the company network, so private addresses are fine here. */
const isUsable = (address: ResolvedAddress): boolean => classifyAddress(address) !== 'forbidden';

/** Used for the connection itself, so a name that leads to such an address gains nothing. */
const lookupDirectory: net.LookupFunction = (hostname, options, callback) => {
  dns.lookup(hostname, { ...options, all: true }, (err, found) => {
    if (err) return callback(err, []);
    const usable = found.filter(({ address, family }) => isUsable({ address, family: family === 6 ? 6 : 4 }));
    if (usable.length === 0) return callback(new LdapError(NEVER_A_DIRECTORY), []);
    return options.all ? callback(null, usable) : callback(null, usable[0].address, usable[0].family);
  });
};

// ─── Conversation ────────────────────────────────────────────────────────────

export interface LdapEntry {
  dn: string;
  /** By attribute name in lower case, without options such as ";binary". */
  attributes: Map<string, Buffer[]>;
}

export interface LdapServer {
  host: string;
  port: number;
  /** TLS from the first byte (ldaps://). */
  tls: boolean;
  /** Switch a plain connection to TLS before anything is sent. */
  startTls: boolean;
  verifyCertificate: boolean;
  /** For the complete conversation, in milliseconds. */
  timeoutMs: number;
}

interface Exchange {
  id: number;
  finalTag: number;
  onOther: (operation: Element) => void;
  resolve: (operation: Element) => void;
  reject: (err: Error) => void;
}

function readEntry(operation: Element): LdapEntry {
  const [dn, list] = readElements(operation.value);
  if (!dn || !list) throw new LdapError('The directory sent a message in an unknown format');
  const attributes = new Map<string, Buffer[]>();
  for (const attribute of readElements(list.value)) {
    const [type, values] = readElements(attribute.value);
    if (!type || !values) throw new LdapError('The directory sent a message in an unknown format');
    const name = type.value.toString('utf8').split(';')[0].toLowerCase();
    const found = readElements(values.value).map(value => Buffer.from(value.value));
    attributes.set(name, [...(attributes.get(name) ?? []), ...found]);
  }
  return { dn: dn.value.toString('utf8'), attributes };
}

export class LdapConnection {
  private socket: net.Socket;
  private deadline: NodeJS.Timeout | undefined;
  private buffer = Buffer.alloc(0);
  private received = 0;
  private nextId = 1;
  private exchange: Exchange | null = null;
  private failure: Error | null = null;

  private constructor(private readonly server: LdapServer) {
    const type = net.isIP(server.host);
    if (type && !isUsable({ address: server.host, family: type === 6 ? 6 : 4 })) throw new LdapError(NEVER_A_DIRECTORY);
    this.socket = server.tls
      ? tls.connect({ port: server.port, lookup: lookupDirectory, ...this.tlsOptions() })
      : net.connect({ host: server.host, port: server.port, lookup: lookupDirectory });
    this.listen();
  }

  /** Runs one conversation and closes the connection afterwards, whatever happens. */
  static async run<T>(server: LdapServer, conversation: (connection: LdapConnection) => Promise<T>): Promise<T> {
    const connection = new LdapConnection(server);
    const expired = new Promise<never>((_resolve, reject) => {
      connection.deadline = setTimeout(() => {
        const err = new LdapError('The directory did not answer in time');
        reject(err);
        connection.fail(err);
      }, server.timeoutMs);
    });
    const work = async (): Promise<T> => {
      await connection.connected(server.tls);
      if (server.startTls && !server.tls) await connection.startTls();
      return conversation(connection);
    };
    try {
      return await Promise.race([work(), expired]);
    } finally {
      connection.close();
    }
  }

  private tlsOptions(): tls.ConnectionOptions {
    const { host, verifyCertificate } = this.server;
    return {
      host,
      // The certificate is checked against the host. An address cannot be announced as a name.
      ...(net.isIP(host) ? {} : { servername: host }),
      rejectUnauthorized: verifyCertificate,
    };
  }

  private listen(): void {
    this.socket.on('data', chunk => this.receive(chunk));
    this.socket.on('error', err => this.fail(new LdapError(err.message)));
    this.socket.on('close', () => this.fail(new LdapError('The directory closed the connection')));
  }

  private connected(secure: boolean): Promise<void> {
    return new Promise((resolve, reject) => {
      this.socket.once(secure ? 'secureConnect' : 'connect', () => resolve());
      this.socket.once('close', () => reject(this.failure ?? new LdapError('The directory closed the connection')));
    });
  }

  private fail(err: Error): void {
    this.failure ??= err;
    this.socket.destroy();
    const { exchange } = this;
    this.exchange = null;
    exchange?.reject(this.failure);
  }

  private close(): void {
    clearTimeout(this.deadline);
    this.failure ??= new LdapError('The connection is closed');
    if (this.socket.destroyed) return;
    // Unbind: tells the server that this was the end
    this.socket.end(sequence(integer(this.nextId++), encode(0x42)));
    setTimeout(() => this.socket.destroy(), 1_000).unref();
  }

  private receive(chunk: Buffer): void {
    this.received += chunk.length;
    if (this.received > MAX_CONVERSATION_BYTES) {
      this.fail(new LdapError('The directory sent too much data'));
      return;
    }
    this.buffer = Buffer.concat([this.buffer, chunk]);
    try {
      for (let message = readElement(this.buffer, 0); message; message = readElement(this.buffer, 0)) {
        this.buffer = this.buffer.subarray(message.end);
        this.dispatch(message);
      }
    } catch (err) {
      this.fail(err instanceof LdapError ? err : new LdapError('The directory sent a message in an unknown format'));
    }
  }

  private dispatch(message: Element): void {
    const [id, operation] = message.tag === 0x30 ? readElements(message.value) : [];
    if (!operation || id.tag !== 0x02) throw new LdapError('The directory sent a message in an unknown format');
    const messageId = readNumber(id);
    if (messageId === 0) throw new LdapError('The directory ended the connection');
    const { exchange } = this;
    if (!exchange || exchange.id !== messageId) return;
    if (operation.tag === exchange.finalTag) {
      this.exchange = null;
      exchange.resolve(operation);
    } else {
      exchange.onOther(operation);
    }
  }

  private send(request: Buffer, finalTag: number, onOther: Exchange['onOther'] = () => undefined): Promise<Element> {
    if (this.failure) return Promise.reject(this.failure);
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.exchange = { id, finalTag, onOther, resolve, reject };
      this.socket.write(sequence(integer(id), request));
    });
  }

  private static resultCode(operation: Element): number {
    return readNumber(readElements(operation.value)[0]);
  }

  private async startTls(): Promise<void> {
    const answer = await this.send(encode(0x77, octets(START_TLS_OID, 0x80)), 0x78);
    if (LdapConnection.resultCode(answer) !== LDAP_SUCCESS) {
      throw new LdapError('The directory refused to switch to an encrypted connection (StartTLS)');
    }
    // Bytes sent along with the answer were not protected; using them would let others speak for the server
    if (this.buffer.length > 0) throw new LdapError('The directory sent data before the connection was encrypted');
    this.socket.removeAllListeners();
    this.socket = tls.connect({ socket: this.socket, ...this.tlsOptions() });
    this.listen();
    await this.connected(true);
  }

  /** The result code of a simple bind. */
  async bind(dn: string, password: string): Promise<number> {
    // A name without a password is an anonymous bind, which every server accepts
    if (!password && dn) throw new LdapError('A bind needs a password');
    const answer = await this.send(encode(0x60, integer(3), octets(dn), octets(password, 0x80)), 0x61);
    return LdapConnection.resultCode(answer);
  }

  async search(options: {
    base: string;
    scope: 'entry' | 'subtree';
    filter: string;
    attributes: string[];
    sizeLimit: number;
  }): Promise<LdapEntry[]> {
    const entries: LdapEntry[] = [];
    const request = encode(
      0x63,
      octets(options.base),
      integer(options.scope === 'entry' ? 0 : 2, 0x0a),
      integer(0, 0x0a),
      integer(options.sizeLimit),
      integer(10),
      bool(false),
      encodeFilter(options.filter),
      sequence(...options.attributes.map(name => octets(name))),
    );
    // 0x64 is an entry. Everything else, such as a reference to another server (0x73), is not followed.
    const done = await this.send(request, 0x65, operation => {
      if (operation.tag === 0x64 && entries.length < options.sizeLimit) entries.push(readEntry(operation));
    });
    const code = LdapConnection.resultCode(done);
    // 32: the entry to search in does not exist
    if (code !== LDAP_SUCCESS && code !== LDAP_SIZE_LIMIT_EXCEEDED && code !== 32) {
      throw new LdapError(`The directory refused the search (result code ${code})`);
    }
    return entries;
  }
}
