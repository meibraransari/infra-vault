/**
 * An identity provider (OpenID Connect) and a company directory (LDAP) that run inside the tests, so
 * that sign-ins can be attacked from both sides. Neither shares any code with the application.
 */

import crypto from 'crypto';
import http from 'http';
import jwt from 'jsonwebtoken';
import net from 'net';

const listen = (server: http.Server | net.Server): Promise<number> =>
  new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => resolve((server.address() as net.AddressInfo).port));
  });

// ─── Identity provider ───────────────────────────────────────────────────────

const KEY_ID = 'test-key-1';

export async function startIdentityProvider() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  /** What the token endpoint answers for each authorization code. */
  const answers = new Map<string, { idToken: string; codeChallenge?: string }>();
  const state = {
    issuer: '',
    /** What the discovery document says about itself, if that is not the truth. */
    announcedIssuer: null as string | null,
    userinfo: null as Record<string, unknown> | null,
    requests: [] as string[],
  };

  const server = http.createServer((req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://provider.test');
    state.requests.push(pathname);
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body));
    };
    if (pathname.endsWith('/.well-known/openid-configuration')) {
      const issuer = state.issuer + pathname.replace('/.well-known/openid-configuration', '');
      send(200, {
        issuer: state.announcedIssuer ?? issuer,
        authorization_endpoint: `${state.issuer}/authorize`,
        token_endpoint: `${state.issuer}/token`,
        jwks_uri: `${state.issuer}/jwks`,
        userinfo_endpoint: `${state.issuer}/userinfo`,
      });
    } else if (pathname === '/jwks') {
      send(200, { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: KEY_ID, use: 'sig', alg: 'RS256' }] });
    } else if (pathname === '/userinfo') {
      send(state.userinfo ? 200 : 404, state.userinfo ?? {});
    } else if (pathname === '/token') {
      let body = '';
      req.on('data', chunk => (body += chunk));
      req.on('end', () => {
        const form = new URLSearchParams(body);
        const answer = answers.get(form.get('code') ?? '');
        answers.delete(form.get('code') ?? '');
        const challenge = crypto.createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url');
        if (!answer || (answer.codeChallenge && answer.codeChallenge !== challenge)) {
          send(400, { error: 'invalid_grant' });
        } else {
          send(200, { id_token: answer.idToken, access_token: 'access', token_type: 'Bearer' });
        }
      });
    } else {
      send(404, {});
    }
  });
  state.issuer = `http://127.0.0.1:${await listen(server)}`;

  return {
    state,
    get issuer() {
      return state.issuer;
    },
    /** A token signed with the key of the provider. A claim that is undefined is left out. */
    sign(claims: Record<string, unknown>, options: { lifetime?: number | null } = {}): string {
      const now = Math.floor(Date.now() / 1000);
      const payload: Record<string, unknown> = { iss: state.issuer, iat: now, ...claims };
      if (options.lifetime !== null) payload.exp ??= now + (options.lifetime ?? 300);
      for (const [name, value] of Object.entries(payload)) if (value === undefined) delete payload[name];
      return jwt.sign(payload, privateKey, { algorithm: 'RS256', keyid: KEY_ID });
    },
    /** What a person gets after signing in at the provider. */
    issueCode(idToken: string, codeChallenge?: string): string {
      const code = crypto.randomUUID();
      answers.set(code, { idToken, codeChallenge });
      return code;
    },
    stop: () => new Promise<void>(resolve => server.close(() => resolve())),
  };
}

export type IdentityProvider = Awaited<ReturnType<typeof startIdentityProvider>>;

// ─── Directory ───────────────────────────────────────────────────────────────

export interface DirectoryEntry {
  dn: string;
  password?: string;
  attributes: Record<string, string | Buffer | Array<string | Buffer>>;
}

interface Tlv {
  tag: number;
  value: Buffer;
  end: number;
}

function read(buffer: Buffer, offset = 0): Tlv | null {
  if (buffer.length < offset + 2) return null;
  let length = buffer[offset + 1];
  let start = offset + 2;
  if (length > 0x7f) {
    const size = length & 0x7f;
    if (buffer.length < start + size) return null;
    length = buffer.readUIntBE(start, size);
    start += size;
  }
  return buffer.length < start + length ? null : { tag: buffer[offset], value: buffer.subarray(start, start + length), end: start + length };
}

function children(buffer: Buffer): Tlv[] {
  const found: Tlv[] = [];
  for (let next = read(buffer); next; next = read(buffer, next.end)) found.push(next);
  return found;
}

function write(tag: number, ...parts: Array<Buffer | string>): Buffer {
  const value = Buffer.concat(parts.map(part => (typeof part === 'string' ? Buffer.from(part) : part)));
  const long = Buffer.alloc(4);
  long.writeUInt32BE(value.length);
  return Buffer.concat([Buffer.from([tag]), value.length < 0x80 ? Buffer.from([value.length]) : Buffer.concat([Buffer.from([0x84]), long]), value]);
}

function valuesOf(entry: DirectoryEntry, name: string): Buffer[] {
  const key = Object.keys(entry.attributes).find(attribute => attribute.toLowerCase() === name.toLowerCase());
  return key === undefined ? [] : [entry.attributes[key]].flat().map(value => Buffer.from(value as string));
}

/** Decides like a real server whether an entry fits a search filter. */
function matches(entry: DirectoryEntry, { tag, value }: Tlv): boolean {
  const parts = tag === 0x87 ? [] : children(value);
  const same = (a: Buffer, b: Buffer) => a.toString('latin1').toLowerCase() === b.toString('latin1').toLowerCase();
  switch (tag) {
    case 0xa0:
      return parts.every(part => matches(entry, part));
    case 0xa1:
      return parts.some(part => matches(entry, part));
    case 0xa2:
      return !matches(entry, parts[0]);
    case 0xa3:
      return valuesOf(entry, parts[0].value.toString()).some(found => same(found, parts[1].value));
    case 0x87:
      return value.toString().toLowerCase() === 'objectclass' || valuesOf(entry, value.toString()).length > 0;
    case 0xa4: {
      const pattern = children(parts[1].value).map(({ tag: kind, value: text }) => {
        const escaped = text.toString().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        return `${kind === 0x80 ? '^' : '.*'}${escaped}${kind === 0x82 ? '$' : ''}`;
      });
      return valuesOf(entry, parts[0].value.toString()).some(found => new RegExp(pattern.join(''), 'i').test(found.toString()));
    }
    default:
      return false;
  }
}

export const DIRECTORY_SERVICE = { dn: 'cn=vault,dc=corp,dc=test', password: 'service-password-1' };

export async function startDirectory(entries: DirectoryEntry[]) {
  const state = { entries, binds: [] as string[], searches: 0 };
  const sockets = new Set<net.Socket>();

  const answer = (operation: Tlv): Buffer[] => {
    const result = (tag: number, code: number) => write(tag, write(0x0a, Buffer.from([code])), write(0x04), write(0x04));
    if (operation.tag === 0x60) {
      const [, name, secret] = children(operation.value).map(({ value }) => value.toString());
      state.binds.push(name);
      const known = [DIRECTORY_SERVICE, ...state.entries].find(({ dn }) => dn.toLowerCase() === name.toLowerCase());
      // Like a real server: without a password everybody is let in as nobody in particular
      return [result(0x61, secret === '' || (known?.password !== undefined && known.password === secret) ? 0 : 49)];
    }
    if (operation.tag === 0x63) {
      state.searches++;
      const [base, scope, , , , , filter, wanted] = children(operation.value);
      const root = base.value.toString().toLowerCase();
      const found = state.entries.filter(entry => {
        const dn = entry.dn.toLowerCase();
        return (scope.value[0] === 0 ? dn === root : dn === root || dn.endsWith(`,${root}`)) && matches(entry, filter);
      });
      return [
        ...found.map(entry =>
          write(
            0x64,
            write(0x04, entry.dn),
            write(
              0x30,
              ...children(wanted.value).map(({ value: name }) =>
                write(0x30, write(0x04, name), write(0x31, ...valuesOf(entry, name.toString()).map(value => write(0x04, value)))),
              ),
            ),
          ),
        ),
        result(0x65, 0),
      ];
    }
    // StartTLS: this server has no certificate
    return operation.tag === 0x77 ? [result(0x78, 2)] : [];
  };

  const server = net.createServer(socket => {
    sockets.add(socket);
    let pending = Buffer.alloc(0);
    socket.on('error', () => undefined);
    socket.on('close', () => sockets.delete(socket));
    socket.on('data', chunk => {
      pending = Buffer.concat([pending, chunk]);
      for (let message = read(pending); message; message = read(pending)) {
        pending = pending.subarray(message.end);
        const [id, operation] = children(message.value);
        if (operation.tag === 0x42) return void socket.end();
        for (const part of answer(operation)) socket.write(write(0x30, write(0x02, id.value), part));
      }
    });
  });
  const url = `ldap://127.0.0.1:${await listen(server)}`;
  return {
    state,
    url,
    stop: () =>
      new Promise<void>(resolve => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}
