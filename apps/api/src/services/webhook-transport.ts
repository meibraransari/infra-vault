/**
 * Outgoing webhook requests.
 *
 * The address is resolved once, checked, and then used for the connection itself. A name that
 * answers with a public address during the check and a private one afterwards gains nothing.
 */

import dns from 'dns/promises';
import http from 'http';
import https from 'https';
import net from 'net';
import { classifyAddress, ResolvedAddress } from '../utils/address-rules';

export type { ResolvedAddress };

export interface WebhookRequest {
  url: URL;
  address: ResolvedAddress;
  headers: Record<string, string>;
  body: string;
  signal: AbortSignal;
}

export interface WebhookNetwork {
  resolve: (hostname: string) => Promise<ResolvedAddress[]>;
  send: (request: WebhookRequest) => Promise<{ status: number }>;
}

export class WebhookTargetError extends Error {}

const TIMEOUT_MS = 5000;

function isAllowedAddress(address: ResolvedAddress, allowInternal: boolean): boolean {
  const kind = classifyAddress(address);
  return kind === 'public' || (allowInternal && kind === 'private');
}

export const systemNetwork: WebhookNetwork = {
  resolve: async hostname => (await dns.lookup(hostname, { all: true })) as ResolvedAddress[],

  send: ({ url, address, headers, body, signal }) =>
    new Promise((resolve, reject) => {
      const client = url.protocol === 'https:' ? https : http;
      const request = client.request(
        url,
        {
          method: 'POST',
          headers: { ...headers, 'Content-Length': Buffer.byteLength(body).toString() },
          agent: false,
          signal,
          // Connect to the address that was checked instead of asking DNS again
          lookup: (_hostname, options, callback) => {
            if (options.all) {
              (callback as unknown as (err: null, addresses: ResolvedAddress[]) => void)(null, [address]);
            } else {
              callback(null, address.address, address.family);
            }
          },
        },
        response => {
          resolve({ status: response.statusCode || 0 });
          // Only the status matters. The body is neither read nor are redirects followed.
          response.destroy();
        },
      );
      request.on('error', reject);
      request.end(body);
    }),
};

/** Parse and check a target, and return the addresses it may be contacted on. */
export async function resolveWebhookTarget(
  rawUrl: string,
  allowInternal: boolean,
  network: WebhookNetwork = systemNetwork,
): Promise<{ url: URL; addresses: ResolvedAddress[] }> {
  let url: URL;
  try {
    url = new URL(rawUrl.trim());
  } catch {
    throw new WebhookTargetError('Invalid webhook URL');
  }
  if (url.username || url.password) {
    throw new WebhookTargetError('Webhook URLs must not contain a user name or password');
  }
  if (url.protocol !== 'https:' && !(allowInternal && url.protocol === 'http:')) {
    throw new WebhookTargetError('Webhook URLs must use https');
  }

  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === 'metadata.google.internal') {
    throw new WebhookTargetError('Disallowed webhook URL');
  }
  if (!allowInternal && (hostname.endsWith('.internal') || hostname.endsWith('.local'))) {
    throw new WebhookTargetError('Disallowed webhook URL');
  }

  const family = net.isIP(hostname);
  let addresses: ResolvedAddress[];
  try {
    addresses = family ? [{ address: hostname, family: family as 4 | 6 }] : await network.resolve(hostname);
  } catch {
    throw new WebhookTargetError('The webhook host name could not be resolved');
  }
  if (addresses.length === 0 || !addresses.every(address => isAllowedAddress(address, allowInternal))) {
    throw new WebhookTargetError('Disallowed webhook URL (resolves to a private or reserved address)');
  }
  return { url, addresses };
}

/** Send one request. The time limit covers name resolution as well. */
export async function postWebhook(
  rawUrl: string,
  options: { headers: Record<string, string>; body: string; allowInternal: boolean },
  network: WebhookNetwork = systemNetwork,
): Promise<{ status: number }> {
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      reject(new WebhookTargetError('The webhook receiver did not answer in time'));
      controller.abort();
    }, TIMEOUT_MS);
  });
  const deliver = async () => {
    const { url, addresses } = await resolveWebhookTarget(rawUrl, options.allowInternal, network);
    return network.send({
      url,
      address: addresses[0],
      headers: options.headers,
      body: options.body,
      signal: controller.signal,
    });
  };
  const delivery = deliver();
  delivery.catch(() => undefined); // the race below reports the first outcome
  try {
    return await Promise.race([delivery, timeout]);
  } finally {
    clearTimeout(timer);
  }
}
