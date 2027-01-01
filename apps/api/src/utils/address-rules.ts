/**
 * Which addresses requests from this server may reach. Used for webhooks and for identity providers,
 * whose addresses are entered by people who must not get to look around in the server's network.
 */

import net from 'net';

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

export type AddressKind = 'public' | 'private' | 'loopback' | 'forbidden';

function blockList(ranges: string[]): net.BlockList {
  const list = new net.BlockList();
  for (const range of ranges) {
    const [address, prefix] = range.split('/');
    list.addSubnet(address, Number(prefix), net.isIPv6(address) ? 'ipv6' : 'ipv4');
  }
  return list;
}

const LOOPBACK = blockList(['127.0.0.0/8', '::1/128']);

/** Cloud metadata, multicast, reserved, documentation and translated ranges. */
const FORBIDDEN = blockList([
  '0.0.0.0/8',
  '169.254.0.0/16',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '::/96',
  '64:ff9b::/96',
  '64:ff9b:1::/48',
  '100::/64',
  '2001::/23',
  '2001:db8::/32',
  '2002::/16',
  'fe80::/10',
  'fec0::/10',
  'ff00::/8',
  // The metadata address of AWS inside the otherwise private range below
  'fd00:ec2::/32',
]);

/** Company networks. Reachable only when an administrator allows it. */
const PRIVATE = blockList(['10.0.0.0/8', '100.64.0.0/10', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']);

export function classifyAddress({ address, family }: ResolvedAddress): AddressKind {
  // An IPv4 address written as IPv6 is judged by the IPv4 rules
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address)?.[1];
  const [value, type] = mapped ? [mapped, 'ipv4' as const] : [address, family === 6 ? ('ipv6' as const) : ('ipv4' as const)];
  if (!net.isIP(value)) return 'forbidden';
  if (LOOPBACK.check(value, type)) return 'loopback';
  if (FORBIDDEN.check(value, type)) return 'forbidden';
  return PRIVATE.check(value, type) ? 'private' : 'public';
}
