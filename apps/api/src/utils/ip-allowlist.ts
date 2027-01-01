import net from 'net';
import type { Request } from 'express';
import { ipKeyGenerator } from 'express-rate-limit';

/**
 * Normalize an IP address string:
 * - Takes the first entry if comma-separated (X-Forwarded-For)
 * - Strips IPv6 zone suffixes (e.g. %eth0)
 * - Unwraps IPv4-mapped IPv6 addresses (e.g. ::ffff:192.168.1.11 -> 192.168.1.11)
 */
export function normalizeClientIp(rawIp: string | undefined | null): string {
  if (!rawIp) return '';
  let ip = String(rawIp).split(',')[0].trim();
  if (!ip) return '';

  // Strip IPv6 bracket wrapper & optional port if present (e.g. [::1]:8081)
  if (ip.startsWith('[')) {
    const endBracket = ip.indexOf(']');
    if (endBracket > 0) {
      ip = ip.slice(1, endBracket);
    }
  } else {
    // Strip IPv4:port (single colon)
    const firstColon = ip.indexOf(':');
    const lastColon = ip.lastIndexOf(':');
    if (firstColon > 0 && firstColon === lastColon && net.isIPv4(ip.slice(0, firstColon))) {
      ip = ip.slice(0, firstColon);
    }
  }

  const zoneIdx = ip.indexOf('%');
  if (zoneIdx > 0) {
    ip = ip.slice(0, zoneIdx);
  }

  if (ip.toLowerCase().startsWith('::ffff:')) {
    const maybeV4 = ip.slice(7);
    if (net.isIPv4(maybeV4)) return maybeV4;
  }

  return ip;
}

export function extractRequestClientIp(req: Request): string {
  const candidate = req.ip || req.socket?.remoteAddress || '';
  return normalizeClientIp(candidate);
}

/**
 * What the limits per client are counted by. With IPv6 a client has a whole /64 network, and could
 * otherwise use another address for every attempt.
 */
export function clientNetwork(req: Request): string {
  return ipKeyGenerator(extractRequestClientIp(req) || 'unknown', 64);
}

export function parseAllowlistEntries(raw: string | string[] | undefined | null): string[] {
  const items = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
      ? raw.split(/[\n,;]+/)
      : [];

  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    const cleaned = String(item || '').trim();
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
  }
  return out;
}

export function validateIpOrCidr(entry: string): { valid: boolean; normalized?: string; error?: string } {
  const trimmed = entry.trim();
  if (!trimmed) {
    return { valid: false, error: 'Empty IP/CIDR entry' };
  }

  if (!trimmed.includes('/')) {
    const normalized = normalizeClientIp(trimmed);
    const ver = net.isIP(normalized);
    if (ver === 0) {
      return { valid: false, error: `Invalid IP address: "${trimmed}"` };
    }
    return { valid: true, normalized };
  }

  const parts = trimmed.split('/');
  if (parts.length !== 2) {
    return { valid: false, error: `Invalid CIDR notation: "${trimmed}"` };
  }

  const ipPart = normalizeClientIp(parts[0]);
  const prefixStr = parts[1].trim();
  if (!/^\d+$/.test(prefixStr)) {
    return { valid: false, error: `Invalid CIDR prefix: "${trimmed}"` };
  }

  const prefix = Number(prefixStr);
  const ver = net.isIP(ipPart);
  if (ver === 4) {
    if (prefix < 0 || prefix > 32) {
      return { valid: false, error: `IPv4 CIDR prefix must be 0..32: "${trimmed}"` };
    }
    return { valid: true, normalized: `${ipPart}/${prefix}` };
  }
  if (ver === 6) {
    if (prefix < 0 || prefix > 128) {
      return { valid: false, error: `IPv6 CIDR prefix must be 0..128: "${trimmed}"` };
    }
    return { valid: true, normalized: `${ipPart}/${prefix}` };
  }

  return { valid: false, error: `Invalid CIDR base IP: "${trimmed}"` };
}

export function validateAllowlist(entries: string[]): {
  valid: boolean;
  invalid: string[];
  normalized: string[];
} {
  const invalid: string[] = [];
  const normalized: string[] = [];
  const seen = new Set<string>();

  for (const entry of entries) {
    const check = validateIpOrCidr(entry);
    if (!check.valid || !check.normalized) {
      invalid.push(check.error || entry);
    } else if (!seen.has(check.normalized)) {
      seen.add(check.normalized);
      normalized.push(check.normalized);
    }
  }

  return { valid: invalid.length === 0, invalid, normalized };
}

export function isIpAllowed(clientIpRaw: string | undefined | null, allowlist: string[]): boolean {
  if (!allowlist || allowlist.length === 0) return true;
  const clientIp = normalizeClientIp(clientIpRaw);
  const clientVer = net.isIP(clientIp);
  if (clientVer === 0) return false;

  const blockList = new net.BlockList();
  for (const rawEntry of allowlist) {
    const check = validateIpOrCidr(rawEntry);
    if (!check.valid || !check.normalized) continue;
    const norm = check.normalized;
    if (norm.includes('/')) {
      const [baseIp, prefixStr] = norm.split('/');
      const ver = net.isIP(baseIp);
      if (ver === 4) blockList.addSubnet(baseIp, Number(prefixStr), 'ipv4');
      else if (ver === 6) blockList.addSubnet(baseIp, Number(prefixStr), 'ipv6');
    } else {
      const ver = net.isIP(norm);
      if (ver === 4) blockList.addAddress(norm, 'ipv4');
      else if (ver === 6) blockList.addAddress(norm, 'ipv6');
    }
  }

  const matched = blockList.check(clientIp, clientVer === 4 ? 'ipv4' : 'ipv6');
  if (matched) return true;

  // Treat IPv4/IPv6 loopback peers interchangeably when explicitly whitelisted
  if (clientIp === '::1' && blockList.check('127.0.0.1', 'ipv4')) return true;
  if (clientIp === '127.0.0.1' && blockList.check('::1', 'ipv6')) return true;

  return false;
}

const TRUSTED_PROXY_PRESETS = new Map([
  ['loopback', ['127.0.0.0/8', '::1/128']],
  ['linklocal', ['169.254.0.0/16', 'fe80::/10']],
  ['uniquelocal', ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']],
]);

export function validateTrustedProxyList(raw: string): {
  valid: boolean;
  invalid: string[];
  normalized: string[];
} {
  const tokens = parseAllowlistEntries(raw);
  const invalid: string[] = [];
  const normalized: string[] = [];
  const seen = new Set<string>();

  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (TRUSTED_PROXY_PRESETS.has(lower) || lower === 'all' || lower === '*') {
      const canonical = lower === '*' ? 'all' : lower;
      if (!seen.has(canonical)) {
        seen.add(canonical);
        normalized.push(canonical);
      }
      continue;
    }
    const check = validateIpOrCidr(token);
    if (!check.valid || !check.normalized) {
      invalid.push(check.error || token);
    } else if (!seen.has(check.normalized)) {
      seen.add(check.normalized);
      normalized.push(check.normalized);
    }
  }

  return { valid: invalid.length === 0, invalid, normalized };
}

export function isTrustedProxyIp(remoteIpRaw: string | undefined | null, settingRaw: string): boolean {
  const tokens = parseAllowlistEntries(settingRaw || 'loopback');
  if (tokens.length === 0) return false;
  const expanded: string[] = [];
  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower === 'all' || lower === '*') return true;
    expanded.push(...(TRUSTED_PROXY_PRESETS.get(lower) ?? [token]));
  }
  return isIpAllowed(remoteIpRaw, expanded);
}
