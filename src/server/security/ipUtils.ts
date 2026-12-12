import net from 'node:net';

export interface ParsedCidr {
  family: 4 | 6;
  networkInt: bigint;
  prefixLength: number;
  normalized: string;
}

const IPV4_MAX_BITS = 32;
const IPV6_MAX_BITS = 128;

export function ipv4ToBigInt(ip: string): bigint | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return (
    (BigInt(parts[0]) << 24n) |
    (BigInt(parts[1]) << 16n) |
    (BigInt(parts[2]) << 8n) |
    BigInt(parts[3])
  );
}

export function ipv6ToBigInt(rawIp: string): bigint | null {
  const ip = rawIp.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (net.isIPv6(ip) === false) return null;

  // Handle IPv4-embedded IPv6 (e.g., ::ffff:127.0.0.1)
  let expanded = ip;
  const lastColon = ip.lastIndexOf(':');
  const tail = ip.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = ipv4ToBigInt(tail);
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    expanded = `${ip.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const sides = expanded.split('::');
  if (sides.length > 2) return null;

  const left = sides[0] ? sides[0].split(':') : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':') : [];

  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;

  const groups =
    sides.length === 2
      ? [...left, ...Array<string>(missing).fill('0'), ...right]
      : left;

  if (groups.length !== 8) return null;

  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return value;
}

export function extractMappedIpv4FromIpv6(rawIp: string): string | null {
  const v6 = ipv6ToBigInt(rawIp);
  if (v6 === null) return null;
  // ::ffff:0:0/96 => upper 96 bits == 0x0000...ffff
  const prefix = v6 >> 32n;
  if (prefix === 0xffffn) {
    const low = v6 & 0xffffffffn;
    return [
      Number((low >> 24n) & 0xffn),
      Number((low >> 16n) & 0xffn),
      Number((low >> 8n) & 0xffn),
      Number(low & 0xffn),
    ].join('.');
  }
  return null;
}

export function parseCidr(input: string): ParsedCidr | null {
  const trimmed = input.trim();
  const slashIdx = trimmed.indexOf('/');
  const ipPart = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const prefixPart = slashIdx === -1 ? null : trimmed.slice(slashIdx + 1);

  if (net.isIPv4(ipPart)) {
    const prefix = prefixPart === null ? 32 : Number(prefixPart);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > IPV4_MAX_BITS) return null;
    const ipInt = ipv4ToBigInt(ipPart);
    if (ipInt === null) return null;
    const shift = BigInt(IPV4_MAX_BITS - prefix);
    const mask = prefix === 0 ? 0n : ((1n << BigInt(IPV4_MAX_BITS)) - 1n) ^ ((1n << shift) - 1n);
    return {
      family: 4,
      networkInt: ipInt & mask,
      prefixLength: prefix,
      normalized: `${ipPart}/${prefix}`,
    };
  }

  const strippedV6 = ipPart.replace(/^\[|\]$/g, '');
  if (net.isIPv6(strippedV6)) {
    const prefix = prefixPart === null ? 128 : Number(prefixPart);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > IPV6_MAX_BITS) return null;
    const ipInt = ipv6ToBigInt(strippedV6);
    if (ipInt === null) return null;
    const shift = BigInt(IPV6_MAX_BITS - prefix);
    const mask = prefix === 0 ? 0n : ((1n << BigInt(IPV6_MAX_BITS)) - 1n) ^ ((1n << shift) - 1n);
    return {
      family: 6,
      networkInt: ipInt & mask,
      prefixLength: prefix,
      normalized: `${strippedV6.toLowerCase()}/${prefix}`,
    };
  }

  return null;
}

export function ipMatchesCidr(ip: string, cidrStr: string): boolean {
  const cidr = parseCidr(cidrStr);
  if (!cidr) return false;

  const cleanIp = ip.trim().replace(/^\[|\]$/g, '');
  if (cidr.family === 4) {
    let ipInt = ipv4ToBigInt(cleanIp);
    if (ipInt === null && net.isIPv6(cleanIp)) {
      const mapped = extractMappedIpv4FromIpv6(cleanIp);
      if (mapped) ipInt = ipv4ToBigInt(mapped);
    }
    if (ipInt === null) return false;
    const shift = BigInt(IPV4_MAX_BITS - cidr.prefixLength);
    const mask =
      cidr.prefixLength === 0
        ? 0n
        : ((1n << BigInt(IPV4_MAX_BITS)) - 1n) ^ ((1n << shift) - 1n);
    return (ipInt & mask) === cidr.networkInt;
  }

  const ipInt = ipv6ToBigInt(cleanIp);
  if (ipInt === null) return false;
  const shift = BigInt(IPV6_MAX_BITS - cidr.prefixLength);
  const mask =
    cidr.prefixLength === 0
      ? 0n
      : ((1n << BigInt(IPV6_MAX_BITS)) - 1n) ^ ((1n << shift) - 1n);
  return (ipInt & mask) === cidr.networkInt;
}

const RESTRICTED_IPV4_CIDRS: Array<{ cidr: string; label: string; isLoopback: boolean }> = [
  { cidr: '127.0.0.0/8', label: 'IPv4 Loopback', isLoopback: true },
  { cidr: '0.0.0.0/8', label: 'Unspecified / This-Network', isLoopback: false },
  { cidr: '10.0.0.0/8', label: 'RFC1918 Private Network (10/8)', isLoopback: false },
  { cidr: '172.16.0.0/12', label: 'RFC1918 Private Network (172.16/12)', isLoopback: false },
  { cidr: '192.168.0.0/16', label: 'RFC1918 Private Network (192.168/16)', isLoopback: false },
  { cidr: '169.254.0.0/16', label: 'Link-Local / Cloud Metadata (169.254/16)', isLoopback: false },
  { cidr: '100.64.0.0/10', label: 'Carrier-Grade NAT (100.64/10)', isLoopback: false },
  { cidr: '224.0.0.0/4', label: 'Multicast', isLoopback: false },
  { cidr: '240.0.0.0/4', label: 'Reserved / Future Use', isLoopback: false },
];

const RESTRICTED_IPV6_CIDRS: Array<{ cidr: string; label: string; isLoopback: boolean }> = [
  { cidr: '::1/128', label: 'IPv6 Loopback', isLoopback: true },
  { cidr: '::/128', label: 'IPv6 Unspecified', isLoopback: false },
  { cidr: 'fc00::/7', label: 'IPv6 Unique Local (fc00::/7)', isLoopback: false },
  { cidr: 'fe80::/10', label: 'IPv6 Link-Local (fe80::/10)', isLoopback: false },
  { cidr: 'ff00::/8', label: 'IPv6 Multicast', isLoopback: false },
];

export interface RestrictedIpCheck {
  restricted: boolean;
  isLoopback: boolean;
  reason: string | null;
}

/**
 * Classifies whether an IP address belongs to loopback, private, link-local,
 * cloud metadata, CGNAT, or multicast ranges (SSRF / DNS-rebinding protection).
 */
export function classifyRestrictedIp(rawIp: string): RestrictedIpCheck {
  const cleanIp = rawIp.trim().replace(/^\[|\]$/g, '');

  if (net.isIPv4(cleanIp)) {
    for (const range of RESTRICTED_IPV4_CIDRS) {
      if (ipMatchesCidr(cleanIp, range.cidr)) {
        return {
          restricted: true,
          isLoopback: range.isLoopback,
          reason: `${cleanIp} falls within ${range.label}`,
        };
      }
    }
    return { restricted: false, isLoopback: false, reason: null };
  }

  if (net.isIPv6(cleanIp)) {
    const mappedV4 = extractMappedIpv4FromIpv6(cleanIp);
    if (mappedV4) {
      const v4Check = classifyRestrictedIp(mappedV4);
      if (v4Check.restricted) {
        return {
          restricted: true,
          isLoopback: v4Check.isLoopback,
          reason: `${cleanIp} maps to restricted IPv4 (${v4Check.reason})`,
        };
      }
    }

    for (const range of RESTRICTED_IPV6_CIDRS) {
      if (ipMatchesCidr(cleanIp, range.cidr)) {
        return {
          restricted: true,
          isLoopback: range.isLoopback,
          reason: `${cleanIp} falls within ${range.label}`,
        };
      }
    }
    return { restricted: false, isLoopback: false, reason: null };
  }

  return { restricted: false, isLoopback: false, reason: null };
}

export function isRestrictedHostname(rawHost: string): RestrictedIpCheck {
  const host = rawHost.trim().toLowerCase().replace(/\.$/, '');
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return { restricted: true, isLoopback: true, reason: `${host} is a loopback hostname` };
  }
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host.endsWith('.internal') ||
    host.endsWith('.local')
  ) {
    return {
      restricted: true,
      isLoopback: false,
      reason: `${host} is an internal or cloud metadata hostname`,
    };
  }
  if (net.isIP(host.replace(/^\[|\]$/g, '')) !== 0) {
    return classifyRestrictedIp(host);
  }
  return { restricted: false, isLoopback: false, reason: null };
}
