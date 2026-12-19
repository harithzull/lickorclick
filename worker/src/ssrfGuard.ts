import dns from 'node:dns/promises';
import net from 'node:net';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'host.docker.internal',
  'gateway.docker.internal',
  'kubernetes.default.svc',
]);

const BLOCKED_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
];

export function isBlockedIPv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

export function isBlockedIP(rawIP: string): boolean {
  const ip = rawIP.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  if (net.isIPv4(ip)) {
    return isBlockedIPv4(ip);
  }

  if (net.isIPv6(ip)) {
    // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if (ip.startsWith('::ffff:')) {
      const tail = ip.slice('::ffff:'.length);
      if (net.isIPv4(tail)) {
        return isBlockedIPv4(tail);
      }
      const hexParts = tail.split(':');
      if (hexParts.length === 2) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
          return isBlockedIPv4(ipv4);
        }
      }
      return true;
    }

    if (ip === '::' || ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') {
      return true;
    }
    const firstHextet = parseInt(ip.split(':')[0] || '0', 16);
    if (Number.isNaN(firstHextet)) return true;
    if ((firstHextet & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((firstHextet & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((firstHextet & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (ip.startsWith('2001:db8:') || ip.startsWith('2002:') || ip.startsWith('64:ff9b:')) {
      return true;
    }
    return false;
  }

  return true;
}

function parseExoticIPv4(host: string): string | null {
  if (!host || host.includes(':')) return null;
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const p of parts) {
    if (!p) return null;
    let val: number;
    if (/^0x[0-9a-f]+$/i.test(p)) {
      val = parseInt(p.slice(2), 16);
    } else if (/^0[0-7]+$/.test(p)) {
      val = parseInt(p.slice(1), 8);
    } else if (/^\d+$/.test(p)) {
      val = parseInt(p, 10);
    } else {
      return null;
    }
    if (!Number.isFinite(val) || val < 0) return null;
    nums.push(val);
  }

  let ipNum = 0;
  if (nums.length === 1) {
    if (nums[0] > 0xffffffff) return null;
    ipNum = nums[0];
  } else if (nums.length === 2) {
    if (nums[0] > 0xff || nums[1] > 0xffffff) return null;
    ipNum = ((nums[0] << 24) >>> 0) | nums[1];
  } else if (nums.length === 3) {
    if (nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff) return null;
    ipNum = ((nums[0] << 24) >>> 0) | (nums[1] << 16) | nums[2];
  } else {
    if (nums.some((n) => n > 0xff)) return null;
    ipNum = ((nums[0] << 24) >>> 0) | (nums[1] << 16) | (nums[2] << 8) | nums[3];
  }

  return [
    (ipNum >>> 24) & 255,
    (ipNum >>> 16) & 255,
    (ipNum >>> 8) & 255,
    ipNum & 255,
  ].join('.');
}

export function checkHostnameStatic(rawHost: string): { allowed: boolean; reason?: string } {
  const host = rawHost.trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!host) {
    return { allowed: false, reason: 'empty hostname' };
  }
  if (BLOCKED_HOSTNAMES.has(host)) {
    return { allowed: false, reason: `blocked internal hostname: ${host}` };
  }
  for (const suffix of BLOCKED_SUFFIXES) {
    if (host.endsWith(suffix)) {
      return { allowed: false, reason: `blocked internal suffix: ${host}` };
    }
  }
  if (net.isIP(host)) {
    if (isBlockedIP(host)) {
      return { allowed: false, reason: `blocked IP literal: ${host}` };
    }
    return { allowed: true };
  }
  const exotic = parseExoticIPv4(host);
  if (exotic && isBlockedIPv4(exotic)) {
    return { allowed: false, reason: `blocked encoded IP literal: ${host} (${exotic})` };
  }
  return { allowed: true };
}

export async function validateUrlForSandbox(
  rawUrl: string,
  lookupFn: (host: string) => Promise<Array<{ address: string }>> = (h) => dns.lookup(h, { all: true }),
): Promise<{ allowed: boolean; reason?: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: 'invalid URL' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: `blocked scheme: ${parsed.protocol}` };
  }

  const host = parsed.hostname;
  const staticCheck = checkHostnameStatic(host);
  if (!staticCheck.allowed) {
    return staticCheck;
  }

  const cleanHost = host.replace(/^\[|\]$/g, '');
  if (net.isIP(cleanHost) || parseExoticIPv4(cleanHost)) {
    return { allowed: true };
  }

  try {
    const records = await lookupFn(cleanHost);
    if (!records || records.length === 0) {
      return { allowed: false, reason: `no DNS records for ${cleanHost}` };
    }
    for (const rec of records) {
      if (isBlockedIP(rec.address)) {
        return { allowed: false, reason: `${cleanHost} resolved to blocked IP ${rec.address}` };
      }
    }
    return { allowed: true };
  } catch (err) {
    return { allowed: false, reason: `DNS lookup failed for ${cleanHost}: ${(err as Error).message}` };
  }
}
