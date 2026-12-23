import { isIP } from "node:net";
import type { SsrfPolicy } from "../types.js";

export interface AddressClass {
  loopback: boolean;
  privateNetwork: boolean;
  linkLocal: boolean;
  metadata: boolean;
  uniqueLocalIpv6: boolean;
  unspecified: boolean;
  multicast: boolean;
  reserved: boolean;
}

const METADATA_V4 = new Set(["169.254.169.254", "169.254.170.2"]);
const METADATA_V6 = new Set(["fd00:ec2::254"]);

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map((part) => Number(part));
  return (((parts[0] ?? 0) << 24) >>> 0) + ((parts[1] ?? 0) << 16) + ((parts[2] ?? 0) << 8) + (parts[3] ?? 0);
}

function inCidrV4(ip: string, base: string, bits: number): boolean {
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

function expandIpv6(ip: string): string {
  const lower = ip.toLowerCase();
  if (lower.includes(".")) {
    const lastColon = lower.lastIndexOf(":");
    const v4 = lower.slice(lastColon + 1);
    const head = lower.slice(0, lastColon + 1);
    const parts = v4.split(".").map((part) => Number(part));
    const hi = (((parts[0] ?? 0) << 8) + (parts[1] ?? 0)).toString(16);
    const lo = (((parts[2] ?? 0) << 8) + (parts[3] ?? 0)).toString(16);
    return expandIpv6(`${head}${hi}:${lo}`);
  }
  const [left, right] = lower.split("::");
  const leftParts = left ? left.split(":") : [];
  const rightParts = right ? right.split(":") : [];
  const missing = 8 - leftParts.length - rightParts.length;
  const filled = [...leftParts, ...Array(Math.max(missing, 0)).fill("0"), ...rightParts];
  return filled.map((part) => part.padStart(4, "0")).join(":");
}

function ipv6Hextets(ip: string): number[] {
  return expandIpv6(ip).split(":").map((part) => Number.parseInt(part, 16));
}

export function unwrapMappedIpv4(ip: string): string {
  const version = isIP(ip);
  if (version === 4) {
    return ip;
  }
  if (version !== 6) {
    return ip;
  }
  const expanded = expandIpv6(ip);
  if (expanded.startsWith("0000:0000:0000:0000:0000:ffff:")) {
    const last = expanded.slice(-9).split(":");
    const hi = Number.parseInt(last[0] ?? "0", 16);
    const lo = Number.parseInt(last[1] ?? "0", 16);
    return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  }
  return ip;
}

export function classifyAddress(rawIp: string): AddressClass {
  const ip = unwrapMappedIpv4(rawIp);
  const version = isIP(ip);

  const empty: AddressClass = {
    loopback: false,
    privateNetwork: false,
    linkLocal: false,
    metadata: false,
    uniqueLocalIpv6: false,
    unspecified: false,
    multicast: false,
    reserved: false,
  };

  if (version === 4) {
    return {
      loopback: inCidrV4(ip, "127.0.0.0", 8),
      privateNetwork:
        inCidrV4(ip, "10.0.0.0", 8) ||
        inCidrV4(ip, "172.16.0.0", 12) ||
        inCidrV4(ip, "192.168.0.0", 16) ||
        inCidrV4(ip, "100.64.0.0", 10),
      linkLocal: inCidrV4(ip, "169.254.0.0", 16),
      metadata: METADATA_V4.has(ip),
      uniqueLocalIpv6: false,
      unspecified: ip === "0.0.0.0" || inCidrV4(ip, "0.0.0.0", 8),
      multicast: inCidrV4(ip, "224.0.0.0", 4),
      reserved: inCidrV4(ip, "240.0.0.0", 4) || ip === "255.255.255.255",
    };
  }

  if (version === 6) {
    const parts = ipv6Hextets(ip);
    const first = parts[0] ?? 0;
    const metadata = METADATA_V6.has(ip.toLowerCase()) || METADATA_V6.has(expandIpv6(ip));
    return {
      loopback: expandIpv6(ip) === "0000:0000:0000:0000:0000:0000:0000:0001",
      privateNetwork: false,
      linkLocal: (first & 0xffc0) === 0xfe80,
      metadata,
      uniqueLocalIpv6: (first & 0xfe00) === 0xfc00,
      unspecified: expandIpv6(ip) === "0000:0000:0000:0000:0000:0000:0000:0000",
      multicast: (first & 0xff00) === 0xff00,
      reserved: false,
    };
  }

  return empty;
}

export function isBlockedAddress(ip: string, policy: SsrfPolicy = {}): { blocked: boolean; reason?: string } {
  const info = classifyAddress(ip);
  if (info.unspecified || info.multicast || info.reserved) {
    return { blocked: true, reason: `destination address ${ip} is not a unicast public address` };
  }
  if (info.metadata && !policy.allowMetadata) {
    return { blocked: true, reason: `destination address ${ip} is a cloud metadata endpoint` };
  }
  if (info.loopback && !policy.allowLoopback && !policy.allowPrivateNetworks) {
    return { blocked: true, reason: `destination address ${ip} is loopback` };
  }
  if (info.linkLocal && !policy.allowLinkLocal && !policy.allowPrivateNetworks) {
    return { blocked: true, reason: `destination address ${ip} is link-local` };
  }
  if (info.privateNetwork && !policy.allowPrivateNetworks) {
    return { blocked: true, reason: `destination address ${ip} is a private network address` };
  }
  if (info.uniqueLocalIpv6 && !policy.allowUniqueLocalIpv6 && !policy.allowPrivateNetworks) {
    return { blocked: true, reason: `destination address ${ip} is an IPv6 unique-local address` };
  }
  return { blocked: false };
}

export function mergeSsrfPolicy(base: SsrfPolicy | undefined, allowPrivateNetworks: boolean): SsrfPolicy {
  return {
    allowPrivateNetworks: Boolean(base?.allowPrivateNetworks || allowPrivateNetworks),
    allowLoopback: Boolean(base?.allowLoopback || allowPrivateNetworks),
    allowLinkLocal: Boolean(base?.allowLinkLocal || allowPrivateNetworks),
    allowMetadata: Boolean(base?.allowMetadata),
    allowUniqueLocalIpv6: Boolean(base?.allowUniqueLocalIpv6 || allowPrivateNetworks),
  };
}
