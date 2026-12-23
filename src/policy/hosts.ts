const HOST_PATTERN = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const IPV4_PATTERN = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function normalizeHost(host: string): string {
  return host.trim().replace(/\.$/, "").toLowerCase();
}

export function isValidHostPattern(pattern: string): boolean {
  const value = normalizeHost(pattern);
  if (!value || value === "*") {
    return false;
  }
  if (value.includes(":")) {
    return true;
  }
  if (IPV4_PATTERN.test(value)) {
    return value.split(".").every((octet) => {
      const n = Number(octet);
      return n >= 0 && n <= 255;
    });
  }
  return HOST_PATTERN.test(value);
}

export function hostMatches(pattern: string, host: string): boolean {
  const normalizedPattern = normalizeHost(pattern);
  const normalizedHost = normalizeHost(host);
  if (normalizedPattern.startsWith("*.")) {
    const suffix = normalizedPattern.slice(1);
    return normalizedHost.endsWith(suffix) && normalizedHost !== normalizedPattern.slice(2);
  }
  return normalizedPattern === normalizedHost;
}

export function pathMatchesPrefix(path: string, prefix: string): boolean {
  const normalizedPath = path.split("?")[0] || "/";
  if (prefix === "/") {
    return normalizedPath.startsWith("/");
  }
  if (normalizedPath === prefix) {
    return true;
  }
  const withSlash = prefix.endsWith("/") ? prefix : `${prefix}/`;
  return normalizedPath.startsWith(withSlash);
}

export function methodAllowed(allowed: string[] | undefined, method: string): boolean {
  if (!allowed || allowed.length === 0) {
    return true;
  }
  const upper = method.toUpperCase();
  return allowed.some((item) => item.toUpperCase() === upper);
}

export function portAllowed(allowed: number[] | undefined, port: number): boolean {
  const ports = allowed && allowed.length > 0 ? allowed : [80, 443];
  return ports.includes(port);
}

export function protocolAllowed(
  allowed: Array<"http" | "https"> | undefined,
  protocol: "http" | "https",
): boolean {
  if (!allowed || allowed.length === 0) {
    return true;
  }
  return allowed.includes(protocol);
}
