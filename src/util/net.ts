import { isIP } from "node:net";

export interface ParsedHostPort {
  host: string;
  port: number;
}

export function stripBrackets(host: string): string {
  if (host.startsWith("[") && host.endsWith("]")) {
    return host.slice(1, -1);
  }
  return host;
}

export function parseHostPort(value: string, defaultPort: number): ParsedHostPort {
  const trimmed = value.trim();
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    if (end === -1) {
      throw new Error(`Invalid IPv6 host:port value: ${value}`);
    }
    const host = trimmed.slice(1, end);
    const rest = trimmed.slice(end + 1);
    if (!rest) {
      return { host, port: defaultPort };
    }
    if (!rest.startsWith(":")) {
      throw new Error(`Invalid IPv6 host:port value: ${value}`);
    }
    const port = Number(rest.slice(1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid port in ${value}`);
    }
    return { host, port };
  }

  const colonCount = (trimmed.match(/:/g) ?? []).length;
  if (colonCount === 1) {
    const [host, portText] = trimmed.split(":");
    const port = Number(portText);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid host:port value: ${value}`);
    }
    return { host, port };
  }

  if (colonCount > 1 && isIP(trimmed) === 6) {
    return { host: trimmed, port: defaultPort };
  }

  if (!trimmed) {
    throw new Error("Host is empty");
  }
  return { host: trimmed, port: defaultPort };
}

export function formatDestination(protocol: string, host: string, port: number, path: string): string {
  const hostPart = isIP(host) === 6 ? `[${host}]` : host;
  return `${protocol}://${hostPart}:${port}${path}`;
}

export function hostnameFromHeader(hostHeader: string | undefined, fallbackPort: number): ParsedHostPort | undefined {
  if (!hostHeader) {
    return undefined;
  }
  try {
    return parseHostPort(hostHeader, fallbackPort);
  } catch {
    return undefined;
  }
}
