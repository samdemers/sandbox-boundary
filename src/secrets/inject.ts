import type { IncomingHttpHeaders } from "node:http";
import type { SecretBinding, SecretRecord } from "../types.js";
import { SecretStore } from "./store.js";

export interface InjectionResult {
  allowed: boolean;
  reason?: string;
  injectedIds: string[];
  headers: Record<string, string | string[]>;
  path: string;
  body: Buffer;
  alert?: boolean;
}

const PLACEHOLDER_GLOBAL = /sbx_secret_[A-Za-z0-9_]+/g;

function collectPlaceholders(text: string): string[] {
  return [...text.matchAll(PLACEHOLDER_GLOBAL)].map((match) => match[0]);
}

function headersToRecord(headers: IncomingHttpHeaders | Record<string, string | string[]>): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value !== undefined) {
      out[key] = value;
    }
  }
  return out;
}

function applyBinding(
  headers: Record<string, string | string[]>,
  url: URL,
  binding: SecretBinding,
  value: string,
): void {
  switch (binding.inject) {
    case "bearer":
      headers.authorization = `Bearer ${value}`;
      break;
    case "basic": {
      const username = binding.basicUsername ?? "";
      headers.authorization = `Basic ${Buffer.from(`${username}:${value}`, "utf8").toString("base64")}`;
      break;
    }
    case "header": {
      const name = (binding.headerName ?? "authorization").toLowerCase();
      headers[name] = value;
      break;
    }
    case "query": {
      url.searchParams.set(binding.queryParam ?? "access_token", value);
      break;
    }
  }
}

function replaceAll(haystack: string, placeholder: string, value: string): string {
  return haystack.split(placeholder).join(value);
}

export function injectSecrets(options: {
  store: SecretStore;
  host: string;
  pathWithQuery: string;
  headers: IncomingHttpHeaders | Record<string, string | string[]>;
  body: Buffer;
}): InjectionResult {
  const headers = headersToRecord(options.headers);
  const url = new URL(options.pathWithQuery, "http://placeholder.local");
  let bodyText: string | undefined;
  const contentType = String(headers["content-type"] ?? "");
  const bodyLooksText =
    options.body.length > 0 &&
    (contentType.includes("json") ||
      contentType.includes("text") ||
      contentType.includes("xml") ||
      contentType.includes("x-www-form-urlencoded") ||
      contentType === "");
  if (bodyLooksText) {
    bodyText = options.body.toString("utf8");
  }

  const found = new Set<string>();
  for (const value of Object.values(headers)) {
    const text = Array.isArray(value) ? value.join(",") : value;
    for (const placeholder of collectPlaceholders(text)) {
      found.add(placeholder);
    }
  }
  for (const placeholder of collectPlaceholders(options.pathWithQuery)) {
    found.add(placeholder);
  }
  if (bodyText) {
    for (const placeholder of collectPlaceholders(bodyText)) {
      found.add(placeholder);
    }
  }

  const injectedIds: string[] = [];
  for (const placeholder of found) {
    const secret = options.store.getByPlaceholder(placeholder);
    if (!secret) {
      return {
        allowed: false,
        reason: `unknown secret placeholder ${placeholder}`,
        injectedIds,
        headers,
        path: `${url.pathname}${url.search}`,
        body: options.body,
        alert: true,
      };
    }
    const binding = options.store.bindingAllows(secret, options.host, url.pathname);
    if (!binding) {
      return {
        allowed: false,
        reason: `secret placeholder ${placeholder} is not bound to ${options.host}${url.pathname}`,
        injectedIds,
        headers,
        path: `${url.pathname}${url.search}`,
        body: options.body,
        alert: true,
      };
    }

    for (const [key, value] of Object.entries(headers)) {
      if (Array.isArray(value)) {
        headers[key] = value.map((item) => replaceAll(item, placeholder, secret.value));
      } else {
        headers[key] = replaceAll(value, placeholder, secret.value);
      }
    }
    const nextPath = replaceAll(`${url.pathname}${url.search}`, placeholder, encodeURIComponent(secret.value));
    const replacedUrl = new URL(nextPath, "http://placeholder.local");
    url.pathname = replacedUrl.pathname;
    url.search = replacedUrl.search;
    if (bodyText) {
      bodyText = replaceAll(bodyText, placeholder, secret.value);
    }
    applyBinding(headers, url, binding, secret.value);
    injectedIds.push(secret.id);
  }

  return {
    allowed: true,
    injectedIds,
    headers,
    path: `${url.pathname}${url.search}`,
    body: bodyText !== undefined ? Buffer.from(bodyText, "utf8") : options.body,
  };
}

export function findSecretByPlaceholder(store: SecretStore, placeholder: string): SecretRecord | undefined {
  return store.getByPlaceholder(placeholder);
}
