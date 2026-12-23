import type { IncomingHttpHeaders } from "node:http";
import type { SecretStore } from "./store.js";

const MIN_SECRET_LENGTH = 4;

export interface RedactionResult {
  body: Buffer;
  headers: Record<string, string | string[]>;
  redactedIds: string[];
  textPreview: string;
}

function redactText(text: string, store: SecretStore): { text: string; ids: string[] } {
  let next = text;
  const ids: string[] = [];
  for (const secret of store.all()) {
    if (secret.value.length < MIN_SECRET_LENGTH) {
      continue;
    }
    if (next.includes(secret.value)) {
      next = next.split(secret.value).join(`[REDACTED:${secret.id}]`);
      ids.push(secret.id);
    }
  }
  return { text: next, ids };
}

export function redactSecrets(
  store: SecretStore | undefined,
  body: Buffer,
  headers: IncomingHttpHeaders | Record<string, string | string[]>,
): RedactionResult {
  const outHeaders: Record<string, string | string[]> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value !== undefined) {
      outHeaders[key] = value;
    }
  }
  if (!store) {
    return { body, headers: outHeaders, redactedIds: [], textPreview: body.toString("utf8") };
  }

  const ids = new Set<string>();
  for (const [key, value] of Object.entries(outHeaders)) {
    if (Array.isArray(value)) {
      outHeaders[key] = value.map((item) => {
        const redacted = redactText(item, store);
        redacted.ids.forEach((id) => ids.add(id));
        return redacted.text;
      });
    } else {
      const redacted = redactText(value, store);
      redacted.ids.forEach((id) => ids.add(id));
      outHeaders[key] = redacted.text;
    }
  }

  const bodyText = body.toString("utf8");
  const redactedBody = redactText(bodyText, store);
  redactedBody.ids.forEach((id) => ids.add(id));
  const nextBody = redactedBody.ids.length > 0 ? Buffer.from(redactedBody.text, "utf8") : body;

  return {
    body: nextBody,
    headers: outHeaders,
    redactedIds: [...ids],
    textPreview: redactedBody.text,
  };
}

export function redactString(store: SecretStore | undefined, text: string): string {
  if (!store) {
    return text;
  }
  return redactText(text, store).text;
}
