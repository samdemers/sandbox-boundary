import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { SecretStoreError } from "../errors.js";
import type { PublicSecretRecord, SecretBinding, SecretRecord } from "../types.js";
import { hostMatches, pathMatchesPrefix } from "../policy/hosts.js";
import { decryptJson, encryptJson, newSalt, resolveKey, type EncryptedBlob, type KeyMaterial } from "./crypto.js";

const PLACEHOLDER_RE = /^sbx_secret_[A-Za-z0-9_]+$/;
const ID_RE = /^[A-Za-z0-9_]+$/;

export interface SecretStoreOptions {
  mode: "memory" | "file";
  filePath?: string;
  key?: KeyMaterial;
}

interface StorePayload {
  secrets: SecretRecord[];
}

function placeholderFor(id: string): string {
  return `sbx_secret_${id}`;
}

function validateBinding(binding: SecretBinding, path: string): void {
  if (!binding.host || typeof binding.host !== "string") {
    throw new SecretStoreError(`${path}.host is required`);
  }
  if (!["header", "bearer", "basic", "query"].includes(binding.inject)) {
    throw new SecretStoreError(`${path}.inject must be header, bearer, basic, or query`);
  }
  if (binding.inject === "header" && !binding.headerName) {
    throw new SecretStoreError(`${path}.headerName is required for header injection`);
  }
  if (binding.inject === "query" && !binding.queryParam) {
    throw new SecretStoreError(`${path}.queryParam is required for query injection`);
  }
}

export class SecretStore {
  private readonly options: SecretStoreOptions;
  private secrets = new Map<string, SecretRecord>();
  private unlocked = false;

  constructor(options: SecretStoreOptions) {
    this.options = options;
    if (options.mode === "memory") {
      this.unlocked = true;
    }
  }

  static memory(initial: SecretRecord[] = []): SecretStore {
    const store = new SecretStore({ mode: "memory" });
    for (const secret of initial) {
      store.secrets.set(secret.id, secret);
    }
    return store;
  }

  async init(): Promise<void> {
    if (this.options.mode === "memory") {
      this.unlocked = true;
      return;
    }
    if (!this.options.filePath) {
      throw new SecretStoreError("file-backed secret store requires filePath");
    }
    await mkdir(dirname(this.options.filePath), { recursive: true });
    this.secrets.clear();
    await this.persist();
    this.unlocked = true;
  }

  async load(): Promise<void> {
    if (this.options.mode === "memory") {
      this.unlocked = true;
      return;
    }
    if (!this.options.filePath) {
      throw new SecretStoreError("file-backed secret store requires filePath");
    }
    const text = await readFile(this.options.filePath, "utf8");
    let blob: EncryptedBlob;
    try {
      blob = JSON.parse(text) as EncryptedBlob;
    } catch {
      throw new SecretStoreError("secret store file is not valid JSON");
    }
    if (blob.version !== 1 || !blob.iv || !blob.tag || !blob.ciphertext) {
      throw new SecretStoreError("secret store file has an unsupported format");
    }
    const salt = blob.salt ? Buffer.from(blob.salt, "base64") : Buffer.alloc(0);
    const key = await resolveKey(this.options.key ?? {}, salt, blob.kdf);
    const payload = decryptJson(blob, key) as StorePayload;
    if (!payload || !Array.isArray(payload.secrets)) {
      throw new SecretStoreError("decrypted secret store payload is invalid");
    }
    this.secrets.clear();
    for (const secret of payload.secrets) {
      this.secrets.set(secret.id, secret);
    }
    this.unlocked = true;
  }

  list(): PublicSecretRecord[] {
    this.assertUnlocked();
    return [...this.secrets.values()].map((secret) => {
      const pub: PublicSecretRecord = {
        id: secret.id,
        placeholder: secret.placeholder,
        bindings: secret.bindings,
      };
      if (secret.envName) {
        pub.envName = secret.envName;
      }
      return pub;
    });
  }

  get(id: string): SecretRecord | undefined {
    this.assertUnlocked();
    return this.secrets.get(id);
  }

  getByPlaceholder(placeholder: string): SecretRecord | undefined {
    this.assertUnlocked();
    return [...this.secrets.values()].find((secret) => secret.placeholder === placeholder);
  }

  all(): SecretRecord[] {
    this.assertUnlocked();
    return [...this.secrets.values()];
  }

  placeholders(): string[] {
    return this.all().map((secret) => secret.placeholder);
  }

  values(): string[] {
    return this.all().map((secret) => secret.value);
  }

  async set(record: Omit<SecretRecord, "placeholder"> & { placeholder?: string }): Promise<SecretRecord> {
    this.assertUnlocked();
    if (!ID_RE.test(record.id)) {
      throw new SecretStoreError("secret id must match [A-Za-z0-9_]+");
    }
    if (!record.value) {
      throw new SecretStoreError("secret value must be non-empty");
    }
    if (!Array.isArray(record.bindings) || record.bindings.length === 0) {
      throw new SecretStoreError("secret requires at least one destination binding");
    }
    record.bindings.forEach((binding, index) => validateBinding(binding, `bindings[${index}]`));
    const stored: SecretRecord = {
      id: record.id,
      placeholder: record.placeholder ?? placeholderFor(record.id),
      value: record.value,
      bindings: record.bindings,
    };
    if (!PLACEHOLDER_RE.test(stored.placeholder)) {
      throw new SecretStoreError("placeholder must match sbx_secret_<id>");
    }
    if (record.envName) {
      stored.envName = record.envName;
    }
    this.secrets.set(stored.id, stored);
    await this.persist();
    return stored;
  }

  async delete(id: string): Promise<boolean> {
    this.assertUnlocked();
    const existed = this.secrets.delete(id);
    if (existed) {
      await this.persist();
    }
    return existed;
  }

  bindingAllows(secret: SecretRecord, host: string, path: string): SecretBinding | undefined {
    return secret.bindings.find((binding) => {
      if (!hostMatches(binding.host, host) && binding.host.toLowerCase() !== host.toLowerCase()) {
        return false;
      }
      if (binding.pathPrefix && !pathMatchesPrefix(path, binding.pathPrefix)) {
        return false;
      }
      return true;
    });
  }

  envPlaceholders(): Record<string, string> {
    const env: Record<string, string> = {};
    for (const secret of this.all()) {
      env[secret.envName ?? secret.id.toUpperCase()] = secret.placeholder;
    }
    return env;
  }

  private async persist(): Promise<void> {
    if (this.options.mode === "memory") {
      return;
    }
    if (!this.options.filePath) {
      throw new SecretStoreError("file-backed secret store requires filePath");
    }
    const payload: StorePayload = { secrets: [...this.secrets.values()] };
    const material = this.options.key ?? {};
    let blob: EncryptedBlob;
    if (material.passphrase) {
      const salt = newSalt();
      const key = await resolveKey(material, salt, "scrypt");
      blob = encryptJson(payload, key, "scrypt", salt);
    } else {
      const key = await resolveKey(material, Buffer.alloc(0), "raw");
      blob = encryptJson(payload, key, "raw");
    }
    await writeFile(this.options.filePath, `${JSON.stringify(blob, null, 2)}\n`, { mode: 0o600 });
  }

  private assertUnlocked(): void {
    if (!this.unlocked) {
      throw new SecretStoreError("secret store is locked; call load() or init() first");
    }
  }
}

export { PLACEHOLDER_RE, placeholderFor };
