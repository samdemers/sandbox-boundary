import { createCipheriv, createDecipheriv, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { SecretStoreError } from "../errors.js";

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 32;

export interface EncryptedBlob {
  version: 1;
  kdf: "scrypt" | "raw";
  salt?: string;
  n?: number;
  r?: number;
  p?: number;
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface KeyMaterial {
  passphrase?: string;
  keyfile?: string;
  rawKey?: Buffer;
}

export async function resolveKey(material: KeyMaterial, salt: Buffer, kdf: "scrypt" | "raw"): Promise<Buffer> {
  if (material.rawKey) {
    if (material.rawKey.length !== KEY_LEN) {
      throw new SecretStoreError("raw key must be 32 bytes");
    }
    return material.rawKey;
  }
  if (material.keyfile) {
    const raw = await readFile(material.keyfile);
    if (raw.length === KEY_LEN) {
      return raw;
    }
    const text = raw.toString("utf8").trim();
    if (/^[0-9a-fA-F]{64}$/.test(text)) {
      return Buffer.from(text, "hex");
    }
    try {
      const decoded = Buffer.from(text, "base64");
      if (decoded.length === KEY_LEN) {
        return decoded;
      }
    } catch {
      // fall through
    }
    throw new SecretStoreError("keyfile must contain 32 raw bytes, 64 hex characters, or base64-encoded 32 bytes");
  }
  if (material.passphrase) {
    if (kdf !== "scrypt") {
      throw new SecretStoreError("passphrase cannot unlock a raw-key secret store");
    }
    return scryptSync(material.passphrase, salt, KEY_LEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  }
  throw new SecretStoreError("secret store requires a passphrase, keyfile, or raw key");
}

export function encryptJson(plaintext: unknown, key: Buffer, kdf: "scrypt" | "raw", salt?: Buffer): EncryptedBlob {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const encoded = Buffer.from(JSON.stringify(plaintext), "utf8");
  const ciphertext = Buffer.concat([cipher.update(encoded), cipher.final()]);
  const tag = cipher.getAuthTag();
  const blob: EncryptedBlob = {
    version: 1,
    kdf,
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
  if (kdf === "scrypt") {
    blob.salt = (salt ?? randomBytes(16)).toString("base64");
    blob.n = SCRYPT_N;
    blob.r = SCRYPT_R;
    blob.p = SCRYPT_P;
  }
  return blob;
}

export function decryptJson(blob: EncryptedBlob, key: Buffer): unknown {
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(blob.iv, "base64"));
    decipher.setAuthTag(Buffer.from(blob.tag, "base64"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(blob.ciphertext, "base64")),
      decipher.final(),
    ]);
    return JSON.parse(plaintext.toString("utf8")) as unknown;
  } catch {
    throw new SecretStoreError("failed to decrypt secret store (wrong key or corrupted file)");
  }
}

export function newSalt(): Buffer {
  return randomBytes(16);
}

export function keysEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

export { KEY_LEN, SCRYPT_N, SCRYPT_R, SCRYPT_P };
