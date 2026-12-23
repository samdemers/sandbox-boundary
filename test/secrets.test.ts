import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, it } from "node:test";
import { injectSecrets, redactSecrets, SecretStore } from "../src/index.js";
import { withTempDir } from "./helpers.js";

describe("secret store", () => {
  it("round-trips an encrypted file-backed store", async () => {
    await withTempDir(async (dir) => {
      const filePath = join(dir, "secrets.sbx");
      const store = new SecretStore({
        mode: "file",
        filePath,
        key: { passphrase: "correct horse battery staple" },
      });
      await store.init();
      await store.set({
        id: "api_token",
        value: "super-secret-value",
        bindings: [{ host: "api.example.com", inject: "bearer" }],
      });

      const reopened = new SecretStore({
        mode: "file",
        filePath,
        key: { passphrase: "correct horse battery staple" },
      });
      await reopened.load();
      assert.equal(reopened.get("api_token")?.value, "super-secret-value");
      assert.equal(reopened.list()[0]?.placeholder, "sbx_secret_api_token");
      assert.equal(JSON.stringify(reopened.list()).includes("super-secret-value"), false);

      const wrong = new SecretStore({
        mode: "file",
        filePath,
        key: { passphrase: "wrong" },
      });
      await assert.rejects(() => wrong.load());
    });
  });

  it("round-trips a keyfile-backed store", async () => {
    await withTempDir(async (dir) => {
      const filePath = join(dir, "secrets.sbx");
      const keyfile = join(dir, "store.key");
      await writeFile(keyfile, Buffer.alloc(32, 7));
      const store = new SecretStore({ mode: "file", filePath, key: { keyfile } });
      await store.init();
      await store.set({
        id: "db",
        value: "db-password-1",
        envName: "DB_PASSWORD",
        bindings: [{ host: "db.internal", inject: "header", headerName: "x-api-key" }],
      });
      const reopened = new SecretStore({ mode: "file", filePath, key: { keyfile } });
      await reopened.load();
      assert.equal(reopened.envPlaceholders().DB_PASSWORD, "sbx_secret_db");
    });
  });
});

describe("secret injection and redaction", () => {
  const store = SecretStore.memory([
    {
      id: "api_token",
      placeholder: "sbx_secret_api_token",
      value: "real-token-value",
      bindings: [{ host: "api.example.com", pathPrefix: "/v1", inject: "bearer" }],
    },
  ]);

  it("injects a placeholder only for the bound destination", () => {
    const allowed = injectSecrets({
      store,
      host: "api.example.com",
      pathWithQuery: "/v1/items",
      headers: { authorization: "Bearer sbx_secret_api_token" },
      body: Buffer.alloc(0),
    });
    assert.equal(allowed.allowed, true);
    assert.equal(allowed.headers.authorization, "Bearer real-token-value");

    const denied = injectSecrets({
      store,
      host: "evil.example.com",
      pathWithQuery: "/v1/items",
      headers: { authorization: "Bearer sbx_secret_api_token" },
      body: Buffer.alloc(0),
    });
    assert.equal(denied.allowed, false);
    assert.equal(denied.alert, true);
  });

  it("redacts echoed secret values from bodies and headers", () => {
    const redacted = redactSecrets(
      store,
      Buffer.from("token=real-token-value"),
      { "x-debug": "real-token-value" },
    );
    assert.equal(redacted.body.toString("utf8"), "token=[REDACTED:api_token]");
    assert.equal(redacted.headers["x-debug"], "[REDACTED:api_token]");
    assert.deepEqual(redacted.redactedIds, ["api_token"]);
  });
});
