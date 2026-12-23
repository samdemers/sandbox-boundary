import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { withTempDir } from "./helpers.js";

const cli = fileURLToPath(new URL("../src/cli/index.js", import.meta.url));

function runCli(args: string[], env: NodeJS.ProcessEnv = {}): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], {
      env: { ...process.env, ...env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("exit", (code) => resolve({ code, stdout, stderr }));
  });
}

describe("cli", () => {
  it("validates a policy file", async () => {
    await withTempDir(async (dir) => {
      const policyPath = join(dir, "policy.json");
      await writeFile(
        policyPath,
        JSON.stringify({
          version: 1,
          name: "cli-policy",
          workloads: { default: { egress: [{ hosts: ["example.com"] }] } },
        }),
      );
      const result = await runCli(["policy", "validate", policyPath]);
      assert.equal(result.code, 0, result.stderr);
      assert.match(result.stdout, /policy ok/);
    });
  });

  it("initializes, sets, and lists secrets without printing values", async () => {
    await withTempDir(async (dir) => {
      const file = join(dir, "secrets.sbx");
      const env = { SBX_TEST_PASSPHRASE: "cli-passphrase" };
      const init = await runCli(["secrets", "init", "--file", file, "--passphrase-env", "SBX_TEST_PASSPHRASE"], env);
      assert.equal(init.code, 0, init.stderr);
      const set = await runCli(
        [
          "secrets",
          "set",
          "--file",
          file,
          "--passphrase-env",
          "SBX_TEST_PASSPHRASE",
          "--id",
          "demo",
          "--value",
          "never-print-this",
          "--host",
          "api.example.com",
          "--inject",
          "bearer",
        ],
        env,
      );
      assert.equal(set.code, 0, set.stderr);
      const list = await runCli(["secrets", "list", "--file", file, "--passphrase-env", "SBX_TEST_PASSPHRASE"], env);
      assert.equal(list.code, 0, list.stderr);
      assert.match(list.stdout, /sbx_secret_demo/);
      assert.equal(list.stdout.includes("never-print-this"), false);
    });
  });
});
