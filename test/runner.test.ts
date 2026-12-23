import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  LinuxNamespaceDriver,
  PolicyEngine,
  runSandboxed,
  scrubEnvironment,
  SecretStore,
} from "../src/index.js";
import { startMockHttp } from "./helpers.js";

describe("environment scrubbing", () => {
  it("keeps only allowlisted variables and injects proxy plus placeholder secrets", () => {
    const env = scrubEnvironment({
      source: {
        PATH: "/usr/bin",
        SECRET_LEAK: "nope",
        AWS_SECRET_ACCESS_KEY: "should-not-pass",
        LANG: "C",
      },
      extra: { API_TOKEN: "sbx_secret_api" },
      proxyUrl: "http://127.0.0.1:8080",
      workloadId: "job",
      homeDir: "/tmp/work",
    });
    assert.equal(env.PATH, "/usr/bin");
    assert.equal(env.LANG, "C");
    assert.equal(env.SECRET_LEAK, undefined);
    assert.equal(env.AWS_SECRET_ACCESS_KEY, undefined);
    assert.equal(env.HTTP_PROXY, "http://127.0.0.1:8080");
    assert.equal(env.HTTPS_PROXY, "http://127.0.0.1:8080");
    assert.equal(env.API_TOKEN, "sbx_secret_api");
    assert.equal(env.HOME, "/tmp/work");
  });
});

describe("sandboxed runner", () => {
  it("scrubs the child environment and routes HTTP through the ephemeral proxy", async () => {
    const upstream = await startMockHttp((req, res) => {
      res.end(`ok:${req.headers.authorization ?? ""}`);
    });
    const secrets = SecretStore.memory([
      {
        id: "api",
        placeholder: "sbx_secret_api",
        value: "runner-secret",
        envName: "API_TOKEN",
        bindings: [{ host: "127.0.0.1", pathPrefix: "/ok", inject: "bearer" }],
      },
    ]);
    const policy = PolicyEngine.fromDocument(
      {
        version: 1,
        ssrf: { allowLoopback: true },
        workloads: {
          default: {
            egress: [
              {
                hosts: ["127.0.0.1"],
                ports: [upstream.port],
                pathPrefixes: ["/ok"],
                protocols: ["http"],
              },
            ],
          },
        },
      },
      { allowPrivateNetworks: true },
    );

    const script = `
      const http = require("node:http");
      const proxy = new URL(process.env.HTTP_PROXY);
      if (process.env.AWS_SECRET_ACCESS_KEY) {
        console.log("LEAK");
        process.exit(2);
      }
      if (process.env.API_TOKEN !== "sbx_secret_api") {
        console.log("missing placeholder", process.env.API_TOKEN);
        process.exit(3);
      }
      const req = http.request({
        host: proxy.hostname,
        port: proxy.port,
        path: "http://127.0.0.1:${upstream.port}/ok",
        headers: { authorization: "Bearer " + process.env.API_TOKEN }
      }, (res) => {
        let body = "";
        res.on("data", (chunk) => body += chunk);
        res.on("end", () => {
          console.log(body);
        });
      });
      req.end();
    `;

    const previousAws = process.env.AWS_SECRET_ACCESS_KEY;
    process.env.AWS_SECRET_ACCESS_KEY = "must-be-stripped";
    try {
      const result = await runSandboxed({
        command: process.execPath,
        args: ["-e", script],
        policy,
        secrets,
        timeoutMs: 10_000,
      });
      assert.equal(result.exitCode, 0, result.stderr + result.stdout);
      assert.equal(result.stdout.includes("runner-secret"), false);
      assert.match(result.stdout, /REDACTED:api/);
      assert.equal(result.stdout.includes("LEAK"), false);
    } finally {
      if (previousAws === undefined) {
        delete process.env.AWS_SECRET_ACCESS_KEY;
      } else {
        process.env.AWS_SECRET_ACCESS_KEY = previousAws;
      }
      await upstream.close();
    }
  });

  it("degrades the Linux namespace driver without requiring root", async () => {
    const driver = new LinuxNamespaceDriver();
    const prepared = await driver.prepare({
      workloadId: "job",
      cwd: process.cwd(),
      env: { PATH: process.env.PATH },
      command: process.execPath,
      args: ["-e", "process.exit(0)"],
    });
    const child = prepared.spawn();
    child.stdout?.resume();
    child.stderr?.resume();
    const code = await new Promise<number | null>((resolve) => child.on("exit", resolve));
    await prepared.cleanup();
    assert.equal(code, 0);
  });
});
