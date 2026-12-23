import assert from "node:assert/strict";
import { connect } from "node:net";
import { describe, it } from "node:test";
import { AuditStore, PolicyEngine, SecretStore, startProxy } from "../src/index.js";
import { directRequest, proxyRequest, startEchoTcp, startMockHttp, withTempDir } from "./helpers.js";
import { join } from "node:path";

function localPolicy(port: number, extra: Record<string, unknown> = {}) {
  return PolicyEngine.fromDocument(
    {
      version: 1,
      ssrf: { allowLoopback: true },
      workloads: {
        default: {
          egress: [
            {
              hosts: ["127.0.0.1", "allowed.test"],
              ports: [port],
              methods: ["GET", "POST"],
              pathPrefixes: ["/ok", "/echo"],
              protocols: ["http"],
            },
          ],
        },
      },
      ...extra,
    },
    {
      allowPrivateNetworks: true,
      resolver: async (hostname) => {
        if (hostname === "allowed.test" || hostname === "denied.test") {
          return ["127.0.0.1"];
        }
        throw new Error(`unexpected lookup ${hostname}`);
      },
    },
  );
}

describe("egress proxy", () => {
  it("default-denies hosts that are not allowlisted", async () => {
    const upstream = await startMockHttp((_req, res) => {
      res.end("should-not-run");
    });
    const proxy = await startProxy({ policy: localPolicy(upstream.port), port: 0 });
    try {
      const denied = await proxyRequest({
        proxyPort: proxy.getAddress().port,
        url: `http://denied.test:${upstream.port}/ok`,
      });
      assert.equal(denied.status, 403);
      assert.match(denied.body, /default deny/);
    } finally {
      await proxy.close();
      await upstream.close();
    }
  });

  it("allows matching wildcard-equivalent hosts and path prefixes", async () => {
    const upstream = await startMockHttp((req, res) => {
      res.setHeader("content-type", "text/plain");
      res.end(`seen:${req.url}`);
    });
    const proxy = await startProxy({ policy: localPolicy(upstream.port), port: 0 });
    try {
      const allowed = await proxyRequest({
        proxyPort: proxy.getAddress().port,
        url: `http://allowed.test:${upstream.port}/ok/resource`,
      });
      assert.equal(allowed.status, 200);
      assert.equal(allowed.body, "seen:/ok/resource");

      const blockedPath = await proxyRequest({
        proxyPort: proxy.getAddress().port,
        url: `http://allowed.test:${upstream.port}/nope`,
      });
      assert.equal(blockedPath.status, 403);
    } finally {
      await proxy.close();
      await upstream.close();
    }
  });

  it("blocks SSRF to loopback unless private networks are explicitly allowed", async () => {
    const upstream = await startMockHttp((_req, res) => {
      res.end("loopback");
    });
    const locked = PolicyEngine.fromDocument({
      version: 1,
      workloads: {
        default: {
          egress: [{ hosts: ["127.0.0.1"], ports: [upstream.port], protocols: ["http"] }],
        },
      },
    });
    const proxy = await startProxy({ policy: locked, port: 0 });
    try {
      const denied = await proxyRequest({
        proxyPort: proxy.getAddress().port,
        url: `http://127.0.0.1:${upstream.port}/`,
      });
      assert.equal(denied.status, 403);
      assert.match(denied.body, /loopback/);
    } finally {
      await proxy.close();
      await upstream.close();
    }
  });

  it("injects secrets for authorized hosts, blocks unauthorized hosts, and redacts echoes", async () => {
    const upstream = await startMockHttp((req, res) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ authorization: req.headers.authorization, echoed: req.headers.authorization }));
    });
    const secrets = SecretStore.memory([
      {
        id: "api_token",
        placeholder: "sbx_secret_api_token",
        value: "live-secret-token",
        bindings: [{ host: "allowed.test", pathPrefix: "/echo", inject: "bearer" }],
      },
    ]);
    const proxy = await startProxy({
      policy: localPolicy(upstream.port),
      secrets,
      port: 0,
    });
    try {
      const allowed = await proxyRequest({
        proxyPort: proxy.getAddress().port,
        url: `http://allowed.test:${upstream.port}/echo`,
        headers: { authorization: "Bearer sbx_secret_api_token" },
      });
      assert.equal(allowed.status, 200);
      assert.equal(allowed.body.includes("live-secret-token"), false);
      assert.match(allowed.body, /REDACTED:api_token/);

      const denied = await proxyRequest({
        proxyPort: proxy.getAddress().port,
        url: `http://127.0.0.1:${upstream.port}/echo`,
        headers: { authorization: "Bearer sbx_secret_api_token" },
      });
      assert.equal(denied.status, 403);
      assert.match(denied.body, /not bound/);
    } finally {
      await proxy.close();
      await upstream.close();
    }
  });

  it("routes gateway traffic to the bound upstream and injects credentials", async () => {
    const upstream = await startMockHttp((req, res) => {
      res.end(`gateway:${req.headers.authorization}:${req.url}`);
    });
    const secrets = SecretStore.memory([
      {
        id: "gw",
        placeholder: "sbx_secret_gw",
        value: "gateway-secret",
        bindings: [{ host: "allowed.test", inject: "bearer" }],
      },
    ]);
    const policy = PolicyEngine.fromDocument(
      {
        version: 1,
        ssrf: { allowLoopback: true },
        workloads: {
          default: {
            egress: [{ hosts: ["allowed.test"], ports: [upstream.port], protocols: ["http"] }],
          },
        },
        gateways: [
          {
            id: "api",
            listenPort: 0,
            upstreamHost: "allowed.test",
            upstreamPort: upstream.port,
            tls: false,
          },
        ],
      },
      {
        allowPrivateNetworks: true,
        resolver: async () => ["127.0.0.1"],
      },
    );
    const proxy = await startProxy({ policy, secrets, port: 0 });
    try {
      const gateway = proxy.getGatewayAddresses()[0];
      assert.ok(gateway);
      const response = await directRequest({
        port: gateway.port,
        path: "/v1/data",
        headers: { authorization: "Bearer sbx_secret_gw" },
      });
      assert.equal(response.status, 200);
      assert.equal(response.body.includes("gateway-secret"), false);
      assert.match(response.body, /REDACTED:gw/);
    } finally {
      await proxy.close();
      await upstream.close();
    }
  });

  it("tunnels allowed CONNECT destinations and records audit events", async () => {
    await withTempDir(async (dir) => {
      const echo = await startEchoTcp();
      const audit = await AuditStore.open(join(dir, "audit.sqlite"));
      const policy = PolicyEngine.fromDocument(
        {
          version: 1,
          ssrf: { allowLoopback: true },
          workloads: {
            default: {
              egress: [{ hosts: ["127.0.0.1"], ports: [echo.port] }],
            },
          },
        },
        { allowPrivateNetworks: true },
      );
      const proxy = await startProxy({ policy, audit, port: 0 });
      try {
        const payload = await new Promise<string>((resolve, reject) => {
          const socket = connect({ host: "127.0.0.1", port: proxy.getAddress().port }, () => {
            socket.write(`CONNECT 127.0.0.1:${echo.port} HTTP/1.1\r\nHost: 127.0.0.1:${echo.port}\r\n\r\n`);
          });
          let buffer = "";
          let established = false;
          socket.on("data", (chunk) => {
            buffer += chunk.toString("utf8");
            if (!established && buffer.includes("\r\n\r\n")) {
              established = true;
              if (!buffer.startsWith("HTTP/1.1 200")) {
                reject(new Error(buffer));
                return;
              }
              socket.write("ping-through-tunnel");
            } else if (established && buffer.includes("ping-through-tunnel")) {
              socket.end();
              resolve(buffer);
            }
          });
          socket.on("error", reject);
        });
        assert.match(payload, /200 Connection Established/);
        const events = audit.query({ eventType: "connect" });
        assert.ok(events.some((event) => event.decision === "allow"));
      } finally {
        await proxy.close();
        audit.close();
        await echo.close();
      }
    });
  });
});
