import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { PolicyEngine, parsePolicyJson, PolicyValidationError } from "../src/index.js";

const basePolicy = {
  version: 1 as const,
  name: "test",
  ssrf: { allowLoopback: true },
  workloads: {
    default: {
      egress: [
        {
          id: "api",
          hosts: ["api.example.com", "*.cdn.example.com"],
          ports: [443],
          methods: ["GET", "POST"],
          pathPrefixes: ["/v1"],
          protocols: ["https"] as Array<"http" | "https">,
        },
      ],
      budgets: { requestsPerMinute: 2, bytesPerMinute: 1000 },
    },
  },
};

describe("policy validation", () => {
  it("accepts a valid policy document", () => {
    const policy = parsePolicyJson(JSON.stringify(basePolicy));
    assert.equal(policy.version, 1);
    assert.equal(policy.workloads.default?.egress[0]?.id, "api");
  });

  it("rejects invalid JSON and schema problems with clear messages", () => {
    assert.throws(() => parsePolicyJson("{"), PolicyValidationError);
    assert.throws(
      () =>
        parsePolicyJson(
          JSON.stringify({
            version: 2,
            workloads: { default: { egress: [{ hosts: ["*"] }] } },
          }),
        ),
      (error: unknown) => {
        assert.ok(error instanceof PolicyValidationError);
        assert.ok(error.issues.some((issue) => issue.includes("version")));
        assert.ok(error.issues.some((issue) => issue.includes("host pattern")));
        return true;
      },
    );
  });
});

describe("policy matching", () => {
  it("default-denies unmatched hosts, methods, and paths", async () => {
    const engine = PolicyEngine.fromDocument(basePolicy, {
      resolver: async () => ["1.1.1.1"],
    });
    const deniedHost = await engine.evaluate("default", {
      protocol: "https",
      host: "evil.example.com",
      port: 443,
      path: "/v1/items",
      method: "GET",
    });
    assert.equal(deniedHost.allowed, false);

    const deniedMethod = engine.evaluateSync("default", {
      protocol: "https",
      host: "api.example.com",
      port: 443,
      path: "/v1/items",
      method: "DELETE",
    });
    assert.equal(deniedMethod.allowed, false);

    const deniedPath = engine.evaluateSync("default", {
      protocol: "https",
      host: "api.example.com",
      port: 443,
      path: "/v2/items",
      method: "GET",
    });
    assert.equal(deniedPath.allowed, false);
  });

  it("allows exact hosts, wildcard subdomains, and path prefixes", async () => {
    const engine = PolicyEngine.fromDocument(basePolicy, {
      resolver: async () => ["1.1.1.1"],
    });
    const exact = await engine.evaluate("default", {
      protocol: "https",
      host: "api.example.com",
      port: 443,
      path: "/v1/items",
      method: "GET",
    });
    assert.equal(exact.allowed, true);

    const wildcard = engine.evaluateSync("default", {
      protocol: "https",
      host: "img.cdn.example.com",
      port: 443,
      path: "/v1/logo.png",
      method: "GET",
    });
    assert.equal(wildcard.allowed, true);

    const apex = engine.evaluateSync("default", {
      protocol: "https",
      host: "cdn.example.com",
      port: 443,
      path: "/v1/logo.png",
      method: "GET",
    });
    assert.equal(apex.allowed, false);
  });

  it("enforces per-workload request budgets", async () => {
    const engine = PolicyEngine.fromDocument(basePolicy, {
      resolver: async () => ["1.1.1.1"],
    });
    const dest = {
      protocol: "https" as const,
      host: "api.example.com",
      port: 443,
      path: "/v1/items",
      method: "GET",
    };
    assert.equal((await engine.evaluate("default", dest, 10)).allowed, true);
    assert.equal((await engine.evaluate("default", dest, 10)).allowed, true);
    const third = await engine.evaluate("default", dest, 10);
    assert.equal(third.allowed, false);
    assert.match(third.reason, /budget/);
  });
});
