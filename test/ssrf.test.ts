import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { classifyAddress, isBlockedAddress, PolicyEngine } from "../src/index.js";

describe("ssrf classification", () => {
  it("classifies loopback, RFC1918, link-local, metadata, and IPv6 local ranges", () => {
    assert.equal(classifyAddress("127.0.0.1").loopback, true);
    assert.equal(classifyAddress("10.1.2.3").privateNetwork, true);
    assert.equal(classifyAddress("172.16.9.1").privateNetwork, true);
    assert.equal(classifyAddress("192.168.1.20").privateNetwork, true);
    assert.equal(classifyAddress("169.254.10.10").linkLocal, true);
    assert.equal(classifyAddress("169.254.169.254").metadata, true);
    assert.equal(classifyAddress("::1").loopback, true);
    assert.equal(classifyAddress("fd12:3456:789a::1").uniqueLocalIpv6, true);
    assert.equal(classifyAddress("fe80::1").linkLocal, true);
    assert.equal(classifyAddress("::ffff:127.0.0.1").loopback, true);
  });

  it("blocks private destinations by default and allows them with an explicit override", () => {
    assert.equal(isBlockedAddress("127.0.0.1").blocked, true);
    assert.equal(isBlockedAddress("10.0.0.8").blocked, true);
    assert.equal(isBlockedAddress("169.254.169.254").blocked, true);
    assert.equal(isBlockedAddress("8.8.8.8").blocked, false);
    assert.equal(isBlockedAddress("127.0.0.1", { allowPrivateNetworks: true }).blocked, false);
    assert.equal(isBlockedAddress("169.254.169.254", { allowPrivateNetworks: true }).blocked, true);
  });
});

describe("ssrf policy evaluation", () => {
  it("denies hostnames that resolve to private addresses", async () => {
    const engine = PolicyEngine.fromDocument(
      {
        version: 1,
        workloads: {
          default: {
            egress: [{ hosts: ["internal.test"], ports: [80], protocols: ["http"] }],
          },
        },
      },
      { resolver: async () => ["10.0.0.5"] },
    );
    const decision = await engine.evaluate("default", {
      protocol: "http",
      host: "internal.test",
      port: 80,
      path: "/",
      method: "GET",
    });
    assert.equal(decision.allowed, false);
    assert.match(decision.reason, /private/);
  });

  it("allows loopback only when the policy or runtime flag opts in", async () => {
    const document = {
      version: 1 as const,
      workloads: {
        default: {
          egress: [{ hosts: ["127.0.0.1"], ports: [80], protocols: ["http" as const] }],
        },
      },
    };
    const denied = await PolicyEngine.fromDocument(document).evaluate("default", {
      protocol: "http",
      host: "127.0.0.1",
      port: 80,
      path: "/",
      method: "GET",
    });
    assert.equal(denied.allowed, false);

    const allowed = await PolicyEngine.fromDocument(document, { allowPrivateNetworks: true }).evaluate("default", {
      protocol: "http",
      host: "127.0.0.1",
      port: 80,
      path: "/",
      method: "GET",
    });
    assert.equal(allowed.allowed, true);
  });
});
