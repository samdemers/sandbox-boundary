import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, it } from "node:test";
import { AuditStore } from "../src/index.js";
import { withTempDir } from "./helpers.js";

describe("audit store", () => {
  it("persists events, queries them, and exports JSONL", async () => {
    await withTempDir(async (dir) => {
      const dbPath = join(dir, "audit.sqlite");
      const store = await AuditStore.open(dbPath);
      store.record({
        workloadId: "job-1",
        eventType: "http_request",
        method: "GET",
        destination: "http://api.example.com/v1",
        decision: "allow",
        reason: "matched egress rule",
        bytesIn: 0,
        bytesOut: 12,
        latencyMs: 4,
      });
      store.record({
        workloadId: "job-1",
        eventType: "http_request",
        method: "GET",
        destination: "http://evil.example.com/",
        decision: "deny",
        reason: "default deny: no matching egress rule",
      });
      store.close();

      const reopened = await AuditStore.open(dbPath);
      const denied = reopened.query({ decision: "deny", workloadId: "job-1" });
      assert.equal(denied.length, 1);
      assert.equal(denied[0]?.destination, "http://evil.example.com/");

      const exportPath = join(dir, "audit.jsonl");
      const count = await reopened.exportJsonl(exportPath);
      assert.equal(count, 2);
      const lines = (await readFile(exportPath, "utf8")).trim().split("\n");
      assert.equal(lines.length, 2);
      reopened.close();
    });
  });
});
