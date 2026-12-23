import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AuditStore } from "../audit/store.js";
import { PolicyEngine } from "../policy/engine.js";
import { startProxy, type BoundaryProxy } from "../proxy/server.js";
import type { SecretStore } from "../secrets/store.js";
import type { IsolationDriver } from "../types.js";
import { scrubEnvironment } from "./env.js";
import { defaultIsolationDriver } from "./isolation.js";

export interface RunSandboxedOptions {
  command: string;
  args?: string[];
  policy: PolicyEngine;
  secrets?: SecretStore;
  audit?: AuditStore;
  workloadId?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  envAllowlist?: string[];
  extraEnv?: Record<string, string>;
  isolationDriver?: IsolationDriver;
  keepWorkdir?: boolean;
  proxyHost?: string;
}

export interface RunSandboxedResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  truncated: boolean;
  workdir: string;
  proxyUrl: string;
  driverName: string;
  degradedIsolation: boolean;
}

function collectCapped(
  stream: NodeJS.ReadableStream | null,
  maxBytes: number,
): Promise<{ text: string; truncated: boolean }> {
  return new Promise((resolve, reject) => {
    if (!stream) {
      resolve({ text: "", truncated: false });
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    let truncated = false;
    stream.on("data", (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (total >= maxBytes) {
        truncated = true;
        return;
      }
      const remaining = maxBytes - total;
      if (buf.length > remaining) {
        chunks.push(buf.subarray(0, remaining));
        total = maxBytes;
        truncated = true;
        return;
      }
      chunks.push(buf);
      total += buf.length;
    });
    stream.on("error", reject);
    stream.on("end", () => {
      resolve({ text: Buffer.concat(chunks).toString("utf8"), truncated });
    });
  });
}

export async function runSandboxed(options: RunSandboxedOptions): Promise<RunSandboxedResult> {
  const workloadId = options.workloadId ?? options.policy.defaultWorkloadId();
  const timeoutMs = options.timeoutMs ?? 30_000;
  const maxOutputBytes = options.maxOutputBytes ?? 1_048_576;
  const workdir = await mkdtemp(join(tmpdir(), "sandbox-boundary-"));
  const driver = options.isolationDriver ?? defaultIsolationDriver();

  let proxy: BoundaryProxy | undefined;
  try {
    proxy = await startProxy({
      policy: options.policy,
      host: options.proxyHost ?? "127.0.0.1",
      port: 0,
      ...(options.secrets ? { secrets: options.secrets } : {}),
      ...(options.audit ? { audit: options.audit } : {}),
    });
    const address = proxy.getAddress();
    const proxyUrl = `http://${address.host}:${address.port}`;
    const extra: Record<string, string> = {
      ...(options.secrets?.envPlaceholders() ?? {}),
      ...(options.extraEnv ?? {}),
    };
    const env = scrubEnvironment({
      allowlist: options.envAllowlist,
      extra,
      proxyUrl,
      workloadId,
      homeDir: workdir,
    });

    options.audit?.record({
      workloadId,
      eventType: "process_start",
      decision: "allow",
      reason: `${options.command} ${(options.args ?? []).join(" ")}`.trim(),
      details: { workdir, proxyUrl },
    });

    const prepared = await driver.prepare({
      workloadId,
      cwd: workdir,
      env,
      command: options.command,
      args: options.args ?? [],
    });

    const child = prepared.spawn();
    const stdoutPromise = collectCapped(child.stdout, maxOutputBytes);
    const stderrPromise = collectCapped(child.stderr, maxOutputBytes);

    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeoutMs);

    const exit = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
      child.on("exit", (code, signal) => resolve({ code, signal }));
    });
    clearTimeout(timer);

    const stdout = await stdoutPromise;
    const stderr = await stderrPromise;
    await prepared.cleanup();

    options.audit?.record({
      workloadId,
      eventType: "process_exit",
      decision: timedOut ? "deny" : "allow",
      reason: timedOut ? "timeout" : `exit ${exit.code ?? exit.signal ?? "unknown"}`,
      details: {
        exitCode: exit.code,
        signal: exit.signal,
        driver: prepared.driverName,
        degraded: prepared.degraded,
      },
    });

    return {
      exitCode: exit.code,
      signal: exit.signal,
      stdout: stdout.text,
      stderr: stderr.text,
      timedOut,
      truncated: stdout.truncated || stderr.truncated,
      workdir,
      proxyUrl,
      driverName: prepared.driverName,
      degradedIsolation: prepared.degraded,
    };
  } finally {
    await proxy?.close();
    if (!options.keepWorkdir) {
      await rm(workdir, { recursive: true, force: true });
    }
  }
}
