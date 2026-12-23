#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { AuditStore } from "../audit/store.js";
import { PolicyEngine } from "../policy/engine.js";
import { parsePolicyJson } from "../policy/validate.js";
import { startProxy } from "../proxy/server.js";
import { SecretStore } from "../secrets/store.js";
import type { InjectTarget, SecretBinding } from "../types.js";
import { LinuxNamespaceDriver, ProcessScrubDriver } from "../runner/isolation.js";
import { runSandboxed } from "../runner/run.js";
import { parseHostPort } from "../util/net.js";
import { flagBool, flagString, parseArgs, requireFlag } from "./args.js";

const HELP = `sandbox-boundary — egress allowlist, secret-injection proxy, and sandbox runner

Usage:
  sandbox-boundary proxy --policy <file> [--listen 127.0.0.1:8080] [--secrets <file>] [--audit <db>] [--allow-private-networks]
  sandbox-boundary run --policy <file> [--secrets <file>] [--audit <db>] [--timeout-ms 30000] [--isolation process-scrub|linux-namespace] -- <command> [args...]
  sandbox-boundary policy validate <file>
  sandbox-boundary secrets init --file <store> (--passphrase-env <VAR> | --keyfile <path>)
  sandbox-boundary secrets set --file <store> --id <id> --value <secret> --host <host> --inject bearer|basic|header|query [options]
  sandbox-boundary secrets list --file <store>
  sandbox-boundary audit query --db <sqlite> [--workload <id>] [--decision allow|deny|alert] [--limit 100]
  sandbox-boundary audit export --db <sqlite> --out <file.jsonl>

Secret store unlock flags: --passphrase-env <VAR> or --keyfile <path>
`;

function keyMaterial(flags: Record<string, string | boolean>) {
  const passphraseEnv = flagString(flags, "passphrase-env");
  const keyfile = flagString(flags, "keyfile");
  if (passphraseEnv) {
    const passphrase = process.env[passphraseEnv];
    if (!passphrase) {
      throw new Error(`environment variable ${passphraseEnv} is empty`);
    }
    return { passphrase };
  }
  if (keyfile) {
    return { keyfile };
  }
  throw new Error("provide --passphrase-env or --keyfile");
}

async function loadSecrets(flags: Record<string, string | boolean>): Promise<SecretStore | undefined> {
  const file = flagString(flags, "secrets") ?? flagString(flags, "file");
  if (!file) {
    return undefined;
  }
  const store = new SecretStore({ mode: "file", filePath: resolve(file), key: keyMaterial(flags) });
  await store.load();
  return store;
}

async function loadPolicy(flags: Record<string, string | boolean>): Promise<PolicyEngine> {
  const path = requireFlag(flags, "policy");
  return PolicyEngine.fromFile(resolve(path), {
    allowPrivateNetworks: flagBool(flags, "allow-private-networks"),
  });
}

async function cmdProxy(flags: Record<string, string | boolean>): Promise<void> {
  const policy = await loadPolicy(flags);
  const listen = flagString(flags, "listen") ?? "127.0.0.1:8080";
  const parsed = parseHostPort(listen, 8080);
  const secrets = flagString(flags, "secrets") ? await loadSecrets(flags) : undefined;
  const auditPath = flagString(flags, "audit");
  const audit = auditPath ? await AuditStore.open(resolve(auditPath)) : undefined;
  const proxy = await startProxy({
    policy,
    host: parsed.host,
    port: parsed.port,
    ...(secrets ? { secrets } : {}),
    ...(audit ? { audit } : {}),
  });
  const address = proxy.getAddress();
  process.stdout.write(`proxy listening on http://${address.host}:${address.port}\n`);
  for (const gateway of proxy.getGatewayAddresses()) {
    process.stdout.write(`gateway ${gateway.id} listening on http://${gateway.host}:${gateway.port}\n`);
  }

  const shutdown = async () => {
    await proxy.close();
    audit?.close();
    process.exit(0);
  };
  process.on("SIGINT", () => {
    void shutdown();
  });
  process.on("SIGTERM", () => {
    void shutdown();
  });
}

async function cmdRun(flags: Record<string, string | boolean>, rest: string[]): Promise<void> {
  if (rest.length === 0) {
    throw new Error("run requires a command after --");
  }
  const policy = await loadPolicy(flags);
  const secrets = flagString(flags, "secrets") ? await loadSecrets(flags) : undefined;
  const auditPath = flagString(flags, "audit");
  const audit = auditPath ? await AuditStore.open(resolve(auditPath)) : undefined;
  const isolation = flagString(flags, "isolation") ?? "process-scrub";
  const driver = isolation === "linux-namespace" ? new LinuxNamespaceDriver() : new ProcessScrubDriver();
  const timeoutMs = Number(flagString(flags, "timeout-ms") ?? "30000");
  const result = await runSandboxed({
    command: rest[0] ?? "",
    args: rest.slice(1),
    policy,
    timeoutMs,
    isolationDriver: driver,
    keepWorkdir: flagBool(flags, "keep-workdir"),
    ...(secrets ? { secrets } : {}),
    ...(audit ? { audit } : {}),
    ...(flagString(flags, "workload") ? { workloadId: flagString(flags, "workload") } : {}),
  });
  audit?.close();
  if (result.stdout) {
    process.stdout.write(result.stdout);
  }
  if (result.stderr) {
    process.stderr.write(result.stderr);
  }
  if (result.timedOut) {
    process.stderr.write("sandbox-boundary: command timed out\n");
    process.exitCode = 124;
    return;
  }
  process.exitCode = result.exitCode ?? 1;
}

async function cmdPolicyValidate(file: string | undefined): Promise<void> {
  if (!file) {
    throw new Error("policy validate requires a file path");
  }
  const text = await readFile(resolve(file), "utf8");
  const policy = parsePolicyJson(text);
  process.stdout.write(`policy ok: ${policy.name ?? "unnamed"} (${Object.keys(policy.workloads).length} workload(s))\n`);
}

async function cmdSecrets(subcommand: string | undefined, flags: Record<string, string | boolean>): Promise<void> {
  const file = resolve(requireFlag(flags, "file"));
  if (subcommand === "init") {
    const store = new SecretStore({ mode: "file", filePath: file, key: keyMaterial(flags) });
    await store.init();
    process.stdout.write(`initialized secret store ${file}\n`);
    return;
  }
  const store = new SecretStore({ mode: "file", filePath: file, key: keyMaterial(flags) });
  await store.load();
  if (subcommand === "list") {
    process.stdout.write(`${JSON.stringify(store.list(), null, 2)}\n`);
    return;
  }
  if (subcommand === "set") {
    const inject = requireFlag(flags, "inject") as InjectTarget;
    const binding: SecretBinding = {
      host: requireFlag(flags, "host"),
      inject,
    };
    const pathPrefix = flagString(flags, "path-prefix");
    if (pathPrefix) {
      binding.pathPrefix = pathPrefix;
    }
    const headerName = flagString(flags, "header-name");
    if (headerName) {
      binding.headerName = headerName;
    }
    const queryParam = flagString(flags, "query-param");
    if (queryParam) {
      binding.queryParam = queryParam;
    }
    const basicUsername = flagString(flags, "basic-username");
    if (basicUsername) {
      binding.basicUsername = basicUsername;
    }
    const envName = flagString(flags, "env-name");
    await store.set({
      id: requireFlag(flags, "id"),
      value: requireFlag(flags, "value"),
      bindings: [binding],
      ...(envName ? { envName } : {}),
    });
    process.stdout.write(`stored secret ${requireFlag(flags, "id")}\n`);
    return;
  }
  throw new Error("secrets subcommand must be init, set, or list");
}

async function cmdAudit(subcommand: string | undefined, flags: Record<string, string | boolean>): Promise<void> {
  const db = await AuditStore.open(resolve(requireFlag(flags, "db")));
  try {
    if (subcommand === "query") {
      const events = db.query({
        ...(flagString(flags, "workload") ? { workloadId: flagString(flags, "workload") } : {}),
        ...(flagString(flags, "decision")
          ? { decision: flagString(flags, "decision") as "allow" | "deny" | "alert" }
          : {}),
        ...(flagString(flags, "event-type") ? { eventType: flagString(flags, "event-type") } : {}),
        limit: Number(flagString(flags, "limit") ?? "100"),
      });
      process.stdout.write(`${JSON.stringify(events, null, 2)}\n`);
      return;
    }
    if (subcommand === "export") {
      const count = await db.exportJsonl(resolve(requireFlag(flags, "out")));
      process.stdout.write(`exported ${count} event(s)\n`);
      return;
    }
    throw new Error("audit subcommand must be query or export");
  } finally {
    db.close();
  }
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (!parsed.command || parsed.command === "help" || flagBool(parsed.flags, "help")) {
    process.stdout.write(HELP);
    return;
  }
  switch (parsed.command) {
    case "proxy":
      await cmdProxy(parsed.flags);
      return;
    case "run":
      await cmdRun(parsed.flags, parsed.rest);
      return;
    case "policy":
      if (parsed.subcommand !== "validate") {
        throw new Error("policy subcommand must be validate");
      }
      await cmdPolicyValidate(parsed.rest[0] ?? parsed.flags.file?.toString());
      return;
    case "secrets":
      await cmdSecrets(parsed.subcommand, parsed.flags);
      return;
    case "audit":
      await cmdAudit(parsed.subcommand, parsed.flags);
      return;
    default:
      throw new Error(`unknown command: ${parsed.command}`);
  }
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`sandbox-boundary: ${message}\n`);
  process.exitCode = 1;
});
