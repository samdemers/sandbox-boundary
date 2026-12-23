import { spawn, type ChildProcess } from "node:child_process";
import { access } from "node:fs/promises";
import { constants } from "node:fs";
import type { IsolationContext, IsolationDriver, NetworkEnforcer, PreparedIsolation } from "../types.js";

async function commandExists(command: string): Promise<boolean> {
  const paths = (process.env.PATH ?? "/usr/bin:/bin").split(":");
  for (const dir of paths) {
    try {
      await access(`${dir}/${command}`, constants.X_OK);
      return true;
    } catch {
      // continue
    }
  }
  return false;
}

export class ProcessScrubDriver implements IsolationDriver {
  readonly name = "process-scrub";

  async prepare(context: IsolationContext): Promise<PreparedIsolation> {
    return {
      driverName: this.name,
      degraded: false,
      spawn: () =>
        spawn(context.command, context.args, {
          cwd: context.cwd,
          env: context.env,
          stdio: ["ignore", "pipe", "pipe"],
        }),
      cleanup: async () => undefined,
    };
  }
}

export interface LinuxNamespaceDriverOptions {
  unsharePath?: string;
  networkEnforcer?: NetworkEnforcer;
}

/**
 * Best-effort Linux namespace wrapper. Uses user+pid namespaces when `unshare`
 * is available without requiring a working root setup. Network namespaces and
 * Landlock are intentionally left as extension seams because they need extra
 * host configuration to keep the local proxy reachable.
 */
export class LinuxNamespaceDriver implements IsolationDriver {
  readonly name = "linux-namespace";
  private readonly fallback = new ProcessScrubDriver();
  private readonly options: LinuxNamespaceDriverOptions;

  constructor(options: LinuxNamespaceDriverOptions = {}) {
    this.options = options;
  }

  async prepare(context: IsolationContext): Promise<PreparedIsolation> {
    if (process.platform !== "linux") {
      const prepared = await this.fallback.prepare(context);
      return {
        ...prepared,
        driverName: this.name,
        degraded: true,
        degradeReason: "Linux namespaces are only available on Linux",
      };
    }

    const unshare = this.options.unsharePath ?? "unshare";
    const available = unshare.includes("/") ? true : await commandExists("unshare");
    if (!available) {
      const prepared = await this.fallback.prepare(context);
      return {
        ...prepared,
        driverName: this.name,
        degraded: true,
        degradeReason: "unshare is not available",
      };
    }

    const probe = spawn(unshare, ["--user", "--map-root-user", "--pid", "--fork", "true"], {
      stdio: "ignore",
    });
    const probeOk = await new Promise<boolean>((resolve) => {
      probe.on("exit", (code) => resolve(code === 0));
      probe.on("error", () => resolve(false));
    });

    if (!probeOk) {
      const prepared = await this.fallback.prepare(context);
      return {
        ...prepared,
        driverName: this.name,
        degraded: true,
        degradeReason: "unshare user/pid namespaces are not permitted",
      };
    }

    return {
      driverName: this.name,
      degraded: false,
      spawn: (): ChildProcess =>
        spawn(unshare, ["--user", "--map-root-user", "--pid", "--fork", "--", context.command, ...context.args], {
          cwd: context.cwd,
          env: context.env,
          stdio: ["ignore", "pipe", "pipe"],
        }),
      cleanup: async () => {
        await this.options.networkEnforcer?.release?.(context.workloadId);
      },
    };
  }
}

export function defaultIsolationDriver(): IsolationDriver {
  return new ProcessScrubDriver();
}
