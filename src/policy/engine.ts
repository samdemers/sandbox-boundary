import { readFile } from "node:fs/promises";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import type {
  Destination,
  HostResolver,
  PolicyDecision,
  PolicyDocument,
  SsrfPolicy,
  WorkloadPolicy,
} from "../types.js";
import { BudgetTracker } from "./budgets.js";
import { hostMatches, methodAllowed, pathMatchesPrefix, portAllowed, protocolAllowed } from "./hosts.js";
import { isBlockedAddress, mergeSsrfPolicy } from "./ssrf.js";
import { parsePolicyJson, validatePolicy } from "./validate.js";

export interface PolicyEngineOptions {
  policy: PolicyDocument;
  allowPrivateNetworks?: boolean;
  resolver?: HostResolver;
}

const defaultResolver: HostResolver = async (hostname: string) => {
  const results = await lookup(hostname, { all: true, verbatim: true });
  return results.map((entry) => entry.address);
};

export class PolicyEngine {
  readonly policy: PolicyDocument;
  readonly ssrf: SsrfPolicy;
  private readonly resolver: HostResolver;
  private readonly budgets = new BudgetTracker();

  constructor(options: PolicyEngineOptions) {
    this.policy = validatePolicy(options.policy);
    this.ssrf = mergeSsrfPolicy(this.policy.ssrf, Boolean(options.allowPrivateNetworks));
    this.resolver = options.resolver ?? defaultResolver;
  }

  static fromDocument(policy: PolicyDocument, options: Omit<PolicyEngineOptions, "policy"> = {}): PolicyEngine {
    return new PolicyEngine({ ...options, policy });
  }

  static async fromFile(path: string, options: Omit<PolicyEngineOptions, "policy"> = {}): Promise<PolicyEngine> {
    const text = await readFile(path, "utf8");
    return new PolicyEngine({ ...options, policy: parsePolicyJson(text) });
  }

  defaultWorkloadId(): string {
    return this.policy.defaultWorkload ?? Object.keys(this.policy.workloads)[0] ?? "default";
  }

  getWorkload(workloadId: string): WorkloadPolicy | undefined {
    return this.policy.workloads[workloadId];
  }

  limits() {
    return {
      maxRequestBytes: this.policy.limits?.maxRequestBytes ?? 1_048_576,
      maxResponseBytes: this.policy.limits?.maxResponseBytes ?? 10_485_760,
      connectTimeoutMs: this.policy.limits?.connectTimeoutMs ?? 10_000,
      idleTimeoutMs: this.policy.limits?.idleTimeoutMs ?? 30_000,
      headersTimeoutMs: this.policy.limits?.headersTimeoutMs ?? 15_000,
    };
  }

  async resolveHost(host: string): Promise<string[]> {
    if (isIP(host)) {
      return [host];
    }
    return this.resolver(host);
  }

  evaluateSync(workloadId: string, destination: Destination): PolicyDecision {
    const workload = this.getWorkload(workloadId);
    if (!workload) {
      return { allowed: false, reason: `unknown workload "${workloadId}"` };
    }

    for (const [index, rule] of workload.egress.entries()) {
      const hostOk = rule.hosts.some((pattern) => hostMatches(pattern, destination.host));
      if (!hostOk) {
        continue;
      }
      if (!portAllowed(rule.ports, destination.port)) {
        continue;
      }
      if (!protocolAllowed(rule.protocols, destination.protocol)) {
        continue;
      }
      if (destination.method.toUpperCase() !== "CONNECT") {
        if (!methodAllowed(rule.methods, destination.method)) {
          continue;
        }
        const prefixes = rule.pathPrefixes && rule.pathPrefixes.length > 0 ? rule.pathPrefixes : ["/"];
        if (!prefixes.some((prefix) => pathMatchesPrefix(destination.path, prefix))) {
          continue;
        }
      }
      return {
        allowed: true,
        reason: "matched egress rule",
        ruleId: rule.id ?? `${workloadId}.egress[${index}]`,
      };
    }

    return { allowed: false, reason: "default deny: no matching egress rule" };
  }

  async evaluate(workloadId: string, destination: Destination, requestBytes = 0): Promise<PolicyDecision> {
    const matched = this.evaluateSync(workloadId, destination);
    if (!matched.allowed) {
      return matched;
    }

    let addresses: string[];
    try {
      addresses = await this.resolveHost(destination.host);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return { allowed: false, reason: `DNS resolution failed for ${destination.host}: ${message}` };
    }
    if (addresses.length === 0) {
      return { allowed: false, reason: `DNS resolution returned no addresses for ${destination.host}` };
    }

    for (const address of addresses) {
      const blocked = isBlockedAddress(address, this.ssrf);
      if (blocked.blocked) {
        return {
          allowed: false,
          reason: blocked.reason ?? `destination address ${address} is blocked`,
          resolvedAddresses: addresses,
        };
      }
    }

    const budget = this.budgets.consume(workloadId, this.getWorkload(workloadId)?.budgets, requestBytes);
    if (!budget.allowed) {
      return { allowed: false, reason: budget.reason ?? "budget exceeded", resolvedAddresses: addresses };
    }

    return { ...matched, resolvedAddresses: addresses };
  }

  consumeBytes(workloadId: string, bytes: number): { allowed: boolean; reason?: string } {
    return this.budgets.consume(workloadId, this.getWorkload(workloadId)?.budgets, bytes);
  }
}
