import { PolicyValidationError } from "../errors.js";
import type { EgressRule, GatewayRoute, PolicyDocument, WorkloadPolicy } from "../types.js";
import { isValidHostPattern } from "./hosts.js";

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asStringArray(value: unknown, path: string, issues: string[], required = false): string[] | undefined {
  if (value === undefined) {
    if (required) {
      issues.push(`${path}: required array of strings`);
    }
    return undefined;
  }
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string" || item.trim() === "")) {
    issues.push(`${path}: must be an array of non-empty strings`);
    return undefined;
  }
  return value;
}

function asNumberArray(value: unknown, path: string, issues: string[]): number[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!Array.isArray(value) || value.some((item) => !Number.isInteger(item) || item < 1 || item > 65535)) {
    issues.push(`${path}: must be an array of TCP ports (1-65535)`);
    return undefined;
  }
  return value as number[];
}

function validateRule(rule: unknown, path: string, issues: string[]): EgressRule | undefined {
  if (!isObject(rule)) {
    issues.push(`${path}: must be an object`);
    return undefined;
  }
  const hosts = asStringArray(rule.hosts, `${path}.hosts`, issues, true) ?? [];
  if (hosts.length === 0) {
    issues.push(`${path}.hosts: must contain at least one host pattern`);
  }
  for (const [index, host] of hosts.entries()) {
    if (!isValidHostPattern(host)) {
      issues.push(`${path}.hosts[${index}]: invalid host pattern "${host}"`);
    }
  }
  const ports = asNumberArray(rule.ports, `${path}.ports`, issues);
  const methods = asStringArray(rule.methods, `${path}.methods`, issues);
  const pathPrefixes = asStringArray(rule.pathPrefixes, `${path}.pathPrefixes`, issues);
  if (pathPrefixes) {
    for (const [index, prefix] of pathPrefixes.entries()) {
      if (!prefix.startsWith("/")) {
        issues.push(`${path}.pathPrefixes[${index}]: must start with "/"`);
      }
    }
  }
  let protocols: Array<"http" | "https"> | undefined;
  if (rule.protocols !== undefined) {
    if (
      !Array.isArray(rule.protocols) ||
      rule.protocols.some((item) => item !== "http" && item !== "https")
    ) {
      issues.push(`${path}.protocols: must be an array containing "http" and/or "https"`);
    } else {
      protocols = rule.protocols as Array<"http" | "https">;
    }
  }
  if (rule.id !== undefined && (typeof rule.id !== "string" || rule.id.trim() === "")) {
    issues.push(`${path}.id: must be a non-empty string`);
  }

  const parsed: EgressRule = { hosts };
  if (typeof rule.id === "string") {
    parsed.id = rule.id;
  }
  if (ports) {
    parsed.ports = ports;
  }
  if (methods) {
    parsed.methods = methods.map((method) => method.toUpperCase());
  }
  if (pathPrefixes) {
    parsed.pathPrefixes = pathPrefixes;
  }
  if (protocols) {
    parsed.protocols = protocols;
  }
  return parsed;
}

function validateWorkload(value: unknown, path: string, issues: string[]): WorkloadPolicy | undefined {
  if (!isObject(value)) {
    issues.push(`${path}: must be an object`);
    return undefined;
  }
  if (!Array.isArray(value.egress)) {
    issues.push(`${path}.egress: must be an array of egress rules`);
    return undefined;
  }
  const egress = value.egress
    .map((rule, index) => validateRule(rule, `${path}.egress[${index}]`, issues))
    .filter((rule): rule is EgressRule => Boolean(rule));

  const workload: WorkloadPolicy = { egress };
  if (value.budgets !== undefined) {
    if (!isObject(value.budgets)) {
      issues.push(`${path}.budgets: must be an object`);
    } else {
      const budgets: { requestsPerMinute?: number; bytesPerMinute?: number } = {};
      if (value.budgets.requestsPerMinute !== undefined) {
        if (!Number.isInteger(value.budgets.requestsPerMinute) || (value.budgets.requestsPerMinute as number) < 1) {
          issues.push(`${path}.budgets.requestsPerMinute: must be an integer >= 1`);
        } else {
          budgets.requestsPerMinute = value.budgets.requestsPerMinute as number;
        }
      }
      if (value.budgets.bytesPerMinute !== undefined) {
        if (!Number.isInteger(value.budgets.bytesPerMinute) || (value.budgets.bytesPerMinute as number) < 1) {
          issues.push(`${path}.budgets.bytesPerMinute: must be an integer >= 1`);
        } else {
          budgets.bytesPerMinute = value.budgets.bytesPerMinute as number;
        }
      }
      workload.budgets = budgets;
    }
  }
  return workload;
}

function validateGateway(value: unknown, path: string, issues: string[]): GatewayRoute | undefined {
  if (!isObject(value)) {
    issues.push(`${path}: must be an object`);
    return undefined;
  }
  if (typeof value.id !== "string" || value.id.trim() === "") {
    issues.push(`${path}.id: must be a non-empty string`);
  }
  if (!Number.isInteger(value.listenPort) || (value.listenPort as number) < 0 || (value.listenPort as number) > 65535) {
    issues.push(`${path}.listenPort: must be an integer 0-65535`);
  }
  if (typeof value.upstreamHost !== "string" || !isValidHostPattern(value.upstreamHost) || value.upstreamHost.startsWith("*")) {
    issues.push(`${path}.upstreamHost: must be an exact hostname or IP`);
  }
  if (!Number.isInteger(value.upstreamPort) || (value.upstreamPort as number) < 1 || (value.upstreamPort as number) > 65535) {
    issues.push(`${path}.upstreamPort: must be an integer 1-65535`);
  }
  if (value.listenHost !== undefined && typeof value.listenHost !== "string") {
    issues.push(`${path}.listenHost: must be a string`);
  }
  if (value.tls !== undefined && typeof value.tls !== "boolean") {
    issues.push(`${path}.tls: must be a boolean`);
  }
  if (value.workloadId !== undefined && typeof value.workloadId !== "string") {
    issues.push(`${path}.workloadId: must be a string`);
  }
  if (issues.some((issue) => issue.startsWith(path))) {
    return undefined;
  }
  const route: GatewayRoute = {
    id: value.id as string,
    listenPort: value.listenPort as number,
    upstreamHost: value.upstreamHost as string,
    upstreamPort: value.upstreamPort as number,
  };
  if (typeof value.listenHost === "string") {
    route.listenHost = value.listenHost;
  }
  if (typeof value.tls === "boolean") {
    route.tls = value.tls;
  }
  if (typeof value.workloadId === "string") {
    route.workloadId = value.workloadId;
  }
  return route;
}

export function validatePolicy(input: unknown): PolicyDocument {
  const issues: string[] = [];
  if (!isObject(input)) {
    throw new PolicyValidationError(["policy: must be a JSON object"]);
  }
  if (input.version !== 1) {
    issues.push("version: must be 1");
  }
  if (input.name !== undefined && typeof input.name !== "string") {
    issues.push("name: must be a string");
  }
  if (input.defaultWorkload !== undefined && typeof input.defaultWorkload !== "string") {
    issues.push("defaultWorkload: must be a string");
  }
  if (!isObject(input.workloads) || Object.keys(input.workloads).length === 0) {
    issues.push("workloads: must be a non-empty object of workload policies");
  }

  const workloads: Record<string, WorkloadPolicy> = {};
  if (isObject(input.workloads)) {
    for (const [name, workload] of Object.entries(input.workloads)) {
      const parsed = validateWorkload(workload, `workloads.${name}`, issues);
      if (parsed) {
        workloads[name] = parsed;
      }
    }
  }

  const policy: PolicyDocument = {
    version: 1,
    workloads,
  };
  if (typeof input.name === "string") {
    policy.name = input.name;
  }
  if (typeof input.defaultWorkload === "string") {
    policy.defaultWorkload = input.defaultWorkload;
  }

  if (input.ssrf !== undefined) {
    if (!isObject(input.ssrf)) {
      issues.push("ssrf: must be an object");
    } else {
      const ssrf: PolicyDocument["ssrf"] = {};
      for (const key of [
        "allowPrivateNetworks",
        "allowLoopback",
        "allowLinkLocal",
        "allowMetadata",
        "allowUniqueLocalIpv6",
      ] as const) {
        if (input.ssrf[key] !== undefined) {
          if (typeof input.ssrf[key] !== "boolean") {
            issues.push(`ssrf.${key}: must be a boolean`);
          } else {
            ssrf[key] = input.ssrf[key] as boolean;
          }
        }
      }
      policy.ssrf = ssrf;
    }
  }

  if (input.limits !== undefined) {
    if (!isObject(input.limits)) {
      issues.push("limits: must be an object");
    } else {
      const limits: PolicyDocument["limits"] = {};
      for (const key of [
        "maxRequestBytes",
        "maxResponseBytes",
        "connectTimeoutMs",
        "idleTimeoutMs",
        "headersTimeoutMs",
      ] as const) {
        if (input.limits[key] !== undefined) {
          if (!Number.isInteger(input.limits[key]) || (input.limits[key] as number) < 1) {
            issues.push(`limits.${key}: must be an integer >= 1`);
          } else {
            limits[key] = input.limits[key] as number;
          }
        }
      }
      policy.limits = limits;
    }
  }

  if (input.gateways !== undefined) {
    if (!Array.isArray(input.gateways)) {
      issues.push("gateways: must be an array");
    } else {
      policy.gateways = input.gateways
        .map((route, index) => validateGateway(route, `gateways[${index}]`, issues))
        .filter((route): route is GatewayRoute => Boolean(route));
    }
  }

  if (policy.defaultWorkload && !workloads[policy.defaultWorkload]) {
    issues.push(`defaultWorkload: unknown workload "${policy.defaultWorkload}"`);
  }

  if (issues.length > 0) {
    throw new PolicyValidationError(issues);
  }
  return policy;
}

export function parsePolicyJson(text: string): PolicyDocument {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new PolicyValidationError([`policy JSON is not valid: ${message}`]);
  }
  return validatePolicy(parsed);
}
