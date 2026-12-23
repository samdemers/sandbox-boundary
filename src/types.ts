export type Decision = "allow" | "deny" | "alert";

export type InjectTarget = "header" | "bearer" | "basic" | "query";

export interface RateBudget {
  requestsPerMinute?: number;
  bytesPerMinute?: number;
}

export interface EgressRule {
  id?: string;
  hosts: string[];
  ports?: number[];
  methods?: string[];
  pathPrefixes?: string[];
  protocols?: Array<"http" | "https">;
}

export interface WorkloadPolicy {
  egress: EgressRule[];
  budgets?: RateBudget;
}

export interface SsrfPolicy {
  allowPrivateNetworks?: boolean;
  allowLoopback?: boolean;
  allowLinkLocal?: boolean;
  allowMetadata?: boolean;
  allowUniqueLocalIpv6?: boolean;
}

export interface ProxyLimits {
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  connectTimeoutMs?: number;
  idleTimeoutMs?: number;
  headersTimeoutMs?: number;
}

export interface GatewayRoute {
  id: string;
  listenHost?: string;
  listenPort: number;
  upstreamHost: string;
  upstreamPort: number;
  tls?: boolean;
  workloadId?: string;
}

export interface PolicyDocument {
  version: 1;
  name?: string;
  defaultWorkload?: string;
  ssrf?: SsrfPolicy;
  limits?: ProxyLimits;
  workloads: Record<string, WorkloadPolicy>;
  gateways?: GatewayRoute[];
}

export interface Destination {
  protocol: "http" | "https";
  host: string;
  port: number;
  path: string;
  method: string;
}

export interface PolicyDecision {
  allowed: boolean;
  reason: string;
  ruleId?: string;
  resolvedAddresses?: string[];
}

export interface SecretBinding {
  host: string;
  pathPrefix?: string;
  inject: InjectTarget;
  headerName?: string;
  queryParam?: string;
  basicUsername?: string;
}

export interface SecretRecord {
  id: string;
  placeholder: string;
  value: string;
  envName?: string;
  bindings: SecretBinding[];
}

export interface PublicSecretRecord {
  id: string;
  placeholder: string;
  envName?: string;
  bindings: SecretBinding[];
}

export interface AuditEventInput {
  workloadId?: string;
  eventType: string;
  method?: string;
  destination?: string;
  decision?: Decision;
  reason?: string;
  bytesIn?: number;
  bytesOut?: number;
  latencyMs?: number;
  details?: Record<string, unknown>;
}

export interface AuditEvent extends AuditEventInput {
  id: number;
  ts: string;
}

export interface AuditQuery {
  workloadId?: string;
  eventType?: string;
  decision?: Decision;
  since?: string;
  until?: string;
  limit?: number;
}

export type HostResolver = (hostname: string) => Promise<string[]>;

export interface IsolationContext {
  workloadId: string;
  cwd: string;
  env: NodeJS.ProcessEnv;
  command: string;
  args: string[];
}

export interface PreparedIsolation {
  driverName: string;
  degraded: boolean;
  degradeReason?: string;
  spawn: () => import("node:child_process").ChildProcess;
  cleanup: () => Promise<void>;
}

export interface IsolationDriver {
  readonly name: string;
  prepare(context: IsolationContext): Promise<PreparedIsolation>;
}

export interface CapabilityGrant {
  id: string;
  workloadId: string;
  expiresAt: string;
  hosts: string[];
  reason?: string;
}

export interface CapabilityController {
  listActive(workloadId: string, now?: Date): CapabilityGrant[];
  requestGrant(grant: Omit<CapabilityGrant, "id">): Promise<CapabilityGrant>;
  pause(workloadId: string, reason: string): Promise<void>;
  resume(workloadId: string): Promise<void>;
}

export interface TlsInspectionHook {
  /**
   * Future seam for TLS MITM inspection of CONNECT tunnels.
   * v1 does not terminate TLS; HTTPS secret injection uses gateway mode.
   */
  inspectConnect?(info: {
    host: string;
    port: number;
    workloadId: string;
  }): Promise<"tunnel" | "terminate">;
}

export interface NetworkEnforcer {
  /**
   * Future seam for kernel-level egress enforcement (nftables, eBPF, netns).
   */
  apply?(workloadId: string, proxyHost: string, proxyPort: number): Promise<void>;
  release?(workloadId: string): Promise<void>;
}

export interface DnsGuard {
  /**
   * Future seam for DNS allowlisting, rebinding, and exfiltration defense.
   */
  resolve?(hostname: string): Promise<string[]>;
}
