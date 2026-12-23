export { PolicyEngine } from "./policy/engine.js";
export { parsePolicyJson, validatePolicy } from "./policy/validate.js";
export { hostMatches, pathMatchesPrefix } from "./policy/hosts.js";
export { classifyAddress, isBlockedAddress } from "./policy/ssrf.js";
export { BoundaryProxy, startProxy } from "./proxy/server.js";
export type { BoundaryProxyOptions, ProxyAddress } from "./proxy/server.js";
export { SecretStore } from "./secrets/store.js";
export { injectSecrets } from "./secrets/inject.js";
export { redactSecrets, redactString } from "./secrets/redact.js";
export { AuditStore } from "./audit/store.js";
export { runSandboxed } from "./runner/run.js";
export type { RunSandboxedOptions, RunSandboxedResult } from "./runner/run.js";
export { scrubEnvironment, DEFAULT_ENV_ALLOWLIST } from "./runner/env.js";
export {
  ProcessScrubDriver,
  LinuxNamespaceDriver,
  defaultIsolationDriver,
} from "./runner/isolation.js";
export {
  SandboxBoundaryError,
  PolicyValidationError,
  SecretStoreError,
  ProxyDeniedError,
} from "./errors.js";
export type {
  AuditEvent,
  AuditEventInput,
  AuditQuery,
  CapabilityController,
  CapabilityGrant,
  Destination,
  DnsGuard,
  EgressRule,
  GatewayRoute,
  HostResolver,
  InjectTarget,
  IsolationDriver,
  NetworkEnforcer,
  PolicyDecision,
  PolicyDocument,
  PublicSecretRecord,
  SecretBinding,
  SecretRecord,
  SsrfPolicy,
  TlsInspectionHook,
  WorkloadPolicy,
} from "./types.js";
