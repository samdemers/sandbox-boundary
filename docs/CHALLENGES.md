# Open technical challenges

v1 implements the plumbing for policy, proxying, secret injection, audit, and process launch. The items below are intentionally unfinished. Each one is a hard systems problem, and each has a seam in the current codebase where a later module can plug in.

## 1. TLS MITM inspection versus gateway termination

**Problem.** HTTPS `CONNECT` tunnels are opaque. The proxy can allow or deny `host:port`, but it cannot see methods, paths, headers, or bodies, so it cannot inject or redact secrets inside the tunnel. Terminating TLS requires a locally trusted CA, careful certificate generation, pinning/bypass detection, and a decision about which workloads are allowed to be intercepted.

**v1 behavior.** Secret injection and redaction work for plain HTTP forward-proxy requests and for gateway routes. A gateway accepts local HTTP, injects credentials, and opens the upstream HTTP or HTTPS connection itself.

**Seams.**
- `TlsInspectionHook` in `src/types.ts`
- `BoundaryProxyOptions.tlsInspection` in `src/proxy/server.ts`
- Gateway listeners started from `policy.gateways`

A later module can terminate selected CONNECT sessions, reuse `injectSecrets()` / `redactSecrets()`, and leave unmatched tunnels as raw pipes.

## 2. Kernel-level network enforcement

**Problem.** Setting `HTTP_PROXY` / `HTTPS_PROXY` is advisory. A child process can ignore those variables and open sockets directly. Hard isolation needs packet or syscall enforcement: nftables owner matches, eBPF cgroup hooks, a dedicated network namespace with a veth pair, or a microVM TAP device that only forwards to the proxy.

**v1 behavior.** The runner scrubs the environment, points proxy variables at the local boundary, and records process start/exit. The default isolation driver does not claim to stop a determined bypass.

**Seams.**
- `NetworkEnforcer` in `src/types.ts`
- `LinuxNamespaceDriver` in `src/runner/isolation.ts`
- `IsolationDriver.prepare()` / `PreparedIsolation.cleanup()`

A later driver can create a netns, attach the enforcer before `spawn`, and release it in `cleanup`. The process-scrub driver should remain the unprivileged fallback.

## 3. DNS exfiltration, rebinding, and TOCTOU

**Problem.** Allowing a hostname is not the same as allowing the address that will be connected. An attacker-controlled name can resolve to a public address during policy evaluation and to `169.254.169.254` or `127.0.0.1` at connect time. DNS queries themselves can carry secrets in labels. Wildcard DNS and split-horizon resolvers make this worse.

**v1 behavior.** The policy engine resolves every hostname, rejects the request if any returned address is private/metadata/loopback (unless explicitly overridden), and the proxy connects to the resolved address rather than re-resolving the name. That closes the simplest rebinding window. It does not pin DNS for the lifetime of a CONNECT tunnel, inspect DNS traffic, or stop a workload from querying an external resolver directly.

**Seams.**
- `HostResolver` and `PolicyEngineOptions.resolver` in `src/policy/engine.ts`
- `DnsGuard` in `src/types.ts`
- SSRF classification in `src/policy/ssrf.ts`

A later guard can replace resolution, log every lookup, and refuse names that change address class between checks.

## 4. Dynamic time-bounded capability grants and pause/resume

**Problem.** Static JSON policy is a poor fit for interactive or long-running jobs that need a temporary extra host, a human approval step, or a freeze while an operator inspects a suspicious request. Grants must expire, survive process restarts if required, and fail closed when the approval channel is down.

**v1 behavior.** Policy is loaded once at process start. There is no grant store, no pause state, and no operator callback.

**Seams.**
- `CapabilityGrant` and `CapabilityController` in `src/types.ts`
- `PolicyEngine.evaluate()` in `src/policy/engine.ts`
- Audit events in `src/audit/store.ts`

A later controller can be consulted after a default-deny decision, emit `capability_pause` audit events, and resume the waiting proxy request.

## 5. Cross-platform filesystem and syscall confinement

**Problem.** Environment scrubbing and a temporary working directory do not stop a child from reading host files, writing outside the workdir, or invoking unexpected syscalls. Linux Landlock and seccomp-bpf, macOS Seatbelt, and Windows job objects each have different privilege and inheritance rules. Doing this without Docker means the runner must apply the profile itself and still let the child reach the local proxy.

**v1 behavior.** `ProcessScrubDriver` always works without root. `LinuxNamespaceDriver` best-effort wraps the child in user and PID namespaces when `unshare` is permitted, and otherwise degrades to process scrubbing.

**Seams.**
- `IsolationDriver` in `src/types.ts`
- `src/runner/isolation.ts`
- `runSandboxed({ isolationDriver })` in `src/runner/run.ts`

A later Landlock/seccomp/Seatbelt driver should implement the same interface, report `degraded: true` when the kernel feature is missing, and keep the proxy reachable on loopback.

## 6. Streaming redaction and large-body handling

**Problem.** v1 buffers request and response bodies up to configured caps, then scans for secret values. That is simple and correct for moderate payloads, but it is a poor fit for large uploads, server-sent events, or chunked CONNECT-adjacent protocols. Streaming redaction must handle secrets that span chunk boundaries without holding the entire body.

**v1 behavior.** Bodies larger than `limits.maxRequestBytes` or `limits.maxResponseBytes` are rejected. Redaction runs on the buffered response.

**Seams.**
- `readLimited()` in `src/util/http.ts`
- `redactSecrets()` in `src/secrets/redact.ts`
- size limits on `PolicyEngine.limits()`

A later streaming redactor can sit in the proxy forward path and keep the same replacement token format, `[REDACTED:<id>]`.
