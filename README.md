# sandbox-boundary

Standalone hard-boundary network egress allowlist, secret-injection proxy, and auditable sandbox process runner.

`sandbox-boundary` sits between an untrusted local workload and the network. It default-denies outbound HTTP and HTTPS `CONNECT`, injects real credentials only for bound destinations, redacts secrets that upstreams echo back, and records every decision in a local SQLite audit log. It runs on Node.js with no Docker, no external APIs, and no hosted control plane.

## Architecture

```
  +------------------+        HTTP_PROXY / gateway         +------------------------+
  | sandboxed child  | ----------------------------------> | BoundaryProxy          |
  | scrubbed env     |                                     |  - PolicyEngine        |
  | placeholder env  | <---------------------------------- |  - SecretStore inject  |
  +------------------+     redacted response               |  - response redactor   |
                                                           +-----------+------------+
                                                                       |
                                                                       | allowlisted egress
                                                                       v
                                                           +------------------------+
                                                           | upstream HTTP / TCP    |
                                                           +------------------------+

  Policy JSON ---> PolicyEngine ---> allow / deny + SSRF + budgets
  Secret file ---> SecretStore  ---> placeholder map + destination bindings
  Every event ---> AuditStore   ---> SQLite + JSONL export
```

```mermaid
flowchart LR
  child[Sandboxed process] -->|HTTP_PROXY or gateway| proxy[BoundaryProxy]
  proxy --> policy[PolicyEngine]
  proxy --> secrets[SecretStore]
  proxy --> audit[AuditStore]
  policy -->|allow| upstream[Allowlisted upstream]
  policy -->|deny| child
  secrets -->|inject on bound host| upstream
  upstream -->|response| proxy
  proxy -->|redacted body| child
```

HTTPS `CONNECT` is allowlisted by host and port and then tunneled. Secret injection over TLS uses gateway mode: the workload talks plain HTTP to a local gateway port, and the proxy injects credentials on the upstream request. TLS interception is left as an open challenge.

## Requirements

- Node.js 20 or newer. Node.js 22+ uses built-in `node:sqlite`. Node.js 20 uses the `better-sqlite3` dependency, which must be installed for the same Node.js major version that will run the process.
- No Docker, no root, and no network access are required to build or test.

## Quickstart

```bash
npm install
npm run build
npm test
```

Validate a policy and start a proxy:

```bash
node dist/cli/index.js policy validate examples/policy.json
node dist/cli/index.js proxy --policy examples/policy.local-test.json --listen 127.0.0.1:8080 --allow-private-networks
```

Run a command behind an ephemeral proxy:

```bash
node dist/cli/index.js run --policy examples/policy.local-test.json --allow-private-networks -- node -e "console.log(process.env.HTTP_PROXY)"
```

`--allow-private-networks` is an explicit local-testing override. Production policies should leave loopback, RFC1918, link-local, and metadata addresses denied.

## Policy files

Policies are JSON documents with `version: 1`. Unknown workloads and unmatched requests are denied.

```json
{
  "version": 1,
  "ssrf": { "allowPrivateNetworks": false },
  "workloads": {
    "default": {
      "budgets": { "requestsPerMinute": 60, "bytesPerMinute": 1048576 },
      "egress": [
        {
          "hosts": ["api.example.com", "*.example.com"],
          "ports": [443],
          "methods": ["GET", "POST"],
          "pathPrefixes": ["/v1"],
          "protocols": ["https"]
        }
      ]
    }
  }
}
```

Host patterns are exact names or a single wildcard prefix (`*.example.com`). `*.example.com` matches subdomains and does not match the apex. Path prefixes match the prefix itself and any child path. Ports default to `80` and `443` when omitted.

SSRF protection resolves each hostname and denies:

- loopback (`127.0.0.0/8`, `::1`)
- RFC1918 and CGNAT ranges
- link-local (`169.254.0.0/16`, `fe80::/10`)
- cloud metadata addresses
- IPv6 unique-local (`fc00::/7`)

## Secrets

The file-backed store encrypts records at rest with AES-256-GCM. Unlock it with a passphrase (`--passphrase-env`) or a 32-byte keyfile.

```bash
export SBX_STORE_PASSPHRASE='replace-me'
node dist/cli/index.js secrets init --file ./secrets.sbx --passphrase-env SBX_STORE_PASSPHRASE
node dist/cli/index.js secrets set \
  --file ./secrets.sbx \
  --passphrase-env SBX_STORE_PASSPHRASE \
  --id api_token \
  --value 'real-token' \
  --host api.example.com \
  --path-prefix /v1 \
  --inject bearer \
  --env-name API_TOKEN
node dist/cli/index.js secrets list --file ./secrets.sbx --passphrase-env SBX_STORE_PASSPHRASE
```

Workloads receive placeholders such as `sbx_secret_api_token`. The proxy replaces a placeholder only when the destination matches the secret binding. A placeholder sent to any other host is refused and audited as an alert. If an upstream echoes the real value, the response and audit fields are rewritten to `[REDACTED:api_token]`.

Injection targets: `bearer`, `basic`, `header`, `query`.

An in-memory store is available for tests and embedding: `SecretStore.memory([...])`.

## CLI

| Command | Purpose |
| --- | --- |
| `proxy` | Run the standalone forward/CONNECT proxy and any policy gateways |
| `run` | Start an ephemeral proxy and execute a child command |
| `policy validate <file>` | Load and schema-check a policy |
| `secrets init/set/list` | Manage the encrypted secret store |
| `audit query/export` | Read SQLite audit events or write JSONL |

Common flags:

- `--policy <file>`
- `--listen <host:port>`
- `--secrets <file>` with `--passphrase-env <VAR>` or `--keyfile <path>`
- `--audit <sqlite>`
- `--allow-private-networks` for local tests only
- `--timeout-ms <n>` and `--isolation process-scrub|linux-namespace` for `run`
- `--` before the child command for `run`

`run` creates a temporary working directory, strips the environment down to a small allowlist, sets `HTTP_PROXY` / `HTTPS_PROXY`, injects placeholder secret variables, and enforces a timeout plus stdout/stderr caps.

## Library API

```ts
import {
  PolicyEngine,
  SecretStore,
  AuditStore,
  startProxy,
  runSandboxed,
} from "sandbox-boundary";

const policy = await PolicyEngine.fromFile("./policy.json");
const secrets = SecretStore.memory();
const audit = await AuditStore.open("./audit.sqlite");
const proxy = await startProxy({ policy, secrets, audit, host: "127.0.0.1", port: 8080 });

await runSandboxed({
  command: "node",
  args: ["job.js"],
  policy,
  secrets,
  audit,
  timeoutMs: 30_000,
});

await proxy.close();
audit.close();
```

Exported building blocks: `PolicyEngine`, `BoundaryProxy`, `SecretStore`, `AuditStore`, `runSandboxed`, isolation drivers, and the TypeScript types for policy, secrets, audit, and future hooks.

## Bare-metal deployment

1. Install Node.js 22+ on the host.
2. Copy the built tree to `/opt/sandbox-boundary` and run `npm ci --omit=dev && npm run build` if you did not copy `dist/`.
3. Create a system user and directories:

```bash
sudo useradd --system --home /opt/sandbox-boundary --shell /usr/sbin/nologin sandbox-boundary
sudo mkdir -p /etc/sandbox-boundary /var/lib/sandbox-boundary
sudo cp examples/policy.json /etc/sandbox-boundary/policy.json
```

4. Initialize the secret store, write `/etc/sandbox-boundary/proxy.env` with `SBX_STORE_PASSPHRASE=...` and mode `0600`.
5. Install the unit file and start the service:

```bash
sudo cp deploy/sandbox-boundary.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sandbox-boundary
```

The sample unit binds the proxy to `127.0.0.1:8080`, stores audit data under `/var/lib/sandbox-boundary`, and enables basic systemd hardening. Point local workloads at `HTTP_PROXY=http://127.0.0.1:8080`.

## Open challenges

v1 is complete for policy enforcement, local proxying, secret injection, audit, and process launch. Harder isolation problems are documented in [docs/CHALLENGES.md](docs/CHALLENGES.md), with the code seams where later modules should plug in:

1. TLS MITM inspection versus gateway termination
2. Kernel-level network enforcement
3. DNS exfiltration and rebinding / TOCTOU defense
4. Time-bounded capability grants and pause/resume
5. Cross-platform filesystem and syscall confinement
6. Streaming redaction for large bodies

## License

MIT. See [LICENSE](LICENSE).
