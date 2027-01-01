# Cloudflare Containers & Durable Object Container API — Technical Specification

> **Research Date:** 2027-01-01 (reflecting Cloudflare docs updated December 2026, `workerd` `main`, `@cloudflare/containers` v0.3.7, and `@cloudflare/sandbox` v1.0.3)
> **Primary Sources Verified:**
> - `github.com/cloudflare/workerd` (`src/workerd/api/container.h`, `src/workerd/api/container.c++`, `src/workerd/io/container.capnp`)
> - `github.com/cloudflare/containers` (`@cloudflare/containers` v0.3.7 — now officially deprecated in favor of native `this.ctx.container`)
> - `github.com/cloudflare/sandbox-sdk` (`@cloudflare/sandbox` v1.0.3 — Sandbox SDK 1.0)
> - `developers.cloudflare.com/containers/` (`api/durable-object-container`, `configuration/outbound-traffic`, `configuration/scheduling-policy`, `configuration/wrangler`, `platform/limits`, `guides/snapshots`)
> - `developers.cloudflare.com/sandbox/` (`sdk/migrate/changes-in-1-0`, `sdk/migrate/outbound-traffic`, `concepts/security`, `concepts/lifetime`)
> - `developers.cloudflare.com/workers/` (`runtime-apis/fetch`, `configuration/federated-credentials`, `configuration/secrets`, `platform/limits`, `runtime-apis/context`)

---

## 1. Repository Structure & Package Exports: `cloudflare/containers` (`@cloudflare/containers`)

> **Deprecation Notice:** Both the `@cloudflare/containers` npm package and the `default` scheduling policy are **officially deprecated** by Cloudflare as of late 2026. New projects should extend `DurableObject` from `cloudflare:workers`, call `this.ctx.container` directly, and use the `durable_object` scheduling policy (`schedulingPolicy: "durable-object"` in `cloudflare.config.ts`).

### 1.1 Repository Layout (`github.com/cloudflare/containers`)

```text
cloudflare/containers/
├── package.json                  # @cloudflare/containers v0.3.7, peerDep @cloudflare/workers-types >=4.20260402.1
├── docs/
│   └── egress.md                 # Egress interception docs for Container + ContainerProxy
├── src/
│   ├── index.ts                  # Public barrel exports
│   ├── lib/
│   │   ├── container.ts          # Container (extends DurableObject) + ContainerProxy (extends WorkerEntrypoint)
│   │   ├── helpers.ts            # generateId, parseTimeExpression
│   │   └── utils.ts              # getRandom, loadBalance, getContainer, switchPort
│   ├── types/
│   │   └── index.ts              # ContainerOptions, ContainerStartConfigOptions, StopParams, WaitOptions, State, etc.
│   └── tests/                    # Unit tests (container.test.ts, container-race.test.ts)
└── examples/
    ├── basic/
    ├── core-tests/
    ├── egress-interception/      # ContainerProxy + allowedHosts/deniedHosts/outboundByHost/interceptHttps
    ├── egress-tests/             # Vitest integration tests for egress rules & trailing-dot normalization
    ├── fuse-on-r2/
    ├── load-balancing/
    ├── multiple-ports/
    ├── timeout/
    └── websocket/
```

### 1.2 Exact Package Exports (`src/index.ts`)

```ts
// Runtime values
export { Container, ContainerProxy, outboundParams } from './lib/container';
export { getRandom, loadBalance, getContainer, switchPort } from './lib/utils';

// TypeScript types
export type {
  OutboundHandler,
  OutboundHandlerContext,
  OutboundHandlerParams,
  OutboundHandlerParamsOf,
  OutboundHandlers,
} from './lib/container';
export type {
  ContainerOptions,
  ContainerEventHandler,
  ContainerMessage,
  ContainerStartConfigOptions,
  StopParams,
  WaitOptions,
  State,
} from './types';
```

### 1.3 `@cloudflare/containers` Wrapper vs. Native `ctx.container` Differences

| Capability / Behavior | `@cloudflare/containers` (`Container` class, deprecated) | Native Durable Object Container API (`this.ctx.container`) |
| --- | --- | --- |
| **Base class** | `extends Container<Env>` (wraps `DurableObject`) | `extends DurableObject<Env>` from `"cloudflare:workers"` |
| **`enableInternet` default** | `true` | **`false`** (fail-closed by default) |
| **Scheduling policy** | Designed for legacy `default` policy | Supports `durable_object` (beta, recommended) and `default` |
| **Per-start image / instance / snapshot** | Not exposed via `ContainerStartConfigOptions` | `start({ image \| containerSnapshot, instance, env, entrypoint, enableInternet, labels })` |
| **Inactivity shutdown** | `sleepAfter = '10m'` managed via DO alarms + `SIGTERM` | `await ctx.container.setInactivityTimeout(durationMs)` (up to 6h; must be re-set on DO restart) |
| **Outbound proxy architecture** | Requires `export { ContainerProxy } from '@cloudflare/containers'`; uses `ctx.exports.ContainerProxy({ props })` with static registries (`outboundByHost`, `outboundHandlers`, `outbound`) and persisted DO storage (`OUTBOUND_CONFIGURATION`) | You export your own `WorkerEntrypoint<Env, Props>` class(es) and register via `interceptOutboundHttp()`, `interceptAllOutboundHttp()`, `interceptOutboundHttps()` with `this.ctx.exports.MyHandler({ props })` |
| **Blocked request HTTP status** | HTTP `520` (`"Origin is disallowed"`) | Application-controlled (e.g., `new Response("Forbidden", { status: 403 })`) |
| **HTTP request forwarding** | `defaultPort`, `containerFetch()`, `switchPort()` | `this.ctx.container.getTcpPort(port).fetch(request)` + app readiness check |
| **Process execution** | Not wrapped | Native `this.ctx.container.exec(cmd, options)` (with PTY, streams, `AbortSignal`) |
| **Routing helpers** | `getContainer(binding, name)` (default `"cf-singleton-container"`), `getRandom(binding, n)` | `binding.getByName(name)` directly on `DurableObjectNamespace` |

**How `ContainerProxy` works inside `@cloudflare/containers` (`src/lib/container.ts`):**
- `ContainerProxy extends WorkerEntrypoint<Cloudflare.Env, ContainerProxyOptions>` receives `{ enableInternet, containerId, className, outboundByHostOverrides, outboundHandlerOverride, allowedHosts, deniedHosts, interceptAll }` via `this.ctx.props`.
- Normalizes trailing dots on hostnames (`normalizeHostname`), then evaluates in strict order:
  1. `deniedHosts` (glob match → HTTP 520)
  2. `allowedHosts` (whitelist gate; non-match → HTTP 520; gates even `outboundByHost`)
  3. `outboundByHostOverrides` (runtime override, exact then glob)
  4. `static outboundByHost` (exact then glob)
  5. `outboundHandlerOverride` (runtime catch-all, only in `interceptAll` mode)
  6. `static outbound` (catch-all, only in `interceptAll` mode)
  7. `allowedHosts` fallback → `fetch(request)`
  8. `enableInternet` fallback → `fetch(request)`
  9. Default deny → HTTP 520.
- `applyOutboundInterception()` promotes to intercept-all (`interceptAllOutboundHttp` + `interceptOutboundHttps('*', ...)` if `interceptHttps === true`) whenever `outbound`, `allowedHosts`, `deniedHosts`, or runtime setters are used; otherwise uses per-host `interceptOutboundHttp(host, fetcher)` (+ `interceptOutboundHttps(host, fetcher)`).
- Note: `interceptHttps` checks `typeof this.container.interceptOutboundHttps === 'function'` (requires runtime dated `2026-04-02` or later).

---

## 2. Native `ctx.container` Durable Object API (`workerd` + Official Spec)

Available as `this.ctx.container` (`Container | undefined`) inside any `DurableObject` class attached to a Container application.

### 2.1 Complete Native TypeScript Interface (Derived from `workerd/src/workerd/api/container.h`)

```ts
interface Container {
  /** True while starting or running; set to false on exit or failed start (even without monitor()). */
  readonly running: boolean;

  /**
   * durable_object scheduling policy only.
   * Read-only map from configured image key -> digest-pinned Cloudflare managed registry reference.
   */
  readonly images: Record<string, string>;

  start(options?: ContainerStartupOptions): void;
  inspect(): Promise<ContainerInfo | null>;
  exec(cmd: string[], options?: ContainerExecOptions): Promise<ExecProcess>;
  snapshotContainer(options?: ContainerSnapshotOptions): Promise<ContainerSnapshot>;
  destroy(error?: unknown): Promise<void>;
  signal(signo: number): void;
  setInactivityTimeout(durationMs: number | bigint): Promise<void>;
  getTcpPort(port: number): Fetcher;
  monitor(): Promise<void>;

  interceptOutboundHttp(addr: string, binding: Fetcher): Promise<void>;
  interceptAllOutboundHttp(binding: Fetcher): Promise<void>;
  interceptOutboundHttps(addr: string, binding: Fetcher): Promise<void>;

  // Experimental (only exposed under workerd experimental compatibility flag):
  // interceptOutboundTcp(addr: string, binding: Fetcher): Promise<void>;
  // snapshotDirectory(options: ContainerDirectorySnapshotOptions): Promise<ContainerDirectorySnapshot>;
  // setLabels(labels: Record<string, string>): Promise<void>;
}
```

### 2.2 `start()` Options & Behavior

```ts
type ContainerInstanceType =
  | "lite"
  | "basic"
  | "standard-1"
  | "standard-2"
  | "standard-3"
  | "standard-4";

interface ContainerStartResources {
  vcpu: number;      // Fractional vCPU cores, min 0.0625 (1/16)
  memoryMib: number; // Positive integer in MiB (2^20 bytes), min 256
  diskMb: number;    // Positive integer in MB (10^6 bytes), min 2000
}

type ContainerStartupOptions = {
  entrypoint?: string[];
  enableInternet?: boolean; // Defaults to false
  env?: Record<string, string>;
  instance?: ContainerInstanceType | ContainerStartResources; // durable_object only; defaults to "lite"
  labels?: Record<string, string>; // Up to 10 labels; name 1–16 bytes, value <=64 bytes, no control chars
  // Note: hardTimeout (number | bigint) exists in workerd under experimental/capnp; directorySnapshots also in workerd
} & (
  | { image: string; containerSnapshot?: never }
  | { image?: never; containerSnapshot?: { id: string } }
);
```

Key semantics of `start()`:
- **Synchronous return, asynchronous boot:** `start()` validates options, sets `running = true` immediately, initiates boot, and returns `void` **before** the container or application is ready to accept traffic. Catch boot failures via `monitor()`.
- **Required source under `durable_object` policy:** Must supply either `image` OR `containerSnapshot` (mutually exclusive; passing both or empty throws `TypeError`). If neither is passed under `durable_object`, `monitor()` rejects.
- **`image` values:** Either a property from `this.ctx.container.images.<key>` (digest-pinned at deploy time) or the Cloudflare-managed base image `"cloudflare/debian-trixie"` (Debian Trixie slim + Node.js 24.20.0, no `images` config needed).
- **`instance` aliases:** Only `"lite"`, `"basic"`, `"standard-1"`, `"standard-2"`, `"standard-3"`, `"standard-4"` or custom `{ vcpu, memoryMib, diskMb }` are accepted at runtime. Legacy aliases `"dev"` and `"standard"` are **rejected** by `start()` with `TypeError`.
- **`enableInternet`:** Defaults to `false`. Takes effect only at container startup (cannot be toggled without restart).
- **`env` limits & inheritance:**
  - Each variable: up to **16,000 UTF-8 bytes** (`name` + `value`, excluding `=`).
  - Total across all `env`: up to **640,000 UTF-8 bytes**.
  - Throws `Error` if name contains `=` or name/value contains NUL (`\0`). Size-limit violations fail startup and reject `monitor()`.
  - **Critical production caveat:** Processes started via `exec()` do **NOT** inherit `start({ env })` or Dockerfile `ENV` variables except `PATH`! (Local Docker dev *can* inherit them, masking production bugs. Always pass required env vars explicitly in `exec(cmd, { env })`.)
- **Exceptions:**
  - `Error`: container is already running, label limits exceeded, invalid `env` characters.
  - `TypeError`: both `image` and `containerSnapshot` set, either empty, unknown `instance` name.
  - `RangeError`: custom `instance` property missing or out of range.

### 2.3 Outbound Traffic Interception API

#### Methods & Signatures
1. **`interceptOutboundHttp(addr: string, binding: Fetcher): Promise<void>`**
   - `addr`: hostname (`"api.example.com"`), hostname glob (`"*.example.com"`), IP address, `IP:port` (`"15.0.0.1:80"`), or CIDR range (`"203.0.113.0/24"`, IPv4 and IPv6 registered separately).
   - Default port if omitted: **port 80**. Does **not** intercept HTTPS (port 443).
   - Virtual hostnames (e.g., `"my.kv"`, `"my.worker"`) do not need to exist in public DNS.
2. **`interceptAllOutboundHttp(binding: Fetcher): Promise<void>`**
   - Under the hood in `workerd` (`container.c++` lines 722–732), registers two `setEgressHttp` rules: `"0.0.0.0/0"` and `"::/0"` on **port 80**.
   - Does **not** intercept other ports or HTTPS on port 443.
3. **`interceptOutboundHttps(addr: string, binding: Fetcher): Promise<void>`**
   - `addr`: hostname, hostname glob (where `*` matches any sequence of characters), or `"*"` (all HTTPS traffic), with optional port (`"api.example.com:8443"`).
   - Default port if omitted: **port 443**.
   - Matches against the **TLS SNI (Server Name Indication)** hostname sent by the client.
   - **Bare IP limitation:** When `enableInternet: false` and `"*"` is registered, HTTPS requests to bare IP literals (e.g., `https://203.0.113.10/`) fail because there is no SNI hostname.
4. **Experimental (not GA):** `interceptOutboundTcp(addr: string, binding: Fetcher)` exists in `workerd` only behind `experimental` flag; `addr` is `<ip|cidr>[:port]` (no hostname globs) and routes to a `connect()` handler.

#### `WorkerEntrypoint` & `ctx.exports` Signatures
```ts
import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";

interface OutboundProps {
  sandboxId: string;
}

export class OutboundHandler extends WorkerEntrypoint<Env, OutboundProps> {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    // CRITICAL SECURITY CHECK:
    // For HTTPS, the intercept matched TLS SNI, but request.url comes from the
    // container-controlled HTTP Host header! Always validate protocol + hostname.
    if (url.protocol !== "https:" || url.hostname !== "api.github.com") {
      return new Response("Forbidden", { status: 403 });
    }
    const headers = new Headers(request.headers);
    headers.set("Authorization", `Bearer ${this.env.GITHUB_TOKEN}`);
    // CRITICAL: redirect: "manual" prevents leaking injected credentials on 3xx to another host!
    return fetch(new Request(url, { ...request, headers }), { redirect: "manual" });
  }
}

// Registration inside Durable Object:
const handler = this.ctx.exports.OutboundHandler({
  props: { sandboxId: this.ctx.id.toString() },
});
await this.ctx.container!.interceptAllOutboundHttp(handler);
await this.ctx.container!.interceptOutboundHttps("*", handler);
```
- Outbound `WorkerEntrypoint` handlers run on the **same physical machine** as the container, inside the Workers runtime (outside the container VM), with full access to `this.env` bindings (KV, R2, D1, Secrets, Federated Credentials, Durable Objects, Service Bindings).
- `this.ctx.exports.<ClassName>` can be passed directly (no props) or invoked with `({ props })` to create a per-instance `Fetcher` binding.
- **`ctx.exports` requirement:** Enabled by default on `compatibility_date >= "2025-11-17"`. For earlier compatibility dates, add `"enable_ctx_exports"` to `compatibility_flags`. (Omit `"enable_ctx_exports"` on `>= 2025-11-17` to avoid redundant-flag warnings.)

#### Handler Precedence, Entry Limits, & Runtime Updates
- **Protocol separation:** `interceptOutboundHttp()` / `interceptAllOutboundHttp()` handle HTTP; `interceptOutboundHttps()` handles HTTPS.
- **Registration order precedence (first-match wins):**
  - A specific hostname intercept registered **before** `interceptAllOutboundHttp()` or `"*"` receives requests for that hostname (even if the broader rule is later re-registered).
  - A specific hostname intercept registered **after** `interceptAllOutboundHttp()` or `"*"` on the same protocol/port **receives no requests**.
  - **Always register specific hostnames first** (e.g., `S3Mount` / `DirectoryBackup` gateways before catch-all `Outbound`).
- **No intercept matched:** Reaches public Internet if `enableInternet: true`; denied if `enableInternet: false`.
- **128-Entry Shared Limit:**
  - Every container has **128 intercept entries** shared across `interceptOutboundHttp`, `interceptOutboundHttps`, and `interceptAllOutboundHttp`:
    - Hostname or hostname glob (including `"*"`): **2 entries** (IPv4 + IPv6).
    - IP address, `IP:port`, or CIDR range: **1 entry**.
    - `interceptAllOutboundHttp()`: **2 entries** (`0.0.0.0/0` + `::/0`).
    - Same hostname for both HTTP and HTTPS: **4 entries** (max 64 hostnames for single protocol, or 32 for both HTTP+HTTPS, or 128 IPs/CIDRs).
  - Exceeding 128 entries throws `Error("You can't configure more than 128 egress interceptors")`; previously registered intercepts keep working.
  - Re-registering an **existing** target uses **0 additional entries**.
- **Runtime Updates Without Restart:**
  - Intercepts can be registered **before or after** `start()`.
  - Re-registering an existing target replaces its handler/props atomically; **open connections use the new handler without being dropped**.
  - **Cannot remove** an intercept while the container runs — replace it with a deny handler instead, OR (recommended for dynamic policy sets) register `interceptAllOutboundHttp()` + `interceptOutboundHttps("*")` once and evaluate dynamic rules inside the `WorkerEntrypoint` (either via re-registered `props` or by querying DO storage via RPC/KV).
- **Lifetime:** Intercepts last only until the container stops. You **must** re-register them on every new `start()` (and after a DO restart if setup might have been interrupted by a deploy).

### 2.4 HTTPS Interception CA Certificate & Container Trust

- **CA file path inside container:** `/etc/cloudflare/certs/cloudflare-containers-ca.crt`
- **Generation timing:** Created ephemerally at runtime when an HTTPS intercept is active. **Register HTTPS intercepts before calling `start()`** so the file exists before the container entrypoint runs (if registered after `start()`, wait for `[ -s /etc/cloudflare/certs/cloudflare-containers-ca.crt ]` with a timeout, e.g., 10s).
- **Per-container rotation:** Each new container instance gets a **new ephemeral CA certificate**. Never bake it into Dockerfiles. If restoring from a **snapshot**, overwrite the system bundle from a saved clean copy rather than appending (otherwise stale CAs accumulate).

#### Client Trust Configuration Matrix

| Runtime / Tool | Environment Variable / Mechanism | Notes |
| --- | --- | --- |
| **Node.js** | `NODE_EXTRA_CA_CERTS=/etc/cloudflare/certs/cloudflare-containers-ca.crt` (or `--use-system-ca` on Node 24+ / 22.15.0+ after OS store update) | **Appends** to Node's built-in root CAs. Works even when intercepting only specific hostnames. |
| **OpenSSL / Go / Rust (`openssl`) / Ruby** | `SSL_CERT_FILE` | **Replaces** trust store! Point directly to `/etc/cloudflare/certs/cloudflare-containers-ca.crt` ONLY when intercepting `*` (all HTTPS); otherwise point to combined OS bundle (`/etc/ssl/certs/ca-certificates.crt`). |
| **curl** | `CURL_CA_BUNDLE` (or OS trust store) | **Replaces** trust store when set; same `*`-only vs. combined-bundle rule as `SSL_CERT_FILE`. |
| **Git** | `GIT_SSL_CAINFO` (or OS trust store) | **Replaces** trust store when set; same `*`-only vs. combined-bundle rule. |
| **Python `requests` / `httpx`** | `REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt` (after OS bundle update) or `SSL_CERT_FILE` | `requests` uses bundled `certifi` and ignores OS trust store by default; `REQUESTS_CA_BUNDLE` replaces `certifi` with the specified bundle. |
| **OS Trust Store — Debian/Ubuntu/Alpine** | `cp /etc/cloudflare/certs/cloudflare-containers-ca.crt /usr/local/share/ca-certificates/cloudflare-containers-ca.crt && update-ca-certificates` | Requires `ca-certificates` package. Combined bundle: `/etc/ssl/certs/ca-certificates.crt`. |
| **OS Trust Store — Fedora/RHEL** | `cp /etc/cloudflare/certs/cloudflare-containers-ca.crt /etc/pki/ca-trust/source/anchors/cloudflare-containers-ca.crt && update-ca-trust` | Requires `ca-certificates` package. |
| **OS Trust Store — Arch** | `cp /etc/cloudflare/certs/cloudflare-containers-ca.crt /etc/ca-certificates/trust-source/anchors/cloudflare-containers-ca.crt && trust extract-compat` | — |

> **Remember `exec()` env isolation:** Because `exec()` does not inherit `start({ env })` in production (only `PATH`), pass `TRUST_ENV` (e.g., `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `REQUESTS_CA_BUNDLE`) in `exec(cmd, { env })` on every command making HTTPS calls — or update the OS bundle once at startup and still pass `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE` to `exec()`.

### 2.5 Non-HTTP Traffic & DNS Behavior When `enableInternet: false`

- **Non-HTTP/HTTPS protocols (raw TCP, UDP, ICMP, SSH, arbitrary ports):** Never reach outbound HTTP/HTTPS handlers. When `enableInternet: false`, all non-intercepted traffic is **denied / times out**.
- **DNS Exfiltration Protection:**
  - When `enableInternet: false`, **no public DNS resolver answers lookups** — DNS queries never leave the container host, preventing DNS tunneling / data exfiltration.
  - The container's local network stack synthesizes `A` and `AAAA` answers with **placeholder IP addresses** that route to the registered intercept:
    - Specific hostname intercept (e.g., `api.example.com`): only `api.example.com` resolves.
    - `interceptAllOutboundHttp()`, `"*"` target, `0.0.0.0/0`, or `::/0`: **every** hostname resolves to a placeholder IP (even non-existent domains), and the `WorkerEntrypoint` enforces allow/deny.
    - Specific IP or non-wildcard CIDR targets: add **no** DNS answers.
    - Any uncovered hostname (or lookup made before intercept registration): **times out**.
- **Local Development Parity:** `wrangler dev` and `cf dev` spawn a sidecar process in the container's network namespace applying Linux `TPROXY` rules to route matching traffic to local `workerd`.

### 2.6 Networking, Process Execution, Snapshots & Lifecycle Methods

#### `getTcpPort(port: number): Fetcher`
- Returns a `Fetcher` bound to TCP `port` inside the container:
  - **HTTP / WebSocket forwarding:** `await this.ctx.container.getTcpPort(8080).fetch(request)`. Streams bodies, propagates cancellation, and preserves inbound WebSocket upgrades (`101 Switching Protocols`) when the response is returned directly.
  - **Raw TCP (e.g., gRPC / custom protocols):** `const conn = this.ctx.container.getTcpPort(8080).connect("10.0.0.1:8080"); await conn.opened;` (uses `conn.readable` / `conn.writable`).

#### `exec(cmd: string[], options?: ContainerExecOptions): Promise<ExecProcess>`
- **Native on `ctx.container`!** Runs `cmd[0]` directly with `cmd.slice(1)` (**no shell** — pass `["sh", "-c", ...]` or `["bash", "-lc", ...]` if shell syntax is needed).
- Does **not** start a stopped container (rejects with `Error` if `!running`); **waits** for a starting container up to its startup deadline.
- **Options (`ContainerExecOptions`):**
  - `stdin?: ReadableStream | "pipe"` (omitted → closed/EOF; with `pty`, defaults to `"pipe"`).
  - `stdout?: "pipe" | "ignore"` (default `"pipe"`).
  - `stderr?: "pipe" | "ignore" | "combined"` (default `"pipe"`; `"combined"` requires `stdout: "pipe"`; with `pty`, must be `"combined"`).
  - `cwd?: string`
  - `env?: Record<string, string>` (inherits only `PATH` from container startup in production!).
  - `user?: string` (`user[:group]`, name or UID/GID). **Security caution:** Under `durable_object` scheduling, **every process has full root Linux capabilities regardless of `user`** — file permissions do not restrict it and it can switch back to root! `user` only sets ownership of created files. (Under legacy `default` scheduling, non-root users have no capabilities.) The container VM itself is the security boundary, not Linux users inside it.
  - `signal?: AbortSignal` (aborting sends `SIGKILL` to the spawned PID; clear timers on exit rather than using `AbortSignal.timeout()` to avoid signaling exited PIDs; enable `enable_request_signal` flag to tie to client HTTP disconnect via `request.signal` on DO `fetch()`).
  - `pty?: boolean | { cols?: number; rows?: number }` (`true` → `80x24`, converts line endings to `\r\n`).
- **`ExecProcess` handle:**
  - `stdin: WritableStream | null` (test truthiness — runtime yields `undefined` when absent, types declare `| null`)
  - `stdout: ReadableStream | null`, `stderr: ReadableStream | null`
  - `pid: number`, `isPty: boolean`, `exitCode: Promise<number>` (non-zero resolves normally)
  - `output(): Promise<{ stdout: ArrayBuffer; stderr: ArrayBuffer; exitCode: number }>` (single-use; buffers entire output in DO's 128 MB isolate memory — stream large outputs concurrently instead!)
  - `kill(signal?: number): void` (default `15` / `SIGTERM`; valid range `1–64`; signals **only** the direct child PID, not grandchildren!)
  - `resize(cols: number, rows: number): void` (PTY only; valid range `1–65535`).
- **Retry safety:** `exec()` / `output()` / `exitCode` can reject after the process has already started or mutated disk; never blindly retry non-idempotent commands.

#### `inspect(): Promise<ContainerInfo | null>`
- Returns `{ image: string; labels: Record<string, string> }` while running, or `null` when stopped/failed/destroyed.
- `image` is `""` while still starting or when restored from a `containerSnapshot`.

#### Snapshots API (`durable_object` policy only, Public Beta)
- **`snapshotContainer(options?: { name?: string }): Promise<ContainerSnapshot>`**
  - Returns `{ id: string; size: number; name?: string }` (plain serializable data object — store in DO SQLite/KV; shareable across DOs in the same application).
  - Captures **writable root filesystem only** — does **not** capture memory, running processes, `/run` (tmpfs), or separately mounted filesystems (e.g., FUSE/R2).
  - **Immutable & image-coupled:** Tied to the exact image digest it was created from; not portable across image updates.
  - **Restore:** Pass `{ containerSnapshot: snapshot }` (or `{ containerSnapshot: { id } }`) to `start()`. Runs the container entrypoint fresh.
  - **Retention & Management:** Implicit **30-day TTL** refreshed on every restore. No Worker API to list/delete — use `cf containers snapshots list|get|delete` or REST API `GET|DELETE /client/v4/accounts/$ACCOUNT_ID/containers/snapshots[/$SNAPSHOT_ID]` (supports `?jurisdiction=eu|fedramp|us`; delete returns `409 SNAPSHOT_HAS_CHILDREN` or `SNAPSHOT_IN_USE` if referenced).

#### Lifecycle Methods
- **`setInactivityTimeout(durationMs: number | bigint): Promise<void>`**
  - Range: `> 0` and `<= 21_600_000` (6 hours). Throws `TypeError` if `<= 0`; rejects if `> 6h`.
  - Countdown begins **only after the Durable Object becomes inactive** (no active requests, alarms, streaming responses, or accepted WebSockets). Code running *inside* the container does **not** keep the container alive — use a DO alarm loop to keep long background tasks alive.
  - **Does NOT survive DO restart/eviction/deploy:** Must be called after `start()` **and** again in the DO `constructor` via `ctx.blockConcurrencyWhile(() => container.setInactivityTimeout(ms))` whenever `ctx.container?.running` is true!
  - On expiry, Cloudflare sends `SIGTERM` and stops the VM shortly after.
- **`monitor(): Promise<void>`**
  - Resolves on exit code `0` or `destroy()` without error; rejects with `Error` (with `.exitCode` on non-zero exit) or the `error` passed to `destroy()`.
  - Throws `Error` if the DO has never started / has no container.
  - Keeps DO in memory for **up to 15 minutes** (on `compatibility_date >= 2026-10-01` or with `durable_object_io_tasks_prevent_eviction`). Does **not** wake an evicted DO and does **not** carry across DO restarts (call again in constructor if `running`).
- **`signal(signo: number): void`** — Sends POSIX signal (e.g., `15` `SIGTERM`, `9` `SIGKILL`) to container PID 1.
- **`destroy(error?: unknown): Promise<void>`** — Immediately terminates the container without graceful shutdown.

---

## 3. Configuration Formats (`wrangler.jsonc`, `wrangler.toml`, `cloudflare.config.ts`)

### 3.1 Compatibility Dates & Flags

| Feature | Default `compatibility_date` | Explicit Flag (for older dates) | Notes |
| --- | --- | --- | --- |
| `ctx.exports` (required for outbound handlers) | `2025-11-17` | `enable_ctx_exports` | Omit flag when date `>= 2025-11-17` to avoid redundant-flag warning. |
| `interceptOutboundHttps()` runtime support | `2026-04-02` | — | Runtime/Wrangler dated `2026-04-02` or later required. |
| `nodejs_compat` + `nodejs_compat_v2` | `2026-08-04` | `nodejs_compat` | Needed by `@cloudflare/sandbox` `Files` (`node:os` errno mapping). |
| `monitor()` prevents DO eviction (up to 15m) | `2026-10-01` | `durable_object_io_tasks_prevent_eviction` | Prevents DO from evicting while awaiting `monitor()`. |
| `fetch(..., { redirect: "error" })` | `2026-12-22` | `fetch_redirect_error` | Useful for SSRF/credential safety in outbound handlers. |
| Client disconnect aborts `request.signal` in DO `fetch()` | Opt-in flag | `enable_request_signal` | Required to propagate HTTP disconnect to `exec(..., { signal: request.signal })`. |

> Recommended `compatibility_date`: `"2026-12-30"` (or current date) with Wrangler `>= 4.136.0` (or latest `cf` CLI).

### 3.2 `wrangler.jsonc` (`durable_object` Scheduling Policy)

```jsonc
{
  "$schema": "./node_modules/wrangler/config-schema.json",
  "name": "openshell-sandbox",
  "main": "src/index.ts",
  "upload_source_maps": true,
  "compatibility_date": "2026-12-30",
  // Only needed if compatibility_date < "2025-11-17":
  // "compatibility_flags": ["enable_ctx_exports"],
  "containers": [
    {
      "class_name": "SandboxDO",
      "scheduling_policy": "durable_object",
      // Optional: disable `wrangler containers ssh` / `cf containers ssh` (defaults to true)
      "ssh": { "enabled": false },
      // Up to 100 named images (key length 1–128 chars), exposed on ctx.container.images.<key>
      "images": {
        "base": {
          "dockerfile": "./container/Dockerfile"
          // Optional: "build_context": "./container", "build_vars": { "FOO": "bar" }
          // Optional: "jurisdictions": ["us"] // "eu" | "fedramp" | "retail" | "us"
        },
        "pinned": {
          // Digest-pinned Cloudflare managed registry image ONLY (no direct Docker Hub/ECR/GAR)
          "image": "registry.cloudflare.com/<ACCOUNT_ID>/<REPO>@sha256:<DIGEST>"
        }
      }
      // NOTE: `max_instances` and `instance_type` are NOT supported under `durable_object` policy!
    }
  ],
  "durable_objects": {
    "bindings": [
      {
        "name": "SANDBOX",
        "class_name": "SandboxDO"
      }
    ]
  },
  // Preferred modern DO declaration (mutually exclusive with legacy `migrations`):
  "exports": {
    "SandboxDO": {
      "type": "durable-object",
      "storage": "sqlite"
    }
  },
  // Optional: validate required secrets before deploy
  "secrets": {
    "required": ["UPSTREAM_API_KEY"]
  },
  // Optional: Federated OIDC credentials (zero static secrets)
  "federated_credentials": [
    {
      "binding": "ANTHROPIC_FED",
      "provider": "anthropic",
      "organization_id": "<ORG_UUID>",
      "federation_rule_id": "fdrl_...",
      "workspace_id": "wrkspc_..."
    }
  ],
  "observability": {
    "enabled": true,
    "traces": { "enabled": true }
  }
}
```

### 3.3 `wrangler.toml` Equivalent

```toml
name = "openshell-sandbox"
main = "src/index.ts"
upload_source_maps = true
compatibility_date = "2026-12-30"

[[containers]]
class_name = "SandboxDO"
scheduling_policy = "durable_object"

[containers.ssh]
enabled = false

[containers.images.base]
dockerfile = "./container/Dockerfile"

[[durable_objects.bindings]]
name = "SANDBOX"
class_name = "SandboxDO"

[exports.SandboxDO]
type = "durable-object"
storage = "sqlite"
```

### 3.4 `cloudflare.config.ts` (Cloudflare `cf` CLI Programmatic Config)

Note the **camelCase** and **hyphenated `"durable-object"`** naming in `cloudflare.config.ts` vs. snake_case `"durable_object"` in Wrangler:

```ts
import { bindings, defineConfig, defineContainer, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const sandboxContainer = defineContainer({
  name: "openshell-sandbox",
  schedulingPolicy: "durable-object", // Note hyphenated value!
  ssh: { enabled: false },
  images: {
    base: { dockerfile: "./container/Dockerfile" }, // buildContext, buildVars, or `reference` for registry digest
  },
});

export default defineConfig({
  worker: {
    name: "openshell-sandbox",
    entrypoint,
    compatibilityDate: "2026-12-30",
    exports: {
      SandboxDO: exports.durableObject({
        storage: "sqlite",
        container: sandboxContainer,
      }),
    },
    env: {
      UPSTREAM_API_KEY: bindings.secret(),
      ORDERS_AWS: bindings.federatedCredential({
        provider: "aws",
        roleArn: "arn:aws:iam::123456789012:role/sandbox-worker",
        region: "us-east-1",
      }),
    },
  },
  containers: [sandboxContainer],
});
```

Key configuration rules:
- **Immutability:** `scheduling_policy` is immutable per Container application; switching from `default` to `durable_object` requires creating a new Container application.
- **`exports` vs. `migrations`:** New apps should use `exports` (SQLite-backed DO); do **not** mix `exports` and legacy `migrations` in the same config.
- **Managed Registry only:** Named `image` / `reference` entries under `durable_object` must point to `registry.cloudflare.com/<ACCOUNT_ID>/<REPO>@sha256:<DIGEST>` (or regional `eu.registry.cloudflare.com`, `us.registry.cloudflare.com`, `frm.registry.cloudflare.com`). External registries (Docker Hub, ECR, GAR) must be pushed to the Cloudflare managed registry first (or wrapped in a local `Dockerfile` with `FROM ...`).

---

## 4. Platform Limits, Security Rules & Credential Mechanisms

### 4.1 Container Instance Types & Account Limits

| Instance Type | vCPU | Memory | Disk |
| --- | --- | --- | --- |
| `lite` (default in `durable_object`) | 1/16 (0.0625) | 256 MiB | 2 GB |
| `basic` | 1/4 (0.25) | 1 GiB | 4 GB |
| `standard-1` | 1/2 (0.5) | 4 GiB | 8 GB |
| `standard-2` | 1 | 6 GiB | 12 GB |
| `standard-3` | 2 | 8 GiB | 16 GB |
| `standard-4` | 4 | 12 GiB | 20 GB |

- **Custom instance minimums (`durable_object`):** `vcpu >= 0.0625`, `memoryMib >= 256`, `diskMb >= 2000`.
- **Per-instance maximums (default):** 8 vCPU, 24 GiB RAM, 40 GB disk.
- **Account-wide concurrent defaults:** 60 TiB RAM, 15,000 vCPU, 300 TB disk, 50 GB total image storage.
- **Container `start({ env })` limits:** 16,000 UTF-8 bytes per variable; 640,000 UTF-8 bytes total.
- **Snapshots:** Max **20 GB** per snapshot; **30-day** rolling retention (refreshed on restore).
- **Named images per config:** Up to **100** named images (name 1–128 chars).
- **Egress interceptors:** **128** shared entries per container (hostname/glob = 2 entries; IP/CIDR = 1 entry; `interceptAllOutboundHttp` = 2 entries).

### 4.2 Outbound HTTP Body Size, Worker Limits & Known Edge Cases

- **Outbound HTTP Request Body Size (Container → Outbound Handler → External):** **100 MiB (104,857,600 bytes)** default per request (including multipart/encoding overhead).
  - Exceeding returns **HTTP `413 Payload Too Large`** (may accompany `"Can't read from request stream after responding with an exception."`).
  - Streaming, `Transfer-Encoding: chunked`, and `multipart/form-data` do **not** bypass this limit; custom domain "Maximum Upload Size" does **not** control it. Use resumable/multipart APIs with parts `< 100 MiB`, or request a support increase.
- **Response body size:** No enforced size limit (stream rather than buffering, since each Worker/DO isolate has a **128 MB** memory cap).
- **Worker request/header/subrequest limits:** URL `<= 16 KB`, request/response headers `<= 128 KB`, **6 simultaneous outgoing connections per Worker request**, subrequests **10,000/request** (Paid, configurable up to 10M via `limits.subrequests`) / **50/request** (Free), CPU time configurable up to **300,000 ms (5 min)** on Paid.
- **WebSocket support in outbound intercepts:**
  - **Inbound** WebSockets to a container (`getTcpPort(port).fetch(request)`) are first-class and preserve `101 Switching Protocols` upgrades.
  - **Outbound** intercepts (`interceptOutboundHttp` / `interceptOutboundHttps`) terminate HTTP/TLS and invoke a Worker's `fetch(request)` handler. Official Containers docs explicitly state outbound intercepts handle HTTP and HTTPS traffic only (non-HTTP protocols never reach handlers and are dropped when `enableInternet: false`), and do **not** document WebSocket upgrade passthrough on outbound intercepts — treat outbound WebSockets over intercepted egress as **unverified/unsupported** unless tested on target runtime, or bridge via HTTP/SSE/Workers bindings.
- **Known `workerd` edge case (`cloudflare/workerd#7842`):** Container HTTP clients sending `Expect: 100-continue` (e.g., `curl` on large `POST` bodies) through an intercepted egress may hang waiting for `100 Continue` because the egress interceptor does not send it. Workaround in clients: pass `-H "Expect:"` in `curl`.

### 4.3 Workers `fetch()` SSRF & Private IP Protections

When a deployed Worker (including an outbound `WorkerEntrypoint` handler) calls global `fetch()`, Cloudflare **always** enforces these protections (regardless of `global_fetch_strictly_public`):
1. **Direct IP literals:** Fetching any IPv4 or IPv6 literal directly (private or public, except Cloudflare `1.1.1.1` resolver endpoints) returns **HTTP 403 (error 1003)**. Use hostnames instead.
2. **Reserved / private DNS targets:** Hostnames resolving to `0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `255.255.255.255/32`, `::1/128`, `fc00::/7`, or `fe80::/10` return **HTTP 530 (error 1016)**.
3. **Internal Cloudflare IPs:** Hostnames resolving to internal Cloudflare infrastructure return **HTTP 409 (error 1024 or 1001)**.
4. **Redirect safety:** Always pass `{ redirect: "manual" }` (or `{ redirect: "error" }` on compat date `>= 2026-12-22` / `fetch_redirect_error`) when forwarding requests with injected credentials so `3xx` responses cannot exfiltrate credentials to attacker-controlled hosts.
5. **Private network access (when legitimately needed):** Use **Workers VPC** (`VPC Service` or `VPC Network` bindings via Cloudflare Tunnel / Mesh) rather than global `fetch()`.

### 4.4 Workers Secrets, Secrets Store & Federated Credentials (OIDC)

| Mechanism | Scope & Limits | Credential Exposure | Best Use Case |
| --- | --- | --- | --- |
| **Workers Secrets** | Per-Worker; shares **64** (Free) / **128** (Paid) total env+secret slots per Worker; **5 KB** max per secret; up to 100 per `wrangler secret bulk` / `--secrets-file` | Visible to Worker JS (`env.<NAME>`); **never** exposed to container when injected in outbound handler | API keys for services without OIDC (e.g., GitHub PATs, Stripe, custom APIs) |
| **Secrets Store** | Account-level reusable secrets via `secrets_store_secrets` binding | Visible to bound Workers via async `.get()` | Shared static secrets across multiple Workers |
| **Federated Credentials (`federated_credentials`, Beta)** | Built-in providers: **AWS** (STS + SigV4), **Google Cloud**, **Anthropic**, **OpenAI** | **Zero exposure** — Cloudflare mints a 5-min OIDC JWT (`https://oidc.cloudflare.com/accounts/<ACCOUNT_ID>/federated`), exchanges & caches temporary credentials **outside Worker memory**, validates provider host allowlist, strips caller auth headers, blocks redirects, and signs `env.<BINDING>.fetch()` | Calling AWS, GCP, Anthropic, or OpenAI from outbound handlers without static keys in either container **or** Worker |
| **OIDC Tokens (`oidc_tokens`, Beta)** | Generic OIDC JWT via `env.<BINDING>.getToken()` | Short-lived JWT in Worker memory (isolate in a gateway Worker behind a Service Binding) | Azure, HashiCorp Vault, Kubernetes, custom OIDC backends |

*Local development note:* Neither `federated_credentials` nor `oidc_tokens` has a local OIDC signer; test via `wrangler preview` / `cf previews deploy`, `remote: true` bindings (Wrangler `>= 4.175+`), or mock bindings in tests.

---

## 5. Sandbox SDK 1.0 (`github.com/cloudflare/sandbox-sdk`) Integration with `ctx.container`

In **Sandbox SDK 1.0 (`@cloudflare/sandbox` v1.0.3)**, Cloudflare completely redesigned the SDK around native `ctx.container` and `durable_object` scheduling:

### 5.1 Architectural Shift (0.x → 1.0)
- **Removed:** The monolithic `Sandbox` Durable Object base class, the in-container Node/HTTP SDK server, `getSandbox()`, and `ContainerProxy` / `outboundByHost` / `allowedHosts` class fields.
- **Replaced by native `ctx.container`:** Your own `DurableObject` calls `this.ctx.container.start()`, `exec()`, `getTcpPort()`, `snapshotContainer()`, `setInactivityTimeout()`, `monitor()`, `destroy()`, and registers its own `WorkerEntrypoint` via `interceptAllOutboundHttp()` / `interceptOutboundHttps()`.
- **What `@cloudflare/sandbox` v1.0.3 exports (`packages/sandbox/src/index.ts`):** Only three focused capability helpers that operate on a running `Container` via `exec()` and `interceptOutboundHttp()`:
  1. **`Files`** (`new Files(ctx.container)`): Structured file read/write/stat/mkdir/remove/readDirectory via short-lived invocations of a static Rust binary (`/usr/local/bin/sandbox-shim`, built for `linux/amd64` in `crates/sandbox-tools`) over Web Streams with backpressure and `AbortSignal` support; maps Linux `errno` to `SandboxFileError` via `node:os` (requires `nodejs_compat`).
  2. **`S3Mount` + `S3Gateway`**: Mounts S3/R2 buckets into the container via FUSE, installing per-mount HTTP intercepts using `ctx.container.interceptOutboundHttp(routeHost(routeId), gateway)` (and replacing with a deny-mode gateway on unmount/abort since intercepts cannot be removed).
  3. **`DirectoryBackup` + `DirectoryBackupGateway`**: Streaming parallel multipart R2 directory backup/restore that never buffers archives on container disk; also registers a dedicated outbound HTTP intercept (must be called **before** any catch-all `interceptAllOutboundHttp()`).
  4. **RPC-safe error recognizers:** `SandboxFileError`, `SandboxProtocolError`, `SandboxS3MountError`, `SandboxBackupError` (with `.is()` guards because `instanceof` breaks across DO RPC).

### 5.2 Canonical Sandbox SDK 1.0 Outbound Pattern (`examples/outbound-workspace` & `examples/coding-agents/runner`)

Cloudflare's own 1.0 reference implementations (`examples/outbound-workspace/src/index.ts` and `examples/coding-agents/runner/outbound.ts`) establish the exact blueprint for secure agent sandboxes on `ctx.container`:
1. Start container with `enableInternet: false`, `image: this.ctx.container.images.sandbox`, and chosen `instance`.
2. Register specific internal intercepts first (e.g., `S3Mount`, `DirectoryBackup`), then install catch-all egress proxy:
   ```ts
   const outbound = this.ctx.exports.Outbound({ props: { sandboxName } });
   await this.ctx.container.interceptAllOutboundHttp(outbound);
   await this.ctx.container.interceptOutboundHttps("*", outbound);
   await this.ctx.container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);
   ```
3. Store dynamic egress policy rules (`deny`, `handlers`, `allow`) in **Durable Object SQLite/KV storage** (`this.ctx.storage.kv`) so rules outlive container restarts and updates take effect immediately on the next request without re-registering intercepts (or re-register with updated `props` to avoid extra DO RPC per request).
4. In the `Outbound` `WorkerEntrypoint`, verify `url.protocol === "https:"` and exact `url.hostname` (and path prefix when applicable, e.g., AI Gateway) before injecting credentials or delegating to `federated_credentials`, and forward with `redirect: "manual"`.
5. Pass `TRUST_ENV` (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` pointing to `/etc/cloudflare/certs/cloudflare-containers-ca.crt` when intercepting `*`, or updating `/etc/ssl/certs/ca-certificates.crt` when intercepting selective hosts) on every `container.exec()` call.
6. Re-apply `setInactivityTimeout()` in the Durable Object constructor via `ctx.blockConcurrencyWhile(...)` whenever `ctx.container?.running` is true, and use DO alarms to keep long-running background agent tasks alive past the inactivity timeout.
