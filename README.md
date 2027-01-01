# `openshell-cloudflare`

**Bring your NVIDIA OpenShell `policy.yaml` and provider profiles to Cloudflare Containers — with zero schema drift, zero Docker-in-Container, and out-of-VM enforcement.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Rust Edition 2024](https://img.shields.io/badge/Rust-2024_Edition-orange.svg)](./Cargo.toml)
[![Cloudflare workerd](https://img.shields.io/badge/Runtime-Cloudflare_workerd-F38020.svg)](./packages/runtime)
[![OCSF v1.8.0](https://img.shields.io/badge/Audit-OCSF_v1.8.0-2E8B57.svg)](./conformance/ocsf-v1.8.0)

---

## What This Is & Why It Exists

[NVIDIA OpenShell](https://github.com/ai-openshell/openshell) provides declarative, formally verifiable security policies (`policy.yaml`, provider profiles, `openshell-prover`, and OCSF v1.8.0 audit telemetry) for autonomous AI agents.

OpenShell's default Linux runtime (`openshell-sandbox`) is designed to work portably on shared-kernel hosts (Docker, Podman, Kubernetes), where it uses **Landlock ABI v3+** (`prepare_capability_free_baseline`) to isolate its in-guest `/.openshell` control directory from a same-UID agent.

On **Cloudflare Containers** (`durable_object` scheduling), each container already runs inside a dedicated **Firecracker microVM** while the control plane, DNS stack, L7 proxy, and credential store live **outside the VM** in Workers and SQLite Durable Objects ([cloudflare/containers#274](https://github.com/cloudflare/containers/issues/274)). Because those enforcement surfaces already sit at the platform boundary, **`openshell-cloudflare`** treats **OpenShell's YAML policy schema as the portable contract** and compiles and enforces it natively on **Cloudflare's out-of-VM boundary** (Firecracker microVMs + Durable Object outbound interception) without running an in-guest broker:

- **Zero schema drift:** The Rust compiler links NVIDIA's actual upstream `openshell-policy-schema` crate directly—no hand-ported YAML parser.
- **Configuration, not logic:** `openshell-cf compile` generates a minimal ~35-line Worker entrypoint + canonical `policy.ir.json` + auto-generated policy-specific Vitest suite, statically verified in-process by VoidZero's **`oxc_parser`** & **`oxc_codegen`**.
- **Live YAML hot-reload inside `workerd`:** An optional zero-import WebAssembly build (`openshell_cf_wasm.wasm`, **338.5 KiB gzipped**, ~2 ms/compile) runs NVIDIA's upstream Rust parser directly inside Cloudflare Durable Objects for `POST /_openshell/policy` (`Content-Type: text/yaml`).
- **Keep your existing workflow:** Keep your `policy.yaml`, `providers/*.yaml`, `openshell-prover` CI checks, and OCSF v1.8.0 SIEM pipelines untouched.

---

## Architecture

```text
  policy.yaml + providers/*.yaml
                │
                ▼  Rust `openshell-cf` CLI (upstream `openshell-policy-schema` + VoidZero Oxc)
  spec/policy-ir.schema.json  ──▶  policy.ir.json (validated, defaults-resolved canonical IR)
                                   + minimal ~35-LOC src/index.ts (Oxc AST-verified)
                                   + auto-generated tests/policy.test.ts (Vitest)
                                   + wrangler.jsonc / cloudflare.config.ts / openshell-bootstrap.sh
                │
                ▼  Cloudflare Edge (Workers Runtime — OUTSIDE the Firecracker VM)
  ┌──────────────────────────────────────────┐    ┌──────────────────────────────────────────┐
  │ OpenShellSandboxDO (SQLite DO)           │───▶│ OpenShellOutboundHandler (Worker)        │
  │ - First-match intercepts (<=128 entries) │    │ - SNI vs Host authority guard (2004)     │
  │ - enableInternet: false + synthetic DNS  │    │ - SSRF & control-plane port gates        │
  │ - exec() TRUST_ENV + placeholder inject  │    │ - Pre-policy path norm (CVE-2026-65092)  │
  │ - DO-wake inactivity timeout restore     │    │ - L7: REST, GraphQL, MCP, JSON-RPC, SQL  │
  │ - Live hot-reload (JSON IR or Wasm YAML) │    │ - Built-in regex/content-guard stage     │
  │ - /_openshell/* control plane & logs     │    │ - Linear-time credential broker + SigV4  │
  └─────────────────────┬────────────────────┘    │ - Federated OIDC + redirect: "manual"    │
                        │ ctx.container           │ - Official OCSF v1.8.0 audit telemetry   │
                        ▼                         └────────────────────▲─────────────────────┘
  ┌────────────────────────────────────────────────────────────────────┴─────────────────────┐
  │ Firecracker MicroVM (disposable, zero real secrets, no public DNS / raw internet)        │
  │ - Ephemeral CA at /etc/cloudflare/certs/cloudflare-containers-ca.crt                     │
  │ - Opaque placeholders only (`openshell:resolve:env:*`)                                   │
  │ - Snapshot-safe CA refresh + opportunistic Landlock probe + `setpriv` cap drop           │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
```

### Design Principles

1. **Strict One-Way DAG:** `YAML` → `openshell-cf-ir` (upstream Rust) → `PolicyIR` (`spec/policy-ir.schema.json`) → `@openshell/cloudflare-runtime` (pure Web-Standard TS) → thin Durable Object adapter.
2. **Make Illegal States Unrepresentable:** Unsupported strict-mode features (`protocol: tcp`, `tls: skip`, `websocket`) cannot be represented in `PolicyIR.endpoints`, and `assertValidPolicyIR()` guards every runtime boundary.
3. **Never Fake Security:** Strict mode (the default) fails closed on features Cloudflare Containers cannot enforce natively (`protocol: tcp`, `tls: skip`, `landlock: hard_requirement`, or un-opted-in `binaries:` rules). Every compatibility finding is reported explicitly as `[NATIVE]`, `[DEGRADED]`, or `[UNSUPPORTED]`.
4. **Zero-Dependency, Linear-Time (`O(N)`) Edge Runtime:** `@openshell/cloudflare-runtime` ships at **37.75 kB gzipped** with zero npm dependencies, zero `node:*` imports, iterative 2-row DP glob matching, and linear `indexOf` credential scanning to prevent ReDoS on adversarial payloads.

---

## Quick Start

### Prerequisites
- **Node.js 22+**
- **Rust 1.95+** (Edition 2024) + `rustup target add wasm32-unknown-unknown` (for Wasm builds)

### 1. Install & Build

```bash
npm install
npm run build
# Builds:
#   - packages/runtime/dist/index.js          (@openshell/cloudflare-runtime via tsdown/Rolldown)
#   - target/release/openshell-cf             (single static Rust CLI binary)
#   - target/wasm32-unknown-unknown/wasm-release/openshell_cf_wasm.wasm (zero-import Wasm)
```

### 2. Inspect an Existing OpenShell Policy

```bash
./target/release/openshell-cf inspect examples/github-readonly/policy.yaml \
  --provider examples/providers/github.yaml \
  --allow-vm-scoped-binaries
```

`inspect` validates your policy using NVIDIA's upstream `openshell-policy-schema`, checks Cloudflare's 128-entry egress intercept budget, maps `--cpu`/`--memory` to `durable_object` instance tiers, and prints a full compatibility report (exiting `0` if compatible or `2` if blocked in `strict` mode).

### 3. Compile to a Ready-to-Deploy Cloudflare Containers Project

```bash
./target/release/openshell-cf compile examples/github-readonly/policy.yaml \
  --provider examples/providers/github.yaml \
  --allow-vm-scoped-binaries \
  --name github-agent-sandbox \
  --cpu 1 --memory 4096 \
  --format \
  -o ./out-sandbox
```

Every emitted `.ts` file is parsed and round-trip verified in-process by VoidZero's **`oxc_parser`** and **`oxc_codegen`** before hitting disk. Generated project layout:

| File | Purpose |
|---|---|
| `policy.ir.json` | Canonical `PolicyIR` v1 (conforms to [`spec/policy-ir.schema.json`](./spec/policy-ir.schema.json)) |
| `src/index.ts` | Minimal ~35-line `DurableObject` + `WorkerEntrypoint` delegating to `@openshell/cloudflare-runtime` |
| `wrangler.jsonc` | Modern `durable_object` scheduling, SQLite DO `exports`, `ssh: { enabled: false }`, `secrets.required`, optional `federated_credentials` |
| `cloudflare.config.ts` | Equivalent `cf` CLI config (`schedulingPolicy: "durable-object"`) |
| `container/Dockerfile` | Installs `ca-certificates` + `util-linux`, saves clean OS CA bundle for snapshot hygiene, creates non-root `sandbox` user |
| `container/openshell-bootstrap.sh` | Waits for ephemeral CA, restores clean bundle (no stale CA accumulation across snapshots), probes Landlock, drops caps via `setpriv` |
| `tests/policy.test.ts` | Auto-generated Vitest suite testing your allow rules, deny rules, `169.254.169.254` SSRF, `:6443` control-plane port, and SNI/`Host` spoofing |
| `compatibility-report.json` | Machine-readable compatibility audit for security reviews and CI |

### 4. Check Hot-Reload Safety & Emit Canonical IR

```bash
# Verify a policy update does not touch startup-immutable sections (filesystem_policy, landlock, process)
./target/release/openshell-cf diff current-policy.yaml updated-policy.yaml

# Emit canonical PolicyIR JSON directly (for CI or JSON hot-reload)
./target/release/openshell-cf emit-ir examples/github-readonly/policy.yaml \
  -p examples/providers/github.yaml \
  --allow-vm-scoped-binaries
```

---

## Live YAML Hot-Reload in `workerd` via WebAssembly

By default, `POST /_openshell/policy` on `OpenShellSandboxController` accepts pre-compiled `PolicyIR` JSON. To accept **raw OpenShell `policy.yaml` directly inside a Cloudflare Durable Object**—still parsed by NVIDIA's exact upstream Rust crate—wire [`OpenShellWasmCompiler`](./packages/runtime/src/wasm.ts):

```ts
import { DurableObject } from "cloudflare:workers";
import {
  OpenShellSandboxController,
  OpenShellWasmCompiler,
} from "@openshell/cloudflare-runtime";
import wasmModule from "./openshell_cf_wasm.wasm";

const yamlCompiler = OpenShellWasmCompiler.fromModuleSync(wasmModule);

export class SandboxDO extends DurableObject<Env> {
  private readonly controller: OpenShellSandboxController;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.controller = new OpenShellSandboxController({
      ctx,
      ir: INITIAL_POLICY_IR,
      yamlCompiler,
      // Optional: OpenShell external API credential profiles (e.g. GitHub, OpenAI, Anthropic)
      providerYamls: [GITHUB_PROVIDER_YAML],
      createOutboundBinding: (props) => ctx.exports.OutboundHandler({ props }),
    });
    ctx.blockConcurrencyWhile(() => this.controller.onDurableObjectWake());
  }
}
```

- **Zero Wasm imports:** Instantiates synchronously in `workerd` via `new WebAssembly.Instance(wasmModule, {})` with no `wasm-bindgen` glue.
- **Footprint & speed:** **1.10 MiB raw / 338.5 KiB gzipped**, averaging **~1.8–2.2 ms per YAML compile**.
- **Immutability enforced live:** Network-only YAML changes bump `generation`, persist to DO SQLite storage, re-register outbound intercepts, and emit OCSF `5019` (`enabled`). Attempts to alter `filesystem_policy`, `landlock`, or `process` fail closed with HTTP `409` and emit OCSF `5019` (`retained_last_valid`).

---

## OpenShell → Cloudflare Compatibility Matrix

| OpenShell Feature | Cloudflare Containers Mechanism | Status |
|---|---|---|
| **Outer Sandbox Isolation** | Dedicated Firecracker microVM per Durable Object + zeroed `dm-thin` root disk | **Native (Firecracker microVM)** |
| **Default-Deny Egress & Anti-DNS Exfiltration** | `enableInternet: false` + synthetic local DNS (queries never reach public resolvers) | **Native** |
| **L7 REST** (`read-only`, `read-write`, `full`, `rules`, `deny_rules`, `query`, `allow_encoded_slash`, CVE-2026-65092 normalization) | [`l7/rest.ts`](./packages/runtime/src/l7/rest.ts) in `WorkerEntrypoint` (`interceptOutboundHttps`) | **Native** |
| **L7 GraphQL** (operation types/names/root fields, `persisted_queries` registry, `max_body_bytes`, deny-field batch block) | [`l7/graphql.ts`](./packages/runtime/src/l7/graphql.ts) pure tokenizer/parser | **Native** |
| **L7 MCP** (`2025-03-26`..`2026-07-28`, legacy 64-msg batch cap, POST-only `2026-07-28`, `strict_tool_names`, `tool` rules) | [`l7/mcp.ts`](./packages/runtime/src/l7/mcp.ts) | **Native** |
| **L7 JSON-RPC & SQL (audit-only)** | [`l7/jsonrpc.ts`](./packages/runtime/src/l7/jsonrpc.ts) | **Native** |
| **Credential Placeholders & Binding** (`openshell:resolve:env:*`, `v<REV>_*`, `s<HANDLE>_*`, provider aliases, `auth_style`, `BodyPlaceholderGuard`, `request_body_credential_rewrite`, CWE-113) | Out-of-VM [`credentials.ts`](./packages/runtime/src/credentials.ts) + Workers Secrets / Secrets Store + `redirect: "manual"` | **Native** |
| **AWS SigV4 Proxy Re-Signing & Zero-Secret OIDC** (`sigv4`, `sigv4:body`, `sigv4:no_body`) | Pure WebCrypto `crypto.subtle` SigV4 signer **or** Cloudflare Federated Credentials (`aws`, `google-cloud`, `anthropic`, `openai`) | **Native** |
| **Built-in Middlewares** (`openshell/regex`, `content-guard*`) | [`middleware.ts`](./packages/runtime/src/middleware.ts) (`redact` / `block`, `fail_closed` / `fail_open`) | **Native** |
| **Live Policy Hot-Reload & Immutable Startup Checks** | DO SQLite storage + atomic intercept prop swap + OCSF `5019` (JSON IR or Wasm YAML) | **Native** |
| **OCSF v1.8.0 Audit Telemetry** (`4001`, `4002`, `4002+trace`, `2004`, `5019`, shorthand & JSONL) | [`ocsf.ts`](./packages/runtime/src/ocsf.ts) → Workers Logs / Logpush / `/_openshell/logs` | **Native** |
| **`filesystem_policy` & `landlock`** | Firecracker VM boundary + `setpriv` cap drop + opportunistic Landlock probe (`hard_requirement` fails closed in strict mode) | **Degraded** *(full parity if Firecracker guest enables `CONFIG_SECURITY_LANDLOCK=y`)* |
| **`binaries:` Per-Binary Egress Rules** | `/**` is **Native**; specific binary paths fail closed in strict mode or degrade to VM-scoped with `--allow-vm-scoped-binaries` | **Degraded / Opt-in** |
| **`protocol: tcp` / `tls: skip` / Outbound WebSocket Inspection** | Fails closed in strict mode (Cloudflare GA outbound intercepts are HTTP/HTTPS only) | **Unsupported** |

### What's Needed from Cloudflare Containers to Close Remaining Gaps

Everything at the **HTTP/HTTPS L7 layer outside the VM** works natively today. Closing the remaining `Unsupported` and `Degraded` rows in a platform-native way requires three concrete Cloudflare Containers / `workerd` capabilities (ranked by real-world customer impact):

| Priority | Cloudflare Platform Capability Needed | What It Unlocks | Why It Matters |
|---|---|---|---|
| **P1 (Critical)** | **Promote `interceptOutboundTcp()` to GA** *(with exact-hostname synthetic DNS mapping)* | **`protocol: tcp`** (Postgres, Redis, SSH bastions, raw gRPC via `cloudflare:sockets` or Workers VPC) **and `tls: skip`** (SNI-peek TLS passthrough for cert-pinned binaries) | `interceptOutboundTcp(addr, binding)` already exists behind `workerd_experimental` (`container.h` / `setEgressTcp` in `container.capnp`), currently limited to `<ip\|cidr>[:port]`. Promoting it to GA—and mapping registered exact hostnames to synthetic `198.18.0.0/15` placeholder IPs when `enableInternet: false`—is the **single highest-leverage unlock** so SRE and data agents can reach raw TCP services without turning off default-deny egress. |
| **P2 (High for Realtime)** | **Pass `101 Switching Protocols` WebSocket upgrades through `interceptOutboundHttp(s)`** | **`protocol: websocket`** (`WEBSOCKET_TEXT`, GraphQL-over-WS, and `websocket_credential_rewrite` using standard Workers `WebSocketPair`) | Inbound container traffic (`getTcpPort().fetch()`) already preserves `101` WebSocket upgrades. Symmetric `101` passthrough on outbound intercepts lets our existing `WorkerEntrypoint` inspect client-to-server text frames and close violations with RFC 6455 code `1008` natively—unblocking realtime `wss://` agent APIs and WebSocket MCP transports. |
| **P3 (Polish / Evals)** | **Enable `CONFIG_SECURITY_LANDLOCK=y` in the Firecracker guest kernel** *(plus optional read-only `virtio-blk` rootfs / capability-dropped `exec()`)* | Full kernel-enforced **`filesystem_policy`** parity (`landlock.compatibility: hard_requirement`, [cloudflare/containers#274](https://github.com/cloudflare/containers/issues/274)) | Because each container is already a disposable single-tenant Firecracker microVM with zero secrets on disk, this is not a cross-tenant isolation blocker. Its main value is **intra-sandbox tamper protection** (e.g. preventing a coding agent from editing its own test suite or eval harness inside the same VM) and strict compliance parity. |
| **Non-Goal** | *No platform change needed for `binaries:`* | — | Cloudflare intercepts egress at the VM boundary rather than per Linux PID (`/proc/<pid>/exe`). On Cloudflare Containers, isolating untrusted tools into separate fast-booting Durable Object microVMs—or exposing sensitive tools behind narrow virtual Worker endpoints (`http://tool.internal/`)—is a cleaner native pattern than per-binary rules inside a shared shell. |

---

## Verification & Security Guarantees

Every commit is verified across **Rust, WebAssembly, VoidZero (`oxfmt` / `oxlint` / `tsdown` / Vitest 4), official upstream schemas, property fuzzing, and real Cloudflare `workerd`**:

```bash
npm run verify && npm run test:workerd && cargo clippy --workspace --all-targets -- -D warnings
```

| Verification Layer | What It Proves | Result |
|---|---|---|
| **Upstream Parser Parity** (`crates/openshell-cf-ir`) | Imports `ai-openshell/openshell`'s actual `openshell-policy-schema` crate (`#![forbid(unsafe_code)]`, `clippy::pedantic -D warnings`) | **17/17 Rust tests, 0 clippy warnings** |
| **Oxc Static Codegen Proof** (`crates/openshell-cf-cli`) | Every generated `.ts` file is parsed and round-trip verified in-process by `oxc_parser 0.165.1` + `oxc_codegen 0.165.1` | **0 syntax errors statically** |
| **Canonical IR Contract** ([`spec/policy-ir.schema.json`](./spec/policy-ir.schema.json)) | Every native CLI & Wasm `PolicyIR` output is validated against Draft 2020-12 JSON Schema via `ajv` | **100% schema valid** |
| **Official OCSF v1.8.0 Schemas** ([`conformance/ocsf-v1.8.0/`](./conformance/ocsf-v1.8.0)) | Every emitted `4001`, `4002`, `4002+trace`, `2004`, and `5019` event validates against all 5 official upstream JSON Schemas | **100% schema valid** |
| **Upstream Policy Conformance** ([`conformance/scenarios.json`](./conformance/scenarios.json)) | **45** traceable upstream scenarios compiled via the real Rust binary and executed in `@openshell/cloudflare-runtime` | **45/45 passing** |
| **Security Property Fuzzing** ([`properties.test.ts`](./packages/runtime/tests/properties.test.ts)) | `fast-check`: CVE-2026-65092 path normalization (350 runs), zero raw/URL/Base64 secret leakage (120 runs), `< 25 ms` on 256 KiB ReDoS payloads & multi-star globs, SigV4 invariants (60 runs) | **100% passing** |
| **Generated-Project E2E** ([`generated-project-smoke.test.ts`](./packages/runtime/tests/generated-project-smoke.test.ts)) | Compiles `sre-agent` & `github-readonly` and actually runs their auto-generated `tests/policy.test.ts` + `oxlint` | **23/23 auto-generated tests passing** |
| **Real `workerd` Integration** ([`packages/runtime/workerd-smoke/`](./packages/runtime/workerd-smoke)) | Runs real SQLite `DurableObject`, `WorkerEntrypoint`, `workerd` WebCrypto SigV4, live `openshell_cf_wasm.wasm` YAML hot-reload, and `evictDurableObject` persistence inside local `workerd` via `@cloudflare/vitest-plugin` | **4/4 real `workerd` tests passing** |
| **VoidZero Static Hygiene** | `oxfmt --check`, `oxlint` (139 rules), strict `tsc --noEmit`, `tsdown` bundle | **0 warnings, 0 errors** |

---

## Repository Structure

```text
openshell-cloudflare/
├── .github/workflows/             # CI (Rust + Wasm + VoidZero + workerd) & cross-platform Release workflows
├── Cargo.toml                     # Rust workspace (Edition 2024, upstream openshell-policy-schema + Oxc + wasm-release)
├── spec/
│   └── policy-ir.schema.json      # Canonical Draft 2020-12 JSON Schema contract (Rust -> TS)
├── crates/
│   ├── openshell-cf-ir/           # Upstream openshell-policy-schema -> validator -> compat -> PolicyIR
│   ├── openshell-cf-cli/          # Single-binary `openshell-cf` CLI + in-process Oxc verifier + project generator
│   └── openshell-cf-wasm/         # Zero-import wasm32-unknown-unknown build (338.5 KiB gzipped) for live YAML in workerd
├── packages/
│   └── runtime/                   # `@openshell/cloudflare-runtime` (zero-dep, pure Web-Standard TS, 37.75 kB gzipped)
│       ├── src/
│       │   ├── ir.ts              # PolicyIR v1 types + runtime invariant guard
│       │   ├── match.ts           # Iterative 2-row DP globs, CVE-2026-65092 path normalizer, CIDR/SSRF gates
│       │   ├── l7/                # Per-protocol evaluators: rest.ts, graphql.ts, mcp.ts, jsonrpc.ts
│       │   ├── credentials.ts     # Linear-time placeholder broker, BodyPlaceholderGuard, WebCrypto SigV4
│       │   ├── middleware.ts      # Built-in openshell/regex & content-guard stage
│       │   ├── ocsf.ts            # Official OCSF v1.8.0 emitter + linear-time scrubber
│       │   ├── engine.ts          # Pure `(PolicyIR, Request) -> Decision` engine
│       │   ├── cloudflare.ts      # DurableObject & WorkerEntrypoint adapters (JSON IR & Wasm YAML hot-reload)
│       │   └── wasm.ts            # Zero-dependency WebAssembly bridge (`OpenShellWasmCompiler`)
│       ├── tests/                 # 70 Vitest tests (Rust->TS IR, Wasm parity, E2E codegen, OCSF, 45 conformance, fast-check, DO)
│       └── workerd-smoke/         # Real Cloudflare workerd integration smoke test (SQLite DO + WebCrypto + Wasm YAML)
├── conformance/
│   ├── ocsf-v1.8.0/               # 5 official upstream NVIDIA OCSF v1.8.0 JSON Schemas
│   └── scenarios.json             # 45 traceable upstream ai-openshell/openshell policy-conformance scenarios
├── examples/                      # Verbatim OpenShell policies + multi-protocol SRE agent + provider profiles
├── docs/                          # Deep architecture notes, contribution guide, and primary-source specs
├── oxlint.json / .oxfmtrc.json    # VoidZero Oxlint & Oxfmt configs
├── tsdown.config.ts               # VoidZero Rolldown + Oxc bundler config
├── vitest.config.ts               # Vitest 4 Node/conformance/property config
└── vitest.workerd.config.ts       # @cloudflare/vitest-plugin real workerd config
```

---

## Example Generated Output

Running `openshell-cf compile examples/github-readonly/policy.yaml --provider examples/providers/github.yaml --allow-vm-scoped-binaries --name github-agent-sandbox -o ./out-sandbox` emits a minimal, declarative Worker entrypoint (zero duplicated policy logic—everything delegates to `@openshell/cloudflare-runtime` + `policy.ir.json`):

### `src/index.ts`

```ts
// SPDX-License-Identifier: Apache-2.0
// Generated by openshell-cf | Policy SHA-256: cbf227405035a0856ab27cc9c309e7bbd4d54191f0b72c831f208a8a6f896668

import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import {
  createOpenShellOutboundHandler,
  OpenShellSandboxController,
  type OutboundControllerProps,
  type PolicyIR,
} from "@openshell/cloudflare-runtime";
import rawPolicyIr from "../policy.ir.json";

const POLICY_IR = rawPolicyIr as unknown as PolicyIR;

export interface Env {
  SANDBOX: DurableObjectNamespace<OpenShellSandboxDO>;
  GH_TOKEN?: string;
  GITHUB_TOKEN?: string;
  [key: string]: unknown;
}

export class OpenShellOutboundHandler extends WorkerEntrypoint<Env, OutboundControllerProps> {
  override async fetch(request: Request): Promise<Response> {
    const handler = createOpenShellOutboundHandler({ env: this.env, props: this.ctx.props });
    return handler.fetch(request);
  }
}

export class OpenShellSandboxDO extends DurableObject<Env> {
  private readonly controller: OpenShellSandboxController;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.controller = new OpenShellSandboxController({
      ctx,
      ir: POLICY_IR,
      createOutboundBinding: (props) => this.ctx.exports.OpenShellOutboundHandler({ props }),
    });
    void this.controller.onDurableObjectWake();
  }

  override async fetch(request: Request): Promise<Response> {
    return this.controller.handleControlRequest(request);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const sandboxName = request.headers.get("X-OpenShell-Sandbox") ?? "default";
    return env.SANDBOX.getByName(sandboxName).fetch(request);
  },
};
```

<details>
<summary><strong>Generated <code>wrangler.jsonc</code></strong> (modern <code>durable_object</code> scheduling, SQLite DO <code>exports</code>, required secrets)</summary>

```jsonc
{
  "$schema": "./node_modules/wrangler/config-schema.json",
  "compatibility_date": "2026-12-30",
  "containers": [
    {
      "class_name": "OpenShellSandboxDO",
      "images": {
        "sandbox": {
          "dockerfile": "./container/Dockerfile"
        }
      },
      "scheduling_policy": "durable_object",
      "ssh": {
        "enabled": false
      }
    }
  ],
  "durable_objects": {
    "bindings": [
      {
        "class_name": "OpenShellSandboxDO",
        "name": "SANDBOX"
      }
    ]
  },
  "exports": {
    "OpenShellSandboxDO": {
      "storage": "sqlite",
      "type": "durable-object"
    }
  },
  "main": "src/index.ts",
  "name": "github-agent-sandbox",
  "observability": {
    "enabled": true,
    "traces": {
      "enabled": true
    }
  },
  "secrets": {
    "required": [
      "GH_TOKEN",
      "GITHUB_TOKEN"
    ]
  },
  "upload_source_maps": true
}
```

</details>

<details>
<summary><strong>Auto-generated <code>tests/policy.test.ts</code></strong> (Vitest conformance suite derived from your policy)</summary>

```ts
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { createOpenShellOutboundHandler, type PolicyIR } from "@openshell/cloudflare-runtime";
import rawPolicyIr from "../policy.ir.json";

const POLICY_IR = rawPolicyIr as unknown as PolicyIR;

function createTestHandler(expectedSniHost?: string) {
  const env: Record<string, string> = {
    GH_TOKEN: "test-secret-value",
    GITHUB_TOKEN: "test-secret-value",
  };
  return createOpenShellOutboundHandler({
    env,
    props: {
      ir: POLICY_IR,
      sandboxId: "test-sandbox-id",
      sandboxName: "github-agent-sandbox",
      expectedSniHost,
    },
    upstreamFetch: async () =>
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
  });
}

describe("OpenShell policy conformance: github-agent-sandbox", () => {
  it("allows POST https://api.github.com/graphql (_provider_github:1)", async () => {
    const handler = createTestHandler("api.github.com");
    const res = await handler.fetch(
      new Request("https://api.github.com/graphql", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: '{"query":"query { viewer { id } }"}',
      }),
    );
    expect(res.status).toBe(200);
  });

  it("blocks unlisted destination by default-deny", async () => {
    const handler = createTestHandler("unlisted.invalid");
    const res = await handler.fetch(new Request("https://unlisted.invalid/exfil"));
    expect(res.status).toBe(403);
  });

  it("blocks cloud metadata SSRF (169.254.169.254)", async () => {
    const handler = createTestHandler("169.254.169.254");
    const res = await handler.fetch(new Request("https://169.254.169.254/latest/meta-data/"));
    expect(res.status).toBe(403);
  });

  it("blocks Kubernetes control-plane port 6443", async () => {
    const handler = createTestHandler("kubernetes.default.svc");
    const res = await handler.fetch(
      new Request("https://kubernetes.default.svc:6443/api/v1/secrets"),
    );
    expect(res.status).toBe(403);
  });

  it("blocks TLS SNI vs HTTP Host authority spoofing", async () => {
    const handler = createTestHandler("evil-sni.invalid");
    const res = await handler.fetch(new Request("https://api.github.com/"));
    expect(res.status).toBe(403);
  });
});
```

</details>

---

## Documentation

- [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) — Deep technical architecture, trust boundaries, and security invariants
- [`docs/UPSTREAM_CONTRIBUTION.md`](./docs/UPSTREAM_CONTRIBUTION.md) — Notes on SPDX/DCO alignment and upstream interoperability
- [`docs/research/`](./docs/research) — Primary-source technical specs extracted from `ai-openshell/openshell` and `cloudflare/workerd`

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
