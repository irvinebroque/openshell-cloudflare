# `openshell-cloudflare`

> **Compile and enforce NVIDIA OpenShell policies natively on Cloudflare Containers — zero schema drift (powered directly by upstream `openshell-policy-schema` in Rust), Oxc-verified minimal TypeScript codegen, zero-dependency `workerd` runtime, and official OCSF v1.8.0 schema conformance.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

---

## Architecture at a Glance

```text
policy.yaml + providers/*.yaml
        │
        ▼  Rust `openshell-cf` CLI (links upstream `openshell-policy-schema` + VoidZero `oxc_parser`/`oxc_codegen`)
spec/policy-ir.schema.json  ──▶  policy.ir.json (canonical, validated, defaults-resolved IR)
                                  + minimal ~35-LOC src/index.ts (Oxc AST-verified)
                                  + auto-generated tests/policy.test.ts (Vitest)
                                  + wrangler.jsonc / cloudflare.config.ts / container/openshell-bootstrap.sh
        │
        ▼  Cloudflare Edge (Workers + SQLite Durable Object — OUTSIDE the Firecracker microVM)
@openshell/cloudflare-runtime (zero-dependency, linear-time Web-Standard TS)
  ├── SNI vs Host authority guard + SSRF & control-plane port gates
  ├── Pre-policy CVE-2026-65092 path normalization
  ├── Per-protocol L7 evaluators: rest, graphql, mcp (2025-03-26..2026-07-28), json-rpc, sql
  ├── Built-in openshell/regex & content-guard middlewares
  ├── Linear-time credential broker + BodyPlaceholderGuard + WebCrypto AWS SigV4 / Federated OIDC
  ├── `redirect: "manual"` upstream fetch
  └── OCSF v1.8.0 emitter (validated against all 5 official upstream JSON Schemas)
```

### Why This Design Is Minimal, Fast, and Verifiably Correct

1. **Zero Schema Drift with NVIDIA Upstream:** The Rust compiler (`crates/openshell-cf-ir`) imports NVIDIA's actual [`openshell-policy-schema`](https://github.com/ai-openshell/openshell) crate directly via Cargo—no hand-ported YAML parser to drift out of sync.
2. **Make Illegal States Unrepresentable (`PolicyIR`):** `policy.yaml` compiles to a strict JSON Schema contract ([`spec/policy-ir.schema.json`](./spec/policy-ir.schema.json)) where defaults are resolved, paths normalized, ports expanded, and strict-mode unsupported features (`protocol: tcp`, `tls: skip`) cannot even be represented.
3. **Generate Configuration, Not Logic:** `openshell-cf compile` emits only ~35 lines of declarative TypeScript importing `@openshell/cloudflare-runtime` + `policy.ir.json`, statically verified in-process by VoidZero's **`oxc_parser`** & **`oxc_codegen`** (plus optional **`oxfmt`** formatting) and paired with an auto-generated policy-specific **Vitest** test suite (`tests/policy.test.ts`).
4. **Zero-Dependency, Linear-Time (`O(N)`) Workers Runtime:** `@openshell/cloudflare-runtime` has zero npm dependencies, zero `node:*` imports, and iterative 2-row DP glob matching + `indexOf`-based credential scanning so adversarial 256 KiB payloads cannot trigger ReDoS.
5. **Verified Against Upstream Truth:** Tested against NVIDIA's official **OCSF v1.8.0 JSON Schemas** ([`conformance/ocsf-v1.8.0/`](./conformance/ocsf-v1.8.0)), **45 traceable upstream policy-conformance scenarios** ([`conformance/scenarios.json`](./conformance/scenarios.json)), and **`fast-check`** security property tests (path traversal, zero secret leakage, ReDoS budget, SigV4 invariants).

---

## Quick Start

### 1. Build the Rust CLI & Workers Runtime

```bash
npm install
npm run build   # runs tsdown (Rolldown + Oxc) + cargo build --release
```

### 2. Inspect Any Existing OpenShell Policy

```bash
./target/release/openshell-cf inspect examples/sre-agent/policy.yaml \
  --provider examples/providers/aws.yaml \
  --federated-credentials
```

Exits `0` if compatible or `2` if incompatible in `strict` mode—reporting every feature honestly as `[NATIVE]`, `[DEGRADED]`, or `[UNSUPPORTED]`, along with Cloudflare's 128-entry egress intercept budget.

### 3. Compile to a Ready-to-Deploy Cloudflare Containers Project

```bash
./target/release/openshell-cf compile examples/sre-agent/policy.yaml \
  --provider examples/providers/aws.yaml \
  --name sre-agent-sandbox \
  --cpu 1 --memory 4096 \
  --format \
  -o ./dist-cf-sre
```

Generated artifacts (all `.ts` files statically verified by `oxc_parser` + `oxc_codegen`):
- `policy.ir.json` — canonical `PolicyIR` v1 (validated against `spec/policy-ir.schema.json`)
- `src/index.ts` — minimal ~35-line `DurableObject` + `WorkerEntrypoint` wiring `@openshell/cloudflare-runtime`
- `wrangler.jsonc` & `cloudflare.config.ts` — modern `durable_object` scheduling, SQLite DO `exports`, `ssh: { enabled: false }`, `secrets.required`, optional `federated_credentials`
- `container/Dockerfile` & `container/openshell-bootstrap.sh` — snapshot-safe ephemeral CA refresh + Landlock probe + `setpriv` capability drop
- `tests/policy.test.ts` — auto-generated Vitest assertions for your policy's allow/deny rules, SSRF, control-plane ports, and SNI/`Host` spoofing
- `compatibility-report.json` — full machine-readable compatibility report

### 4. Check Hot-Reload Safety & Emit Canonical IR

```bash
# Verify a policy update does not touch startup-immutable sections (filesystem_policy, landlock, process)
./target/release/openshell-cf diff current-policy.yaml updated-policy.yaml

# Emit canonical PolicyIR JSON directly (for CI, custom pipelines, or live POST /_openshell/policy)
./target/release/openshell-cf emit-ir examples/sre-agent/policy.yaml -p examples/providers/aws.yaml
```

---

## Workspace Layout

```text
openshell-cloudflare/
├── .github/workflows/             # CI (Rust + Wasm + VoidZero + workerd) & cross-platform Release workflows
├── Cargo.toml                     # Rust workspace (Edition 2024, upstream openshell-policy-schema + Oxc + wasm-release)
├── spec/
│   └── policy-ir.schema.json      # Canonical Draft 2020-12 JSON Schema contract (Rust -> TS)
├── crates/
│   ├── openshell-cf-ir/           # Upstream openshell-policy-schema -> validator -> compat -> PolicyIR
│   ├── openshell-cf-cli/          # Single-binary `openshell-cf` + in-process oxc_parser/oxc_codegen verifier
│   └── openshell-cf-wasm/         # Zero-import wasm32-unknown-unknown build (~338 KiB gzipped) for live YAML in workerd
├── packages/
│   └── runtime/                   # `@openshell/cloudflare-runtime` (zero-dep, pure Web-Standard TS)
│       ├── src/
│       │   ├── ir.ts              # PolicyIR v1 types + runtime invariant guard
│       │   ├── match.ts           # Iterative DP globs, CVE-2026-65092 path normalizer, CIDR/SSRF gates
│       │   ├── l7/                # One crisp file per protocol: rest.ts, graphql.ts, mcp.ts, jsonrpc.ts
│       │   ├── credentials.ts     # Linear-time placeholder broker, BodyPlaceholderGuard, WebCrypto SigV4
│       │   ├── middleware.ts      # Built-in openshell/regex & content-guard stage
│       │   ├── ocsf.ts            # Official OCSF v1.8.0 emitter + linear-time scrubber
│       │   ├── engine.ts          # Pure `(PolicyIR, Request) -> Decision` engine
│       │   ├── cloudflare.ts      # Thin DurableObject & WorkerEntrypoint adapter (JSON IR & Wasm YAML hot-reload)
│       │   └── wasm.ts            # Zero-dependency WebAssembly bridge (`OpenShellWasmCompiler`)
│       ├── tests/                 # Rust->TS IR, Wasm parity, generated-project E2E, OCSF schemas, 45 conformance, fast-check, DO
│       └── workerd-smoke/         # Live Cloudflare workerd integration smoke test (SQLite DO + WebCrypto SigV4 + Wasm YAML)
├── conformance/
│   ├── ocsf-v1.8.0/               # Official NVIDIA OCSF v1.8.0 JSON Schemas (4001, 4002, 2004, 5019)
│   └── scenarios.json             # 45 traceable upstream ai-openshell/openshell conformance scenarios
├── examples/                      # Verbatim NVIDIA OpenShell examples + SRE agent + provider profiles
├── oxlint.json / .oxfmtrc.json    # VoidZero Oxlint & Oxfmt configs
├── tsdown.config.ts               # VoidZero Rolldown + Oxc bundler config
├── vitest.config.ts               # Vitest 4 Node/conformance/property test config
└── vitest.workerd.config.ts       # @cloudflare/vitest-plugin real workerd integration config
```

---

## Verification Pipeline

Run the entire Rust + Wasm + VoidZero + Conformance + Property + `workerd` verification suite:

```bash
npm run verify && npm run test:workerd && cargo clippy --workspace --all-targets -- -D warnings
# Runs:
#   1. oxfmt --check    (Rust-powered formatting check)
#   2. oxlint           (Rust-powered linting, 0 warnings)
#   3. tsc --noEmit     (strict TypeScript check for src + tests)
#   4. tsdown           (Rolldown + Oxc ESM + .d.ts build)
#   5. cargo build      (Rust release CLI + wasm32-unknown-unknown Wasm module)
#   6. cargo test       (17 Rust tests across ir, cli, wasm)
#   7. vitest run       (70 tests: Rust->TS IR, Wasm parity, generated-project E2E, OCSF schemas, 45 conformance, fast-check, DO)
#   8. test:workerd     (4 real Cloudflare workerd tests: SQLite DO + WebCrypto SigV4 + live Wasm YAML hot-reload + DO eviction)
#   9. cargo clippy     (0 warnings across all + pedantic)
```

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
