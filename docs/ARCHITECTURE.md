# Architecture: Rust + Oxc Compiler, Canonical PolicyIR & Zero-Dependency Workers Runtime

## 1. Strict One-Way Dependency DAG

```text
policy.yaml + providers/*.yaml
  │
  ▼  crates/openshell-cf-ir (Rust, links upstream `openshell-policy-schema`)
spec/policy-ir.schema.json (Draft 2020-12 JSON Schema Contract)
  │
  ├──▶ crates/openshell-cf-cli (`openshell-cf` binary + `oxc_parser`/`oxc_codegen`)
  │      └─ Emits: policy.ir.json, ~35-LOC src/index.ts, wrangler.jsonc,
  │                cloudflare.config.ts, container/openshell-bootstrap.sh, tests/policy.test.ts
  │
  └──▶ packages/runtime (`@openshell/cloudflare-runtime`, zero-dep Web-Standard TS)
         ├─ ir.ts         (runtime PolicyIR invariant guard)
         ├─ match.ts      (iterative 2-row DP globs, CVE-2026-65092 path normalizer, CIDR/SSRF)
         ├─ l7/           (rest.ts, graphql.ts, mcp.ts, jsonrpc.ts)
         ├─ middleware.ts (openshell/regex & content-guard)
         ├─ credentials.ts(linear-time placeholder broker, BodyPlaceholderGuard, WebCrypto SigV4)
         ├─ ocsf.ts       (OCSF v1.8.0 emitter validated against official schemas)
         ├─ engine.ts     (pure `(PolicyIR, Request) -> Decision`, zero Cloudflare coupling)
         └─ cloudflare.ts (thin DurableObject & WorkerEntrypoint adapter)
```

---

## 2. Why Split Rust Compiler + TypeScript Runtime?

| Responsibility | Implementation | Rationale |
|---|---|---|
| **YAML Parsing & Schema Fidelity** | Rust (`crates/openshell-cf-ir` → upstream `openshell-policy-schema`) | Eliminates schema drift completely by importing NVIDIA's actual parser and `ParseLimits` directly. `#![forbid(unsafe_code)]`, zero clippy warnings. |
| **TypeScript Codegen & Static Proof** | Rust (`crates/openshell-cf-cli` → VoidZero `oxc_parser` + `oxc_codegen`) | Every generated `.ts` file is parsed and round-trip verified in-process by Oxc before being written to disk—proving 0 syntax errors in `< 1 ms`. |
| **Workers Edge Enforcement** | TypeScript (`@openshell/cloudflare-runtime`, bundled via VoidZero `tsdown`) | Native V8/`workerd` execution with zero Wasm boundary overhead, direct access to `ctx.container` / `ctx.exports` / `federated_credentials`, and effortless debugging for Workers teams. |

---

## 3. Verifiable Correctness Guarantees

1. **Canonical IR Contract (`spec/policy-ir.schema.json`):**
   - Defaults resolved, paths normalized, ports expanded, specificity scores precomputed, and unsupported strict-mode protocols (`tcp`, `tls: skip`, `websocket`) excluded from the IR enum.
   - `assertValidPolicyIR()` enforces structural invariants (`irVersion === 1`, 64-char SHA-256 `policyHash`, `schedulingPolicy === "durable_object"`, `enableInternet === false`) before the runtime handles any request.
2. **Official OCSF v1.8.0 Schema Compliance:**
   - Every emitted `4002` (HTTP Activity + optional `+trace` profile), `4001` (Network Activity), `2004` (Detection Finding), and `5019` (Device Config State Change) event is validated in CI via `ajv` against the 5 official upstream JSON Schemas copied from `ai-openshell/openshell/crates/openshell-ocsf-validate/schemas/v1.8.0/`.
3. **Upstream Differential Conformance:**
   - 45 traceable scenarios in [`conformance/scenarios.json`](../conformance/scenarios.json) (extracted from `ai-openshell/openshell/tests/policy-conformance`) are compiled end-to-end through the **actual Rust `openshell-cf` binary**, validated against `policy-ir.schema.json`, executed by `@openshell/cloudflare-runtime`, and checked against upstream `expected.json` outcomes.
4. **Security Property & Fuzz Invariants (`fast-check`):**
   - **CVE-2026-65092 path normalization:** No combination of `.`, `..`, `%2e`, `%2f`, backslashes, or double-encoding can escape a path prefix or bypass `%2F` rejection.
   - **Zero secret leakage:** No resolved secret, Base64-encoded form, or URL-encoded form can appear anywhere in emitted OCSF events or error bodies.
   - **Linear-time ($O(N)$) guarantee:** Iterative 2-row DP glob matching and linear `indexOf` placeholder scanning execute 256 KiB adversarial payloads in `< 25 ms`, eliminating quadratic ReDoS permanently.
5. **Cloudflare Containers Out-of-VM Security Hygiene:**
   - **SNI vs. `Host` authority validation:** Rejects mismatches with HTTP `403` + OCSF `2004` (`openshell.http.request_authority_mismatch`).
   - **Redirect safety:** Always calls upstream `fetch(req, { redirect: "manual" })` so `3xx` redirects cannot leak injected credentials.
   - **128-entry intercept budget & first-match precedence:** Custom intercepts (`S3Mount`, `DirectoryBackup`) always register before OpenShell catch-all rules.
   - **Production `exec()` env isolation & DO wake:** `OpenShellSandboxController.exec()` merges `trustEnv` + `placeholderEnv` on every invocation, and `onDurableObjectWake()` restores persisted `PolicyIR` and `setInactivityTimeout()` via `blockConcurrencyWhile`.
