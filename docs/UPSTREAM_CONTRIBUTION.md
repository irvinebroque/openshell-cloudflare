# Contributing Back to `ai-openshell/openshell` & Cloudflare

This repository is engineered from the ground up to meet **`ai-openshell/openshell`** (formerly `NVIDIA/OpenShell`) and **Cloudflare** engineering standards.

---

## 1. Upstream Engineering & Legal Hygiene

- **License:** Apache License 2.0 ([`LICENSE`](../LICENSE)).
- **SPDX Headers:** Every `.rs` and `.ts` source/test file begins with `// SPDX-License-Identifier: Apache-2.0` and intentionally omits `SPDX-FileCopyrightText` on new files per upstream `CONTRIBUTING.md`.
- **Direct Upstream Dependency:** `crates/openshell-cf-ir` depends directly on upstream `openshell-policy-schema` (`ai-openshell/openshell` @ `66bc6f56e4aaa73902925c3eb07178f7d7c55566`), guaranteeing zero parser drift.
- **Safety & Lints:** `#![forbid(unsafe_code)]`, `clippy::all` + `clippy::pedantic` with `-D warnings` in Rust; VoidZero `oxlint` (0 warnings) + `oxfmt` + strict `tsc --noEmit` in TypeScript.
- **DCO v1.1 & Conventional Commits:** Sign upstream commits with `git commit -s` (`Signed-off-by: Name <email>`) using Conventional Commit prefixes (`feat:`, `fix:`, `docs:`, `test:`).

---

## 2. Upstream Contribution Paths

### Path A: Official Companion Adapter (`ai-openshell/openshell-cloudflare` or `@openshell/cloudflare-runtime`)
- Works **today** on Cloudflare Containers with zero kernel modifications required.
- Lets teams keep their existing `policy.yaml`, `providers/*.yaml`, `openshell-prover` CI checks, and OCSF v1.8.0 audit pipelines while deploying onto Cloudflare's global Firecracker microVM fleet with zero Docker-in-Container.

### Path B: Upstream Policy Conformance Export & Firecracker ComputeDriver RFC
1. **On `ai-openshell/openshell`:**
   - Propose exporting a machine-readable `policy-conformance` corpus (similar to our [`conformance/scenarios.json`](../conformance/scenarios.json)) so external microVM runtimes can certify L7/credential/OCSF parity automatically in CI.
   - Propose an RFC for an **External-Boundary `ComputeDriver` Profile** leveraging stock `openshell` CLI's existing Cloudflare Edge WebSocket tunnel (`wss://<host>/_ws_tunnel`, `auth_mode: "cloudflare_jwt"`) so `openshell sandbox create` can drive Cloudflare Containers natively once either Landlock ABI 3+ is enabled in Cloudflare's Firecracker guest kernel or the external-VM isolation profile is accepted.
2. **On `cloudflare/containers#274`:**
   - Share that OpenShell's mandatory Landlock ABI 3+ check protects `/.openshell` from a same-UID in-guest broker—a threat eliminated by Cloudflare's out-of-VM Durable Object + Outbound Interception boundary.
   - Pair this native policy compiler/runtime with enabling `CONFIG_SECURITY_LANDLOCK=y` in Cloudflare's 6.18 Firecracker guest kernel for full `filesystem_policy` parity and general Linux self-sandboxing compatibility.
