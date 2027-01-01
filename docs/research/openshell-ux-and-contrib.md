# NVIDIA OpenShell: CLI UX, Developer Workflow, Extensibility & Third-Party Compute Driver Architecture

> **Research Snapshot:** Verified against [`ai-openshell/openshell`](https://github.com/ai-openshell/openshell) (formerly `NVIDIA/OpenShell`, `main` branch) and [`blaxel-ai/openshell-blaxel`](https://github.com/blaxel-ai/openshell-blaxel) (`main` branch).

---

## Table of Contents

1. [Day-to-Day Developer Experience & CLI Reference](#1-day-to-day-developer-experience--cli-reference)
   - [1.1 Configuration Files & Storage Layout](#11-configuration-files--storage-layout)
   - [1.2 Complete CLI Command Surface (`openshell` & `openshell-prover`)](#12-complete-cli-command-surface-openshell--openshell-prover)
   - [1.3 Core Day-to-Day Developer Workflows](#13-core-day-to-day-developer-workflows)
   - [1.4 Credentials, Providers & Policy Binding Model](#14-credentials-providers--policy-binding-model)
2. [OpenShell Architecture, Compute Drivers & Contribution Model](#2-openshell-architecture-compute-drivers--contribution-model)
   - [2.1 Repository Organization, Licensing & Contributing Requirements](#21-repository-organization-licensing--contributing-requirements)
   - [2.2 Extension Architecture & `ComputeDriver` Contract](#22-extension-architecture--computedriver-contract)
   - [2.3 RFC 0012 Isolation Backend & Launch Credential Wire Contract](#23-rfc-0012-isolation-backend--launch-credential-wire-contract)
   - [2.4 Case Study: `blaxel-ai/openshell-blaxel`](#24-case-study-blaxel-aiopenshell-blaxel)
3. [Key UX Ingredients for Zero-Wiring OpenShell on Cloudflare Containers](#3-key-ux-ingredients-for-zero-wiring-openshell-on-cloudflare-containers)
   - [3.1 Major Discovery: Built-In Cloudflare Access & WebSocket Edge Tunnel](#31-major-discovery-built-in-cloudflare-access--websocket-edge-tunnel)
   - [3.2 Seven UX Ingredients for Native OpenShell Parity](#32-seven-ux-ingredients-for-native-openshell-parity)
   - [3.3 Target Developer Experience Comparison](#33-target-developer-experience-comparison)

---

## 1. Day-to-Day Developer Experience & CLI Reference

### 1.1 Configuration Files & Storage Layout

**Important finding:** OpenShell does **not** use a project-level `openshell.yaml` manifest. Instead, developer and operator configuration is cleanly separated across **five distinct surfaces**:

| Surface | Canonical Path / Discovery | Format & Schema | Scope & Lifecycle |
|---|---|---|---|
| **Sandbox Policy** | Passed via `--policy ./policy.yaml`, `OPENSHELL_SANDBOX_POLICY`, or baked into OCI image at `/etc/openshell/policy.yaml` | YAML (or JSON), `version: 1`, max **4 MiB**, rejects unknown fields & duplicate keys | Per-sandbox (or gateway `--global`). `filesystem_policy`, `landlock`, `process` are **startup-immutable**; `network_policies`, `network_middlewares` **hot-reload live**. |
| **Provider Profile** | Authored locally (e.g., `providers/github.yaml`) and imported via `openshell profile import -f ...` or `--url ...` | YAML/JSON (`id`, `credentials`, `discovery`, `endpoints`, `binaries`, `refresh`) | Workspace or `--global` catalog on the gateway. **Import-only**: fresh gateways ship an empty catalog. |
| **Gateway Config** | `--config`, `OPENSHELL_GATEWAY_CONFIG`, or `$XDG_CONFIG_HOME/openshell/gateway.toml` + `gateway.d/*.toml` drop-ins | TOML, `[openshell] version = 2` (RFC 0003) | Operator/gateway-side. Precedence: `CLI flags > OPENSHELL_* env > gateway.d/*.toml > gateway.toml > defaults`. |
| **CLI Client State** | `~/.config/openshell/` (fallback read-only defaults in `/etc/openshell/` or `OPENSHELL_SYSTEM_GATEWAY_DIR`) | JSON + PEM + plain text files | Local workstation state (active gateway, auth tokens/mTLS certs, last-used sandbox). |
| **Workload Templates & BYOC Images** | Stored on gateway (`openshell sandbox template create ...`); standard `Dockerfile` built into OCI image | Gateway DB record + OCI image (`--from <ref>`) | Reusable image, CPU/memory/GPU, env, warm capacity, and optional `driver_config` JSON. |

#### Sandbox Policy YAML Schema (`policy.yaml`)
```yaml
version: 1

# Startup-only (immutable after workload starts; changes require recreating the sandbox)
filesystem_policy:
  include_workdir: true          # Defaults true only if filesystem_policy is omitted; false if present
  read_only: [/usr, /lib, /etc]  # Absolute paths, no "..", max 256 total paths
  read_write: [/tmp]             # "/" is forbidden in read_write

landlock:
  compatibility: hard_requirement # "best_effort" (default) or "hard_requirement"; requires Linux Landlock ABI >= 3

process:
  run_as_user: "1500"            # "sandbox" or numeric UID 1..4294967294 (UID 0 / root rejected)
  run_as_group: "1500"

# Live hot-reloadable (re-evaluates and closes only affected existing connections)
network_policies:                # Keys starting with "_provider_" are reserved for attached providers
  github_rest_api:
    name: github-readonly
    endpoints:
      - host: api.github.com     # Exact host, wildcard (>=3 labels), or omitted with allowed_ips
        port: 443                # Or ports: [443, 8443]
        path: /repos/**          # Optional endpoint selector
        protocol: rest           # L4 (omitted) | tcp (transparent) | rest | websocket | graphql | mcp | jsonrpc
        enforcement: enforce     # "enforce" or "audit"
        access: read-only        # Presets: read-only | read-write | full, or explicit allow/deny rules
        allow_encoded_slash: false
        # credential_binding:    # Only needed for endpointless profiles
        #   provider: my-custom
    binaries:
      - path: /usr/bin/gh        # Verified via /proc from trusted sandbox runtime (not agent-supplied)

network_middlewares: {}          # Built-in (e.g., openshell/regex) or gateway-registered external gRPC middleware
```
*Note:* When an image ships `/etc/openshell/policy.yaml`, OpenShell uses it only if no `--policy` or `OPENSHELL_SANDBOX_POLICY` is passed. If the image policy is invalid, startup stalls in `Provisioning` (`ConfigurationInvalid`) for a 300s repair window rather than falling back to the default policy.

#### Gateway Configuration TOML (`gateway.toml`, RFC 0003)
```toml
[openshell]
version = 2

[openshell.gateway]
name = "openshell"
bind_address = "127.0.0.1:17670"
compute_driver = "example-compute"       # Omit for auto-detection: kubernetes -> podman -> docker
enable_websocket_tunnel = true           # Enables wss://.../_ws_tunnel for edge/Cloudflare Access gateways
policy_validation_failure_mode = "fail_closed"  # or "retain_last_valid"

[openshell.gateway.tls]
# cert_path, key_path, client_ca_path, etc.

[openshell.gateway.oidc]
# issuer, audience, client_id, etc.

[openshell.drivers.example-compute]
socket_path = "/run/openshell/example-compute.sock"
allow_driver_config = false              # Caller template.driver_config is disabled by default (RFC 0006)

[openshell.drivers.example-compute.resource_admission]
enabled = true

[openshell.drivers.example-compute.resource_admission.required_labels]
"openshell.ai/sandbox-attachable" = "true"
"openshell.ai/sandbox-attachable-workspace" = "${workspace}"
```
*SQLite default:* When `OPENSHELL_DB_URL` (env-only; rejected in TOML) is unset, gateway state is persisted in `$XDG_STATE_HOME/openshell/gateway/openshell.db` (SQLite WAL mode, `synchronous=FULL`).

#### CLI Client File Layout (`~/.config/openshell/`)
```text
~/.config/openshell/
├── active_gateway                  # Plain text: active gateway alias
└── gateways/
    └── <name>/
        ├── metadata.json           # { name, gateway_endpoint, auth_mode, is_remote, oidc_* }
        ├── mtls/                   # Local & SSH/remote mTLS gateways
        │   ├── ca.crt
        │   ├── tls.crt
        │   └── tls.key
        ├── edge_token              # Edge auth JWT (Cloudflare Access / reverse proxy)
        ├── oidc_token.json         # OIDC access + refresh token (mode 0600)
        └── last_sandbox            # Default target when sandbox name is omitted
```

---

### 1.2 Complete CLI Command Surface (`openshell` & `openshell-prover`)

Verified directly from `crates/openshell-cli/src/main.rs` and `skills/openshell-cli/SKILL.md`.

#### Global CLI Flags (`openshell`)
| Flag | Alias / Env | Purpose |
|---|---|---|
| `-g, --gateway <NAME>` | `--gw`, `OPENSHELL_GATEWAY` | Select a registered gateway from `~/.config/openshell/gateways/` |
| `--gateway-endpoint <URL>` | `OPENSHELL_GATEWAY_ENDPOINT` | Direct one-off connection without stored gateway metadata |
| `--gateway-insecure` | `OPENSHELL_GATEWAY_INSECURE` | Skip TLS verification (dev only) |
| `--workspace <NAME>` | `--ws`, `OPENSHELL_WORKSPACE` | Workspace scope (default: `default`) |
| `-v, --verbose` | `-v`, `-vv`, `-vvv` | Increase logging verbosity |
| `--color <WHEN>` | `OPENSHELL_COLOR` | `auto`, `always`, `never` |

#### Top-Level Command Groups (`openshell`)
| Group (Alias) | Subcommands & Key Flags | Purpose |
|---|---|---|
| **`sandbox`** (`sb`) | `create`, `get`, `list`, `stop`, `start`, `suspend`, `resume`, `delete`, `exec`, `connect`, `upload`, `download`, `ssh-config`, `provider {list,attach,detach,status}`, `template {create,list,get,delete}` | Full sandbox lifecycle, terminal attach, file transfer, templates, and dynamic provider attachment |
| **`policy`** | `lint <file>`, `get [name] --base\|--full\|--rev N`, `set [name] --policy <file> [--wait]`, `update [name] --rule-name ... --binary ... --add-endpoint\|--add-allow\|--add-deny\|--remove-rule [--dry-run] [--wait]`, `list`, `delete --global` | Offline policy linting, base vs. effective inspection, incremental L4/L7 updates, full replacement, revisions, and global policies |
| **`rule`** | `get [name] --status pending`, `approve [name] --chunk-id <id>`, `approve-all [name] [--include-security-flagged]`, `reject [name] --chunk-id <id> --reason ...`, `history [name]` | Policy Advisor inbox: review/approve/reject agent-proposed or denial-drafted network rules checked by the Policy Prover |
| **`provider`** | `create --name ... --type <profile-id> [--from-existing\|--credential KEY\|--from-gcloud-adc\|--runtime-credentials] [--label K=V]`, `get`, `list [--label-selector ...]`, `update`, `delete`, `refresh {status,configure,rotate,authorize,inline-secrets}` | Manage credentialed service providers and gateway-managed token refresh strategies |
| **`profile`** | `list`, `describe <id>`, `export <id> -o yaml`, `lint -f\|--url ...`, `import -f\|--url ... [--workspace\|--global]`, `update <id> -f ...`, `delete <id>...` | Manage import-only provider profile definitions (legacy `provider profile ...` aliases still supported) |
| **`secret`** | `create --value-env\|--value-file --allowed-endpoint URL`, `list`, `update`, `update-endpoints`, `delete` | Shared workspace secrets (e.g., OAuth client secrets, GitHub App keys) scoped to explicit token endpoints |
| **`forward`** (`fwd`) | `start [BIND:]PORT [name] [-d]`, `stop PORT [name]`, `list [--output json]`, `service [name] --target-port P --local ADDR:PORT` | SSH-based local port forwarding and gRPC TCP loopback relay |
| **`service`** (`svc`) | `expose [name] PORT [svc-name] [--authorization-mode strip\|bearer-passthrough] [--backend-http-version 1\|2]`, `list [--all-workspaces]`, `get`, `delete` | Gateway-managed HTTP/WebSocket/HTTP2 endpoints for long-running sandbox services |
| **`logs`** (`lg`) | `[name] [-n 200] [--tail] [--since 5m] [--source gateway\|sandbox\|all] [--level ...]` | View/stream gateway and supervisor shorthand OCSF allow/deny audit logs |
| **`gateway`** | `add <URL> [--local\|--remote USER@HOST\|--oidc-issuer ...] [--name ...]`, `select [name]`, `list`, `info`, `remove`, `login`, `logout` | Register, switch, authenticate, and inspect gateways and negotiated extension capabilities |
| **`settings`** | `get`, `set --key K --value V`, `delete --key K` (per-sandbox or `--global`) | Runtime settings such as `ocsf_json_enabled=true` |
| **`workspace`** | Workspace CRUD and RBAC membership management | Multi-tenant workspace isolation |
| **`status` / `whoami` / `doctor`** | Diagnostics & identity checks (`--output json`) | Verify gateway reachability separately from auth state, inspect resolved user subject/roles, diagnose host setup |
| **`term`** | Interactive Ratatui TUI | Terminal dashboard for sandboxes, logs, providers, and settings |
| **`mcp`** | `mcp serve` | Local stdio MCP server bridging MCP clients to the active OpenShell gateway |
| **`ssh-proxy` / `completions`** | Internal SSH ProxyCommand helper & shell completions | Powers `sandbox ssh-config` (VS Code / Cursor Remote-SSH with pinned host-key verification) |

#### Key `openshell sandbox create` Flags
- **Workload & Image:** `--name <dns-1123>`, `--from <oci-image>`, `--template <name>`, `--cpu <qty>`, `--memory <qty>`, `--gpu [count]`, `--driver-config-json <json>`, `-- <command...>` (defaults to `/bin/bash -l`).
- **Policy & Providers:** `--policy <file>` (or `OPENSHELL_SANDBOX_POLICY`), `--provider <name>` (repeatable; auto-discovers from local env if matching profile has `discovery`), `--approval-mode manual|auto`, `--parent <sandbox>` (experimental child sandboxes).
- **Environment & Files:** `--env KEY=VAL`, `--env-from KEY[=ENVVAR]` (non-secrets only), `--upload <PATH>[:<DEST>]` (honors `.gitignore` unless `--no-git-ignore`), `--label KEY=VAL`, `--annotation KEY=VAL`.
- **Lifecycle & Connectivity:** `--detach`, `--no-keep` (ephemeral auto-delete), `--tty`, `--restart-policy never|on-failure|always`, `--forward [BIND:]PORT`, `--expose PORT`, `--expose-authorization-mode`, `--editor vscode|cursor`, `--create-retry-timeout SECS` (default 60s on `MUTATION_LOCK_TIMEOUT`).

#### Standalone Policy Prover CLI (`openshell-prover`)
Ships alongside `openshell` (and standalone release tarballs) and links Z3 for SMT formal verification without requiring a running gateway:
```bash
# Check candidate policy against enterprise/parent boundary policy
openshell-prover check candidate.yaml --boundary boundary.yaml --output json

# Verify a live sandbox's effective policy (including attached provider rules)
openshell sandbox get my-sandbox --policy-only > effective.yaml
openshell-prover check effective.yaml --boundary boundary.yaml
```
- **Models 5 domains:** `filesystem`, `network_l4`, `network_rest` (`enforcement: enforce`), `process`, `landlock`.
- **Exit codes:** `0` (`within_boundary`), `1` (`exceeds_boundary` + concrete counterexample), `2` (`error`), `3` (`unsupported` or `inconclusive` / solver timeout — e.g., GraphQL/MCP/WebSocket rules, audit mode, or symlink-ambiguous subpaths).

---

### 1.3 Core Day-to-Day Developer Workflows

1. **Connect to a Gateway:**
   ```bash
   openshell gateway add https://gateway.example.com --name prod   # Edge JWT / Cloudflare Access or OIDC
   openshell status && openshell whoami
   ```
2. **Import Profiles & Configure Providers:**
   ```bash
   openshell profile import --url https://raw.githubusercontent.com/ai-openshell/openshell/main/providers/anthropic.yaml
   export ANTHROPIC_API_KEY="sk-ant-..."
   openshell provider create --name anthropic --type anthropic --from-existing
   ```
3. **Launch an Agent Sandbox (or BYOC App):**
   ```bash
   openshell sandbox create --name dev \
     --from ghcr.io/your-org/agent:latest \
     --provider anthropic --provider github \
     --policy ./policy.yaml \
     -- claude
   ```
   *Or from a reusable template:* `openshell sandbox create --name dev --template python-agent --provider anthropic`.
4. **Tight Policy Iteration Loop (Zero-Restart Network Reload):**
   - **Option A — Manual / Log-driven:**
     1. Tail denials in a second terminal: `openshell logs dev --tail --source sandbox` (look for `INFO`-level `NET:OPEN [MED] DENIED` or `HTTP:<METHOD> [MED] DENIED` showing exact binary path, host, port, and reason — never pass `--level warn`).
     2. Apply incremental update:
        ```bash
        openshell policy update dev --rule-name github_ro --binary /usr/bin/curl \
          --add-endpoint api.github.com:443:read-only:rest:enforce --wait
        ```
        *Or* pull editable base policy, edit, lint, and push:
        ```bash
        openshell policy get dev --base | sed '1,/^---$/d' > policy.yaml
        openshell policy lint policy.yaml
        openshell policy set dev --policy policy.yaml --wait   # Exits 0=loaded, 1=failed, 124=timeout
        ```
     3. Verify via `openshell policy list dev`. OpenShell re-checks active keep-alive/WebSocket connections and closes only those whose effective rules changed.
   - **Option B — Policy Advisor + Prover Loop:**
     1. Denials are grouped into narrow proposals and checked by the gateway's Z3 prover.
     2. Review and approve: `openshell rule get dev --status pending` → `openshell rule approve dev --chunk-id <id>` (or `rule approve-all`, which skips prover-flagged proposals by default).
5. **Interactive Work, IDE & Service Exposure:**
   - Reattach to main process (with automatic 60s SSH reconnect recovery): `openshell sandbox connect dev` (detach with `Ctrl-P, Ctrl-Q` without killing main).
   - Independent sibling shell/command: `openshell sandbox exec dev --tty -- /bin/bash -l`.
   - Remote IDE: `openshell sandbox connect dev --editor vscode` or `openshell sandbox ssh-config dev >> ~/.ssh/config` (pins SSH host key fingerprint).
   - File sync: `openshell sandbox upload dev ./src` / `openshell sandbox download dev ./out ./local-out`.
   - Expose web/API service: `openshell forward start 8080 dev -d` or `openshell service expose dev 8080 web`.
   - Lifecycle: `openshell sandbox stop dev` / `start dev` (retains persistent workspace & SSH host identity, mints new runtime generation & JWTs), `suspend` / `resume` (when supported by driver), `delete dev`.

---

### 1.4 Credentials, Providers & Policy Binding Model

OpenShell's signature security guarantee is that **real credentials never enter the sandbox workload**:

1. **Profile Definition (`providers/*.yaml`):** Declares `credentials` (`name`, `env_vars`, `auth_style`: `bearer` | `header` | `query` | `path` | `path_subtree`, `header_name` / `query_param` / `path_template`), `endpoints` (hosts, ports, L7 rules), `binaries` (exact paths inside the sandbox image), and optional `discovery` / `refresh` / `token_grant`.
2. **Provider Instance (`openshell provider create`):** Stores the real secret in the gateway's credential driver (SQLite, Kubernetes Secrets, or Vault) behind an opaque handle. Provider instances can be attached at `sandbox create --provider <name>` or dynamically via `openshell sandbox provider attach <sb> <prov> --wait`.
3. **Policy Composition (Base vs. Effective):** Attached profile-backed providers automatically compose reserved `_provider_*` network rules into the sandbox's **effective policy** (`--full`), while keeping the developer's **base policy** (`--base`) clean and editable.
4. **Placeholder Injection & Fail-Closed Resolution:**
   - Sandbox processes receive an opaque placeholder in their env vars (e.g., `openshell:resolve:env:s...`, or a JWT-shaped alias `header.claims.OPENSHELL-RESOLVE-ENV-...` for clients that parse JWT claims locally).
   - When the agent makes an outbound HTTP/HTTPS request, the **trusted supervisor proxy** resolves and injects the real secret **only if all three checks pass**:
     1. Network policy permits the calling binary (verified via `/proc`) and destination.
     2. Host, port, and path match the provider's **credential endpoint binding** (either from the profile's `endpoints` or, for endpointless profiles, an explicit `credential_binding.provider` on a sandbox policy endpoint). Even if another policy rule permits `evil.com`, sending a GitHub placeholder to `evil.com` fails closed with HTTP 403 `credential_endpoint_mismatch`.
     3. The placeholder appears in its declared placement slot (`Authorization`, custom header like `x-api-key`, query param, or path template); otherwise HTTP 403 `credential_placement_mismatch`.
   - Raw `tls: skip` tunnels remain opaque and never inject credentials (unless explicit opt-ins are configured).
5. **Credential Rotation & Refresh:**
   - Static updates (`openshell provider update ... --wait`) apply to new processes (`sandbox exec` or `stop`/`start`); opt-in `stable_placeholder: true` allows long-running processes to keep their env handle across value-only updates.
   - Gateway-managed refresh (`oauth2-refresh-token`, `oauth2-jwt-bearer`, `github-app-installation`, `aws_sts_assume_role`, Google SA) mints short-lived tokens on the gateway behind an identity-stable workload handle, optionally referencing shared `openshell secret` entries pinned to `--allowed-endpoint`.

---

## 2. OpenShell Architecture, Compute Drivers & Contribution Model

### 2.1 Repository Organization, Licensing & Contributing Requirements

- **Repository Split (RFC 0019):** `NVIDIA/OpenShell` now redirects to [`ai-openshell/openshell`](https://github.com/ai-openshell/openshell) (core: gateway, supervisor, sandbox runtime, CLI, prover, SDKs, Kubernetes driver, Helm chart, protos, RFCs). Desktop compute drivers (`openshell-driver-docker`, `openshell-driver-podman`, `openshell-driver-vm`) live in [`ai-openshell/desktop`](https://github.com/ai-openshell/desktop).
- **License:** **Apache License 2.0** (`LICENSE`).
- **SPDX Headers (`STYLEGUIDE.md`):**
  - Every source file must include `SPDX-License-Identifier: Apache-2.0` (verified by `mise run license:check` / `mise run license:update`).
  - **Explicit rule:** Do **not** add an `SPDX-FileCopyrightText` line to new files, and do not remove existing ones.
- **DCO (No CLA):** Every commit must carry a **Developer Certificate of Origin v1.1** `Signed-off-by:` trailer (`git commit --signoff`). Cryptographic commit signing applies only to org members/collaborators.
- **Governance (`GOVERNANCE.md`):** CNCF-aligned Maintainer Council, lazy consensus, CNCF Code of Conduct.
- **PR & Issue Policy (`CONTRIBUTING.md`):**
  - **Agent-first rule:** AI coding agents are explicitly encouraged, *provided the human author understands and can explain every line and interaction*.
  - **Acceptance Gate:** External contributors (without write access) must link an issue labeled `state:accepted` (`Closes #NNN`); PRs require `area:*` and `topic:*` labels from `REVIEWERS.md`.
  - **Extension Preference:** Upstream explicitly recommends building infrastructure integrations **out-of-tree** against OpenShell's stable gRPC extension contracts (`ComputeDriver`, `CredentialDriver`, `IsolationBackend`, `GatewayInterceptor`, `SupervisorMiddleware`) rather than adding platform-specific code to core.
  - **Commits & Branches:** Conventional Commits (`feat(scope): ...`); branch format `<type>/<issue-id>-<short-description>/<github-username>`.
  - **CLI Output Style (`STYLEGUIDE.md`):** Blank line after cyan+bold headings, 2-space indented dimmed keys (`Id:`, `Name:`).

---

### 2.2 Extension Architecture & `ComputeDriver` Contract

OpenShell separates responsibilities cleanly across three layers:
- **Gateway (Control Plane):** Public API (`openshell.proto`), authn/authz, workspaces, SQLite/Postgres persistence, provider/credential management, Policy Prover, SSH/service relay.
- **Supervisor (Trusted Data Plane):** Policy engine (YAML/OPA + experimental Cedar), L7 HTTP/WebSocket/GraphQL/MCP inspection, credential injection, mediated DNS, OCSF audit logging, SSH/exec multiplexing.
- **Compute Driver (Infrastructure Adapter):** Translates gateway intent into platform compute resources, establishes the outer network fence (deny-by-default egress), wires the private channel between supervisor and sandbox runtime, and streams platform status back to the gateway.

#### Driver Modes
1. **Built-in / In-tree:** `kubernetes` (`crates/openshell-driver-kubernetes`).
2. **Gateway-Launched Subprocess Drivers (`driver_launch.proto`):** `docker`, `podman`, `vm` (from `ai-openshell/desktop`). Gateway invokes `openshell-driver-<name> serve`, pipes `[openshell.drivers.<name>]` TOML on stdin, then calls `DriverLaunch.GetLaunchInfo` → `Configure` (passing gateway port, CA, image overrides, telemetry, admission policy) and `Shutdown` on exit. Exit codes `69` = backend unreachable, `78` = invalid config.
3. **External Extension Compute Drivers (`docs/extensibility/drivers.mdx`):** Run as independent services listening on a **same-UID Unix domain socket** (mode `0600` in a `0700` non-symlink parent dir; see `crates/openshell-core/src/external_driver_socket.rs`) or a local Windows named pipe (`\\.\pipe\<name>`). Configured in `gateway.toml`:
   ```toml
   [openshell]
   version = 2

   [openshell.gateway]
   compute_driver = "cloudflare"   # Must be a non-reserved name (not docker/podman/vm/kubernetes)

   [openshell.drivers.cloudflare]
   socket_path = "/run/openshell/cloudflare-compute-driver.sock"
   ```

#### `openshell.compute.v1.ComputeDriver` gRPC Service (`proto/compute_driver.proto`)

Drivers **must never** import public `openshell.v1.Sandbox` types; they speak strictly driver-native `DriverSandbox` messages across **13 core RPCs** (plus 1 optional service):

| RPC | Semantics & Contract Details |
|---|---|
| `GetCapabilities` | **Protocol negotiation** via `openshell.extension.v1.PeerMetadata` (`protocol_version: 1.0`, `supported_capabilities: ["openshell.compute.contract"]`). Also returns `driver_name`, `default_image`, `gateway_manages_lifecycle`, `supports_sandbox_authentication`, `driver_reports_runtime_readiness` (usually `false` so gateway waits for supervisor session), `resource_capabilities` (CPU/mem/GPU), `rootfs_tar_*`, and exact **`resource_admission_policy`** string (`v1:{...}`) matching the gateway's admission config byte-for-byte. |
| `AuthenticateSandbox` | Optional (`supports_sandbox_authentication`). Validates driver-native bootstrap credential (e.g., K8s projected SA token) and returns `(sandbox_id, runtime_identity)` + optional `application_endpoint`. Not needed when driver delivers preissued session JWTs via `launch_authentication`. |
| `ValidateSandboxCreate` | Pre-provisioning validation of image, CPU/memory/GPU quantities (K8s-style strings like `"500m"`, `"4Gi"`), `workload_identity`, and optional `template.driver_config` (RFC 0006). |
| `CreateSandbox` | Provisions compute resources asynchronously or synchronously using `DriverSandboxSpec` (image, env, command, tty, `resource_requirements`, `workload_identity`, `launch_authentication`, optional `isolation_backend`, `driver_config`). Returns stable `runtime_identity`. Must be idempotent on retry. |
| `GetSandbox` / `ListSandboxes` | Return current `DriverSandbox` snapshots with `DriverSandboxStatus` (`instance_id`, `conditions`, `deleting`, `resolved_identity`, `fence_evidence`, `runtime_termination`). |
| `WatchSandboxes` | Server-streaming RPC emitting `WatchSandboxesSandboxEvent`, `WatchSandboxesDeletedEvent`, and `WatchSandboxesPlatformEvent`. Drives gateway phase transitions (`Provisioning` → `Ready` via supervisor session, `Stopped` via `Ready=False/ContainerStopped` + `Suspended=True/ComputeStopped`, `Error` on non-transient reasons). |
| `StopSandbox` | Idempotently halts compute (tears down supervisor + workload process) while preserving persistent workspace state. |
| `StartSandbox` | Launches a fresh runtime generation for a stopped sandbox using new `launch_authentication`, `generation_id`, `expected_runtime_identity`, optional `resume: true`, and durable `sandbox` snapshot. |
| `SuspendSandbox` | Optional (advertise `openshell.compute.suspend-resume`, else return `UNIMPLEMENTED`). Calls `IsolationBackend.SuspendBoundary` to retain memory state and fences old generation. |
| `DeleteSandbox` | Idempotently tears down compute + storage and returns `{ deleted: bool }`. |
| `EnsureWorkspace` / `DeleteWorkspace` | Idempotent tenancy boundary setup/teardown (e.g., K8s namespace, or no-op if workspace scoping is label-based). |
| `ComputeDriverConfigurationUpdates.UpdateSandboxConfiguration` | Optional separate gRPC service (advertise `openshell.compute.update-sandbox-configuration`) for updating a stopped sandbox's image/command/env in place. |

**Key Supporting Capabilities & Standards:**
- **RFC 0006 (`driver_config` passthrough):** Caller passes `--driver-config-json '{"cloudflare": {...}}'`; gateway strips outer key and passes only the inner `google.protobuf.Struct` to `DriverSandboxTemplate.driver_config`. Disabled by default unless operator sets `allow_driver_config = true`.
- **Resource Admission Ack:** Even if `allow_driver_config = false`, the gateway checks `GetCapabilitiesResponse.resource_admission_policy` before every `Validate`/`Create`/`Start`. Default value:
  ```text
  v1:{"allow_driver_config":false,"resource_admission":{"enabled":true,"required_labels":{"openshell.ai/sandbox-attachable":"true","openshell.ai/sandbox-attachable-workspace":"${workspace}"}}}
  ```
- **IPv6 & NAT64 (`policy_dns_ipv6_egress`, `nat64_prefixes`):** Upstream now supports `policy_dns_ipv6_egress = "auto"|"enabled"|"disabled"` and RFC 6052 `nat64_prefixes` (plus automatic RFC 7050 `ipv4only.arpa` discovery) so supervisors on IPv6-only/NAT64 platforms resolve AAAA records and enforce IPv4 SSRF checks on embedded NAT64 addresses.
- **Conformance Suite:** External drivers are validated against `tests/suites/conformance/` in `ai-openshell/openshell`.

---

### 2.3 RFC 0012 Isolation Backend & Launch Credential Wire Contract

Under RFC 0012 (`proto/isolation_backend.proto` + `proto/sandbox_protocol.proto`), OpenShell decouples **boundary enforcement** (`openshell-sandbox`, untrusted-side) from **policy & credential ownership** (`openshell-supervisor`, trusted-side):

1. **Splitting `launch_authentication` (Critical Security Boundary):**
   The gateway sends `DriverSandboxSpec.launch_authentication` as JSON (`SandboxLaunchAuthentication`):
   ```json
   {
     "supervisor": { "session_id": "...", "runtime_generation": "...", "session_rotation": 1, "auth_epoch": 1, "...JWTs...": "..." },
     "gateway_id": "...",
     "verification_keys": [ { "key_id": "...", "public_key_pem": [45, 45, ...] } ]
   }
   ```
   *(Gotcha verified in `blaxel/boundary.go`: Rust serializes `public_key_pem: Vec<u8>` as a JSON integer byte array, which must be decoded to PEM text for `BoundaryConfig`.)*
   - **Supervisor receives:** the `supervisor` raw JSON verbatim via `--auth-bundle-file` (mode `0600`) + `SandboxRuntimeDescriptor` JSON via `--backend-descriptor-file`.
   - **Workload (`openshell-sandbox`) receives:** `BoundaryConfig` JSON containing `boundary_id`, `generation`, `session_id`, `session_rotation`, `auth_epoch`, `gateway_id`, `verification_keys` (public keys only — **never** JWTs), `listener` (Unix/TCP/vsock + per-session TLS server cert/key), `workload_identity`, `outer_fence`, `resource_claims`, and `child_env`.
2. **Per-Session Ephemeral TLS 1.3:** The driver mints an ephemeral Ed25519 CA and leaf cert for `sandbox.<session_id>.openshell.internal`, discards the CA private key, pins the CA in the supervisor's `SandboxRuntimeDescriptor`, and stages the leaf cert/key in the workload (`openshell-sandbox` deletes the private key immediately after loading it).
3. **Outer Fence Evidence:** Driver asserts all four guarantees — `default_deny_egress`, `no_unmanaged_egress_path`, `revocation_verified`, `controller_loss_fails_closed` — with `evidence_digest = hex(SHA256(u64_be(len(generation)) || generation || evidence_json))`. Both supervisor and sandbox verify that `generation`, `session_id`, `workload_identity`, `resource_claims`, and `outer_fence` match.
4. **Sandbox Protocol & Admission Sequence:** Supervisor dials the sandbox over HTTP/2 + TLS 1.3 + Sandbox JWT bearer token:
   - `IsolationBackend.Describe` → `IsolationBackend.OpenBoundary`
   - `SandboxProtocol.Exchange` (`Attach` → `Confirm` → `StartAgent`; zero agent instructions run before `StartAgent`) + `SandboxProtocol.Mediate` (DNS)
   - If the supervisor disconnects, `openshell-sandbox` freezes the agent and fails closed if recovery times out.
5. **Linux Kernel Requirements for Stock `openshell-sandbox`:**
   - Linux kernel ≥ 6.2 with **Landlock ABI ≥ 3** (for `Truncate` access right), `CONFIG_SECCOMP_FILTER` (user notification + `addfd`), `CONFIG_NET_NS`, `CONFIG_USER_NS` (or root setup with `unshare`), `net.ipv4.ip_unprivileged_port_start=0`.
   - Verified via `openshell-sandbox capability-probe-launch <uid> <gid>` → must output `{"qualified": true, ...}`.

---

### 2.4 Case Study: `blaxel-ai/openshell-blaxel`

[`blaxel-ai/openshell-blaxel`](https://github.com/blaxel-ai/openshell-blaxel) is an end-to-end Go implementation of an external `ComputeDriver` running OpenShell `main` (RFC 0012) on Blaxel Firecracker microVMs (passing 20/20 E2E checks: isolation, L4/L7 policy, stop/start generations, delete).

#### Architecture Pattern
```text
[Laptop: openshell CLI + os-tunnel dial]
       │ mTLS over yamux WebSocket
       ▼
[Blaxel Control Sandbox]
 ├── openshell-gateway (main)
 ├── openshell-driver-blaxel (Go gRPC server on Unix socket)
 ├── openshell-supervisor (1 host process per sandbox, parent-liveness-fd pipe)
 └── tayga CLAT + DoH forwarder (workaround for IPv6-only/443-only egress)
       │
       │ 1. Blaxel SDK API: create/exec/files (holds BL_API_KEY only in control sandbox)
       │ 2. Sandbox Protocol (TLS 1.3 + Sandbox JWT over yamux WebSocket to /port/9000)
       ▼
[Blaxel Workload MicroVM (landlock kernel 6.18, ABI v7)]
 ├── os-tunnel serve (root netns, bridges WS <-> Unix socket)
 └── unshare --mount --net --pid (lo-only netns, capability-free uid 1500)
      └── openshell-sandbox ──► agent process (no Blaxel key, no gateway key, no provider keys)
```

#### Concrete Engineering Lessons from Blaxel
1. **Transport Multiplexing Over HTTP/1.1 Edge Proxies:** Blaxel's preview proxy only speaks HTTP/1.1 + WebSocket (`/port/N`), breaking native gRPC/HTTP2. Blaxel solved both CLI→Gateway and Supervisor→Workload links with **yamux-multiplexed WebSockets** (`os-tunnel`) carrying raw TLS 1.3 end-to-end (plus 20s WebSocket pings to prevent ~300s idle proxy disconnects).
2. **Outer Fence Without Platform NetworkPolicy:** Inside each workload microVM, the driver launches `openshell-sandbox` via `unshare --mount --net --pid --fork --kill-child --mount-proc` with only `lo` up (`ip link set lo up`), bind-mounting `/etc/resolv.conf` → `127.0.0.53`, while placing the Unix control socket on the shared filesystem where `os-tunnel serve` bridges it from the root netns.
3. **Owner-Scoped Labels for Multi-Gateway Safety:** Every workload VM is labeled with `openshell.ai/managed-by`, `openshell.ai/sandbox-id`, `openshell.ai/sandbox-name`, `openshell.ai/sandbox-workspace`, and `openshell.ai/driver-owner` so `Recover()` and orphan cleanup never touch another control plane's VMs.
4. **Short SSH Socket Paths:** Supervisor SSH sockets hit Linux's 108-byte `SUN_LEN` Unix socket limit when placed under long state dirs; Blaxel hashes the sandbox ID into `/run/openshell-blaxel/<12-hex>/ssh.sock`.
5. **Lifecycle & Recovery:** Sets `gateway_manages_lifecycle: true` and `driver_reports_runtime_readiness: false`. Persists `spec.json` (`image`, `child_env`, `main_process_spec`, `log_level`) on control-plane disk so `StartSandbox` can relaunch stopped sandboxes with fresh `launch_authentication`. Uses `parent-liveness-fd` pipe + `Pdeathsig` so supervisors cleanly exit if the driver crashes.
6. **Kernel Qualification:** Standard Blaxel 6.1 kernel lacked Landlock (`ENOSYS`) and failed `capability-probe-launch`; Blaxel had to add a `landlock` Firecracker kernel variant (`6.18.25`, ABI v7, compiled built-in with no loadable modules).

#### What Felt Native vs. Where Blaxel's PoC Had UX Friction
- **Felt native:** Once connected, `sandbox create`, `sandbox exec`, `policy get/set --wait`, `logs`, `provider profile import`, `stop/start/delete`, and L4/L7 enforcement behaved identically to stock OpenShell.
- **UX friction to eliminate in `openshell-cloudflare`:**
  - Required cloning a repo, editing `.env`, running `make deploy` (Go build + `gh release download` + `bl` CLI), and running a persistent background `os-tunnel dial` process on the laptop.
  - Required wrapping commands in `make os ARGS='...'` with an isolated `XDG_CONFIG_HOME` because `openshell gateway add --local` overwrote local mTLS bundles.
  - Required pre-installing packages/agents via driver flags (`-packages`, `-install-claude`) instead of seamless arbitrary `--from <oci-image>` support.

---

## 3. Key UX Ingredients for Zero-Wiring OpenShell on Cloudflare Containers

### 3.1 Major Discovery: Built-In Cloudflare Access & WebSocket Edge Tunnel

Inspecting `ai-openshell/openshell` revealed a **game-changing native capability** already built into the stock `openshell` CLI and SDK:

- **`crates/openshell-cli/tests/cloudflare_gateway_integration.rs`:** Running `openshell gateway add https://<host> --name <alias>` **defaults to `auth_mode: "cloudflare_jwt"`** automatically!
- **`crates/openshell-sdk/src/edge_tunnel.rs`:** When `auth_mode == "cloudflare_jwt"`, the stock CLI natively opens a WebSocket tunnel to `wss://<gateway_endpoint>/_ws_tunnel` and injects the stored `edge_token` via `Cf-Access-Token`, `Cf-Access-Jwt-Assertion`, and `Cookie: CF_Authorization=<token>`.
- **`docs/how-it-works/gateways/authentication.mdx`:** On the gateway side, setting `enable_websocket_tunnel = true` under `[openshell.gateway]` enables `/_ws_tunnel` (also supports OIDC browser login via `openshell gateway login`).

**Implication for Cloudflare Containers:** Unlike Blaxel — which required a custom laptop `os-tunnel dial` daemon, manual mTLS cert extraction, and a `make os` wrapper — an OpenShell gateway hosted on Cloudflare (behind Cloudflare Access or OIDC + Worker WebSocket proxy to `/_ws_tunnel`) works with the **completely unmodified, stock `openshell` CLI**:
```bash
openshell gateway add https://<my-openshell>.workers.dev --name cloudflare
openshell status
openshell sandbox create --policy ./policy.yaml --provider github -- claude
```
Zero local tunnel daemons. Zero `XDG_CONFIG_HOME` hacks. Zero wrapper scripts.

---

### 3.2 Seven UX Ingredients for Native OpenShell Parity

To let a developer with an existing OpenShell `policy.yaml`, provider profiles, and OCI image/Dockerfile run on Cloudflare Containers with **zero manual Cloudflare wiring**, `openshell-cloudflare` needs seven key ingredients:

#### 1. Zero-Touch Control Plane Bootstrap (`one-command deploy` → stock `openshell` CLI)
- Provide a single bootstrap command (e.g., `openshell-cloudflare up` / `npx openshell-cloudflare init`) that authenticates via existing Cloudflare credentials (`CLOUDFLARE_API_TOKEN` or Wrangler OAuth), deploys the Cloudflare Worker + Durable Object control plane (running `openshell-gateway`, `openshell-driver-cloudflare`, and per-sandbox `openshell-supervisor`), configures WebSocket `/_ws_tunnel` + auth (Cloudflare Access or OIDC/mTLS), and automatically runs `openshell gateway add https://... --name cloudflare`.
- **No hand-edited `wrangler.jsonc`, no manual Durable Object bindings, no manual TLS cert shuffling.**
- Subsequent day-to-day usage is 100% stock `openshell` CLI (`openshell -g cloudflare ...` or set as active gateway).

#### 2. Drop-In Compatibility with Existing OpenShell Configs & Workflows
- Existing `policy.yaml` files (`version: 1`), `providers/*.yaml` profiles, `OPENSHELL_SANDBOX_POLICY`, `openshell sandbox template`, `openshell policy lint/set/update --wait`, `openshell rule approve`, `openshell-prover check`, and `openshell logs --tail` must work **unchanged**.
- Because policy evaluation, L7 inspection, credential placeholder resolution, and OCSF logging live in the **stock `openshell-supervisor`** on the trusted control side, policy semantics are automatically 100% identical to Docker/Podman/Kubernetes OpenShell.

#### 3. Transparent OCI Image & BYOC Handling (`--from <image>`)
- Developers expect `openshell sandbox create --from my-agent:latest` or `--from ghcr.io/org/agent:tag` to "just work" — not to edit a `wrangler.jsonc` `containers` array and redeploy a Worker per image!
- **Key UX design:**
  - Support a sensible default base image out-of-the-box (returned in `GetCapabilitiesResponse.default_image`) so `openshell sandbox create` works immediately with zero flags.
  - For custom public/private OCI images (`--from <ref>`), either dynamically pull/run the requested OCI image or provide transparent automated image mirroring/layering into Cloudflare's container registry (plus optional automatic `openshell-sandbox` runtime injection without requiring users to modify their `Dockerfile`).
  - Honor OCI `USER` / `policy.process` non-root UID/GID rules and baked-in `/etc/openshell/policy.yaml` image policies.

#### 4. Portable Resource Sizing + Optional RFC 0006 `driver_config`
- Automatically translate OpenShell's portable `--cpu` and `--memory` flags (K8s quantity strings like `--cpu 1 --memory 2Gi`) into the smallest fitting Cloudflare Container instance tier (`lite`, `basic`, `standard-1`..`standard-4`), advertising `ResourceCapabilities` accurately and returning clear `ValidateSandboxCreate` messages if a request exceeds max tier or asks for `--gpu`.
- Expose Cloudflare-specific knobs (e.g., location hints, `sleepAfter`, R2 workspace persistence bucket, instance type override) strictly via optional **RFC 0006** `template.driver_config.cloudflare` so standard OpenShell configs never need Cloudflare-specific fields.

#### 5. Seamless Networking: Mediated Sandbox Protocol, Egress & Service Exposure
- **Supervisor ↔ Workload channel:** Bridge the Sandbox Protocol (HTTP/2 + ephemeral Ed25519 TLS 1.3 + Sandbox JWT) over a multiplexed WebSocket (with keepalive pings) between the trusted control plane and each workload Cloudflare Container, so the workload container never holds Cloudflare API tokens, gateway keys, or provider secrets.
- **Outer network fence:** Enforce deny-by-default egress on the workload container (e.g., Cloudflare Container internet egress disabled at platform level and/or `unshare --net` loopback-only namespace + `openshell-sandbox` runtime), generating valid `OuterFenceGuarantees` evidence.
- **Supervisor egress:** Leverage OpenShell's built-in `policy_dns_ipv6_egress = "auto"` and `nat64_prefixes` if Cloudflare Container egress is IPv6/NAT64-backed, avoiding fragile CLAT workarounds.
- **Inbound access:** Ensure `openshell sandbox connect`, `openshell sandbox exec`, `openshell sandbox upload/download`, `openshell forward`, and `openshell service expose` route cleanly through the gateway's WebSocket tunnel / Worker routes without extra port configuration.

#### 6. Honest Kernel Qualification & Isolation Contract Compliance
- Verify Cloudflare Container's Linux kernel against `openshell-sandbox capability-probe-launch 1500 1500` (Landlock ABI ≥ 3, seccomp user-notif + `addfd`, `unshare`/namespaces, `ip_unprivileged_port_start=0`).
- **Fail closed, never silently degrade:**
  - If Cloudflare's container kernel qualifies (`qualified: true`), run stock `openshell-sandbox` with full Landlock + seccomp + per-binary identity enforcement.
  - If any kernel primitive is unavailable in Cloudflare Containers' runtime environment, surface it explicitly via `openshell gateway info` / `ValidateSandboxCreate` and design an explicit RFC 0012 `IsolationBackend` rather than silently bypassing policy checks.
- Pass OpenShell's official compute-driver conformance suite (`tests/suites/conformance/`).

#### 7. Clean Multi-Generation Lifecycle, State Durability & Introspection
- Implement full `CreateSandbox`, `StopSandbox`, `StartSandbox`, `DeleteSandbox`, `GetSandbox`, `ListSandboxes`, `WatchSandboxes` with proper `DriverCondition` transitions (`Ready=False/Starting`, `Ready=False/ContainerStopped` + `Suspended=True/ComputeStopped`, `Ready=False/<ErrorReason>`).
- Tag every Cloudflare Container/Durable Object instance with `openshell.ai/managed-by`, `openshell.ai/sandbox-id`, `openshell.ai/sandbox-name`, `openshell.ai/sandbox-workspace`, and `openshell.ai/driver-owner` so driver restarts recover cleanly and never orphan or collide across gateways.
- Return exact `PeerMetadata` (`protocol_version: 1.0`, `implementation_name: "cloudflare/openshell-driver-cloudflare"`, `supported_capabilities: ["openshell.compute.contract"]`) and byte-exact `resource_admission_policy` so `openshell gateway info` displays Cloudflare as a first-class native driver.

---

### 3.3 Target Developer Experience Comparison

| Step | Blaxel PoC (`openshell-blaxel`) | Target `openshell-cloudflare` UX |
|---|---|---|
| **One-time setup** | Clone repo, edit `.env`, install Go 1.25 + `bl` + `gh`, `make deploy`, `make connect` (spawns `os-tunnel dial` daemon) | `openshell-cloudflare up` (auto-deploys Worker + Container control plane & registers gateway via `openshell gateway add https://...`) |
| **Daily CLI usage** | `make os ARGS='sandbox create ...'` (isolated `XDG_CONFIG_HOME` + local tunnel) | Stock `openshell sandbox create --policy ./policy.yaml --provider github -- claude` |
| **Auth** | Copied mTLS cert bundle + Blaxel token on laptop | Native OpenShell **Cloudflare Access (`cloudflare_jwt`)** or OIDC over built-in `wss://.../_ws_tunnel` |
| **Policy & Providers** | Native OpenShell YAML + profiles | Native OpenShell YAML + profiles (100% unchanged) |
| **Custom Images (BYOC)** | Fixed base image + `-packages` / `-install-claude` driver flags | Native `--from <oci-image>` & `openshell sandbox template` |
| **Resource Sizing** | Driver flag / memory MiB | Portable `--cpu` / `--memory` auto-mapped to CF Container instance types (+ optional `driver_config.cloudflare`) |
| **Debugging & Logs** | `make status`, `make os ARGS='logs ...'`, `bl logs` | Stock `openshell status`, `openshell gateway info`, `openshell logs <name> --tail --source sandbox` |
