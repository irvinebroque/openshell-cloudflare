# NVIDIA OpenShell Configuration & Policy Specification Reference

> **Source of Truth**: Directly verified against upstream [`NVIDIA/OpenShell`](https://github.com/NVIDIA/OpenShell) (`main` commit `7b1bf57864665bb8914e743deb8aecbcdfd34ab3`, Rust Edition 2024, MSRV `1.95`, Apache-2.0) and official documentation (`docs.nvidia.com/openshell` / in-repo `docs/`). Every struct field, enum value, default, validation bound, and OCSF UID below is extracted directly from Rust source code and Protobuf definitions.

---

## 1. Repository Structure (`NVIDIA/OpenShell`)

### Top-Level Layout

| Path | Role |
|---|---|
| `crates/` | 46 Rust workspace crates (`Cargo.toml` workspace members; `openshell-service-router-envoy` excluded from default workspace build) |
| `proto/` | 15 public and internal gRPC/Protobuf schema files |
| `providers/` | 18 example provider profile YAMLs (import-only starting points; not compiled into the gateway) |
| `examples/` | Complete runnable sandbox policy & middleware examples |
| `docs/` | Official Fern documentation source (`docs.nvidia.com/openshell`) |
| `deploy/` | Helm charts (`openshell`, `openshell-workspace`) and Kubernetes NetworkPolicy manifests |
| `sdk/`, `tests/`, `e2e/` | Client SDKs, policy conformance suite (`tests/policy-conformance`), testkit, and end-to-end tests |

### Workspace Crates (`crates/`)

| Domain | Crates |
|---|---|
| **Policy Schema, Validation & Prover** | `openshell-policy-schema` (canonical YAML/JSON serde, bounded parser, pure schema checks), `openshell-policy` (YAML↔Proto conversion, validation, merge, provider composition, middleware validation), `openshell-policy-runtime-interface`, `openshell-policy-cedar`, `openshell-policy-cedar-adapter`, `openshell-policy-cedar-analysis`, `openshell-policy-cedar-runtime`, `openshell-policy-cedar-schema`, `openshell-prover`, `openshell-prover-cli` |
| **Core & Credentials** | `openshell-core` (proto bindings, runtime `SandboxPolicy`, shared L7 semantics `policy_l7`, deterministic hashing `policy_identity`, secret placeholders & body guards `secrets`/`secrets_body`, `provider_credentials`, `middleware` limits), `openshell-providers`, `openshell-credential-issuer`, `openshell-crypto`, `openshell-spiffe`, `openshell-spire`, `openshell-binary-identity` |
| **Sandbox Runtime** | `openshell-sandbox` (Linux Landlock enforcement, seccomp-notify, workload launcher, boundary server, binary TOFU pinning), `openshell-sandbox-backend`, `openshell-bootstrap`, `openshell-isolation-interface`, `openshell-vfio` |
| **Supervisor & Network Proxy** | `openshell-supervisor`, `openshell-supervisor-control`, `openshell-supervisor-network` (OPA/Cedar policy engine, L4/L7 proxy for REST/WebSocket/GraphQL/MCP/JSON-RPC/SQL/TCP, AWS SigV4 signer, token grant injection, policy DNS), `openshell-supervisor-process`, `openshell-supervisor-middleware`, `openshell-supervisor-middleware-builtins` |
| **Gateway, Server & Drivers** | `openshell-gateway`, `openshell-gateway-interceptors`, `openshell-server`, `openshell-service-router-envoy`, `openshell-extension-core`, `openshell-driver-sdk`, `openshell-driver-launch`, `openshell-driver-kubernetes`, `openshell-driver-kubernetes-secrets`, `openshell-driver-db-credstore`, `openshell-driver-vault` |
| **Observability (OCSF & OTel)** | `openshell-ocsf` (OCSF v1.8.0 event structs, builders, enums, JSONL & shorthand formatters), `openshell-ocsf-validate` (OCSF v1.8.0 JSON Schema validation), `openshell-otel`, `openshell-otel-test-support` |
| **CLI, TUI & SDK** | `openshell-cli`, `openshell-tui`, `openshell-sdk` |

### Protobuf Schemas

- **Top-level (`proto/`)**: `sandbox.proto` (`SandboxPolicy`, `NetworkEndpoint`, `L7Rule`, `L7DenyRule`, `McpOptions`, `NetworkMiddlewareConfig`, `SandboxConfigSnapshot`), `datamodel.proto` (`ObjectMeta`, `Workspace`, `Provider`, `CredentialHandle`), `openshell.proto`, `sandbox_protocol.proto`, `supervisor_host.proto`, `supervisor_middleware.proto`, `compute_driver.proto`, `credential_driver.proto`, `driver_launch.proto`, `extension.proto`, `gateway_interceptor.proto`, `isolation_backend.proto`, `options.proto`, `pagination.proto`, `test.proto`.
- **Server-internal (`crates/openshell-server/proto/`)**: `provider_refresh.proto`, `sandbox_image.proto`, `storage.proto`, `workspace_secret.proto`.
- **OCSF Schemas**: `crates/openshell-ocsf-validate/schemas/v1.8.0/*.json` (30 class+profile schema bundles) and `crates/openshell-ocsf/schemas/ocsf/v1.8.0/objects/*.json`.

---

## 2. Exact YAML Policy Schema

The canonical authored policy representation lives in `crates/openshell-policy-schema/src/lib.rs` (`PolicyDocument`), adapted to Protobuf and validated by `crates/openshell-policy/src/lib.rs` and `crates/openshell-core/src/policy_l7.rs`.

### 2.1 Parser Limits & Strictness (`ParseLimits`)

YAML parsing uses `serde_yml::ParserConfig` with strict fail-closed budgets (`crates/openshell-policy-schema/src/lib.rs:554-662`):

| Constraint | Value | Source |
|---|---|---|
| `max_bytes` | `4 * 1024 * 1024` (4 MiB) | `ParseLimits::default()` |
| `max_depth` | `64` | `ParseLimits::default()` |
| `max_events` | `300_000` | `ParseLimits::default()` |
| `max_nodes` | `100_000` | `ParseLimits::default()` |
| `max_scalar_bytes` | `4 * 1024 * 1024` (4 MiB) | `ParseLimits::default()` |
| `max_alias_expansions` | `100` | `ParseLimits::default()` |
| `max_mapping_keys` | `10_000` | `ParseLimits::default()` |
| `max_sequence_elements` | `10_000` | `ParseLimits::default()` |
| `max_documents` | `1` | `ParseLimits::default()` |
| `max_merge_keys` | `0` (`MergeKeyPolicy::Error`) | `ParseLimits::default()` |
| `alias_anchor_ratio` | `Some(5.0)` | `ParseLimits::default()` |
| Duplicate YAML keys | Rejected (`DuplicateKeyPolicy::Error`) | `parser_config()` |
| Unknown fields | Rejected at every closed schema level (`#[serde(deny_unknown_fields)]` + `inspect_document`) | `find_unknown_field()` |
| Explicit `null` / `~` / empty scalar on declared objects | Rejected (`deserialize_non_null_optional_field` + `yaml::reject_null_objects`) | `parse_policy_with_limits()` |
| Max protobuf-encoded authored policy size | `262_144` bytes (256 KiB) | `MAX_AUTHORED_POLICY_SIZE` in `openshell-policy/src/lib.rs:2727` |

### 2.2 Top-Level Fields (`PolicyDocument`)

```yaml
version: 1
filesystem_policy: { ... }
landlock: { ... }
process: { ... }
network_policies: { ... }
network_middlewares: { ... }
```

| Field | Rust Type (`openshell-policy-schema`) | Required | Effective Scope | Notes |
|---|---|---|---|---|
| `version` | `u32` | **Yes** | — | Must equal `1` (`validate_policy`). |
| `filesystem_policy` | `Option<FilesystemPolicy>` | No | Startup (immutable on hot reload) | Omitted ⇒ `include_workdir: true`, empty `read_only`/`read_write`. Present ⇒ `include_workdir` defaults to `false`. |
| `landlock` | `Option<LandlockPolicy>` | No | Startup | Defaults to `compatibility: best_effort`. |
| `process` | `Option<ProcessPolicy>` | No | Startup | Omitted ⇒ compute driver selects workload UID/GID. |
| `network_policies` | `BTreeMap<String, NetworkPolicyRule>` | No (default `{}`) | Live (hot-reloaded) | Deny-by-default egress; empty map blocks all outbound traffic. |
| `network_middlewares` | `BTreeMap<String, NetworkMiddleware>` | No (default `{}`) | Live (hot-reloaded) | Max 10 entries; applied in ascending unique `order`. |
| `endpoint_settings` | `Vec<NetworkEndpoint>` | No | Cedar API only | **Rejected in authored YAML policy files** (`reject_endpoint_settings_in_policy_file`); valid only alongside `cedar_policy` via the API. |

> **Cedar Note**: In Protobuf (`SandboxPolicy`), `cedar_policy` (`CedarPolicy { source }`) is mutually exclusive with `network_policies` and `filesystem` paths. A `.cedar` file is dispatched by `parse_sandbox_policy_file_auto`. Global policies must be YAML.

---

### 2.3 `filesystem_policy` (`FilesystemPolicy`)

```rust
pub struct FilesystemPolicy {
    #[serde(default)]
    pub include_workdir: bool,
    #[serde(default)]
    pub read_only: Vec<String>,
    #[serde(default)]
    pub read_write: Vec<String>,
}
```

| Field | Type | Default | Description |
|---|---|---|---|
| `include_workdir` | `bool` | `true` if `filesystem_policy` is omitted; `false` if `filesystem_policy` is present | Adds the sandbox working directory to `read_write`. |
| `read_only` | `Vec<String>` | `[]` | Paths accessible read-only. |
| `read_write` | `Vec<String>` | `[]` | Paths accessible read-write. |

#### Exact Path Validation Rules (`openshell-policy/src/lib.rs:1324-1327, 1707-1754`)

| Rule | Exact Check / Constant | Violation Variant |
|---|---|---|
| Combined path count | `read_only.len() + read_write.len() <= 256` (`MAX_FILESYSTEM_PATHS`) | `PolicyViolation::TooManyPaths` |
| Single path length | `path_str.len() <= 4096` bytes (`MAX_PATH_LENGTH`) | `PolicyViolation::FieldTooLong` |
| Absolute path | `Path::new(path_str).has_root()` (must start with `/`) | `PolicyViolation::RelativePath` |
| No parent traversal | Must not contain `Component::ParentDir` (`..`) | `PolicyViolation::PathTraversal` |
| No root in `read_write` | For every `read_write` entry, `!path_str.trim_end_matches('/').is_empty()` (rejects `/`, `//`, etc.) | `PolicyViolation::OverlyBroadPath` |
| Normalization | Lexical normalization via `normalize_path()` (collapses `//` and `.`, strips trailing `/`; does not touch filesystem or resolve symlinks) | — |

#### Symlink Rules (`openshell-sandbox/src/sandbox/linux/landlock.rs:765-793`)

- Policy paths may follow **system symlinks** only when the workload identity cannot modify any containing directory (`workload_can_modify_directory()` checks both `stat.st_uid == geteuid()` and `accessat(dir, ".", WRITE_OK, EACCESS)` returning `EACCES` or `EROFS`).
- A symlink beneath a directory owned by or writable by the workload raises `PolicyPathError::UnsafeSymlink` and **causes sandbox launch to fail even in `best_effort` mode**.
- For links inside a writable workspace, list the target directory directly instead.

#### Restrictive Default Policy vs. Baseline Runtime Paths

1. **Restrictive Default Policy** (`restrictive_default_policy()` in `openshell-policy/src/lib.rs:1275-1302`, used when no global, saved, or container image policy at `/etc/openshell/policy.yaml` [or legacy `/etc/navigator/policy.yaml`] exists):
   - `include_workdir: true`
   - `read_only`: `["/bin", "/usr", "/lib", "/proc", "/dev/urandom", "/etc", "/var/log", "/sys/fs/cgroup"]`
   - `read_write`: `["/tmp", "/dev/null"]`
   - `landlock.compatibility: "best_effort"`
   - `process: None`, `network_policies: {}` (all outbound egress denied)
2. **Baseline Network Filesystem Paths** (added at startup whenever the effective policy has ≥ 1 network rule, including provider-contributed rules; existing path entries keep their authored access mode):
   - `read_only`: `["/usr", "/lib", "/etc", "/app", "/var/log", "/proc", "/dev/urandom"]` (note: `/sys/fs/cgroup` is *not* in the baseline — only in the restrictive default)
   - `read_write`: `["/tmp", "/dev/null"]`
3. **Runtime-Only Unpersisted Grants**:
   - Supervisor TLS CA bundle: `/run/openshell-supervisor-ca` (read-only)
   - GPU sandboxes (Docker/VM, when device nodes exist): read-only `["/run/nvidia-persistenced", "/usr/lib/wsl"]`; read-write `["/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools", "/dev/nvidia-modeset", "/dev/dxg", "/dev/nvidia<N>"]`.
   - Protected root: `/.openshell` is unconditionally excluded by the mandatory Landlock baseline; user filesystem policy can never expose it.

---

### 2.4 `landlock` (`LandlockPolicy`)

```rust
#[serde(rename_all = "snake_case")]
pub enum LandlockCompatibility {
    #[default]
    BestEffort,       // "best_effort"
    HardRequirement,  // "hard_requirement"
}

pub struct LandlockPolicy {
    #[serde(default)]
    pub compatibility: LandlockCompatibility,
}
```

- **Accepted values** (`LANDLOCK_COMPATIBILITY_VALUES` in `openshell-core/src/policy.rs:99`): `"best_effort"` (default; empty string also maps to `best_effort` in proto conversion) or `"hard_requirement"`.
- **Mandatory ABI Requirement** (`crates/openshell-sandbox/src/sandbox/linux/landlock.rs:78-93, 147-180`):
  - `REQUIRED_ABI = 3` (`ABI::V3`, Linux 6.2+, required for `AccessFs` pathname truncation).
  - The mandatory capability-free baseline (`prepare_capability_free_baseline`) ALWAYS uses `CompatLevel::HardRequirement` and enumerates `/` children with `O_PATH | O_NOFOLLOW`, skipping `.openshell` and any root-level symlink. Startup fails on kernels `< ABI v3` regardless of `landlock.compatibility`.
- **User Policy Behavior**:
  - Both modes skip individual paths that do not exist or cannot be opened by the workload UID, and both fail if `rules_applied == 0` after adding runtime paths and `include_workdir`.
  - When building or enforcing (`restrict_self()`) the user filesystem ruleset fails:
    - `best_effort`: workload continues without the user filesystem rules (mandatory `/.openshell` baseline remains active) and emits a High-severity OCSF `DetectionFinding` (`landlock-unavailable` or `landlock-enforce-failed`).
    - `hard_requirement`: sandbox launch aborts with an error.

---

### 2.5 `process` (`ProcessPolicy`)

```rust
pub struct ProcessPolicy {
    #[serde(default)]
    pub run_as_user: String,
    #[serde(default)]
    pub run_as_group: String,
}
```

- **Validation (`is_valid_sandbox_identity` in `openshell-policy/src/lib.rs:920-955`)**:
  - Omitted / empty string: valid; compute driver chooses the identity (Docker/Podman use image `USER` if non-root, or `1000:1000` if unset; rejects root `USER` unless policy sets a non-root `run_as_user`).
  - Explicit value: must be either the literal `"sandbox"` or a decimal `u32` in `[1, 4294967294]` (`MIN_SANDBOX_UID = 1`, `MAX_SANDBOX_UID = u32::MAX - 1`).
  - **Rejected**: `"0"` (root), `"4294967295"` (`u32::MAX`), and any other username (`"root"`, `"nobody"`, etc.).
  - `run_as_user` and `run_as_group` are validated independently.
  - Note: Kubernetes network proxy UID uses a separate infrastructure minimum `MIN_SANDBOX_PROXY_UID = 1000`.

---

### 2.6 `network_policies` (`BTreeMap<String, NetworkPolicyRule>`)

Map of named network policy rules. Keys starting with `_provider_` (`PROVIDER_RULE_NAME_PREFIX`) are reserved for gateway-composed provider profiles and **rejected in authored policies**.

```rust
pub struct NetworkPolicyRule {
    #[serde(default)]
    pub name: String,                   // Display name; defaults to map key
    #[serde(default)]
    pub endpoints: Vec<NetworkEndpoint>,
    #[serde(default)]
    pub binaries: Vec<NetworkBinary>,   // Empty list matches NO binary
}

pub struct NetworkBinary {
    pub path: String,                   // Exact real path or `/`-delimited glob
}
```

#### Binary Identity Binding (`NetworkBinary`)

- `binaries[].path` matches the real executable path (not symlinks; scripts match their interpreter e.g. `/usr/bin/python3.12`) of either the connection-owning process or an executable ancestor.
- OpenShell pins every authorization-capable path to its first runtime-observed SHA-256 digest (Trust On First Use); subsequent digest mismatch or missing integrity evidence fails closed (immediate deny).

#### Complete `NetworkEndpoint` Field Reference (`openshell-policy-schema/src/lib.rs:262-345`)

##### A. Destination Fields

| Field | Type | Default / Req | Semantics & Constraints |
|---|---|---|---|
| `host` | `String` | Conditional | Hostname, IP literal, or DNS wildcard. Case-insensitive. May be omitted **only** when `allowed_ips` is set on a non-TCP proxy endpoint. `protocol: tcp` requires a DNS hostname (IP literals and hostless endpoints are rejected). |
| `port` | `u16` | `0` (unset) | Single TCP port `1..=65535`. Must set `port` or `ports`. |
| `ports` | `Vec<u16>` | `[]` | Multiple TCP ports `1..=65535`. Takes precedence over `port` if non-empty. |
| `path` | `String` | `""` (all paths) | Path glob scoping L7 endpoints sharing the same `host` + `port`. Must start with `/` or be `**`. Most specific match wins. Invalid on `protocol: tcp`. |
| `allowed_ips` | `Vec<String>` | `[]` | Exact IPs or CIDR ranges (e.g. `10.0.5.0/24`) that resolved destination IPs must fall within. |

**Host Wildcard & SSRF Rules** (`openshell-policy/src/lib.rs:1888-1941, 2496-2550` & `schema.mdx`):
- Wildcard hosts must have **at least 3 DNS labels** (`*.com`, `api*.com`, `example.*`, `*`, `**` are rejected as `TldWildcard` / `InvalidHostWildcard`).
- `*` may appear within the first label (e.g. `*-api.example.com`) or as an entire non-first label (`api.*.example.com`), never partially inside a middle label.
- `**` is allowed **only** as the entire first label (`**.example.com`).
- **Always-Blocked SSRF Destinations**: loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16` including cloud metadata `169.254.169.254`, `fe80::/10`), and unspecified (`0.0.0.0`, `::`) are never authorized for outbound egress even if listed in `allowed_ips`.
- **Blocked Control-Plane Ports**: `2379`, `2380`, `6443`, `10250`, `10255` (etcd, Kubernetes API, kubelet) are blocked on exact hostnames, IP literals, and `allowed_ips` endpoints.
- **Private IPs**: Exact hostnames (unless `advisor_proposed`) can reach private IPs they resolve to; wildcard and hostless endpoints can reach private IPs only through `allowed_ips`. `host.openshell.internal` reaches gateway host services.

##### B. Inspection & Enforcement Fields

| Field | Type | Default | Accepted Values & Semantics |
|---|---|---|---|
| `protocol` | `String` | `""` (L4 proxy) | `""` (L4 forward/CONNECT proxy), `"tcp"` (transparent native TCP via policy DNS), `"rest"`, `"websocket"`, `"graphql"`, `"sql"` (**audit-only**; `enforcement: enforce` rejected), `"json-rpc"`, `"mcp"`. Non-WebSocket HTTP L7 protocols reject HTTP `Upgrade` with `403`. |
| `tls` | `String` | `""` (auto-detect & terminate) | `""` or `"skip"`. `"skip"` disables TLS termination and relays raw bytes without L7 inspection. Deprecated proto values `"terminate"` and `"passthrough"` are rejected by validation (`unknown_tls_value`). |
| `enforcement` | `String` | `""` (`audit`) | `"audit"` (log violations, allow request) or `"enforce"` (block violations). |
| `access` | `String` | `""` (none) | Preset: `"read-only"`, `"read-write"`, or `"full"`. Mutually exclusive with `rules`. Unsupported on `mcp`, `json-rpc`, and `tcp`. |
| `rules` | `Vec<L7Rule>` | `[]` | Allow rules (`- allow: { ... }`). Mutually exclusive with `access`. |
| `deny_rules` | `Vec<L7DenyRule>` | `[]` | Deny rules (matcher fields listed directly without `allow:` wrapper). Evaluated after allow rules and take precedence under `enforcement: enforce`. Requires an L7 `protocol`. |
| `allow_encoded_slash` | `bool` | `false` | Preserve `%2F` in REST/L7 path canonicalization (needed for GitLab / scoped npm packages). |
| `forward_request_id` | `bool` | `false` | Forward `X-OpenShell-Request-ID` (same UUID as OCSF `metadata.correlation_uid`) upstream. Requires HTTP L7 protocol. |
| `forward_trace_context` | `bool` | `false` | Replace `traceparent`/`tracestate` with supervisor request span W3C trace context. Requires HTTP L7 protocol. |

##### C. Credential & Signing Fields

| Field | Type | Default | Semantics & Constraints |
|---|---|---|---|
| `credential_binding` | `Option<{ provider: String }>` | `None` | Binds static credentials of an attached **endpointless** provider instance by exact provider name. Sandbox-policy only (rejected in global policies, rejected if provider profile already defines endpoints). Requires non-empty `host` and valid `port`/`ports`. |
| `request_body_credential_rewrite` | `bool` | `false` | Rewrites ordinary static credential placeholders in UTF-8 JSON, form, and text REST bodies up to `256 KiB` (`MAX_REWRITE_BODY_BYTES = 262_144`). **Mutually exclusive with `credential_signing`.** |
| `websocket_credential_rewrite` | `bool` | `false` | Rewrites ordinary static credential placeholders in client-to-server WebSocket text messages after `101` upgrade. Requires `protocol: websocket` (rejected on `rest` and `tcp`). |
| `allow_uninspected_credentials` | `bool` | `false` | Escape hatch allowing a provider-credentialed endpoint to omit L7 inspection, use `protocol: tcp`, or use `tls: skip`. |
| `allow_plaintext_credentials` | `bool` | `false` | Escape hatch allowing provider credentials over plaintext HTTP upstream. Valid only when `protocol` is `""` or HTTP L7 and `tls != "skip"`. |
| `credential_signing` | `String` | `""` | AWS SigV4 proxy re-signing: `"sigv4"`, `"sigv4:body"`, or `"sigv4:no_body"`. |
| `signing_service` | `String` | `""` | AWS service name (e.g. `bedrock`, `s3`, `sts`). **Required** whenever `credential_signing` is set. |
| `signing_region` | `String` | `""` (inferred from hostname) | Optional AWS region override (e.g. `us-east-1`). |

##### D. Protocol-Specific Options

| Field | Type | Default | Protocol | Semantics |
|---|---|---|---|---|
| `persisted_queries` | `String` | `""` (`"deny"`) | `graphql`, `websocket` | `"deny"` or `"allow_registered"`. |
| `graphql_persisted_queries` | `BTreeMap<String, GraphqlOperation>` | `{}` | `graphql`, `websocket` | Trusted persisted-query registry keyed by SHA-256 hash or saved-query ID. Value: `{ operation_type: "query"\|"mutation"\|"subscription", operation_name: String, fields: Vec<String> }`. Names must be exact GraphQL identifiers (not patterns); `operation_type: "*"` rejected here. |
| `graphql_max_body_bytes` | `u32` | `0` (`65536`) | `graphql` | Max GraphQL request body bytes buffered for inspection (`DEFAULT_MAX_BODY_BYTES = 64 * 1024`). |
| `json_rpc` | `Option<JsonRpcConfig>` | `None` | `json-rpc` | `{ max_body_bytes: u32 }` (default `65536`). |
| `mcp` | `Option<McpConfig>` | `None` | `mcp` (rejected on non-MCP endpoints) | `{ versions: Option<Vec<String>>, max_body_bytes: u32, strict_tool_names: Option<bool>, allow_all_known_mcp_methods: Option<bool> }`. |

**MCP Defaults & Constraints (`openshell-policy-schema/src/lib.rs:23-174`)**:
- `mcp.versions`: defaults to `["2025-11-25"]` (`DEFAULT_MCP_PROTOCOL_VERSION`). Explicit empty list `[]`, duplicates, or unknown revisions are rejected. Supported vocabulary (`McpProtocolVersion::ALL`):
  - `"2025-03-26"` (only revision allowing JSON-RPC batches, capped at `MAX_MCP_LEGACY_BATCH_MESSAGES = 64`)
  - `"2025-06-18"`
  - `"2025-11-25"` (default; includes experimental `tasks/*`)
  - `"2026-07-28"` (sessionless HTTP POST-only; requires `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method`, `Mcp-Name`, `params._meta`)
- `mcp.max_body_bytes`: default `65536` (stored in proto `json_rpc_max_body_bytes`).
- `mcp.strict_tool_names`: default `true` (enforces `^[A-Za-z0-9_.-]{1,128}$` on `tools/call` `params.name`; required for wildcard `tool` matchers).
- `mcp.allow_all_known_mcp_methods`: default `false`. When `true`, allows all core client-to-server MCP methods for the request's selected revision (extension methods still require exact `allow.method`).

---

### 2.7 Access Presets & L7 Matchers

#### Access Presets (`AccessPreset::methods` in `openshell-policy-schema/src/lib.rs:1261-1296`)

| Preset | `rest` Methods | `websocket` Methods | `graphql` Operations | `mcp` / `json-rpc` |
|---|---|---|---|---|
| `read-only` | `GET`, `HEAD`, `OPTIONS` | `GET` (upgrade only) | `query` | Rejected |
| `read-write` | `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH` | `GET`, `WEBSOCKET_TEXT` | `query`, `mutation` | Rejected |
| `full` | `*` (all methods & paths) | `*` (upgrade + all client text messages) | `*` (all operations) | Rejected |

#### L7 Rule Structs (`L7Rule`, `L7Allow`, `L7DenyRule`)

```rust
pub struct L7Rule {
    pub allow: L7Allow,
}

// L7Allow and L7DenyRule share the exact same 9 matcher fields:
pub struct L7Allow /* and L7DenyRule */ {
    pub method: String,                              // REST, WebSocket, MCP, JSON-RPC
    pub path: String,                                // REST, WebSocket
    pub command: String,                             // SQL (e.g. SELECT, *)
    pub query: BTreeMap<String, QueryMatcher>,       // REST, WebSocket (Glob(String) | Any({ any: Vec<String> }))
    pub operation_type: String,                      // GraphQL, WebSocket-GraphQL ("query"|"mutation"|"subscription"|"*")
    pub operation_name: String,                      // GraphQL, WebSocket-GraphQL
    pub fields: Vec<String>,                         // GraphQL, WebSocket-GraphQL (explicit `fields: []` rejected on op rules)
    pub tool: Option<QueryMatcher>,                  // MCP convenience alias for params.name
    pub params: BTreeMap<String, ParameterMatcher>,  // MCP nested map flattened to dot-keys in proto/Rego
}
```

#### Protocol-Specific Matcher Rules & Validation (`openshell-core/src/policy_l7.rs`)

| Protocol | Required Allow Fields | Deny Rule Constraints | Notes |
|---|---|---|---|
| `rest` | `method` (HTTP method or `*`), `path` (glob), optional `query` | Both `method` (single name or `*`) and `path` (starts with `/` or `**`, no leading/trailing whitespace) are **required**. | Allow `query`: every value of repeated param must match. Deny `query`: all configured params present, 1 matching value suffices. |
| `websocket` | `method` (`GET`, `WEBSOCKET_TEXT`, or `*`), `path`, optional `query`; OR GraphQL operation rules for GraphQL-over-WS | Transport deny rules require `method` + `path`. GraphQL deny rules require `operation_type`. **Cannot mix transport and GraphQL matchers in the same rule.** | Binary frames and server-to-client messages are not inspected. |
| `graphql` | `operation_type` (`query`, `mutation`, `subscription`, or `*`), optional `operation_name`, optional `fields` | Requires `operation_type`; **cannot include transport matchers** (`method`/`path`/`query`). Explicit `fields: []` rejected on operation rules. | Allow `fields`: every root field must match. Deny `fields`: any matching root field denies the whole batch. If any deny rule selects `fields` or `operation_name`, every `graphql_persisted_queries` entry must declare it. |
| `mcp` | `method` (required unless `mcp.allow_all_known_mcp_methods: true`; globs allowed only in `tools/*`, bare `*` forbidden), optional `tool` or `params.name` | Rules with `tool`/`params.name` require `method: tools/call` (unless `allow_all_known_mcp_methods: true`). | Cannot combine a blanket `tools/call` allow with tool-specific allows. Tool arguments are not matched. |
| `json-rpc` | `method` (exact name or `*`; other globs rejected) | Same as allow; `params` matchers rejected. | No `access` presets; explicit `rules` required. |
| `sql` | `command` (`SELECT`, etc., or `*`) | `enforcement: enforce` is rejected (audit-only). | Requires `rules` or `access`. |
| `tcp` | None | Rejects `access`, `rules`, `deny_rules`, `path`, `enforcement`, `allow_encoded_slash`, credential rewrite flags, GraphQL/JSON-RPC/MCP options. | Requires DNS hostname + port(s). Agent-authored policy proposals cannot request `protocol: tcp` or `tls: skip`. |

#### Endpoint Ambiguity & Overlap Rules

- Equally specific endpoints matching the same host and port (including via wildcards) must agree on `tls`, `allowed_ips`, `protocol`, `enforcement`, and credential settings.
- Named-host endpoints take precedence over hostless (`allowed_ips`-only) endpoints; more specific `path` patterns take precedence over broader ones, provided the narrower endpoint does not weaken the broader endpoint's TLS, inspection, enforcement, parser, or credential settings.

#### Glob Matcher Semantics (`docs/how-it-works/policies/schema.mdx:726-755`)

| Matcher Surface | Separator | Case-Sensitive | Special Notes |
|---|---|---|---|
| Endpoint `host` & middleware hosts | `.` | No | Only `*` and `**` (with 3+ label wildcard rules). |
| Binary `path` | `/` | Yes | `*` single segment; whole-segment `**` requires ≥ 1 segment. |
| REST & WebSocket rule `path` | `/` | Yes | `*` single segment; `/repos/**` does **not** match `/repos`. `?` and `[0-9]` supported. |
| Query values & MCP tool names | `.` | Yes | `*` does not cross `.`; use `**` to match dotted values. |
| Endpoint selector `path` | — | Yes | `""`, `**`, `/**` match all paths; `/v1/**` matches `/v1` and descendants; `*` matches `/`. |

---

### 2.8 `network_middlewares` (`BTreeMap<String, NetworkMiddleware>`)

Constants from `crates/openshell-core/src/middleware.rs`:
- `MAX_MIDDLEWARE_CONFIGS = 10` (max 10 configs per policy and max 10 stages per request)
- `MAX_MIDDLEWARE_SELECTOR_PATTERNS = 32` (`include.len() + exclude.len() <= 32`)
- Timeout bounds for registered gRPC middleware services: default `500ms`, min `10ms`, max `30s` (`MAX_MIDDLEWARE_CHAIN_TIMEOUT = 30s`).

```rust
pub struct NetworkMiddleware {
    pub name: String,                                  // Optional; defaults to map key
    pub middleware: String,                            // Required; e.g. "openshell/regex" or registered service
    pub order: i32,                                    // Default 0; must be unique across policy; ascending
    pub config: BTreeMap<String, serde_json::Value>,   // Open user-data map (null values allowed inside)
    pub on_error: String,                              // "fail_closed" (default) or "fail_open"
    pub endpoints: Option<MiddlewareEndpointSelector>, // { include: Vec<String>, exclude: Vec<String> }
}
```
- `fail_closed` middleware cannot select an endpoint with `tls: skip` (`MiddlewareTlsSkipConflict`).

---

### 2.9 Credentials, Placeholders, Provider Profiles & AWS SigV4

#### Exact Placeholder Formats (`crates/openshell-core/src/secrets.rs:13-36, 1204-1323`)

OpenShell never exposes raw secrets in the sandbox environment; it injects opaque placeholders that the supervisor proxy resolves in-flight only for authorized endpoints and placements:

| Form | Exact Format | Purpose |
|---|---|---|
| Canonical (unversioned) | `openshell:resolve:env:<KEY>` | Standard placeholder prefix (`PLACEHOLDER_PREFIX = "openshell:resolve:env:"`) |
| Revision-scoped | `openshell:resolve:env:v<REV>_<KEY>` | Generated when `revision > 0`; binds placeholder to provider environment revision so stale processes cannot resolve replacement credentials |
| Stable handle | `openshell:resolve:env:s<HANDLE>_<KEY>` | Generated for gateway-managed refresh credentials or `stable_placeholder: true` so long-running processes survive token rotation without restart |
| Provider-shaped alias | `<prefix>OPENSHELL-RESOLVE-ENV-<KEY\|v<REV>_KEY\|s<HANDLE>_KEY>` | E.g. `sk-OPENSHELL-RESOLVE-ENV-OPENAI_API_KEY` (`PROVIDER_ALIAS_MARKER = "OPENSHELL-RESOLVE-ENV-"`); allows client SDKs that validate key prefixes |

- **Reserved env key prefix**: Credential env var names cannot start with `v<digits>_` (reserved for revision-scoped placeholders).
- **Header-injection guard (CWE-113)**: Resolved secret values containing `\r`, `\n`, or `\0` are rejected (`validate_resolved_secret`).
- **Streaming Body Placeholder Guard** (`secrets_body.rs`): When `request_body_credential_rewrite: false`, `BodyPlaceholderGuard` scans streamed bodies (retaining `CREDENTIAL_MARKER_SCAN_TAIL_BYTES = 66` bytes = `3 * 22` for percent-encoded markers, `MAX_BODY_TOKEN_BYTES = 4096`) to ensure valid issued tokens are forwarded literally (never resolved) while rejecting invalid/stale/unavailable reserved tokens (`known_unavailable`, `classification_unavailable`, `invalid_token`, `token_too_long`, `trailer`).
- **Redacted Log Marker**: Resolved credential slots in logged/OPA-evaluated request targets are replaced with `[CREDENTIAL]`.

#### Provider Profile YAML Schema (`docs/how-it-works/providers/profiles.mdx` & `providers/*.yaml`)

```yaml
id: custom-api                    # Required; lowercase kebab-case [a-z0-9-]
resource_version: 1               # Present on export; required for optimistic concurrency on update
annotations:                      # Optional non-secret metadata
  example.com/source: platform
display_name: Custom API
description: Custom API access
category: data                    # other (default) | inference | agent | source_control | messaging | data | knowledge
inference_capable: false          # Informational metadata only
credentials:
  - name: api_token
    description: API access token
    env_vars: [CUSTOM_API_TOKEN]
    required: true
    stable_placeholder: false
    auth_style: bearer            # basic | bearer | header | query | path | path_subtree
    header_name: authorization    # For bearer/header (case-insensitive); default placement without metadata is Authorization
    # query_param: api_key        # For auth_style: query
    # path_template: /bot{credential} # Exactly one {credential} slot; for path or path_subtree
    refresh:
      strategy: oauth2_client_credentials # static | external | oauth2_refresh_token | oauth2_client_credentials | oauth2_jwt_bearer | google_service_account_jwt | aws_sts_assume_role | github_app_installation
      token_url: https://login.example.com/oauth2/token
      scopes: [api.read]
      refresh_before: "300s"      # Protobuf duration string
      max_lifetime: "3600s"
      material:
        - name: client_id
          required: true
          secret: false
        - name: client_secret
          required: true
          secret: true
    token_grant:                  # Optional SPIFFE JWT-SVID dynamic OAuth2 grant
      grant_type: token_exchange  # client_credentials | token_exchange
      token_endpoint: https://login.example.com/token
      audience: api://custom-api
      jwt_svid_audience: https://login.example.com
      client_assertion_type: urn:ietf:params:oauth:client-assertion-type:jwt-spiffe
      scopes: [api.read]
      cache_ttl: "300s"
      audience_overrides:
        - host: api.example.com
          port: 443
          path: /v1/projects/**
          audience: api://custom-projects
          scopes: [projects.read]
discovery:
  credentials: [api_token]        # Used by `openshell provider create --from-existing`
endpoints: [ ... ]                # Same NetworkEndpoint schema as sandbox network_policies
binaries:                         # Scalar paths (transitional `{ path: ... }` also accepted)
  - /usr/bin/curl
```

#### Static Credential Endpoint Binding

- **Endpoint-bearing profile**: Every static credential env key is bound to the profile's declared `endpoints` (`host`, `port`, `path`).
- **Endpointless profile** (e.g. `aws`, `google-cloud`): Static credentials are withheld unless a sandbox policy endpoint explicitly binds the attached provider instance via `credential_binding: { provider: <provider-instance-name> }`.
- **Enforcement**:
  - HTTP mismatch returns `403 Forbidden`: `{"error":"credential_endpoint_mismatch","message":"Credential is not authorized for this request endpoint"}`.
  - WebSocket text-message mismatch after `101` closes the socket with RFC 6455 policy violation code `1008`.
  - `auth_style` placement is enforced automatically; without placement metadata, static credentials resolve only in the `Authorization` header (Bearer, token, or Basic base64 `user:<placeholder>`) or explicit body/WebSocket rewrite policies.

#### AWS SigV4 Proxy Signing (`crates/openshell-supervisor-network/src/sigv4.rs` & `docs/how-it-works/providers/aws.mdx`)

| `credential_signing` Value | Behavior |
|---|---|
| `sigv4` | Auto-detect from client `x-amz-content-sha256`: hex hash ⇒ buffer & sign body; `UNSIGNED-PAYLOAD` or `STREAMING-UNSIGNED-PAYLOAD-TRAILER` ⇒ sign headers only; absent ⇒ sign body if `Content-Length` is present, else `UNSIGNED-PAYLOAD`. |
| `sigv4:body` | Always buffer and SHA-256 hash body. Max body size: **`10 MiB`** (`MAX_SIGV4_BODY_BYTES = 10 * 1024 * 1024`). |
| `sigv4:no_body` | Sign headers only with `UNSIGNED-PAYLOAD`; stream body without buffering. |

- **Required credentials**: Attached provider declaring `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (optional `AWS_SESSION_TOKEN`), either via an endpoint-bearing profile covering the destination or via `credential_binding.provider` for an endpointless profile.
- **Stripped headers before re-signing**: `authorization`, `x-amz-date`, `x-amz-security-token`, `x-amz-content-sha256`, `expect`.
- **Forwarded unsigned headers**: `connection`, `accept-encoding`, `transfer-encoding`, `user-agent`, `amz-sdk-invocation-id`, `amz-sdk-request`.
- **Path encoding**: `s3`, `s3-object-lambda`, and `s3-outposts` use `PercentEncodingMode::Single` and `UriPathNormalizationMode::Disabled`; all other services double-encode and normalize paths.
- **Region extraction (`extract_aws_region`)**: Global S3 (`s3.amazonaws.com` / `*.s3.amazonaws.com`) ⇒ `us-east-1`; supports standard, dualstack, FIPS, virtual-hosted, GovCloud, and China (`*.amazonaws.com.cn`) hostnames; overridden by `signing_region`.
- **Chunk-signed streaming** (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) is unsupported — use `sigv4:no_body`.

---

## 3. Exact OCSF Audit Event Specification (`openshell-ocsf`)

OpenShell emits native **OCSF v1.8.0** JSON records (`crates/openshell-ocsf/src/`), validated against bundled JSON schemas in `crates/openshell-ocsf-validate/schemas/v1.8.0/`.

### 3.1 Event Classes (`EventClass` in `crates/openshell-ocsf/src/events/class.rs`)

| `class_uid` | `class_name` | `category_uid` | `category_name` | Shorthand Prefix | Coverage |
|---|---|---|---|---|---|
| `0` | `Base Event` | `0` | `Uncategorized` | `EVENT` | Endpointless relay, proxy, and mediation failures |
| `1007` | `Process Activity` | `1` | `System Activity` | `PROC:` | Process launch, exit (`exit_code`), timeout, denied signal/sched calls |
| `2004` | `Detection Finding` | `2` | `Findings` | `FINDING:` | Security findings (credential mismatch/uninspectable, Landlock degradation, nonce replay, proxy bypass, authority mismatch) |
| `3002` | `Authentication` | `3` | `Identity & Access Management` | `AUTH:` | Gateway auth failures and first-seen credential logons |
| `4001` | `Network Activity` | `4` | `Network Activity` | `NET:` | TCP CONNECT tunnels, transparent TCP, WebSocket credential denials, bypass detection, DNS failures |
| `4002` | `HTTP Activity` | `4` | `Network Activity` | `HTTP:` | HTTP FORWARD requests, L7 policy allow/audit/deny decisions, middleware invocations |
| `4007` | `SSH Activity` | `4` | `Network Activity` | `SSH:` | SSH handshakes, authentication, channel ops |
| `5019` | `Device Config State Change` | `5` | `Discovery` | `CONFIG:` | Policy load/reload/validation failure, Landlock ruleset applying/built, TLS setup, provider/settings updates |
| `6002` | `Application Lifecycle` | `6` | `Application Activity` | `LIFECYCLE:` | Supervisor startup, SSH server ready |
| `6003` | `API Activity` | `6` | `Application Activity` | `API:` | Inference calls, gateway authorization denials, gateway mutations, MCP tool calls |

### 3.2 Shared `BaseEventData` & Enum Values

Every OCSF event flattens `BaseEventData` (`crates/openshell-ocsf/src/events/base_event.rs`):
- `class_uid`, `class_name`, `category_uid`, `category_name`, `activity_id`, `activity_name`, `type_uid` (`class_uid * 100 + activity_id`), `type_name` (`"<class_name>: <activity_name>"`), `time` (Unix epoch ms).
- Typed enum pairs (serialized as `<field>_id` + `<field>` label):
  - **`SeverityId`**: `0` Unknown, `1` Informational (`[INFO]`), `2` Low (`[LOW]`), `3` Medium (`[MED]`), `4` High (`[HIGH]`), `5` Critical (`[CRIT]`), `6` Fatal (`[FATAL]`), `99` Other.
  - **`StatusId`**: `0` Unknown, `1` Success, `2` Failure, `99` Other.
  - **`ActionId`**: `0` Unknown, `1` Allowed, `2` Denied, `3` Observed, `4` Modified, `99` Other.
  - **`DispositionId`**: `0` Unknown, `1` Allowed, `2` Blocked, `15` Detected, `17` Logged, `19` Alert, `25` Rejected, `26` Unauthorized, `27` Error, `99` Other (full OCSF enum `0..=27, 99`).
  - **`StateId`** (`5019`): `0` Unknown, `1` Disabled, `2` Enabled, `99` Other (supports custom `state` label e.g. `"applying"`, `"built"`, `"fail_closed"`, `"retained_last_valid"`).
  - **`ConfidenceId`** (`2004`): `0` Unknown, `1` Low, `2` Medium, `3` High, `99` Other.
  - **`ActivityId`**: `0` Unknown, `1` Open, `2` Close, `3` Reset, `4` Fail, `5` Refuse, `6` Traffic, `7` Listen, `8` Trace, `9` Patch, `99` Other.
- `message`, `status_detail`, `metadata` (`version: "1.8.0"`, `product: { name, vendor_name: "OpenShell", version }`, `profiles: [...]`, `uid` UUID, `correlation_uid` UUID), `device` (`hostname`, `type_id: 99`, `type: "Sandbox"`, `os: { name, type_id, type }`, `container: { uid, name, tags?, image? }`), `trace: { uid }` (32-char W3C trace ID on `4002` & `6003` when sampled), `unmapped` (JSON object).

> **OCSF 1.8.0 Sandbox Attribution**: Supervisor events place sandbox identity under `device.container.{uid, name}` (with `"container"` in `metadata.profiles`), NOT top-level `container`. Gateway events place sandbox attribution in `unmapped.sandbox_id` / `unmapped.sandbox_name`.

### 3.3 Network & HTTP Allow/Deny Events (`4001` & `4002`)

**`NetworkActivityEvent` (`4001`)** fields (`crates/openshell-ocsf/src/events/network_activity.rs`):
`src_endpoint`, `dst_endpoint`, `proxy_endpoint`, `actor` (`actor.process.{name, pid, created_time, cmd_line?, user, parent_process?}`), `firewall_rule` (`{ name, type, version? }`), `connection_info`, `action_id`/`action`, `disposition_id`/`disposition`, `is_src_dst_assignment_known`.

**`HttpActivityEvent` (`4002`)** fields (`crates/openshell-ocsf/src/events/http_activity.rs`):
`http_request`, `http_response`, `src_endpoint`, `dst_endpoint`, `proxy_endpoint`, `actor`, `firewall_rule`, `action_id`/`action`, `disposition_id`/`disposition`, `observation_point_id`.

**Policy Generation & Attribution**:
- `firewall_rule.name`: deciding policy name, or `"-"` when no rule matched or multiple policies decided.
- `firewall_rule.type`: engine/control source (e.g. `"opa"`, `"mechanistic"`, `"credential-binding"`).
- `firewall_rule.version`: stringified supervisor policy engine generation (e.g. `"3"`). Join against `DeviceConfigStateChangeEvent` (`5019`) events carrying `unmapped.active_generation` (numeric) and `unmapped.policy_hash` (or `candidate_policy_hash` on validation failure with `state: "fail_closed"` / `"retained_last_valid"`).
- `unmapped.matched_policies`: sorted array of all deciding policies on request decisions.
- `unmapped.http_event_kind`: `"decision"`, `"middleware_invocation"`, `"token_grant"`, `"finding"`, `"connection"`, `"lifecycle"`, `"configuration"`, `"authentication"`, or `"event"`; `unmapped.request_sequence` (1-based) orders events sharing `metadata.correlation_uid`.

**Common `status_detail` Denial Reasons**:
`no matching policy`, `resolves to always-blocked address`, `resolves to <ip> which is not in allowed_ips, connection rejected`, `DNS resolution failed for <host>:<port>`, `transparent_tcp_policy_denied`, `transparent_tcp_mapping_denied`, `port <n> is a blocked control-plane port, connection rejected`, `request-target contains an encoded '/' (%2F)`, `l7 deny`, `request_authority_mismatch`, `credential_endpoint_mismatch`, `credential_placement_mismatch`.

**Example — Denied Network Connection (`4001`, verbatim from `docs/observability/ocsf-events.mdx`)**:
```json
{
  "class_uid": 4001,
  "class_name": "Network Activity",
  "category_uid": 4,
  "category_name": "Network Activity",
  "activity_id": 1,
  "activity_name": "Open",
  "type_uid": 400101,
  "type_name": "Network Activity: Open",
  "time": 1791996125789,
  "severity_id": 3,
  "severity": "Medium",
  "status_id": 2,
  "status": "Failure",
  "message": "Transparent TCP denied before relay: network connections not allowed by policy",
  "status_detail": "transparent_tcp_policy_denied",
  "metadata": {
    "version": "1.8.0",
    "product": {
      "name": "OpenShell Sandbox Supervisor",
      "vendor_name": "OpenShell",
      "version": "0.1.4"
    },
    "profiles": ["security_control", "network_proxy", "container", "host"],
    "uid": "b885957d-124a-4af7-9eef-75cc410ff070"
  },
  "device": {
    "hostname": "docker-desktop",
    "type_id": 99,
    "type": "Sandbox",
    "os": { "name": "Linux", "type_id": 200, "type": "Linux" },
    "container": {
      "name": "docs-deny",
      "uid": "3949f6fc-2b84-45b2-a631-46debe41d84f"
    }
  },
  "dst_endpoint": { "domain": "github.com", "ip": "198.18.0.2", "port": 443 },
  "proxy_endpoint": { "ip": "127.0.0.1", "port": 3128 },
  "actor": {
    "process": {
      "name": "/usr/bin/curl",
      "pid": 2187,
      "cmd_line": "curl https://github.com",
      "user": {
        "uid": "1000",
        "type_id": 1,
        "type": "User",
        "groups": [{ "uid": "1000", "type": "Primary" }]
      }
    }
  },
  "firewall_rule": { "name": "-", "type": "opa", "version": "3" },
  "action_id": 2,
  "action": "Denied",
  "disposition_id": 2,
  "disposition": "Blocked",
  "is_src_dst_assignment_known": true
}
```

### 3.4 Credential Rewrite & Security Findings (`2004` + Companion `4001`/`4002`)

**`DetectionFindingEvent` (`2004`)** fields (`crates/openshell-ocsf/src/events/detection_finding.rs`):
`finding_info` (`{ uid, title, desc? }`), `evidences` (`Vec<{ data: { ... } }>`), `remediation` (`{ desc }`), `is_alert`, `confidence_id`/`confidence`, `action_id`/`action`, `disposition_id`/`disposition`.

Exact credential-related `DetectionFinding` UIDs emitted by `openshell-supervisor-network` (`l7/mod.rs`, `l7/rest.rs`, `l7/websocket.rs`, `l7/relay.rs`):

| `finding_info.uid` | `finding_info.title` | Severity / Action / Disposition | Evidence Keys (`evidences[].data`) | Companion Activity Event |
|---|---|---|---|---|
| `openshell.provider_credential.endpoint_mismatch` | `Provider credential used at an unauthorized endpoint` | `High` (`4`) / `Denied` (`2`) / `Blocked` (`2`), `is_alert: true` | `policy`, `host`, optional `protocol`, `disposition: "denied"` | `HttpActivity` (`4002`) or `NetworkActivity` (`4001` for WS) with `status_detail: "credential_endpoint_mismatch"`, `firewall_rule.type: "credential-binding"` |
| `openshell.provider_credential.placement_mismatch` | `Provider credential used at an unauthorized request location` | `High` (`4`) / `Denied` (`2`) / `Blocked` (`2`), `is_alert: true` | `policy`, `host`, optional `protocol`, `disposition: "denied"` | `HttpActivity` (`4002`) or `NetworkActivity` (`4001` for WS) with `status_detail: "credential_placement_mismatch"` |
| `openshell.credentials.traffic_uninspectable` | `Credential-bearing traffic cannot be inspected` | `High` (`4`) / `Denied` (`2`) | `policy`, `host`, `surface` (e.g. `"websocket-text"`, `"http-request-body"`), `disposition: "denied"` or `reason` | Emitted when reserved markers hit uninspectable/body-rewrite-disabled paths |
| `openshell.http.request_authority_mismatch` | `HTTP request authority does not match the authorized tunnel endpoint` | `High` (`4`) / `Denied` (`2`) / `Blocked` (`2`) | authority/tunnel mismatch metadata | `HttpActivity` (`4002`) with `status_detail: "request_authority_mismatch"` |

All credential audit records **omit secret values, placeholders, environment keys, and query strings**.

### 3.5 Landlock Config State & Degradation Findings (`5019` & `2004`)

Emitted from `crates/openshell-sandbox/src/sandbox/linux/landlock.rs` and `crates/openshell-sandbox/src/sandbox/linux/mod.rs`:

| Trigger | OCSF Class | Key Fields |
|---|---|---|
| Starting Landlock setup | `5019` (`DeviceConfigStateChangeEvent`) | `severity_id: 1` (`Informational`), `status_id: 1` (`Success`), `state_id: 2` (`Enabled`), custom `state: "applying"`, `message: "Applying Landlock filesystem sandbox [abi:V3 compat:... ro:N rw:M]"` |
| Ruleset constructed | `5019` (`DeviceConfigStateChangeEvent`) | `severity_id: 1` (`Informational`), `status_id: 1` (`Success`), `state_id: 2` (`Enabled`), custom `state: "built"`, `message: "Landlock ruleset built [rules_applied:N skipped:M]"` |
| Kernel lacks Landlock or ruleset build fails (`best_effort`) | `2004` (`DetectionFindingEvent`) | `activity_id: 1` (`Open`), `severity_id: 4` (`High`), `confidence_id: 3` (`High`), `is_alert: true`, `finding_info.uid: "landlock-unavailable"`, `finding_info.title: "Landlock Filesystem Sandbox Unavailable"` |
| `restrict_self()` fails in child (`best_effort`, relayed via CLOEXEC `LandlockReportPipe`) | `2004` (`DetectionFindingEvent`) | `activity_id: 1` (`Open`), `severity_id: 4` (`High`), `confidence_id: 3` (`High`), `is_alert: true`, `finding_info.uid: "landlock-enforce-failed"`, `finding_info.title: "Landlock restrict_self Failed"` |

### 3.6 Export Sinks & Correlation

- **Shorthand logs** (`openshell logs`): human-readable lines (`NET:OPEN [MED] DENIED ... [reason:...]`).
- **Supervisor JSONL**: enabled via `openshell settings set [--global|<sandbox>] --key ocsf_json_enabled --value true` ⇒ writes `OCSF-JSON {...}` lines to supervisor stderr (1,024-line bounded queue) and plain JSONL to `/var/log/openshell-ocsf.YYYY-MM-DD.jsonl` (supervisor-only filesystem, unreadable by `openshell sandbox exec`).
- **Gateway JSONL**: `[openshell.gateway.ocsf_log]` in `gateway.toml` (or `OPENSHELL_OCSF_JSON=1`).
- **OTLP Log Export**: `[openshell.gateway.otlp.ocsf] enabled = true`; body is full OCSF JSON string; attributes `ocsf.class_uid`, `ocsf.activity_id`, `ocsf.severity_id`, `ocsf.metadata.uid`, `ocsf.metadata.correlation_uid`, `openshell.sandbox.id`; bounded 10,000-record / 16 MiB queue; emits `openshell.ocsf.gap` WARN record on drop.

---

## 4. Verbatim Example Policy YAML Files (`NVIDIA/OpenShell`)

### Example 1: REST `read-only` Quickstart (`examples/sandbox-policy-quickstart/policy.yaml`)

```yaml
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Allow curl to read from the GitHub REST API.
# POST, PUT, PATCH, and DELETE are blocked by the "read-only" preset.
#
# This is a complete policy for starting a new sandbox:
#   openshell sandbox create --name demo --policy policy.yaml
# To add the same rule to a running sandbox, use `openshell policy update` as
# shown in README.md. `openshell policy set` replaces the entire policy and is
# rejected if the file drops a filesystem path the running sandbox already has.

version: 1

# Filesystem and Landlock settings that cover the restrictive default policy.
# Process identity is omitted so the active compute driver can select it.
filesystem_policy:
  include_workdir: true
  read_only: [/bin, /usr, /lib, /proc, /dev/urandom, /app, /etc, /var/log, /sys/fs/cgroup]
  read_write: [/sandbox, /tmp, /dev/null]
landlock:
  compatibility: best_effort

network_policies:
  github_api:
    name: github-api-readonly
    endpoints:
      - host: api.github.com
        port: 443
        protocol: rest
        enforcement: enforce
        access: read-only
    binaries:
      - { path: /usr/bin/curl }
```

### Example 2: Transparent Native TCP + `allowed_ips` (`examples/transparent-tcp-redis/policy.yaml`)

```yaml
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

version: 1

filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /proc, /dev/urandom, /app, /etc, /var/log]
  read_write: [/sandbox, /tmp, /dev/null]
landlock:
  compatibility: best_effort

network_policies:
  redis:
    name: redis-native-tcp
    endpoints:
      - host: redis.openshell.demo
        port: 6379
        protocol: tcp
        allowed_ips:
          - 10.0.0.0/8
          - 172.16.0.0/12
          - 192.168.0.0/16
    binaries:
      - { path: "/**" }
```

### Example 3: Supervisor Middleware + Explicit REST L7 Rules (`examples/supervisor-middleware-content-guard/policy.yaml`)

```yaml
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

version: 1

network_middlewares:
  prototype-content-guard:
    name: Prototype content guard
    middleware: content-guard-example
    order: 10
    config:
      mode: redact
      terms:
        - prototype-secret
        - internal-only
      replacement: "[FILTERED]"
    on_error: fail_closed
    endpoints:
      include:
        - httpbin.org
        - host.openshell.internal

network_policies:
  httpbin:
    name: httpbin
    endpoints:
      - host: httpbin.org
        port: 443
        protocol: rest
        rules:
          - allow:
              method: POST
              path: /anything
    binaries:
      - path: /usr/bin/curl
  httpbingo:
    name: httpbingo
    endpoints:
      - host: httpbingo.org
        port: 443
        protocol: rest
        rules:
          - allow:
              method: POST
              path: /anything
    binaries:
      - path: /usr/bin/curl
  guard-responses:
    name: Guard responses
    endpoints:
      - host: host.openshell.internal
        port: 18081
        protocol: rest
        rules:
          - allow:
              method: GET
              path: /clean
          - allow:
              method: GET
              path: /sensitive
    binaries:
      - path: /usr/bin/curl
```

### Example 4: Provider Profile with Multi-Surface REST + GraphQL + Git Smart HTTP (`providers/github.yaml`)

```yaml
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

id: github
display_name: GitHub
description: GitHub API and Git operations
category: source_control
credentials:
  - name: api_token
    description: GitHub token
    env_vars: [GITHUB_TOKEN, GH_TOKEN]
    required: true
    auth_style: bearer
    header_name: authorization
discovery:
  credentials: [api_token]
endpoints:
  - host: api.github.com
    port: 443
    protocol: rest
    access: read-only
    enforcement: enforce
  - host: api.github.com
    port: 443
    path: /graphql
    protocol: graphql
    access: read-only
    enforcement: enforce
  - host: github.com
    port: 443
    protocol: rest
    enforcement: enforce
    rules:
      - allow: { method: GET, path: "**" }
      - allow: { method: HEAD, path: "**" }
      - allow: { method: OPTIONS, path: "**" }
      - allow: { method: POST, path: "/**/git-upload-pack" }
binaries: [/usr/bin/gh, /usr/local/bin/gh, /usr/bin/git, /usr/local/bin/git]
```
