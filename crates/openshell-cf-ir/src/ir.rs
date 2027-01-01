// SPDX-License-Identifier: Apache-2.0

//! Canonical, validated, defaults-resolved `PolicyIR` v1 types shared between
//! the Rust `openshell-cf` compiler and `@openshell/cloudflare-runtime`.
//!
//! Every JSON field name, enum variant, and required/optional property matches
//! `spec/policy-ir.schema.json` verbatim.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Current canonical IR schema version.
pub const POLICY_IR_VERSION: u8 = 1;

/// Cloudflare Containers hard shared egress intercept entry limit.
pub const MAX_CLOUDFLARE_INTERCEPT_ENTRIES: usize = 128;

/// Translation compatibility mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TranslationMode {
    #[default]
    #[serde(rename = "strict")]
    Strict,
    #[serde(rename = "best-effort")]
    BestEffort,
}

/// Landlock compatibility mode recorded in startup-immutable IR metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandlockCompatibilityIr {
    #[default]
    BestEffort,
    HardRequirement,
}

/// Cloudflare Containers `durable_object` scheduling policy constant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SchedulingPolicy {
    #[default]
    #[serde(rename = "durable_object")]
    DurableObject,
}

/// Cloudflare Containers named `durable_object` instance tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudflareInstanceType {
    #[serde(rename = "lite")]
    Lite,
    #[serde(rename = "basic")]
    Basic,
    #[serde(rename = "standard-1")]
    Standard1,
    #[serde(rename = "standard-2")]
    Standard2,
    #[serde(rename = "standard-3")]
    Standard3,
    #[serde(rename = "standard-4")]
    Standard4,
}

/// Cloudflare Containers custom `durable_object` instance resources.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudflareCustomResources {
    pub vcpu: f64,
    pub memory_mib: u32,
    pub disk_mb: u32,
}

/// Either a named instance tier or custom resource specification.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ContainerInstanceIr {
    Tier(CloudflareInstanceType),
    Custom(CloudflareCustomResources),
}

/// Ephemeral CA trust mode inside the sandbox container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaTrustMode {
    #[serde(rename = "direct-wildcard")]
    DirectWildcard,
    #[serde(rename = "merged-os-bundle")]
    MergedOsBundle,
}

/// Cloudflare egress intercept registration kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum InterceptKind {
    #[serde(rename = "http")]
    Http,
    #[serde(rename = "all-http")]
    AllHttp,
    #[serde(rename = "https")]
    Https,
}

/// Enforceable HTTP/HTTPS protocol compiled into `PolicyIR`.
///
/// Notice that `tcp`, `websocket`, and `sql` are intentionally unrepresentable here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompiledProtocol {
    #[serde(rename = "http-l4")]
    HttpL4,
    #[serde(rename = "rest")]
    Rest,
    #[serde(rename = "graphql")]
    Graphql,
    #[serde(rename = "mcp")]
    Mcp,
    #[serde(rename = "json-rpc")]
    JsonRpc,
}

/// Policy enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnforcementMode {
    Audit,
    Enforce,
}

/// High-level L7 access preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessPresetIr {
    #[serde(rename = "read-only")]
    ReadOnly,
    #[serde(rename = "read-write")]
    ReadWrite,
    #[serde(rename = "full")]
    Full,
}

/// AWS `SigV4` proxy re-signing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialSigningMode {
    #[serde(rename = "sigv4")]
    SigV4,
    #[serde(rename = "sigv4:body")]
    SigV4Body,
    #[serde(rename = "sigv4:no_body")]
    SigV4NoBody,
}

/// GraphQL persisted query enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistedQueriesMode {
    Deny,
    AllowRegistered,
}

/// GraphQL operation type in a persisted query registry entry (wildcard disallowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GraphqlPersistedOpType {
    Query,
    Mutation,
    Subscription,
}

/// GraphQL operation type in an L7 allow/deny matcher (wildcard `*` allowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GraphqlOperationTypeIr {
    #[serde(rename = "query")]
    Query,
    #[serde(rename = "mutation")]
    Mutation,
    #[serde(rename = "subscription")]
    Subscription,
    #[serde(rename = "*")]
    Any,
}

/// Supported MCP protocol revision vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum McpProtocolVersionIr {
    #[serde(rename = "2025-03-26")]
    V2025_03_26,
    #[serde(rename = "2025-06-18")]
    V2025_06_18,
    #[serde(rename = "2025-11-25")]
    V2025_11_25,
    #[serde(rename = "2026-07-28")]
    V2026_07_28,
}

/// Network middleware error handling mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MiddlewareOnError {
    FailClosed,
    FailOpen,
}

/// Static credential injection placement style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialAuthStyle {
    Basic,
    Bearer,
    Header,
    Query,
    Path,
    PathSubtree,
    DefaultAuthorization,
}

/// Built-in Cloudflare Federated Credentials OIDC provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FederatedProviderKind {
    #[serde(rename = "aws")]
    Aws,
    #[serde(rename = "google-cloud")]
    GoogleCloud,
    #[serde(rename = "anthropic")]
    Anthropic,
    #[serde(rename = "openai")]
    OpenAi,
}

/// Compatibility classification tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompatibilityTier {
    Native,
    Degraded,
    Unsupported,
}

/// Intercept registration strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterceptStrategy {
    Exact,
    Wildcard,
}

/// String pattern or `{ any: [...] }` union matcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StringOrAnyIr {
    Exact(String),
    Any { any: Vec<String> },
}

/// Startup-immutable filesystem policy snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImmutableFilesystemIr {
    pub include_workdir: bool,
    pub read_only: Vec<String>,
    pub read_write: Vec<String>,
}

/// Startup-immutable Landlock policy snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImmutableLandlockIr {
    pub compatibility: LandlockCompatibilityIr,
}

/// Startup-immutable process identity snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImmutableProcessIr {
    pub run_as_user: String,
    pub run_as_group: String,
}

/// All startup-immutable policy sections (cannot change on hot-reload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImmutableStartupIr {
    pub filesystem: ImmutableFilesystemIr,
    pub landlock: ImmutableLandlockIr,
    pub process: ImmutableProcessIr,
}

/// Container runtime configuration plan for `this.ctx.container.start(...)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerPlanIr {
    pub scheduling_policy: SchedulingPolicy,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dockerfile: Option<String>,
    pub instance: ContainerInstanceIr,
    pub enable_internet: bool,
    pub ssh_enabled: bool,
    pub inactivity_timeout_ms: u32,
    pub workdir: String,
    pub ca_trust_mode: CaTrustMode,
    pub trust_env: BTreeMap<String, String>,
    pub placeholder_env: BTreeMap<String, String>,
}

/// Single Cloudflare `interceptOutboundHttp` / `interceptAllOutboundHttp` /
/// `interceptOutboundHttps` registration entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InterceptPlanIr {
    pub kind: InterceptKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub entries_used: u8,
    pub policy_keys: Vec<String>,
}

/// Compiled L7 allow/deny matcher.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct L7MatcherIr {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<BTreeMap<String, StringOrAnyIr>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_type: Option<GraphqlOperationTypeIr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<StringOrAnyIr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, serde_json::Value>>,
}

/// AWS `SigV4` credential signing configuration on an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialSigningIr {
    pub mode: CredentialSigningMode,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

/// Trusted GraphQL persisted query registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GraphqlPersistedOpIr {
    pub operation_type: GraphqlPersistedOpType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_name: Option<String>,
    pub fields: Vec<String>,
}

/// GraphQL inspection configuration on an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GraphqlConfigIr {
    pub persisted_queries: PersistedQueriesMode,
    pub persisted_registry: BTreeMap<String, GraphqlPersistedOpIr>,
    pub max_body_bytes: u32,
}

/// MCP inspection configuration on an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpConfigIr {
    pub versions: Vec<McpProtocolVersionIr>,
    pub max_body_bytes: u32,
    pub strict_tool_names: bool,
    pub allow_all_known_mcp_methods: bool,
}

/// Compiled enforceable HTTP/HTTPS endpoint entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointIr {
    pub id: String,
    pub policy_key: String,
    pub policy_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub ports: Vec<u16>,
    pub path_selector: String,
    pub specificity_score: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_ips: Option<Vec<String>>,
    pub protocol: CompiledProtocol,
    pub enforcement: EnforcementMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessPresetIr>,
    pub allow_encoded_slash: bool,
    pub forward_request_id: bool,
    pub forward_trace_context: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_binding_provider: Option<String>,
    pub request_body_credential_rewrite: bool,
    pub allow_uninspected_credentials: bool,
    pub allow_plaintext_credentials: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_signing: Option<CredentialSigningIr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql: Option<GraphqlConfigIr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpConfigIr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_rpc_max_body_bytes: Option<u32>,
    pub rules: Vec<L7MatcherIr>,
    pub deny_rules: Vec<L7MatcherIr>,
    pub binaries: Vec<String>,
}

/// Compiled network middleware stage (ordered ascending by `order`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MiddlewareIr {
    pub key: String,
    pub name: String,
    pub middleware: String,
    pub order: i32,
    pub on_error: MiddlewareOnError,
    pub include_hosts: Vec<String>,
    pub exclude_hosts: Vec<String>,
    pub config: BTreeMap<String, serde_json::Value>,
}

/// Compiled static or federated credential placeholder binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BoundCredentialIr {
    pub provider_id: String,
    pub credential_name: String,
    pub env_var: String,
    pub placeholder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_placeholder: Option<String>,
    pub auth_style: CredentialAuthStyle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_template: Option<String>,
    pub endpointless: bool,
    pub bound_endpoint_ids: Vec<String>,
    pub cloudflare_secret_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federated_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federated_provider: Option<FederatedProviderKind>,
}

/// Cloudflare Federated Credentials (OIDC) binding specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederatedCredentialIr {
    pub binding: String,
    pub provider: FederatedProviderKind,
    pub source_provider_id: String,
    pub note: String,
}

/// Single compatibility finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompatibilityFindingIr {
    pub id: String,
    pub tier: CompatibilityTier,
    pub feature: String,
    pub policy_path: String,
    pub summary: String,
    pub cloudflare_mechanism: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Compatibility tier counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompatibilitySummaryIr {
    pub native: usize,
    pub degraded: usize,
    pub unsupported: usize,
}

/// Cloudflare 128-entry egress intercept budget accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InterceptBudgetIr {
    pub strategy: InterceptStrategy,
    pub used_entries: usize,
    pub max_entries: usize,
}

/// Complete compatibility analysis report embedded in `PolicyIR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompatibilityReportIr {
    pub compatible: bool,
    pub summary: CompatibilitySummaryIr,
    pub intercept_budget: InterceptBudgetIr,
    pub findings: Vec<CompatibilityFindingIr>,
}

/// Top-level canonical `PolicyIR` v1 document matching `spec/policy-ir.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyIR {
    pub ir_version: u8,
    pub policy_hash: String,
    pub generation: u32,
    pub app_name: String,
    pub compatibility_date: String,
    pub mode: TranslationMode,
    pub immutable_startup: ImmutableStartupIr,
    pub container: ContainerPlanIr,
    pub intercepts: Vec<InterceptPlanIr>,
    pub endpoints: Vec<EndpointIr>,
    pub middlewares: Vec<MiddlewareIr>,
    pub credentials: Vec<BoundCredentialIr>,
    pub secrets_required: Vec<String>,
    pub federated_credentials: Vec<FederatedCredentialIr>,
    pub compatibility: CompatibilityReportIr,
}
