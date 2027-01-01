// SPDX-License-Identifier: Apache-2.0

//! `OpenShell` provider profile YAML parser, validator, and credential
//! placeholder generator.

use std::collections::BTreeMap;

use openshell_policy_schema::{NetworkBinary, NetworkEndpoint, ParseLimits};
use serde::{Deserialize, Serialize};

use crate::ir::{CredentialAuthStyle, FederatedProviderKind};
use crate::validate::{PolicyViolation, validate_endpoint};

/// Canonical `OpenShell` static credential placeholder prefix.
pub const PLACEHOLDER_PREFIX: &str = "openshell:resolve:env:";

/// Marker embedded in provider-shaped credential placeholder aliases.
pub const PROVIDER_ALIAS_MARKER: &str = "OPENSHELL-RESOLVE-ENV-";

/// Prefix reserved for gateway/compiler-composed provider policy keys.
pub const PROVIDER_RULE_NAME_PREFIX: &str = "_provider_";

/// Binary entry inside a provider profile YAML (accepts either a scalar path
/// string or `{ path: "..." }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ProviderBinaryEntry {
    Path(String),
    Object(NetworkBinary),
}

impl ProviderBinaryEntry {
    /// Return the normalized executable path string.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Path(path) => path.as_str(),
            Self::Object(bin) => bin.path.as_str(),
        }
    }
}

/// Discovery metadata block on a provider profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDiscovery {
    #[serde(default)]
    pub credentials: Vec<String>,
}

/// Single credential specification in a provider profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCredentialSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub env_vars: Vec<String>,
    #[serde(default)]
    pub required: Option<bool>,
    #[serde(default)]
    pub stable_placeholder: bool,
    #[serde(default)]
    pub alias_prefix: Option<String>,
    #[serde(default)]
    pub auth_style: Option<String>,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub query_param: Option<String>,
    #[serde(default)]
    pub path_template: Option<String>,
    #[serde(default)]
    pub refresh: Option<serde_json::Value>,
    #[serde(default)]
    pub token_grant: Option<serde_json::Value>,
}

/// Parsed `OpenShell` provider profile YAML (`providers/*.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderProfile {
    pub id: String,
    #[serde(default)]
    pub resource_version: Option<u64>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub inference_capable: Option<bool>,
    #[serde(default)]
    pub credentials: Vec<ProviderCredentialSpec>,
    #[serde(default)]
    pub discovery: Option<ProviderDiscovery>,
    #[serde(default)]
    pub endpoints: Vec<NetworkEndpoint>,
    #[serde(default)]
    pub binaries: Vec<ProviderBinaryEntry>,
}

/// Error returned when parsing a provider profile YAML fails.
#[derive(Debug, thiserror::Error)]
pub enum ProviderParseError {
    #[error("failed to parse provider profile YAML: {0}")]
    Yaml(String),
    #[error("invalid provider profile field: {0}")]
    Schema(String),
}

fn provider_parser_config() -> serde_yml::ParserConfig {
    let limits = ParseLimits::default();
    let mut config = serde_yml::ParserConfig::new();
    config.max_document_length = limits.max_bytes;
    config.max_depth = limits.max_depth;
    config.max_events = limits.max_events;
    config.max_nodes = limits.max_nodes;
    config.max_total_scalar_bytes = limits.max_scalar_bytes;
    config.max_alias_expansions = limits.max_alias_expansions;
    config.max_mapping_keys = limits.max_mapping_keys;
    config.max_sequence_length = limits.max_sequence_elements;
    config.max_documents = limits.max_documents;
    config.max_merge_keys = limits.max_merge_keys;
    config.alias_anchor_ratio = limits.alias_anchor_ratio;
    config.duplicate_key_policy = serde_yml::DuplicateKeyPolicy::Error;
    config.merge_key_policy = serde_yml::MergeKeyPolicy::Error;
    config
}

/// Parse a provider profile YAML string with upstream `ParseLimits` resource
/// budgets, duplicate/merge key rejection, unknown-field rejection, and empty
/// GraphQL `fields: []` detection.
pub fn parse_provider_profile_yaml(source: &str) -> Result<ProviderProfile, ProviderParseError> {
    let limits = ParseLimits::default();
    if source.len() > limits.max_bytes {
        return Err(ProviderParseError::Schema(format!(
            "provider profile YAML exceeds {}-byte limit",
            limits.max_bytes
        )));
    }

    let config = provider_parser_config();
    let value: serde_yml::Value = serde_yml::from_str_with_config(source, &config)
        .map_err(|err| ProviderParseError::Yaml(err.to_string()))?;

    if let Some(endpoints) = value.get("endpoints").and_then(serde_yml::Value::as_sequence) {
        for (idx, ep) in endpoints.iter().enumerate() {
            if let Some(rule_path) = find_empty_graphql_fields_yml(ep) {
                return Err(ProviderParseError::Schema(format!(
                    "endpoints[{idx}].{rule_path}: {}",
                    openshell_policy_schema::EMPTY_GRAPHQL_FIELDS_MESSAGE
                )));
            }
        }
    }

    let profile: ProviderProfile = serde_yml::from_value(&value)
        .map_err(|err| ProviderParseError::Yaml(err.to_string()))?;
    Ok(profile)
}

fn find_empty_graphql_fields_yml(ep: &serde_yml::Value) -> Option<String> {
    let check_rule = |rule: &serde_yml::Value| -> bool {
        let Some(map) = rule.as_mapping() else {
            return false;
        };
        let has_op = ["operation_type", "operation_name"].iter().any(|k| {
            map.get(k)
                .and_then(serde_yml::Value::as_str)
                .is_some_and(|s| !s.is_empty())
        });
        let empty_fields = map
            .get("fields")
            .and_then(serde_yml::Value::as_sequence)
            .is_some_and(Vec::is_empty);
        has_op && empty_fields
    };

    if let Some(rules) = ep.get("rules").and_then(serde_yml::Value::as_sequence) {
        for (idx, rule) in rules.iter().enumerate() {
            if rule.get("allow").is_some_and(check_rule) {
                return Some(format!("rules[{idx}].allow"));
            }
        }
    }
    if let Some(denies) = ep.get("deny_rules").and_then(serde_yml::Value::as_sequence) {
        for (idx, deny) in denies.iter().enumerate() {
            if check_rule(deny) {
                return Some(format!("deny_rules[{idx}]"));
            }
        }
    }
    None
}

/// Returns `true` if `id` matches `^[a-z0-9-]+$` (non-empty lowercase kebab-case).
#[must_use]
pub fn is_valid_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Returns `true` if `env_key` uses the reserved `v<digits>_` revision-scoped
/// placeholder prefix.
#[must_use]
pub fn is_reserved_env_key(env_key: &str) -> bool {
    let Some(rest) = env_key.strip_prefix('v') else {
        return false;
    };
    let digit_count = rest.bytes().take_while(u8::is_ascii_digit).count();
    digit_count > 0 && rest.as_bytes().get(digit_count) == Some(&b'_')
}

/// Parse an optional authored `auth_style` string into the canonical IR enum.
#[must_use]
pub fn parse_auth_style(raw: Option<&str>) -> Option<CredentialAuthStyle> {
    match raw.map(str::trim) {
        None | Some("") => Some(CredentialAuthStyle::DefaultAuthorization),
        Some("basic") => Some(CredentialAuthStyle::Basic),
        Some("bearer") => Some(CredentialAuthStyle::Bearer),
        Some("header") => Some(CredentialAuthStyle::Header),
        Some("query") => Some(CredentialAuthStyle::Query),
        Some("path") => Some(CredentialAuthStyle::Path),
        Some("path_subtree") => Some(CredentialAuthStyle::PathSubtree),
        Some(_) => None,
    }
}

/// Validate a parsed `ProviderProfile` against upstream `OpenShell` provider
/// schema rules.
#[must_use]
pub fn validate_provider_profile(profile: &ProviderProfile) -> Vec<PolicyViolation> {
    let mut violations = Vec::new();

    if !is_valid_provider_id(&profile.id) {
        violations.push(PolicyViolation::new(
            "invalid_provider_id",
            "id",
            format!(
                "provider id '{}' must be non-empty lowercase kebab-case matching ^[a-z0-9-]+$",
                profile.id
            ),
        ));
    }

    for (c_idx, cred) in profile.credentials.iter().enumerate() {
        let base_path = format!("credentials[{c_idx}]");
        if cred.name.trim().is_empty() {
            violations.push(PolicyViolation::new(
                "missing_credential_name",
                format!("{base_path}.name"),
                "provider credential name must not be empty",
            ));
        }

        if cred.env_vars.is_empty() {
            violations.push(PolicyViolation::new(
                "missing_credential_env_vars",
                format!("{base_path}.env_vars"),
                format!("provider credential '{}' must declare at least one env_var", cred.name),
            ));
        }

        for (e_idx, env_var) in cred.env_vars.iter().enumerate() {
            let env_path = format!("{base_path}.env_vars[{e_idx}]");
            if env_var.trim().is_empty() {
                violations.push(PolicyViolation::new(
                    "empty_env_var",
                    env_path,
                    "credential env_var name must not be empty",
                ));
            } else if is_reserved_env_key(env_var) {
                violations.push(PolicyViolation::new(
                    "reserved_env_key",
                    env_path,
                    format!(
                        "credential env_var '{env_var}' uses the reserved 'v<digits>_' revision-scoped placeholder prefix"
                    ),
                ));
            }
        }

        let parsed_style = parse_auth_style(cred.auth_style.as_deref());
        if parsed_style.is_none() {
            violations.push(PolicyViolation::new(
                "invalid_auth_style",
                format!("{base_path}.auth_style"),
                format!(
                    "unsupported auth_style '{}'; expected one of basic, bearer, header, query, path, path_subtree",
                    cred.auth_style.as_deref().unwrap_or_default()
                ),
            ));
        }

        if let Some(ref template) = cred.path_template {
            let slot_count = template.matches("{credential}").count();
            if slot_count != 1 {
                violations.push(PolicyViolation::new(
                    "invalid_path_template",
                    format!("{base_path}.path_template"),
                    format!(
                        "path_template '{template}' must contain exactly one '{{credential}}' placeholder slot (found {slot_count})"
                    ),
                ));
            }
        }

        match parsed_style {
            Some(CredentialAuthStyle::Path | CredentialAuthStyle::PathSubtree)
                if cred
                    .path_template
                    .as_deref()
                    .is_none_or(|t| t.trim().is_empty()) =>
            {
                violations.push(PolicyViolation::new(
                    "missing_path_template",
                    format!("{base_path}.path_template"),
                    "auth_style 'path' / 'path_subtree' requires path_template with a single '{credential}' slot",
                ));
            }
            Some(CredentialAuthStyle::Query)
                if cred
                    .query_param
                    .as_deref()
                    .is_none_or(|q| q.trim().is_empty()) =>
            {
                violations.push(PolicyViolation::new(
                    "missing_query_param",
                    format!("{base_path}.query_param"),
                    "auth_style 'query' requires a non-empty query_param",
                ));
            }
            Some(CredentialAuthStyle::Header)
                if cred
                    .header_name
                    .as_deref()
                    .is_none_or(|h| h.trim().is_empty()) =>
            {
                violations.push(PolicyViolation::new(
                    "missing_header_name",
                    format!("{base_path}.header_name"),
                    "auth_style 'header' requires a non-empty header_name",
                ));
            }
            _ => {}
        }
    }

    for (ep_idx, ep) in profile.endpoints.iter().enumerate() {
        let ep_path = format!("endpoints[{ep_idx}]");
        validate_endpoint(ep, &ep_path, &mut violations);
    }

    for (b_idx, bin) in profile.binaries.iter().enumerate() {
        if bin.path().trim().is_empty() {
            violations.push(PolicyViolation::new(
                "empty_binary_path",
                format!("binaries[{b_idx}]"),
                "provider binary path must not be empty",
            ));
        }
    }

    violations
}

/// Generate the canonical unversioned `OpenShell` placeholder:
/// `openshell:resolve:env:<KEY>`.
#[must_use]
pub fn canonical_placeholder(env_var: &str) -> String {
    format!("{PLACEHOLDER_PREFIX}{env_var}")
}

/// Generate a revision-scoped `OpenShell` placeholder:
/// `openshell:resolve:env:v<REV>_<KEY>` (or canonical if `revision == 0`).
#[must_use]
pub fn revision_placeholder(revision: u32, env_var: &str) -> String {
    if revision == 0 {
        canonical_placeholder(env_var)
    } else {
        format!("{PLACEHOLDER_PREFIX}v{revision}_{env_var}")
    }
}

/// Generate a stable-handle `OpenShell` placeholder:
/// `openshell:resolve:env:s<HANDLE>_<KEY>`.
#[must_use]
pub fn stable_handle_placeholder(handle: &str, env_var: &str) -> String {
    format!("{PLACEHOLDER_PREFIX}s{handle}_{env_var}")
}

/// Generate a provider-shaped alias placeholder:
/// `<alias_prefix>OPENSHELL-RESOLVE-ENV-<token_suffix>`.
#[must_use]
pub fn provider_alias_placeholder(alias_prefix: &str, placeholder: &str) -> String {
    let suffix = placeholder
        .strip_prefix(PLACEHOLDER_PREFIX)
        .unwrap_or(placeholder);
    format!("{alias_prefix}{PROVIDER_ALIAS_MARKER}{suffix}")
}

/// Map a provider ID to a built-in Cloudflare Federated Credentials OIDC
/// provider when applicable.
#[must_use]
pub fn detect_federated_provider(provider_id: &str) -> Option<FederatedProviderKind> {
    match provider_id.trim().to_ascii_lowercase().as_str() {
        "aws" | "amazon-aws" => Some(FederatedProviderKind::Aws),
        "google-cloud" | "gcp" | "google" => Some(FederatedProviderKind::GoogleCloud),
        "anthropic" | "claude" => Some(FederatedProviderKind::Anthropic),
        "openai" => Some(FederatedProviderKind::OpenAi),
        _ => None,
    }
}

/// Default provider-shaped alias prefix for well-known SDK key validators when
/// no explicit `alias_prefix` was authored on the credential spec.
#[must_use]
pub fn default_alias_prefix(provider_id: &str, env_var: &str) -> Option<&'static str> {
    match (provider_id, env_var) {
        ("openai", "OPENAI_API_KEY") => Some("sk-"),
        ("anthropic", "ANTHROPIC_API_KEY") => Some("sk-ant-"),
        _ => None,
    }
}
