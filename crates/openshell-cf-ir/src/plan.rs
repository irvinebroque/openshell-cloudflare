// SPDX-License-Identifier: Apache-2.0

//! End-to-end `OpenShell` policy compiler producing canonical `PolicyIR` v1
//! documents for `@openshell/cloudflare-runtime`.

use std::collections::{BTreeMap, BTreeSet};

use openshell_policy_schema::{
    DEFAULT_MCP_PROTOCOL_VERSION, L7Allow, L7DenyRule, LandlockCompatibility, McpProtocolVersion,
    NetworkBinary, NetworkEndpoint, NetworkPolicyRule, ParameterMatcher, PolicyDocument,
    QueryMatcher, normalize_path,
};
use sha2::{Digest, Sha256};

use crate::compat::{CompatOptions, analyze_compatibility, is_http_interceptable_endpoint};
use crate::ir::{
    AccessPresetIr, BoundCredentialIr, CaTrustMode, CloudflareCustomResources,
    CloudflareInstanceType, CompiledProtocol, ContainerInstanceIr, ContainerPlanIr,
    CredentialSigningIr, CredentialSigningMode, EndpointIr, EnforcementMode,
    FederatedCredentialIr, FederatedProviderKind, GraphqlConfigIr, GraphqlOperationTypeIr,
    GraphqlPersistedOpIr, GraphqlPersistedOpType, ImmutableFilesystemIr, ImmutableLandlockIr,
    ImmutableProcessIr, ImmutableStartupIr, InterceptKind, L7MatcherIr, LandlockCompatibilityIr,
    McpConfigIr, McpProtocolVersionIr, MiddlewareIr, MiddlewareOnError, POLICY_IR_VERSION,
    PersistedQueriesMode, PolicyIR, SchedulingPolicy, StringOrAnyIr, TranslationMode,
};
use crate::provider::{
    PROVIDER_RULE_NAME_PREFIX, ProviderParseError, ProviderProfile, canonical_placeholder,
    default_alias_prefix, detect_federated_provider, parse_auth_style, parse_provider_profile_yaml,
    provider_alias_placeholder, revision_placeholder, stable_handle_placeholder,
    validate_provider_profile,
};
use crate::validate::{PolicyViolation, parse_policy_yaml, validate_policy};

/// Cloudflare Containers ephemeral HTTPS interception CA file inside the VM.
pub const CLOUDFLARE_EPHEMERAL_CA_PATH: &str =
    "/etc/cloudflare/certs/cloudflare-containers-ca.crt";

/// Merged Debian/Ubuntu/Alpine system CA bundle path inside the VM.
pub const SYSTEM_CA_BUNDLE_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Default Cloudflare Workers compatibility date.
pub const DEFAULT_COMPATIBILITY_DATE: &str = "2026-12-30";

/// Default container inactivity timeout (10 minutes).
pub const DEFAULT_INACTIVITY_TIMEOUT_MS: u32 = 600_000;

/// Maximum Cloudflare Containers inactivity timeout (6 hours).
pub const MAX_INACTIVITY_TIMEOUT_MS: u32 = 21_600_000;

/// Default L7 max body bytes (64 KiB) matching upstream `OpenShell`.
pub const DEFAULT_L7_MAX_BODY_BYTES: u32 = 65_536;

/// Compilation options for `compile_policy_yaml` and `compile_policy_document`.
#[derive(Debug, Clone, PartialEq)]
pub struct CompileOptions {
    pub app_name: Option<String>,
    pub compatibility_date: Option<String>,
    pub mode: TranslationMode,
    pub allow_vm_scoped_binaries: bool,
    pub use_federated_credentials: bool,
    pub enable_hot_reload: bool,
    pub cpu: Option<f64>,
    pub memory_mib: Option<u32>,
    pub instance: Option<ContainerInstanceIr>,
    pub image: Option<String>,
    pub dockerfile: Option<String>,
    pub workdir: Option<String>,
    pub inactivity_timeout_ms: Option<u32>,
    pub generation: u32,
    pub credential_revision: u32,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            app_name: None,
            compatibility_date: None,
            mode: TranslationMode::Strict,
            allow_vm_scoped_binaries: false,
            use_federated_credentials: false,
            enable_hot_reload: true,
            cpu: None,
            memory_mib: None,
            instance: None,
            image: None,
            dockerfile: None,
            workdir: None,
            inactivity_timeout_ms: None,
            generation: 1,
            credential_revision: 0,
        }
    }
}

/// Errors produced during parsing, semantic validation, or provider composition.
#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("failed to parse OpenShell policy YAML: {0}")]
    PolicyParse(String),
    #[error("OpenShell policy failed validation ({} violation(s))", .0.len())]
    PolicyValidation(Vec<PolicyViolation>),
    #[error("failed to parse provider profile #{index}: {source}")]
    ProviderParse {
        index: usize,
        #[source]
        source: ProviderParseError,
    },
    #[error("provider profile '{provider_id}' failed validation ({} violation(s))", .violations.len())]
    ProviderValidation {
        provider_id: String,
        violations: Vec<PolicyViolation>,
    },
    #[error("duplicate provider profile id '{0}'")]
    DuplicateProvider(String),
    #[error("endpoint in policy '{policy_key}' binds provider '{provider}', which already defines endpoints (credential_binding is only valid for endpointless providers)")]
    CredentialBindingNotEndpointless {
        policy_key: String,
        provider: String,
    },
    #[error("invalid compiler option: {0}")]
    InvalidOption(String),
}

/// Map `OpenShell` `--cpu` / `--memory` hints (or an explicit `instance`) to a
/// valid Cloudflare Containers `durable_object` instance tier or custom
/// `{ vcpu, memoryMib, diskMb }` specification.
#[must_use]
pub fn map_resources_to_instance(options: &CompileOptions) -> ContainerInstanceIr {
    if let Some(explicit) = options.instance {
        return explicit;
    }

    if options.cpu.is_none() && options.memory_mib.is_none() {
        return ContainerInstanceIr::Tier(CloudflareInstanceType::Standard1);
    }

    let requested_cpu = options.cpu.unwrap_or(0.0).max(0.0);
    let requested_mem = options.memory_mib.unwrap_or(0);

    let tiers: &[(CloudflareInstanceType, f64, u32)] = &[
        (CloudflareInstanceType::Lite, 0.0625, 256),
        (CloudflareInstanceType::Basic, 0.25, 1024),
        (CloudflareInstanceType::Standard1, 0.5, 4096),
        (CloudflareInstanceType::Standard2, 1.0, 6144),
        (CloudflareInstanceType::Standard3, 2.0, 8192),
        (CloudflareInstanceType::Standard4, 4.0, 12288),
    ];

    for &(tier, tier_cpu, tier_mem) in tiers {
        if requested_cpu <= tier_cpu && requested_mem <= tier_mem {
            return ContainerInstanceIr::Tier(tier);
        }
    }

    let vcpu = if requested_cpu > 0.0 {
        requested_cpu.clamp(0.0625, 8.0)
    } else {
        4.0
    };
    let memory_mib = if requested_mem > 0 {
        requested_mem.clamp(256, 24_576)
    } else {
        12_288
    };
    let disk_mb = memory_mib
        .saturating_mul(3)
        .div_ceil(2)
        .clamp(2_000, 40_000);

    ContainerInstanceIr::Custom(CloudflareCustomResources {
        vcpu,
        memory_mib,
        disk_mb,
    })
}

/// Compute a deterministic specificity score for endpoint selection ranking:
/// exact host > single-label wildcard > multi-label wildcard > hostless,
/// refined by host label/length specificity and clamped path specificity so
/// long paths can never overflow host-tier ordering.
#[must_use]
pub fn compute_specificity_score(host: Option<&str>, path_selector: &str) -> i64 {
    let host_score: i64 = match host.map(|h| h.trim().trim_end_matches('.')) {
        None | Some("") => 0,
        Some(h) => {
            let tier: i64 = if h.starts_with("**.") || h == "**" {
                1_000_000_000
            } else if h.contains('*') {
                2_000_000_000
            } else {
                3_000_000_000
            };
            let non_wildcard_labels = h
                .split('.')
                .filter(|label| !label.is_empty() && *label != "*" && *label != "**")
                .count()
                .min(127);
            let literal_bytes = h.bytes().filter(|&b| b != b'*').count().min(255);
            tier + i64::try_from(non_wildcard_labels).unwrap_or(0) * 1_000_000
                + i64::try_from(literal_bytes).unwrap_or(0) * 1_000
        }
    };

    let trimmed_path = path_selector.trim();
    let path_score: i64 = if trimmed_path.is_empty() || trimmed_path == "**" || trimmed_path == "/**" {
        0
    } else {
        let exact_bonus: i64 = if trimmed_path.contains('*') {
            0
        } else {
            500_000
        };
        let literal_chars = trimmed_path
            .bytes()
            .filter(|&b| b != b'*')
            .count()
            .min(4_000);
        let segments = trimmed_path
            .split('/')
            .filter(|s| !s.is_empty() && *s != "**" && *s != "*")
            .count()
            .min(1_000);
        exact_bonus
            + i64::try_from(segments).unwrap_or(0) * 200
            + i64::try_from(literal_chars).unwrap_or(0) * 50
    };

    host_score + path_score
}

/// Compute a deterministic lowercase 64-char SHA-256 hex digest over the
/// canonical effective policy document.
#[must_use]
pub fn compute_policy_hash(effective_doc: &PolicyDocument) -> String {
    hash_serializable(effective_doc)
}

fn hash_serializable<T: serde::Serialize>(value: &T) -> String {
    let canonical = serde_json::to_string(value).unwrap_or_default();
    let digest = Sha256::digest(canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Parse, validate, compose providers, analyze compatibility, and compile an
/// `OpenShell` YAML policy + optional provider YAML profiles into canonical
/// `PolicyIR` v1.
pub fn compile_policy_yaml(
    policy_yaml: &str,
    provider_yamls: &[&str],
    options: &CompileOptions,
) -> Result<PolicyIR, CompileError> {
    let authored = parse_policy_yaml(policy_yaml).map_err(CompileError::PolicyParse)?;
    let violations = validate_policy(&authored);
    if !violations.is_empty() {
        return Err(CompileError::PolicyValidation(violations));
    }

    let mut providers = Vec::with_capacity(provider_yamls.len());
    let mut seen_ids = BTreeSet::new();
    for (index, raw_provider) in provider_yamls.iter().enumerate() {
        let profile = parse_provider_profile_yaml(raw_provider)
            .map_err(|source| CompileError::ProviderParse { index, source })?;
        let p_violations = validate_provider_profile(&profile);
        if !p_violations.is_empty() {
            return Err(CompileError::ProviderValidation {
                provider_id: profile.id,
                violations: p_violations,
            });
        }
        if !seen_ids.insert(profile.id.clone()) {
            return Err(CompileError::DuplicateProvider(profile.id));
        }
        providers.push(profile);
    }

    compile_policy_document(&authored, &providers, options)
}

/// Compile an already parsed & validated `PolicyDocument` and `ProviderProfile`
/// list into a canonical `PolicyIR` v1 document.
pub fn compile_policy_document(
    authored: &PolicyDocument,
    providers: &[ProviderProfile],
    options: &CompileOptions,
) -> Result<PolicyIR, CompileError> {
    // 1. Validate credential_binding references against attached providers
    let provider_by_id: BTreeMap<&str, &ProviderProfile> =
        providers.iter().map(|p| (p.id.as_str(), p)).collect();

    for (policy_key, rule) in &authored.network_policies {
        for ep in &rule.endpoints {
            if let Some(ref binding) = ep.credential_binding
                && let Some(prov) = provider_by_id.get(binding.provider.as_str())
                && !prov.endpoints.is_empty()
            {
                return Err(CompileError::CredentialBindingNotEndpointless {
                    policy_key: policy_key.clone(),
                    provider: binding.provider.clone(),
                });
            }
        }
    }

    // 2. Compose effective PolicyDocument (authored + attached endpoint-bearing providers)
    let mut effective_doc = authored.clone();
    for prov in providers {
        if prov.endpoints.is_empty() {
            continue;
        }
        let synthetic_key = format!("{PROVIDER_RULE_NAME_PREFIX}{}", prov.id);
        let binaries: Vec<NetworkBinary> = prov
            .binaries
            .iter()
            .map(|b| NetworkBinary {
                path: b.path().to_owned(),
            })
            .collect();
        effective_doc.network_policies.insert(
            synthetic_key,
            NetworkPolicyRule {
                name: prov
                    .display_name
                    .clone()
                    .unwrap_or_else(|| prov.id.clone()),
                endpoints: prov.endpoints.clone(),
                binaries,
            },
        );
    }

    let mut composed_violations = Vec::new();
    crate::validate::validate_cross_endpoint_consistency(
        &effective_doc.network_policies,
        &mut composed_violations,
    );
    if !composed_violations.is_empty() {
        return Err(CompileError::PolicyValidation(composed_violations));
    }

    // 3. Compile enforceable endpoints (filtering out unrepresentable protocols/targets)
    let mut endpoints: Vec<EndpointIr> = Vec::new();
    let mut provider_endpoint_ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut binding_endpoint_ids: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (policy_key, rule) in &effective_doc.network_policies {
        let policy_name = rule.effective_name(policy_key).to_owned();
        let binaries: Vec<String> = rule.binaries.iter().map(|b| b.path.clone()).collect();

        for (ep_idx, ep) in rule.endpoints.iter().enumerate() {
            if !is_http_interceptable_endpoint(ep) {
                continue;
            }
            let Some(compiled_ep) =
                compile_endpoint(policy_key, &policy_name, ep_idx, ep, &binaries)
            else {
                continue;
            };

            if let Some(prov_id) = policy_key.strip_prefix(PROVIDER_RULE_NAME_PREFIX) {
                provider_endpoint_ids
                    .entry(prov_id.to_owned())
                    .or_default()
                    .push(compiled_ep.id.clone());
            }
            if let Some(ref bound_prov) = compiled_ep.credential_binding_provider {
                binding_endpoint_ids
                    .entry(bound_prov.clone())
                    .or_default()
                    .push(compiled_ep.id.clone());
            }

            endpoints.push(compiled_ep);
        }
    }

    // Rank endpoints deterministically: highest specificity first, then id ascending.
    endpoints.sort_by(|a, b| {
        b.specificity_score
            .cmp(&a.specificity_score)
            .then_with(|| a.id.cmp(&b.id))
    });

    // 4. Build credentials, placeholders, secretsRequired, and federatedCredentials
    let mut credentials: Vec<BoundCredentialIr> = Vec::new();
    let mut placeholder_env: BTreeMap<String, String> = BTreeMap::new();
    let mut secrets_set: BTreeSet<String> = BTreeSet::new();
    let mut federated_map: BTreeMap<String, FederatedCredentialIr> = BTreeMap::new();

    for prov in providers {
        let endpointless = prov.endpoints.is_empty();
        let bound_ids: Vec<String> = if endpointless {
            binding_endpoint_ids
                .get(&prov.id)
                .cloned()
                .unwrap_or_default()
        } else {
            provider_endpoint_ids
                .get(&prov.id)
                .cloned()
                .unwrap_or_default()
        };

        let fed_provider = if options.use_federated_credentials {
            detect_federated_provider(&prov.id)
        } else {
            None
        };
        let fed_binding = fed_provider.map(|_| format!("{}_FED", sanitize_env_key(&prov.id)));

        if let (Some(binding), Some(provider_kind)) = (&fed_binding, fed_provider) {
            federated_map
                .entry(binding.clone())
                .or_insert_with(|| FederatedCredentialIr {
                    binding: binding.clone(),
                    provider: provider_kind,
                    source_provider_id: prov.id.clone(),
                    note: federated_note(provider_kind).to_owned(),
                });
        }

        for cred_spec in &prov.credentials {
            let auth_style = parse_auth_style(cred_spec.auth_style.as_deref())
                .unwrap_or(crate::ir::CredentialAuthStyle::DefaultAuthorization);

            for env_var in &cred_spec.env_vars {
                let placeholder = if cred_spec.stable_placeholder {
                    stable_handle_placeholder(&prov.id, env_var)
                } else if options.credential_revision > 0 {
                    revision_placeholder(options.credential_revision, env_var)
                } else {
                    canonical_placeholder(env_var)
                };

                let alias_prefix = cred_spec
                    .alias_prefix
                    .as_deref()
                    .or_else(|| default_alias_prefix(&prov.id, env_var));
                let alias_placeholder =
                    alias_prefix.map(|prefix| provider_alias_placeholder(prefix, &placeholder));

                let env_value = alias_placeholder
                    .clone()
                    .unwrap_or_else(|| placeholder.clone());
                placeholder_env.insert(env_var.clone(), env_value);

                let cloudflare_secret_name = sanitize_env_key(env_var);
                if fed_provider.is_none() {
                    secrets_set.insert(cloudflare_secret_name.clone());
                }

                credentials.push(BoundCredentialIr {
                    provider_id: prov.id.clone(),
                    credential_name: cred_spec.name.clone(),
                    env_var: env_var.clone(),
                    placeholder,
                    alias_placeholder,
                    auth_style,
                    header_name: cred_spec
                        .header_name
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.trim().to_ascii_lowercase()),
                    query_param: cred_spec
                        .query_param
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.trim().to_owned()),
                    path_template: cred_spec
                        .path_template
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.trim().to_owned()),
                    endpointless,
                    bound_endpoint_ids: bound_ids.clone(),
                    cloudflare_secret_name,
                    federated_binding: fed_binding.clone(),
                    federated_provider: fed_provider,
                });
            }
        }
    }

    // 5. Compile middlewares (sorted ascending by order)
    let mut middlewares: Vec<MiddlewareIr> = effective_doc
        .network_middlewares
        .iter()
        .map(|(key, mw)| {
            let name = if mw.name.is_empty() {
                key.clone()
            } else {
                mw.name.clone()
            };
            let on_error = if mw.on_error == "fail_open" {
                MiddlewareOnError::FailOpen
            } else {
                MiddlewareOnError::FailClosed
            };
            let (include_hosts, exclude_hosts) = match &mw.endpoints {
                Some(sel) => (sel.include.clone(), sel.exclude.clone()),
                None => (Vec::new(), Vec::new()),
            };
            MiddlewareIr {
                key: key.clone(),
                name,
                middleware: mw.middleware.clone(),
                order: mw.order,
                on_error,
                include_hosts,
                exclude_hosts,
                config: mw.config.clone(),
            }
        })
        .collect();
    middlewares.sort_by_key(|m| m.order);

    // 6. Run compatibility analysis & intercept budget calculation
    let compat_opts = CompatOptions {
        mode: options.mode,
        allow_vm_scoped_binaries: options.allow_vm_scoped_binaries,
        enable_hot_reload: options.enable_hot_reload,
    };
    let (compatibility, intercept_plan) =
        analyze_compatibility(&effective_doc, &credentials, compat_opts);

    // 7. Compute CA trust mode & trustEnv
    let has_wildcard_https = intercept_plan
        .intercepts
        .iter()
        .any(|i| i.kind == InterceptKind::Https && i.target.as_deref() == Some("*"));
    let ca_trust_mode = if has_wildcard_https {
        CaTrustMode::DirectWildcard
    } else {
        CaTrustMode::MergedOsBundle
    };
    let replacement_ca = match ca_trust_mode {
        CaTrustMode::DirectWildcard => CLOUDFLARE_EPHEMERAL_CA_PATH,
        CaTrustMode::MergedOsBundle => SYSTEM_CA_BUNDLE_PATH,
    };
    let mut trust_env = BTreeMap::new();
    trust_env.insert(
        "NODE_EXTRA_CA_CERTS".to_owned(),
        CLOUDFLARE_EPHEMERAL_CA_PATH.to_owned(),
    );
    trust_env.insert("SSL_CERT_FILE".to_owned(), replacement_ca.to_owned());
    trust_env.insert("CURL_CA_BUNDLE".to_owned(), replacement_ca.to_owned());
    trust_env.insert("GIT_SSL_CAINFO".to_owned(), replacement_ca.to_owned());
    trust_env.insert("REQUESTS_CA_BUNDLE".to_owned(), replacement_ca.to_owned());

    // 8. Immutable startup section (sorted & deduplicated for cross-language hot-reload parity)
    let eff_fs = effective_doc.effective_filesystem_policy();
    let read_only: Vec<String> = eff_fs
        .read_only
        .iter()
        .map(|p| normalize_path(p))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let read_write: Vec<String> = eff_fs
        .read_write
        .iter()
        .map(|p| normalize_path(p))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let landlock_compat = match effective_doc
        .landlock
        .as_ref()
        .map_or(LandlockCompatibility::BestEffort, |l| l.compatibility.clone())
    {
        LandlockCompatibility::BestEffort => LandlockCompatibilityIr::BestEffort,
        LandlockCompatibility::HardRequirement => LandlockCompatibilityIr::HardRequirement,
    };

    let run_as_user = effective_doc
        .process
        .as_ref()
        .filter(|p| !p.run_as_user.is_empty())
        .map_or_else(|| "sandbox".to_owned(), |p| p.run_as_user.clone());
    let run_as_group = effective_doc
        .process
        .as_ref()
        .filter(|p| !p.run_as_group.is_empty())
        .map_or_else(|| "sandbox".to_owned(), |p| p.run_as_group.clone());

    let immutable_startup = ImmutableStartupIr {
        filesystem: ImmutableFilesystemIr {
            include_workdir: eff_fs.include_workdir,
            read_only,
            read_write,
        },
        landlock: ImmutableLandlockIr {
            compatibility: landlock_compat,
        },
        process: ImmutableProcessIr {
            run_as_user,
            run_as_group,
        },
    };

    // 9. Container plan & metadata
    let app_name = sanitize_app_name(options.app_name.as_deref().unwrap_or("openshell-sandbox"));
    let compatibility_date = options
        .compatibility_date
        .clone()
        .unwrap_or_else(|| DEFAULT_COMPATIBILITY_DATE.to_owned());
    let inactivity_timeout_ms = options
        .inactivity_timeout_ms
        .unwrap_or(DEFAULT_INACTIVITY_TIMEOUT_MS)
        .clamp(1, MAX_INACTIVITY_TIMEOUT_MS);
    let raw_workdir = options.workdir.as_deref().unwrap_or("/workspace");
    if raw_workdir.is_empty()
        || !raw_workdir.starts_with('/')
        || raw_workdir.bytes().any(|b| b < 0x20 || b == 0x7f)
        || std::path::Path::new(raw_workdir)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CompileError::InvalidOption(format!(
            "workdir '{raw_workdir}' must be an absolute path without control characters or '..' traversal"
        )));
    }
    let workdir = normalize_path(raw_workdir);

    let image = options
        .image
        .clone()
        .unwrap_or_else(|| "debian:trixie-slim".to_owned());
    if image.is_empty()
        || !image.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
    {
        return Err(CompileError::InvalidOption(format!(
            "container image '{image}' contains invalid characters (only OCI reference characters [A-Za-z0-9._:/@-] are permitted)"
        )));
    }

    let dockerfile = options.dockerfile.clone().or_else(|| {
        if options.image.is_none() {
            Some("./container/Dockerfile".to_owned())
        } else {
            None
        }
    });
    if let Some(ref df) = dockerfile
        && (df.is_empty() || df.bytes().any(|b| b < 0x20 || b == 0x7f))
    {
        return Err(CompileError::InvalidOption(
            "dockerfile path must be non-empty and must not contain control characters".to_owned(),
        ));
    }

    let container = ContainerPlanIr {
        scheduling_policy: SchedulingPolicy::DurableObject,
        image,
        image_key: Some("sandbox".to_owned()),
        dockerfile,
        instance: map_resources_to_instance(options),
        enable_internet: false,
        ssh_enabled: false,
        inactivity_timeout_ms,
        workdir,
        ca_trust_mode,
        trust_env,
        placeholder_env,
    };

    let secrets_required: Vec<String> = secrets_set.into_iter().collect();
    let federated_credentials: Vec<FederatedCredentialIr> = federated_map.into_values().collect();
    let policy_hash = hash_serializable(&(
        &effective_doc,
        options.mode,
        &immutable_startup,
        &container,
        &intercept_plan.intercepts,
        &endpoints,
        &middlewares,
        &credentials,
        &secrets_required,
        &federated_credentials,
    ));

    Ok(PolicyIR {
        ir_version: POLICY_IR_VERSION,
        policy_hash,
        generation: options.generation.max(1),
        app_name,
        compatibility_date,
        mode: options.mode,
        immutable_startup,
        container,
        intercepts: intercept_plan.intercepts,
        endpoints,
        middlewares,
        credentials,
        secrets_required,
        federated_credentials,
        compatibility,
    })
}

fn compile_endpoint(
    policy_key: &str,
    policy_name: &str,
    ep_idx: usize,
    ep: &NetworkEndpoint,
    binaries: &[String],
) -> Option<EndpointIr> {
    let protocol = match ep.protocol.trim() {
        "" => CompiledProtocol::HttpL4,
        "rest" => CompiledProtocol::Rest,
        "graphql" => CompiledProtocol::Graphql,
        "mcp" => CompiledProtocol::Mcp,
        "json-rpc" => CompiledProtocol::JsonRpc,
        _ => return None,
    };

    let enforcement = match ep.enforcement.trim() {
        "enforce" => EnforcementMode::Enforce,
        _ => EnforcementMode::Audit,
    };

    let access = match ep.access.trim() {
        "read-only" => Some(AccessPresetIr::ReadOnly),
        "read-write" => Some(AccessPresetIr::ReadWrite),
        "full" => Some(AccessPresetIr::Full),
        _ => None,
    };

    let host = if ep.host.trim().is_empty() {
        None
    } else {
        Some(ep.host.trim().to_ascii_lowercase())
    };
    let ports = ep.effective_ports();
    if ports.is_empty() {
        return None;
    }

    let path_selector = if ep.path.trim().is_empty() {
        "/**".to_owned()
    } else {
        ep.path.trim().to_owned()
    };

    let specificity_score = compute_specificity_score(host.as_deref(), &path_selector);

    let allowed_ips = if ep.allowed_ips.is_empty() {
        None
    } else {
        Some(ep.allowed_ips.clone())
    };

    let credential_signing = match ep.credential_signing.trim() {
        "sigv4" => Some(CredentialSigningIr {
            mode: CredentialSigningMode::SigV4,
            service: ep.signing_service.trim().to_owned(),
            region: (!ep.signing_region.trim().is_empty())
                .then(|| ep.signing_region.trim().to_owned()),
        }),
        "sigv4:body" => Some(CredentialSigningIr {
            mode: CredentialSigningMode::SigV4Body,
            service: ep.signing_service.trim().to_owned(),
            region: (!ep.signing_region.trim().is_empty())
                .then(|| ep.signing_region.trim().to_owned()),
        }),
        "sigv4:no_body" => Some(CredentialSigningIr {
            mode: CredentialSigningMode::SigV4NoBody,
            service: ep.signing_service.trim().to_owned(),
            region: (!ep.signing_region.trim().is_empty())
                .then(|| ep.signing_region.trim().to_owned()),
        }),
        _ => None,
    };

    let graphql = if protocol == CompiledProtocol::Graphql {
        let persisted_queries = if ep.persisted_queries == "allow_registered" {
            PersistedQueriesMode::AllowRegistered
        } else {
            PersistedQueriesMode::Deny
        };
        let mut persisted_registry = BTreeMap::new();
        for (hash_key, op) in &ep.graphql_persisted_queries {
            let op_type = match op.operation_type.as_str() {
                "mutation" => GraphqlPersistedOpType::Mutation,
                "subscription" => GraphqlPersistedOpType::Subscription,
                _ => GraphqlPersistedOpType::Query,
            };
            persisted_registry.insert(
                hash_key.clone(),
                GraphqlPersistedOpIr {
                    operation_type: op_type,
                    operation_name: (!op.operation_name.is_empty())
                        .then(|| op.operation_name.clone()),
                    fields: op.fields.clone(),
                },
            );
        }
        let max_body_bytes = if ep.graphql_max_body_bytes > 0 {
            ep.graphql_max_body_bytes
        } else {
            DEFAULT_L7_MAX_BODY_BYTES
        };
        Some(GraphqlConfigIr {
            persisted_queries,
            persisted_registry,
            max_body_bytes,
        })
    } else {
        None
    };

    let mcp = if protocol == CompiledProtocol::Mcp {
        let cfg = ep.mcp.as_ref();
        let versions: Vec<McpProtocolVersionIr> = match cfg.and_then(|c| c.versions.as_deref()) {
            Some(list) if !list.is_empty() => {
                let mut parsed: Vec<McpProtocolVersionIr> = list
                    .iter()
                    .filter_map(|v| parse_mcp_version_ir(v))
                    .collect();
                parsed.sort();
                parsed.dedup();
                if parsed.is_empty() {
                    vec![map_mcp_version(DEFAULT_MCP_PROTOCOL_VERSION)]
                } else {
                    parsed
                }
            }
            _ => vec![map_mcp_version(DEFAULT_MCP_PROTOCOL_VERSION)],
        };
        let max_body_bytes = cfg
            .map(|c| c.max_body_bytes)
            .filter(|&b| b > 0)
            .unwrap_or(DEFAULT_L7_MAX_BODY_BYTES);
        let strict_tool_names = cfg.and_then(|c| c.strict_tool_names).unwrap_or(true);
        let allow_all_known_mcp_methods = cfg
            .and_then(|c| c.allow_all_known_mcp_methods)
            .unwrap_or(false);
        Some(McpConfigIr {
            versions,
            max_body_bytes,
            strict_tool_names,
            allow_all_known_mcp_methods,
        })
    } else {
        None
    };

    let json_rpc_max_body_bytes = if protocol == CompiledProtocol::JsonRpc {
        Some(
            ep.json_rpc
                .as_ref()
                .map(|c| c.max_body_bytes)
                .filter(|&b| b > 0)
                .unwrap_or(DEFAULT_L7_MAX_BODY_BYTES),
        )
    } else {
        None
    };

    let rules = ep.rules.iter().map(|r| convert_l7_allow(&r.allow)).collect();
    let deny_rules = ep.deny_rules.iter().map(convert_l7_deny).collect();

    Some(EndpointIr {
        id: format!("{policy_key}:{ep_idx}"),
        policy_key: policy_key.to_owned(),
        policy_name: policy_name.to_owned(),
        host,
        ports,
        path_selector,
        specificity_score,
        allowed_ips,
        protocol,
        enforcement,
        access,
        allow_encoded_slash: ep.allow_encoded_slash,
        forward_request_id: ep.forward_request_id,
        forward_trace_context: ep.forward_trace_context,
        credential_binding_provider: ep
            .credential_binding
            .as_ref()
            .map(|b| b.provider.trim().to_owned()),
        request_body_credential_rewrite: ep.request_body_credential_rewrite,
        allow_uninspected_credentials: ep.allow_uninspected_credentials,
        allow_plaintext_credentials: ep.allow_plaintext_credentials,
        credential_signing,
        graphql,
        mcp,
        json_rpc_max_body_bytes,
        rules,
        deny_rules,
        binaries: binaries.to_vec(),
    })
}

fn convert_l7_allow(allow: &L7Allow) -> L7MatcherIr {
    L7MatcherIr {
        method: (!allow.method.is_empty()).then(|| allow.method.clone()),
        path: (!allow.path.is_empty()).then(|| allow.path.clone()),
        command: (!allow.command.is_empty()).then(|| allow.command.clone()),
        query: convert_query_map(&allow.query),
        operation_type: parse_graphql_op_type(&allow.operation_type),
        operation_name: (!allow.operation_name.is_empty()).then(|| allow.operation_name.clone()),
        fields: (!allow.fields.is_empty()).then(|| allow.fields.clone()),
        tool: allow.tool.as_ref().map(convert_query_matcher),
        params: convert_params_map(&allow.params),
    }
}

fn convert_l7_deny(deny: &L7DenyRule) -> L7MatcherIr {
    L7MatcherIr {
        method: (!deny.method.is_empty()).then(|| deny.method.clone()),
        path: (!deny.path.is_empty()).then(|| deny.path.clone()),
        command: (!deny.command.is_empty()).then(|| deny.command.clone()),
        query: convert_query_map(&deny.query),
        operation_type: parse_graphql_op_type(&deny.operation_type),
        operation_name: (!deny.operation_name.is_empty()).then(|| deny.operation_name.clone()),
        fields: (!deny.fields.is_empty()).then(|| deny.fields.clone()),
        tool: deny.tool.as_ref().map(convert_query_matcher),
        params: convert_params_map(&deny.params),
    }
}

fn convert_query_matcher(matcher: &QueryMatcher) -> StringOrAnyIr {
    match matcher {
        QueryMatcher::Glob(s) => StringOrAnyIr::Exact(s.clone()),
        QueryMatcher::Any(any) => StringOrAnyIr::Any {
            any: any.any.clone(),
        },
    }
}

fn convert_query_map(
    map: &BTreeMap<String, QueryMatcher>,
) -> Option<BTreeMap<String, StringOrAnyIr>> {
    if map.is_empty() {
        return None;
    }
    Some(
        map.iter()
            .map(|(k, v)| (k.clone(), convert_query_matcher(v)))
            .collect(),
    )
}

fn convert_param_value(param: &ParameterMatcher) -> serde_json::Value {
    match param {
        ParameterMatcher::Matcher(QueryMatcher::Glob(s)) => serde_json::Value::String(s.clone()),
        ParameterMatcher::Matcher(QueryMatcher::Any(any)) => {
            serde_json::json!({ "any": any.any })
        }
        ParameterMatcher::Object(map) => {
            let mut obj = serde_json::Map::new();
            for (k, v) in map {
                obj.insert(k.clone(), convert_param_value(v));
            }
            serde_json::Value::Object(obj)
        }
    }
}

fn convert_params_map(
    map: &BTreeMap<String, ParameterMatcher>,
) -> Option<BTreeMap<String, serde_json::Value>> {
    if map.is_empty() {
        return None;
    }
    Some(
        map.iter()
            .map(|(k, v)| (k.clone(), convert_param_value(v)))
            .collect(),
    )
}

fn parse_graphql_op_type(raw: &str) -> Option<GraphqlOperationTypeIr> {
    match raw {
        "query" => Some(GraphqlOperationTypeIr::Query),
        "mutation" => Some(GraphqlOperationTypeIr::Mutation),
        "subscription" => Some(GraphqlOperationTypeIr::Subscription),
        "*" => Some(GraphqlOperationTypeIr::Any),
        _ => None,
    }
}

fn parse_mcp_version_ir(raw: &str) -> Option<McpProtocolVersionIr> {
    match raw {
        "2025-03-26" => Some(McpProtocolVersionIr::V2025_03_26),
        "2025-06-18" => Some(McpProtocolVersionIr::V2025_06_18),
        "2025-11-25" => Some(McpProtocolVersionIr::V2025_11_25),
        "2026-07-28" => Some(McpProtocolVersionIr::V2026_07_28),
        _ => None,
    }
}

fn map_mcp_version(v: McpProtocolVersion) -> McpProtocolVersionIr {
    match v.as_str() {
        "2025-03-26" => McpProtocolVersionIr::V2025_03_26,
        "2025-06-18" => McpProtocolVersionIr::V2025_06_18,
        "2026-07-28" => McpProtocolVersionIr::V2026_07_28,
        _ => McpProtocolVersionIr::V2025_11_25,
    }
}

fn sanitize_app_name(raw: &str) -> String {
    let mut cleaned = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            cleaned.push(ch);
            prev_dash = false;
        } else if !prev_dash && !cleaned.is_empty() {
            cleaned.push('-');
            prev_dash = true;
        }
    }
    while cleaned.ends_with('-') {
        cleaned.pop();
    }
    if cleaned.len() > 63 {
        cleaned.truncate(63);
        while cleaned.ends_with('-') {
            cleaned.pop();
        }
    }
    if cleaned.is_empty() {
        "openshell-sandbox".to_owned()
    } else {
        cleaned
    }
}

fn sanitize_env_key(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.trim().to_ascii_uppercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "OPENSHELL_SECRET".to_owned()
    } else {
        out
    }
}

fn federated_note(provider: FederatedProviderKind) -> &'static str {
    match provider {
        FederatedProviderKind::Aws => {
            "Configure AWS IAM OIDC trust for https://oidc.cloudflare.com/accounts/<ACCOUNT_ID>/federated and set role_arn + region."
        }
        FederatedProviderKind::GoogleCloud => {
            "Configure GCP Workload Identity Federation pool/provider and set audience + service_account_email."
        }
        FederatedProviderKind::Anthropic => {
            "Configure Anthropic OIDC federation rule and set organization_id, federation_rule_id, and workspace_id."
        }
        FederatedProviderKind::OpenAi => {
            "Configure OpenAI OIDC federation rule and set organization_id and project_id."
        }
    }
}
