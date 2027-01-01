// SPDX-License-Identifier: Apache-2.0

//! `openshell-cf-ir` — NVIDIA `OpenShell` policy parser, semantic validator,
//! Cloudflare Containers compatibility analyzer, and canonical `PolicyIR` v1
//! compiler.

pub mod compat;
pub mod ir;
pub mod plan;
pub mod provider;
pub mod validate;

pub use compat::{
    CompatOptions, ComputedInterceptPlan, analyze_compatibility, compute_intercept_registrations,
    is_builtin_middleware, is_http_interceptable_endpoint,
};
pub use ir::*;
pub use plan::{
    CLOUDFLARE_EPHEMERAL_CA_PATH, CompileError, CompileOptions, DEFAULT_COMPATIBILITY_DATE,
    DEFAULT_INACTIVITY_TIMEOUT_MS, DEFAULT_L7_MAX_BODY_BYTES, MAX_INACTIVITY_TIMEOUT_MS,
    SYSTEM_CA_BUNDLE_PATH, compile_policy_document, compile_policy_yaml, compute_policy_hash,
    compute_specificity_score, map_resources_to_instance,
};
pub use provider::{
    PLACEHOLDER_PREFIX, PROVIDER_ALIAS_MARKER, PROVIDER_RULE_NAME_PREFIX, ProviderBinaryEntry,
    ProviderCredentialSpec, ProviderDiscovery, ProviderParseError, ProviderProfile,
    canonical_placeholder, default_alias_prefix, detect_federated_provider, is_reserved_env_key,
    is_valid_provider_id, parse_auth_style, parse_provider_profile_yaml,
    provider_alias_placeholder, revision_placeholder, stable_handle_placeholder,
    validate_provider_profile,
};
pub use validate::{
    BLOCKED_CONTROL_PLANE_PORTS, IpOrCidr, MAX_FILESYSTEM_PATHS, MAX_MIDDLEWARE_CONFIGS,
    MAX_MIDDLEWARE_SELECTOR_PATTERNS, MAX_PATH_LENGTH, MAX_SANDBOX_UID, MIN_SANDBOX_UID,
    PolicyViolation, host_pattern_matches, is_always_blocked_ssrf_ip_or_cidr, is_ip_literal,
    is_private_ip_or_cidr, is_valid_sandbox_identity, parse_ip_or_cidr, parse_policy_yaml,
    validate_endpoint, validate_host_wildcard, validate_hot_reload_diff, validate_policy,
};

#[cfg(test)]
mod tests {
    use super::*;

    const SRE_POLICY: &str = include_str!("../../../examples/sre-agent/policy.yaml");
    const AWS_PROVIDER: &str = include_str!("../../../examples/providers/aws.yaml");
    const GITHUB_PROVIDER: &str = include_str!("../../../examples/providers/github.yaml");
    const GITHUB_READONLY_POLICY: &str =
        include_str!("../../../examples/github-readonly/policy.yaml");
    const REDIS_TCP_STRICT_POLICY: &str =
        include_str!("../../../examples/redis-tcp-strict/policy.yaml");

    #[test]
    fn compiles_sre_agent_with_aws_provider_strict_and_federated() {
        let ir = compile_policy_yaml(SRE_POLICY, &[AWS_PROVIDER], &CompileOptions::default())
            .expect("sre-agent + aws should compile cleanly");

        assert_eq!(ir.ir_version, 1);
        assert_eq!(ir.policy_hash.len(), 64);
        assert!(ir.policy_hash.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(ir.compatibility.compatible);
        assert_eq!(ir.compatibility.summary.unsupported, 0);
        assert_eq!(ir.endpoints.len(), 3);
        assert_eq!(ir.middlewares.len(), 1);
        assert_eq!(ir.credentials.len(), 3);
        assert_eq!(
            ir.secrets_required,
            vec!["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]
        );
        assert_eq!(ir.federated_credentials.len(), 0);
        assert_eq!(ir.container.ca_trust_mode, CaTrustMode::DirectWildcard);
        assert!(!ir.container.enable_internet);
        assert!(!ir.container.ssh_enabled);

        // Verify AWS credentials are bound to bedrock_inference endpoint
        for cred in &ir.credentials {
            assert!(cred.endpointless);
            assert_eq!(cred.bound_endpoint_ids, vec!["bedrock_inference:0"]);
        }

        // Now with federated credentials enabled
        let fed_opts = CompileOptions {
            use_federated_credentials: true,
            ..CompileOptions::default()
        };
        let fed_ir = compile_policy_yaml(SRE_POLICY, &[AWS_PROVIDER], &fed_opts)
            .expect("federated compilation should succeed");
        assert_eq!(fed_ir.secrets_required.len(), 0);
        assert_eq!(fed_ir.federated_credentials.len(), 1);
        assert_eq!(fed_ir.federated_credentials[0].binding, "AWS_FED");
        assert_eq!(
            fed_ir.federated_credentials[0].provider,
            FederatedProviderKind::Aws
        );

        // Deterministic policy hash
        assert_eq!(ir.policy_hash, fed_ir.policy_hash);
    }

    #[test]
    fn compiles_github_readonly_strict_vs_vm_scoped_binaries() {
        // Strict without allow_vm_scoped_binaries => incompatible (specific binary /usr/bin/curl)
        let strict_ir = compile_policy_yaml(GITHUB_READONLY_POLICY, &[], &CompileOptions::default())
            .expect("should parse and analyze");
        assert!(!strict_ir.compatibility.compatible);
        assert_eq!(strict_ir.compatibility.summary.unsupported, 1);
        assert!(
            strict_ir
                .compatibility
                .findings
                .iter()
                .any(|f| f.id == "binaries-unsupported-github_api"
                    && f.tier == CompatibilityTier::Unsupported)
        );

        // With allow_vm_scoped_binaries => compatible in strict mode (degraded finding)
        let opts = CompileOptions {
            allow_vm_scoped_binaries: true,
            enable_hot_reload: false,
            ..CompileOptions::default()
        };
        let vm_ir = compile_policy_yaml(GITHUB_READONLY_POLICY, &[], &opts)
            .expect("should compile with allow_vm_scoped_binaries");
        assert!(vm_ir.compatibility.compatible);
        assert_eq!(vm_ir.compatibility.intercept_budget.strategy, InterceptStrategy::Exact);
        assert_eq!(vm_ir.compatibility.intercept_budget.used_entries, 2);
        assert_eq!(vm_ir.container.ca_trust_mode, CaTrustMode::MergedOsBundle);
        assert_eq!(
            vm_ir.container.trust_env.get("SSL_CERT_FILE").map(String::as_str),
            Some(SYSTEM_CA_BUNDLE_PATH)
        );
        assert_eq!(
            vm_ir
                .container
                .trust_env
                .get("NODE_EXTRA_CA_CERTS")
                .map(String::as_str),
            Some(CLOUDFLARE_EPHEMERAL_CA_PATH)
        );
    }

    #[test]
    fn redis_tcp_strict_fails_closed_and_filters_endpoints_out_of_ir() {
        let strict_ir =
            compile_policy_yaml(REDIS_TCP_STRICT_POLICY, &[], &CompileOptions::default())
                .expect("should parse valid OpenShell TCP policy");
        assert!(!strict_ir.compatibility.compatible);
        assert_eq!(strict_ir.endpoints.len(), 0);
        assert!(
            strict_ir
                .compatibility
                .findings
                .iter()
                .any(|f| f.id == "protocol-tcp-redis-0" && f.tier == CompatibilityTier::Unsupported)
        );

        let best_effort_opts = CompileOptions {
            mode: TranslationMode::BestEffort,
            ..CompileOptions::default()
        };
        let be_ir = compile_policy_yaml(REDIS_TCP_STRICT_POLICY, &[], &best_effort_opts)
            .expect("best-effort compilation should succeed");
        assert!(be_ir.compatibility.compatible);
        assert_eq!(be_ir.endpoints.len(), 0);
    }

    #[test]
    fn composes_endpoint_bearing_github_provider() {
        let base_policy = "version: 1\nnetwork_policies: {}\n";
        let opts = CompileOptions {
            allow_vm_scoped_binaries: true,
            ..CompileOptions::default()
        };
        let ir = compile_policy_yaml(base_policy, &[GITHUB_PROVIDER], &opts)
            .expect("should compose github provider");
        assert!(ir.compatibility.compatible);
        assert_eq!(ir.endpoints.len(), 3);
        // More specific /graphql path must rank ahead of wildcard /** on api.github.com
        assert_eq!(ir.endpoints[0].path_selector, "/graphql");
        assert_eq!(ir.endpoints[0].protocol, CompiledProtocol::Graphql);
        assert_eq!(ir.credentials.len(), 2);
        assert_eq!(
            ir.container.placeholder_env.get("GITHUB_TOKEN").map(String::as_str),
            Some("openshell:resolve:env:GITHUB_TOKEN")
        );
    }

    #[test]
    fn rejects_invalid_filesystem_and_process_policies() {
        let bad_fs = r#"
version: 1
filesystem_policy:
  read_only:
    - relative/path
    - /etc/../shadow
  read_write:
    - /
process:
  run_as_user: "0"
  run_as_group: "root"
"#;
        let Err(CompileError::PolicyValidation(violations)) =
            compile_policy_yaml(bad_fs, &[], &CompileOptions::default())
        else {
            panic!("expected policy validation error");
        };
        let codes: Vec<&str> = violations.iter().map(|v| v.code.as_str()).collect();
        assert!(codes.contains(&"relative_path"));
        assert!(codes.contains(&"path_traversal"));
        assert!(codes.contains(&"overly_broad_path"));
        assert!(codes.contains(&"invalid_process_identity"));
    }

    #[test]
    fn rejects_ssrf_control_plane_wildcards_and_provider_prefix() {
        let bad_net = r#"
version: 1
network_policies:
  _provider_spoof:
    endpoints:
      - host: 169.254.169.254
        port: 6443
      - host: "*.com"
        port: 443
        tls: terminate
      - host: api.example.com
        port: 443
        protocol: sql
        enforcement: enforce
        rules:
          - allow:
              command: SELECT
      - host: aws.example.com
        port: 443
        protocol: rest
        access: read-only
        credential_signing: sigv4:body
        request_body_credential_rewrite: true
        rules:
          - allow:
              method: GET
              path: /**
"#;
        let Err(CompileError::PolicyValidation(violations)) =
            compile_policy_yaml(bad_net, &[], &CompileOptions::default())
        else {
            panic!("expected validation error");
        };
        let codes: Vec<&str> = violations.iter().map(|v| v.code.as_str()).collect();
        assert!(codes.contains(&"reserved_provider_prefix"));
        assert!(codes.contains(&"ssrf_blocked_ip"));
        assert!(codes.contains(&"blocked_control_plane_port"));
        assert!(codes.contains(&"invalid_host_wildcard"));
        assert!(codes.contains(&"invalid_tls_value"));
        assert!(codes.contains(&"sql_audit_only"));
        assert!(codes.contains(&"access_rules_mutually_exclusive"));
        assert!(codes.contains(&"missing_signing_service"));
        assert!(codes.contains(&"sigv4_body_rewrite_conflict"));
    }

    #[test]
    fn validates_middleware_tls_skip_conflict_and_limits() {
        let yaml = "
version: 1
network_middlewares:
  guard:
    middleware: openshell/regex
    order: 1
    on_error: fail_closed
    endpoints:
      include:
        - raw.example.com
network_policies:
  raw:
    endpoints:
      - host: raw.example.com
        port: 443
        tls: skip
";
        let Err(CompileError::PolicyValidation(violations)) =
            compile_policy_yaml(yaml, &[], &CompileOptions::default())
        else {
            panic!("expected middleware_tls_skip_conflict");
        };
        assert!(
            violations
                .iter()
                .any(|v| v.code == "middleware_tls_skip_conflict")
        );
    }

    #[test]
    fn validates_hot_reload_diff_on_immutable_sections() {
        let current = parse_policy_yaml(SRE_POLICY).expect("parse current");
        let mut same_startup = current.clone();
        same_startup.network_policies.clear();
        assert_eq!(validate_hot_reload_diff(&current, &same_startup).len(), 0);

        let mut changed_startup = current.clone();
        changed_startup.process.as_mut().unwrap().run_as_user = "1001".to_owned();
        changed_startup.landlock.as_mut().unwrap().compatibility =
            openshell_policy_schema::LandlockCompatibility::HardRequirement;
        changed_startup
            .filesystem_policy
            .as_mut()
            .unwrap()
            .read_write
            .push("/extra".to_owned());

        let diff_violations = validate_hot_reload_diff(&current, &changed_startup);
        assert_eq!(diff_violations.len(), 3);
    }

    #[test]
    fn enforces_128_entry_cloudflare_intercept_budget() {
        let mut yaml = String::from("version: 1\nnetwork_policies:\n");
        for i in 0..65 {
            use std::fmt::Write as _;
            let _ = writeln!(
                yaml,
                "  svc_{i}:\n    endpoints:\n      - host: svc-{i}.example.com\n        port: 443\n        protocol: rest\n        access: read-only\n    binaries:\n      - path: \"/**\""
            );
        }

        // Exact strategy: 65 hosts * 2 entries = 130 > 128 => incompatible even in best-effort
        let exact_opts = CompileOptions {
            mode: TranslationMode::BestEffort,
            enable_hot_reload: false,
            ..CompileOptions::default()
        };
        let exact_ir = compile_policy_yaml(&yaml, &[], &exact_opts).expect("compile exact");
        assert!(!exact_ir.compatibility.compatible);
        assert_eq!(exact_ir.compatibility.intercept_budget.used_entries, 130);
        assert_eq!(exact_ir.compatibility.intercept_budget.max_entries, 128);
        assert!(
            exact_ir
                .compatibility
                .findings
                .iter()
                .any(|f| f.id == "intercept-budget-exceeded")
        );

        // Wildcard strategy: collapses to 4 entries (all-http + https *) => compatible!
        let wildcard_ir =
            compile_policy_yaml(&yaml, &[], &CompileOptions::default()).expect("compile wildcard");
        assert!(wildcard_ir.compatibility.compatible);
        assert_eq!(wildcard_ir.compatibility.intercept_budget.used_entries, 4);
    }

    #[test]
    fn validates_provider_profiles_and_placeholders() {
        let bad_provider = "
id: Bad_ID
credentials:
  - name: token
    env_vars: [v1_SECRET]
    auth_style: path
    path_template: /no-slot-here
";
        let profile = parse_provider_profile_yaml(bad_provider).expect("parse provider yaml");
        let violations = validate_provider_profile(&profile);
        let codes: Vec<&str> = violations.iter().map(|v| v.code.as_str()).collect();
        assert!(codes.contains(&"invalid_provider_id"));
        assert!(codes.contains(&"reserved_env_key"));
        assert!(codes.contains(&"invalid_path_template"));

        assert_eq!(
            canonical_placeholder("OPENAI_API_KEY"),
            "openshell:resolve:env:OPENAI_API_KEY"
        );
        assert_eq!(
            revision_placeholder(3, "OPENAI_API_KEY"),
            "openshell:resolve:env:v3_OPENAI_API_KEY"
        );
        assert_eq!(
            stable_handle_placeholder("openai", "OPENAI_API_KEY"),
            "openshell:resolve:env:sopenai_OPENAI_API_KEY"
        );
        assert_eq!(
            provider_alias_placeholder("sk-", "openshell:resolve:env:OPENAI_API_KEY"),
            "sk-OPENSHELL-RESOLVE-ENV-OPENAI_API_KEY"
        );
    }

    #[test]
    fn maps_cpu_and_memory_to_valid_durable_object_tiers() {
        assert_eq!(
            map_resources_to_instance(&CompileOptions::default()),
            ContainerInstanceIr::Tier(CloudflareInstanceType::Standard1)
        );
        assert_eq!(
            map_resources_to_instance(&CompileOptions {
                cpu: Some(0.0625),
                memory_mib: Some(256),
                ..CompileOptions::default()
            }),
            ContainerInstanceIr::Tier(CloudflareInstanceType::Lite)
        );
        assert_eq!(
            map_resources_to_instance(&CompileOptions {
                cpu: Some(2.0),
                memory_mib: Some(8192),
                ..CompileOptions::default()
            }),
            ContainerInstanceIr::Tier(CloudflareInstanceType::Standard3)
        );
        let custom = map_resources_to_instance(&CompileOptions {
            cpu: Some(6.0),
            memory_mib: Some(16_384),
            ..CompileOptions::default()
        });
        assert_eq!(
            custom,
            ContainerInstanceIr::Custom(CloudflareCustomResources {
                vcpu: 6.0,
                memory_mib: 16_384,
                disk_mb: 24_576,
            })
        );
    }

    #[test]
    fn serializes_ir_matching_schema_keys_without_null_optionals() {
        let ir = compile_policy_yaml(SRE_POLICY, &[AWS_PROVIDER], &CompileOptions::default())
            .expect("compile sre-agent");
        let json_val = serde_json::to_value(&ir).expect("serialize IR");
        let obj = json_val.as_object().expect("IR must be JSON object");

        for required_key in [
            "irVersion",
            "policyHash",
            "generation",
            "appName",
            "compatibilityDate",
            "mode",
            "immutableStartup",
            "container",
            "intercepts",
            "endpoints",
            "middlewares",
            "credentials",
            "secretsRequired",
            "federatedCredentials",
            "compatibility",
        ] {
            assert!(obj.contains_key(required_key), "missing key {required_key}");
        }

        // Round-trip deserialize cleanly
        let roundtrip: PolicyIR = serde_json::from_value(json_val).expect("deserialize IR");
        assert_eq!(roundtrip.policy_hash, ir.policy_hash);
        assert_eq!(roundtrip.endpoints.len(), ir.endpoints.len());
    }
}
