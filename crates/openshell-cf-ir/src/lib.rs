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

        // Deterministic policy hash for identical inputs, distinct when federated/credential bindings differ
        let ir_repeat = compile_policy_yaml(SRE_POLICY, &[AWS_PROVIDER], &CompileOptions::default())
            .expect("repeat compilation should succeed");
        assert_eq!(ir.policy_hash, ir_repeat.policy_hash);
        assert_ne!(ir.policy_hash, fed_ir.policy_hash);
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

    #[test]
    fn marks_dns_allowed_ips_unsupported_and_excludes_from_ir() {
        let yaml = r#"
version: 1
network_policies:
  pinned:
    endpoints:
      - host: api.pinned.example.com
        port: 443
        protocol: rest
        enforcement: enforce
        access: read-only
        allowed_ips: ["8.8.8.0/24"]
    binaries:
      - path: "/**"
"#;
        let strict_ir =
            compile_policy_yaml(yaml, &[], &CompileOptions::default()).expect("compile strict");
        assert!(!strict_ir.compatibility.compatible);
        assert_eq!(strict_ir.endpoints.len(), 0);
        assert!(strict_ir.compatibility.findings.iter().any(|f| {
            f.id == "dns-allowed-ips-unsupported-pinned-0"
                && f.tier == CompatibilityTier::Unsupported
        }));

        let be_ir = compile_policy_yaml(
            yaml,
            &[],
            &CompileOptions {
                mode: TranslationMode::BestEffort,
                ..CompileOptions::default()
            },
        )
        .expect("compile best-effort");
        assert!(be_ir.compatibility.compatible);
        // Even in best-effort mode, un-enforceable allowed_ips endpoints stay excluded (fail-closed)
        assert_eq!(be_ir.endpoints.len(), 0);
    }

    #[test]
    fn specificity_score_ranks_deeper_wildcards_and_prevents_path_overflow() {
        let shallow = compute_specificity_score(Some("**.example.com"), "/**");
        let deeper = compute_specificity_score(Some("**.sub.example.com"), "/**");
        let single = compute_specificity_score(Some("*.sub.example.com"), "/**");
        let exact = compute_specificity_score(Some("api.sub.example.com"), "/**");

        assert!(deeper > shallow, "**.sub.example.com must outrank **.example.com");
        assert!(single > deeper, "*.sub.example.com must outrank **.sub.example.com");
        assert!(exact > single, "exact host must outrank single-label wildcard");

        let huge_path = format!("/{}", "segment/".repeat(500));
        let wildcard_long_path = compute_specificity_score(Some("*.sub.example.com"), &huge_path);
        assert!(
            exact > wildcard_long_path,
            "long path selector on wildcard host must never overflow exact host tier"
        );
    }

    #[test]
    fn rejects_cross_endpoint_conflicts_and_narrowing_weakening() {
        let conflict_yaml = r#"
version: 1
network_policies:
  pol_a:
    endpoints:
      - host: api.example.com
        port: 443
        protocol: rest
        enforcement: enforce
        access: read-only
    binaries:
      - path: "/**"
  pol_b:
    endpoints:
      - host: api.example.com
        port: 443
        protocol: rest
        enforcement: audit
        access: read-only
    binaries:
      - path: "/**"
"#;
        let Err(CompileError::PolicyValidation(violations)) =
            compile_policy_yaml(conflict_yaml, &[], &CompileOptions::default())
        else {
            panic!("expected endpoint_conflict_enforcement");
        };
        assert!(
            violations
                .iter()
                .any(|v| v.code == "endpoint_conflict_enforcement")
        );

        let weaken_yaml = r#"
version: 1
network_policies:
  broad:
    endpoints:
      - host: api.example.com
        port: 443
        protocol: rest
        enforcement: enforce
        access: read-only
    binaries:
      - path: "/**"
  narrow:
    endpoints:
      - host: api.example.com
        port: 443
        path: /v1/**
        protocol: rest
        enforcement: audit
        access: read-only
    binaries:
      - path: "/**"
"#;
        let Err(CompileError::PolicyValidation(weaken_violations)) =
            compile_policy_yaml(weaken_yaml, &[], &CompileOptions::default())
        else {
            panic!("expected narrower_weakens_enforcement");
        };
        assert!(
            weaken_violations
                .iter()
                .any(|v| v.code == "narrower_weakens_enforcement")
        );
    }

    #[test]
    fn provider_parser_rejects_unknown_fields_duplicates_and_alias_bombs() {
        let unknown_field = "id: acme\nunknown_extra: true\n";
        assert!(parse_provider_profile_yaml(unknown_field).is_err());

        let unknown_cred_field = "id: acme\ncredentials:\n  - name: tok\n    env_vars: [TOK]\n    mystery: 1\n";
        assert!(parse_provider_profile_yaml(unknown_cred_field).is_err());

        let duplicate_key = "id: acme\ndescription: first\ndescription: second\n";
        assert!(parse_provider_profile_yaml(duplicate_key).is_err());

        let alias_bomb = "\
id: acme
annotations:
  a: &a [x, x, x, x, x, x, x, x, x, x]
  b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
  c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
  d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
";
        assert!(parse_provider_profile_yaml(alias_bomb).is_err());
    }

    #[test]
    fn hot_reload_diff_and_ir_canonicalize_fs_order_and_default_process() {
        let yaml_a = "
version: 1
filesystem_policy:
  read_only: [/usr, /etc, /usr]
  read_write: [/workspace, /tmp]
network_policies: {}
";
        let yaml_b = "
version: 1
filesystem_policy:
  read_only: [/etc, /usr]
  read_write: [/tmp, /workspace]
process:
  run_as_user: sandbox
  run_as_group: sandbox
network_policies: {}
";
        let doc_a = parse_policy_yaml(yaml_a).expect("parse a");
        let doc_b = parse_policy_yaml(yaml_b).expect("parse b");
        assert_eq!(validate_hot_reload_diff(&doc_a, &doc_b).len(), 0);

        let ir_a = compile_policy_yaml(yaml_a, &[], &CompileOptions::default()).expect("ir a");
        let ir_b = compile_policy_yaml(yaml_b, &[], &CompileOptions::default()).expect("ir b");
        assert_eq!(ir_a.immutable_startup, ir_b.immutable_startup);
        assert_eq!(ir_a.immutable_startup.filesystem.read_only, vec!["/etc", "/usr"]);
    }

    #[test]
    fn validates_tls_skip_signing_bad_host_chars_ipv6_private_mcp_globs_and_gql_persisted_denies() {
        assert!(is_private_ip_or_cidr("::ffff:10.0.0.1"));
        assert!(is_private_ip_or_cidr("::ffff:172.16.5.1"));
        assert!(is_private_ip_or_cidr("::ffff:192.168.1.1"));
        assert!(is_private_ip_or_cidr("::ffff:100.64.0.1"));
        assert!(!is_private_ip_or_cidr("::ffff:8.8.8.8"));
        assert!(host_pattern_matches("api.example.com", "api.example.com."));
        assert!(is_builtin_middleware("content-guard-v2"));

        let bad_yaml = r#"
version: 1
network_policies:
  bad_hosts:
    endpoints:
      - host: "api?.example.com"
        port: 443
      - host: "skip.example.com"
        port: 443
        tls: skip
        credential_signing: sigv4
        signing_service: s3
      - host: mcp.example.com
        port: 443
        protocol: mcp
        enforcement: enforce
        rules:
          - allow:
              method: "resources/*"
      - host: gql.example.com
        port: 443
        protocol: graphql
        enforcement: enforce
        persisted_queries: allow_registered
        graphql_persisted_queries:
          hash1:
            operation_type: query
        rules:
          - allow:
              operation_type: query
              fields: [viewer]
        deny_rules:
          - operation_type: query
            fields: [secretField]
            operation_name: SecretOp
    binaries:
      - path: "/**"
"#;
        let Err(CompileError::PolicyValidation(violations)) =
            compile_policy_yaml(bad_yaml, &[], &CompileOptions::default())
        else {
            panic!("expected validation errors");
        };
        let codes: Vec<&str> = violations.iter().map(|v| v.code.as_str()).collect();
        assert!(codes.contains(&"invalid_host_wildcard"));
        assert!(codes.contains(&"tls_skip_restriction"));
        assert!(codes.contains(&"mcp_invalid_method_glob"));
        assert!(codes.contains(&"graphql_persisted_missing_fields"));
        assert!(codes.contains(&"graphql_persisted_missing_operation_name"));
    }

    #[test]
    fn reports_empty_binaries_fail_closed_finding() {
        let yaml = "
version: 1
network_policies:
  no_bins:
    endpoints:
      - host: api.example.com
        port: 443
        protocol: rest
        enforcement: enforce
        access: read-only
";
        let ir = compile_policy_yaml(yaml, &[], &CompileOptions::default()).expect("compile");
        assert!(ir.compatibility.findings.iter().any(|f| f.id == "binaries-empty-deny-no_bins"));
        assert_eq!(ir.endpoints[0].binaries.len(), 0);
    }

    #[test]
    fn c6_rejects_provider_null_mappings_and_tagged_or_persisted_empty_graphql_fields() {
        let null_map = "\
id: acme
endpoints:
  - host: api.example.com
    port: 443
    graphql: null
";
        assert!(
            parse_provider_profile_yaml(null_map).is_err(),
            "null YAML mapping value must be rejected"
        );

        let tagged_empty_fields = "\
id: acme
endpoints:
  - host: api.example.com
    port: 443
    protocol: graphql
    rules:
      - allow:
          operation_type: query
          fields: !List []
";
        let err = parse_provider_profile_yaml(tagged_empty_fields)
            .expect_err("tagged empty GraphQL fields must be rejected");
        assert!(err.to_string().contains("fields"), "unexpected error: {err}");

        let persisted_empty_fields = "\
id: acme
endpoints:
  - host: api.example.com
    port: 443
    protocol: graphql
    graphql_persisted_queries:
      GetViewer:
        operation_type: query
        fields: []
";
        let err = parse_provider_profile_yaml(persisted_empty_fields)
            .expect_err("empty GraphQL persisted query fields must be rejected");
        assert!(err.to_string().contains("fields"), "unexpected error: {err}");
    }

    #[test]
    fn h9_allow_plaintext_credentials_never_suppresses_https_intercepts() {
        let policy = r#"
version: 1
network_policies:
  dual_443:
    endpoints:
      - host: api.example.com
        port: 443
        protocol: rest
        access: read-only
        allow_plaintext_credentials: true
    binaries:
      - path: "/**"
  custom_8443:
    endpoints:
      - host: custom.example.com
        port: 8443
        protocol: rest
        access: read-only
        allow_plaintext_credentials: true
    binaries:
      - path: "/**"
"#;
        let exact_opts = CompileOptions {
            enable_hot_reload: false,
            ..CompileOptions::default()
        };
        let exact_ir = compile_policy_yaml(policy, &[], &exact_opts).expect("compile exact");
        let exact_pairs: Vec<(InterceptKind, Option<&str>)> = exact_ir
            .intercepts
            .iter()
            .map(|i| (i.kind, i.target.as_deref()))
            .collect();
        assert!(exact_pairs.contains(&(InterceptKind::Https, Some("api.example.com"))));
        assert!(exact_pairs.contains(&(InterceptKind::Http, Some("api.example.com:443"))));
        assert!(exact_pairs.contains(&(InterceptKind::Https, Some("custom.example.com:8443"))));
        assert!(exact_pairs.contains(&(InterceptKind::Http, Some("custom.example.com:8443"))));

        let wildcard_ir =
            compile_policy_yaml(policy, &[], &CompileOptions::default()).expect("compile wildcard");
        let wildcard_pairs: Vec<(InterceptKind, Option<&str>)> = wildcard_ir
            .intercepts
            .iter()
            .map(|i| (i.kind, i.target.as_deref()))
            .collect();
        assert!(wildcard_pairs.contains(&(InterceptKind::Https, Some("*"))));
        assert!(wildcard_pairs.contains(&(InterceptKind::Https, Some("*:8443"))));
        assert!(wildcard_pairs.contains(&(InterceptKind::AllHttp, None)));
        assert!(wildcard_pairs.contains(&(InterceptKind::Http, Some("api.example.com:443"))));
        assert!(wildcard_pairs.contains(&(InterceptKind::Http, Some("custom.example.com:8443"))));
    }

    #[test]
    fn h10_hardens_validator_against_dot_root_empty_any_tls_skip_overlap_and_numeric_tlds() {
        let dot_root = r"
version: 1
filesystem_policy:
  read_write:
    - /.
    - /./
network_policies: {}
";
        let Err(CompileError::PolicyValidation(violations)) =
            compile_policy_yaml(dot_root, &[], &CompileOptions::default())
        else {
            panic!("expected policy validation error for /.");
        };
        assert_eq!(
            violations
                .iter()
                .filter(|v| v.code == "overly_broad_path")
                .count(),
            2
        );

        let empty_any = r"
version: 1
network_policies:
  rest_ep:
    endpoints:
      - host: api.example.com
        port: 443
        protocol: rest
        rules:
          - allow:
              method: GET
              path: /v1/**
              query:
                filter:
                  any: []
  mcp_ep:
    endpoints:
      - host: mcp.example.com
        port: 443
        protocol: mcp
        rules:
          - allow:
              method: tools/call
              tool:
                any: []
        deny_rules:
          - method: tools/call
            params:
              nested:
                mode:
                  any: []
";
        let Err(CompileError::PolicyValidation(violations)) =
            compile_policy_yaml(empty_any, &[], &CompileOptions::default())
        else {
            panic!("expected empty_any_matcher validation errors");
        };
        assert_eq!(
            violations
                .iter()
                .filter(|v| v.code == "empty_any_matcher")
                .count(),
            3
        );

        let wildcard_tls_skip = r#"
version: 1
network_middlewares:
  guard:
    middleware: openshell/regex
    order: 1
    on_error: " fail_closed "
    endpoints:
      include:
        - api.example.com
network_policies:
  raw:
    endpoints:
      - host: "*.example.com"
        port: 443
        tls: " skip "
"#;
        let Err(CompileError::PolicyValidation(violations)) =
            compile_policy_yaml(wildcard_tls_skip, &[], &CompileOptions::default())
        else {
            panic!("expected middleware_tls_skip_conflict");
        };
        assert!(
            violations
                .iter()
                .any(|v| v.code == "middleware_tls_skip_conflict")
        );

        for bad_host in ["127.1", "2852039166", "0x7f000001", "0177.0.0.1"] {
            assert!(
                validate_host_wildcard(bad_host).is_err(),
                "{bad_host} must be rejected by validate_host_wildcard"
            );
        }
    }

    #[test]
    fn h3_and_h11_set_image_key_and_reject_unsafe_compile_options() {
        let ir = compile_policy_yaml(SRE_POLICY, &[AWS_PROVIDER], &CompileOptions::default())
            .expect("compile default sre");
        assert_eq!(ir.container.image_key.as_deref(), Some("sandbox"));

        for (label, opts) in [
            (
                "image newline injection",
                CompileOptions {
                    image: Some("debian:trixie-slim\nRUN id".to_owned()),
                    ..CompileOptions::default()
                },
            ),
            (
                "workdir newline injection",
                CompileOptions {
                    workdir: Some("/workspace\nRUN id".to_owned()),
                    ..CompileOptions::default()
                },
            ),
            (
                "workdir relative path",
                CompileOptions {
                    workdir: Some("workspace".to_owned()),
                    ..CompileOptions::default()
                },
            ),
            (
                "workdir traversal",
                CompileOptions {
                    workdir: Some("/workspace/../etc".to_owned()),
                    ..CompileOptions::default()
                },
            ),
            (
                "dockerfile control char",
                CompileOptions {
                    dockerfile: Some("./Dockerfile\r\nEVIL".to_owned()),
                    ..CompileOptions::default()
                },
            ),
        ] {
            let err = compile_policy_yaml(SRE_POLICY, &[], &opts)
                .expect_err(&format!("{label} must fail"));
            assert!(
                matches!(err, CompileError::InvalidOption(_)),
                "{label}: expected InvalidOption, got {err:?}"
            );
        }
    }
}
