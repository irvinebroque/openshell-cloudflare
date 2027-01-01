// SPDX-License-Identifier: Apache-2.0

//! Honest OpenShell-to-Cloudflare Containers compatibility analyzer and
//! 128-entry egress intercept budget planner.

use std::collections::{BTreeMap, BTreeSet};

use openshell_policy_schema::{LandlockCompatibility, NetworkEndpoint, PolicyDocument};

use crate::ir::{
    BoundCredentialIr, CompatibilityFindingIr, CompatibilityReportIr, CompatibilitySummaryIr,
    CompatibilityTier, InterceptBudgetIr, InterceptKind, InterceptPlanIr, InterceptStrategy,
    MAX_CLOUDFLARE_INTERCEPT_ENTRIES, TranslationMode,
};
use crate::validate::{is_ip_literal, is_private_ip_or_cidr};

/// Options controlling compatibility analysis and intercept planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompatOptions {
    pub mode: TranslationMode,
    pub allow_vm_scoped_binaries: bool,
    pub enable_hot_reload: bool,
}

impl Default for CompatOptions {
    fn default() -> Self {
        Self {
            mode: TranslationMode::Strict,
            allow_vm_scoped_binaries: false,
            enable_hot_reload: true,
        }
    }
}

/// Planned Cloudflare Container egress intercept registrations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedInterceptPlan {
    pub strategy: InterceptStrategy,
    pub intercepts: Vec<InterceptPlanIr>,
    pub used_entries: usize,
    pub max_entries: usize,
}

/// Built-in middleware identifiers supported natively in-process by
/// `@openshell/cloudflare-runtime`.
#[must_use]
pub fn is_builtin_middleware(middleware_name: &str) -> bool {
    let lower = middleware_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "openshell/regex" | "content-guard" | "openshell/content-guard"
    ) || lower.starts_with("openshell/regex")
        || lower.starts_with("openshell/content-guard")
        || lower.starts_with("content-guard")
}

/// Returns `true` if the endpoint can be intercepted and enforced over
/// Cloudflare Containers' GA HTTP/HTTPS outbound `WorkerEntrypoint`.
///
/// Endpoints returning `false` (`tcp`, `tls: skip`, `websocket`, `sql`,
/// IP-literal hosts, hostless endpoints, or endpoints with `allowed_ips`
/// restrictions that Workers `fetch()` cannot verify) are reported as
/// `unsupported` and excluded from `PolicyIR.endpoints`.
#[must_use]
pub fn is_http_interceptable_endpoint(ep: &NetworkEndpoint) -> bool {
    let proto = ep.protocol.trim();
    if matches!(proto, "tcp" | "websocket" | "sql") {
        return false;
    }
    if ep.tls.trim() == "skip" {
        return false;
    }
    let host = ep.host.trim();
    if host.is_empty() || is_ip_literal(host) {
        return false;
    }
    if !ep.allowed_ips.is_empty() {
        return false;
    }
    true
}

/// Compute deterministic Cloudflare Containers egress intercept registrations
/// while accounting for the 128-entry shared container limit and first-match
/// precedence ordering.
#[must_use]
pub fn compute_intercept_registrations(
    doc: &PolicyDocument,
    options: CompatOptions,
) -> ComputedInterceptPlan {
    struct TargetItem {
        policy_key: String,
        host: String,
        port: u16,
        needs_http: bool,
        needs_https: bool,
    }

    let all_policy_keys: Vec<String> = doc.network_policies.keys().cloned().collect();

    let mut supported: Vec<TargetItem> = Vec::new();
    let mut has_wildcard_host = false;

    for (policy_key, rule) in &doc.network_policies {
        for ep in &rule.endpoints {
            if !is_http_interceptable_endpoint(ep) {
                continue;
            }
            let host = ep.host.trim().to_ascii_lowercase();
            if host.contains('*') {
                has_wildcard_host = true;
            }
            let is_host_internal = host == "host.openshell.internal";
            for port in ep.effective_ports() {
                // `allow_plaintext_credentials: true` permits plaintext HTTP alongside
                // TLS, but MUST NOT suppress HTTPS interception on port 443 or custom TLS ports.
                let needs_http = port == 80 || is_host_internal || ep.allow_plaintext_credentials;
                let needs_https = port != 80 && !is_host_internal;
                supported.push(TargetItem {
                    policy_key: policy_key.clone(),
                    host: host.clone(),
                    port,
                    needs_http,
                    needs_https,
                });
            }
        }
    }

    let strategy = if options.enable_hot_reload || has_wildcard_host {
        InterceptStrategy::Wildcard
    } else {
        InterceptStrategy::Exact
    };

    let mut intercepts: Vec<InterceptPlanIr> = Vec::new();

    match strategy {
        InterceptStrategy::Wildcard => {
            // Register specific non-default ports FIRST to preserve first-match precedence.
            let mut extra_http: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut extra_https_ports: BTreeMap<u16, BTreeSet<String>> = BTreeMap::new();

            for item in &supported {
                // `AllHttp` covers HTTP on port 80; `Https("*")` covers HTTPS on port 443.
                if item.needs_http && item.port != 80 {
                    extra_http
                        .entry(format!("{}:{}", item.host, item.port))
                        .or_default()
                        .insert(item.policy_key.clone());
                }
                if item.needs_https && item.port != 443 {
                    extra_https_ports
                        .entry(item.port)
                        .or_default()
                        .insert(item.policy_key.clone());
                }
            }

            for (target, keys) in extra_http {
                intercepts.push(InterceptPlanIr {
                    kind: InterceptKind::Http,
                    target: Some(target),
                    entries_used: 2,
                    policy_keys: keys.into_iter().collect(),
                });
            }

            for (port, keys) in extra_https_ports {
                intercepts.push(InterceptPlanIr {
                    kind: InterceptKind::Https,
                    target: Some(format!("*:{port}")),
                    entries_used: 2,
                    policy_keys: keys.into_iter().collect(),
                });
            }

            intercepts.push(InterceptPlanIr {
                kind: InterceptKind::AllHttp,
                target: None,
                entries_used: 2,
                policy_keys: all_policy_keys.clone(),
            });
            intercepts.push(InterceptPlanIr {
                kind: InterceptKind::Https,
                target: Some("*".to_owned()),
                entries_used: 2,
                policy_keys: all_policy_keys,
            });
        }
        InterceptStrategy::Exact => {
            let mut exact_map: BTreeMap<(InterceptKind, String), BTreeSet<String>> = BTreeMap::new();
            for item in &supported {
                if item.needs_http {
                    let target = if item.port == 80 {
                        item.host.clone()
                    } else {
                        format!("{}:{}", item.host, item.port)
                    };
                    exact_map
                        .entry((InterceptKind::Http, target))
                        .or_default()
                        .insert(item.policy_key.clone());
                }
                if item.needs_https {
                    let target = if item.port == 443 {
                        item.host.clone()
                    } else {
                        format!("{}:{}", item.host, item.port)
                    };
                    exact_map
                        .entry((InterceptKind::Https, target))
                        .or_default()
                        .insert(item.policy_key.clone());
                }
            }

            for ((kind, target), keys) in exact_map {
                intercepts.push(InterceptPlanIr {
                    kind,
                    target: Some(target),
                    entries_used: 2,
                    policy_keys: keys.into_iter().collect(),
                });
            }
        }
    }

    let used_entries: usize = intercepts.iter().map(|i| usize::from(i.entries_used)).sum();

    ComputedInterceptPlan {
        strategy,
        intercepts,
        used_entries,
        max_entries: MAX_CLOUDFLARE_INTERCEPT_ENTRIES,
    }
}

/// Analyze a composed `PolicyDocument` and bound credentials for honest
/// Cloudflare Containers compatibility (`native` / `degraded` / `unsupported`).
#[must_use]
pub fn analyze_compatibility(
    doc: &PolicyDocument,
    credentials: &[BoundCredentialIr],
    options: CompatOptions,
) -> (CompatibilityReportIr, ComputedInterceptPlan) {
    let mut findings: Vec<CompatibilityFindingIr> = Vec::new();

    // 1. Native platform baselines
    findings.push(CompatibilityFindingIr {
        id: "isolation-firecracker-vm".to_owned(),
        tier: CompatibilityTier::Native,
        feature: "Sandbox VM Isolation".to_owned(),
        policy_path: "$".to_owned(),
        summary: "Each sandbox runs inside a dedicated microVM managed by a SQLite-backed Durable Object.".to_owned(),
        cloudflare_mechanism: "Cloudflare Containers (`scheduling_policy: durable_object`)".to_owned(),
        remediation: None,
    });

    findings.push(CompatibilityFindingIr {
        id: "egress-default-deny-dns".to_owned(),
        tier: CompatibilityTier::Native,
        feature: "Default-Deny Egress & DNS Exfiltration Block".to_owned(),
        policy_path: "network_policies".to_owned(),
        summary: "Direct internet access and external DNS resolution are disabled; only intercepted HTTP/HTTPS flows reach the policy handler.".to_owned(),
        cloudflare_mechanism: "`ctx.container.start({ enableInternet: false })` + synthetic local DNS".to_owned(),
        remediation: None,
    });

    if options.enable_hot_reload {
        findings.push(CompatibilityFindingIr {
            id: "policy-hot-reload".to_owned(),
            tier: CompatibilityTier::Native,
            feature: "Live Policy Hot-Reload".to_owned(),
            policy_path: "network_policies".to_owned(),
            summary: "Network policy and middleware updates take effect atomically without restarting the running container VM.".to_owned(),
            cloudflare_mechanism: "Wildcard `interceptAllOutboundHttp` + `interceptOutboundHttps('*')` with DO SQLite policy store".to_owned(),
            remediation: None,
        });
    }

    findings.push(CompatibilityFindingIr {
        id: "observability-ocsf-v1-8-0".to_owned(),
        tier: CompatibilityTier::Native,
        feature: "OCSF v1.8.0 Audit Telemetry".to_owned(),
        policy_path: "$".to_owned(),
        summary: "Structured OCSF v1.8.0 events (HTTP Activity 4002, Detection Findings 2004, Config State 5019) are emitted for every decision.".to_owned(),
        cloudflare_mechanism: "`@openshell/cloudflare-runtime` OCSF emitter + Workers Observability logs".to_owned(),
        remediation: None,
    });

    // 2. Filesystem policy & Landlock
    let landlock_compat = doc
        .landlock
        .as_ref()
        .map_or(LandlockCompatibility::BestEffort, |l| l.compatibility.clone());

    match landlock_compat {
        LandlockCompatibility::HardRequirement => {
            if options.mode == TranslationMode::Strict {
                findings.push(CompatibilityFindingIr {
                    id: "landlock-hard-requirement-enosys".to_owned(),
                    tier: CompatibilityTier::Unsupported,
                    feature: "Landlock Hard Requirement".to_owned(),
                    policy_path: "landlock.compatibility".to_owned(),
                    summary: "Cloudflare Containers' microVM kernel returns ENOSYS for Landlock syscalls; `landlock.compatibility: hard_requirement` cannot be enforced.".to_owned(),
                    cloudflare_mechanism: "Dedicated microVM boundary (Landlock unavailable in guest kernel)".to_owned(),
                    remediation: Some("Set `landlock.compatibility: best_effort` or compile with `--mode best-effort` to rely on dedicated microVM isolation + opportunistic Landlock.".to_owned()),
                });
            } else {
                findings.push(CompatibilityFindingIr {
                    id: "landlock-hard-requirement-degraded".to_owned(),
                    tier: CompatibilityTier::Degraded,
                    feature: "Landlock Hard Requirement (Degraded)".to_owned(),
                    policy_path: "landlock.compatibility".to_owned(),
                    summary: "The guest kernel returns ENOSYS for Landlock. Best-effort mode relies on a dedicated microVM and a non-root bootstrap.".to_owned(),
                    cloudflare_mechanism: "Dedicated microVM isolation + `openshell-bootstrap.sh` capability drop + opportunistic Landlock probe".to_owned(),
                    remediation: Some("Update policy to `landlock.compatibility: best_effort` if guest-kernel Landlock is not strictly required.".to_owned()),
                });
            }
        }
        LandlockCompatibility::BestEffort => {
            findings.push(CompatibilityFindingIr {
                id: "filesystem-landlock-best-effort".to_owned(),
                tier: CompatibilityTier::Degraded,
                feature: "Filesystem Policy & Landlock (`best_effort`)".to_owned(),
                policy_path: "filesystem_policy".to_owned(),
                summary: "Cloudflare's microVM kernel currently lacks Landlock ABI v3+ (ENOSYS) and `durable_object` `exec()` retains root capabilities. Isolation relies on the dedicated microVM boundary, non-root entrypoint (`setpriv`), and opportunistic Landlock probing.".to_owned(),
                cloudflare_mechanism: "Dedicated microVM boundary + non-root `openshell-bootstrap.sh` + opportunistic Landlock check".to_owned(),
                remediation: Some("Treat the dedicated microVM as the primary isolation boundary. Keep host secrets outside the container.".to_owned()),
            });
        }
    }

    // 3. Process identity
    if doc.process.is_some() {
        findings.push(CompatibilityFindingIr {
            id: "process-identity-exec-caps".to_owned(),
            tier: CompatibilityTier::Degraded,
            feature: "Process Identity (`run_as_user` / `run_as_group`)".to_owned(),
            policy_path: "process".to_owned(),
            summary: "Under Cloudflare's `durable_object` scheduling policy, `ctx.container.exec()` processes retain root Linux capabilities regardless of `user`. The generated bootstrap drops all capabilities via `setpriv` for PID 1 workloads.".to_owned(),
            cloudflare_mechanism: "`openshell-bootstrap.sh` (`setpriv --inh-caps=-all --bounding-set=-all --no-new-privs`)".to_owned(),
            remediation: Some("Use the dedicated microVM as the security boundary and invoke sandboxed commands through the bootstrap wrapper when capability dropping is required.".to_owned()),
        });
    }

    // 4. Network policies, binaries, protocols, SSRF/private IPs
    let mut has_native_l7 = false;
    let mut has_sigv4 = false;

    for (policy_key, rule) in &doc.network_policies {
        let rule_path = format!("network_policies.{policy_key}");

        // Binary identity binding check
        if rule.binaries.is_empty() {
            if !rule.endpoints.is_empty() {
                findings.push(CompatibilityFindingIr {
                    id: format!("binaries-empty-deny-{policy_key}"),
                    tier: CompatibilityTier::Native,
                    feature: "Empty Binary List (`binaries: []` Fail-Closed)".to_owned(),
                    policy_path: format!("{rule_path}.binaries"),
                    summary: format!(
                        "Policy '{policy_key}' declares no binaries (`binaries: []`). Matching upstream OpenShell semantics, an empty binaries list authorizes no processes and fails closed."
                    ),
                    cloudflare_mechanism: "Runtime denies requests matching endpoints with empty `binaries`".to_owned(),
                    remediation: Some("Add `binaries: [{ path: '/**' }]` if all processes inside the sandbox VM should be allowed to reach this policy's endpoints.".to_owned()),
                });
            }
        } else {
            let has_match_all = rule.binaries.iter().any(|b| b.path == "/**");
            if has_match_all {
                findings.push(CompatibilityFindingIr {
                    id: format!("binaries-wildcard-{policy_key}"),
                    tier: CompatibilityTier::Native,
                    feature: "Wildcard Binary Binding (`/**`)".to_owned(),
                    policy_path: format!("{rule_path}.binaries"),
                    summary: format!(
                        "Policy '{policy_key}' authorizes all binaries ('/**'), matching Cloudflare Containers' VM-scoped egress interception."
                    ),
                    cloudflare_mechanism: "VM-scoped `WorkerEntrypoint` outbound interception".to_owned(),
                    remediation: None,
                });
            } else {
                let paths: Vec<&str> = rule.binaries.iter().map(|b| b.path.as_str()).collect();
                let joined = paths.join(", ");
                if options.allow_vm_scoped_binaries || options.mode == TranslationMode::BestEffort {
                    findings.push(CompatibilityFindingIr {
                        id: format!("binaries-vm-scoped-{policy_key}"),
                        tier: CompatibilityTier::Degraded,
                        feature: "Per-Binary Identity Binding (Degraded to VM Scope)".to_owned(),
                        policy_path: format!("{rule_path}.binaries"),
                        summary: format!(
                            "Policy '{policy_key}' restricts egress to specific binaries ({joined}), but Cloudflare Containers intercepts traffic at the VM network boundary without Linux PID/TOFU binary attribution."
                        ),
                        cloudflare_mechanism: "VM-scoped outbound interception (all processes in VM share policy)".to_owned(),
                        remediation: Some("Isolate untrusted workloads into separate Durable Object sandboxes if per-binary egress separation is required.".to_owned()),
                    });
                } else {
                    findings.push(CompatibilityFindingIr {
                        id: format!("binaries-unsupported-{policy_key}"),
                        tier: CompatibilityTier::Unsupported,
                        feature: "Per-Binary Identity Binding".to_owned(),
                        policy_path: format!("{rule_path}.binaries"),
                        summary: format!(
                            "Policy '{policy_key}' restricts egress to specific binaries ({joined}), which cannot be enforced per-process on Cloudflare Containers."
                        ),
                        cloudflare_mechanism: "Unavailable (egress interception runs outside VM without PID/binary TOFU)".to_owned(),
                        remediation: Some("Pass `--allow-vm-scoped-binaries` or `--mode best-effort` to opt into VM-scoped enforcement, or set `binaries: [{ path: '/**' }]`.".to_owned()),
                    });
                }
            }
        }

        for (idx, ep) in rule.endpoints.iter().enumerate() {
            let ep_path = format!("{rule_path}.endpoints[{idx}]");
            let proto = ep.protocol.trim();
            let host = ep.host.trim();

            if !ep.credential_signing.trim().is_empty() {
                has_sigv4 = true;
            }

            if proto == "tcp" {
                findings.push(CompatibilityFindingIr {
                    id: format!("protocol-tcp-{policy_key}-{idx}"),
                    tier: CompatibilityTier::Unsupported,
                    feature: "Transparent Native TCP (`protocol: tcp`)".to_owned(),
                    policy_path: format!("{ep_path}.protocol"),
                    summary: format!(
                        "Endpoint '{host}' uses raw TCP ('protocol: tcp'), which is not supported by Cloudflare Containers GA outbound HTTP/HTTPS interception."
                    ),
                    cloudflare_mechanism: "Blocked when `enableInternet: false` (`interceptOutboundTcp` is experimental/not GA)".to_owned(),
                    remediation: Some("Expose the backend over HTTPS/REST or wait for Cloudflare GA TCP egress / Workers VPC support.".to_owned()),
                });
                continue;
            }

            if ep.tls.trim() == "skip" {
                findings.push(CompatibilityFindingIr {
                    id: format!("tls-skip-{policy_key}-{idx}"),
                    tier: CompatibilityTier::Unsupported,
                    feature: "TLS Passthrough (`tls: skip`)".to_owned(),
                    policy_path: format!("{ep_path}.tls"),
                    summary: format!(
                        "Endpoint '{host}' sets 'tls: skip', but Cloudflare `interceptOutboundHttps` always terminates TLS using an ephemeral per-container CA."
                    ),
                    cloudflare_mechanism: "Unavailable (no raw TLS passthrough on outbound intercepts)".to_owned(),
                    remediation: Some("Remove `tls: skip` so Cloudflare can inspect HTTPS traffic with its ephemeral CA.".to_owned()),
                });
                continue;
            }

            if proto == "websocket" {
                findings.push(CompatibilityFindingIr {
                    id: format!("protocol-websocket-{policy_key}-{idx}"),
                    tier: CompatibilityTier::Unsupported,
                    feature: "Outbound WebSocket Inspection (`protocol: websocket`)".to_owned(),
                    policy_path: format!("{ep_path}.protocol"),
                    summary: format!(
                        "Endpoint '{host}' configures outbound WebSocket L7 inspection, which is unsupported on Cloudflare Containers outbound HTTP/HTTPS intercepts."
                    ),
                    cloudflare_mechanism: "Outbound intercepts handle HTTP/HTTPS request-response only".to_owned(),
                    remediation: Some("Use HTTP/SSE/REST endpoints for outbound agent traffic, or bridge via a Workers binding.".to_owned()),
                });
                continue;
            }

            if proto == "sql" {
                findings.push(CompatibilityFindingIr {
                    id: format!("protocol-sql-{policy_key}-{idx}"),
                    tier: CompatibilityTier::Unsupported,
                    feature: "Wire-Level SQL Inspection (`protocol: sql`)".to_owned(),
                    policy_path: format!("{ep_path}.protocol"),
                    summary: format!(
                        "Endpoint '{host}' configures wire-level SQL protocol inspection, which requires raw TCP interception unavailable on Cloudflare Containers."
                    ),
                    cloudflare_mechanism: "Unavailable (HTTP/HTTPS outbound interception only)".to_owned(),
                    remediation: Some("Access databases through Cloudflare D1, Hyperdrive, or an HTTPS REST/GraphQL API.".to_owned()),
                });
                continue;
            }

            let private_ips: Vec<&str> = ep
                .allowed_ips
                .iter()
                .map(String::as_str)
                .filter(|ip| is_private_ip_or_cidr(ip))
                .collect();
            if !private_ips.is_empty() {
                let target_label = if host.is_empty() { "(hostless)" } else { host };
                findings.push(CompatibilityFindingIr {
                    id: format!("private-allowed-ips-{policy_key}-{idx}"),
                    tier: CompatibilityTier::Unsupported,
                    feature: "Private Network `allowed_ips` (RFC1918/ULA)".to_owned(),
                    policy_path: format!("{ep_path}.allowed_ips"),
                    summary: format!(
                        "Endpoint '{target_label}' targets private IP range(s) ({}), which Cloudflare Workers `fetch()` blocks with HTTP 530 (error 1016).",
                        private_ips.join(", ")
                    ),
                    cloudflare_mechanism: "Blocked by Workers `fetch()` SSRF guard (requires Workers VPC binding)".to_owned(),
                    remediation: Some("Configure a Cloudflare Workers VPC Service / Tunnel binding for private network targets.".to_owned()),
                });
                continue;
            }

            if !host.is_empty() && is_ip_literal(host) {
                findings.push(CompatibilityFindingIr {
                    id: format!("ip-literal-host-{policy_key}-{idx}"),
                    tier: CompatibilityTier::Unsupported,
                    feature: "IP-Literal Destination Host".to_owned(),
                    policy_path: format!("{ep_path}.host"),
                    summary: format!(
                        "Endpoint uses bare IP literal '{host}'. Cloudflare `interceptOutboundHttps` requires TLS SNI hostnames and Workers `fetch()` blocks direct IP literals (HTTP 403 error 1003)."
                    ),
                    cloudflare_mechanism: "Blocked by TLS SNI requirement and Workers `fetch()` IP-literal restriction".to_owned(),
                    remediation: Some("Replace the IP literal with a DNS hostname.".to_owned()),
                });
                continue;
            }

            if host.is_empty() {
                findings.push(CompatibilityFindingIr {
                    id: format!("hostless-endpoint-{policy_key}-{idx}"),
                    tier: CompatibilityTier::Unsupported,
                    feature: "Hostless IP-Only Endpoint".to_owned(),
                    policy_path: ep_path,
                    summary: "Hostless endpoints relying solely on `allowed_ips` cannot be matched via TLS SNI or fetched by direct IP in Cloudflare Workers.".to_owned(),
                    cloudflare_mechanism: "Unavailable on Workers `fetch()` without a hostname".to_owned(),
                    remediation: Some("Specify an explicit DNS `host` on the endpoint.".to_owned()),
                });
                continue;
            }

            if !ep.allowed_ips.is_empty() {
                findings.push(CompatibilityFindingIr {
                    id: format!("dns-allowed-ips-unsupported-{policy_key}-{idx}"),
                    tier: CompatibilityTier::Unsupported,
                    feature: "DNS Endpoint `allowed_ips` Enforcement".to_owned(),
                    policy_path: format!("{ep_path}.allowed_ips"),
                    summary: format!(
                        "Endpoint '{host}' constrains resolved destination IPs via `allowed_ips` ({}), which Cloudflare Workers `fetch()` cannot inspect or enforce after DNS resolution.",
                        ep.allowed_ips.join(", ")
                    ),
                    cloudflare_mechanism: "Unavailable (Workers `fetch()` does not expose resolved destination IP addresses)".to_owned(),
                    remediation: Some("Remove `allowed_ips` if DNS hostname allowlisting suffices, or route via a Cloudflare Workers VPC / Tunnel binding.".to_owned()),
                });
                continue;
            }

            has_native_l7 = true;
        }
    }

    if has_native_l7 {
        findings.push(CompatibilityFindingIr {
            id: "l7-http-inspection".to_owned(),
            tier: CompatibilityTier::Native,
            feature: "HTTP/HTTPS L7 Inspection (REST / GraphQL / MCP / JSON-RPC)".to_owned(),
            policy_path: "network_policies".to_owned(),
            summary: "HTTP/HTTPS endpoints, L7 allow/deny rules, access presets, and protocol parsers execute natively inside the outbound Worker.".to_owned(),
            cloudflare_mechanism: "`OpenShellOutboundHandler` (`WorkerEntrypoint`) with `redirect: 'manual'`".to_owned(),
            remediation: None,
        });
    }

    // 5. Credentials & SigV4 / Federated OIDC
    if !credentials.is_empty() || has_sigv4 {
        let has_federated = credentials.iter().any(|c| c.federated_provider.is_some());
        let feature = if has_federated {
            "Credential Brokering, SigV4 & Federated OIDC"
        } else if has_sigv4 {
            "Credential Placeholder Brokering & AWS SigV4 Re-Signing"
        } else {
            "Credential Placeholder Brokering"
        };
        let mechanism = if has_federated {
            "Workers Secrets + Cloudflare Federated Credentials (OIDC) + `OpenShellOutboundHandler`"
        } else {
            "Workers Secrets + `OpenShellOutboundHandler` placeholder resolver"
        };
        findings.push(CompatibilityFindingIr {
            id: "credentials-brokering".to_owned(),
            tier: CompatibilityTier::Native,
            feature: feature.to_owned(),
            policy_path: "credentials".to_owned(),
            summary: "Only opaque OpenShell placeholders are injected into the container; real secrets stay in Workers Secrets or Cloudflare Federated Credentials and are resolved strictly for bound endpoints.".to_owned(),
            cloudflare_mechanism: mechanism.to_owned(),
            remediation: None,
        });
    }

    // 6. Network middlewares
    for (mw_key, mw) in &doc.network_middlewares {
        let mw_path = format!("network_middlewares.{mw_key}");
        if is_builtin_middleware(&mw.middleware) {
            findings.push(CompatibilityFindingIr {
                id: format!("middleware-builtin-{mw_key}"),
                tier: CompatibilityTier::Native,
                feature: format!("Built-in Network Middleware ({})", mw.middleware),
                policy_path: mw_path,
                summary: format!(
                    "Middleware '{mw_key}' ({}) runs natively in-process inside the outbound Worker pipeline.",
                    mw.middleware
                ),
                cloudflare_mechanism: "`OpenShellOutboundHandler` built-in regex / content-guard middleware stage".to_owned(),
                remediation: None,
            });
        } else {
            let on_error = if mw.on_error.is_empty() {
                "fail_closed"
            } else {
                mw.on_error.as_str()
            };
            if on_error == "fail_closed" && options.mode == TranslationMode::Strict {
                findings.push(CompatibilityFindingIr {
                    id: format!("middleware-external-{mw_key}"),
                    tier: CompatibilityTier::Unsupported,
                    feature: format!("External Network Middleware ({})", mw.middleware),
                    policy_path: mw_path,
                    summary: format!(
                        "External middleware '{}' is configured with 'on_error: fail_closed' and cannot be invoked without a custom Workers Service Binding.",
                        mw.middleware
                    ),
                    cloudflare_mechanism: "Unavailable by default (external gRPC supervisor middleware)".to_owned(),
                    remediation: Some("Use built-in `openshell/regex` / `content-guard`, configure `on_error: fail_open`, or compile with `--mode best-effort` and wire a Service Binding.".to_owned()),
                });
            } else {
                findings.push(CompatibilityFindingIr {
                    id: format!("middleware-external-degraded-{mw_key}"),
                    tier: CompatibilityTier::Degraded,
                    feature: format!("External Network Middleware ({})", mw.middleware),
                    policy_path: mw_path,
                    summary: format!(
                        "External middleware '{}' ({on_error}) is bypassed unless wired to a custom Cloudflare Service Binding.",
                        mw.middleware
                    ),
                    cloudflare_mechanism: "Pass-through stub in `OpenShellOutboundHandler` (emits OCSF warning)".to_owned(),
                    remediation: Some("Implement the middleware as a Cloudflare Worker and bind it via a Service Binding.".to_owned()),
                });
            }
        }
    }

    // 7. 128-entry shared intercept budget check
    let intercept_plan = compute_intercept_registrations(doc, options);
    let budget_exceeded = intercept_plan.used_entries > MAX_CLOUDFLARE_INTERCEPT_ENTRIES;
    if budget_exceeded {
        findings.push(CompatibilityFindingIr {
            id: "intercept-budget-exceeded".to_owned(),
            tier: CompatibilityTier::Unsupported,
            feature: "Cloudflare Egress Intercept Entry Budget".to_owned(),
            policy_path: "network_policies".to_owned(),
            summary: format!(
                "Policy requires {} egress intercept entries, exceeding Cloudflare Containers' hard limit of {MAX_CLOUDFLARE_INTERCEPT_ENTRIES} entries per container.",
                intercept_plan.used_entries
            ),
            cloudflare_mechanism: "Hard `workerd` platform limit (128 shared entries per container)".to_owned(),
            remediation: Some("Reduce the number of distinct hosts/ports or enable wildcard interception (`enable_hot_reload: true`).".to_owned()),
        });
    }

    let summary = CompatibilitySummaryIr {
        native: findings
            .iter()
            .filter(|f| f.tier == CompatibilityTier::Native)
            .count(),
        degraded: findings
            .iter()
            .filter(|f| f.tier == CompatibilityTier::Degraded)
            .count(),
        unsupported: findings
            .iter()
            .filter(|f| f.tier == CompatibilityTier::Unsupported)
            .count(),
    };

    let compatible = if budget_exceeded {
        false
    } else if options.mode == TranslationMode::Strict {
        summary.unsupported == 0
    } else {
        true
    };

    let report = CompatibilityReportIr {
        compatible,
        summary,
        intercept_budget: InterceptBudgetIr {
            strategy: intercept_plan.strategy,
            used_entries: intercept_plan.used_entries,
            max_entries: MAX_CLOUDFLARE_INTERCEPT_ENTRIES,
        },
        findings,
    };

    (report, intercept_plan)
}
