// SPDX-License-Identifier: Apache-2.0

//! Complete `OpenShell` semantic policy validation and startup-immutable
//! hot-reload diff validation built directly on top of upstream
//! `openshell-policy-schema`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path};

use openshell_policy_schema::{
    LandlockCompatibility, NetworkEndpoint, ParameterMatcher, ParseLimits, PolicyDocument,
    QueryMatcher, normalize_path, parse_policy_with_limits,
};
use serde::{Deserialize, Serialize};

use crate::provider::PROVIDER_RULE_NAME_PREFIX;

/// Maximum combined filesystem paths (`read_only` + `read_write`).
pub const MAX_FILESYSTEM_PATHS: usize = 256;

/// Maximum byte length of a single filesystem path.
pub const MAX_PATH_LENGTH: usize = 4096;

/// Minimum non-root numeric sandbox UID/GID.
pub const MIN_SANDBOX_UID: u32 = 1;

/// Maximum non-root numeric sandbox UID/GID (`u32::MAX - 1`).
pub const MAX_SANDBOX_UID: u32 = u32::MAX - 1;

/// Maximum number of `network_middlewares` entries per policy.
pub const MAX_MIDDLEWARE_CONFIGS: usize = 10;

/// Maximum combined `include` + `exclude` selector patterns on a middleware.
pub const MAX_MIDDLEWARE_SELECTOR_PATTERNS: usize = 32;

/// Control-plane TCP ports always blocked for outbound sandbox egress
/// (etcd, Kubernetes API server, kubelet).
pub const BLOCKED_CONTROL_PLANE_PORTS: &[u16] = &[2379, 2380, 6443, 10250, 10255];

/// Single semantic validation violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyViolation {
    pub code: String,
    pub path: String,
    pub message: String,
}

impl PolicyViolation {
    /// Construct a new semantic policy violation.
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            path: path.into(),
            message: message.into(),
        }
    }
}

/// Parse an authored `OpenShell` policy YAML string using the exact upstream
/// `openshell_policy_schema::parse_policy_with_limits` parser.
pub fn parse_policy_yaml(source: &str) -> Result<PolicyDocument, String> {
    parse_policy_with_limits(source, ParseLimits::default()).map_err(|err| format!("{err:#}"))
}

/// Returns `true` if `value` is a valid non-root `OpenShell` sandbox UID/GID
/// (`"sandbox"` or decimal `1..=4294967294`).
#[must_use]
pub fn is_valid_sandbox_identity(value: &str) -> bool {
    if value.is_empty() || value == "sandbox" {
        return true;
    }
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    value
        .parse::<u32>()
        .is_ok_and(|id| (MIN_SANDBOX_UID..=MAX_SANDBOX_UID).contains(&id))
}

/// Returns `true` if `host` parses as an IPv4 or IPv6 literal (with optional
/// `[...]` IPv6 brackets).
#[must_use]
pub fn is_ip_literal(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.parse::<IpAddr>().is_ok()
}

/// Parsed IP or CIDR range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpOrCidr {
    V4 { addr: u32, prefix: u8 },
    V6 { addr: u128, prefix: u8 },
}

/// Parse an exact IP literal or `ip/prefix` CIDR string.
#[must_use]
pub fn parse_ip_or_cidr(raw: &str) -> Option<IpOrCidr> {
    let trimmed = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let prefix: u8 = prefix_part.parse().ok()?;
        let unbracketed = ip_part
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(ip_part);
        match unbracketed.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) if prefix <= 32 => Some(IpOrCidr::V4 {
                addr: u32::from(v4),
                prefix,
            }),
            IpAddr::V6(v6) if prefix <= 128 => Some(IpOrCidr::V6 {
                addr: u128::from(v6),
                prefix,
            }),
            _ => None,
        }
    } else {
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        match unbracketed.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => Some(IpOrCidr::V4 {
                addr: u32::from(v4),
                prefix: 32,
            }),
            IpAddr::V6(v6) => Some(IpOrCidr::V6 {
                addr: u128::from(v6),
                prefix: 128,
            }),
        }
    }
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

fn v4_ranges_overlap(a: u32, pa: u8, b: u32, pb: u8) -> bool {
    let mask = ipv4_mask(pa.min(pb));
    (a & mask) == (b & mask)
}

fn v6_ranges_overlap(a: u128, pa: u8, b: u128, pb: u8) -> bool {
    let mask = ipv6_mask(pa.min(pb));
    (a & mask) == (b & mask)
}

/// Returns `true` if `raw` is an IP or CIDR overlapping `OpenShell`'s
/// always-blocked SSRF ranges (`127.0.0.0/8`, `169.254.0.0/16`, `0.0.0.0/8`,
/// `::1/128`, `fe80::/10`, `::/128`, and IPv4-mapped equivalents).
#[must_use]
pub fn is_always_blocked_ssrf_ip_or_cidr(raw: &str) -> bool {
    let Some(parsed) = parse_ip_or_cidr(raw) else {
        return false;
    };
    match parsed {
        IpOrCidr::V4 { addr, prefix } => {
            let blocked = [
                (u32::from(Ipv4Addr::new(127, 0, 0, 0)), 8u8),
                (u32::from(Ipv4Addr::new(169, 254, 0, 0)), 16u8),
                (u32::from(Ipv4Addr::UNSPECIFIED), 8u8),
            ];
            blocked
                .iter()
                .any(|&(b_addr, b_prefix)| v4_ranges_overlap(addr, prefix, b_addr, b_prefix))
        }
        IpOrCidr::V6 { addr, prefix } => {
            let blocked_v6 = [
                (u128::from(Ipv6Addr::LOCALHOST), 128u8),
                (u128::from(Ipv6Addr::UNSPECIFIED), 128u8),
                (u128::from(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10u8),
                // IPv4-mapped loopback, link-local, unspecified:
                (
                    u128::from(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0)),
                    104u8,
                ),
                (
                    u128::from(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0)),
                    112u8,
                ),
                (
                    u128::from(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0)),
                    104u8,
                ),
            ];
            blocked_v6
                .iter()
                .any(|&(b_addr, b_prefix)| v6_ranges_overlap(addr, prefix, b_addr, b_prefix))
        }
    }
}

/// Returns `true` if `raw` is a private RFC1918 / ULA / CGNAT IP or CIDR
/// (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`,
/// and IPv4-mapped IPv6 equivalents).
#[must_use]
pub fn is_private_ip_or_cidr(raw: &str) -> bool {
    let Some(parsed) = parse_ip_or_cidr(raw) else {
        return false;
    };
    match parsed {
        IpOrCidr::V4 { addr, prefix } => {
            let private_v4 = [
                (u32::from(Ipv4Addr::new(10, 0, 0, 0)), 8u8),
                (u32::from(Ipv4Addr::new(172, 16, 0, 0)), 12u8),
                (u32::from(Ipv4Addr::new(192, 168, 0, 0)), 16u8),
                (u32::from(Ipv4Addr::new(100, 64, 0, 0)), 10u8),
            ];
            private_v4
                .iter()
                .any(|&(p_addr, p_prefix)| v4_ranges_overlap(addr, prefix, p_addr, p_prefix))
        }
        IpOrCidr::V6 { addr, prefix } => {
            let private_v6 = [
                (u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7u8),
                // IPv4-mapped RFC1918 & CGNAT ranges:
                (
                    u128::from(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0)),
                    104u8,
                ),
                (
                    u128::from(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xac10, 0)),
                    108u8,
                ),
                (
                    u128::from(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc0a8, 0)),
                    112u8,
                ),
                (
                    u128::from(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x6440, 0)),
                    106u8,
                ),
            ];
            private_v6
                .iter()
                .any(|&(p_addr, p_prefix)| v6_ranges_overlap(addr, prefix, p_addr, p_prefix))
        }
    }
}

/// Returns `true` if a DNS label matches WHATWG URL Standard's "ends in a number"
/// syntax (all decimal digits or `0x`/`0X` hex), catching non-canonical/shorthand
/// IPv4 literals like `127.1`, `2130706433`, `0x7f000001`, and `0177.0.0.1`.
fn is_whatwg_numeric_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Validate `OpenShell` DNS hostname wildcard rules:
/// - Only valid DNS hostname characters (ASCII alphanumeric, `-`, `_`, `.`, and `*`).
/// - Rejects WHATWG numeric final labels (shorthand/octal/hex/integer IPv4 literals).
/// - At least 3 non-empty labels for wildcards (rejects `*.com`, `api*.com`, `example.*`, `*`, `**`).
/// - `**` is allowed ONLY as the entire first label (`**.example.com`).
/// - `*` may appear within the first label (`*.example.com`, `*-api.example.com`)
///   or as an entire middle label (`api.*.example.com`), never partially inside a
///   non-first label, and never in the final TLD label.
pub fn validate_host_wildcard(host: &str) -> Result<(), String> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*'))
    {
        return Err(format!("invalid host '{trimmed}'"));
    }

    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return Err(format!("host '{trimmed}' contains an empty DNS label"));
    }

    if labels
        .last()
        .is_some_and(|last| is_whatwg_numeric_label(last))
    {
        return Err(format!(
            "host '{trimmed}' ends with a numeric label (shorthand/non-canonical IPv4 literals are rejected)"
        ));
    }

    if !trimmed.contains('*') {
        return Ok(());
    }

    if labels.len() < 3 {
        return Err(format!(
            "wildcard host '{trimmed}' must have at least 3 DNS labels (TLD wildcards like '*.com' are rejected)"
        ));
    }

    let last_idx = labels.len() - 1;
    if labels[last_idx].contains('*') {
        return Err(format!(
            "wildcard host '{trimmed}' cannot place wildcards in the TLD label"
        ));
    }

    for (idx, label) in labels.iter().enumerate() {
        if label.contains("**") {
            if idx != 0 || *label != "**" {
                return Err(format!(
                    "multi-label wildcard '**' in host '{trimmed}' is only allowed as the entire first label"
                ));
            }
        } else if label.contains('*') && idx > 0 && *label != "*" {
            return Err(format!(
                "wildcard '*' in non-first label '{label}' of host '{trimmed}' must occupy the entire label"
            ));
        }
    }

    Ok(())
}

/// Simple DNS host pattern matcher used for middleware `tls: skip` conflict
/// detection (`.`-delimited, case-insensitive, trailing-dot normalized).
#[must_use]
pub fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let target = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat == "*" || pat == "**" || pat == target {
        return true;
    }
    let pat_labels: Vec<&str> = pat.split('.').collect();
    let host_labels: Vec<&str> = target.split('.').collect();

    if let Some(rest) = pat_labels.strip_prefix(&["**"]) {
        if host_labels.len() <= rest.len() {
            return false;
        }
        let suffix = &host_labels[host_labels.len() - rest.len()..];
        return rest
            .iter()
            .zip(suffix.iter())
            .all(|(p, h)| single_label_wildcard_match(p, h));
    }

    if pat_labels.len() != host_labels.len() {
        return false;
    }
    pat_labels
        .iter()
        .zip(host_labels.iter())
        .all(|(p, h)| single_label_wildcard_match(p, h))
}

/// Returns `true` if two DNS host patterns can match at least one common hostname.
#[must_use]
pub fn host_patterns_overlap(pattern_a: &str, pattern_b: &str) -> bool {
    let a = pattern_a.trim().trim_end_matches('.').to_ascii_lowercase();
    let b = pattern_b.trim().trim_end_matches('.').to_ascii_lowercase();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == "*" || a == "**" || b == "*" || b == "**" || a == b {
        return true;
    }
    if host_pattern_matches(&a, &b) || host_pattern_matches(&b, &a) {
        return true;
    }

    let labels_a: Vec<&str> = a.split('.').collect();
    let labels_b: Vec<&str> = b.split('.').collect();
    let multi_a = labels_a.strip_prefix(&["**"]);
    let multi_b = labels_b.strip_prefix(&["**"]);

    match (multi_a, multi_b) {
        (Some(tail_a), Some(tail_b)) => {
            let shared = tail_a.len().min(tail_b.len());
            let suf_a = &tail_a[tail_a.len() - shared..];
            let suf_b = &tail_b[tail_b.len() - shared..];
            suf_a
                .iter()
                .zip(suf_b.iter())
                .all(|(la, lb)| single_label_patterns_overlap(la, lb))
        }
        (Some(tail_a), None) => {
            labels_b.len() > tail_a.len()
                && tail_a
                    .iter()
                    .zip(labels_b[labels_b.len() - tail_a.len()..].iter())
                    .all(|(la, lb)| single_label_patterns_overlap(la, lb))
        }
        (None, Some(tail_b)) => {
            labels_a.len() > tail_b.len()
                && labels_a[labels_a.len() - tail_b.len()..]
                    .iter()
                    .zip(tail_b.iter())
                    .all(|(la, lb)| single_label_patterns_overlap(la, lb))
        }
        (None, None) => {
            labels_a.len() == labels_b.len()
                && labels_a
                    .iter()
                    .zip(labels_b.iter())
                    .all(|(la, lb)| single_label_patterns_overlap(la, lb))
        }
    }
}

fn single_label_patterns_overlap(pat_a: &str, pat_b: &str) -> bool {
    if pat_a == "*" || pat_b == "*" || pat_a == pat_b {
        return true;
    }
    let a = pat_a.as_bytes();
    let b = pat_b.as_bytes();
    let mut dp = vec![vec![false; b.len() + 1]; a.len() + 1];
    dp[0][0] = true;
    for i in 0..=a.len() {
        for j in 0..=b.len() {
            if !dp[i][j] {
                continue;
            }
            if i < a.len() && a[i] == b'*' {
                dp[i + 1][j] = true;
                if j < b.len() {
                    dp[i][j + 1] = true;
                }
            }
            if j < b.len() && b[j] == b'*' {
                dp[i][j + 1] = true;
                if i < a.len() {
                    dp[i + 1][j] = true;
                }
            }
            if i < a.len() && j < b.len() && a[i] != b'*' && b[j] != b'*' && a[i] == b[j] {
                dp[i + 1][j + 1] = true;
            }
        }
    }
    dp[a.len()][b.len()]
}

fn single_label_wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == text;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut remainder = text;
    for (idx, part) in parts.iter().enumerate() {
        if idx == 0 {
            let Some(after) = remainder.strip_prefix(part) else {
                return false;
            };
            remainder = after;
        } else if idx == parts.len() - 1 {
            return remainder.ends_with(part);
        } else if !part.is_empty() {
            let Some(pos) = remainder.find(part) else {
                return false;
            };
            remainder = &remainder[pos + part.len()..];
        }
    }
    true
}

/// Validate a parsed authored `PolicyDocument` against all `OpenShell` semantic
/// rules.
#[must_use]
pub fn validate_policy(doc: &PolicyDocument) -> Vec<PolicyViolation> {
    let mut violations = Vec::new();

    if doc.version != 1 {
        violations.push(PolicyViolation::new(
            "unsupported_version",
            "version",
            format!("unsupported policy version {}; expected 1", doc.version),
        ));
    }

    if !doc.endpoint_settings.is_empty() {
        violations.push(PolicyViolation::new(
            "endpoint_settings_not_allowed",
            "endpoint_settings",
            "endpoint_settings is only valid alongside Cedar policies via the API and is rejected in authored YAML policy files",
        ));
    }

    // 1. Filesystem policy validation
    if let Some(ref fs) = doc.filesystem_policy {
        let total = fs.read_only.len() + fs.read_write.len();
        if total > MAX_FILESYSTEM_PATHS {
            violations.push(PolicyViolation::new(
                "too_many_paths",
                "filesystem_policy",
                format!(
                    "filesystem_policy declares {total} paths, exceeding the maximum of {MAX_FILESYSTEM_PATHS}"
                ),
            ));
        }

        for (idx, path_str) in fs.read_only.iter().enumerate() {
            validate_fs_path(
                path_str,
                &format!("filesystem_policy.read_only[{idx}]"),
                false,
                &mut violations,
            );
        }

        for (idx, path_str) in fs.read_write.iter().enumerate() {
            validate_fs_path(
                path_str,
                &format!("filesystem_policy.read_write[{idx}]"),
                true,
                &mut violations,
            );
        }
    }

    // 2. Process identity validation
    if let Some(ref proc_pol) = doc.process {
        if !is_valid_sandbox_identity(&proc_pol.run_as_user) {
            violations.push(PolicyViolation::new(
                "invalid_process_identity",
                "process.run_as_user",
                format!(
                    "invalid process.run_as_user '{}'; expected 'sandbox' or numeric UID in 1..={MAX_SANDBOX_UID}",
                    proc_pol.run_as_user
                ),
            ));
        }
        if !is_valid_sandbox_identity(&proc_pol.run_as_group) {
            violations.push(PolicyViolation::new(
                "invalid_process_identity",
                "process.run_as_group",
                format!(
                    "invalid process.run_as_group '{}'; expected 'sandbox' or numeric GID in 1..={MAX_SANDBOX_UID}",
                    proc_pol.run_as_group
                ),
            ));
        }
    }

    // 3. Network policies validation
    let mut tls_skip_hosts: Vec<String> = Vec::new();
    for (key, rule) in &doc.network_policies {
        let rule_path = format!("network_policies.{key}");
        if key.starts_with(PROVIDER_RULE_NAME_PREFIX) {
            violations.push(PolicyViolation::new(
                "reserved_provider_prefix",
                &rule_path,
                format!(
                    "network policy key '{key}' cannot start with reserved prefix '{PROVIDER_RULE_NAME_PREFIX}'"
                ),
            ));
        }

        for (ep_idx, ep) in rule.endpoints.iter().enumerate() {
            let ep_path = format!("{rule_path}.endpoints[{ep_idx}]");
            validate_endpoint(ep, &ep_path, &mut violations);
            if ep.tls.trim() == "skip" && !ep.host.trim().is_empty() {
                tls_skip_hosts.push(ep.host.trim().to_ascii_lowercase());
            }
        }

        for (b_idx, bin) in rule.binaries.iter().enumerate() {
            if bin.path.trim().is_empty() {
                violations.push(PolicyViolation::new(
                    "empty_binary_path",
                    format!("{rule_path}.binaries[{b_idx}].path"),
                    "binary path must not be empty",
                ));
            }
        }
    }

    validate_cross_endpoint_consistency(&doc.network_policies, &mut violations);

    // 4. Network middlewares validation
    if doc.network_middlewares.len() > MAX_MIDDLEWARE_CONFIGS {
        violations.push(PolicyViolation::new(
            "too_many_middlewares",
            "network_middlewares",
            format!(
                "network_middlewares declares {} entries, exceeding the maximum of {MAX_MIDDLEWARE_CONFIGS}",
                doc.network_middlewares.len()
            ),
        ));
    }

    let mut seen_orders: BTreeMap<i32, String> = BTreeMap::new();
    for (key, mw) in &doc.network_middlewares {
        let mw_path = format!("network_middlewares.{key}");
        if mw.middleware.trim().is_empty() {
            violations.push(PolicyViolation::new(
                "missing_middleware_name",
                format!("{mw_path}.middleware"),
                "network middleware requires a non-empty 'middleware' identifier",
            ));
        }

        if let Some(prev_key) = seen_orders.insert(mw.order, key.clone()) {
            violations.push(PolicyViolation::new(
                "duplicate_middleware_order",
                format!("{mw_path}.order"),
                format!(
                    "middleware '{key}' shares duplicate order {} with '{prev_key}'",
                    mw.order
                ),
            ));
        }

        let trimmed_on_error = mw.on_error.trim();
        let on_error = if trimmed_on_error.is_empty() {
            "fail_closed"
        } else {
            trimmed_on_error
        };
        if on_error != "fail_closed" && on_error != "fail_open" {
            violations.push(PolicyViolation::new(
                "invalid_middleware_on_error",
                format!("{mw_path}.on_error"),
                format!(
                    "invalid middleware on_error '{}'; expected 'fail_closed' or 'fail_open'",
                    mw.on_error
                ),
            ));
        }

        if let Some(ref selector) = mw.endpoints {
            let count = selector.include.len() + selector.exclude.len();
            if count > MAX_MIDDLEWARE_SELECTOR_PATTERNS {
                violations.push(PolicyViolation::new(
                    "too_many_middleware_selectors",
                    format!("{mw_path}.endpoints"),
                    format!(
                        "middleware selector defines {count} patterns, exceeding maximum of {MAX_MIDDLEWARE_SELECTOR_PATTERNS}"
                    ),
                ));
            }
        }

        if on_error == "fail_closed" {
            for skip_host in &tls_skip_hosts {
                if middleware_selects_host(mw.endpoints.as_ref(), skip_host) {
                    violations.push(PolicyViolation::new(
                        "middleware_tls_skip_conflict",
                        &mw_path,
                        format!(
                            "fail_closed middleware '{key}' selects host '{skip_host}' which configures 'tls: skip'"
                        ),
                    ));
                }
            }
        }
    }

    violations
}

fn middleware_selects_host(
    selector: Option<&openshell_policy_schema::MiddlewareEndpointSelector>,
    host: &str,
) -> bool {
    let Some(sel) = selector else {
        return true;
    };
    let included = sel.include.is_empty()
        || sel
            .include
            .iter()
            .any(|pattern| host_patterns_overlap(pattern, host));
    let excluded = sel
        .exclude
        .iter()
        .any(|pattern| host_pattern_matches(pattern, host));
    included && !excluded
}

fn validate_fs_path(
    path_str: &str,
    field_path: &str,
    is_read_write: bool,
    violations: &mut Vec<PolicyViolation>,
) {
    if path_str.is_empty() {
        violations.push(PolicyViolation::new(
            "relative_path",
            field_path,
            "filesystem path must not be empty",
        ));
        return;
    }
    if path_str.len() > MAX_PATH_LENGTH {
        violations.push(PolicyViolation::new(
            "field_too_long",
            field_path,
            format!(
                "filesystem path exceeds maximum length of {MAX_PATH_LENGTH} bytes ({} bytes)",
                path_str.len()
            ),
        ));
    }
    let path = Path::new(path_str);
    if !path.has_root() {
        violations.push(PolicyViolation::new(
            "relative_path",
            field_path,
            format!("filesystem path '{path_str}' must be absolute (start with '/')"),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        violations.push(PolicyViolation::new(
            "path_traversal",
            field_path,
            format!("filesystem path '{path_str}' must not contain parent traversal ('..')"),
        ));
    }
    if is_read_write && (path_str.trim_end_matches('/').is_empty() || normalize_path(path_str) == "/")
    {
        violations.push(PolicyViolation::new(
            "overly_broad_path",
            field_path,
            format!("read_write path '{path_str}' cannot grant write access to root '/'"),
        ));
    }
}

/// Validate a single `NetworkEndpoint` (shared between policy files and
/// provider profiles).
pub fn validate_endpoint(
    ep: &NetworkEndpoint,
    ep_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    let host = ep.host.trim();
    let protocol = ep.protocol.trim();
    let tls = ep.tls.trim();
    let enforcement = ep.enforcement.trim();
    let access = ep.access.trim();

    // Ports check
    let effective_ports = ep.effective_ports();
    if effective_ports.is_empty() {
        violations.push(PolicyViolation::new(
            "missing_port",
            format!("{ep_path}.port"),
            "endpoint must specify a valid 'port' or non-empty 'ports' list (1..=65535)",
        ));
    }
    for &p in &ep.ports {
        if p == 0 {
            violations.push(PolicyViolation::new(
                "invalid_port",
                format!("{ep_path}.ports"),
                "endpoint port must be in 1..=65535 (0 is invalid)",
            ));
        }
    }
    for &p in &effective_ports {
        if BLOCKED_CONTROL_PLANE_PORTS.contains(&p) {
            violations.push(PolicyViolation::new(
                "blocked_control_plane_port",
                format!("{ep_path}.port"),
                format!(
                    "port {p} is a blocked control-plane port (2379/2380/6443/10250/10255)"
                ),
            ));
        }
    }

    // Protocol check
    let valid_protocols = ["", "tcp", "rest", "websocket", "graphql", "sql", "json-rpc", "mcp"];
    if !valid_protocols.contains(&protocol) {
        violations.push(PolicyViolation::new(
            "invalid_protocol",
            format!("{ep_path}.protocol"),
            format!("unsupported protocol '{protocol}'"),
        ));
    }

    // TLS check (only "" or "skip")
    if !tls.is_empty() && tls != "skip" {
        violations.push(PolicyViolation::new(
            "invalid_tls_value",
            format!("{ep_path}.tls"),
            format!(
                "invalid tls value '{tls}'; only empty (auto-terminate) or 'skip' is allowed"
            ),
        ));
    }

    // Enforcement check
    if !enforcement.is_empty() && enforcement != "audit" && enforcement != "enforce" {
        violations.push(PolicyViolation::new(
            "invalid_enforcement",
            format!("{ep_path}.enforcement"),
            format!("invalid enforcement '{enforcement}'; expected 'audit' or 'enforce'"),
        ));
    }

    // Host & IP validation
    if host.is_empty() {
        if ep.allowed_ips.is_empty() {
            violations.push(PolicyViolation::new(
                "missing_host",
                format!("{ep_path}.host"),
                "endpoint must specify 'host' or non-empty 'allowed_ips'",
            ));
        } else if protocol == "tcp" {
            violations.push(PolicyViolation::new(
                "tcp_requires_dns_host",
                format!("{ep_path}.host"),
                "protocol 'tcp' requires a DNS hostname; hostless endpoints are rejected",
            ));
        }
    } else if is_ip_literal(host) {
        if protocol == "tcp" {
            violations.push(PolicyViolation::new(
                "tcp_requires_dns_host",
                format!("{ep_path}.host"),
                format!(
                    "protocol 'tcp' requires a DNS hostname; IP literal '{host}' is rejected"
                ),
            ));
        }
        if is_always_blocked_ssrf_ip_or_cidr(host) {
            violations.push(PolicyViolation::new(
                "ssrf_blocked_ip",
                format!("{ep_path}.host"),
                format!(
                    "host '{host}' is in an always-blocked SSRF address range (loopback, link-local, or unspecified)"
                ),
            ));
        }
    } else if let Err(msg) = validate_host_wildcard(host) {
        violations.push(PolicyViolation::new(
            "invalid_host_wildcard",
            format!("{ep_path}.host"),
            msg,
        ));
    }

    // allowed_ips validation
    for (ip_idx, raw_ip) in ep.allowed_ips.iter().enumerate() {
        let ip_path = format!("{ep_path}.allowed_ips[{ip_idx}]");
        if parse_ip_or_cidr(raw_ip).is_none() {
            violations.push(PolicyViolation::new(
                "invalid_allowed_ip",
                ip_path,
                format!("invalid IP or CIDR '{raw_ip}' in allowed_ips"),
            ));
        } else if is_always_blocked_ssrf_ip_or_cidr(raw_ip) {
            violations.push(PolicyViolation::new(
                "ssrf_blocked_allowed_ip",
                ip_path,
                format!(
                    "allowed_ips entry '{raw_ip}' overlaps an always-blocked SSRF range (127.0.0.0/8, 169.254.0.0/16, 0.0.0.0/8, ::1, fe80::/10, ::)"
                ),
            ));
        }
    }

    // Endpoint selector path
    if !ep.path.is_empty() && !ep.path.starts_with('/') && ep.path != "**" {
        violations.push(PolicyViolation::new(
            "invalid_endpoint_path",
            format!("{ep_path}.path"),
            format!("endpoint path '{}' must start with '/' or equal '**'", ep.path),
        ));
    }

    // SQL rejects enforce
    if protocol == "sql" && enforcement == "enforce" {
        violations.push(PolicyViolation::new(
            "sql_audit_only",
            format!("{ep_path}.enforcement"),
            "protocol 'sql' is audit-only and rejects enforcement 'enforce'",
        ));
    }

    // TCP restrictions
    if protocol == "tcp"
        && (!access.is_empty()
            || !ep.rules.is_empty()
            || !ep.deny_rules.is_empty()
            || !ep.path.is_empty()
            || !enforcement.is_empty()
            || ep.allow_encoded_slash
            || ep.websocket_credential_rewrite
            || ep.request_body_credential_rewrite
            || ep.forward_request_id
            || ep.forward_trace_context
            || !ep.persisted_queries.is_empty()
            || !ep.graphql_persisted_queries.is_empty()
            || ep.graphql_max_body_bytes > 0
            || ep.json_rpc.is_some()
            || ep.mcp.is_some()
            || ep.allow_plaintext_credentials)
    {
        violations.push(PolicyViolation::new(
            "tcp_restriction",
            ep_path,
            "protocol 'tcp' cannot set L7 rules, access, deny_rules, path, enforcement, or HTTP/protocol options",
        ));
    }

    // tls: skip restrictions
    if tls == "skip"
        && (!protocol.is_empty()
            || !access.is_empty()
            || !ep.rules.is_empty()
            || !ep.deny_rules.is_empty()
            || !ep.path.is_empty()
            || !enforcement.is_empty()
            || !ep.credential_signing.trim().is_empty()
            || ep.request_body_credential_rewrite
            || ep.websocket_credential_rewrite
            || ep.allow_encoded_slash
            || ep.forward_request_id
            || ep.forward_trace_context
            || !ep.persisted_queries.is_empty()
            || !ep.graphql_persisted_queries.is_empty()
            || ep.graphql_max_body_bytes > 0
            || ep.json_rpc.is_some()
            || ep.mcp.is_some()
            || ep.allow_plaintext_credentials)
    {
        violations.push(PolicyViolation::new(
            "tls_skip_restriction",
            ep_path,
            "endpoints with 'tls: skip' disable TLS termination and cannot configure L7 protocols, rules, credential signing/rewrite, or HTTP inspection options",
        ));
    }

    // access & rules mutual exclusion and protocol support
    if !access.is_empty() && !ep.rules.is_empty() {
        violations.push(PolicyViolation::new(
            "access_rules_mutually_exclusive",
            ep_path,
            "endpoint cannot specify both 'access' preset and explicit 'rules'",
        ));
    }

    if !access.is_empty() {
        if !matches!(access, "read-only" | "read-write" | "full") {
            violations.push(PolicyViolation::new(
                "invalid_access_preset",
                format!("{ep_path}.access"),
                format!("invalid access preset '{access}'; expected 'read-only', 'read-write', or 'full'"),
            ));
        }
        if matches!(protocol, "mcp" | "json-rpc" | "tcp") {
            violations.push(PolicyViolation::new(
                "access_unsupported_for_protocol",
                format!("{ep_path}.access"),
                format!("access presets are not supported for protocol '{protocol}'; use explicit rules"),
            ));
        }
    }

    // deny_rules require an L7 protocol
    if !ep.deny_rules.is_empty() && (protocol.is_empty() || protocol == "tcp") {
        violations.push(PolicyViolation::new(
            "deny_rules_require_l7",
            format!("{ep_path}.deny_rules"),
            "deny_rules require an L7 protocol",
        ));
    }

    // Forwarding headers require HTTP L7 protocol
    let is_http_l7 = matches!(
        protocol,
        "rest" | "graphql" | "mcp" | "json-rpc" | "websocket"
    );
    if (ep.forward_request_id || ep.forward_trace_context) && !is_http_l7 {
        violations.push(PolicyViolation::new(
            "forwarding_requires_http_l7",
            ep_path,
            "forward_request_id / forward_trace_context require an HTTP L7 protocol",
        ));
    }

    // websocket_credential_rewrite requires protocol: websocket
    if ep.websocket_credential_rewrite && protocol != "websocket" {
        violations.push(PolicyViolation::new(
            "websocket_rewrite_requires_ws",
            format!("{ep_path}.websocket_credential_rewrite"),
            "websocket_credential_rewrite is only valid on protocol 'websocket'",
        ));
    }

    // SigV4 validation
    let signing = ep.credential_signing.trim();
    if !signing.is_empty() {
        if !matches!(signing, "sigv4" | "sigv4:body" | "sigv4:no_body") {
            violations.push(PolicyViolation::new(
                "invalid_credential_signing",
                format!("{ep_path}.credential_signing"),
                format!(
                    "invalid credential_signing '{signing}'; expected 'sigv4', 'sigv4:body', or 'sigv4:no_body'"
                ),
            ));
        }
        if ep.signing_service.trim().is_empty() {
            violations.push(PolicyViolation::new(
                "missing_signing_service",
                format!("{ep_path}.signing_service"),
                "signing_service is required whenever credential_signing is configured",
            ));
        }
        if ep.request_body_credential_rewrite {
            violations.push(PolicyViolation::new(
                "sigv4_body_rewrite_conflict",
                ep_path,
                "credential_signing is mutually exclusive with request_body_credential_rewrite",
            ));
        }
    }

    // Ensure all `{ any: [...] }` matchers across query/tool/params are non-empty
    // (required by PolicyIR JSON Schema `minItems: 1`).
    validate_endpoint_any_matchers(ep, ep_path, violations);

    // Protocol-specific L7 matcher validation
    match protocol {
        "rest" => validate_rest_matchers(ep, ep_path, violations),
        "graphql" => validate_graphql_matchers(ep, ep_path, violations),
        "mcp" => validate_mcp_matchers(ep, ep_path, violations),
        "json-rpc" => validate_json_rpc_matchers(ep, ep_path, violations),
        "sql" => validate_sql_matchers(ep, ep_path, violations),
        _ => {}
    }
}

fn validate_query_matcher(
    matcher: &QueryMatcher,
    field_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    if let QueryMatcher::Any(any) = matcher
        && any.any.is_empty()
    {
        violations.push(PolicyViolation::new(
            "empty_any_matcher",
            field_path,
            "matcher 'any' list must contain at least one pattern",
        ));
    }
}

fn validate_param_matcher(
    matcher: &ParameterMatcher,
    field_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    match matcher {
        ParameterMatcher::Matcher(qm) => validate_query_matcher(qm, field_path, violations),
        ParameterMatcher::Object(map) => {
            for (k, sub) in map {
                validate_param_matcher(sub, &format!("{field_path}.{k}"), violations);
            }
        }
    }
}

fn validate_endpoint_any_matchers(
    ep: &NetworkEndpoint,
    ep_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    for (idx, rule) in ep.rules.iter().enumerate() {
        let rp = format!("{ep_path}.rules[{idx}].allow");
        for (k, qm) in &rule.allow.query {
            validate_query_matcher(qm, &format!("{rp}.query.{k}"), violations);
        }
        if let Some(ref tool) = rule.allow.tool {
            validate_query_matcher(tool, &format!("{rp}.tool"), violations);
        }
        for (k, pm) in &rule.allow.params {
            validate_param_matcher(pm, &format!("{rp}.params.{k}"), violations);
        }
    }
    for (idx, deny) in ep.deny_rules.iter().enumerate() {
        let rp = format!("{ep_path}.deny_rules[{idx}]");
        for (k, qm) in &deny.query {
            validate_query_matcher(qm, &format!("{rp}.query.{k}"), violations);
        }
        if let Some(ref tool) = deny.tool {
            validate_query_matcher(tool, &format!("{rp}.tool"), violations);
        }
        for (k, pm) in &deny.params {
            validate_param_matcher(pm, &format!("{rp}.params.{k}"), violations);
        }
    }
}

fn validate_rest_matchers(
    ep: &NetworkEndpoint,
    ep_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    for (idx, rule) in ep.rules.iter().enumerate() {
        let rp = format!("{ep_path}.rules[{idx}].allow");
        if rule.allow.method.trim().is_empty() {
            violations.push(PolicyViolation::new(
                "invalid_rest_rule",
                format!("{rp}.method"),
                "REST allow rule requires a non-empty 'method'",
            ));
        }
        let path = rule.allow.path.as_str();
        if path.is_empty() || (!path.starts_with('/') && path != "**") || path.trim() != path {
            violations.push(PolicyViolation::new(
                "invalid_rest_rule",
                format!("{rp}.path"),
                format!("REST allow rule path '{path}' must start with '/' or equal '**' with no surrounding whitespace"),
            ));
        }
    }
    for (idx, deny) in ep.deny_rules.iter().enumerate() {
        let rp = format!("{ep_path}.deny_rules[{idx}]");
        if deny.method.trim().is_empty() {
            violations.push(PolicyViolation::new(
                "invalid_rest_rule",
                format!("{rp}.method"),
                "REST deny rule requires a non-empty 'method'",
            ));
        }
        let path = deny.path.as_str();
        if path.is_empty() || (!path.starts_with('/') && path != "**") || path.trim() != path {
            violations.push(PolicyViolation::new(
                "invalid_rest_rule",
                format!("{rp}.path"),
                format!("REST deny rule path '{path}' must start with '/' or equal '**' with no surrounding whitespace"),
            ));
        }
    }
}

fn validate_graphql_matchers(
    ep: &NetworkEndpoint,
    ep_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    if !ep.persisted_queries.is_empty()
        && ep.persisted_queries != "deny"
        && ep.persisted_queries != "allow_registered"
    {
        violations.push(PolicyViolation::new(
            "invalid_persisted_queries",
            format!("{ep_path}.persisted_queries"),
            format!(
                "invalid persisted_queries '{}'; expected 'deny' or 'allow_registered'",
                ep.persisted_queries
            ),
        ));
    }

    let deny_requires_fields = ep.deny_rules.iter().any(|d| !d.fields.is_empty());
    let deny_requires_op_name = ep
        .deny_rules
        .iter()
        .any(|d| !d.operation_name.trim().is_empty());

    for (key, op) in &ep.graphql_persisted_queries {
        if !matches!(
            op.operation_type.as_str(),
            "query" | "mutation" | "subscription"
        ) {
            violations.push(PolicyViolation::new(
                "invalid_graphql_persisted_op",
                format!("{ep_path}.graphql_persisted_queries.{key}.operation_type"),
                format!(
                    "persisted query '{key}' operation_type '{}' must be 'query', 'mutation', or 'subscription'",
                    op.operation_type
                ),
            ));
        }
        if deny_requires_fields && op.fields.is_empty() {
            violations.push(PolicyViolation::new(
                "graphql_persisted_missing_fields",
                format!("{ep_path}.graphql_persisted_queries.{key}.fields"),
                format!(
                    "persisted query '{key}' must declare non-empty 'fields' because endpoint deny_rules filter by fields"
                ),
            ));
        }
        if deny_requires_op_name && op.operation_name.trim().is_empty() {
            violations.push(PolicyViolation::new(
                "graphql_persisted_missing_operation_name",
                format!("{ep_path}.graphql_persisted_queries.{key}.operation_name"),
                format!(
                    "persisted query '{key}' must declare 'operation_name' because endpoint deny_rules filter by operation_name"
                ),
            ));
        }
    }

    for (idx, rule) in ep.rules.iter().enumerate() {
        let rp = format!("{ep_path}.rules[{idx}].allow");
        if !matches!(
            rule.allow.operation_type.as_str(),
            "query" | "mutation" | "subscription" | "*"
        ) {
            violations.push(PolicyViolation::new(
                "invalid_graphql_rule",
                format!("{rp}.operation_type"),
                format!(
                    "GraphQL allow rule requires operation_type in query|mutation|subscription|* (got '{}')",
                    rule.allow.operation_type
                ),
            ));
        }
        if !rule.allow.method.is_empty()
            || !rule.allow.path.is_empty()
            || !rule.allow.query.is_empty()
        {
            violations.push(PolicyViolation::new(
                "invalid_graphql_rule",
                rp,
                "GraphQL rules cannot include HTTP transport matchers (method/path/query)",
            ));
        }
    }

    for (idx, deny) in ep.deny_rules.iter().enumerate() {
        let rp = format!("{ep_path}.deny_rules[{idx}]");
        if !matches!(
            deny.operation_type.as_str(),
            "query" | "mutation" | "subscription" | "*"
        ) {
            violations.push(PolicyViolation::new(
                "invalid_graphql_rule",
                format!("{rp}.operation_type"),
                format!(
                    "GraphQL deny rule requires operation_type in query|mutation|subscription|* (got '{}')",
                    deny.operation_type
                ),
            ));
        }
        if !deny.method.is_empty() || !deny.path.is_empty() || !deny.query.is_empty() {
            violations.push(PolicyViolation::new(
                "invalid_graphql_rule",
                rp,
                "GraphQL deny rules cannot include HTTP transport matchers (method/path/query)",
            ));
        }
    }
}

fn validate_mcp_matchers(
    ep: &NetworkEndpoint,
    ep_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    let allow_all_known = ep
        .mcp
        .as_ref()
        .and_then(|c| c.allow_all_known_mcp_methods)
        .unwrap_or(false);

    let mut has_blanket_tools_call = false;
    let mut has_specific_tools_call = false;

    for (idx, rule) in ep.rules.iter().enumerate() {
        let rp = format!("{ep_path}.rules[{idx}].allow");
        let method = rule.allow.method.trim();
        let has_tool = rule.allow.tool.is_some() || !rule.allow.params.is_empty();

        if method.is_empty() && !allow_all_known {
            violations.push(PolicyViolation::new(
                "mcp_rule_missing_method",
                format!("{rp}.method"),
                "MCP allow rule requires 'method' unless mcp.allow_all_known_mcp_methods is true",
            ));
        }
        if method == "*" {
            violations.push(PolicyViolation::new(
                "mcp_wildcard_method_forbidden",
                format!("{rp}.method"),
                "bare '*' method wildcard is forbidden on MCP endpoints",
            ));
        } else if method.contains('*') && !method.starts_with("tools/") {
            violations.push(PolicyViolation::new(
                "mcp_invalid_method_glob",
                format!("{rp}.method"),
                format!("MCP method wildcard '{method}' is only supported under 'tools/*'"),
            ));
        }
        if has_tool && method != "tools/call" && !(method.is_empty() && allow_all_known) {
            violations.push(PolicyViolation::new(
                "mcp_tool_requires_tools_call",
                rp,
                format!("MCP rule with 'tool'/'params' requires method 'tools/call' (got '{method}')"),
            ));
        }
        if method == "tools/call" {
            if has_tool {
                has_specific_tools_call = true;
            } else {
                has_blanket_tools_call = true;
            }
        }
    }

    if has_blanket_tools_call && has_specific_tools_call {
        violations.push(PolicyViolation::new(
            "mcp_blanket_and_specific_tool_conflict",
            format!("{ep_path}.rules"),
            "cannot combine a blanket 'tools/call' allow rule with tool-specific 'tools/call' allow rules",
        ));
    }

    for (idx, deny) in ep.deny_rules.iter().enumerate() {
        let rp = format!("{ep_path}.deny_rules[{idx}]");
        let method = deny.method.trim();
        let has_tool = deny.tool.is_some() || !deny.params.is_empty();
        if method == "*" {
            violations.push(PolicyViolation::new(
                "mcp_wildcard_method_forbidden",
                format!("{rp}.method"),
                "bare '*' method wildcard is forbidden on MCP endpoints",
            ));
        } else if method.contains('*') && !method.starts_with("tools/") {
            violations.push(PolicyViolation::new(
                "mcp_invalid_method_glob",
                format!("{rp}.method"),
                format!("MCP deny method wildcard '{method}' is only supported under 'tools/*'"),
            ));
        }
        if has_tool && method != "tools/call" && !(method.is_empty() && allow_all_known) {
            violations.push(PolicyViolation::new(
                "mcp_tool_requires_tools_call",
                rp,
                format!("MCP deny rule with 'tool'/'params' requires method 'tools/call' (got '{method}')"),
            ));
        }
    }
}

fn validate_json_rpc_matchers(
    ep: &NetworkEndpoint,
    ep_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    for (idx, rule) in ep.rules.iter().enumerate() {
        let rp = format!("{ep_path}.rules[{idx}].allow");
        let method = rule.allow.method.trim();
        if method.is_empty() || (method.contains('*') && method != "*") {
            violations.push(PolicyViolation::new(
                "invalid_json_rpc_rule",
                format!("{rp}.method"),
                format!("JSON-RPC rule method '{method}' must be an exact method name or '*'"),
            ));
        }
        if !rule.allow.params.is_empty() {
            violations.push(PolicyViolation::new(
                "invalid_json_rpc_rule",
                format!("{rp}.params"),
                "JSON-RPC rules do not support 'params' matchers",
            ));
        }
    }
    for (idx, deny) in ep.deny_rules.iter().enumerate() {
        let rp = format!("{ep_path}.deny_rules[{idx}]");
        let method = deny.method.trim();
        if method.is_empty() || (method.contains('*') && method != "*") {
            violations.push(PolicyViolation::new(
                "invalid_json_rpc_rule",
                format!("{rp}.method"),
                format!("JSON-RPC deny rule method '{method}' must be an exact method name or '*'"),
            ));
        }
        if !deny.params.is_empty() {
            violations.push(PolicyViolation::new(
                "invalid_json_rpc_rule",
                format!("{rp}.params"),
                "JSON-RPC deny rules do not support 'params' matchers",
            ));
        }
    }
}

fn validate_sql_matchers(
    ep: &NetworkEndpoint,
    ep_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    if ep.access.is_empty() && ep.rules.is_empty() {
        violations.push(PolicyViolation::new(
            "invalid_sql_rule",
            ep_path,
            "SQL endpoints require 'rules' or 'access'",
        ));
    }
    for (idx, rule) in ep.rules.iter().enumerate() {
        if rule.allow.command.trim().is_empty() {
            violations.push(PolicyViolation::new(
                "invalid_sql_rule",
                format!("{ep_path}.rules[{idx}].allow.command"),
                "SQL allow rule requires a non-empty 'command'",
            ));
        }
    }
}

/// Validate cross-endpoint consistency across a set of `network_policies`:
/// - Identical host+port+path selectors must agree on transport, enforcement,
///   protocol, `allowed_ips`, and credential handling settings.
/// - Strictly narrower selectors (more specific host or path covered by a
///   broader selector on overlapping ports) cannot weaken `enforcement: enforce`
///   to `audit`, weaken TLS termination to `tls: skip`, or strip L7 inspection
///   down to raw HTTP-L4.
pub fn validate_cross_endpoint_consistency(
    network_policies: &BTreeMap<String, openshell_policy_schema::NetworkPolicyRule>,
    violations: &mut Vec<PolicyViolation>,
) {
    struct IndexedEndpoint<'a> {
        path_label: String,
        host: String,
        path: String,
        ports: Vec<u16>,
        score: i64,
        ep: &'a NetworkEndpoint,
    }

    let mut all: Vec<IndexedEndpoint<'_>> = Vec::new();
    for (key, rule) in network_policies {
        for (ep_idx, ep) in rule.endpoints.iter().enumerate() {
            let ports = ep.effective_ports();
            if ports.is_empty() {
                continue;
            }
            let host = ep.host.trim().trim_end_matches('.').to_ascii_lowercase();
            let raw_path = ep.path.trim();
            let norm_path = if raw_path.is_empty() || raw_path == "**" {
                "/**".to_owned()
            } else {
                raw_path.to_owned()
            };
            let host_opt = (!host.is_empty()).then_some(host.as_str());
            let score = crate::plan::compute_specificity_score(host_opt, &norm_path);
            all.push(IndexedEndpoint {
                path_label: format!("network_policies.{key}.endpoints[{ep_idx}]"),
                host,
                path: norm_path,
                ports,
                score,
                ep,
            });
        }
    }

    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            let a = &all[i];
            let b = &all[j];
            if !a.ports.iter().any(|p| b.ports.contains(p)) {
                continue;
            }

            if a.host == b.host && a.path == b.path {
                check_equal_selector_conflicts(a.ep, &a.path_label, b.ep, &b.path_label, violations);
                continue;
            }

            if !a.host.is_empty() && !b.host.is_empty() {
                if a.score < b.score
                    && host_selector_covers(&a.host, &b.host)
                    && path_selector_covers(&a.path, &b.path)
                {
                    check_narrower_does_not_weaken(
                        a.ep,
                        &a.path_label,
                        b.ep,
                        &b.path_label,
                        violations,
                    );
                } else if b.score < a.score
                    && host_selector_covers(&b.host, &a.host)
                    && path_selector_covers(&b.path, &a.path)
                {
                    check_narrower_does_not_weaken(
                        b.ep,
                        &b.path_label,
                        a.ep,
                        &a.path_label,
                        violations,
                    );
                }
            }
        }
    }
}

fn canonical_allowed_ips(ep: &NetworkEndpoint) -> BTreeSet<String> {
    ep.allowed_ips
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect()
}

fn effective_enforcement(ep: &NetworkEndpoint) -> &str {
    match ep.enforcement.trim() {
        "enforce" => "enforce",
        _ => "audit",
    }
}

fn check_equal_selector_conflicts(
    a: &NetworkEndpoint,
    a_path: &str,
    b: &NetworkEndpoint,
    b_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    if a.tls.trim() != b.tls.trim() {
        violations.push(PolicyViolation::new(
            "endpoint_conflict_tls",
            b_path,
            format!("endpoint '{b_path}' conflicts with equally specific '{a_path}' on 'tls' setting"),
        ));
    }
    if canonical_allowed_ips(a) != canonical_allowed_ips(b) {
        violations.push(PolicyViolation::new(
            "endpoint_conflict_allowed_ips",
            b_path,
            format!("endpoint '{b_path}' conflicts with equally specific '{a_path}' on 'allowed_ips'"),
        ));
    }
    if a.protocol.trim() != b.protocol.trim() {
        violations.push(PolicyViolation::new(
            "endpoint_conflict_protocol",
            b_path,
            format!("endpoint '{b_path}' conflicts with equally specific '{a_path}' on 'protocol'"),
        ));
    }
    if effective_enforcement(a) != effective_enforcement(b) {
        violations.push(PolicyViolation::new(
            "endpoint_conflict_enforcement",
            b_path,
            format!(
                "endpoint '{b_path}' conflicts with equally specific '{a_path}' on 'enforcement' ({} vs {})",
                effective_enforcement(b),
                effective_enforcement(a)
            ),
        ));
    }
    if (
        a.credential_signing.trim(),
        a.signing_service.trim(),
        a.signing_region.trim(),
    ) != (
        b.credential_signing.trim(),
        b.signing_service.trim(),
        b.signing_region.trim(),
    ) {
        violations.push(PolicyViolation::new(
            "endpoint_conflict_credential_signing",
            b_path,
            format!(
                "endpoint '{b_path}' conflicts with equally specific '{a_path}' on credential signing settings"
            ),
        ));
    }
    if a.request_body_credential_rewrite != b.request_body_credential_rewrite {
        violations.push(PolicyViolation::new(
            "endpoint_conflict_body_rewrite",
            b_path,
            format!(
                "endpoint '{b_path}' conflicts with equally specific '{a_path}' on 'request_body_credential_rewrite'"
            ),
        ));
    }
    if a.allow_encoded_slash != b.allow_encoded_slash {
        violations.push(PolicyViolation::new(
            "endpoint_conflict_encoded_slash",
            b_path,
            format!(
                "endpoint '{b_path}' conflicts with equally specific '{a_path}' on 'allow_encoded_slash'"
            ),
        ));
    }
    if a.allow_plaintext_credentials != b.allow_plaintext_credentials {
        violations.push(PolicyViolation::new(
            "endpoint_conflict_plaintext_credentials",
            b_path,
            format!(
                "endpoint '{b_path}' conflicts with equally specific '{a_path}' on 'allow_plaintext_credentials'"
            ),
        ));
    }
    if a.allow_uninspected_credentials != b.allow_uninspected_credentials {
        violations.push(PolicyViolation::new(
            "endpoint_conflict_uninspected_credentials",
            b_path,
            format!(
                "endpoint '{b_path}' conflicts with equally specific '{a_path}' on 'allow_uninspected_credentials'"
            ),
        ));
    }
}

fn check_narrower_does_not_weaken(
    broader: &NetworkEndpoint,
    broader_path: &str,
    narrower: &NetworkEndpoint,
    narrower_path: &str,
    violations: &mut Vec<PolicyViolation>,
) {
    if effective_enforcement(broader) == "enforce" && effective_enforcement(narrower) != "enforce" {
        violations.push(PolicyViolation::new(
            "narrower_weakens_enforcement",
            narrower_path,
            format!(
                "narrower endpoint '{narrower_path}' cannot weaken enforcement from 'enforce' to 'audit' under broader endpoint '{broader_path}'"
            ),
        ));
    }
    if broader.tls.trim() != "skip" && narrower.tls.trim() == "skip" {
        violations.push(PolicyViolation::new(
            "narrower_weakens_tls",
            narrower_path,
            format!(
                "narrower endpoint '{narrower_path}' cannot set 'tls: skip' under TLS-terminating broader endpoint '{broader_path}'"
            ),
        ));
    }
    if !broader.protocol.trim().is_empty()
        && effective_enforcement(broader) == "enforce"
        && narrower.protocol.trim().is_empty()
    {
        violations.push(PolicyViolation::new(
            "narrower_weakens_protocol",
            narrower_path,
            format!(
                "narrower endpoint '{narrower_path}' cannot drop L7 protocol '{}' down to uninspected HTTP-L4 under broader endpoint '{broader_path}'",
                broader.protocol.trim()
            ),
        ));
    }
}

fn host_selector_covers(broader: &str, narrower: &str) -> bool {
    if broader == narrower {
        return true;
    }
    if let Some(suffix) = broader.strip_prefix("**.") {
        let dot_suffix = format!(".{suffix}");
        return narrower.ends_with(&dot_suffix) && narrower.len() > dot_suffix.len();
    }
    if !narrower.contains('*') {
        return host_pattern_matches(broader, narrower);
    }
    false
}

fn path_selector_covers(broader: &str, narrower: &str) -> bool {
    if broader == narrower || broader == "/**" {
        return true;
    }
    if let Some(prefix) = broader.strip_suffix("/**") {
        return narrower == prefix || narrower.starts_with(&format!("{prefix}/"));
    }
    false
}

/// Validate that a candidate policy does not modify startup-immutable sections
/// (`filesystem_policy`, `landlock`, `process`) compared to the active policy.
#[must_use]
pub fn validate_hot_reload_diff(
    current: &PolicyDocument,
    candidate: &PolicyDocument,
) -> Vec<PolicyViolation> {
    let mut violations = Vec::new();

    let cur_fs = canonical_fs(current);
    let cand_fs = canonical_fs(candidate);
    if cur_fs != cand_fs {
        violations.push(PolicyViolation::new(
            "immutable_filesystem_policy",
            "filesystem_policy",
            "filesystem_policy is startup-immutable and cannot be modified via hot reload",
        ));
    }

    let cur_ll = current
        .landlock
        .as_ref()
        .map_or(LandlockCompatibility::BestEffort, |l| l.compatibility.clone());
    let cand_ll = candidate
        .landlock
        .as_ref()
        .map_or(LandlockCompatibility::BestEffort, |l| l.compatibility.clone());
    if cur_ll != cand_ll {
        violations.push(PolicyViolation::new(
            "immutable_landlock",
            "landlock",
            "landlock compatibility is startup-immutable and cannot be modified via hot reload",
        ));
    }

    let cur_proc = canonical_process(current);
    let cand_proc = canonical_process(candidate);
    if cur_proc != cand_proc {
        violations.push(PolicyViolation::new(
            "immutable_process",
            "process",
            "process identity (run_as_user / run_as_group) is startup-immutable and cannot be modified via hot reload",
        ));
    }

    violations
}

fn canonical_fs(doc: &PolicyDocument) -> (bool, BTreeSet<String>, BTreeSet<String>) {
    let fs = doc.effective_filesystem_policy();
    let ro = fs.read_only.iter().map(|p| normalize_path(p)).collect();
    let rw = fs.read_write.iter().map(|p| normalize_path(p)).collect();
    (fs.include_workdir, ro, rw)
}

fn canonical_process(doc: &PolicyDocument) -> (String, String) {
    let user = doc
        .process
        .as_ref()
        .filter(|p| !p.run_as_user.is_empty())
        .map_or_else(|| "sandbox".to_owned(), |p| p.run_as_user.clone());
    let group = doc
        .process
        .as_ref()
        .filter(|p| !p.run_as_group.is_empty())
        .map_or_else(|| "sandbox".to_owned(), |p| p.run_as_group.clone());
    (user, group)
}
