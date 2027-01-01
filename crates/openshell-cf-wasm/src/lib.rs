// SPDX-License-Identifier: Apache-2.0

//! Zero-import `wasm32-unknown-unknown` WebAssembly interface for
//! `openshell-cf-ir` (linking upstream NVIDIA `openshell-policy-schema`).
//!
//! Designed to run directly inside Cloudflare Workers (`workerd`), Node.js,
//! Deno, or browsers with zero external Wasm imports and zero `wasm-bindgen`
//! runtime glue.
//!
//! Calling convention:
//! 1. Host allocates input buffer via `alloc(byte_len) -> ptr`.
//! 2. Host writes UTF-8 JSON request into Wasm linear memory at `ptr`.
//! 3. Host calls `compile_policy_json(ptr, len)` or `diff_policies_json(ptr, len)`.
//!    Input buffer is NOT freed by the callee; host calls `dealloc(ptr, len)`.
//! 4. Return value packs `(out_ptr as u64) << 32 | (out_len as u64)`.
//! 5. Host reads UTF-8 JSON response from `[out_ptr .. out_ptr + out_len]` and
//!    releases it via `dealloc(out_ptr, out_len)`.

#![deny(unsafe_op_in_unsafe_fn)]
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]

use openshell_cf_ir::ir::{ContainerInstanceIr, TranslationMode};
use openshell_cf_ir::validate::{
    PolicyViolation, parse_policy_yaml, validate_hot_reload_diff, validate_policy,
};
use openshell_cf_ir::{CompileError, CompileOptions, compile_policy_yaml};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmCompileRequest {
    pub policy_yaml: String,
    #[serde(default)]
    pub provider_yamls: Vec<String>,
    #[serde(default)]
    pub options: WasmCompileOptions,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmCompileOptions {
    pub mode: Option<TranslationMode>,
    pub allow_vm_scoped_binaries: Option<bool>,
    pub enable_hot_reload: Option<bool>,
    pub app_name: Option<String>,
    pub image: Option<String>,
    pub dockerfile: Option<String>,
    pub cpu: Option<f64>,
    pub memory_mib: Option<u32>,
    pub instance: Option<ContainerInstanceIr>,
    pub inactivity_timeout_ms: Option<u32>,
    pub use_federated_credentials: Option<bool>,
    pub compatibility_date: Option<String>,
    pub workdir: Option<String>,
    pub credential_revision: Option<u32>,
    pub generation: Option<u32>,
}

impl From<WasmCompileOptions> for CompileOptions {
    fn from(o: WasmCompileOptions) -> Self {
        let mut opts = CompileOptions::default();
        if let Some(v) = o.mode {
            opts.mode = v;
        }
        if let Some(v) = o.allow_vm_scoped_binaries {
            opts.allow_vm_scoped_binaries = v;
        }
        if let Some(v) = o.enable_hot_reload {
            opts.enable_hot_reload = v;
        }
        opts.app_name = o.app_name;
        opts.image = o.image;
        opts.dockerfile = o.dockerfile;
        opts.cpu = o.cpu;
        opts.memory_mib = o.memory_mib;
        opts.instance = o.instance;
        opts.inactivity_timeout_ms = o.inactivity_timeout_ms;
        if let Some(v) = o.use_federated_credentials {
            opts.use_federated_credentials = v;
        }
        opts.compatibility_date = o.compatibility_date;
        opts.workdir = o.workdir;
        if let Some(v) = o.credential_revision {
            opts.credential_revision = v;
        }
        if let Some(v) = o.generation {
            opts.generation = v;
        }
        opts
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WasmCompileOk {
    ok: bool,
    ir: openshell_cf_ir::ir::PolicyIR,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WasmCompileErr {
    ok: bool,
    error: String,
    violations: Vec<PolicyViolation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmDiffRequest {
    pub current_yaml: String,
    pub candidate_yaml: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WasmDiffResponse {
    ok: bool,
    hot_reloadable: bool,
    violations: Vec<PolicyViolation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Pure-Rust entry point for JSON -> JSON policy compilation (unit-testable on host).
#[must_use]
pub fn handle_compile_json(input: &str) -> String {
    let req: WasmCompileRequest = match serde_json::from_str(input) {
        Ok(r) => r,
        Err(e) => {
            return serde_json::to_string(&WasmCompileErr {
                ok: false,
                error: format!("invalid compile request JSON: {e}"),
                violations: Vec::new(),
            })
            .unwrap_or_else(|_| {
                r#"{"ok":false,"error":"serialization_failed","violations":[]}"#.to_string()
            });
        }
    };

    let provider_refs: Vec<&str> = req.provider_yamls.iter().map(String::as_str).collect();
    let opts: CompileOptions = req.options.into();

    match compile_policy_yaml(&req.policy_yaml, &provider_refs, &opts) {
        Ok(ir) => serde_json::to_string(&WasmCompileOk { ok: true, ir }).unwrap_or_else(|_| {
            r#"{"ok":false,"error":"serialization_failed","violations":[]}"#.to_string()
        }),
        Err(err) => {
            let (message, violations) = match err {
                CompileError::PolicyValidation(v) => (
                    format!("policy validation failed ({} violation(s))", v.len()),
                    v,
                ),
                CompileError::ProviderValidation {
                    provider_id,
                    violations,
                } => (
                    format!(
                        "provider '{provider_id}' validation failed ({} violation(s))",
                        violations.len()
                    ),
                    violations,
                ),
                other => (other.to_string(), Vec::new()),
            };
            serde_json::to_string(&WasmCompileErr {
                ok: false,
                error: message,
                violations,
            })
            .unwrap_or_else(|_| {
                r#"{"ok":false,"error":"serialization_failed","violations":[]}"#.to_string()
            })
        }
    }
}

/// Pure-Rust entry point for JSON -> JSON hot-reload immutability diff.
#[must_use]
pub fn handle_diff_json(input: &str) -> String {
    let req: WasmDiffRequest = match serde_json::from_str(input) {
        Ok(r) => r,
        Err(e) => {
            return serde_json::to_string(&WasmDiffResponse {
                ok: false,
                hot_reloadable: false,
                violations: Vec::new(),
                error: Some(format!("invalid diff request JSON: {e}")),
            })
            .unwrap_or_else(|_| {
                r#"{"ok":false,"hotReloadable":false,"violations":[],"error":"serialization_failed"}"#
                    .to_string()
            });
        }
    };

    let current = match parse_policy_yaml(&req.current_yaml) {
        Ok(doc) => doc,
        Err(err) => {
            return serde_json::to_string(&WasmDiffResponse {
                ok: false,
                hot_reloadable: false,
                violations: Vec::new(),
                error: Some(format!("current policy parse failed: {err}")),
            })
            .unwrap_or_else(|_| {
                r#"{"ok":false,"hotReloadable":false,"violations":[],"error":"serialization_failed"}"#
                    .to_string()
            });
        }
    };
    let candidate = match parse_policy_yaml(&req.candidate_yaml) {
        Ok(doc) => doc,
        Err(err) => {
            return serde_json::to_string(&WasmDiffResponse {
                ok: false,
                hot_reloadable: false,
                violations: Vec::new(),
                error: Some(format!("candidate policy parse failed: {err}")),
            })
            .unwrap_or_else(|_| {
                r#"{"ok":false,"hotReloadable":false,"violations":[],"error":"serialization_failed"}"#
                    .to_string()
            });
        }
    };

    let mut violations = validate_policy(&candidate);
    violations.extend(validate_hot_reload_diff(&current, &candidate));

    serde_json::to_string(&WasmDiffResponse {
        ok: true,
        hot_reloadable: violations.is_empty(),
        violations,
        error: None,
    })
    .unwrap_or_else(|_| {
        r#"{"ok":false,"hotReloadable":false,"violations":[],"error":"serialization_failed"}"#
            .to_string()
    })
}

// ---------------------------------------------------------------------------
// Raw WebAssembly Linear-Memory FFI (zero external imports)
// ---------------------------------------------------------------------------

/// Allocate `len` zeroed bytes in Wasm linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let boxed: Box<[u8]> = vec![0u8; len].into_boxed_slice();
    Box::into_raw(boxed).cast::<u8>()
}

/// Free a buffer previously returned by `alloc`, `compile_policy_json`, or `diff_policies_json`.
///
/// # Safety
/// `ptr` and `len` must match an active boxed-slice allocation from this module.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Caller passes `(ptr, len)` returned by `alloc` or `into_packed_buffer`.
    unsafe {
        let slice_ptr = std::ptr::slice_from_raw_parts_mut(ptr, len);
        let _ = Box::from_raw(slice_ptr);
    }
}

fn into_packed_buffer(output: String) -> u64 {
    let boxed: Box<[u8]> = output.into_bytes().into_boxed_slice();
    let len = boxed.len();
    let ptr = Box::into_raw(boxed).cast::<u8>();
    let Ok(ptr_u32) = u32::try_from(ptr as usize) else {
        // SAFETY: `ptr` and `len` were just produced by `Box::into_raw` on a boxed slice.
        unsafe {
            let slice_ptr = std::ptr::slice_from_raw_parts_mut(ptr, len);
            let _ = Box::from_raw(slice_ptr);
        }
        panic!("packed Wasm FFI buffer pointer exceeds 32-bit linear-memory address space");
    };
    let Ok(len_u32) = u32::try_from(len) else {
        // SAFETY: `ptr` and `len` were just produced by `Box::into_raw` on a boxed slice.
        unsafe {
            let slice_ptr = std::ptr::slice_from_raw_parts_mut(ptr, len);
            let _ = Box::from_raw(slice_ptr);
        }
        panic!("packed Wasm FFI buffer length exceeds u32::MAX");
    };
    (u64::from(ptr_u32) << 32) | u64::from(len_u32)
}

unsafe fn read_utf8_input<'a>(ptr: *const u8, len: usize) -> Result<&'a str, &'static str> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err("null input pointer");
    }
    // SAFETY: Host allocated `[ptr .. ptr + len]` via `alloc` and wrote initialized UTF-8 bytes.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(slice).map_err(|_| "input is not valid UTF-8")
}

/// Compile `OpenShell` YAML -> canonical `PolicyIR` JSON inside WebAssembly.
///
/// # Safety
/// `ptr` must point to `len` readable UTF-8 bytes in linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn compile_policy_json(ptr: *const u8, len: usize) -> u64 {
    let out = match unsafe { read_utf8_input(ptr, len) } {
        Ok(input) => handle_compile_json(input),
        Err(msg) => serde_json::to_string(&WasmCompileErr {
            ok: false,
            error: msg.to_string(),
            violations: Vec::new(),
        })
        .unwrap_or_else(|_| r#"{"ok":false,"error":"invalid_utf8","violations":[]}"#.to_string()),
    };
    into_packed_buffer(out)
}

/// Validate startup-immutable diff between two `OpenShell` YAML documents inside WebAssembly.
///
/// # Safety
/// `ptr` must point to `len` readable UTF-8 bytes in linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn diff_policies_json(ptr: *const u8, len: usize) -> u64 {
    let out = match unsafe { read_utf8_input(ptr, len) } {
        Ok(input) => handle_diff_json(input),
        Err(msg) => serde_json::to_string(&WasmDiffResponse {
            ok: false,
            hot_reloadable: false,
            violations: Vec::new(),
            error: Some(msg.to_string()),
        })
        .unwrap_or_else(|_| {
            r#"{"ok":false,"hotReloadable":false,"violations":[],"error":"invalid_utf8"}"#
                .to_string()
        }),
    };
    into_packed_buffer(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_sre_policy_via_json_bridge() {
        let policy = include_str!("../../../examples/sre-agent/policy.yaml");
        let aws = include_str!("../../../examples/providers/aws.yaml");
        let req = serde_json::json!({
            "policyYaml": policy,
            "providerYamls": [aws],
            "options": { "mode": "strict", "useFederatedCredentials": true }
        });
        let raw = handle_compile_json(&req.to_string());
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["ir"]["irVersion"], 1);
        assert_eq!(parsed["ir"]["compatibility"]["compatible"], true);
    }

    #[test]
    fn rejects_immutable_filesystem_change_via_diff_bridge() {
        let current = "version: 1\nfilesystem_policy:\n  read_only: [/usr]\n  read_write: [/tmp]\nnetwork_policies: {}\n";
        let candidate = "version: 1\nfilesystem_policy:\n  read_only: [/usr, /etc]\n  read_write: [/tmp]\nnetwork_policies: {}\n";
        let req = serde_json::json!({
            "currentYaml": current,
            "candidateYaml": candidate,
        });
        let raw = handle_diff_json(&req.to_string());
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["hotReloadable"], false);
        assert_ne!(parsed["violations"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn read_utf8_input_handles_empty_null_and_rejects_nonempty_null() {
        // SAFETY: len == 0 returns Ok("") before creating any slice from null.
        let empty = unsafe { read_utf8_input(std::ptr::null(), 0) };
        assert_eq!(empty, Ok(""));

        // SAFETY: non-zero len with null pointer is checked and rejected before slice creation.
        let err = unsafe { read_utf8_input(std::ptr::null(), 4) };
        assert_eq!(err, Err("null input pointer"));
    }
}
