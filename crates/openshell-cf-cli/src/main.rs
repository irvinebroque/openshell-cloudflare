// SPDX-License-Identifier: Apache-2.0

//! `openshell-cf` — Single-binary Rust CLI for inspecting, validating,
//! emitting canonical `PolicyIR`, compiling Cloudflare Containers projects,
//! and checking hot-reload diffs for NVIDIA `OpenShell` policies.

mod codegen;
mod oxc_verify;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use openshell_cf_ir::{
    CompatibilityTier, CompileError, CompileOptions, ContainerInstanceIr, PolicyIR,
    TranslationMode, compile_policy_yaml, parse_policy_yaml, validate_hot_reload_diff,
    validate_policy,
};

#[derive(Debug, Parser)]
#[command(
    name = "openshell-cf",
    version,
    about = "Compile and verify NVIDIA OpenShell policies for Cloudflare Containers"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Strict,
    #[value(name = "best-effort")]
    BestEffort,
}

impl From<ModeArg> for TranslationMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Strict => Self::Strict,
            ModeArg::BestEffort => Self::BestEffort,
        }
    }
}

#[derive(Debug, Args)]
struct CommonPolicyArgs {
    /// Path to the authored `OpenShell` policy YAML file.
    policy: PathBuf,

    /// Attach `OpenShell` provider profile YAML file (repeatable).
    #[arg(short = 'p', long = "provider")]
    providers: Vec<PathBuf>,

    /// Compatibility mode (`strict` fails closed on unsupported features).
    #[arg(short = 'm', long = "mode", value_enum, default_value_t = ModeArg::Strict)]
    mode: ModeArg,

    /// Explicitly degrade per-binary `binaries:` rules to VM-scoped enforcement.
    #[arg(long = "allow-vm-scoped-binaries")]
    allow_vm_scoped_binaries: bool,

    /// Prefer Cloudflare Federated Credentials (OIDC) for AWS, GCP, Anthropic, and `OpenAI`.
    #[arg(long = "federated-credentials")]
    federated_credentials: bool,

    /// `OpenShell` vCPU hint (auto-maps to a `durable_object` instance tier or custom resources).
    #[arg(long = "cpu")]
    cpu: Option<f64>,

    /// `OpenShell` memory hint in MiB.
    #[arg(long = "memory")]
    memory: Option<u32>,

    /// Disable wildcard hot-reload intercepts and prefer exact-host intercepts.
    #[arg(long = "no-hot-reload")]
    no_hot_reload: bool,

    /// Emit machine-readable JSON output.
    #[arg(long = "json")]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect an `OpenShell` policy for Cloudflare Containers compatibility (exit 0 compatible, 2 incompatible).
    Inspect(CommonPolicyArgs),

    /// Compile an `OpenShell` policy and emit canonical `PolicyIR` v1 JSON to stdout.
    EmitIr(CommonPolicyArgs),

    /// Compile an `OpenShell` policy into a ready-to-deploy, Oxc-verified Cloudflare Containers project.
    Compile {
        #[command(flatten)]
        common: CommonPolicyArgs,

        /// Output directory for generated Cloudflare Containers project files.
        #[arg(short = 'o', long = "out")]
        out_dir: PathBuf,

        /// Cloudflare Worker / Container application name.
        #[arg(short = 'n', long = "name")]
        name: Option<String>,

        /// Base container image reference.
        #[arg(short = 'i', long = "image")]
        image: Option<String>,

        /// Custom Dockerfile path.
        #[arg(long = "dockerfile")]
        dockerfile: Option<String>,

        /// Override `@openshell/cloudflare-runtime` dependency specifier in generated `package.json` (e.g. `file:../packages/runtime` or a local `.tgz`).
        #[arg(long = "runtime-spec")]
        runtime_spec: Option<String>,

        /// Format generated TypeScript files with `oxfmt` if available in PATH.
        #[arg(long = "format")]
        format: bool,
    },

    /// Check whether a candidate policy is safe to hot-reload against the active policy.
    Diff {
        /// Path to the currently active `OpenShell` policy YAML file.
        current: PathBuf,

        /// Path to the candidate `OpenShell` policy YAML file.
        candidate: PathBuf,

        /// Emit machine-readable JSON output.
        #[arg(long = "json")]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Inspect(args) => cmd_inspect(&args),
        Commands::EmitIr(args) => cmd_emit_ir(&args),
        Commands::Compile {
            common,
            out_dir,
            name,
            image,
            dockerfile,
            runtime_spec,
            format,
        } => cmd_compile(
            &common,
            &out_dir,
            name,
            image,
            dockerfile,
            runtime_spec.as_deref(),
            format,
        ),
        Commands::Diff {
            current,
            candidate,
            json,
        } => cmd_diff(&current, &candidate, json),
    }
}

fn build_compile_options(
    args: &CommonPolicyArgs,
    name: Option<String>,
    image: Option<String>,
    dockerfile: Option<String>,
) -> CompileOptions {
    CompileOptions {
        app_name: name,
        mode: args.mode.into(),
        allow_vm_scoped_binaries: args.allow_vm_scoped_binaries,
        use_federated_credentials: args.federated_credentials,
        enable_hot_reload: !args.no_hot_reload,
        cpu: args.cpu,
        memory_mib: args.memory,
        image,
        dockerfile,
        ..CompileOptions::default()
    }
}

fn load_and_compile(
    args: &CommonPolicyArgs,
    name: Option<String>,
    image: Option<String>,
    dockerfile: Option<String>,
) -> Result<PolicyIR, String> {
    let policy_yaml = fs::read_to_string(&args.policy)
        .map_err(|e| format!("failed to read policy '{}': {e}", args.policy.display()))?;

    let mut provider_sources = Vec::with_capacity(args.providers.len());
    for path in &args.providers {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read provider '{}': {e}", path.display()))?;
        provider_sources.push(raw);
    }
    let provider_refs: Vec<&str> = provider_sources.iter().map(String::as_str).collect();

    let options = build_compile_options(args, name, image, dockerfile);
    compile_policy_yaml(&policy_yaml, &provider_refs, &options).map_err(format_compile_error)
}

fn format_compile_error(err: CompileError) -> String {
    match err {
        CompileError::PolicyValidation(violations) => {
            let mut out = format!(
                "OpenShell policy failed validation ({} violation(s)):",
                violations.len()
            );
            for v in violations {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\n  - [{}] {}: {}", v.code, v.path, v.message);
            }
            out
        }
        CompileError::ProviderValidation {
            provider_id,
            violations,
        } => {
            let mut out = format!(
                "provider profile '{provider_id}' failed validation ({} violation(s)):",
                violations.len()
            );
            for v in violations {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\n  - [{}] {}: {}", v.code, v.path, v.message);
            }
            out
        }
        other => other.to_string(),
    }
}

fn cmd_inspect(args: &CommonPolicyArgs) -> Result<ExitCode, String> {
    let ir = load_and_compile(args, None, None, None)?;
    if args.json {
        let out = serde_json::to_string_pretty(&ir.compatibility)
            .map_err(|e| format!("failed to serialize compatibility report: {e}"))?;
        println!("{out}");
    } else {
        print!("{}", format_compatibility_text(&ir));
    }

    if ir.compatibility.compatible {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

fn cmd_emit_ir(args: &CommonPolicyArgs) -> Result<ExitCode, String> {
    let ir = load_and_compile(args, None, None, None)?;
    if ir.mode == TranslationMode::Strict && !ir.compatibility.compatible {
        eprint!("{}", format_compatibility_text(&ir));
        eprintln!(
            "Refusing to emit strict-mode PolicyIR due to {} unsupported finding(s). Re-run with --mode best-effort or fix the findings above.",
            ir.compatibility.summary.unsupported
        );
        return Ok(ExitCode::from(2));
    }

    let out = serde_json::to_string_pretty(&ir)
        .map_err(|e| format!("failed to serialize PolicyIR: {e}"))?;
    println!("{out}");
    Ok(ExitCode::SUCCESS)
}

fn cmd_compile(
    args: &CommonPolicyArgs,
    out_dir: &Path,
    name: Option<String>,
    image: Option<String>,
    dockerfile: Option<String>,
    runtime_spec: Option<&str>,
    format_ts: bool,
) -> Result<ExitCode, String> {
    let ir = load_and_compile(args, name, image, dockerfile)?;
    if !ir.compatibility.compatible {
        eprint!("{}", format_compatibility_text(&ir));
        eprintln!(
            "Compilation aborted: policy is incompatible in {:?} mode ({} unsupported finding(s)).",
            ir.mode, ir.compatibility.summary.unsupported
        );
        return Ok(ExitCode::from(2));
    }

    let project =
        codegen::generate_project(&ir, format_ts, runtime_spec).map_err(|e| e.to_string())?;

    for (rel_path, content) in &project.files {
        let full_path = out_dir.join(rel_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
        }
        fs::write(&full_path, content)
            .map_err(|e| format!("failed to write '{}': {e}", full_path.display()))?;

        if Path::new(rel_path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("sh"))
        {
            set_executable(&full_path)?;
        }
    }

    if args.json {
        let summary = serde_json::json!({
            "outDir": out_dir.display().to_string(),
            "appName": ir.app_name,
            "policyHash": ir.policy_hash,
            "compatible": ir.compatibility.compatible,
            "files": project.files.keys().collect::<Vec<_>>(),
            "oxcVerified": project.oxc_verified_files,
        });
        let out = serde_json::to_string_pretty(&summary)
            .map_err(|e| format!("failed to serialize compile summary: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "Compiled OpenShell policy -> Cloudflare Containers project in {}",
            out_dir.display()
        );
        println!("  App:           {}", ir.app_name);
        println!("  Policy SHA256: {}", ir.policy_hash);
        println!(
            "  Endpoints:     {} enforceable ({} intercept entries / {})",
            ir.endpoints.len(),
            ir.compatibility.intercept_budget.used_entries,
            ir.compatibility.intercept_budget.max_entries
        );
        println!(
            "  Oxc AST Check: PASSED ({} TypeScript files verified: {})",
            project.oxc_verified_files.len(),
            project.oxc_verified_files.join(", ")
        );
        println!("  Generated {} files.", project.files.len());
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_diff(current_path: &Path, candidate_path: &Path, json: bool) -> Result<ExitCode, String> {
    let cur_raw = fs::read_to_string(current_path)
        .map_err(|e| format!("failed to read '{}': {e}", current_path.display()))?;
    let cand_raw = fs::read_to_string(candidate_path)
        .map_err(|e| format!("failed to read '{}': {e}", candidate_path.display()))?;

    let cur_doc = parse_policy_yaml(&cur_raw)?;
    let cur_violations = validate_policy(&cur_doc);
    if !cur_violations.is_empty() {
        return Err(format_compile_error(CompileError::PolicyValidation(
            cur_violations,
        )));
    }

    let cand_doc = parse_policy_yaml(&cand_raw)?;
    let cand_violations = validate_policy(&cand_doc);
    if !cand_violations.is_empty() {
        return Err(format_compile_error(CompileError::PolicyValidation(
            cand_violations,
        )));
    }

    let diff_violations = validate_hot_reload_diff(&cur_doc, &cand_doc);
    let hot_reload_safe = diff_violations.is_empty();

    if json {
        let payload = serde_json::json!({
            "hotReloadSafe": hot_reload_safe,
            "violations": diff_violations,
        });
        let out = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize diff result: {e}"))?;
        println!("{out}");
    } else if hot_reload_safe {
        println!("HOT-RELOAD SAFE: startup-immutable sections (filesystem_policy, landlock, process) are unchanged.");
    } else {
        println!(
            "HOT-RELOAD REJECTED ({} immutable section violation(s)):",
            diff_violations.len()
        );
        for v in &diff_violations {
            println!("  - [{}] {}: {}", v.code, v.path, v.message);
        }
    }

    if hot_reload_safe {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

fn format_compatibility_text(ir: &PolicyIR) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let status = if ir.compatibility.compatible {
        "COMPATIBLE"
    } else {
        "INCOMPATIBLE (strict fail-closed)"
    };
    let mode_str = match ir.mode {
        TranslationMode::Strict => "strict",
        TranslationMode::BestEffort => "best-effort",
    };
    let instance_str = match ir.container.instance {
        ContainerInstanceIr::Tier(t) => serde_json::to_string(&t)
            .unwrap_or_default()
            .trim_matches('"')
            .to_owned(),
        ContainerInstanceIr::Custom(c) => {
            format!("{} vCPU / {} MiB / {} MB", c.vcpu, c.memory_mib, c.disk_mb)
        }
    };
    let strategy_str = serde_json::to_string(&ir.compatibility.intercept_budget.strategy)
        .unwrap_or_default()
        .trim_matches('"')
        .to_owned();
    let ca_str = serde_json::to_string(&ir.container.ca_trust_mode)
        .unwrap_or_default()
        .trim_matches('"')
        .to_owned();

    let _ = writeln!(out, "OpenShell -> Cloudflare Containers Compatibility Report");
    let _ = writeln!(out, "=======================================================");
    let _ = writeln!(out, "Status:             {status}");
    let _ = writeln!(out, "Mode:               {mode_str}");
    let _ = writeln!(out, "Policy SHA-256:     {}", ir.policy_hash);
    let _ = writeln!(out, "Instance Tier:      {instance_str}");
    let _ = writeln!(
        out,
        "Intercept Strategy: {strategy_str} ({}/{} entries)",
        ir.compatibility.intercept_budget.used_entries,
        ir.compatibility.intercept_budget.max_entries
    );
    let _ = writeln!(out, "CA Trust Mode:      {ca_str}");
    let _ = writeln!(
        out,
        "Summary:            {} native | {} degraded | {} unsupported",
        ir.compatibility.summary.native,
        ir.compatibility.summary.degraded,
        ir.compatibility.summary.unsupported
    );

    if !ir.secrets_required.is_empty() {
        let _ = writeln!(out, "Workers Secrets:    {}", ir.secrets_required.join(", "));
    }
    if !ir.federated_credentials.is_empty() {
        let list: Vec<String> = ir
            .federated_credentials
            .iter()
            .map(|f| format!("{} ({:?})", f.binding, f.provider))
            .collect();
        let _ = writeln!(out, "Federated OIDC:     {}", list.join(", "));
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Findings:");
    for finding in &ir.compatibility.findings {
        let tag = match finding.tier {
            CompatibilityTier::Native => "[NATIVE]     ",
            CompatibilityTier::Degraded => "[DEGRADED]   ",
            CompatibilityTier::Unsupported => "[UNSUPPORTED]",
        };
        let _ = writeln!(out, "  {tag} {}: {}", finding.policy_path, finding.summary);
        let _ = writeln!(out, "                Cloudflare: {}", finding.cloudflare_mechanism);
        if let Some(ref rem) = finding.remediation {
            let _ = writeln!(out, "                Action:     {rem}");
        }
    }

    out
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)
        .map_err(|e| format!("failed to chmod '{}': {e}", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}
