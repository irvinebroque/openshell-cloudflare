// SPDX-License-Identifier: Apache-2.0

//! In-process `VoidZero` Oxc TypeScript AST parser & codegen verification.
//!
//! Guarantees statically before writing to disk that every emitted `.ts` file
//! parses cleanly with zero syntax errors and survives AST round-trip codegen.

use std::io::Write;
use std::process::{Command, Stdio};

use oxc_allocator::Allocator;
use oxc_codegen::Codegen;
use oxc_parser::Parser;
use oxc_span::SourceType;

/// Parse `source` in-process with `oxc_parser`, verify zero diagnostics and
/// clean `oxc_codegen` round-trip, and optionally format via `oxfmt` if
/// requested and installed on `PATH`.
pub fn verify_and_normalize_ts(
    filename: &str,
    source: &str,
    format_with_oxfmt: bool,
) -> Result<String, String> {
    parse_and_codegen_check(filename, source)?;

    if format_with_oxfmt
        && let Some(formatted) = try_run_oxfmt(filename, source)
    {
        parse_and_codegen_check(filename, &formatted)?;
        return Ok(formatted);
    }

    Ok(source.to_owned())
}

fn parse_and_codegen_check(filename: &str, source: &str) -> Result<String, String> {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(filename).unwrap_or_else(|_| SourceType::ts());

    let parsed = Parser::new(&allocator, source, source_type).parse();
    if !parsed.diagnostics.is_empty() {
        let mut msg = format!("Oxc TypeScript verification failed for '{filename}':");
        for err in &parsed.diagnostics {
            use std::fmt::Write as _;
            let _ = write!(&mut msg, "\n  - {err}");
        }
        return Err(msg);
    }

    let emitted = Codegen::new().build(&parsed.program).code;
    if emitted.trim().is_empty() && !source.trim().is_empty() {
        return Err(format!(
            "Oxc codegen round-trip produced empty output for '{filename}'"
        ));
    }

    // Verify the codegen round-trip output also parses cleanly.
    let roundtrip_alloc = Allocator::default();
    let roundtrip = Parser::new(&roundtrip_alloc, &emitted, source_type).parse();
    if !roundtrip.diagnostics.is_empty() {
        return Err(format!(
            "Oxc codegen round-trip re-parse failed for '{filename}'"
        ));
    }

    Ok(emitted)
}

fn try_run_oxfmt(filename: &str, source: &str) -> Option<String> {
    let mut child = Command::new("oxfmt")
        .arg("--stdin-filepath")
        .arg(filename)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(source.as_bytes()).is_err()
    {
        return None;
    }

    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }

    let formatted = String::from_utf8(output.stdout).ok()?;
    if formatted.trim().is_empty() {
        None
    } else {
        Some(formatted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_valid_typescript_with_oxc() {
        let valid = "
export interface Env {
  SANDBOX: unknown;
}
export const answer: number = 42;
";
        let out = verify_and_normalize_ts("src/index.ts", valid, false)
            .expect("valid TS must pass Oxc verification");
        assert!(out.contains("export const answer: number = 42;"));
    }

    #[test]
    fn rejects_invalid_typescript_syntax_with_diagnostics() {
        let broken = "export function broken( { return 1;;";
        let err = verify_and_normalize_ts("src/broken.ts", broken, false)
            .expect_err("invalid TS must be rejected by Oxc");
        assert!(err.contains("Oxc TypeScript verification failed"));
    }
}
