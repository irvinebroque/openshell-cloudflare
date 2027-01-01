// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "../../..");
const CLI_BIN = path.join(REPO_ROOT, "target/release/openshell-cf");
const VITEST_BIN = path.join(REPO_ROOT, "node_modules/.bin/vitest");
const OXLINT_BIN = path.join(REPO_ROOT, "node_modules/.bin/oxlint");
const OXLINT_CONFIG = path.join(REPO_ROOT, "oxlint.json");
const RUNTIME_PKG_DIR = path.join(REPO_ROOT, "packages/runtime");
const ROOT_VITEST_PKG_DIR = path.join(REPO_ROOT, "node_modules/vitest");

const tempDirs: string[] = [];

afterAll(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function createTempProjectDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function linkWorkspaceRuntimeAndVitest(projectDir: string): void {
  const scopeDir = path.join(projectDir, "node_modules/@openshell");
  fs.mkdirSync(scopeDir, { recursive: true });
  fs.symlinkSync(RUNTIME_PKG_DIR, path.join(scopeDir, "cloudflare-runtime"), "dir");
  fs.symlinkSync(ROOT_VITEST_PKG_DIR, path.join(projectDir, "node_modules/vitest"), "dir");
}

describe("Generated Cloudflare Project End-to-End Smoke Test", () => {
  it("compiles examples/sre-agent, executes its auto-generated tests/policy.test.ts via vitest, and passes oxlint", () => {
    const outDir = createTempProjectDir("openshell-sre-smoke-");

    const compileStdout = execFileSync(
      CLI_BIN,
      [
        "compile",
        path.join(REPO_ROOT, "examples/sre-agent/policy.yaml"),
        "-p",
        path.join(REPO_ROOT, "examples/providers/aws.yaml"),
        "--name",
        "sre-smoke",
        "--runtime-spec",
        `file:${RUNTIME_PKG_DIR}`,
        "-o",
        outDir,
      ],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    expect(compileStdout).toContain("Oxc AST Check: PASSED");

    const indexTsPath = path.join(outDir, "src/index.ts");
    const policyTestPath = path.join(outDir, "tests/policy.test.ts");
    expect(fs.existsSync(indexTsPath)).toBe(true);
    expect(fs.existsSync(policyTestPath)).toBe(true);

    const indexSource = fs.readFileSync(indexTsPath, "utf8");
    expect(indexSource).toContain("controlAuth: { bearerToken: env.OPENSHELL_CONTROL_TOKEN }");
    const wranglerSource = fs.readFileSync(path.join(outDir, "wrangler.jsonc"), "utf8");
    expect(wranglerSource).toContain("OPENSHELL_CONTROL_TOKEN");
    const pkgJson = JSON.parse(fs.readFileSync(path.join(outDir, "package.json"), "utf8")) as {
      dependencies: Record<string, string>;
    };
    expect(pkgJson.dependencies["@openshell/cloudflare-runtime"]).toBe(`file:${RUNTIME_PKG_DIR}`);

    const policyTestSource = fs.readFileSync(policyTestPath, "utf8");
    expect(policyTestSource).toContain("// SPDX-License-Identifier: Apache-2.0");
    expect(policyTestSource).toContain("api.pagerduty.com");
    expect(policyTestSource).toContain("bedrock-runtime.us-east-1.amazonaws.com");
    expect(policyTestSource).toContain("mcp.telemetry.example.com");
    expect(policyTestSource).toContain("169.254.169.254");
    expect(policyTestSource).toContain("evil-sni.invalid");

    linkWorkspaceRuntimeAndVitest(outDir);

    // Actually execute the auto-generated Vitest conformance suite
    const vitestStdout = execFileSync(VITEST_BIN, ["run", "--root", outDir], {
      cwd: outDir,
      encoding: "utf8",
    });
    expect(vitestStdout).toContain("tests/policy.test.ts");
    expect(vitestStdout).toMatch(/12 passed/);

    // Lint the auto-generated TypeScript files with Oxlint
    const oxlintStdout = execFileSync(
      OXLINT_BIN,
      ["--config", OXLINT_CONFIG, indexTsPath, policyTestPath],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    expect(oxlintStdout).toContain("0 warnings and 0 errors");
  });

  it("compiles examples/github-readonly and executes its auto-generated tests/policy.test.ts cleanly", () => {
    const outDir = createTempProjectDir("openshell-gh-smoke-");

    execFileSync(
      CLI_BIN,
      [
        "compile",
        path.join(REPO_ROOT, "examples/github-readonly/policy.yaml"),
        "-p",
        path.join(REPO_ROOT, "examples/providers/github.yaml"),
        "--allow-vm-scoped-binaries",
        "--name",
        "gh-smoke",
        "-o",
        outDir,
      ],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );

    linkWorkspaceRuntimeAndVitest(outDir);

    const vitestStdout = execFileSync(VITEST_BIN, ["run", "--root", outDir], {
      cwd: outDir,
      encoding: "utf8",
    });
    expect(vitestStdout).toContain("tests/policy.test.ts");
    expect(vitestStdout).toMatch(/11 passed/);

    const oxlintStdout = execFileSync(
      OXLINT_BIN,
      [
        "--config",
        OXLINT_CONFIG,
        path.join(outDir, "src/index.ts"),
        path.join(outDir, "tests/policy.test.ts"),
      ],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    expect(oxlintStdout).toContain("0 warnings and 0 errors");
  });
});
