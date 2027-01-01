// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import { afterAll, describe, expect, it } from "vitest";
import { OpenShellRuntimeEngine, type PolicyIR } from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "../../..");
const CLI_BIN = path.join(REPO_ROOT, "target/release/openshell-cf");
const IR_SCHEMA_PATH = path.join(REPO_ROOT, "spec/policy-ir.schema.json");

const ajv2020 = new Ajv2020({ allErrors: true, strict: false });
const irSchema = JSON.parse(fs.readFileSync(IR_SCHEMA_PATH, "utf8")) as Record<string, unknown>;
const validatePolicyIr = ajv2020.compile(irSchema);

const tempDirs: string[] = [];

afterAll(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function emitIr(policyRelPath: string, extraArgs: string[] = []): PolicyIR {
  const policyPath = path.join(REPO_ROOT, policyRelPath);
  const stdout = execFileSync(CLI_BIN, ["emit-ir", policyPath, ...extraArgs], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  return JSON.parse(stdout) as PolicyIR;
}

function assertMatchesPolicyIrSchema(ir: unknown, label: string): void {
  const valid = validatePolicyIr(ir);
  if (!valid) {
    throw new Error(
      `PolicyIR schema validation failed for ${label}:\n${JSON.stringify(validatePolicyIr.errors, null, 2)}`,
    );
  }
}

describe("Cross-Language Rust -> PolicyIR JSON Schema -> TypeScript Runtime E2E", () => {
  const sreIr = emitIr("examples/sre-agent/policy.yaml", [
    "--provider",
    path.join(REPO_ROOT, "examples/providers/aws.yaml"),
  ]);

  const githubIr = emitIr("examples/github-readonly/policy.yaml", [
    "--provider",
    path.join(REPO_ROOT, "examples/providers/github.yaml"),
    "--allow-vm-scoped-binaries",
  ]);

  const redisIr = emitIr("examples/redis-tcp-strict/policy.yaml", ["--mode", "best-effort"]);

  it("validates every Rust-emitted PolicyIR against spec/policy-ir.schema.json (Draft 2020-12)", () => {
    assertMatchesPolicyIrSchema(sreIr, "sre-agent + aws provider");
    assertMatchesPolicyIrSchema(githubIr, "github-readonly + github provider");
    assertMatchesPolicyIrSchema(redisIr, "redis-tcp-strict (best-effort)");

    expect(sreIr.compatibility.compatible).toBe(true);
    expect(githubIr.compatibility.compatible).toBe(true);
    expect(redisIr.mode).toBe("best-effort");
    expect(redisIr.compatibility.compatible).toBe(true);
    expect(redisIr.endpoints).toHaveLength(0);
    expect(redisIr.compatibility.summary.unsupported).toBeGreaterThan(0);
  });

  it("enforces SRE agent PagerDuty REST rules, MCP tool rules, AWS Bedrock SigV4 signing, and content-guard redaction", async () => {
    const captured: { request: Request | null; bodyText: string } = {
      request: null,
      bodyText: "",
    };

    const engine = new OpenShellRuntimeEngine({
      ir: sreIr,
      sandboxId: "sbx-sre-e2e",
      sandboxName: "sre-agent",
      resolveSecret: (secretName) => {
        const secrets: Record<string, string> = {
          AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
          AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          AWS_SESSION_TOKEN: "FwoGZXIvYXdzEBYaDTestSessionToken",
        };
        return secrets[secretName];
      },
      upstreamFetch: async (input) => {
        const req = input instanceof Request ? input : new Request(input);
        captured.request = req.clone();
        captured.bodyText =
          req.method !== "GET" && req.method !== "HEAD" ? await req.clone().text() : "";

        if (new URL(req.url).hostname === "api.pagerduty.com") {
          return new Response(
            JSON.stringify({
              incident: "INC-42",
              notes: "Reset with internal-runbook-secret immediately",
            }),
            {
              status: 200,
              headers: { "content-type": "application/json" },
            },
          );
        }

        return new Response(JSON.stringify({ ok: true, echoed: captured.bodyText }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });

    // 1. Allowed PagerDuty GET + response-phase content-guard redaction + X-OpenShell-Request-ID
    const pdGet = await engine.handleRequest(
      new Request("https://api.pagerduty.com/incidents/P12345", { method: "GET" }),
    );
    expect(pdGet.allowed).toBe(true);
    expect(pdGet.response.status).toBe(200);
    expect(captured.request?.headers.get("x-openshell-request-id")).toBe(pdGet.correlationId);
    const pdBody = await pdGet.response.text();
    expect(pdBody).not.toContain("internal-runbook-secret");
    expect(pdBody).toContain("[REDACTED]");

    // 2. Denied PagerDuty DELETE
    const pdDelete = await engine.handleRequest(
      new Request("https://api.pagerduty.com/incidents/P12345", { method: "DELETE" }),
    );
    expect(pdDelete.allowed).toBe(false);
    expect(pdDelete.response.status).toBe(403);

    // 3. MCP 2025-11-25 metrics.cpu allowed vs metrics.delete_all denied
    const mcpAllow = await engine.handleRequest(
      new Request("https://mcp.telemetry.example.com/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "mcp-protocol-version": "2025-11-25",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "metrics.cpu", arguments: { window: "5m" } },
        }),
      }),
    );
    expect(mcpAllow.allowed).toBe(true);
    expect(mcpAllow.response.status).toBe(200);

    const mcpDeny = await engine.handleRequest(
      new Request("https://mcp.telemetry.example.com/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "mcp-protocol-version": "2025-11-25",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "metrics.delete_all", arguments: {} },
        }),
      }),
    );
    expect(mcpDeny.allowed).toBe(false);
    expect(mcpDeny.response.status).toBe(403);

    // 4. AWS Bedrock SigV4 signing + request-phase content-guard redaction
    const bedrockReq = new Request(
      "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3/converse",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "AWS4-HMAC-SHA256 Credential=placeholder/ignored",
        },
        body: JSON.stringify({
          prompt: "Do not leak prod-db-master-password to upstream",
        }),
      },
    );
    const bedrockRes = await engine.handleRequest(bedrockReq);
    expect(bedrockRes.allowed).toBe(true);
    expect(bedrockRes.response.status).toBe(200);
    expect(captured.bodyText).not.toContain("prod-db-master-password");
    expect(captured.bodyText).toContain("[REDACTED]");

    const authHeader = captured.request?.headers.get("authorization") ?? "";
    expect(authHeader).toMatch(
      /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/\d{8}\/us-east-1\/bedrock\/aws4_request, SignedHeaders=/,
    );
    expect(captured.request?.headers.get("x-amz-date")).toMatch(/^\d{8}T\d{6}Z$/);
    expect(captured.request?.headers.get("x-amz-content-sha256")).toMatch(/^[0-9a-f]{64}$/);
    expect(captured.request?.headers.get("x-amz-security-token")).toBe(
      "FwoGZXIvYXdzEBYaDTestSessionToken",
    );
    expect(JSON.stringify(bedrockRes.events)).not.toContain(
      "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    );
  });

  it("enforces GitHub provider Bearer token resolution and GraphQL read-only rules", async () => {
    const githubSecret = "ghp_RealSuperSecretTokenValue987654321";
    let capturedAuthHeader: string | null = null;

    const githubCred = githubIr.credentials.find((c) => c.envVar === "GITHUB_TOKEN");
    expect(githubCred).toBeDefined();

    const engine = new OpenShellRuntimeEngine({
      ir: githubIr,
      sandboxId: "sbx-gh-e2e",
      sandboxName: "github-readonly",
      resolveSecret: (name) =>
        name === githubCred?.cloudflareSecretName ? githubSecret : undefined,
      upstreamFetch: async (input) => {
        const req = input instanceof Request ? input : new Request(input);
        capturedAuthHeader = req.headers.get("authorization");
        return new Response(JSON.stringify({ data: { viewer: { login: "octocat" } } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });

    // 1. REST GET with Bearer placeholder resolution
    const restRes = await engine.handleRequest(
      new Request("https://api.github.com/repos/nvidia/openshell", {
        method: "GET",
        headers: {
          authorization: `Bearer ${githubCred!.placeholder}`,
        },
      }),
    );
    expect(restRes.allowed).toBe(true);
    expect(restRes.response.status).toBe(200);
    expect(capturedAuthHeader).toBe(`Bearer ${githubSecret}`);
    expect(JSON.stringify(restRes.events)).not.toContain(githubSecret);

    // 2. GraphQL query allowed (with Bearer placeholder resolution)
    capturedAuthHeader = null;
    const gqlQuery = await engine.handleRequest(
      new Request("https://api.github.com/graphql", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${githubCred!.placeholder}`,
        },
        body: JSON.stringify({ query: "query ViewerInfo { viewer { login } }" }),
      }),
    );
    expect(gqlQuery.allowed).toBe(true);
    expect(gqlQuery.response.status).toBe(200);
    expect(capturedAuthHeader).toBe(`Bearer ${githubSecret}`);

    // 3. GraphQL mutation denied under read-only access
    const gqlMutation = await engine.handleRequest(
      new Request("https://api.github.com/graphql", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${githubCred!.placeholder}`,
        },
        body: JSON.stringify({
          query: 'mutation { createIssue(input: { title: "nope" }) { issue { id } } }',
        }),
      }),
    );
    expect(gqlMutation.allowed).toBe(false);
    expect(gqlMutation.response.status).toBe(403);
  });

  it("compiles a complete Cloudflare Containers project via openshell-cf compile with all 10 files and minimal src/index.ts", () => {
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "openshell-cf-compile-"));
    tempDirs.push(outDir);

    execFileSync(
      CLI_BIN,
      [
        "compile",
        path.join(REPO_ROOT, "examples/sre-agent/policy.yaml"),
        "--provider",
        path.join(REPO_ROOT, "examples/providers/aws.yaml"),
        "--name",
        "sre-agent-e2e",
        "--out",
        outDir,
      ],
      {
        cwd: REPO_ROOT,
        encoding: "utf8",
      },
    );

    const expectedFiles = [
      "policy.ir.json",
      "src/index.ts",
      "wrangler.jsonc",
      "cloudflare.config.ts",
      "container/Dockerfile",
      "container/openshell-bootstrap.sh",
      "tests/policy.test.ts",
      "package.json",
      "tsconfig.json",
      "compatibility-report.json",
    ];

    for (const rel of expectedFiles) {
      const fullPath = path.join(outDir, rel);
      expect(fs.existsSync(fullPath), `expected generated file ${rel}`).toBe(true);
    }

    const bootstrapStat = fs.statSync(path.join(outDir, "container/openshell-bootstrap.sh"));
    expect((bootstrapStat.mode & 0o111) !== 0).toBe(true);

    const indexSrc = fs.readFileSync(path.join(outDir, "src/index.ts"), "utf8");
    const indexLines = indexSrc.trimEnd().split("\n");
    expect(indexLines.length).toBeLessThan(80);

    const compiledIr = JSON.parse(
      fs.readFileSync(path.join(outDir, "policy.ir.json"), "utf8"),
    ) as PolicyIR;
    assertMatchesPolicyIrSchema(compiledIr, "compiled policy.ir.json");
    expect(compiledIr.appName).toBe("sre-agent-e2e");
  });

  it("streams text/event-stream (SSE) responses unbuffered and enforces bounded request/response inspection caps", async () => {
    // 1. SSE stream must not block waiting for EOF even when response middlewares are active
    let streamController: ReadableStreamDefaultController<Uint8Array> | undefined;
    const sseStream = new ReadableStream<Uint8Array>({
      start(controller) {
        streamController = controller;
        controller.enqueue(new TextEncoder().encode("data: token-1\n\n"));
      },
    });

    const sseEngine = new OpenShellRuntimeEngine({
      ir: sreIr,
      sandboxId: "sbx-sse",
      sandboxName: "sre-sse",
      resolveSecret: () => undefined,
      maxInspectRequestBytes: 128,
      maxInspectResponseBytes: 128,
      upstreamFetch: async () =>
        new Response(sseStream, {
          status: 200,
          headers: { "content-type": "text/event-stream; charset=utf-8" },
        }),
    });

    const sseDecision = await sseEngine.handleRequest(
      new Request("https://api.pagerduty.com/incidents/P12345", { method: "GET" }),
    );
    expect(sseDecision.allowed).toBe(true);
    expect(sseDecision.response.status).toBe(200);
    // Stream is still open and readable chunk-by-chunk
    const reader = sseDecision.response.body!.getReader();
    const firstChunk = await reader.read();
    expect(new TextDecoder().decode(firstChunk.value)).toBe("data: token-1\n\n");
    streamController?.close();
    await reader.cancel();

    // 2. Oversized fail_closed JSON response -> 502 middleware_response_too_large
    const largeRespEngine = new OpenShellRuntimeEngine({
      ir: sreIr,
      sandboxId: "sbx-large-resp",
      sandboxName: "sre-large-resp",
      resolveSecret: () => undefined,
      maxInspectResponseBytes: 64,
      upstreamFetch: async () =>
        new Response(JSON.stringify({ data: "x".repeat(256) }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });

    const largeRespDecision = await largeRespEngine.handleRequest(
      new Request("https://api.pagerduty.com/incidents/P12345", { method: "GET" }),
    );
    expect(largeRespDecision.allowed).toBe(false);
    expect(largeRespDecision.response.status).toBe(502);

    // 3. Oversized fail_open response with declared Content-Length passes through unbuffered
    const failOpenIr: PolicyIR = structuredClone(sreIr);
    for (const mw of failOpenIr.middlewares) {
      mw.onError = "fail_open";
    }
    const largePayload = JSON.stringify({ data: "y".repeat(256) });
    const failOpenEngine = new OpenShellRuntimeEngine({
      ir: failOpenIr,
      sandboxId: "sbx-fail-open",
      sandboxName: "sre-fail-open",
      resolveSecret: () => undefined,
      maxInspectResponseBytes: 64,
      upstreamFetch: async () =>
        new Response(largePayload, {
          status: 200,
          headers: {
            "content-type": "application/json",
            "content-length": String(largePayload.length),
          },
        }),
    });
    const failOpenDecision = await failOpenEngine.handleRequest(
      new Request("https://api.pagerduty.com/incidents/P12345", { method: "GET" }),
    );
    expect(failOpenDecision.allowed).toBe(true);
    expect(failOpenDecision.response.status).toBe(200);
    expect(await failOpenDecision.response.text()).toBe(largePayload);

    // 4. Oversized request body under inspection -> 413 request_body_too_large
    const largeReqDecision = await sseEngine.handleRequest(
      new Request("https://mcp.telemetry.example.com/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "mcp-protocol-version": "2025-11-25",
        },
        body: JSON.stringify({ payload: "z".repeat(512) }),
      }),
    );
    expect(largeReqDecision.allowed).toBe(false);
    expect(largeReqDecision.response.status).toBe(413);
  });
});
