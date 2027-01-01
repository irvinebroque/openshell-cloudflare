// SPDX-License-Identifier: Apache-2.0

import { SELF, evictDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import srePolicyYaml from "../../../examples/sre-agent/policy.yaml";
import type { OcsfEvent, PolicyIR } from "../src/index.js";
import type { SmokeEnv } from "./worker.js";

const smokeEnv = env as unknown as SmokeEnv;
const CONTROL_AUTH_HEADER = "Bearer workerd-smoke-control-token";

function controlHeaders(
  sandbox: string,
  extra?: Record<string, string>,
): Record<string, string> {
  return {
    authorization: CONTROL_AUTH_HEADER,
    "X-OpenShell-Sandbox": sandbox,
    ...extra,
  };
}

function appendStatuspageEndpoint(baseYaml: string): string {
  return `${baseYaml.trimEnd()}

  statuspage_api:
    name: statuspage-readonly
    endpoints:
      - host: api.statuspage.io
        port: 443
        protocol: rest
        enforcement: enforce
        rules:
          - allow:
              method: GET
              path: /v1/pages/**
          - allow:
              method: GET
              path: /v1/pages
    binaries:
      - path: "/**"
`;
}

function mutateFilesystemReadOnly(baseYaml: string): string {
  const updated = baseYaml.replace(
    "read_only: [/bin, /usr, /lib, /etc, /app, /var/log]",
    "read_only: [/bin, /usr, /lib, /etc, /app, /var/log, /opt]",
  );
  if (updated === baseYaml) {
    throw new Error("Failed to mutate filesystem_policy.read_only in SRE policy");
  }
  return updated;
}

async function dispatchOutbound(
  sandboxName: string,
  payload: {
    url: string;
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    expectedSniHost?: string;
  },
): Promise<Response> {
  return SELF.fetch("https://smoke.example/_test/outbound", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "X-OpenShell-Sandbox": sandboxName,
    },
    body: JSON.stringify(payload),
  });
}

describe("Cloudflare workerd Integration Smoke Test (DO SQLite + Wasm YAML Hot-Reload + WebCrypto SigV4)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("1. enforces Bearer auth on /_openshell/* and serves status + policy from real DO SQLite storage (generation 1)", async () => {
    const sandbox = "smoke-status";

    // Unauthenticated control-plane requests must be rejected with 401
    const unauthResp = await SELF.fetch("https://smoke.example/_openshell/status", {
      headers: { "X-OpenShell-Sandbox": sandbox },
    });
    expect(unauthResp.status).toBe(401);
    await unauthResp.text();

    const statusResp = await SELF.fetch("https://smoke.example/_openshell/status", {
      headers: controlHeaders(sandbox),
    });
    expect(statusResp.status).toBe(200);
    const status = (await statusResp.json()) as {
      sandboxName: string;
      generation: number;
      policyHash: string;
      interceptEntriesMax: number;
    };
    expect(status.sandboxName).toBe("openshell-workerd-smoke");
    expect(status.generation).toBe(1);
    expect(status.policyHash).toMatch(/^[0-9a-f]{64}$/);
    expect(status.interceptEntriesMax).toBe(128);

    const policyResp = await SELF.fetch("https://smoke.example/_openshell/policy", {
      headers: controlHeaders(sandbox),
    });
    expect(policyResp.status).toBe(200);
    const policy = (await policyResp.json()) as {
      generation: number;
      policyHash: string;
      ir: PolicyIR;
    };
    expect(policy.generation).toBe(1);
    expect(policy.policyHash).toBe(status.policyHash);
    expect(policy.ir.irVersion).toBe(1);
    expect(policy.ir.endpoints.map((ep) => ep.host)).toEqual([
      "bedrock-runtime.us-east-1.amazonaws.com",
      "mcp.telemetry.example.com",
      "api.pagerduty.com",
    ]);
  });

  it("2. enforces PagerDuty REST + content-guard redaction, MCP tools, real WebCrypto SigV4, and SNI spoofing OCSF 2004", async () => {
    const sandbox = "smoke-outbound";

    let capturedPagerDutyRequestId: string | null = null;
    let capturedBedrockHeaders: Record<string, string> = {};
    const upstreamHits: string[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const req = input instanceof Request ? input : new Request(String(input));
      const u = new URL(req.url);
      upstreamHits.push(`${req.method} ${u.hostname}${u.pathname}`);

      if (u.hostname === "api.pagerduty.com" && u.pathname === "/incidents/P12345") {
        capturedPagerDutyRequestId = req.headers.get("x-openshell-request-id");
        return new Response(
          JSON.stringify({
            id: "P12345",
            note: "Emergency token is internal-runbook-secret and db is prod-db-master-password",
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        );
      }

      if (u.hostname === "mcp.telemetry.example.com" && u.pathname === "/mcp") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { cpu: 0.42 } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      if (
        u.hostname === "bedrock-runtime.us-east-1.amazonaws.com" &&
        u.pathname === "/model/anthropic.claude-3-7/converse"
      ) {
        capturedBedrockHeaders = Object.fromEntries(req.headers.entries());
        return new Response(JSON.stringify({ output: { message: "ok" } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      throw new Error(`Unexpected upstream fetch in workerd test: ${req.method} ${req.url}`);
    });

    // 2a. PagerDuty GET allowed + X-OpenShell-Request-ID + response content-guard redaction
    const pdGet = await dispatchOutbound(sandbox, {
      url: "https://api.pagerduty.com/incidents/P12345",
      method: "GET",
      expectedSniHost: "api.pagerduty.com",
    });
    expect(pdGet.status).toBe(200);
    expect(capturedPagerDutyRequestId).toBeTruthy();
    const pdBodyText = await pdGet.text();
    expect(pdBodyText).not.toContain("internal-runbook-secret");
    expect(pdBodyText).not.toContain("prod-db-master-password");
    expect(pdBodyText).toContain("[REDACTED]");

    // 2b. PagerDuty DELETE blocked 403 (never reaches upstream)
    const pdDelete = await dispatchOutbound(sandbox, {
      url: "https://api.pagerduty.com/incidents/P12345",
      method: "DELETE",
      expectedSniHost: "api.pagerduty.com",
    });
    expect(pdDelete.status).toBe(403);
    await pdDelete.text();

    // 2c. MCP tools/call metrics.cpu allowed vs metrics.delete_series blocked 403
    const mcpAllow = await dispatchOutbound(sandbox, {
      url: "https://mcp.telemetry.example.com/mcp",
      method: "POST",
      headers: {
        "content-type": "application/json",
        "mcp-protocol-version": "2025-11-25",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "metrics.cpu", arguments: {} },
      }),
      expectedSniHost: "mcp.telemetry.example.com",
    });
    expect(mcpAllow.status).toBe(200);
    await mcpAllow.text();

    const mcpDeny = await dispatchOutbound(sandbox, {
      url: "https://mcp.telemetry.example.com/mcp",
      method: "POST",
      headers: {
        "content-type": "application/json",
        "mcp-protocol-version": "2025-11-25",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "metrics.delete_series", arguments: {} },
      }),
      expectedSniHost: "mcp.telemetry.example.com",
    });
    expect(mcpDeny.status).toBe(403);
    await mcpDeny.text();

    // 2d. AWS Bedrock sigv4:body signed with REAL workerd WebCrypto crypto.subtle
    const bedrockResp = await dispatchOutbound(sandbox, {
      url: "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-7/converse",
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ messages: [{ role: "user", content: [{ text: "triage" }] }] }),
      expectedSniHost: "bedrock-runtime.us-east-1.amazonaws.com",
    });
    expect(bedrockResp.status).toBe(200);
    await bedrockResp.text();
    expect(capturedBedrockHeaders.authorization).toMatch(
      /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/\d{8}\/us-east-1\/bedrock\/aws4_request, SignedHeaders=[^,]+, Signature=[0-9a-f]{64}$/,
    );
    expect(capturedBedrockHeaders["x-amz-date"]).toMatch(/^\d{8}T\d{6}Z$/);
    expect(capturedBedrockHeaders["x-amz-content-sha256"]).toMatch(/^[0-9a-f]{64}$/);
    expect(capturedBedrockHeaders["x-amz-security-token"]).toBe(
      "FwoGZXIvYXdzEBYaDTestSessionToken",
    );
    expect(JSON.stringify(capturedBedrockHeaders)).not.toContain(
      "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    );

    // 2e. SNI vs Host spoofing blocked 403 + OCSF 2004 Detection Finding logged
    const spoofResp = await dispatchOutbound(sandbox, {
      url: "https://api.pagerduty.com/incidents/P12345",
      method: "GET",
      expectedSniHost: "evil-sni.invalid",
    });
    expect(spoofResp.status).toBe(403);
    await spoofResp.text();

    // Verify ONLY the 3 allowed requests ever reached upstream fetch
    expect(upstreamHits).toEqual([
      "GET api.pagerduty.com/incidents/P12345",
      "POST mcp.telemetry.example.com/mcp",
      "POST bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-7/converse",
    ]);

    const logsResp = await SELF.fetch("https://smoke.example/_openshell/logs", {
      headers: controlHeaders(sandbox),
    });
    expect(logsResp.status).toBe(200);
    const logsBody = (await logsResp.json()) as { events: OcsfEvent[] };
    const sniFinding = logsBody.events.find((e) => e.class_uid === 2004);
    expect(sniFinding).toBeDefined();
    expect(sniFinding?.severity_id).toBeGreaterThanOrEqual(4);
  });

  it("3. performs LIVE Wasm YAML hot-reload inside workerd, persists to real DO SQLite across eviction, and immediately allows api.statuspage.io", async () => {
    const sandbox = "smoke-hotreload";

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const req = input instanceof Request ? input : new Request(String(input));
      const u = new URL(req.url);
      if (u.hostname === "api.statuspage.io" && u.pathname === "/v1/pages") {
        return new Response(JSON.stringify({ pages: [{ id: "page-1", name: "Core API" }] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      throw new Error(`Unexpected upstream fetch in hot-reload test: ${req.method} ${req.url}`);
    });

    // Before reload: api.statuspage.io must be default-denied (403)
    const beforeResp = await dispatchOutbound(sandbox, {
      url: "https://api.statuspage.io/v1/pages",
      method: "GET",
      expectedSniHost: "api.statuspage.io",
    });
    expect(beforeResp.status).toBe(403);
    await beforeResp.text();

    // Live raw YAML POST compiled by openshell_cf_wasm.wasm inside workerd
    const updatedYaml = appendStatuspageEndpoint(srePolicyYaml);
    const reloadResp = await SELF.fetch("https://smoke.example/_openshell/policy", {
      method: "POST",
      headers: controlHeaders(sandbox, { "content-type": "text/yaml; charset=utf-8" }),
      body: updatedYaml,
    });
    expect(reloadResp.status).toBe(200);
    const reloadBody = (await reloadResp.json()) as {
      ok: boolean;
      generation: number;
      policyHash: string;
    };
    expect(reloadBody.ok).toBe(true);
    expect(reloadBody.generation).toBe(2);

    // Immediately allowed under generation 2
    const afterResp = await dispatchOutbound(sandbox, {
      url: "https://api.statuspage.io/v1/pages",
      method: "GET",
      expectedSniHost: "api.statuspage.io",
    });
    expect(afterResp.status).toBe(200);
    const afterData = (await afterResp.json()) as { pages: Array<{ id: string }> };
    expect(afterData.pages[0]?.id).toBe("page-1");

    // Evict the Durable Object to verify generation 2 persisted in real SQLite DO storage
    vi.restoreAllMocks();
    const stub = smokeEnv.SANDBOX.get(smokeEnv.SANDBOX.idFromName(sandbox));
    await evictDurableObject(stub);

    const statusAfterEvict = await SELF.fetch("https://smoke.example/_openshell/status", {
      headers: controlHeaders(sandbox),
    });
    expect(statusAfterEvict.status).toBe(200);
    const postEvict = (await statusAfterEvict.json()) as {
      generation: number;
      policyHash: string;
    };
    expect(postEvict.generation).toBe(2);
    expect(postEvict.policyHash).toBe(reloadBody.policyHash);
  });

  it("4. rejects immutable filesystem_policy edit via raw YAML POST with HTTP 409, retains generation 2, and logs OCSF 5019 retained_last_valid", async () => {
    const sandbox = "smoke-immutable";

    // First hot-reload to generation 2
    const networkOnlyYaml = appendStatuspageEndpoint(srePolicyYaml);
    const gen2Resp = await SELF.fetch("https://smoke.example/_openshell/policy", {
      method: "POST",
      headers: controlHeaders(sandbox, { "content-type": "text/yaml" }),
      body: networkOnlyYaml,
    });
    expect(gen2Resp.status).toBe(200);
    const gen2Body = (await gen2Resp.json()) as { generation: number; policyHash: string };
    expect(gen2Body.generation).toBe(2);

    // Attempt to mutate immutable filesystem_policy.read_only via raw YAML
    const fsMutatedYaml = mutateFilesystemReadOnly(networkOnlyYaml);
    const conflictResp = await SELF.fetch("https://smoke.example/_openshell/policy", {
      method: "POST",
      headers: controlHeaders(sandbox, { "content-type": "text/yaml" }),
      body: fsMutatedYaml,
    });
    expect(conflictResp.status).toBe(409);
    const conflictBody = (await conflictResp.json()) as {
      ok: boolean;
      generation: number;
      policyHash: string;
      violations: Array<{ code: string; path: string }>;
    };
    expect(conflictBody.ok).toBe(false);
    expect(conflictBody.generation).toBe(2);
    expect(conflictBody.policyHash).toBe(gen2Body.policyHash);
    expect(conflictBody.violations.some((v) => v.code === "immutable_filesystem")).toBe(true);

    // Confirm status still reports generation 2
    const statusResp = await SELF.fetch("https://smoke.example/_openshell/status", {
      headers: controlHeaders(sandbox),
    });
    const statusBody = (await statusResp.json()) as { generation: number; policyHash: string };
    expect(statusBody.generation).toBe(2);
    expect(statusBody.policyHash).toBe(gen2Body.policyHash);

    // Confirm OCSF 5019 retained_last_valid event was recorded
    const logsResp = await SELF.fetch("https://smoke.example/_openshell/logs", {
      headers: controlHeaders(sandbox),
    });
    expect(logsResp.status).toBe(200);
    const logsBody = (await logsResp.json()) as { events: OcsfEvent[] };
    const retainedEvent = logsBody.events.find(
      (e) => e.class_uid === 5019 && e.state === "retained_last_valid",
    );
    expect(retainedEvent).toBeDefined();
    expect(retainedEvent?.status_id).toBe(2);
  });
});
