// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  MAX_WASM_INPUT_BYTES,
  OpenShellOutboundController,
  OpenShellRuntimeEngine,
  OpenShellSandboxController,
  OpenShellWasmCompiler,
  assertValidPolicyIR,
  matchHostPattern,
  scrubSensitiveText,
  verifyBearerTokenConstantTime,
  type ContainerBinding,
  type DurableObjectStateLike,
  type EndpointIr,
  type FetcherLike,
  type OutboundControllerProps,
  type PolicyIR,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "../../..");
const WASM_PATH = path.join(
  REPO_ROOT,
  "target/wasm32-unknown-unknown/wasm-release/openshell_cf_wasm.wasm",
);

const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);

function makeEndpoint(overrides: Partial<EndpointIr> = {}): EndpointIr {
  return {
    id: "ep-1",
    policyKey: "api",
    policyName: "api",
    host: "api.example.test",
    ports: [443],
    pathSelector: "/**",
    specificityScore: 3_003_016_000,
    protocol: "rest",
    enforcement: "enforce",
    access: "full",
    allowEncodedSlash: false,
    forwardRequestId: false,
    forwardTraceContext: false,
    requestBodyCredentialRewrite: false,
    allowUninspectedCredentials: false,
    allowPlaintextCredentials: false,
    rules: [],
    denyRules: [],
    binaries: ["/**"],
    ...overrides,
  };
}

function makeBaseIr(overrides: Partial<PolicyIR> = {}): PolicyIR {
  return {
    irVersion: 1,
    policyHash: HASH_A,
    generation: 1,
    appName: "sec-regressions",
    compatibilityDate: "2026-12-30",
    mode: "strict",
    immutableStartup: {
      filesystem: { includeWorkdir: true, readOnly: ["/usr"], readWrite: ["/workspace"] },
      landlock: { compatibility: "best_effort" },
      process: { runAsUser: "sandbox", runAsGroup: "sandbox" },
    },
    container: {
      schedulingPolicy: "durable_object",
      image: "debian:trixie-slim",
      instance: "standard-1",
      enableInternet: false,
      sshEnabled: false,
      inactivityTimeoutMs: 600_000,
      workdir: "/workspace",
      caTrustMode: "direct-wildcard",
      trustEnv: {},
      placeholderEnv: {},
    },
    intercepts: [{ kind: "https", target: "*", entriesUsed: 2, policyKeys: ["api"] }],
    endpoints: [makeEndpoint()],
    middlewares: [],
    credentials: [],
    secretsRequired: [],
    federatedCredentials: [],
    compatibility: {
      compatible: true,
      summary: { native: 1, degraded: 0, unsupported: 0 },
      interceptBudget: { strategy: "wildcard", usedEntries: 2, maxEntries: 128 },
      findings: [],
    },
    ...overrides,
  };
}

function createDoMock(initialStorage = new Map<string, unknown>()): {
  container: ContainerBinding;
  ctx: DurableObjectStateLike;
  storage: Map<string, unknown>;
  interceptBindings: Map<string, FetcherLike>;
  interceptHistory: Array<{ kind: string; target: string; props?: OutboundControllerProps }>;
  startImages: string[];
  setRunning: (val: boolean) => void;
} {
  let running = false;
  const interceptBindings = new Map<string, FetcherLike>();
  const interceptHistory: Array<{ kind: string; target: string; props?: OutboundControllerProps }> =
    [];
  const startImages: string[] = [];

  const container: ContainerBinding = {
    get running() {
      return running;
    },
    images: { sandbox: "registry.cloudflare.com/custom-sandbox:latest" },
    start(opts) {
      running = true;
      if (opts && "image" in opts && typeof opts.image === "string") {
        startImages.push(opts.image);
      }
    },
    async inspect() {
      return running
        ? { image: "registry.cloudflare.com/custom-sandbox:latest", labels: {} }
        : null;
    },
    async exec() {
      throw new Error("unused");
    },
    async snapshotContainer() {
      return { id: "snap-1", size: 1 };
    },
    async destroy() {
      running = false;
    },
    signal() {},
    async setInactivityTimeout() {},
    getTcpPort() {
      return { fetch: async () => new Response("ok") };
    },
    async monitor() {},
    async interceptOutboundHttp(addr, binding) {
      interceptBindings.set(`http:${addr}`, binding);
      interceptHistory.push({ kind: "http", target: addr });
    },
    async interceptAllOutboundHttp(binding) {
      interceptBindings.set("all-http:*", binding);
      interceptHistory.push({ kind: "all-http", target: "*" });
    },
    async interceptOutboundHttps(addr, binding) {
      interceptBindings.set(`https:${addr}`, binding);
      interceptHistory.push({ kind: "https", target: addr });
    },
  };

  const ctx: DurableObjectStateLike = {
    id: { name: "sec-do", toString: () => "do-sec-1" },
    storage: {
      async get<T>(key: string) {
        return initialStorage.get(key) as T | undefined;
      },
      async put<T>(key: string, value: T) {
        initialStorage.set(key, value);
      },
      async delete(key: string) {
        return initialStorage.delete(key);
      },
    },
    container,
    async blockConcurrencyWhile<T>(cb: () => Promise<T>) {
      return cb();
    },
  };

  return {
    container,
    ctx,
    storage: initialStorage,
    interceptBindings,
    interceptHistory,
    startImages,
    setRunning: (val) => {
      running = val;
    },
  };
}

describe("Security Regression Suite (Waves 1–4)", () => {
  it("prevents double-encoding path traversal (%252e%252e) and %252f smuggling while preserving Bedrock %3A", async () => {
    const seenPaths: string[] = [];
    const ir = makeBaseIr({
      endpoints: [
        makeEndpoint({
          host: "api.example.test",
          pathSelector: "/public/**",
          rules: [{ method: "GET", path: "/public/**" }],
          access: undefined,
        }),
        makeEndpoint({
          id: "ep-bedrock",
          policyKey: "bedrock",
          policyName: "bedrock",
          host: "bedrock.example.test",
          pathSelector: "/**",
          rules: [{ method: "POST", path: "/model/*/converse" }],
          access: undefined,
        }),
      ],
    });

    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: "sbx-path",
      sandboxName: "path-test",
      resolveSecret: () => undefined,
      upstreamFetch: async (input) => {
        const req = input instanceof Request ? input : new Request(input);
        seenPaths.push(new URL(req.url).pathname);
        return new Response("ok", { status: 200 });
      },
    });

    // Double-encoded traversal stays safely re-encoded inside /public/ (NEVER traverses to /admin)
    const doubleDot = await engine.handleRequest(
      new Request("https://api.example.test/public/%252e%252e/admin"),
    );
    expect(doubleDot.allowed).toBe(true);
    expect(seenPaths[0]).toBe("/public/%252e%252e/admin");

    // Double-encoded slash stays %252f on the wire (NEVER turns into %2f or /)
    const doubleSlash = await engine.handleRequest(
      new Request("https://api.example.test/public/foo%252fbar"),
    );
    expect(doubleSlash.allowed).toBe(true);
    expect(seenPaths[1]).toBe("/public/foo%252fbar");

    // Bedrock model ID with %3A stays encoded cleanly
    const bedrock = await engine.handleRequest(
      new Request(
        "https://bedrock.example.test/model/anthropic.claude-3-5-sonnet-v2%3A0/converse",
        {
          method: "POST",
          body: "{}",
        },
      ),
    );
    expect(bedrock.allowed).toBe(true);
    expect(seenPaths[2]).toBe("/model/anthropic.claude-3-5-sonnet-v2%3A0/converse");
  });

  it("prevents dot-segment dodging around narrower endpoint path error and rejects ?/[] host globs", async () => {
    expect(matchHostPattern("a?.example.com", "ab.example.com")).toBe(false);
    expect(matchHostPattern("a[0-9].example.com", "a1.example.com")).toBe(false);

    const ir = makeBaseIr({
      endpoints: [
        makeEndpoint({
          id: "ep-v1",
          host: "api.example.test",
          pathSelector: "/v1/**",
          specificityScore: 3_003_016_300,
          allowEncodedSlash: false,
        }),
        makeEndpoint({
          id: "ep-broad",
          host: "api.example.test",
          pathSelector: "/**",
          specificityScore: 3_003_016_000,
          allowEncodedSlash: true,
        }),
      ],
    });
    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: "sbx-dodge",
      sandboxName: "dodge-test",
      resolveSecret: () => undefined,
      upstreamFetch: async () => new Response("ok"),
    });

    // /other/../v1/a%2Fb collapses dot-segments to /v1/a%2Fb, selects ep-v1 (allowEncodedSlash: false), and denies 403
    const res = await engine.handleRequest(
      new Request("https://api.example.test/other/../v1/a%2Fb"),
    );
    expect(res.allowed).toBe(false);
    expect(res.response.status).toBe(403);
  });

  it("hardens GraphQL against dual payloads, prototype pollution persisted IDs, fragment DAG DoS, and duplicate definitions", async () => {
    const ir = makeBaseIr({
      endpoints: [
        makeEndpoint({
          protocol: "graphql",
          pathSelector: "/graphql",
          access: undefined,
          rules: [{ operationType: "query", fields: ["viewer"] }],
          denyRules: [{ operationType: "query", fields: ["secretField"] }],
          graphql: {
            persistedQueries: "allow_registered",
            persistedRegistry: {
              validHash: { operationType: "query", operationName: "GetViewer", fields: ["viewer"] },
            },
            maxBodyBytes: 65_536,
          },
        }),
      ],
    });
    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: "sbx-gql",
      sandboxName: "gql-test",
      resolveSecret: () => undefined,
      upstreamFetch: async () => new Response(JSON.stringify({ data: {} }), { status: 200 }),
    });

    // 1. Dual payload combining inline query + persistedQuery must be denied
    const dual = await engine.handleRequest(
      new Request("https://api.example.test/graphql", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          query: "query { viewer { id } }",
          extensions: { persistedQuery: { version: 1, sha256Hash: "validHash" } },
        }),
      }),
    );
    expect(dual.allowed).toBe(false);
    expect(dual.response.status).toBe(403);

    // 2. Prototype property persisted ID ("constructor" / "toString") must be denied
    const protoId = await engine.handleRequest(
      new Request("https://api.example.test/graphql", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          extensions: { persistedQuery: { version: 1, sha256Hash: "constructor" } },
        }),
      }),
    );
    expect(protoId.allowed).toBe(false);
    expect(protoId.response.status).toBe(403);

    // 3. 25-level exponential fragment DAG finishes in milliseconds and catches denied leaf field
    const frags: string[] = [];
    for (let i = 0; i < 25; i += 1) {
      frags.push(`fragment F${i} on Query { ...F${i + 1} ...F${i + 1} }`);
    }
    frags.push("fragment F25 on Query { secretField }");
    const dagQuery = `query { ...F0 } ${frags.join(" ")}`;
    const t0 = performance.now();
    const dagRes = await engine.handleRequest(
      new Request("https://api.example.test/graphql", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ query: dagQuery }),
      }),
    );
    const elapsed = performance.now() - t0;
    expect(dagRes.allowed).toBe(false);
    expect(dagRes.response.status).toBe(403);
    expect(elapsed).toBeLessThan(100);

    // 4. Duplicate fragment definition rejected
    const dupFrag = await engine.handleRequest(
      new Request("https://api.example.test/graphql", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          query:
            "query { ...A } fragment A on Query { viewer } fragment A on Query { secretField }",
        }),
      }),
    );
    expect(dupFrag.allowed).toBe(false);
    expect(dupFrag.response.status).toBe(403);
  });

  it("hardens MCP 2026-07-28 header/body consistency, version-scoped tasks/*, and prototype params", async () => {
    const ir = makeBaseIr({
      endpoints: [
        makeEndpoint({
          id: "ep-mcp-new",
          host: "mcp2026.example.test",
          protocol: "mcp",
          access: undefined,
          rules: [{ method: "tools/call", tool: "read_status", params: { toString: "expected" } }],
          mcp: {
            versions: ["2026-07-28"],
            maxBodyBytes: 65_536,
            strictToolNames: true,
            allowAllKnownMcpMethods: false,
          },
        }),
        makeEndpoint({
          id: "ep-mcp-old",
          host: "mcp2025.example.test",
          protocol: "mcp",
          access: undefined,
          rules: [],
          mcp: {
            versions: ["2025-03-26"],
            maxBodyBytes: 65_536,
            strictToolNames: true,
            allowAllKnownMcpMethods: true,
          },
        }),
      ],
    });
    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: "sbx-mcp",
      sandboxName: "mcp-test",
      resolveSecret: () => undefined,
      upstreamFetch: async () =>
        new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: {} })),
    });

    // Mismatched Mcp-Name header on 2026-07-28 rejected
    const badName = await engine.handleRequest(
      new Request("https://mcp2026.example.test/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "mcp-protocol-version": "2026-07-28",
          "mcp-method": "tools/call",
          "mcp-name": "other_tool",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "read_status", arguments: { toString: "expected" } },
        }),
      }),
    );
    expect(badName.allowed).toBe(false);
    expect(badName.response.status).toBe(403);

    // Prototype property `toString` in params matcher must not match inherited Object.prototype.toString
    const protoParam = await engine.handleRequest(
      new Request("https://mcp2026.example.test/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "mcp-protocol-version": "2026-07-28",
          "mcp-method": "tools/call",
          "mcp-name": "read_status",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "read_status", arguments: {} },
        }),
      }),
    );
    expect(protoParam.allowed).toBe(false);

    // tasks/get rejected on 2025-03-26 even when allowAllKnownMcpMethods=true
    const tasksOld = await engine.handleRequest(
      new Request("https://mcp2025.example.test/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "mcp-protocol-version": "2025-03-26",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tasks/get", params: {} }),
      }),
    );
    expect(tasksOld.allowed).toBe(false);
    expect(tasksOld.response.status).toBe(403);
  });

  it("enforces strict credential token boundaries, partial %XX detection/scrubbing, and federated placement checks", async () => {
    const secretVal = "super/secret+token=value123";
    const ir = makeBaseIr({
      endpoints: [
        makeEndpoint({ id: "ep-cred", host: "api.example.test" }),
        makeEndpoint({
          id: "ep-fed",
          host: "fed.example.test",
          policyKey: "fed",
          policyName: "fed",
        }),
      ],
      credentials: [
        {
          providerId: "acme",
          credentialName: "key",
          envVar: "API_KEY",
          placeholder: "openshell:resolve:env:API_KEY",
          aliasPlaceholder: "sk-OPENSHELL-RESOLVE-ENV-API_KEY",
          authStyle: "bearer",
          headerName: "authorization",
          endpointless: false,
          boundEndpointIds: ["ep-cred"],
          cloudflareSecretName: "API_KEY",
        },
        {
          providerId: "aws",
          credentialName: "fed_key",
          envVar: "FED_KEY",
          placeholder: "openshell:resolve:env:FED_KEY",
          authStyle: "bearer",
          headerName: "authorization",
          endpointless: false,
          boundEndpointIds: ["ep-fed"],
          cloudflareSecretName: "FED_KEY",
          federatedBinding: "AWS_FED",
          federatedProvider: "aws",
        },
      ],
      federatedCredentials: [
        { binding: "AWS_FED", provider: "aws", sourceProviderId: "aws", note: "oidc" },
      ],
    });

    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: "sbx-cred",
      sandboxName: "cred-test",
      resolveSecret: (name) => (name === "API_KEY" ? secretVal : undefined),
      federatedFetchers: {
        AWS_FED: async () => new Response("federated-ok", { status: 200 }),
      },
      upstreamFetch: async () => new Response("ok", { status: 200 }),
    });

    // 1. Malformed right-boundary canonical token (`API_KEY-garbage`) must fail closed
    const badRight = await engine.handleRequest(
      new Request("https://api.example.test/v1", {
        headers: { authorization: "Bearer openshell:resolve:env:API_KEY-garbage" },
      }),
    );
    expect(badRight.allowed).toBe(false);
    expect(badRight.response.status).toBe(403);

    // 2. Malformed left-boundary alias token (`my_sk-OPENSHELL-RESOLVE-ENV-API_KEY`) must fail closed
    const badLeft = await engine.handleRequest(
      new Request("https://api.example.test/v1", {
        headers: { authorization: "Bearer my_sk-OPENSHELL-RESOLVE-ENV-API_KEY" },
      }),
    );
    expect(badLeft.allowed).toBe(false);
    expect(badLeft.response.status).toBe(403);

    // 3. Partial percent-encoded marker in header & body must fail closed
    const partialPct = await engine.handleRequest(
      new Request("https://api.example.test/v1", {
        method: "POST",
        headers: { "x-note": "openshell%3aresolve:env:API_KEY" },
        body: "{}",
      }),
    );
    expect(partialPct.allowed).toBe(false);
    expect(partialPct.response.status).toBe(403);

    // 4. OCSF scrubber catches partial %XX markers and lowercase-hex URL-encoded secrets
    const scrubbed = scrubSensitiveText(
      `leak=openshell%3Aresolve:env:API_KEY raw=${secretVal} lower=${encodeURIComponent(secretVal).toLowerCase()}`,
      [secretVal],
    );
    expect(scrubbed).not.toContain("API_KEY");
    expect(scrubbed).not.toContain(secretVal);
    expect(scrubbed).not.toContain(encodeURIComponent(secretVal).toLowerCase());

    // 5. Federated credential placed in wrong header MUST fail closed with 403 + 2004 (not silently stripped!)
    const fedMisplaced = await engine.handleRequest(
      new Request("https://fed.example.test/v1", {
        headers: { "x-leak": "openshell:resolve:env:FED_KEY" },
      }),
    );
    expect(fedMisplaced.allowed).toBe(false);
    expect(fedMisplaced.response.status).toBe(403);
    expect(
      fedMisplaced.events.some(
        (e) =>
          e.class_uid === 2004 &&
          e.finding_info?.uid === "openshell.provider_credential.placement_mismatch",
      ),
    ).toBe(true);
  });

  it("strips tracestate before SigV4 signing, streams sigv4:no_body without buffering, and cancels oversized streams early", async () => {
    let signedHeaderList = "";
    let sawTracestate = false;
    let sawNoBodySha = "";

    const ir = makeBaseIr({
      endpoints: [
        makeEndpoint({
          id: "ep-sigv4",
          host: "bedrock.example.test",
          forwardTraceContext: true,
          credentialSigning: { mode: "sigv4:body", service: "bedrock", region: "us-east-1" },
        }),
        makeEndpoint({
          id: "ep-nobody",
          host: "s3.example.test",
          credentialSigning: { mode: "sigv4:no_body", service: "s3", region: "us-east-1" },
        }),
        makeEndpoint({
          id: "ep-limit",
          host: "rpc.example.test",
          protocol: "json-rpc",
          jsonRpcMaxBodyBytes: 128,
          rules: [{ method: "ping" }],
          access: undefined,
        }),
      ],
      credentials: [
        {
          providerId: "aws",
          credentialName: "access_key_id",
          envVar: "AWS_ACCESS_KEY_ID",
          placeholder: "openshell:resolve:env:AWS_ACCESS_KEY_ID",
          authStyle: "default_authorization",
          endpointless: false,
          boundEndpointIds: ["ep-sigv4", "ep-nobody"],
          cloudflareSecretName: "AWS_ACCESS_KEY_ID",
        },
        {
          providerId: "aws",
          credentialName: "secret_access_key",
          envVar: "AWS_SECRET_ACCESS_KEY",
          placeholder: "openshell:resolve:env:AWS_SECRET_ACCESS_KEY",
          authStyle: "default_authorization",
          endpointless: false,
          boundEndpointIds: ["ep-sigv4", "ep-nobody"],
          cloudflareSecretName: "AWS_SECRET_ACCESS_KEY",
        },
      ],
    });

    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: "sbx-sig",
      sandboxName: "sig-test",
      resolveSecret: (k) =>
        k === "AWS_ACCESS_KEY_ID"
          ? "AKIAIOSFODNN7EXAMPLE"
          : k === "AWS_SECRET_ACCESS_KEY"
            ? "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            : undefined,
      upstreamFetch: async (input) => {
        const req = input instanceof Request ? input : new Request(input);
        const host = new URL(req.url).hostname;
        if (host === "bedrock.example.test") {
          signedHeaderList = req.headers.get("authorization") ?? "";
          sawTracestate = req.headers.has("tracestate");
        } else if (host === "s3.example.test") {
          sawNoBodySha = req.headers.get("x-amz-content-sha256") ?? "";
        }
        return new Response("ok", { status: 200 });
      },
    });

    // tracestate must be stripped BEFORE SigV4 signing
    const sigRes = await engine.handleRequest(
      new Request("https://bedrock.example.test/converse", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          tracestate: "vendor=123",
        },
        body: JSON.stringify({ hello: "world" }),
      }),
    );
    expect(sigRes.allowed).toBe(true);
    expect(sawTracestate).toBe(false);
    expect(signedHeaderList).not.toContain("tracestate");

    // sigv4:no_body signs UNSIGNED-PAYLOAD without buffering
    const noBodyRes = await engine.handleRequest(
      new Request("https://s3.example.test/bucket/key", {
        method: "PUT",
        body: "streamed-content",
      }),
    );
    expect(noBodyRes.allowed).toBe(true);
    expect(sawNoBodySha).toBe("UNSIGNED-PAYLOAD");

    // Oversized stream cancelled early without reading remaining chunks
    let chunksPulled = 0;
    const hugeStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled += 1;
        controller.enqueue(new Uint8Array(64).fill(0x61));
        if (chunksPulled > 1000) {
          controller.close();
        }
      },
    });
    const tooLarge = await engine.handleRequest(
      new Request("https://rpc.example.test/rpc", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: hugeStream,
        // @ts-expect-error Node/Undici streaming request duplex flag
        duplex: "half",
      }),
    );
    expect(tooLarge.allowed).toBe(false);
    expect(tooLarge.response.status).toBe(403);
    expect(chunksPulled).toBeLessThan(10);
  });

  it("evaluates all tied endpoints (deny & enforce dominate), fails closed on empty binaries and DNS allowedIps", async () => {
    const ir = makeBaseIr({
      endpoints: [
        makeEndpoint({
          id: "a_allow:0",
          policyKey: "a_allow",
          policyName: "a_allow",
          host: "tied.example.test",
          enforcement: "audit",
          access: "full",
        }),
        makeEndpoint({
          id: "z_deny:0",
          policyKey: "z_deny",
          policyName: "z_deny",
          host: "tied.example.test",
          enforcement: "enforce",
          access: undefined,
          rules: [{ method: "GET", path: "/**" }],
          denyRules: [{ method: "DELETE", path: "/**" }],
        }),
        makeEndpoint({
          id: "empty-bin",
          host: "nobin.example.test",
          binaries: [],
        }),
        makeEndpoint({
          id: "dns-ips",
          host: "pinned.example.test",
          allowedIps: ["8.8.8.0/24"],
        }),
      ],
    });

    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: "sbx-ties",
      sandboxName: "ties-test",
      resolveSecret: () => undefined,
      upstreamFetch: async () => new Response("ok"),
    });

    // Tied endpoint explicit deny + enforce beats first endpoint allow + audit
    const tiedDeny = await engine.handleRequest(
      new Request("https://tied.example.test/item", { method: "DELETE" }),
    );
    expect(tiedDeny.allowed).toBe(false);
    expect(tiedDeny.response.status).toBe(403);

    // Empty binaries: [] fails closed
    const noBin = await engine.handleRequest(new Request("https://nobin.example.test/v1"));
    expect(noBin.allowed).toBe(false);
    expect(noBin.response.status).toBe(403);

    // DNS hostname + allowedIps fails closed
    const dnsIps = await engine.handleRequest(new Request("https://pinned.example.test/v1"));
    expect(dnsIps.allowed).toBe(false);
    expect(dnsIps.response.status).toBe(403);
  });

  it("enforces middleware ReDoS complexity guard, literal $& replacement, and fail_closed non-text/SSE response rejection", async () => {
    const ir = makeBaseIr({
      endpoints: [
        makeEndpoint({ id: "ep-redos", host: "redos.example.test" }),
        makeEndpoint({ id: "ep-redos-open", host: "redos-open.example.test" }),
        makeEndpoint({ id: "ep-dollar", host: "dollar.example.test" }),
        makeEndpoint({ id: "ep-sse", host: "sse.example.test" }),
      ],
      middlewares: [
        {
          key: "redos-guard",
          name: "redos-guard",
          middleware: "openshell/regex",
          order: 1,
          onError: "fail_closed",
          includeHosts: ["redos.example.test"],
          excludeHosts: [],
          config: { mode: "block", patterns: ["(a+)+$"] },
        },
        {
          key: "redos-guard-open",
          name: "redos-guard-open",
          middleware: "openshell/regex",
          order: 2,
          onError: "fail_open",
          includeHosts: ["redos-open.example.test"],
          excludeHosts: [],
          config: { mode: "block", patterns: ["(a+)+$"] },
        },
        {
          key: "dollar-guard",
          name: "dollar-guard",
          middleware: "openshell/regex",
          order: 3,
          onError: "fail_closed",
          includeHosts: ["dollar.example.test"],
          excludeHosts: [],
          config: { mode: "redact", patterns: ["SECRET_\\d+"], replacement: "$&-[SAFE]" },
        },
        {
          key: "sse-guard",
          name: "sse-guard",
          middleware: "content-guard-v2",
          order: 4,
          onError: "fail_closed",
          includeHosts: ["sse.example.test"],
          excludeHosts: [],
          config: { mode: "block", terms: ["secret"] },
        },
      ],
    });

    let forwardedBody = "";
    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: "sbx-mw",
      sandboxName: "mw-test",
      resolveSecret: () => undefined,
      upstreamFetch: async (input) => {
        const req = input instanceof Request ? input : new Request(input);
        const host = new URL(req.url).hostname;
        if (host === "dollar.example.test") {
          forwardedBody = await req.text();
          return new Response("ok", { headers: { "content-type": "text/plain" } });
        }
        if (host === "sse.example.test") {
          return new Response(new Uint8Array([0x00, 0x01, 0x02, 0x03]), {
            status: 200,
            headers: { "content-type": "application/octet-stream" },
          });
        }
        return new Response("ok");
      },
    });

    // 1. Nested quantifier `(a+)+$` rejected cleanly by static ReDoS complexity guard (fail_closed -> 502)
    const redosRes = await engine.handleRequest(
      new Request("https://redos.example.test/v1", {
        method: "POST",
        body: "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
      }),
    );
    expect(redosRes.allowed).toBe(false);
    expect(redosRes.response.status).toBe(502);

    // 1b. Same unsafe regex under fail_open is skipped safely without catastrophic backtracking
    const redosOpenRes = await engine.handleRequest(
      new Request("https://redos-open.example.test/v1", {
        method: "POST",
        body: "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
      }),
    );
    expect(redosOpenRes.allowed).toBe(true);
    expect(redosOpenRes.response.status).toBe(200);

    // 2. Replacement `$&-[SAFE]` is inserted literally without echoing matched SECRET_1234
    const dollarRes = await engine.handleRequest(
      new Request("https://dollar.example.test/v1", {
        method: "POST",
        body: "token=SECRET_1234",
      }),
    );
    expect(dollarRes.allowed).toBe(true);
    expect(forwardedBody).toBe("token=$&-[SAFE]");
    expect(forwardedBody).not.toContain("SECRET_1234");

    // 3. Uninspectable binary response rejected with 502 by fail_closed response middleware
    const binRes = await engine.handleRequest(new Request("https://sse.example.test/binary"));
    expect(binRes.allowed).toBe(false);
    expect(binRes.response.status).toBe(502);
  });

  it("re-binds revoked Exact intercepts on hotReloadPolicy, serializes concurrent reloads, persists intercepts on wake, and enforces global control auth", async () => {
    const mock = createDoMock();
    const boundPropsByTarget: OutboundControllerProps[] = [];

    const exactIrGen1 = makeBaseIr({
      policyHash: HASH_A,
      intercepts: [
        { kind: "https", target: "keep.example.test", entriesUsed: 2, policyKeys: ["keep"] },
        { kind: "https", target: "revoke.example.test", entriesUsed: 2, policyKeys: ["revoke"] },
      ],
      endpoints: [
        makeEndpoint({ id: "ep-keep", policyKey: "keep", host: "keep.example.test" }),
        makeEndpoint({ id: "ep-revoke", policyKey: "revoke", host: "revoke.example.test" }),
      ],
      compatibility: {
        compatible: true,
        summary: { native: 1, degraded: 0, unsupported: 0 },
        interceptBudget: { strategy: "exact", usedEntries: 4, maxEntries: 128 },
        findings: [],
      },
    });

    const controller = new OpenShellSandboxController({
      ctx: mock.ctx,
      ir: exactIrGen1,
      controlAuth: { bearerToken: "super-secret-control-token" },
      createOutboundBinding: (props) => {
        boundPropsByTarget.push(props);
        const handler = new OpenShellOutboundController({
          env: {
            // Unrelated service binding on env MUST NOT be exposed as federated fetcher
            UNRELATED_BINDING: { fetch: async () => new Response("leaked-binding") },
          },
          props,
          upstreamFetch: async () => new Response("ok", { status: 200 }),
        });
        return {
          fetch: (req, init) =>
            handler.fetch(typeof req === "string" ? new Request(req, init) : req),
        };
      },
    });

    // Global control-plane auth: reject missing/wrong Bearer, accept exact token
    expect(
      verifyBearerTokenConstantTime(
        "Bearer super-secret-control-token",
        "super-secret-control-token",
      ),
    ).toBe(true);
    expect(verifyBearerTokenConstantTime("Bearer wrong", "super-secret-control-token")).toBe(false);
    expect(verifyBearerTokenConstantTime(null, "super-secret-control-token")).toBe(false);

    const noAuth = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/status"),
    );
    expect(noAuth.status).toBe(401);

    const wrongAuth = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/status", {
        headers: { authorization: "Bearer wrong-token" },
      }),
    );
    expect(wrongAuth.status).toBe(401);

    const okAuth = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/status", {
        headers: { authorization: "Bearer super-secret-control-token" },
      }),
    );
    expect(okAuth.status).toBe(200);

    // Unconfigured control auth fails closed with 503
    const unconfigured = new OpenShellSandboxController({
      ctx: mock.ctx,
      ir: exactIrGen1,
      createOutboundBinding: () => ({ fetch: async () => new Response("ok") }),
    });
    const unconfRes = await unconfigured.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/status"),
    );
    expect(unconfRes.status).toBe(503);

    // ensureStarted resolves container.images.sandbox fallback & binds per-target expectedSniHost
    await controller.ensureStarted();
    expect(mock.startImages[0]).toBe("registry.cloudflare.com/custom-sandbox:latest");
    expect(boundPropsByTarget.some((p) => p.expectedSniHost === "revoke.example.test")).toBe(true);

    // Before reload: revoke.example.test binding allows requests
    const revokeBindingBefore = mock.interceptBindings.get("https:revoke.example.test")!;
    const beforeRes = await revokeBindingBefore.fetch(
      new Request("https://revoke.example.test/v1"),
    );
    expect(beforeRes.status).toBe(200);

    // Hot-reload removing revoke.example.test must RE-BIND https:revoke.example.test to gen 2!
    const exactIrGen2: PolicyIR = structuredClone(exactIrGen1);
    exactIrGen2.policyHash = HASH_B;
    exactIrGen2.intercepts = exactIrGen2.intercepts.filter(
      (i) => i.target !== "revoke.example.test",
    );
    exactIrGen2.endpoints = exactIrGen2.endpoints.filter((e) => e.host !== "revoke.example.test");

    const exactIrGen3: PolicyIR = structuredClone(exactIrGen2);
    exactIrGen3.policyHash = "c".repeat(64);

    // Fire two concurrent hotReloadPolicy calls to verify serialization & monotonic generation
    const [r2, r3] = await Promise.all([
      controller.hotReloadPolicy(exactIrGen2),
      controller.hotReloadPolicy(exactIrGen3),
    ]);
    expect(r2.ok).toBe(true);
    expect(r3.ok).toBe(true);
    expect(r2.ir.generation).toBe(2);
    expect(r3.ir.generation).toBe(3);

    // Revoked target now immediately returns 403 default-deny!
    const revokeBindingAfter = mock.interceptBindings.get("https:revoke.example.test")!;
    const afterRes = await revokeBindingAfter.fetch(new Request("https://revoke.example.test/v1"));
    expect(afterRes.status).toBe(403);

    // Incompatible JSON IR rejected with HTTP 422 on POST /_openshell/policy
    const incompatIr: PolicyIR = structuredClone(exactIrGen3);
    incompatIr.compatibility.compatible = false;
    const incompatResp = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/policy", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer super-secret-control-token",
        },
        body: JSON.stringify(incompatIr),
      }),
    );
    expect(incompatResp.status).toBe(422);

    // Simulate Durable Object wake from persisted storage: registeredIntercepts budget restored!
    const wakeMock = createDoMock(mock.storage);
    wakeMock.setRunning(true);
    const woken = new OpenShellSandboxController({
      ctx: wakeMock.ctx,
      ir: exactIrGen1,
      createOutboundBinding: () => ({ fetch: async () => new Response("ok") }),
    });
    await woken.onDurableObjectWake();
    expect(woken.getActivePolicyIR().generation).toBe(3);
    expect(woken.getInterceptEntriesUsed()).toBe(4);
  });

  it("hardens assertValidPolicyIR and Wasm compiler input size limits + instance preservation", async () => {
    const valid = makeBaseIr();
    expect(() => assertValidPolicyIR(valid)).not.toThrow();

    // Missing immutableStartup rejected
    const noStartup = structuredClone(valid) as unknown as Record<string, unknown>;
    delete noStartup.immutableStartup;
    expect(() => assertValidPolicyIR(noStartup)).toThrow();

    // Blocked control-plane port rejected
    const badPort = structuredClone(valid);
    badPort.endpoints[0]!.ports = [6443];
    expect(() => assertValidPolicyIR(badPort)).toThrow();

    // SSRF IP host rejected
    const badHost = structuredClone(valid);
    badHost.endpoints[0]!.host = "169.254.169.254";
    expect(() => assertValidPolicyIR(badHost)).toThrow();

    // Removed 'sql' protocol rejected
    const badProto = structuredClone(valid) as unknown as {
      endpoints: Array<{ protocol: string }>;
    };
    badProto.endpoints[0]!.protocol = "sql";
    expect(() => assertValidPolicyIR(badProto)).toThrow();

    // Wasm compiler enforces MAX_WASM_INPUT_BYTES and preserves custom instance
    const wasmBytes = new Uint8Array(fs.readFileSync(WASM_PATH));
    const compiler = await OpenShellWasmCompiler.fromBytes(wasmBytes);
    expect(() =>
      compiler.compilePolicyYaml({ policyYaml: "a".repeat(MAX_WASM_INPUT_BYTES + 10) }),
    ).toThrow(RangeError);

    const customInstance = { vcpu: 4, memoryMib: 8192, diskMb: 12288 };
    const compiled = compiler.compilePolicyYaml({
      policyYaml: "version: 1\nnetwork_policies: {}\n",
      options: { instance: customInstance },
    });
    expect(compiled.ok).toBe(true);
    if (compiled.ok) {
      expect(compiled.ir.container.instance).toEqual(customInstance);
    }
  });
});
