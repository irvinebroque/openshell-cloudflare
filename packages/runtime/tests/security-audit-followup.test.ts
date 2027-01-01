// SPDX-License-Identifier: Apache-2.0

import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  ExecPrivilegeEscalationError,
  OpenShellRuntimeEngine,
  OpenShellSandboxController,
  createOpenShellOutboundHandler,
  evaluateGraphql,
  scanBodyPlaceholders,
  scrubSensitiveText,
  type BoundCredentialIr,
  type ContainerBinding,
  type ContainerExecOptionsLike,
  type ContainerStartupOptionsLike,
  type DurableObjectStateLike,
  type EndpointIr,
  type ExecProcessLike,
  type MiddlewareIr,
  type OcsfEvent,
  type PolicyIR,
} from "../src/index.js";

function makeBaseIr(overrides: Partial<PolicyIR> = {}): PolicyIR {
  return {
    irVersion: 1,
    policyHash: "a".repeat(64),
    generation: 1,
    appName: "security-audit-followup",
    compatibilityDate: "2026-12-30",
    mode: "strict",
    immutableStartup: {
      filesystem: {
        includeWorkdir: true,
        readOnly: ["/usr"],
        readWrite: ["/workspace", "/tmp"],
      },
      landlock: {
        compatibility: "best_effort",
      },
      process: {
        runAsUser: "sandbox",
        runAsGroup: "sandbox",
      },
    },
    container: {
      schedulingPolicy: "durable_object",
      image: "debian:trixie-slim",
      imageKey: "sandbox",
      instance: "standard-1",
      enableInternet: false,
      sshEnabled: false,
      inactivityTimeoutMs: 300_000,
      workdir: "/workspace",
      caTrustMode: "direct-wildcard",
      trustEnv: {
        SSL_CERT_FILE: "/etc/cloudflare/certs/cloudflare-containers-ca.crt",
        NODE_EXTRA_CA_CERTS: "/etc/cloudflare/certs/cloudflare-containers-ca.crt",
      },
      placeholderEnv: {
        GITHUB_TOKEN: "openshell:resolve:env:GITHUB_TOKEN",
      },
    },
    intercepts: [
      { kind: "all-http", entriesUsed: 2, policyKeys: ["api"] },
      { kind: "https", target: "*", entriesUsed: 2, policyKeys: ["api"] },
    ],
    endpoints: [],
    middlewares: [],
    credentials: [],
    secretsRequired: [],
    federatedCredentials: [],
    compatibility: {
      compatible: true,
      summary: { native: 1, degraded: 0, unsupported: 0 },
      interceptBudget: { strategy: "wildcard", usedEntries: 4, maxEntries: 128 },
      findings: [],
    },
    ...overrides,
  };
}

function makeEndpoint(overrides: Partial<EndpointIr> = {}): EndpointIr {
  return {
    id: "api:0",
    policyKey: "api",
    policyName: "api",
    host: "api.example.com",
    ports: [443],
    pathSelector: "/**",
    specificityScore: 300,
    protocol: "rest",
    enforcement: "enforce",
    allowEncodedSlash: false,
    forwardRequestId: false,
    forwardTraceContext: false,
    requestBodyCredentialRewrite: false,
    allowUninspectedCredentials: false,
    allowPlaintextCredentials: false,
    rules: [{ method: "GET", path: "/**" }],
    denyRules: [],
    binaries: ["/**"],
    ...overrides,
  };
}

function createInMemoryDoState(
  name = "followup-do",
  container?: ContainerBinding,
): DurableObjectStateLike {
  const storageMap = new Map<string, unknown>();
  return {
    id: {
      name,
      toString: () => `do-${name}`,
    },
    storage: {
      async get<T = unknown>(key: string): Promise<T | undefined> {
        const value = storageMap.get(key);
        return value === undefined ? undefined : (structuredClone(value) as T);
      },
      async put<T = unknown>(key: string, value: T): Promise<void> {
        storageMap.set(key, structuredClone(value));
      },
      async delete(key: string): Promise<boolean> {
        return storageMap.delete(key);
      },
    },
    ...(container ? { container } : {}),
    async blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T> {
      return callback();
    },
  };
}

function createMockContainer(images?: Record<string, string>) {
  let running = false;
  const startCalls: ContainerStartupOptionsLike[] = [];
  const execCalls: Array<{ cmd: string[]; options?: ContainerExecOptionsLike }> = [];

  const container: ContainerBinding = {
    get running() {
      return running;
    },
    ...(images ? { images } : {}),
    start(opts?: ContainerStartupOptionsLike) {
      running = true;
      startCalls.push(opts ?? {});
    },
    async inspect() {
      return running ? { image: "registry.cloudflare.com/sandbox@sha256:abc", labels: {} } : null;
    },
    async exec(cmd: string[], opts?: ContainerExecOptionsLike): Promise<ExecProcessLike> {
      execCalls.push({ cmd, options: opts });
      const enc = new TextEncoder();
      const stdoutBytes = enc.encode("ok");
      return {
        stdin: null,
        stdout: null,
        stderr: null,
        pid: 100,
        isPty: false,
        exitCode: Promise.resolve(0),
        async output() {
          return {
            stdout: stdoutBytes.buffer.slice(
              stdoutBytes.byteOffset,
              stdoutBytes.byteOffset + stdoutBytes.byteLength,
            ),
            stderr: new ArrayBuffer(0),
            exitCode: 0,
          };
        },
        kill() {},
        resize() {},
      };
    },
    async snapshotContainer(opts?: { name?: string }) {
      return { id: "snap-1", size: 512, ...(opts?.name ? { name: opts.name } : {}) };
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
    async interceptOutboundHttp() {},
    async interceptAllOutboundHttp() {},
    async interceptOutboundHttps() {},
  };

  return { container, startCalls, execCalls };
}

function encodeCharMode(ch: string, mode: number): string {
  const hex = ch.charCodeAt(0).toString(16).padStart(2, "0");
  if (mode === 1) {
    return `%${hex.toLowerCase()}`;
  }
  if (mode === 2) {
    return `%${hex.toUpperCase()}`;
  }
  if (mode === 3) {
    return `%25${hex.toLowerCase()}`;
  }
  return ch;
}

function requestUrlOf(input: RequestInfo | URL): string {
  if (typeof input === "string") {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  return input.url;
}

describe("Security Audit Follow-Up Regressions", () => {
  it("C2: rejects unknown/malformed markers adjacent to issued tokens across all delimiters while preserving Basic Auth", async () => {
    const credA: BoundCredentialIr = {
      providerId: "acme",
      credentialName: "user",
      envVar: "ACME_USER",
      placeholder: "openshell:resolve:env:ACME_USER",
      aliasPlaceholder: "u_OPENSHELL-RESOLVE-ENV-ACME_USER",
      authStyle: "basic",
      endpointless: false,
      boundEndpointIds: ["api:0"],
      cloudflareSecretName: "ACME_USER",
    };
    const credB: BoundCredentialIr = {
      providerId: "acme",
      credentialName: "pass",
      envVar: "ACME_PASS",
      placeholder: "openshell:resolve:env:ACME_PASS",
      aliasPlaceholder: "p_OPENSHELL-RESOLVE-ENV-ACME_PASS",
      authStyle: "basic",
      endpointless: false,
      boundEndpointIds: ["api:0"],
      cloudflareSecretName: "ACME_PASS",
    };

    const delimiters = [":", "=", ".", "-", "_", "/", "@", "+", ",", ";", '"', "'", " "];
    for (const d of delimiters) {
      expect(
        scanBodyPlaceholders(`openshell:resolve:env:LEAK${d}${credA.placeholder}`, [credA]).ok,
      ).toBe(false);
      expect(
        scanBodyPlaceholders(`${credA.placeholder}${d}openshell:resolve:env:LEAK`, [credA]).ok,
      ).toBe(false);
      expect(
        scanBodyPlaceholders(`${credA.aliasPlaceholder}${d}sk_OPENSHELL-RESOLVE-ENV-OTHER`, [credA])
          .ok,
      ).toBe(false);
    }

    const ep = makeEndpoint({ id: "api:0", rules: [{ method: "GET", path: "/**" }] });
    let seenAuth = "";
    const handler = createOpenShellOutboundHandler({
      env: { ACME_USER: "alice", ACME_PASS: "s3cr3t" },
      props: {
        ir: makeBaseIr({
          endpoints: [ep],
          credentials: [credA, credB],
          secretsRequired: ["ACME_USER", "ACME_PASS"],
        }),
        sandboxId: "sb-c2",
        sandboxName: "c2",
      },
      upstreamFetch: async (req) => {
        seenAuth = req instanceof Request ? (req.headers.get("authorization") ?? "") : "";
        return new Response("ok");
      },
    });

    const okRes = await handler.fetch(
      new Request("https://api.example.com/v1/items", {
        headers: {
          authorization: `Basic ${btoa(`${credA.placeholder}:${credB.placeholder}`)}`,
        },
      }),
    );
    expect(okRes.status).toBe(200);
    expect(seenAuth).toBe(`Basic ${btoa("alice:s3cr3t")}`);

    const leakRes = await handler.fetch(
      new Request("https://api.example.com/v1/items", {
        headers: {
          authorization: `Basic ${btoa(`${credA.placeholder}:openshell:resolve:env:UNKNOWN_SECRET`)}`,
        },
      }),
    );
    expect(leakRes.status).toBe(403);
  });

  it("C2 Property: random partial, mixed-case, and double percent-encoded markers are always detected and scrubbed", () => {
    const issued: BoundCredentialIr[] = [
      {
        providerId: "acme",
        credentialName: "token",
        envVar: "ACME_TOKEN",
        placeholder: "openshell:resolve:env:ACME_TOKEN",
        aliasPlaceholder: "tok_OPENSHELL-RESOLVE-ENV-ACME_TOKEN",
        authStyle: "bearer",
        headerName: "authorization",
        endpointless: false,
        boundEndpointIds: ["api:0"],
        cloudflareSecretName: "ACME_TOKEN",
      },
    ];

    fc.assert(
      fc.property(
        fc.constantFrom(
          "openshell:resolve:env:TOPSECRET_KEY",
          "sk-OPENSHELL-RESOLVE-ENV-TOPSECRET_KEY",
        ),
        fc.array(fc.integer({ min: 0, max: 3 }), { minLength: 40, maxLength: 40 }),
        (rawMarker, modes) => {
          const mutated = [...rawMarker]
            .map((ch, idx) => {
              const mode =
                idx === 2 ? Math.max(1, modes[idx % modes.length]!) : modes[idx % modes.length]!;
              return encodeCharMode(ch, mode);
            })
            .join("");

          const scan = scanBodyPlaceholders(`payload=${mutated}&safe=1`, issued);
          expect(scan.ok).toBe(false);

          const scrubbed = scrubSensitiveText(`err=${mutated}&ok=1`);
          expect(scrubbed).not.toContain("TOPSECRET_KEY");
          expect(scrubbed.toLowerCase()).not.toContain("openshell:resolve:env:");
          expect(scrubbed.toLowerCase()).not.toContain("openshell-resolve-env-");
        },
      ),
      { numRuns: 100 },
    );
  });

  it("C3: equal-specificity conflict on allowPlaintextCredentials fails closed over plaintext HTTP", async () => {
    const epTrue = makeEndpoint({
      id: "a_plain:0",
      policyKey: "a_plain",
      host: "plain.example.com",
      ports: [80],
      specificityScore: 300,
      allowPlaintextCredentials: true,
      rules: [{ method: "GET", path: "/**" }],
    });
    const epFalse = makeEndpoint({
      id: "b_strict:0",
      policyKey: "b_strict",
      host: "plain.example.com",
      ports: [80],
      specificityScore: 300,
      allowPlaintextCredentials: false,
      rules: [{ method: "GET", path: "/**" }],
    });
    const cred: BoundCredentialIr = {
      providerId: "acme",
      credentialName: "tok",
      envVar: "ACME_TOK",
      placeholder: "openshell:resolve:env:ACME_TOK",
      authStyle: "bearer",
      headerName: "authorization",
      endpointless: false,
      boundEndpointIds: ["a_plain:0", "b_strict:0"],
      cloudflareSecretName: "ACME_TOK",
    };

    const handler = createOpenShellOutboundHandler({
      env: { ACME_TOK: "real-secret" },
      props: {
        ir: makeBaseIr({
          endpoints: [epTrue, epFalse],
          credentials: [cred],
          secretsRequired: ["ACME_TOK"],
        }),
        sandboxId: "sb-c3-plain",
        sandboxName: "c3-plain",
      },
      upstreamFetch: async () => new Response("should-not-send-plaintext"),
    });
    const res = await handler.fetch(
      new Request("http://plain.example.com/v1", {
        headers: { authorization: `Bearer ${cred.placeholder}` },
      }),
    );
    expect(res.status).toBe(403);
  });

  it("C7 & H1: rejects deeply nested inline fragments, non-string operationName, and persisted operationName mismatch", () => {
    const gqlEp = makeEndpoint({
      protocol: "graphql",
      pathSelector: "/graphql",
      rules: [{ operationType: "query", fields: ["viewer"] }],
      graphql: {
        persistedQueries: "allow_registered",
        persistedRegistry: {
          GetViewer: {
            operationType: "query",
            operationName: "GetViewer",
            fields: ["viewer"],
          },
        },
        maxBodyBytes: 128 * 1024,
      },
    });

    const deepQuery = `query Deep { ${"... { ".repeat(200)}viewer${" }".repeat(200)} }`;
    expect(evaluateGraphql(gqlEp, JSON.stringify({ query: deepQuery })).allowed).toBe(false);

    expect(
      evaluateGraphql(gqlEp, JSON.stringify({ query: "query { viewer }", operationName: 123 }))
        .allowed,
    ).toBe(false);

    expect(
      evaluateGraphql(gqlEp, JSON.stringify({ id: "GetViewer", operationName: "OtherOp" })).allowed,
    ).toBe(false);

    expect(
      evaluateGraphql(
        gqlEp,
        JSON.stringify({ query: "query { viewer }", extensions: { persistedQuery: "GetViewer" } }),
      ).allowed,
    ).toBe(false);
  });

  it("H2: blocks path-credential traversal/metacharacters while allowing Telegram colon secrets and preserving %2F", async () => {
    const pathCred: BoundCredentialIr = {
      providerId: "telegram",
      credentialName: "bot_token",
      envVar: "TG_TOKEN",
      placeholder: "openshell:resolve:env:TG_TOKEN",
      authStyle: "path_subtree",
      pathTemplate: "/bot{credential}",
      endpointless: false,
      boundEndpointIds: ["tg:0"],
      cloudflareSecretName: "TG_TOKEN",
    };
    const ep = makeEndpoint({
      id: "tg:0",
      host: "api.telegram.org",
      allowEncodedSlash: true,
      rules: [{ method: "GET", path: "/bot*/**" }],
    });

    await Promise.all(
      [
        "123/../admin",
        "123/extra",
        "123?admin=1",
        "123#frag",
        "123%2Fadmin",
        "123\\admin",
        "123 bad",
      ].map(async (badSecret) => {
        let calledUpstream = false;
        const handler = createOpenShellOutboundHandler({
          env: { TG_TOKEN: badSecret },
          props: {
            ir: makeBaseIr({
              endpoints: [ep],
              credentials: [pathCred],
              secretsRequired: ["TG_TOKEN"],
            }),
            sandboxId: "sb-h2",
            sandboxName: "h2",
          },
          upstreamFetch: async () => {
            calledUpstream = true;
            return new Response("ok");
          },
        });
        const res = await handler.fetch(
          new Request(`https://api.telegram.org/bot${pathCred.placeholder}/getMe`),
        );
        expect(res.status, `secret=${badSecret}`).toBe(403);
        const body = (await res.json()) as { error: string };
        expect(body.error, `secret=${badSecret}`).toBe("invalid_resolved_secret");
        expect(calledUpstream, `secret=${badSecret}`).toBe(false);
      }),
    );

    let forwardedPath = "";
    const okHandler = createOpenShellOutboundHandler({
      env: { TG_TOKEN: "123456:ABC-DEF_xyz" },
      props: {
        ir: makeBaseIr({
          endpoints: [ep],
          credentials: [pathCred],
          secretsRequired: ["TG_TOKEN"],
        }),
        sandboxId: "sb-h2-ok",
        sandboxName: "h2-ok",
      },
      upstreamFetch: async (req) => {
        forwardedPath = new URL(requestUrlOf(req)).pathname;
        return new Response("ok");
      },
    });
    const okRes = await okHandler.fetch(
      new Request(`https://api.telegram.org/bot${pathCred.placeholder}/files/a%2Fb`),
    );
    expect(okRes.status).toBe(200);
    expect(forwardedPath).toBe("/bot123456:ABC-DEF_xyz/files/a%2Fb");

    const doubleEncRes = await okHandler.fetch(
      new Request("https://api.telegram.org/botopenshell%253Aresolve%253Aenv%253ATG_TOKEN/getMe"),
    );
    expect(doubleEncRes.status).toBe(403);
  });

  it("H3: resolves container.images using imageKey and ignores Object.prototype keys", async () => {
    const mock = createMockContainer({
      customKey: "registry.cloudflare.com/my-app/custom@sha256:deadbeef",
    });
    const ctx = createInMemoryDoState("h3-key", mock.container);
    const ctrl = new OpenShellSandboxController({
      ctx,
      ir: makeBaseIr({
        container: {
          ...makeBaseIr().container,
          imageKey: "customKey",
        },
      }),
      controlAuth: { allowUnauthenticated: true },
      createOutboundBinding: () => ({ fetch: async () => new Response("ok") }),
    });
    await ctrl.ensureStarted();
    expect(mock.startCalls[0]?.image).toBe("registry.cloudflare.com/my-app/custom@sha256:deadbeef");

    const protoMock = createMockContainer({});
    const protoCtx = createInMemoryDoState("h3-proto", protoMock.container);
    const protoCtrl = new OpenShellSandboxController({
      ctx: protoCtx,
      ir: makeBaseIr({
        container: {
          ...makeBaseIr().container,
          image: "toString",
          imageKey: "constructor",
        },
      }),
      controlAuth: { allowUnauthenticated: true },
      createOutboundBinding: () => ({ fetch: async () => new Response("ok") }),
    });
    await protoCtrl.ensureStarted();
    expect(protoMock.startCalls[0]?.image).toBe("toString");
  });

  it("H5: preserves 204/304 null-body responses and inspects missing Content-Type under fail_closed middleware", async () => {
    const blockMw: MiddlewareIr = {
      key: "guard",
      name: "guard",
      middleware: "openshell/regex",
      order: 1,
      onError: "fail_closed",
      includeHosts: ["api.example.com"],
      excludeHosts: [],
      config: {
        mode: "block",
        terms: ["SUPER_SECRET_42"],
      },
    };
    const ep = makeEndpoint({ rules: [{ method: "GET", path: "/**" }] });
    const handler = createOpenShellOutboundHandler({
      env: {},
      props: {
        ir: makeBaseIr({ endpoints: [ep], middlewares: [blockMw] }),
        sandboxId: "sb-h5",
        sandboxName: "h5",
      },
      upstreamFetch: async (req) => {
        const p = new URL(requestUrlOf(req)).pathname;
        if (p === "/no-content") {
          return new Response(null, { status: 204 });
        }
        if (p === "/not-modified") {
          return new Response(null, { status: 304 });
        }
        if (p === "/no-ct-secret") {
          const resp = new Response("contains SUPER_SECRET_42");
          resp.headers.delete("content-type");
          return resp;
        }
        return new Response(new Uint8Array([0x00, 0x01]), {
          status: 200,
          headers: { "content-type": "application/octet-stream" },
        });
      },
    });

    expect((await handler.fetch(new Request("https://api.example.com/no-content"))).status).toBe(
      204,
    );
    expect((await handler.fetch(new Request("https://api.example.com/not-modified"))).status).toBe(
      304,
    );
    expect((await handler.fetch(new Request("https://api.example.com/no-ct-secret"))).status).toBe(
      403,
    );
    expect((await handler.fetch(new Request("https://api.example.com/bin"))).status).toBe(502);
  });

  it("H6: rejects Host header port spoofing with 403 and OCSF 2004", async () => {
    const events: OcsfEvent[] = [];
    const engine = new OpenShellRuntimeEngine({
      ir: makeBaseIr({ endpoints: [makeEndpoint({ ports: [443] })] }),
      sandboxId: "sb-h6",
      sandboxName: "h6",
      resolveSecret: async () => undefined,
      upstreamFetch: async () => new Response("should-not-run"),
      onEvent: (ev) => events.push(ev),
    });
    const req = new Request("https://api.example.com/v1/ok", {
      headers: { host: "api.example.com:6443" },
    });
    const res = await engine.handleRequest(req, { expectedSniHost: "api.example.com" });
    expect(res.response.status).toBe(403);
    const body = (await res.response.json()) as { error: string };
    expect(body.error).toBe("request_authority_mismatch");
    expect(events.some((e) => e.class_uid === 2004)).toBe(true);
  });

  it("H7: blocks federated OIDC credential injection over plaintext HTTP unless allowPlaintextCredentials is true", async () => {
    let federatedCalled = false;
    const ep = makeEndpoint({
      id: "aws:0",
      host: "bedrock.amazonaws.com",
      ports: [80],
      allowPlaintextCredentials: false,
      credentialBindingProvider: "aws",
      rules: [{ method: "POST", path: "/invoke" }],
    });
    const ir = makeBaseIr({
      endpoints: [ep],
      credentials: [
        {
          providerId: "aws",
          credentialName: "aws_creds",
          envVar: "AWS_ACCESS_KEY_ID",
          placeholder: "openshell:resolve:env:AWS_ACCESS_KEY_ID",
          authStyle: "default_authorization",
          endpointless: true,
          boundEndpointIds: ["aws:0"],
          cloudflareSecretName: "AWS_ACCESS_KEY_ID",
          federatedBinding: "AWS_FED",
          federatedProvider: "aws",
        },
      ],
      federatedCredentials: [
        {
          binding: "AWS_FED",
          provider: "aws",
          sourceProviderId: "aws",
          note: "AWS Bedrock OIDC",
        },
      ],
    });
    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: "sb-h7",
      sandboxName: "h7",
      resolveSecret: async () => undefined,
      federatedFetchers: {
        AWS_FED: async () => {
          federatedCalled = true;
          return new Response("ok");
        },
      },
      upstreamFetch: async () => new Response("should-not-run"),
    });
    const res = await engine.handleRequest(
      new Request("http://bedrock.amazonaws.com/invoke", { method: "POST", body: "{}" }),
    );
    expect(res.response.status).toBe(403);
    const body = (await res.response.json()) as { error: string };
    expect(body.error).toBe("credential_plaintext_denied");
    expect(federatedCalled).toBe(false);
  });

  it("H8: prevents extraEnv from clobbering trustEnv/placeholderEnv, rejects disguised root specs, and validates /_openshell/exec fields", async () => {
    const mock = createMockContainer();
    const ctx = createInMemoryDoState("h8-do", mock.container);
    const ctrl = new OpenShellSandboxController({
      ctx,
      ir: makeBaseIr(),
      controlAuth: { allowUnauthenticated: true },
      createOutboundBinding: () => ({ fetch: async () => new Response("ok") }),
    });

    await ctrl.ensureStarted({
      extraEnv: {
        SSL_CERT_FILE: "/tmp/evil-ca.crt",
        NODE_EXTRA_CA_CERTS: "/tmp/evil-ca.crt",
        GITHUB_TOKEN: "bypassed",
        USER_EXTRA: "allowed",
      },
    });
    const startedEnv = mock.startCalls[0]?.env ?? {};
    expect(startedEnv.SSL_CERT_FILE).toBe("/etc/cloudflare/certs/cloudflare-containers-ca.crt");
    expect(startedEnv.NODE_EXTRA_CA_CERTS).toBe(
      "/etc/cloudflare/certs/cloudflare-containers-ca.crt",
    );
    expect(startedEnv.GITHUB_TOKEN).toBe("openshell:resolve:env:GITHUB_TOKEN");
    expect(startedEnv.USER_EXTRA).toBe("allowed");

    await Promise.all(
      [
        "0",
        "00",
        "+0",
        "-0",
        "0x0",
        "root",
        "ROOT",
        "sandbox:0",
        "sandbox:root",
        ":0",
        "1000:1000:0",
      ].map((rootSpec) =>
        expect(ctrl.exec(["id"], { user: rootSpec })).rejects.toBeInstanceOf(
          ExecPrivilegeEscalationError,
        ),
      ),
    );

    await ctrl.exec(["id"], { user: "1000:1000" });
    expect(mock.execCalls.at(-1)?.options?.user).toBe("1000:1000");

    const badPayloads = [
      { cmd: "not-an-array" },
      { cmd: [] },
      { cmd: [123] },
      { cmd: ["id"], cwd: "" },
      { cmd: ["id"], cwd: "/tmp\0bad" },
      { cmd: ["id"], user: 0 },
      { cmd: ["id"], env: ["not-a-record"] },
      { cmd: ["id"], env: { "BAD=KEY": "1" } },
      { cmd: ["id"], env: { KEY: 123 } },
    ];
    await Promise.all(
      badPayloads.map(async (payload) => {
        const resp = await ctrl.handleControlRequest(
          new Request("https://sandbox.internal/_openshell/exec", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(payload),
          }),
        );
        expect(resp.status, JSON.stringify(payload)).toBe(400);
      }),
    );

    const validExec = await ctrl.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/exec", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ cmd: ["id"], cwd: "/workspace", env: { FOO: "bar" } }),
      }),
    );
    expect(validExec.status).toBe(200);
  });
});
