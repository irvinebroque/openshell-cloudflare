// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ExecPrivilegeEscalationError,
  MAX_CLOUDFLARE_INTERCEPT_ENTRIES,
  OpenShellOutboundController,
  OpenShellSandboxController,
  createOpenShellOutboundHandler,
  type ContainerBinding,
  type ContainerExecOptionsLike,
  type ContainerSnapshotLike,
  type ContainerStartupOptionsLike,
  type CustomInterceptSpec,
  type DurableObjectStateLike,
  type ExecProcessLike,
  type FetcherLike,
  type OcsfEvent,
  type OutboundControllerProps,
  type PolicyIR,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "../../..");
const CLI_BIN = path.join(REPO_ROOT, "target/release/openshell-cf");

function compileSreIr(): PolicyIR {
  const stdout = execFileSync(
    CLI_BIN,
    [
      "emit-ir",
      path.join(REPO_ROOT, "examples/sre-agent/policy.yaml"),
      "--provider",
      path.join(REPO_ROOT, "examples/providers/aws.yaml"),
    ],
    {
      cwd: REPO_ROOT,
      encoding: "utf8",
    },
  );
  return JSON.parse(stdout) as PolicyIR;
}

interface InterceptCall {
  kind: "http" | "all-http" | "https";
  target: string;
  binding: FetcherLike;
}

interface ExecCall {
  cmd: string[];
  options?: ContainerExecOptionsLike;
}

function createMockContainer(): {
  container: ContainerBinding;
  intercepts: InterceptCall[];
  startCalls: ContainerStartupOptionsLike[];
  inactivityTimeouts: Array<number | bigint>;
  execCalls: ExecCall[];
  snapshots: ContainerSnapshotLike[];
  setRunning: (running: boolean) => void;
} {
  let running = false;
  const intercepts: InterceptCall[] = [];
  const startCalls: ContainerStartupOptionsLike[] = [];
  const inactivityTimeouts: Array<number | bigint> = [];
  const execCalls: ExecCall[] = [];
  const snapshots: ContainerSnapshotLike[] = [];

  const container: ContainerBinding = {
    get running() {
      return running;
    },
    images: { "debian:trixie-slim": "registry.cloudflare.com/debian:trixie-slim" },
    start(options?: ContainerStartupOptionsLike) {
      running = true;
      startCalls.push(options ?? {});
    },
    async inspect() {
      return running
        ? {
            image: "registry.cloudflare.com/debian:trixie-slim",
            labels: { app: "openshell-sre" },
          }
        : null;
    },
    async exec(cmd: string[], options?: ContainerExecOptionsLike): Promise<ExecProcessLike> {
      execCalls.push({ cmd, options });
      const enc = new TextEncoder();
      const stdoutBytes = enc.encode(`ran:${cmd.join(" ")}`);
      const stderrBytes = new Uint8Array(0);
      return {
        stdin: null,
        stdout: null,
        stderr: null,
        pid: 4242,
        isPty: false,
        exitCode: Promise.resolve(0),
        async output() {
          return {
            stdout: stdoutBytes.buffer.slice(
              stdoutBytes.byteOffset,
              stdoutBytes.byteOffset + stdoutBytes.byteLength,
            ),
            stderr: stderrBytes.buffer,
            exitCode: 0,
          };
        },
        kill() {},
        resize() {},
      };
    },
    async snapshotContainer(options?: { name?: string }): Promise<ContainerSnapshotLike> {
      const snap: ContainerSnapshotLike = {
        id: `snap-${snapshots.length + 1}`,
        size: 1024 * 1024,
        ...(options?.name ? { name: options.name } : {}),
      };
      snapshots.push(snap);
      return snap;
    },
    async destroy() {
      running = false;
    },
    signal() {},
    async setInactivityTimeout(durationMs: number | bigint) {
      inactivityTimeouts.push(durationMs);
    },
    getTcpPort() {
      return {
        async fetch() {
          return new Response("ok");
        },
      };
    },
    async monitor() {},
    async interceptOutboundHttp(addr: string, binding: FetcherLike) {
      intercepts.push({ kind: "http", target: addr, binding });
    },
    async interceptAllOutboundHttp(binding: FetcherLike) {
      intercepts.push({ kind: "all-http", target: "*", binding });
    },
    async interceptOutboundHttps(addr: string, binding: FetcherLike) {
      intercepts.push({ kind: "https", target: addr, binding });
    },
  };

  return {
    container,
    intercepts,
    startCalls,
    inactivityTimeouts,
    execCalls,
    snapshots,
    setRunning: (val: boolean) => {
      running = val;
    },
  };
}

function createMockDurableObjectState(
  container: ContainerBinding,
  initialStorage?: Map<string, unknown>,
): {
  ctx: DurableObjectStateLike;
  storageMap: Map<string, unknown>;
  blockConcurrencyCount: () => number;
} {
  const storageMap = initialStorage ?? new Map<string, unknown>();
  let blockCalls = 0;

  const ctx: DurableObjectStateLike = {
    id: {
      name: "sre-sandbox-01",
      toString: () => "do-id-sre-01",
    },
    storage: {
      async get<T = unknown>(key: string): Promise<T | undefined> {
        return storageMap.get(key) as T | undefined;
      },
      async put<T = unknown>(key: string, value: T): Promise<void> {
        storageMap.set(key, value);
      },
      async delete(key: string): Promise<boolean> {
        return storageMap.delete(key);
      },
    },
    container,
    async blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T> {
      blockCalls += 1;
      return callback();
    },
  };

  return {
    ctx,
    storageMap,
    blockConcurrencyCount: () => blockCalls,
  };
}

describe("Cloudflare Containers Durable Object & Outbound Controller Integration", () => {
  const sreIr = compileSreIr();

  it("enforces first-match intercept ordering, start({ enableInternet: false }), trustEnv+placeholderEnv injection (never raw secrets), and exec() env merging", async () => {
    const mock = createMockContainer();
    const { ctx } = createMockDurableObjectState(mock.container);
    const events: OcsfEvent[] = [];

    const rawAwsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYREALDOSECRET";
    const customBinding: FetcherLike = {
      fetch: async () => new Response("custom-intercept", { status: 200 }),
    };

    const outboundBindings: OutboundControllerProps[] = [];
    const controller: OpenShellSandboxController = new OpenShellSandboxController({
      ctx,
      ir: sreIr,
      onEvent: (ev) => events.push(ev),
      createOutboundBinding: (props) => {
        outboundBindings.push(props);
        return createOpenShellOutboundHandler({
          env: {
            OPENSHELL_SECRET_AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
            OPENSHELL_SECRET_AWS_SECRET_ACCESS_KEY: rawAwsSecret,
          },
          props,
          getPolicyIR: (): PolicyIR => controller.getActivePolicyIR(),
          upstreamFetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
        });
      },
    });

    await controller.ensureStarted({
      customIntercepts: [
        {
          kind: "https",
          target: "internal.corp.local",
          binding: customBinding,
        },
      ],
    });

    // 1. Custom intercept registered BEFORE OpenShell's wildcard intercepts
    expect(mock.intercepts.length).toBeGreaterThanOrEqual(3);
    expect(mock.intercepts[0]?.target).toBe("internal.corp.local");
    expect(mock.intercepts[0]?.binding).toBe(customBinding);
    const wildcardIdx = mock.intercepts.findIndex((i) => i.kind === "https" && i.target === "*");
    expect(wildcardIdx).toBeGreaterThan(0);

    // 2. start() always enforces enableInternet: false and injects trustEnv + placeholderEnv (never raw secrets)
    expect(mock.startCalls).toHaveLength(1);
    const startOpts = mock.startCalls[0]!;
    expect(startOpts.enableInternet).toBe(false);
    expect(startOpts.env?.SSL_CERT_FILE).toBe("/etc/cloudflare/certs/cloudflare-containers-ca.crt");
    expect(startOpts.env?.NODE_EXTRA_CA_CERTS).toBe(
      "/etc/cloudflare/certs/cloudflare-containers-ca.crt",
    );
    expect(startOpts.env?.AWS_ACCESS_KEY_ID).toBe("openshell:resolve:env:AWS_ACCESS_KEY_ID");
    expect(startOpts.env?.AWS_SECRET_ACCESS_KEY).toBe(
      "openshell:resolve:env:AWS_SECRET_ACCESS_KEY",
    );
    expect(JSON.stringify(startOpts.env)).not.toContain(rawAwsSecret);

    // 3. Inactivity timeout applied & OCSF startup events emitted
    expect(mock.inactivityTimeouts).toContain(sreIr.container.inactivityTimeoutMs);
    expect(events.some((e) => e.class_uid === 5019 && e.state === "enabled")).toBe(true);
    expect(
      events.some((e) => e.class_uid === 2004 && e.finding_info?.uid === "landlock-unavailable"),
    ).toBe(true);

    // 4. exec() automatically merges trustEnv + placeholderEnv with caller env
    const proc = await controller.exec(["env"], { env: { CUSTOM_FLAG: "1" } });
    const out = await proc.output();
    expect(out.exitCode).toBe(0);
    expect(mock.execCalls).toHaveLength(1);
    expect(mock.execCalls[0]?.options?.env?.CUSTOM_FLAG).toBe("1");
    expect(mock.execCalls[0]?.options?.env?.SSL_CERT_FILE).toBe(
      "/etc/cloudflare/certs/cloudflare-containers-ca.crt",
    );
    expect(mock.execCalls[0]?.options?.env?.AWS_ACCESS_KEY_ID).toBe(
      "openshell:resolve:env:AWS_ACCESS_KEY_ID",
    );
    expect(JSON.stringify(mock.execCalls[0]?.options?.env)).not.toContain(rawAwsSecret);
  });

  it("enforces Cloudflare's 128-entry intercept cap before starting the container", async () => {
    const mock = createMockContainer();
    const { ctx } = createMockDurableObjectState(mock.container);
    const dummyBinding: FetcherLike = { fetch: async () => new Response("ok") };

    const controller = new OpenShellSandboxController({
      ctx,
      ir: sreIr,
      createOutboundBinding: () => dummyBinding,
    });

    // 64 domain custom intercepts = 128 entries, plus SRE IR's intercepts (> 128 total)
    const tooManyCustom: CustomInterceptSpec[] = Array.from({ length: 64 }, (_, i) => ({
      kind: "https",
      target: `svc-${i}.example.internal`,
      binding: dummyBinding,
    }));

    await expect(controller.ensureStarted({ customIntercepts: tooManyCustom })).rejects.toThrow(
      new RegExp(`${MAX_CLOUDFLARE_INTERCEPT_ENTRIES}-entry`),
    );
    expect(mock.startCalls).toHaveLength(0);
  });

  it("hotReloadPolicy() accepts network-only changes, rejects immutableStartup changes, and syncs live IR to OpenShellOutboundController", async () => {
    const mock = createMockContainer();
    const { ctx } = createMockDurableObjectState(mock.container);
    const dummyBinding: FetcherLike = { fetch: async () => new Response("ok") };

    const controller = new OpenShellSandboxController({
      ctx,
      ir: sreIr,
      createOutboundBinding: () => dummyBinding,
    });

    await controller.ensureStarted();
    const interceptsBeforeReload = mock.intercepts.length;

    const outbound = new OpenShellOutboundController({
      env: {},
      props: {
        ir: sreIr,
        sandboxId: "do-id-sre-01",
        sandboxName: "sre-sandbox-01",
      },
      getPolicyIR: () => controller.getActivePolicyIR(),
      upstreamFetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
    });

    // Before reload: status.example.com is denied (no matching policy)
    const beforeDecision = await outbound.handleRequest(
      new Request("https://status.example.com/health", { method: "GET" }),
    );
    expect(beforeDecision.allowed).toBe(false);
    expect(beforeDecision.response.status).toBe(403);

    // Network-only candidate PolicyIR adding status.example.com
    const networkOnlyCandidate: PolicyIR = structuredClone(sreIr);
    networkOnlyCandidate.policyHash = "1".repeat(64);
    networkOnlyCandidate.endpoints.push({
      id: "ep-status-added",
      policyKey: "status_check",
      policyName: "status-check",
      host: "status.example.com",
      ports: [443],
      pathSelector: "/**",
      specificityScore: 100,
      protocol: "rest",
      enforcement: "enforce",
      access: "read-only",
      allowEncodedSlash: false,
      forwardRequestId: false,
      forwardTraceContext: false,
      requestBodyCredentialRewrite: false,
      allowUninspectedCredentials: false,
      allowPlaintextCredentials: false,
      rules: [],
      denyRules: [],
      binaries: ["/**"],
    });

    const okReload = await controller.hotReloadPolicy(networkOnlyCandidate);
    expect(okReload.ok).toBe(true);
    expect(okReload.violations).toHaveLength(0);
    expect(okReload.ir.generation).toBe(sreIr.generation + 1);
    expect(okReload.event.class_uid).toBe(5019);
    expect(okReload.event.state).toBe("enabled");
    expect(mock.intercepts.length).toBeGreaterThan(interceptsBeforeReload);

    // Live OpenShellOutboundController automatically observes the reloaded IR
    const afterDecision = await outbound.handleRequest(
      new Request("https://status.example.com/health", { method: "GET" }),
    );
    expect(afterDecision.allowed).toBe(true);
    expect(afterDecision.response.status).toBe(200);

    // Immutable startup change (modifying filesystem.readOnly + landlock + process) must fail closed
    const badCandidate: PolicyIR = structuredClone(okReload.ir);
    badCandidate.policyHash = "2".repeat(64);
    badCandidate.immutableStartup.filesystem.readOnly.push("/secret");
    badCandidate.immutableStartup.landlock.compatibility = "hard_requirement";
    badCandidate.immutableStartup.process.runAsUser = "root";

    const rejected = await controller.hotReloadPolicy(badCandidate);
    expect(rejected.ok).toBe(false);
    expect(rejected.violations.map((v) => v.code).toSorted()).toEqual([
      "immutable_filesystem",
      "immutable_landlock",
      "immutable_process",
    ]);
    expect(rejected.ir.generation).toBe(okReload.ir.generation);
    expect(rejected.ir.policyHash).toBe(okReload.ir.policyHash);
    expect(rejected.event.class_uid).toBe(5019);
    expect(rejected.event.state).toBe("retained_last_valid");
  });

  it("onDurableObjectWake() restores persisted PolicyIR and re-applies setInactivityTimeout() via blockConcurrencyWhile", async () => {
    const mock1 = createMockContainer();
    const sharedStorage = new Map<string, unknown>();
    const state1 = createMockDurableObjectState(mock1.container, sharedStorage);
    const dummyBinding: FetcherLike = { fetch: async () => new Response("ok") };

    const controller1 = new OpenShellSandboxController({
      ctx: state1.ctx,
      ir: sreIr,
      createOutboundBinding: () => dummyBinding,
    });
    await controller1.ensureStarted();

    const updatedIr: PolicyIR = structuredClone(sreIr);
    updatedIr.policyHash = "9".repeat(64);
    updatedIr.container.inactivityTimeoutMs = 900_000;
    const reload = await controller1.hotReloadPolicy(updatedIr);
    expect(reload.ok).toBe(true);

    // Simulate Durable Object wake with a fresh controller initialized with stale gen-1 IR
    const mock2 = createMockContainer();
    mock2.setRunning(true);
    const state2 = createMockDurableObjectState(mock2.container, sharedStorage);
    const controller2 = new OpenShellSandboxController({
      ctx: state2.ctx,
      ir: sreIr,
      createOutboundBinding: () => dummyBinding,
    });

    await controller2.onDurableObjectWake();
    expect(state2.blockConcurrencyCount()).toBe(1);
    expect(controller2.getActivePolicyIR().generation).toBe(reload.ir.generation);
    expect(controller2.getActivePolicyIR().policyHash).toBe("9".repeat(64));
    expect(mock2.inactivityTimeouts).toEqual([900_000]);
  });

  it("serves authenticated /_openshell/{status,policy,logs,exec,snapshot} control routes and rejects unauthenticated or privileged requests", async () => {
    const mock = createMockContainer();
    const { ctx } = createMockDurableObjectState(mock.container);
    const dummyBinding: FetcherLike = { fetch: async () => new Response("ok") };
    const controlToken = "super-secret-control-token-123";
    const authHeaders = { authorization: `Bearer ${controlToken}` };

    // 0. Controller without controlAuth fails closed with 503
    const unconfigured = new OpenShellSandboxController({
      ctx,
      ir: sreIr,
      createOutboundBinding: () => dummyBinding,
    });
    const unconfiguredRes = await unconfigured.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/status"),
    );
    expect(unconfiguredRes.status).toBe(503);

    const controller = new OpenShellSandboxController({
      ctx,
      ir: sreIr,
      controlAuth: { bearerToken: controlToken },
      maxPolicyPayloadBytes: 64 * 1024,
      createOutboundBinding: () => dummyBinding,
    });
    await controller.ensureStarted();

    // Missing or wrong Bearer token -> 401
    const missingAuth = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/status"),
    );
    expect(missingAuth.status).toBe(401);
    const wrongAuth = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/status", {
        headers: { authorization: "Bearer wrong-token" },
      }),
    );
    expect(wrongAuth.status).toBe(401);

    // GET /_openshell/status
    const statusRes = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/status", { headers: authHeaders }),
    );
    expect(statusRes.status).toBe(200);
    const statusJson = (await statusRes.json()) as {
      running: boolean;
      generation: number;
      interceptEntriesMax: number;
      logCount: number;
    };
    expect(statusJson.running).toBe(true);
    expect(statusJson.generation).toBe(1);
    expect(statusJson.interceptEntriesMax).toBe(128);
    expect(statusJson.logCount).toBeGreaterThanOrEqual(1);

    // GET /_openshell/policy
    const getPolicyRes = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/policy", { headers: authHeaders }),
    );
    expect(getPolicyRes.status).toBe(200);
    const getPolicyJson = (await getPolicyRes.json()) as { generation: number; policyHash: string };
    expect(getPolicyJson.generation).toBe(1);
    expect(getPolicyJson.policyHash).toBe(sreIr.policyHash);

    // POST /_openshell/policy (oversized payload -> 413)
    const oversizedRes = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/policy", {
        method: "POST",
        headers: { ...authHeaders, "content-type": "application/json" },
        body: "x".repeat(70 * 1024),
      }),
    );
    expect(oversizedRes.status).toBe(413);

    // POST /_openshell/policy (accepted network-only reload)
    const validReloadIr: PolicyIR = structuredClone(sreIr);
    validReloadIr.policyHash = "3".repeat(64);
    const postPolicyOk = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/policy", {
        method: "POST",
        headers: { ...authHeaders, "content-type": "application/json" },
        body: JSON.stringify({ ir: validReloadIr }),
      }),
    );
    expect(postPolicyOk.status).toBe(200);
    const postPolicyOkJson = (await postPolicyOk.json()) as { ok: boolean; generation: number };
    expect(postPolicyOkJson.ok).toBe(true);
    expect(postPolicyOkJson.generation).toBe(2);

    // POST /_openshell/policy (rejected immutableStartup change -> 409)
    const invalidReloadIr: PolicyIR = structuredClone(validReloadIr);
    invalidReloadIr.policyHash = "4".repeat(64);
    invalidReloadIr.immutableStartup.process.runAsGroup = "wheel";
    const postPolicyConflict = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/policy", {
        method: "POST",
        headers: { ...authHeaders, "content-type": "application/json" },
        body: JSON.stringify(invalidReloadIr),
      }),
    );
    expect(postPolicyConflict.status).toBe(409);

    // GET /_openshell/logs?format=json|jsonl|shorthand
    const logsJsonRes = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/logs?format=json", { headers: authHeaders }),
    );
    expect(logsJsonRes.status).toBe(200);
    const logsJson = (await logsJsonRes.json()) as { events: OcsfEvent[] };
    expect(logsJson.events.length).toBeGreaterThanOrEqual(3);

    const logsJsonlRes = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/logs?format=jsonl&limit=2", {
        headers: authHeaders,
      }),
    );
    expect(logsJsonlRes.status).toBe(200);
    expect(logsJsonlRes.headers.get("content-type")).toContain("application/x-ndjson");
    const jsonlLines = (await logsJsonlRes.text()).trim().split("\n");
    expect(jsonlLines).toHaveLength(2);
    expect((JSON.parse(jsonlLines[0]!) as OcsfEvent).class_uid).toBeDefined();

    const logsShortRes = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/logs?format=shorthand", {
        headers: authHeaders,
      }),
    );
    expect(logsShortRes.status).toBe(200);
    expect(logsShortRes.headers.get("content-type")).toContain("text/plain");
    const shorthandText = await logsShortRes.text();
    expect(shorthandText).toContain("CONFIG:LOG");

    // POST /_openshell/exec defaults to policy non-root user ("sandbox")
    const execRes = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/exec", {
        method: "POST",
        headers: { ...authHeaders, "content-type": "application/json" },
        body: JSON.stringify({ cmd: ["echo", "hello"] }),
      }),
    );
    expect(execRes.status).toBe(200);
    const execJson = (await execRes.json()) as { pid: number; exitCode: number; stdout: string };
    expect(execJson.pid).toBe(4242);
    expect(execJson.exitCode).toBe(0);
    expect(execJson.stdout).toBe("ran:echo hello");
    expect(mock.execCalls[0]?.options?.user).toBe(sreIr.immutableStartup.process.runAsUser);

    // POST /_openshell/exec with user="root" or "0" is rejected with 403
    const rootExecRes = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/exec", {
        method: "POST",
        headers: { ...authHeaders, "content-type": "application/json" },
        body: JSON.stringify({ cmd: ["id"], user: "root" }),
      }),
    );
    expect(rootExecRes.status).toBe(403);
    await expect(controller.exec(["id"], { user: "0:0" })).rejects.toThrow(
      ExecPrivilegeEscalationError,
    );

    // POST /_openshell/snapshot
    const snapRes = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/snapshot", {
        method: "POST",
        headers: { ...authHeaders, "content-type": "application/json" },
        body: JSON.stringify({ name: "checkpoint-1" }),
      }),
    );
    expect(snapRes.status).toBe(200);
    const snapJson = (await snapRes.json()) as { snapshot: ContainerSnapshotLike };
    expect(snapJson.snapshot.id).toBe("snap-1");
    expect(snapJson.snapshot.name).toBe("checkpoint-1");

    // Unknown route -> 404
    const notFound = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/unknown", { headers: authHeaders }),
    );
    expect(notFound.status).toBe(404);
  });

  it("re-binds removed exact-host intercepts on hot-reload so revoked hosts immediately deny with 403", async () => {
    const mock = createMockContainer();
    const { ctx } = createMockDurableObjectState(mock.container);

    // Construct an exact-host PolicyIR (no wildcard) with two hosts
    const initialIr: PolicyIR = structuredClone(sreIr);
    initialIr.intercepts = [
      { kind: "https", target: "api.pagerduty.com", entriesUsed: 2, policyKeys: ["pagerduty"] },
      {
        kind: "https",
        target: "mcp.telemetry.example.com",
        entriesUsed: 2,
        policyKeys: ["telemetry"],
      },
    ];

    const controller = new OpenShellSandboxController({
      ctx,
      ir: initialIr,
      controlAuth: { allowUnauthenticated: true },
      // Intentionally construct a static-props handler (no getPolicyIR) to match WorkerEntrypoint ctx.props
      createOutboundBinding: (props) =>
        createOpenShellOutboundHandler({
          env: {},
          props,
          upstreamFetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
        }),
    });

    await controller.ensureStarted();

    // Find latest registered binding for api.pagerduty.com -> allowed before reload
    const latestBindingFor = (target: string): FetcherLike => {
      const match = mock.intercepts.toReversed().find((i) => i.target === target);
      if (!match) {
        throw new Error(`No intercept registered for ${target}`);
      }
      return match.binding;
    };

    const beforeResp = await latestBindingFor("api.pagerduty.com").fetch(
      new Request("https://api.pagerduty.com/incidents/P12345", { method: "GET" }),
    );
    expect(beforeResp.status).toBe(200);

    // Hot-reload removing api.pagerduty.com from both endpoints and intercepts
    const revokedIr: PolicyIR = structuredClone(initialIr);
    revokedIr.policyHash = "7".repeat(64);
    revokedIr.endpoints = revokedIr.endpoints.filter((ep) => ep.host !== "api.pagerduty.com");
    revokedIr.intercepts = [
      {
        kind: "https",
        target: "mcp.telemetry.example.com",
        entriesUsed: 2,
        policyKeys: ["telemetry"],
      },
    ];

    const reload = await controller.hotReloadPolicy(revokedIr);
    expect(reload.ok).toBe(true);

    // Verify api.pagerduty.com was re-bound to the new handler carrying revokedIr -> immediate 403
    const afterResp = await latestBindingFor("api.pagerduty.com").fetch(
      new Request("https://api.pagerduty.com/incidents/P12345", { method: "GET" }),
    );
    expect(afterResp.status).toBe(403);
  });
});
