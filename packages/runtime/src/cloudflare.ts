// SPDX-License-Identifier: Apache-2.0

/**
 * Cloudflare Workers (`WorkerEntrypoint`) and Durable Object Container
 * (`DurableObject`) controllers consuming compiled `PolicyIR`.
 *
 * Uses clean structural TypeScript types with zero runtime import of
 * `cloudflare:workers` or Node.js built-ins.
 */

import type { SecretResolver } from "./credentials.js";
import {
  OpenShellRuntimeEngine,
  readBoundedBodyBytes,
  type FederatedFetcher,
  type OutboundDecisionResult,
} from "./engine.js";
import {
  assertValidPolicyIR,
  type CloudflareCustomResources,
  type CloudflareInstanceType,
  type ImmutableStartupIr,
  type PolicyIR,
} from "./ir.js";
import { isIpLiteral } from "./match.js";
import {
  createConfigStateChangeEvent,
  createLandlockUnavailableFinding,
  formatOcsfShorthand,
  type OcsfDeviceContext,
  type OcsfEvent,
} from "./ocsf.js";
import type { WasmCompilePolicyInput, WasmCompilePolicyResult } from "./wasm.js";

export interface YamlPolicyCompiler {
  compilePolicyYaml(input: WasmCompilePolicyInput): WasmCompilePolicyResult;
}

export const MAX_CLOUDFLARE_INTERCEPT_ENTRIES = 128;
export const DEFAULT_MAX_POLICY_PAYLOAD_BYTES = 1024 * 1024;
const POLICY_STORAGE_KEY = "openshell:policy_ir";
const INTERCEPTS_STORAGE_KEY = "openshell:intercepts";
const SNAPSHOTS_STORAGE_KEY = "openshell:snapshots";
const DEFAULT_MAX_LOG_EVENTS = 1000;
const MAX_EXEC_CONTROL_BODY_BYTES = 1024 * 1024;
const MAX_SNAPSHOT_CONTROL_BODY_BYTES = 64 * 1024;

const controlTextEncoder = new TextEncoder();
const controlTextDecoder = new TextDecoder("utf-8", { fatal: false });

/**
 * Constant-time UTF-8 string comparison for control-plane bearer tokens.
 */
function timingSafeStringEqual(a: string, b: string): boolean {
  const bytesA = controlTextEncoder.encode(a);
  const bytesB = controlTextEncoder.encode(b);
  const maxLen = Math.max(bytesA.byteLength, bytesB.byteLength);
  let diff = bytesA.byteLength ^ bytesB.byteLength;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (bytesA[i] ?? 0) ^ (bytesB[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Constant-time `Authorization: Bearer <token>` verifier for `/_openshell/*`
 * control routes. Prevents timing side channels and rejects empty tokens.
 */
export function verifyBearerTokenConstantTime(
  authorizationHeader: string | null,
  expectedToken: string,
): boolean {
  if (!authorizationHeader || expectedToken.trim().length === 0) {
    return false;
  }
  const spaceIdx = authorizationHeader.indexOf(" ");
  if (spaceIdx === -1) {
    return false;
  }
  const scheme = authorizationHeader.slice(0, spaceIdx).toLowerCase();
  const presented = authorizationHeader.slice(spaceIdx + 1).trim();
  if (scheme !== "bearer" || presented.length === 0) {
    return false;
  }
  return timingSafeStringEqual(presented, expectedToken);
}

function isRootIdentifier(part: string): boolean {
  const norm = part.trim().toLowerCase();
  if (norm === "root") {
    return true;
  }
  return /^[+-]?0+$/.test(norm) || /^[+-]?0x0+$/i.test(norm);
}

function isRootUserSpec(user: string): boolean {
  const trimmed = user.trim();
  if (trimmed.length === 0) {
    return false;
  }
  const parts = trimmed.split(":");
  if (parts.length > 2) {
    return true;
  }
  return parts.some((part) => part.length > 0 && isRootIdentifier(part));
}

async function readBoundedUtf8Body(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; byteLength: number }> {
  const res = await readBoundedBodyBytes(request, maxBytes);
  if (!res.ok) {
    return res;
  }
  return { ok: true, text: controlTextDecoder.decode(res.bytes) };
}

/**
 * Thrown when `exec()` attempts to escalate privileges to `root` (`0`) under a
 * non-root OpenShell `process` policy.
 */
export class ExecPrivilegeEscalationError extends Error {
  readonly code = "exec_privilege_escalation_denied";

  constructor(requestedUser: string, policyUser: string) {
    super(
      `Cannot exec as '${requestedUser}': startup-immutable process policy requires non-root user '${policyUser}'`,
    );
    this.name = "ExecPrivilegeEscalationError";
  }
}

// ---------------------------------------------------------------------------
// 1. Structural Cloudflare Workers & Container Interfaces
// ---------------------------------------------------------------------------

export interface FetcherLike {
  fetch(request: Request | string, init?: RequestInit): Promise<Response>;
  connect?(address: string): unknown;
}

export interface ExecProcessLike {
  readonly stdin: WritableStream<Uint8Array> | null;
  readonly stdout: ReadableStream<Uint8Array> | null;
  readonly stderr: ReadableStream<Uint8Array> | null;
  readonly pid: number;
  readonly isPty: boolean;
  readonly exitCode: Promise<number>;
  output(): Promise<{ stdout: ArrayBuffer; stderr: ArrayBuffer; exitCode: number }>;
  kill(signal?: number): void;
  resize(cols: number, rows: number): void;
}

export interface ContainerExecOptionsLike {
  stdin?: ReadableStream<Uint8Array> | "pipe";
  stdout?: "pipe" | "ignore";
  stderr?: "pipe" | "ignore" | "combined";
  cwd?: string;
  env?: Record<string, string>;
  user?: string;
  signal?: AbortSignal;
  pty?: boolean | { cols?: number; rows?: number };
}

export type ContainerStartupOptionsLike = {
  entrypoint?: string[];
  enableInternet?: boolean;
  env?: Record<string, string>;
  instance?: CloudflareInstanceType | CloudflareCustomResources;
  labels?: Record<string, string>;
} & (
  | { image: string; containerSnapshot?: never }
  | { image?: never; containerSnapshot: { id: string } }
  | { image?: undefined; containerSnapshot?: undefined }
);

export interface ContainerSnapshotLike {
  id: string;
  size: number;
  name?: string;
}

export interface ContainerInfoLike {
  image: string;
  labels: Record<string, string>;
}

export interface ContainerBinding {
  readonly running: boolean;
  readonly images?: Record<string, string>;
  start(options?: ContainerStartupOptionsLike): void;
  inspect(): Promise<ContainerInfoLike | null>;
  exec(cmd: string[], options?: ContainerExecOptionsLike): Promise<ExecProcessLike>;
  snapshotContainer(options?: { name?: string }): Promise<ContainerSnapshotLike>;
  destroy(error?: unknown): Promise<void>;
  signal(signo: number): void;
  setInactivityTimeout(durationMs: number | bigint): Promise<void>;
  getTcpPort(port: number): FetcherLike;
  monitor(): Promise<void>;
  interceptOutboundHttp(addr: string, binding: FetcherLike): Promise<void>;
  interceptAllOutboundHttp(binding: FetcherLike): Promise<void>;
  interceptOutboundHttps(addr: string, binding: FetcherLike): Promise<void>;
}

export interface DurableObjectStorageLike {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put<T = unknown>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean | void>;
}

export interface DurableObjectIdLike {
  toString(): string;
  name?: string;
}

export interface DurableObjectStateLike {
  readonly id: DurableObjectIdLike;
  readonly storage: DurableObjectStorageLike;
  readonly container?: ContainerBinding;
  blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T>;
  waitUntil?(promise: Promise<unknown>): void;
  readonly exports?: Record<string, (options?: { props?: unknown }) => FetcherLike>;
}

export type WorkerEnvLike = Record<string, unknown>;

export interface WorkerEntrypointBase<Env extends WorkerEnvLike = WorkerEnvLike, Props = unknown> {
  readonly env: Env;
  readonly ctx: {
    readonly props: Props;
    waitUntil?(promise: Promise<unknown>): void;
  };
  fetch(request: Request): Promise<Response>;
}

export interface DurableObjectBase<Env extends WorkerEnvLike = WorkerEnvLike> {
  readonly env: Env;
  readonly ctx: DurableObjectStateLike;
  fetch?(request: Request): Promise<Response>;
}

// ---------------------------------------------------------------------------
// 2. OpenShellOutboundController & Handler Factory (`WorkerEntrypoint`)
// ---------------------------------------------------------------------------

export interface OutboundControllerProps {
  ir: PolicyIR;
  sandboxId: string;
  sandboxName: string;
  hostname?: string;
  allowVmScopedBinaries?: boolean;
  expectedSniHost?: string;
}

export interface OpenShellOutboundControllerOptions {
  env: WorkerEnvLike;
  props: OutboundControllerProps;
  getPolicyIR?: () => PolicyIR | null | undefined | Promise<PolicyIR | null | undefined>;
  resolveSecret?: SecretResolver;
  federatedFetchers?: Record<string, FederatedFetcher>;
  upstreamFetch?: typeof fetch;
  onEvent?: (event: OcsfEvent) => void;
}

function isSecretsStoreBinding(value: unknown): value is { get(): Promise<string | null> } {
  return (
    value !== null &&
    typeof value === "object" &&
    "get" in value &&
    typeof (value as { get?: unknown }).get === "function"
  );
}

function isFetcherBinding(value: unknown): value is FetcherLike {
  return (
    value !== null &&
    typeof value === "object" &&
    "fetch" in value &&
    typeof (value as { fetch?: unknown }).fetch === "function"
  );
}

function createEnvSecretResolver(env: WorkerEnvLike): SecretResolver {
  return async (secretName: string): Promise<string | undefined> => {
    if (!Object.hasOwn(env, secretName)) {
      return undefined;
    }
    const raw = env[secretName];
    if (typeof raw === "string") {
      return raw;
    }
    if (isSecretsStoreBinding(raw)) {
      const val = await raw.get();
      return val ?? undefined;
    }
    return undefined;
  };
}

/**
 * Extract ONLY the Cloudflare Federated Credential bindings explicitly declared
 * in `ir.federatedCredentials` so unrelated Worker Service Bindings or Durable
 * Object namespaces on `env` are never reachable as outbound fetchers.
 */
function extractEnvFederatedFetchers(
  env: WorkerEnvLike,
  ir: PolicyIR,
): Record<string, FederatedFetcher> {
  const fetchers: Record<string, FederatedFetcher> = {};
  const allowedBindings = new Set(ir.federatedCredentials.map((f) => f.binding));
  for (const bindingName of allowedBindings) {
    if (!Object.hasOwn(env, bindingName)) {
      continue;
    }
    const value = env[bindingName];
    if (isFetcherBinding(value)) {
      fetchers[bindingName] = (req: Request) => value.fetch(req);
    }
  }
  return fetchers;
}

/**
 * Wraps `OpenShellRuntimeEngine` for a Cloudflare `WorkerEntrypoint.fetch(request)`.
 */
export class OpenShellOutboundController {
  private readonly engine: OpenShellRuntimeEngine;
  private readonly getPolicyIR?: OpenShellOutboundControllerOptions["getPolicyIR"];

  constructor(options: OpenShellOutboundControllerOptions) {
    this.getPolicyIR = options.getPolicyIR;
    this.engine = new OpenShellRuntimeEngine({
      ir: options.props.ir,
      sandboxId: options.props.sandboxId,
      sandboxName: options.props.sandboxName,
      hostname: options.props.hostname,
      allowVmScopedBinaries: options.props.allowVmScopedBinaries,
      expectedSniHost: options.props.expectedSniHost,
      resolveSecret: options.resolveSecret ?? createEnvSecretResolver(options.env),
      federatedFetchers:
        options.federatedFetchers ?? extractEnvFederatedFetchers(options.env, options.props.ir),
      upstreamFetch: options.upstreamFetch,
      onEvent: options.onEvent,
    });
  }

  private async syncLiveIR(): Promise<void> {
    if (!this.getPolicyIR) {
      return;
    }
    const latest = await this.getPolicyIR();
    if (!latest) {
      return;
    }
    const current = this.engine.getPolicyIR();
    if (latest.generation > current.generation || latest.policyHash !== current.policyHash) {
      this.engine.updatePolicyIR(latest);
    }
  }

  async handleRequest(
    request: Request,
    options?: { expectedSniHost?: string },
  ): Promise<OutboundDecisionResult> {
    await this.syncLiveIR();
    return this.engine.handleRequest(request, options);
  }

  async fetch(request: Request, options?: { expectedSniHost?: string }): Promise<Response> {
    const result = await this.handleRequest(request, options);
    return result.response;
  }
}

export interface OpenShellOutboundHandler extends FetcherLike {
  readonly controller: OpenShellOutboundController;
  handleRequest(
    request: Request,
    options?: { expectedSniHost?: string },
  ): Promise<OutboundDecisionResult>;
}

/**
 * Convenience helper producing a `FetcherLike` outbound handler backed by
 * `OpenShellOutboundController` for `WorkerEntrypoint.fetch(request)`.
 */
export function createOpenShellOutboundHandler(
  options: OpenShellOutboundControllerOptions,
): OpenShellOutboundHandler {
  const controller = new OpenShellOutboundController(options);
  return {
    controller,
    handleRequest: (request, opts) => controller.handleRequest(request, opts),
    fetch: (request, init) => {
      const req = typeof request === "string" ? new Request(request, init) : request;
      return controller.fetch(req);
    },
  };
}

// ---------------------------------------------------------------------------
// 3. Startup-Immutable Diff Validator & OpenShellSandboxController (`DurableObject`)
// ---------------------------------------------------------------------------

export interface ImmutableStartupViolation {
  code: "immutable_filesystem" | "immutable_landlock" | "immutable_process";
  path: "filesystem" | "landlock" | "process";
  message: string;
}

export type HotReloadViolation =
  | ImmutableStartupViolation
  | {
      code: "policy_incompatible";
      path: "compatibility";
      message: string;
    };

function stableJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => stableJson(v)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).toSorted();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(obj[k])}`).join(",")}}`;
}

function canonicalizeFsPaths(paths: readonly string[]): string[] {
  return [...new Set(paths)].toSorted();
}

/**
 * Validate that startup-immutable sections (`filesystem`, `landlock`, `process`)
 * have not changed during a live policy hot reload.
 */
export function validateImmutableStartupDiff(
  current: ImmutableStartupIr,
  candidate: ImmutableStartupIr,
): ImmutableStartupViolation[] {
  const violations: ImmutableStartupViolation[] = [];
  const curFs = {
    includeWorkdir: current.filesystem.includeWorkdir,
    readOnly: canonicalizeFsPaths(current.filesystem.readOnly),
    readWrite: canonicalizeFsPaths(current.filesystem.readWrite),
  };
  const candFs = {
    includeWorkdir: candidate.filesystem.includeWorkdir,
    readOnly: canonicalizeFsPaths(candidate.filesystem.readOnly),
    readWrite: canonicalizeFsPaths(candidate.filesystem.readWrite),
  };
  if (stableJson(curFs) !== stableJson(candFs)) {
    violations.push({
      code: "immutable_filesystem",
      path: "filesystem",
      message: "filesystem policy is startup-immutable and cannot be modified via hot reload",
    });
  }
  if (stableJson(current.landlock) !== stableJson(candidate.landlock)) {
    violations.push({
      code: "immutable_landlock",
      path: "landlock",
      message: "landlock compatibility is startup-immutable and cannot be modified via hot reload",
    });
  }
  const curProc = {
    runAsUser: current.process.runAsUser || "sandbox",
    runAsGroup: current.process.runAsGroup || "sandbox",
  };
  const candProc = {
    runAsUser: candidate.process.runAsUser || "sandbox",
    runAsGroup: candidate.process.runAsGroup || "sandbox",
  };
  if (stableJson(curProc) !== stableJson(candProc)) {
    violations.push({
      code: "immutable_process",
      path: "process",
      message: "process identity is startup-immutable and cannot be modified via hot reload",
    });
  }
  return violations;
}

export interface CustomInterceptSpec {
  kind: "http" | "all-http" | "https";
  target?: string;
  binding: FetcherLike;
  entriesUsed?: number;
}

export interface EnsureStartedOptions {
  customIntercepts?: CustomInterceptSpec[];
  containerSnapshot?: { id: string };
  image?: string;
  entrypoint?: string[];
  extraEnv?: Record<string, string>;
  labels?: Record<string, string>;
}

export interface HotReloadResult {
  ok: boolean;
  ir: PolicyIR;
  violations: HotReloadViolation[];
  event: OcsfEvent;
}

export type ControlPlaneAuth =
  | {
      /** Require `Authorization: Bearer <token>` (compared in constant time). Fails closed with 503 if unset/blank. */
      bearerToken: string | undefined;
    }
  | {
      /** Custom authorizer (e.g., Cloudflare Access JWT verification or mTLS). */
      authorize: (request: Request) => boolean | Promise<boolean>;
    }
  | {
      /** Explicit opt-in for internal-only Durable Objects or local unit tests. */
      allowUnauthenticated: true;
    };

export interface OpenShellSandboxControllerOptions {
  ctx: DurableObjectStateLike;
  ir: PolicyIR;
  sandboxName?: string;
  hostname?: string;
  createOutboundBinding: (props: OutboundControllerProps) => FetcherLike;
  /** Control-plane authentication for `/_openshell/*` routes. Fails closed (503) if omitted. */
  controlAuth?: ControlPlaneAuth;
  /** Maximum byte length accepted by `POST /_openshell/policy` (default: 1 MiB). */
  maxPolicyPayloadBytes?: number;
  /** Optional Wasm YAML compiler (`OpenShellWasmCompiler`) enabling raw `text/yaml` hot-reloads on `POST /_openshell/policy`. */
  yamlCompiler?: YamlPolicyCompiler;
  /** Optional provider profile YAMLs composed during live Wasm YAML hot-reloads. */
  providerYamls?: string[];
  onEvent?: (event: OcsfEvent) => void;
  maxLogEvents?: number;
  allowVmScopedBinaries?: boolean;
}

interface PersistedInterceptRecord {
  kind: "http" | "all-http" | "https";
  target?: string;
  entriesUsed: number;
  source: "custom" | "policy";
}

function estimateInterceptEntries(spec: {
  kind: "http" | "all-http" | "https";
  target?: string;
  entriesUsed?: number;
}): number {
  if (spec.entriesUsed !== undefined && spec.entriesUsed > 0) {
    return spec.entriesUsed;
  }
  if (spec.kind === "all-http") {
    return 2;
  }
  const target = (spec.target ?? "*").trim();
  const slashIdx = target.indexOf("/");
  const bare = slashIdx === -1 ? target : target.slice(0, slashIdx);
  return isIpLiteral(bare) ? 1 : 2;
}

function interceptKey(kind: "http" | "all-http" | "https", target?: string): string {
  return `${kind}:${target ?? "*"}`;
}

function extractExpectedSniHost(
  kind: "http" | "all-http" | "https",
  target: string | undefined,
): string | undefined {
  if (kind !== "https" || !target) {
    return undefined;
  }
  const trimmed = target.trim();
  if (trimmed.length === 0 || trimmed.includes("*")) {
    return undefined;
  }
  let hostPart = trimmed;
  if (hostPart.startsWith("[")) {
    const close = hostPart.indexOf("]");
    if (close === -1) {
      return undefined;
    }
    hostPart = hostPart.slice(1, close);
  } else {
    const colon = hostPart.indexOf(":");
    if (colon !== -1) {
      hostPart = hostPart.slice(0, colon);
    }
  }
  const normalized = hostPart.replace(/\.+$/, "").toLowerCase();
  if (normalized.length === 0 || isIpLiteral(normalized)) {
    return undefined;
  }
  return normalized;
}

function isPersistedInterceptRecord(value: unknown): value is PersistedInterceptRecord {
  if (value === null || typeof value !== "object") {
    return false;
  }
  const r = value as Record<string, unknown>;
  return (
    (r.kind === "http" || r.kind === "all-http" || r.kind === "https") &&
    (r.target === undefined || typeof r.target === "string") &&
    typeof r.entriesUsed === "number" &&
    Number.isInteger(r.entriesUsed) &&
    r.entriesUsed > 0 &&
    (r.source === "custom" || r.source === "policy")
  );
}

/**
 * Durable Object controller managing a Cloudflare Container under `PolicyIR`:
 * - First-match intercept ordering (`customIntercepts` before `ir.intercepts`, <= 128 entries)
 * - Fail-closed `start({ enableInternet: false })` with trust & placeholder env
 * - `onDurableObjectWake()` restoring `setInactivityTimeout()`, persisted `PolicyIR`, and intercept ledger
 * - `exec()` auto-injecting `trustEnv` + `placeholderEnv` and enforcing non-root policy user
 * - Serialized `hotReloadPolicy()` verifying `immutableStartup`, re-binding removed hosts with rollback, and emitting OCSF `5019`
 * - Authenticated `/_openshell/{status,policy,logs,exec,snapshot}` control routes (JSON IR or Wasm YAML)
 */
export class OpenShellSandboxController {
  private readonly ctx: DurableObjectStateLike;
  private readonly sandboxId: string;
  private readonly sandboxName: string;
  private readonly deviceContext: OcsfDeviceContext;
  private readonly createOutboundBinding: (props: OutboundControllerProps) => FetcherLike;
  private readonly controlAuth?: ControlPlaneAuth;
  private readonly maxPolicyPayloadBytes: number;
  private readonly yamlCompiler?: YamlPolicyCompiler;
  private readonly providerYamls: string[];
  private readonly onEvent?: (event: OcsfEvent) => void;
  private readonly maxLogEvents: number;
  private readonly allowVmScopedBinaries: boolean;

  private activeIr: PolicyIR;
  private readonly logs: OcsfEvent[] = [];
  private readonly registeredIntercepts = new Map<string, PersistedInterceptRecord>();
  private opChain: Promise<void> = Promise.resolve();

  constructor(options: OpenShellSandboxControllerOptions) {
    assertValidPolicyIR(options.ir);
    this.ctx = options.ctx;
    this.activeIr = options.ir;
    this.sandboxId = options.ctx.id.toString();
    this.sandboxName = options.sandboxName ?? options.ctx.id.name ?? options.ir.appName;
    this.deviceContext = {
      sandboxId: this.sandboxId,
      sandboxName: this.sandboxName,
      hostname: options.hostname,
    };
    this.createOutboundBinding = options.createOutboundBinding;
    this.controlAuth = options.controlAuth;
    this.maxPolicyPayloadBytes = options.maxPolicyPayloadBytes ?? DEFAULT_MAX_POLICY_PAYLOAD_BYTES;
    this.yamlCompiler = options.yamlCompiler;
    this.providerYamls = options.providerYamls ?? [];
    this.onEvent = options.onEvent;
    this.maxLogEvents = options.maxLogEvents ?? DEFAULT_MAX_LOG_EVENTS;
    this.allowVmScopedBinaries = options.allowVmScopedBinaries ?? true;
  }

  private enqueueOp<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.opChain.then(fn, fn);
    this.opChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  getActivePolicyIR(): PolicyIR {
    return this.activeIr;
  }

  getLogs(limit?: number): OcsfEvent[] {
    return limit !== undefined && limit >= 0 ? this.logs.slice(-limit) : [...this.logs];
  }

  recordEvent(event: OcsfEvent): void {
    this.logs.push(event);
    if (this.logs.length > this.maxLogEvents) {
      this.logs.splice(0, this.logs.length - this.maxLogEvents);
    }
    this.onEvent?.(event);
  }

  getInterceptEntriesUsed(): number {
    let total = 0;
    for (const rec of this.registeredIntercepts.values()) {
      total += rec.entriesUsed;
    }
    return total;
  }

  private getContainerOrThrow(): ContainerBinding {
    if (!this.ctx.container) {
      throw new Error("Durable Object context does not have an attached ctx.container binding");
    }
    return this.ctx.container;
  }

  private buildOutboundProps(expectedSniHost?: string): OutboundControllerProps {
    return {
      ir: this.activeIr,
      sandboxId: this.sandboxId,
      sandboxName: this.sandboxName,
      hostname: this.deviceContext.hostname,
      allowVmScopedBinaries: this.allowVmScopedBinaries,
      ...(expectedSniHost ? { expectedSniHost } : {}),
    };
  }

  private buildMergedEnv(extra?: Record<string, string>): Record<string, string> {
    const placeholderEnv: Record<string, string> = { ...this.activeIr.container.placeholderEnv };
    for (const cred of this.activeIr.credentials) {
      placeholderEnv[cred.envVar] = cred.aliasPlaceholder ?? cred.placeholder;
    }
    // Policy-owned CA trust and credential placeholder env vars MUST take precedence
    // over caller-supplied `extra` env so callers cannot disable TLS trust or hijack placeholders.
    return { ...extra, ...this.activeIr.container.trustEnv, ...placeholderEnv };
  }

  private async persistRegisteredIntercepts(): Promise<void> {
    await this.ctx.storage.put(INTERCEPTS_STORAGE_KEY, [...this.registeredIntercepts.values()]);
  }

  private createBindingForTarget(
    kind: "http" | "all-http" | "https",
    target: string | undefined,
    cachedWildcardBinding: { current?: FetcherLike },
  ): FetcherLike {
    const expectedSniHost = extractExpectedSniHost(kind, target);
    if (expectedSniHost) {
      return this.createOutboundBinding(this.buildOutboundProps(expectedSniHost));
    }
    if (!cachedWildcardBinding.current) {
      cachedWildcardBinding.current = this.createOutboundBinding(this.buildOutboundProps());
    }
    return cachedWildcardBinding.current;
  }

  private async registerIntercepts(
    container: ContainerBinding,
    customIntercepts: CustomInterceptSpec[] = [],
    includeRevokedPolicyTargets = false,
  ): Promise<void> {
    const planned = new Map<string, number>();
    for (const [k, rec] of this.registeredIntercepts.entries()) {
      planned.set(k, rec.entriesUsed);
    }
    for (const custom of customIntercepts) {
      const k = interceptKey(custom.kind, custom.target);
      if (!planned.has(k)) {
        planned.set(k, estimateInterceptEntries(custom));
      }
    }
    for (const entry of this.activeIr.intercepts) {
      const k = interceptKey(entry.kind, entry.target);
      if (!planned.has(k)) {
        planned.set(k, estimateInterceptEntries(entry));
      }
    }

    let projected = 0;
    for (const count of planned.values()) {
      projected += count;
    }
    if (projected > MAX_CLOUDFLARE_INTERCEPT_ENTRIES) {
      throw new Error(
        `Intercept registration requires ${projected} entries, exceeding Cloudflare's ${MAX_CLOUDFLARE_INTERCEPT_ENTRIES}-entry container limit`,
      );
    }

    const activePolicyKeys = new Set(
      this.activeIr.intercepts.map((entry) => interceptKey(entry.kind, entry.target)),
    );

    // Re-bind previously registered policy targets removed by hot-reload so
    // revoked Exact hosts or extra ports immediately enforce the new PolicyIR
    // (403 default-deny) instead of retaining stale `props.ir`.
    const revokedPolicyTargets: PersistedInterceptRecord[] = [];
    if (includeRevokedPolicyTargets) {
      for (const [k, rec] of this.registeredIntercepts.entries()) {
        if (rec.source === "policy" && !activePolicyKeys.has(k)) {
          revokedPolicyTargets.push(rec);
        }
      }
    }

    const wildcardCache: { current?: FetcherLike } = {};

    // Strict first-match ordering: custom intercepts first, then active PolicyIR intercepts,
    // then revoked policy targets (re-bound to the new PolicyIR for immediate denial).
    const steps: Array<() => Promise<void>> = [
      ...customIntercepts.map(
        (custom) => () =>
          this.applyIntercept(
            container,
            custom.kind,
            custom.target,
            custom.binding,
            estimateInterceptEntries(custom),
            "custom",
          ),
      ),
      ...this.activeIr.intercepts.map((entry) => async () => {
        const binding = this.createBindingForTarget(entry.kind, entry.target, wildcardCache);
        await this.applyIntercept(
          container,
          entry.kind,
          entry.target,
          binding,
          estimateInterceptEntries(entry),
          "policy",
        );
      }),
      ...revokedPolicyTargets.map((revoked) => async () => {
        const binding = this.createBindingForTarget(revoked.kind, revoked.target, wildcardCache);
        await this.applyIntercept(
          container,
          revoked.kind,
          revoked.target,
          binding,
          revoked.entriesUsed,
          "policy",
        );
      }),
    ];

    await steps.reduce<Promise<void>>((chain, run) => chain.then(run), Promise.resolve());
  }

  private async applyIntercept(
    container: ContainerBinding,
    kind: "http" | "all-http" | "https",
    target: string | undefined,
    binding: FetcherLike,
    entriesUsed: number,
    source: "custom" | "policy",
  ): Promise<void> {
    if (kind === "all-http") {
      await container.interceptAllOutboundHttp(binding);
    } else if (kind === "http") {
      await container.interceptOutboundHttp(target ?? "*", binding);
    } else {
      await container.interceptOutboundHttps(target ?? "*", binding);
    }
    const k = interceptKey(kind, target);
    if (!this.registeredIntercepts.has(k)) {
      this.registeredIntercepts.set(k, { kind, target, entriesUsed, source });
    }
  }

  async ensureStarted(opts?: EnsureStartedOptions): Promise<void> {
    return this.enqueueOp(async () => {
      const container = this.getContainerOrThrow();
      if (container.running) {
        return;
      }

      this.registeredIntercepts.clear();
      await this.registerIntercepts(container, opts?.customIntercepts, false);
      await this.persistRegisteredIntercepts();

      const configuredImage = this.activeIr.container.image;
      const configuredImageKey = this.activeIr.container.imageKey;
      const resolvedImage =
        opts?.image ??
        (container.images && Object.hasOwn(container.images, configuredImage)
          ? container.images[configuredImage]
          : undefined) ??
        (container.images &&
        configuredImageKey &&
        Object.hasOwn(container.images, configuredImageKey)
          ? container.images[configuredImageKey]
          : undefined) ??
        (container.images &&
        configuredImage !== "cloudflare/debian-trixie" &&
        Object.hasOwn(container.images, "sandbox")
          ? container.images.sandbox
          : undefined) ??
        configuredImage;

      const baseOpts = {
        enableInternet: false as const,
        env: this.buildMergedEnv(opts?.extraEnv),
        instance: this.activeIr.container.instance,
        ...(opts?.entrypoint ? { entrypoint: opts.entrypoint } : {}),
        ...(opts?.labels ? { labels: opts.labels } : {}),
      };

      if (opts?.containerSnapshot) {
        container.start({ ...baseOpts, containerSnapshot: opts.containerSnapshot });
      } else {
        container.start({ ...baseOpts, image: resolvedImage });
      }

      await container.setInactivityTimeout(this.activeIr.container.inactivityTimeoutMs);

      this.recordEvent(
        createConfigStateChangeEvent({
          context: this.deviceContext,
          state: "enabled",
          stateId: 2,
          message: `OpenShell sandbox started with policy generation ${this.activeIr.generation}`,
          activeGeneration: this.activeIr.generation,
          policyHash: this.activeIr.policyHash,
        }),
      );

      const landlockDegraded = this.activeIr.compatibility.findings.some(
        (f) =>
          f.tier === "degraded" &&
          (f.id.includes("landlock") ||
            f.policyPath.startsWith("landlock") ||
            f.feature.toLowerCase().includes("landlock")),
      );
      if (landlockDegraded) {
        this.recordEvent(
          createLandlockUnavailableFinding({
            context: this.deviceContext,
            reason:
              "The dedicated microVM isolates the container. Guest Landlock rules are unavailable.",
          }),
        );
      }
    });
  }

  async onDurableObjectWake(): Promise<void> {
    await this.ctx.blockConcurrencyWhile(async () => {
      const persisted = await this.ctx.storage.get<PolicyIR>(POLICY_STORAGE_KEY);
      if (persisted !== undefined) {
        assertValidPolicyIR(persisted);
        if (persisted.generation >= this.activeIr.generation) {
          this.activeIr = persisted;
        }
      }
      const persistedIntercepts =
        await this.ctx.storage.get<PersistedInterceptRecord[]>(INTERCEPTS_STORAGE_KEY);
      if (Array.isArray(persistedIntercepts)) {
        this.registeredIntercepts.clear();
        for (const rec of persistedIntercepts) {
          if (isPersistedInterceptRecord(rec)) {
            this.registeredIntercepts.set(interceptKey(rec.kind, rec.target), rec);
          }
        }
      }
      if (this.ctx.container?.running) {
        await this.ctx.container.setInactivityTimeout(this.activeIr.container.inactivityTimeoutMs);
      }
    });
  }

  async exec(cmd: string[], opts?: ContainerExecOptionsLike): Promise<ExecProcessLike> {
    const container = this.getContainerOrThrow();
    if (!container.running) {
      throw new Error("Cannot exec(): container is not running (call ensureStarted() first)");
    }
    const policyUser = this.activeIr.immutableStartup.process.runAsUser;
    const requestedUser = opts?.user?.trim();
    const effectiveUser = requestedUser && requestedUser.length > 0 ? requestedUser : policyUser;
    if (!isRootUserSpec(policyUser) && isRootUserSpec(effectiveUser)) {
      throw new ExecPrivilegeEscalationError(effectiveUser, policyUser);
    }
    return container.exec(cmd, {
      ...opts,
      user: effectiveUser,
      env: this.buildMergedEnv(opts?.env),
    });
  }

  private async authorizeControlRequest(request: Request): Promise<Response | null> {
    if (!this.controlAuth) {
      return Response.json(
        {
          error: "control_auth_unconfigured",
          message:
            "Control plane routes are disabled until controlAuth is configured on OpenShellSandboxController",
        },
        { status: 503 },
      );
    }

    if ("allowUnauthenticated" in this.controlAuth) {
      return null;
    }

    if ("authorize" in this.controlAuth) {
      const ok = await this.controlAuth.authorize(request);
      if (!ok) {
        return Response.json(
          { error: "unauthorized", message: "Control plane authorization failed" },
          { status: 401, headers: { "www-authenticate": "Bearer" } },
        );
      }
      return null;
    }

    const expectedToken = this.controlAuth.bearerToken;
    if (!expectedToken || expectedToken.trim().length === 0) {
      return Response.json(
        {
          error: "control_auth_unconfigured",
          message: "Control plane bearer token secret is not configured",
        },
        { status: 503 },
      );
    }

    const authHeader = request.headers.get("authorization") ?? "";
    const spaceIdx = authHeader.indexOf(" ");
    const scheme = spaceIdx === -1 ? "" : authHeader.slice(0, spaceIdx).toLowerCase();
    const presented = spaceIdx === -1 ? "" : authHeader.slice(spaceIdx + 1).trim();

    if (
      scheme !== "bearer" ||
      presented.length === 0 ||
      !timingSafeStringEqual(presented, expectedToken)
    ) {
      return Response.json(
        {
          error: "unauthorized",
          message: "Valid Bearer token required for /_openshell/* control routes",
        },
        { status: 401, headers: { "www-authenticate": "Bearer" } },
      );
    }
    return null;
  }

  async hotReloadPolicy(candidateIr: PolicyIR): Promise<HotReloadResult> {
    return this.enqueueOp(async () => {
      assertValidPolicyIR(candidateIr);
      const violations: HotReloadViolation[] = validateImmutableStartupDiff(
        this.activeIr.immutableStartup,
        candidateIr.immutableStartup,
      );

      if (!candidateIr.compatibility.compatible) {
        violations.push({
          code: "policy_incompatible",
          path: "compatibility",
          message:
            "candidate PolicyIR is marked incompatible with Cloudflare Containers and cannot be hot-reloaded",
        });
      }

      if (violations.length > 0) {
        const event = createConfigStateChangeEvent({
          context: this.deviceContext,
          state: "retained_last_valid",
          stateId: 99,
          severityId: 3,
          statusId: 2,
          message: `Policy hot reload rejected (${violations.length} violation(s)); retained generation ${this.activeIr.generation}`,
          statusDetail: violations.map((v) => v.code).join(","),
          activeGeneration: this.activeIr.generation,
          policyHash: this.activeIr.policyHash,
          candidatePolicyHash: candidateIr.policyHash,
          extraUnmapped: { violations },
        });
        this.recordEvent(event);
        return { ok: false, ir: this.activeIr, violations, event };
      }

      const nextIr: PolicyIR = {
        ...candidateIr,
        generation: Math.max(this.activeIr.generation + 1, candidateIr.generation),
      };
      const prevIr = this.activeIr;
      const prevIntercepts = new Map(this.registeredIntercepts);
      this.activeIr = nextIr;

      if (this.ctx.container?.running) {
        try {
          await this.registerIntercepts(this.ctx.container, [], true);
        } catch (err) {
          this.activeIr = prevIr;
          this.registeredIntercepts.clear();
          for (const [k, rec] of prevIntercepts.entries()) {
            this.registeredIntercepts.set(k, rec);
          }
          // Best-effort rollback of any targets already rebound to nextIr
          await this.registerIntercepts(this.ctx.container, [], true).catch(() => {});
          throw err;
        }
        await this.persistRegisteredIntercepts();
      }

      await this.ctx.storage.put(POLICY_STORAGE_KEY, nextIr);

      const event = createConfigStateChangeEvent({
        context: this.deviceContext,
        state: "enabled",
        stateId: 2,
        severityId: 1,
        statusId: 1,
        message: `Policy hot-reloaded to generation ${nextIr.generation}`,
        activeGeneration: nextIr.generation,
        policyHash: nextIr.policyHash,
      });
      this.recordEvent(event);
      return { ok: true, ir: nextIr, violations: [], event };
    });
  }

  async handleControlRequest(request: Request): Promise<Response> {
    const authError = await this.authorizeControlRequest(request);
    if (authError) {
      return authError;
    }

    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const path = url.pathname;

    if (path === "/_openshell/status" && method === "GET") {
      const container = this.ctx.container;
      return Response.json({
        sandboxId: this.sandboxId,
        sandboxName: this.sandboxName,
        running: Boolean(container?.running),
        generation: this.activeIr.generation,
        policyHash: this.activeIr.policyHash,
        inactivityTimeoutMs: this.activeIr.container.inactivityTimeoutMs,
        interceptEntriesUsed: this.getInterceptEntriesUsed(),
        interceptEntriesMax: MAX_CLOUDFLARE_INTERCEPT_ENTRIES,
        logCount: this.logs.length,
        containerInfo: container ? await container.inspect() : null,
      });
    }

    if (path === "/_openshell/policy" && method === "GET") {
      return Response.json({
        generation: this.activeIr.generation,
        policyHash: this.activeIr.policyHash,
        ir: this.activeIr,
      });
    }

    if (path === "/_openshell/policy" && method === "POST") {
      const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
      const rawBody = await readBoundedUtf8Body(request, this.maxPolicyPayloadBytes);
      if (!rawBody.ok) {
        return Response.json(
          {
            ok: false,
            error: "payload_too_large",
            message: `Policy payload exceeds maximum allowed size of ${this.maxPolicyPayloadBytes} bytes`,
          },
          { status: 413 },
        );
      }

      let candidate: unknown;

      if (contentType.includes("yaml") || contentType.startsWith("text/plain")) {
        if (!this.yamlCompiler) {
          return Response.json(
            {
              error: "yaml_compiler_unavailable",
              message:
                "Raw YAML hot-reload requires configuring yamlCompiler (OpenShellWasmCompiler) on OpenShellSandboxController",
            },
            { status: 415 },
          );
        }
        const compiled = this.yamlCompiler.compilePolicyYaml({
          policyYaml: rawBody.text,
          providerYamls: this.providerYamls,
          options: {
            mode: this.activeIr.mode,
            allowVmScopedBinaries: this.allowVmScopedBinaries,
            enableHotReload: this.activeIr.compatibility.interceptBudget.strategy === "wildcard",
            appName: this.activeIr.appName,
            image: this.activeIr.container.image,
            dockerfile: this.activeIr.container.dockerfile,
            instance: this.activeIr.container.instance,
            workdir: this.activeIr.container.workdir,
            compatibilityDate: this.activeIr.compatibilityDate,
            inactivityTimeoutMs: this.activeIr.container.inactivityTimeoutMs,
            useFederatedCredentials: this.activeIr.federatedCredentials.length > 0,
            generation: this.activeIr.generation + 1,
          },
        });
        if (!compiled.ok) {
          return Response.json(
            {
              ok: false,
              error: "yaml_compile_failed",
              message: compiled.error,
              violations: compiled.violations,
            },
            { status: 400 },
          );
        }
        if (!compiled.ir.compatibility.compatible) {
          return Response.json(
            {
              ok: false,
              error: "policy_incompatible",
              compatibility: compiled.ir.compatibility,
            },
            { status: 422 },
          );
        }
        candidate = compiled.ir;
      } else {
        let body: unknown;
        try {
          body = JSON.parse(rawBody.text) as unknown;
        } catch {
          return Response.json(
            { error: "invalid_json", message: "Request body must be valid JSON" },
            { status: 400 },
          );
        }

        candidate =
          body !== null && typeof body === "object" && "ir" in body
            ? (body as { ir: unknown }).ir
            : body;
      }

      try {
        assertValidPolicyIR(candidate);
      } catch (err) {
        return Response.json(
          {
            error: "invalid_policy_ir",
            message: err instanceof Error ? err.message : "Invalid PolicyIR payload",
          },
          { status: 400 },
        );
      }

      if (!candidate.compatibility.compatible) {
        return Response.json(
          {
            ok: false,
            error: "policy_incompatible",
            compatibility: candidate.compatibility,
          },
          { status: 422 },
        );
      }

      const res = await this.hotReloadPolicy(candidate);
      if (!res.ok) {
        const status = res.violations.some((v) => v.code === "policy_incompatible") ? 422 : 409;
        return Response.json(
          {
            ok: false,
            generation: res.ir.generation,
            policyHash: res.ir.policyHash,
            violations: res.violations,
          },
          { status },
        );
      }
      return Response.json({
        ok: true,
        generation: res.ir.generation,
        policyHash: res.ir.policyHash,
      });
    }

    if (path === "/_openshell/logs" && method === "GET") {
      const limitParam = url.searchParams.get("limit");
      const limit =
        limitParam !== null && limitParam.length > 0 && Number.isInteger(Number(limitParam))
          ? Math.max(0, Number(limitParam))
          : undefined;
      const format = url.searchParams.get("format") ?? "json";
      const items = this.getLogs(limit);

      if (format === "jsonl") {
        const lines = items.map((e) => JSON.stringify(e)).join("\n");
        return new Response(lines.length > 0 ? `${lines}\n` : "", {
          status: 200,
          headers: { "content-type": "application/x-ndjson; charset=utf-8" },
        });
      }
      if (format === "shorthand") {
        const lines = items.map((e) => formatOcsfShorthand(e)).join("\n");
        return new Response(lines.length > 0 ? `${lines}\n` : "", {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
        });
      }
      return Response.json({ events: items });
    }

    if (path === "/_openshell/exec" && method === "POST") {
      const bodyRead = await readBoundedUtf8Body(request, MAX_EXEC_CONTROL_BODY_BYTES);
      if (!bodyRead.ok) {
        return Response.json(
          {
            error: "payload_too_large",
            message: `Exec request exceeds ${MAX_EXEC_CONTROL_BODY_BYTES}-byte limit`,
          },
          { status: 413 },
        );
      }
      let body: unknown;
      try {
        body = JSON.parse(bodyRead.text) as unknown;
      } catch {
        return Response.json(
          { error: "invalid_json", message: "Request body must be valid JSON" },
          { status: 400 },
        );
      }
      if (body === null || typeof body !== "object" || Array.isArray(body)) {
        return Response.json(
          {
            error: "invalid_exec_request",
            message: "Expected { cmd: string[], cwd?, env?, user? }",
          },
          { status: 400 },
        );
      }
      const rawObj = body as Record<string, unknown>;
      const cmd = rawObj.cmd;
      const cwd = rawObj.cwd;
      const env = rawObj.env;
      const user = rawObj.user;

      const validCmd =
        Array.isArray(cmd) && cmd.length > 0 && cmd.every((c) => typeof c === "string");
      const validCwd =
        cwd === undefined || (typeof cwd === "string" && cwd.length > 0 && !cwd.includes("\0"));
      const validUser =
        user === undefined ||
        (typeof user === "string" && !user.includes("\0") && !/[\r\n]/.test(user));
      const validEnv =
        env === undefined ||
        (env !== null &&
          typeof env === "object" &&
          !Array.isArray(env) &&
          Object.entries(env as Record<string, unknown>).every(
            ([k, v]) =>
              k.length > 0 &&
              !k.includes("=") &&
              !k.includes("\0") &&
              typeof v === "string" &&
              !v.includes("\0"),
          ));

      if (!validCmd || !validCwd || !validUser || !validEnv) {
        return Response.json(
          {
            error: "invalid_exec_request",
            message:
              "Expected { cmd: string[], cwd?: string, env?: Record<string, string>, user?: string }",
          },
          { status: 400 },
        );
      }
      let proc: ExecProcessLike;
      try {
        proc = await this.exec(cmd as string[], {
          cwd: cwd as string | undefined,
          env: env as Record<string, string> | undefined,
          user: user as string | undefined,
        });
      } catch (err) {
        if (err instanceof ExecPrivilegeEscalationError) {
          return Response.json({ error: err.code, message: err.message }, { status: 403 });
        }
        throw err;
      }
      const out = await proc.output();
      const decoder = new TextDecoder("utf-8", { fatal: false });
      return Response.json({
        pid: proc.pid,
        exitCode: out.exitCode,
        stdout: decoder.decode(out.stdout),
        stderr: decoder.decode(out.stderr),
      });
    }

    if (path === "/_openshell/snapshot" && method === "POST") {
      const container = this.getContainerOrThrow();
      const bodyRead = await readBoundedUtf8Body(request, MAX_SNAPSHOT_CONTROL_BODY_BYTES);
      if (!bodyRead.ok) {
        return Response.json(
          {
            error: "payload_too_large",
            message: `Snapshot request exceeds ${MAX_SNAPSHOT_CONTROL_BODY_BYTES}-byte limit`,
          },
          { status: 413 },
        );
      }
      let name: string | undefined;
      try {
        if (bodyRead.text.trim().length > 0) {
          const parsed = JSON.parse(bodyRead.text) as { name?: unknown };
          if (typeof parsed.name === "string" && parsed.name.length > 0) {
            name = parsed.name;
          }
        }
      } catch {
        return Response.json(
          { error: "invalid_json", message: "Request body must be valid JSON" },
          { status: 400 },
        );
      }
      const snapshot = await container.snapshotContainer(name ? { name } : undefined);
      const existing =
        (await this.ctx.storage.get<ContainerSnapshotLike[]>(SNAPSHOTS_STORAGE_KEY)) ?? [];
      existing.push(snapshot);
      await this.ctx.storage.put(SNAPSHOTS_STORAGE_KEY, existing);
      return Response.json({ snapshot });
    }

    return Response.json(
      { error: "not_found", message: `Unknown control endpoint: ${method} ${path}` },
      { status: 404 },
    );
  }
}
