// SPDX-License-Identifier: Apache-2.0

/**
 * Canonical `PolicyIR` v1 TypeScript types mirroring
 * `spec/policy-ir.schema.json` and the Rust `openshell-cf-ir` crate.
 *
 * The runtime evaluator ONLY consumes a validated `PolicyIR` — never raw
 * unvalidated YAML — so illegal states and unsupported strict-mode features
 * are unrepresentable at runtime.
 */

import { isAlwaysBlockedIp, isBlockedControlPlanePort } from "./match.js";

export type TranslationMode = "strict" | "best-effort";

export type LandlockCompatibility = "best_effort" | "hard_requirement";

export type CloudflareInstanceType =
  | "lite"
  | "basic"
  | "standard-1"
  | "standard-2"
  | "standard-3"
  | "standard-4";

export interface CloudflareCustomResources {
  vcpu: number;
  memoryMib: number;
  diskMb: number;
}

export type StringOrAny = string | { any: string[] };

export type CompiledProtocol = "http-l4" | "rest" | "graphql" | "mcp" | "json-rpc";

export type EnforcementMode = "audit" | "enforce";

export type AccessPreset = "read-only" | "read-write" | "full";

export type GraphqlOperationType = "query" | "mutation" | "subscription" | "*";

export type McpProtocolVersion = "2025-03-26" | "2025-06-18" | "2025-11-25" | "2026-07-28";

export type CredentialAuthStyle =
  | "basic"
  | "bearer"
  | "header"
  | "query"
  | "path"
  | "path_subtree"
  | "default_authorization";

export type FederatedProviderKind = "aws" | "google-cloud" | "anthropic" | "openai";

export type CompatibilityTier = "native" | "degraded" | "unsupported";

export interface ImmutableStartupIr {
  filesystem: {
    includeWorkdir: boolean;
    readOnly: string[];
    readWrite: string[];
  };
  landlock: {
    compatibility: LandlockCompatibility;
  };
  process: {
    runAsUser: string;
    runAsGroup: string;
  };
}

export interface ContainerPlanIr {
  schedulingPolicy: "durable_object";
  image: string;
  imageKey?: string;
  dockerfile?: string;
  instance: CloudflareInstanceType | CloudflareCustomResources;
  enableInternet: false;
  sshEnabled: false;
  inactivityTimeoutMs: number;
  workdir: string;
  caTrustMode: "direct-wildcard" | "merged-os-bundle";
  trustEnv: Record<string, string>;
  placeholderEnv: Record<string, string>;
}

export interface InterceptPlanIr {
  kind: "http" | "all-http" | "https";
  target?: string;
  entriesUsed: number;
  policyKeys: string[];
}

export interface L7MatcherIr {
  method?: string;
  path?: string;
  command?: string;
  query?: Record<string, StringOrAny>;
  operationType?: GraphqlOperationType;
  operationName?: string;
  fields?: string[];
  tool?: StringOrAny;
  params?: Record<string, unknown>;
}

export interface CredentialSigningIr {
  mode: "sigv4" | "sigv4:body" | "sigv4:no_body";
  service: string;
  region?: string;
}

export interface GraphqlPersistedOpIr {
  operationType: "query" | "mutation" | "subscription";
  operationName?: string;
  fields: string[];
}

export interface GraphqlConfigIr {
  persistedQueries: "deny" | "allow_registered";
  persistedRegistry: Record<string, GraphqlPersistedOpIr>;
  maxBodyBytes: number;
}

export interface McpConfigIr {
  versions: McpProtocolVersion[];
  maxBodyBytes: number;
  strictToolNames: boolean;
  allowAllKnownMcpMethods: boolean;
}

export interface EndpointIr {
  id: string;
  policyKey: string;
  policyName: string;
  host?: string;
  ports: number[];
  pathSelector: string;
  specificityScore: number;
  allowedIps?: string[];
  protocol: CompiledProtocol;
  enforcement: EnforcementMode;
  access?: AccessPreset;
  allowEncodedSlash: boolean;
  forwardRequestId: boolean;
  forwardTraceContext: boolean;
  credentialBindingProvider?: string;
  requestBodyCredentialRewrite: boolean;
  allowUninspectedCredentials: boolean;
  allowPlaintextCredentials: boolean;
  credentialSigning?: CredentialSigningIr;
  graphql?: GraphqlConfigIr;
  mcp?: McpConfigIr;
  jsonRpcMaxBodyBytes?: number;
  rules: L7MatcherIr[];
  denyRules: L7MatcherIr[];
  binaries: string[];
}

export interface MiddlewareIr {
  key: string;
  name: string;
  middleware: string;
  order: number;
  onError: "fail_closed" | "fail_open";
  includeHosts: string[];
  excludeHosts: string[];
  config: Record<string, unknown>;
}

export interface BoundCredentialIr {
  providerId: string;
  credentialName: string;
  envVar: string;
  placeholder: string;
  aliasPlaceholder?: string;
  authStyle: CredentialAuthStyle;
  headerName?: string;
  queryParam?: string;
  pathTemplate?: string;
  endpointless: boolean;
  boundEndpointIds: string[];
  cloudflareSecretName: string;
  federatedBinding?: string;
  federatedProvider?: FederatedProviderKind;
}

export interface FederatedCredentialIr {
  binding: string;
  provider: FederatedProviderKind;
  sourceProviderId: string;
  note: string;
}

export interface CompatibilityFindingIr {
  id: string;
  tier: CompatibilityTier;
  feature: string;
  policyPath: string;
  summary: string;
  cloudflareMechanism: string;
  remediation?: string;
}

export interface CompatibilityReportIr {
  compatible: boolean;
  summary: {
    native: number;
    degraded: number;
    unsupported: number;
  };
  interceptBudget: {
    strategy: "exact" | "wildcard";
    usedEntries: number;
    maxEntries: 128;
  };
  findings: CompatibilityFindingIr[];
}

export interface PolicyIR {
  irVersion: 1;
  policyHash: string;
  generation: number;
  appName: string;
  compatibilityDate: string;
  mode: TranslationMode;
  immutableStartup: ImmutableStartupIr;
  container: ContainerPlanIr;
  intercepts: InterceptPlanIr[];
  endpoints: EndpointIr[];
  middlewares: MiddlewareIr[];
  credentials: BoundCredentialIr[];
  secretsRequired: string[];
  federatedCredentials: FederatedCredentialIr[];
  compatibility: CompatibilityReportIr;
}

const VALID_PROTOCOLS = new Set<CompiledProtocol>([
  "http-l4",
  "rest",
  "graphql",
  "mcp",
  "json-rpc",
]);
const VALID_ENFORCEMENTS = new Set<EnforcementMode>(["audit", "enforce"]);
const VALID_ACCESS_PRESETS = new Set<AccessPreset>(["read-only", "read-write", "full"]);
const VALID_AUTH_STYLES = new Set<CredentialAuthStyle>([
  "basic",
  "bearer",
  "header",
  "query",
  "path",
  "path_subtree",
  "default_authorization",
]);
const VALID_FEDERATED_PROVIDERS = new Set<FederatedProviderKind>([
  "aws",
  "google-cloud",
  "anthropic",
  "openai",
]);
const VALID_INTERCEPT_KINDS = new Set(["http", "all-http", "https"]);
const VALID_INSTANCE_TIERS = new Set<CloudflareInstanceType>([
  "lite",
  "basic",
  "standard-1",
  "standard-2",
  "standard-3",
  "standard-4",
]);
const MAX_INACTIVITY_TIMEOUT_MS = 21_600_000;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isStringRecord(value: unknown): value is Record<string, string> {
  if (!isPlainRecord(value)) {
    return false;
  }
  return Object.values(value).every((v) => typeof v === "string");
}

function assertValidInstance(instance: unknown): void {
  if (typeof instance === "string") {
    if (!VALID_INSTANCE_TIERS.has(instance as CloudflareInstanceType)) {
      throw new TypeError(`Invalid PolicyIR.container.instance tier: ${instance}`);
    }
    return;
  }
  if (!isPlainRecord(instance)) {
    throw new TypeError("PolicyIR.container.instance must be a valid tier or custom resource spec");
  }
  if (
    typeof instance.vcpu !== "number" ||
    !Number.isFinite(instance.vcpu) ||
    instance.vcpu <= 0 ||
    typeof instance.memoryMib !== "number" ||
    !Number.isInteger(instance.memoryMib) ||
    instance.memoryMib <= 0 ||
    typeof instance.diskMb !== "number" ||
    !Number.isInteger(instance.diskMb) ||
    instance.diskMb <= 0
  ) {
    throw new TypeError("PolicyIR.container.instance custom resources must be positive numbers");
  }
}

function assertValidEndpoint(raw: unknown, idx: number): void {
  if (!isPlainRecord(raw)) {
    throw new TypeError(`PolicyIR.endpoints[${idx}] must be an object`);
  }
  if (
    typeof raw.id !== "string" ||
    raw.id.length === 0 ||
    typeof raw.policyKey !== "string" ||
    raw.policyKey.length === 0 ||
    typeof raw.policyName !== "string" ||
    raw.policyName.length === 0 ||
    typeof raw.pathSelector !== "string" ||
    raw.pathSelector.length === 0
  ) {
    throw new TypeError(`PolicyIR.endpoints[${idx}] missing required identity/pathSelector fields`);
  }
  if (raw.host !== undefined) {
    if (typeof raw.host !== "string" || raw.host.trim().length === 0) {
      throw new TypeError(`PolicyIR.endpoints[${idx}].host must be a non-empty string`);
    }
    if (isAlwaysBlockedIp(raw.host)) {
      throw new TypeError(`PolicyIR.endpoints[${idx}].host targets always-blocked SSRF address`);
    }
  }
  if (
    !Array.isArray(raw.ports) ||
    raw.ports.length === 0 ||
    !raw.ports.every(
      (p) =>
        typeof p === "number" &&
        Number.isInteger(p) &&
        p >= 1 &&
        p <= 65_535 &&
        !isBlockedControlPlanePort(p),
    )
  ) {
    throw new TypeError(
      `PolicyIR.endpoints[${idx}].ports must contain valid non-control-plane TCP ports (1..=65535)`,
    );
  }
  if (typeof raw.specificityScore !== "number" || !Number.isInteger(raw.specificityScore)) {
    throw new TypeError(`PolicyIR.endpoints[${idx}].specificityScore must be an integer`);
  }
  if (typeof raw.protocol !== "string" || !VALID_PROTOCOLS.has(raw.protocol as CompiledProtocol)) {
    throw new TypeError(`PolicyIR.endpoints[${idx}].protocol is invalid: ${String(raw.protocol)}`);
  }
  if (
    typeof raw.enforcement !== "string" ||
    !VALID_ENFORCEMENTS.has(raw.enforcement as EnforcementMode)
  ) {
    throw new TypeError(`PolicyIR.endpoints[${idx}].enforcement must be 'audit' or 'enforce'`);
  }
  if (
    raw.access !== undefined &&
    (typeof raw.access !== "string" || !VALID_ACCESS_PRESETS.has(raw.access as AccessPreset))
  ) {
    throw new TypeError(`PolicyIR.endpoints[${idx}].access is invalid`);
  }
  if (raw.allowedIps !== undefined && !isStringArray(raw.allowedIps)) {
    throw new TypeError(`PolicyIR.endpoints[${idx}].allowedIps must be an array of strings`);
  }
  for (const flag of [
    "allowEncodedSlash",
    "forwardRequestId",
    "forwardTraceContext",
    "requestBodyCredentialRewrite",
    "allowUninspectedCredentials",
    "allowPlaintextCredentials",
  ] as const) {
    if (typeof raw[flag] !== "boolean") {
      throw new TypeError(`PolicyIR.endpoints[${idx}].${flag} must be a boolean`);
    }
  }
  if (
    !Array.isArray(raw.rules) ||
    !raw.rules.every((r) => isPlainRecord(r)) ||
    !Array.isArray(raw.denyRules) ||
    !raw.denyRules.every((r) => isPlainRecord(r)) ||
    !isStringArray(raw.binaries)
  ) {
    throw new TypeError(
      `PolicyIR.endpoints[${idx}] rules, denyRules, and binaries must have valid array shapes`,
    );
  }
}

/**
 * Runtime validation guard ensuring an untrusted JSON object satisfies
 * PolicyIR v1 structural and security invariants before enforcement.
 */
export function assertValidPolicyIR(value: unknown): asserts value is PolicyIR {
  if (!isPlainRecord(value)) {
    throw new TypeError("PolicyIR must be a non-null object");
  }
  const ir = value;
  if (ir.irVersion !== 1) {
    throw new TypeError(`Unsupported PolicyIR version: ${String(ir.irVersion)}`);
  }
  if (typeof ir.policyHash !== "string" || !/^[0-9a-f]{64}$/.test(ir.policyHash)) {
    throw new TypeError("PolicyIR.policyHash must be a 64-char lowercase SHA-256 hex digest");
  }
  if (typeof ir.generation !== "number" || !Number.isInteger(ir.generation) || ir.generation < 1) {
    throw new TypeError("PolicyIR.generation must be a positive integer");
  }
  if (typeof ir.appName !== "string" || ir.appName.length === 0) {
    throw new TypeError("PolicyIR.appName must be a non-empty string");
  }
  if (typeof ir.compatibilityDate !== "string" || ir.compatibilityDate.length === 0) {
    throw new TypeError("PolicyIR.compatibilityDate must be a non-empty string");
  }
  if (ir.mode !== "strict" && ir.mode !== "best-effort") {
    throw new TypeError(`PolicyIR.mode must be 'strict' or 'best-effort'`);
  }

  // immutableStartup
  if (!isPlainRecord(ir.immutableStartup)) {
    throw new TypeError("PolicyIR.immutableStartup must be an object");
  }
  const { filesystem, landlock, process: proc } = ir.immutableStartup;
  if (
    !isPlainRecord(filesystem) ||
    typeof filesystem.includeWorkdir !== "boolean" ||
    !isStringArray(filesystem.readOnly) ||
    !isStringArray(filesystem.readWrite)
  ) {
    throw new TypeError("PolicyIR.immutableStartup.filesystem is malformed");
  }
  if (
    !isPlainRecord(landlock) ||
    (landlock.compatibility !== "best_effort" && landlock.compatibility !== "hard_requirement")
  ) {
    throw new TypeError("PolicyIR.immutableStartup.landlock is malformed");
  }
  if (
    !isPlainRecord(proc) ||
    typeof proc.runAsUser !== "string" ||
    typeof proc.runAsGroup !== "string"
  ) {
    throw new TypeError("PolicyIR.immutableStartup.process is malformed");
  }

  // container
  if (!isPlainRecord(ir.container)) {
    throw new TypeError("PolicyIR.container must be an object");
  }
  const container = ir.container;
  if (
    container.enableInternet !== false ||
    container.sshEnabled !== false ||
    container.schedulingPolicy !== "durable_object"
  ) {
    throw new TypeError(
      "PolicyIR.container must enforce schedulingPolicy='durable_object', enableInternet=false, and sshEnabled=false",
    );
  }
  if (
    typeof container.image !== "string" ||
    container.image.length === 0 ||
    (container.imageKey !== undefined &&
      (typeof container.imageKey !== "string" || container.imageKey.length === 0)) ||
    typeof container.workdir !== "string" ||
    !container.workdir.startsWith("/")
  ) {
    throw new TypeError("PolicyIR.container must include non-empty image and absolute workdir");
  }
  if (
    typeof container.inactivityTimeoutMs !== "number" ||
    !Number.isInteger(container.inactivityTimeoutMs) ||
    container.inactivityTimeoutMs < 1 ||
    container.inactivityTimeoutMs > MAX_INACTIVITY_TIMEOUT_MS
  ) {
    throw new TypeError(
      `PolicyIR.container.inactivityTimeoutMs must be an integer in 1..=${MAX_INACTIVITY_TIMEOUT_MS}`,
    );
  }
  if (container.caTrustMode !== "direct-wildcard" && container.caTrustMode !== "merged-os-bundle") {
    throw new TypeError("PolicyIR.container.caTrustMode is invalid");
  }
  assertValidInstance(container.instance);
  if (!isStringRecord(container.trustEnv) || !isStringRecord(container.placeholderEnv)) {
    throw new TypeError("PolicyIR.container.trustEnv and placeholderEnv must be string records");
  }

  // intercepts
  if (!Array.isArray(ir.intercepts)) {
    throw new TypeError("PolicyIR.intercepts must be an array");
  }
  for (let i = 0; i < ir.intercepts.length; i++) {
    const entry = ir.intercepts[i];
    if (
      !isPlainRecord(entry) ||
      typeof entry.kind !== "string" ||
      !VALID_INTERCEPT_KINDS.has(entry.kind) ||
      typeof entry.entriesUsed !== "number" ||
      !Number.isInteger(entry.entriesUsed) ||
      entry.entriesUsed < 1 ||
      !isStringArray(entry.policyKeys) ||
      (entry.target !== undefined && typeof entry.target !== "string")
    ) {
      throw new TypeError(`PolicyIR.intercepts[${i}] is malformed`);
    }
  }

  // endpoints, middlewares, credentials, secretsRequired, federatedCredentials
  if (
    !Array.isArray(ir.endpoints) ||
    !Array.isArray(ir.middlewares) ||
    !Array.isArray(ir.credentials)
  ) {
    throw new TypeError("PolicyIR must include endpoints, middlewares, and credentials arrays");
  }
  for (let i = 0; i < ir.endpoints.length; i++) {
    assertValidEndpoint(ir.endpoints[i], i);
  }
  for (let i = 0; i < ir.middlewares.length; i++) {
    const mw = ir.middlewares[i];
    if (
      !isPlainRecord(mw) ||
      typeof mw.key !== "string" ||
      typeof mw.name !== "string" ||
      typeof mw.middleware !== "string" ||
      typeof mw.order !== "number" ||
      !Number.isInteger(mw.order) ||
      (mw.onError !== "fail_closed" && mw.onError !== "fail_open") ||
      !isStringArray(mw.includeHosts) ||
      !isStringArray(mw.excludeHosts) ||
      !isPlainRecord(mw.config)
    ) {
      throw new TypeError(`PolicyIR.middlewares[${i}] is malformed`);
    }
  }
  for (let i = 0; i < ir.credentials.length; i++) {
    const cred = ir.credentials[i];
    if (
      !isPlainRecord(cred) ||
      typeof cred.providerId !== "string" ||
      typeof cred.credentialName !== "string" ||
      typeof cred.envVar !== "string" ||
      typeof cred.placeholder !== "string" ||
      typeof cred.cloudflareSecretName !== "string" ||
      typeof cred.authStyle !== "string" ||
      !VALID_AUTH_STYLES.has(cred.authStyle as CredentialAuthStyle) ||
      typeof cred.endpointless !== "boolean" ||
      !isStringArray(cred.boundEndpointIds)
    ) {
      throw new TypeError(`PolicyIR.credentials[${i}] is malformed`);
    }
  }
  if (!isStringArray(ir.secretsRequired)) {
    throw new TypeError("PolicyIR.secretsRequired must be an array of strings");
  }
  if (!Array.isArray(ir.federatedCredentials)) {
    throw new TypeError("PolicyIR.federatedCredentials must be an array");
  }
  for (let i = 0; i < ir.federatedCredentials.length; i++) {
    const fed = ir.federatedCredentials[i];
    if (
      !isPlainRecord(fed) ||
      typeof fed.binding !== "string" ||
      fed.binding.length === 0 ||
      typeof fed.provider !== "string" ||
      !VALID_FEDERATED_PROVIDERS.has(fed.provider as FederatedProviderKind) ||
      typeof fed.sourceProviderId !== "string"
    ) {
      throw new TypeError(`PolicyIR.federatedCredentials[${i}] is malformed`);
    }
  }

  // compatibility
  if (!isPlainRecord(ir.compatibility) || typeof ir.compatibility.compatible !== "boolean") {
    throw new TypeError("PolicyIR.compatibility must be an object with boolean 'compatible'");
  }
  if (
    !isPlainRecord(ir.compatibility.interceptBudget) ||
    (ir.compatibility.interceptBudget.strategy !== "exact" &&
      ir.compatibility.interceptBudget.strategy !== "wildcard") ||
    ir.compatibility.interceptBudget.maxEntries !== 128 ||
    !Array.isArray(ir.compatibility.findings)
  ) {
    throw new TypeError("PolicyIR.compatibility.interceptBudget or findings is malformed");
  }
}
