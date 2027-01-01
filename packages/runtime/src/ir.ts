// SPDX-License-Identifier: Apache-2.0

/**
 * Canonical `PolicyIR` v1 TypeScript types mirroring
 * `spec/policy-ir.schema.json` and the Rust `openshell-cf-ir` crate.
 *
 * The runtime evaluator ONLY consumes a validated `PolicyIR` — never raw
 * unvalidated YAML — so illegal states and unsupported strict-mode features
 * are unrepresentable at runtime.
 */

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

export type CompiledProtocol = "http-l4" | "rest" | "graphql" | "mcp" | "json-rpc" | "sql";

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

/**
 * Lightweight runtime validation guard ensuring an untrusted JSON object
 * satisfies core PolicyIR v1 structural invariants before enforcement.
 */
export function assertValidPolicyIR(value: unknown): asserts value is PolicyIR {
  if (value === null || typeof value !== "object") {
    throw new TypeError("PolicyIR must be a non-null object");
  }
  const ir = value as Record<string, unknown>;
  if (ir.irVersion !== 1) {
    throw new TypeError(`Unsupported PolicyIR version: ${String(ir.irVersion)}`);
  }
  if (typeof ir.policyHash !== "string" || !/^[0-9a-f]{64}$/.test(ir.policyHash)) {
    throw new TypeError("PolicyIR.policyHash must be a 64-char lowercase SHA-256 hex digest");
  }
  if (typeof ir.generation !== "number" || !Number.isInteger(ir.generation) || ir.generation < 1) {
    throw new TypeError("PolicyIR.generation must be a positive integer");
  }
  if (
    !Array.isArray(ir.endpoints) ||
    !Array.isArray(ir.middlewares) ||
    !Array.isArray(ir.credentials)
  ) {
    throw new TypeError("PolicyIR must include endpoints, middlewares, and credentials arrays");
  }
  const container = ir.container as Record<string, unknown> | undefined;
  if (
    !container ||
    container.enableInternet !== false ||
    container.schedulingPolicy !== "durable_object"
  ) {
    throw new TypeError(
      "PolicyIR.container must enforce schedulingPolicy='durable_object' and enableInternet=false",
    );
  }
}
