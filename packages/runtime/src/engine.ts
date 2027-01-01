// SPDX-License-Identifier: Apache-2.0

/**
 * Pure Web-Standard, zero-dependency, IR-driven OpenShell outbound enforcement
 * engine (`OpenShellRuntimeEngine`).
 *
 * Evaluates `(PolicyIR, Request) -> OutboundDecisionResult` with zero
 * Cloudflare runtime coupling:
 *   URL & scheme check -> SNI/Host authority check -> SSRF IP & control-plane
 *   port gates -> pre-policy path normalization -> specificity-ranked endpoint
 *   selection -> HTTP Upgrade guard -> L7 inspection (audit vs enforce) ->
 *   request middlewares -> credential broker / BodyPlaceholderGuard / SigV4 /
 *   federated OIDC -> X-OpenShell-Request-ID & traceparent -> redirect:manual
 *   upstream fetch -> response middlewares -> OCSF v1.8.0 audit emission.
 */

import {
  isCredentialAuthorizedForEndpoint,
  MAX_REWRITE_BODY_BYTES,
  MAX_SIGV4_BODY_BYTES,
  resolveRequestCredentials,
  signAwsSigV4,
  type SecretResolver,
} from "./credentials.js";
import {
  assertValidPolicyIR,
  type BoundCredentialIr,
  type EndpointIr,
  type PolicyIR,
} from "./ir.js";
import {
  evaluateGraphql,
  evaluateJsonRpc,
  evaluateMcp,
  evaluateRest,
  type L7Decision,
} from "./l7/index.js";
import {
  isAlwaysBlockedIp,
  isBlockedControlPlanePort,
  isIpInCidr,
  isIpLiteral,
  matchEndpointSelectorPath,
  matchHostPattern,
  normalizeDotSegmentsOnly,
  normalizeHostname,
  normalizeRequestPath,
} from "./match.js";
import { getMatchingMiddlewares, runMiddlewares } from "./middleware.js";
import {
  createCredentialEndpointMismatchFinding,
  createCredentialPlacementMismatchFinding,
  createHttpActivityEvent,
  createRequestAuthorityMismatchFinding,
  createTrafficUninspectableFinding,
  type OcsfDeviceContext,
  type OcsfEvent,
} from "./ocsf.js";

const NON_WS_HTTP_L7_PROTOCOLS = new Set<string>(["rest", "graphql", "mcp", "json-rpc"]);
const DEFAULT_L7_MAX_BODY_BYTES = 65_536;

export const DEFAULT_MAX_INSPECT_REQUEST_BYTES = 2 * 1024 * 1024;
export const DEFAULT_MAX_INSPECT_RESPONSE_BYTES = 1 * 1024 * 1024;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

export type FederatedFetcher = (req: Request) => Promise<Response>;

export interface OpenShellRuntimeEngineOptions {
  ir: PolicyIR;
  sandboxId: string;
  sandboxName: string;
  hostname?: string;
  resolveSecret: SecretResolver;
  federatedFetchers?: Record<string, FederatedFetcher>;
  upstreamFetch?: typeof fetch;
  onEvent?: (event: OcsfEvent) => void;
  allowVmScopedBinaries?: boolean;
  expectedSniHost?: string;
  /** Maximum request body bytes buffered for L7/middleware/credential inspection (default: 2 MiB). */
  maxInspectRequestBytes?: number;
  /** Maximum response body bytes buffered for response-phase middleware inspection (default: 1 MiB). */
  maxInspectResponseBytes?: number;
}

export interface OutboundDecisionResult {
  response: Response;
  allowed: boolean;
  policyName: string;
  matchedPolicies: string[];
  events: OcsfEvent[];
  correlationId: string;
  auditViolation?: string;
}

interface MatchedEndpointCandidate {
  endpoint: EndpointIr;
  normalizedPath?: string;
  encodedPath?: string;
  pathError?: string;
}

function generateHexBytes(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

const NULL_BODY_STATUSES = new Set<number>([101, 204, 205, 304]);

interface ParsedHostAuthority {
  hostname: string;
  port?: number;
  invalid?: boolean;
}

function parseStrictPort(rawPort: string): number | null {
  if (rawPort.length === 0 || !/^\d{1,5}$/.test(rawPort)) {
    return null;
  }
  const num = Number(rawPort);
  return Number.isInteger(num) && num >= 1 && num <= 65_535 ? num : null;
}

function parseHostHeaderAuthority(hostHeader: string): ParsedHostAuthority {
  const trimmed = hostHeader.trim();
  if (trimmed.length === 0 || /[\s/@\\]/.test(trimmed)) {
    return { hostname: "", invalid: true };
  }
  if (trimmed.startsWith("[")) {
    const close = trimmed.indexOf("]");
    if (close === -1) {
      return { hostname: "", invalid: true };
    }
    const hostPart = normalizeHostname(trimmed.slice(0, close + 1));
    const rest = trimmed.slice(close + 1);
    if (rest.length === 0) {
      return { hostname: hostPart };
    }
    if (!rest.startsWith(":")) {
      return { hostname: "", invalid: true };
    }
    const parsedPort = parseStrictPort(rest.slice(1));
    if (parsedPort === null) {
      return { hostname: "", invalid: true };
    }
    return { hostname: hostPart, port: parsedPort };
  }

  const colonIdx = trimmed.indexOf(":");
  if (colonIdx !== -1) {
    if (trimmed.indexOf(":", colonIdx + 1) !== -1) {
      return { hostname: "", invalid: true };
    }
    const hostPart = normalizeHostname(trimmed.slice(0, colonIdx));
    const parsedPort = parseStrictPort(trimmed.slice(colonIdx + 1));
    if (hostPart.length === 0 || parsedPort === null) {
      return { hostname: "", invalid: true };
    }
    return { hostname: hostPart, port: parsedPort };
  }
  return { hostname: normalizeHostname(trimmed) };
}

function isSseResponse(contentType: string | null): boolean {
  if (!contentType) {
    return false;
  }
  return contentType.split(";")[0]!.trim().toLowerCase() === "text/event-stream";
}

function isInspectableTextResponse(contentType: string | null): boolean {
  if (!contentType) {
    return false;
  }
  const lower = contentType.split(";")[0]!.trim().toLowerCase();
  // Never buffer long-lived Server-Sent Events (SSE) streams such as LLM token streams.
  if (lower === "text/event-stream") {
    return false;
  }
  return (
    lower.startsWith("text/") ||
    lower === "application/json" ||
    lower.endsWith("+json") ||
    lower === "application/xml" ||
    lower.endsWith("+xml") ||
    lower === "application/x-www-form-urlencoded" ||
    lower === "application/javascript"
  );
}

function parseDeclaredContentLength(headers: Headers): number | null {
  const raw = headers.get("content-length");
  if (raw === null) {
    return null;
  }
  const parsed = Number(raw.trim());
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

export async function readBoundedBodyBytes(
  source: Request | Response,
  maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; byteLength: number }> {
  const declared = parseDeclaredContentLength(source.headers);
  if (declared !== null && declared > maxBytes) {
    if (source.body) {
      await source.body.cancel().catch(() => {});
    }
    return { ok: false, byteLength: declared };
  }

  if (!source.body) {
    const buf = new Uint8Array(await source.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      return { ok: false, byteLength: buf.byteLength };
    }
    return { ok: true, bytes: buf };
  }

  const reader = source.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let withinLimit = true;

  try {
    for (;;) {
      // oxlint-disable-next-line no-await-in-loop -- sequential stream chunk read avoids recursive stack growth
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > maxBytes) {
          // oxlint-disable-next-line no-await-in-loop -- single cancellation before immediate exit
          await reader.cancel().catch(() => {});
          withinLimit = false;
          break;
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  if (!withinLimit) {
    return { ok: false, byteLength: total };
  }

  if (total === 0) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  if (chunks.length === 1) {
    return { ok: true, bytes: chunks[0]! };
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: combined };
}

function jsonErrorResponse(status: number, error: string, message: string): Response {
  return new Response(JSON.stringify({ error, message }), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export class OpenShellRuntimeEngine {
  private ir: PolicyIR;
  private readonly deviceContext: OcsfDeviceContext;
  private readonly resolveSecret: SecretResolver;
  private readonly federatedFetchers: Record<string, FederatedFetcher>;
  private readonly upstreamFetch: typeof fetch;
  private readonly onEvent?: (event: OcsfEvent) => void;
  private readonly allowVmScopedBinaries: boolean;
  private readonly expectedSniHost?: string;
  private readonly maxInspectRequestBytes: number;
  private readonly maxInspectResponseBytes: number;

  constructor(options: OpenShellRuntimeEngineOptions) {
    assertValidPolicyIR(options.ir);
    this.ir = options.ir;
    this.deviceContext = {
      sandboxId: options.sandboxId,
      sandboxName: options.sandboxName,
      hostname: options.hostname,
    };
    this.resolveSecret = options.resolveSecret;
    this.federatedFetchers = options.federatedFetchers ?? {};
    this.upstreamFetch = options.upstreamFetch ?? globalThis.fetch.bind(globalThis);
    this.onEvent = options.onEvent;
    this.allowVmScopedBinaries = options.allowVmScopedBinaries ?? true;
    this.expectedSniHost = options.expectedSniHost;
    this.maxInspectRequestBytes =
      options.maxInspectRequestBytes ?? DEFAULT_MAX_INSPECT_REQUEST_BYTES;
    this.maxInspectResponseBytes =
      options.maxInspectResponseBytes ?? DEFAULT_MAX_INSPECT_RESPONSE_BYTES;
  }

  getPolicyIR(): PolicyIR {
    return this.ir;
  }

  updatePolicyIR(ir: PolicyIR): void {
    assertValidPolicyIR(ir);
    this.ir = ir;
  }

  async handleRequest(
    request: Request,
    options?: { expectedSniHost?: string },
  ): Promise<OutboundDecisionResult> {
    const correlationId = crypto.randomUUID();
    const events: OcsfEvent[] = [];
    let sequence = 0;

    const emit = (event: OcsfEvent): void => {
      events.push(event);
      this.onEvent?.(event);
    };

    const nextSeq = (): number => {
      sequence += 1;
      return sequence;
    };

    const ir = this.ir;
    const method = request.method.toUpperCase();

    // 1. Parse and validate URL scheme
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 3,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: "Outbound HTTP request rejected: malformed URL",
          statusDetail: "invalid_request_url",
          method,
          hostname: "-",
          path: "/",
          responseCode: 400,
          firewallRuleName: "-",
          firewallRuleType: "mechanistic",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies: [],
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(400, "invalid_request_url", "Request URL is malformed"),
        allowed: false,
        policyName: "-",
        matchedPolicies: [],
        events,
        correlationId,
      };
    }

    if (url.protocol !== "http:" && url.protocol !== "https:") {
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 3,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request denied: unsupported scheme ${url.protocol}`,
          statusDetail: "unsupported_scheme",
          method,
          scheme: url.protocol.endsWith(":") ? url.protocol.slice(0, -1) : url.protocol,
          hostname: normalizeHostname(url.hostname) || "-",
          path: url.pathname || "/",
          responseCode: 403,
          firewallRuleName: "-",
          firewallRuleType: "mechanistic",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies: [],
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(
          403,
          "unsupported_scheme",
          `Unsupported URL scheme '${url.protocol}'`,
        ),
        allowed: false,
        policyName: "-",
        matchedPolicies: [],
        events,
        correlationId,
      };
    }

    const scheme = url.protocol === "https:" ? "https" : "http";
    const hostname = normalizeHostname(url.hostname);
    const port = url.port ? Number(url.port) : scheme === "https" ? 443 : 80;

    // 2. SNI vs Host authority mismatch checks
    const expectedSni = options?.expectedSniHost ?? this.expectedSniHost;
    const hostHeader = request.headers.get("host");
    const hostAuthority = hostHeader !== null ? parseHostHeaderAuthority(hostHeader) : undefined;

    if (
      expectedSni !== undefined &&
      expectedSni !== "*" &&
      normalizeHostname(expectedSni) !== hostname
    ) {
      const expectedNorm = normalizeHostname(expectedSni);
      emit(
        createRequestAuthorityMismatchFinding({
          context: this.deviceContext,
          expectedHost: expectedNorm,
          actualHost: hostname,
          correlationUid: correlationId,
        }),
      );
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 4,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request denied: Host '${hostname}' does not match TLS SNI '${expectedNorm}'`,
          statusDetail: "request_authority_mismatch",
          method,
          scheme,
          hostname,
          port,
          path: url.pathname,
          responseCode: 403,
          firewallRuleName: "-",
          firewallRuleType: "mechanistic",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies: [],
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(
          403,
          "request_authority_mismatch",
          "HTTP request authority does not match the authorized tunnel endpoint",
        ),
        allowed: false,
        policyName: "-",
        matchedPolicies: [],
        events,
        correlationId,
      };
    }

    const hostHeaderMismatch =
      hostAuthority !== undefined &&
      (hostAuthority.invalid === true ||
        hostAuthority.hostname !== hostname ||
        (hostAuthority.port !== undefined && hostAuthority.port !== port));

    if (hostHeaderMismatch) {
      const actualAuthority = hostHeader?.trim() || "(empty)";
      emit(
        createRequestAuthorityMismatchFinding({
          context: this.deviceContext,
          expectedHost: `${hostname}:${port}`,
          actualHost: actualAuthority,
          correlationUid: correlationId,
        }),
      );
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 4,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request denied: Host header '${actualAuthority}' mismatches URL authority '${hostname}:${port}'`,
          statusDetail: "request_authority_mismatch",
          method,
          scheme,
          hostname,
          port,
          path: url.pathname,
          responseCode: 403,
          firewallRuleName: "-",
          firewallRuleType: "mechanistic",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies: [],
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(
          403,
          "request_authority_mismatch",
          "HTTP request authority does not match the authorized tunnel endpoint",
        ),
        allowed: false,
        policyName: "-",
        matchedPolicies: [],
        events,
        correlationId,
      };
    }

    // 3. Always-blocked SSRF IP literals & blocked control-plane ports
    if (isIpLiteral(hostname) && isAlwaysBlockedIp(hostname)) {
      const statusDetail = "resolves to always-blocked address";
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 4,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request to ${hostname}:${port} denied: always-blocked SSRF destination`,
          statusDetail,
          method,
          scheme,
          hostname,
          port,
          path: url.pathname,
          responseCode: 403,
          firewallRuleName: "-",
          firewallRuleType: "mechanistic",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies: [],
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(403, "always_blocked_ip", statusDetail),
        allowed: false,
        policyName: "-",
        matchedPolicies: [],
        events,
        correlationId,
      };
    }

    if (isBlockedControlPlanePort(port)) {
      const statusDetail = `port ${port} is a blocked control-plane port, connection rejected`;
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 4,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request to ${hostname}:${port} denied: blocked control-plane port`,
          statusDetail,
          method,
          scheme,
          hostname,
          port,
          path: url.pathname,
          responseCode: 403,
          firewallRuleName: "-",
          firewallRuleType: "mechanistic",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies: [],
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(403, "blocked_control_plane_port", statusDetail),
        allowed: false,
        policyName: "-",
        matchedPolicies: [],
        events,
        correlationId,
      };
    }

    // 4. Pre-policy path normalization + specificity-ranked endpoint matching
    const candidates = this.findMatchingEndpoints(hostname, port, url.pathname);
    if (candidates.length === 0) {
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 3,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request to ${hostname}:${port} denied: no matching policy`,
          statusDetail: "no matching policy",
          method,
          scheme,
          hostname,
          port,
          path: url.pathname,
          responseCode: 403,
          firewallRuleName: "-",
          firewallRuleType: "opa",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies: [],
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(
          403,
          "policy_denied",
          "Outbound request denied: no matching policy",
        ),
        allowed: false,
        policyName: "-",
        matchedPolicies: [],
        events,
        correlationId,
      };
    }

    const bestScore = candidates[0]!.endpoint.specificityScore;
    const bestCandidates = candidates.filter((c) => c.endpoint.specificityScore === bestScore);
    const chosen = bestCandidates[0]!;
    const ep = chosen.endpoint;
    const bestEndpoints = bestCandidates.map((c) => c.endpoint);
    const matchedPolicies = [
      ...new Set(bestCandidates.map((c) => c.endpoint.policyName)),
    ].toSorted();
    const policyName = matchedPolicies.length === 1 ? matchedPolicies[0]! : "-";

    // Optional strict binary-scope guard when VM-scoped enforcement is opted out.
    // Empty `binaries: []` matches NO binary in OpenShell (already excluded in findMatchingEndpoints).
    if (!this.allowVmScopedBinaries) {
      const hasVmWidePolicy = bestCandidates.some((c) =>
        c.endpoint.binaries.some((b) => b === "/**" || b === "**"),
      );
      if (!hasVmWidePolicy) {
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: 3,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: `Outbound request to ${hostname}:${port} denied: per-binary identity enforcement unavailable in VM scope`,
            statusDetail: "binary_identity_unavailable",
            method,
            scheme,
            hostname,
            port,
            path: url.pathname,
            responseCode: 403,
            firewallRuleName: policyName,
            firewallRuleType: "mechanistic",
            generation: ir.generation,
            policyHash: ir.policyHash,
            matchedPolicies,
            correlationUid: correlationId,
            requestSequence: nextSeq(),
          }),
        );
        return {
          response: jsonErrorResponse(
            403,
            "binary_identity_unavailable",
            "Per-binary identity verification is unavailable; set allowVmScopedBinaries to permit VM-scoped enforcement",
          ),
          allowed: false,
          policyName,
          matchedPolicies,
          events,
          correlationId,
        };
      }
    }

    // Fail closed if any matched endpoint restricts allowedIps:
    // - For IP literals, enforce CIDR containment.
    // - For DNS hostnames, Workers fetch() does not expose resolved destination IPs,
    //   so allowedIps cannot be verified at runtime and must fail closed.
    const endpointsWithAllowedIps = bestEndpoints.filter(
      (candidateEp) => candidateEp.allowedIps && candidateEp.allowedIps.length > 0,
    );
    if (endpointsWithAllowedIps.length > 0) {
      const ipDisallowed = isIpLiteral(hostname)
        ? endpointsWithAllowedIps.some(
            (candidateEp) => !candidateEp.allowedIps!.some((cidr) => isIpInCidr(hostname, cidr)),
          )
        : true;
      if (ipDisallowed) {
        const statusDetail = isIpLiteral(hostname)
          ? `resolves to ${hostname} which is not in allowedIps, connection rejected`
          : "allowedIps cannot be verified for DNS hostnames in Cloudflare Workers fetch()";
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: 3,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: `Outbound request to ${hostname}:${port} denied: ${statusDetail}`,
            statusDetail,
            method,
            scheme,
            hostname,
            port,
            path: url.pathname,
            responseCode: 403,
            firewallRuleName: policyName,
            firewallRuleType: "opa",
            generation: ir.generation,
            policyHash: ir.policyHash,
            matchedPolicies,
            correlationUid: correlationId,
            requestSequence: nextSeq(),
          }),
        );
        return {
          response: jsonErrorResponse(403, "allowed_ips_denied", statusDetail),
          allowed: false,
          policyName,
          matchedPolicies,
          events,
          correlationId,
        };
      }
    }

    // Path normalization failure on ANY equally specific matched endpoint fails closed
    // (prevents a stricter `allowEncodedSlash: false` endpoint from being bypassed by a sibling).
    const pathErrorCandidate = bestCandidates.find(
      (c) =>
        c.pathError !== undefined || c.normalizedPath === undefined || c.encodedPath === undefined,
    );
    if (pathErrorCandidate) {
      const statusDetail =
        pathErrorCandidate.pathError ?? "request-target path normalization failed";
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 3,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request to ${hostname}:${port} denied: ${statusDetail}`,
          statusDetail,
          method,
          scheme,
          hostname,
          port,
          path: url.pathname,
          responseCode: 403,
          firewallRuleName: policyName,
          firewallRuleType: "mechanistic",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies,
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(403, "invalid_request_path", statusDetail),
        allowed: false,
        policyName,
        matchedPolicies,
        events,
        correlationId,
      };
    }

    const normalizedPath = chosen.normalizedPath!;
    const encodedPath = chosen.encodedPath!;
    const allowEncodedSlash = bestEndpoints.every((e) => e.allowEncodedSlash);

    // 5. Reject HTTP `Upgrade` on non-WebSocket HTTP L7 endpoints
    const upgradeHeader = request.headers.get("upgrade");
    if (
      upgradeHeader &&
      upgradeHeader.trim().length > 0 &&
      bestEndpoints.some((e) => NON_WS_HTTP_L7_PROTOCOLS.has(e.protocol))
    ) {
      const statusDetail = "http upgrade not allowed on non-websocket l7 endpoint";
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 3,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound HTTP Upgrade '${upgradeHeader}' rejected on ${ep.protocol} endpoint ${hostname}`,
          statusDetail,
          method,
          scheme,
          hostname,
          port,
          path: normalizedPath,
          responseCode: 403,
          firewallRuleName: policyName,
          firewallRuleType: "mechanistic",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies,
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(403, "upgrade_not_allowed", statusDetail),
        allowed: false,
        policyName,
        matchedPolicies,
        events,
        correlationId,
      };
    }

    // 6. Determine exact bounded body inspection requirement (never buffer unbounded streams or sigv4:no_body)
    const matchingMiddlewares = getMatchingMiddlewares(ir.middlewares, hostname);
    const hasMiddlewares = matchingMiddlewares.length > 0;
    const credentialSigning = bestEndpoints.find((e) => e.credentialSigning)?.credentialSigning;
    const anyBodyRewrite = bestEndpoints.some((e) => e.requestBodyCredentialRewrite);
    const allAllowUninspectedCreds = bestEndpoints.every((e) => e.allowUninspectedCredentials);
    const incomingContentSha = credentialSigning
      ? request.headers.get("x-amz-content-sha256")?.trim()
      : undefined;

    const sigv4NeedsBody =
      credentialSigning !== undefined &&
      credentialSigning.mode !== "sigv4:no_body" &&
      !(
        credentialSigning.mode === "sigv4" &&
        (incomingContentSha === "UNSIGNED-PAYLOAD" ||
          incomingContentSha === "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
      );

    const needsL7Body = bestEndpoints.some(
      (e) => e.protocol === "graphql" || e.protocol === "mcp" || e.protocol === "json-rpc",
    );
    const needsBodyPlaceholderGuard =
      ir.credentials.length > 0 &&
      !allAllowUninspectedCreds &&
      credentialSigning?.mode !== "sigv4:no_body";

    const needsBodyInspection =
      needsL7Body ||
      hasMiddlewares ||
      anyBodyRewrite ||
      sigv4NeedsBody ||
      needsBodyPlaceholderGuard;

    let bodyBytes: Uint8Array | null = null;
    let bodyText: string | undefined;

    if (needsBodyInspection && method !== "GET" && method !== "HEAD" && request.body !== null) {
      let l7MaxBytes = 0;
      for (const candidateEp of bestEndpoints) {
        if (candidateEp.protocol === "graphql") {
          l7MaxBytes = Math.max(
            l7MaxBytes,
            candidateEp.graphql && candidateEp.graphql.maxBodyBytes > 0
              ? candidateEp.graphql.maxBodyBytes
              : DEFAULT_L7_MAX_BODY_BYTES,
          );
        } else if (candidateEp.protocol === "mcp") {
          l7MaxBytes = Math.max(
            l7MaxBytes,
            candidateEp.mcp && candidateEp.mcp.maxBodyBytes > 0
              ? candidateEp.mcp.maxBodyBytes
              : DEFAULT_L7_MAX_BODY_BYTES,
          );
        } else if (candidateEp.protocol === "json-rpc") {
          l7MaxBytes = Math.max(
            l7MaxBytes,
            candidateEp.jsonRpcMaxBodyBytes && candidateEp.jsonRpcMaxBodyBytes > 0
              ? candidateEp.jsonRpcMaxBodyBytes
              : DEFAULT_L7_MAX_BODY_BYTES,
          );
        }
      }

      const allMatchedL7Body = bestEndpoints.every(
        (e) => e.protocol === "graphql" || e.protocol === "mcp" || e.protocol === "json-rpc",
      );
      const anyEnforcedL7Body = bestEndpoints.some(
        (e) =>
          (e.protocol === "graphql" || e.protocol === "mcp" || e.protocol === "json-rpc") &&
          e.enforcement === "enforce",
      );

      let policyMaxBytes = l7MaxBytes;
      let isStrictL7Cap = false;
      if (allMatchedL7Body && anyEnforcedL7Body && l7MaxBytes > 0) {
        // Every matched endpoint will deterministically reject bodies > l7MaxBytes;
        // never inflate the stream buffer above l7MaxBytes just because other
        // endpoints in the IR declare credentials.
        policyMaxBytes = l7MaxBytes;
        isStrictL7Cap = true;
        if (
          (hasMiddlewares || anyBodyRewrite || needsBodyPlaceholderGuard) &&
          MAX_REWRITE_BODY_BYTES < policyMaxBytes
        ) {
          policyMaxBytes = MAX_REWRITE_BODY_BYTES;
          isStrictL7Cap = false;
        }
      } else {
        if (hasMiddlewares || anyBodyRewrite || needsBodyPlaceholderGuard) {
          policyMaxBytes = Math.max(policyMaxBytes, MAX_REWRITE_BODY_BYTES);
        }
        if (sigv4NeedsBody) {
          policyMaxBytes = Math.max(policyMaxBytes, MAX_SIGV4_BODY_BYTES);
        }
        if (policyMaxBytes <= 0) {
          policyMaxBytes = MAX_REWRITE_BODY_BYTES;
        }
      }

      const cappedByInspectLimit = this.maxInspectRequestBytes < policyMaxBytes;
      const effectiveMaxBytes = cappedByInspectLimit ? this.maxInspectRequestBytes : policyMaxBytes;

      const readRes = await readBoundedBodyBytes(request, effectiveMaxBytes);
      if (!readRes.ok) {
        const statusCode = cappedByInspectLimit ? 413 : 403;
        const errorCode = cappedByInspectLimit
          ? "request_body_too_large"
          : isStrictL7Cap
            ? "l7_policy_denied"
            : sigv4NeedsBody
              ? "sigv4_signing_failed"
              : "traffic_uninspectable";
        const message = cappedByInspectLimit
          ? `Outbound request body (${readRes.byteLength} bytes) exceeds inspection limit (${effectiveMaxBytes} bytes)`
          : `Request body exceeds inspection buffer limit (${effectiveMaxBytes} bytes)`;
        if (errorCode === "traffic_uninspectable") {
          emit(
            createTrafficUninspectableFinding({
              context: this.deviceContext,
              policy: policyName,
              host: hostname,
              surface: "http-request-body",
              reason: message,
              correlationUid: correlationId,
            }),
          );
        }
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: cappedByInspectLimit ? 3 : 4,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: cappedByInspectLimit
              ? message
              : `Outbound request to ${hostname}${normalizedPath} denied: ${message}`,
            statusDetail: errorCode,
            method,
            scheme,
            hostname,
            port,
            path: normalizedPath,
            responseCode: statusCode,
            firewallRuleName: policyName,
            firewallRuleType: cappedByInspectLimit
              ? "mechanistic"
              : errorCode === "l7_policy_denied"
                ? "opa"
                : "credential-binding",
            generation: ir.generation,
            policyHash: ir.policyHash,
            matchedPolicies,
            correlationUid: correlationId,
            requestSequence: nextSeq(),
          }),
        );
        return {
          response: jsonErrorResponse(statusCode, errorCode, message),
          allowed: false,
          policyName,
          matchedPolicies,
          events,
          correlationId,
        };
      }

      if (readRes.bytes.byteLength > 0) {
        bodyBytes = readRes.bytes;
        bodyText = textDecoder.decode(bodyBytes);
      }
    }

    // 7. L7 Protocol Inspection across ALL equally specific matched endpoints
    // (`denyRules` dominate `allow`, and `enforce` dominates `audit`)
    let auditViolation: string | undefined;
    const l7Outcome = this.evaluateMatchedEndpointsL7(
      bestEndpoints,
      method,
      normalizedPath,
      url.searchParams,
      request.headers,
      bodyText ?? "",
    );

    if (l7Outcome && !l7Outcome.allowed) {
      if (l7Outcome.enforceBlock) {
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: 3,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: `Outbound ${ep.protocol} request to ${hostname}${normalizedPath} denied: ${l7Outcome.reason}`,
            statusDetail: l7Outcome.reason,
            method,
            scheme,
            hostname,
            port,
            path: normalizedPath,
            responseCode: 403,
            firewallRuleName: policyName,
            firewallRuleType: "opa",
            generation: ir.generation,
            policyHash: ir.policyHash,
            matchedPolicies,
            correlationUid: correlationId,
            requestSequence: nextSeq(),
          }),
        );
        return {
          response: jsonErrorResponse(403, "l7_policy_denied", l7Outcome.reason),
          allowed: false,
          policyName,
          matchedPolicies,
          events,
          correlationId,
        };
      }
      auditViolation = l7Outcome.reason;
    }

    // 8. Wire-safe URL canonicalization & post-condition round-trip check
    let workingHeaders = new Headers(request.headers);
    let workingUrl = new URL(url.toString());
    workingUrl.pathname = encodedPath;

    const verifyNorm = normalizeRequestPath(workingUrl.pathname, allowEncodedSlash);
    if (!verifyNorm.ok || verifyNorm.path !== normalizedPath) {
      const statusDetail = "canonical request-target failed URL round-trip verification";
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 4,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request to ${hostname} denied: ${statusDetail}`,
          statusDetail,
          method,
          scheme,
          hostname,
          port,
          path: normalizedPath,
          responseCode: 403,
          firewallRuleName: policyName,
          firewallRuleType: "mechanistic",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies,
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(403, "invalid_request_path", statusDetail),
        allowed: false,
        policyName,
        matchedPolicies,
        events,
        correlationId,
      };
    }

    // 9. Request-phase middlewares
    if (hasMiddlewares) {
      const mwRes = runMiddlewares(matchingMiddlewares, hostname, "request", {
        headers: workingHeaders,
        bodyText,
      });
      if (mwRes.blocked) {
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: 3,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: `Outbound request to ${hostname}${normalizedPath} blocked by middleware: ${mwRes.reason ?? "middleware_blocked"}`,
            statusDetail: mwRes.reason ?? "middleware_blocked",
            method,
            scheme,
            hostname,
            port,
            path: normalizedPath,
            responseCode: mwRes.status,
            firewallRuleName: policyName,
            firewallRuleType: "middleware",
            generation: ir.generation,
            policyHash: ir.policyHash,
            matchedPolicies,
            httpEventKind: "middleware_invocation",
            correlationUid: correlationId,
            requestSequence: nextSeq(),
          }),
        );
        return {
          response: jsonErrorResponse(
            mwRes.status,
            "middleware_blocked",
            mwRes.reason ?? "Request blocked by network middleware",
          ),
          allowed: false,
          policyName,
          matchedPolicies,
          events,
          correlationId,
        };
      }
      workingHeaders = mwRes.headers;
      if (mwRes.modified && mwRes.bodyText !== undefined) {
        bodyText = mwRes.bodyText;
        bodyBytes = textEncoder.encode(bodyText);
        workingHeaders.delete("content-length");
      }
    }

    // 10. Federated OIDC fetcher lookup & SigV4 incoming auth header stripping
    const federatedMatch = this.findFederatedFetcher(bestEndpoints);

    const sigv4IncomingContentSha = credentialSigning
      ? workingHeaders.get("x-amz-content-sha256")
      : null;
    if (credentialSigning) {
      workingHeaders.delete("authorization");
      workingHeaders.delete("x-amz-security-token");
    }

    // 11. Credential placeholder resolution & BodyPlaceholderGuard
    // (Federated credentials still undergo full endpoint & placement validation before stripping!)
    const credRes = await resolveRequestCredentials({
      url: workingUrl,
      normalizedPath,
      headers: workingHeaders,
      bodyText,
      bodyBytesLength: bodyBytes?.byteLength,
      endpoint: ep,
      authorizedEndpoints: bestEndpoints,
      credentials: ir.credentials,
      federatedCredentials: federatedMatch?.credentials,
      resolveSecret: this.resolveSecret,
    });

    if (!credRes.ok) {
      if (credRes.findingUid === "openshell.provider_credential.endpoint_mismatch") {
        emit(
          createCredentialEndpointMismatchFinding({
            context: this.deviceContext,
            policy: policyName,
            host: hostname,
            protocol: ep.protocol,
            correlationUid: correlationId,
          }),
        );
      } else if (credRes.findingUid === "openshell.provider_credential.placement_mismatch") {
        emit(
          createCredentialPlacementMismatchFinding({
            context: this.deviceContext,
            policy: policyName,
            host: hostname,
            protocol: ep.protocol,
            correlationUid: correlationId,
          }),
        );
      } else if (credRes.findingUid === "openshell.credentials.traffic_uninspectable") {
        emit(
          createTrafficUninspectableFinding({
            context: this.deviceContext,
            policy: policyName,
            host: hostname,
            surface: credRes.surface ?? "http-request-body",
            reason: credRes.message,
            correlationUid: correlationId,
          }),
        );
      }

      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 4,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request to ${hostname}${normalizedPath} denied: ${credRes.message}`,
          statusDetail: credRes.errorCode,
          method,
          scheme,
          hostname,
          port,
          path: normalizedPath,
          responseCode: credRes.status,
          firewallRuleName: policyName,
          firewallRuleType: "credential-binding",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies,
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );

      return {
        response: jsonErrorResponse(credRes.status, credRes.errorCode, credRes.message),
        allowed: false,
        policyName,
        matchedPolicies,
        events,
        correlationId,
      };
    }

    workingUrl = credRes.url;
    workingHeaders = credRes.headers;
    const allResolvedSecrets: string[] = [
      ...credRes.resolvedPathSlots,
      ...credRes.resolvedSecretValues,
    ];
    if (credRes.bodyModified && credRes.bodyText !== undefined) {
      bodyText = credRes.bodyText;
      bodyBytes = textEncoder.encode(bodyText);
      workingHeaders.delete("content-length");
    }

    // Prepare W3C trace context BEFORE SigV4 signing so `tracestate` is stripped
    // before computing SignedHeaders (preventing post-sign header mutation).
    const forwardRequestId = bestEndpoints.some((e) => e.forwardRequestId);
    const forwardTraceContext = bestEndpoints.some((e) => e.forwardTraceContext);
    let traceId: string | undefined;
    if (forwardTraceContext) {
      workingHeaders.delete("tracestate");
    }

    const allowPlaintext = bestEndpoints.every((e) => e.allowPlaintextCredentials);

    // 11a. Federated OIDC plaintext HTTP guard (must respect allowPlaintextCredentials)
    if (federatedMatch && scheme === "http" && !allowPlaintext) {
      const msg =
        "Federated OIDC credentials cannot be used over plaintext HTTP unless allowPlaintextCredentials is true";
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 4,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: msg,
          statusDetail: "credential_plaintext_denied",
          method,
          scheme,
          hostname,
          port,
          path: normalizedPath,
          resolvedSlots: allResolvedSecrets,
          responseCode: 403,
          firewallRuleName: policyName,
          firewallRuleType: "credential-binding",
          generation: ir.generation,
          policyHash: ir.policyHash,
          matchedPolicies,
          correlationUid: correlationId,
          requestSequence: nextSeq(),
        }),
      );
      return {
        response: jsonErrorResponse(403, "credential_plaintext_denied", msg),
        allowed: false,
        policyName,
        matchedPolicies,
        events,
        correlationId,
      };
    }

    // 12. AWS SigV4 Proxy Re-Signing (when not handled by a federated binding)
    if (credentialSigning && !federatedMatch) {
      if (scheme === "http" && !allowPlaintext) {
        const msg =
          "AWS SigV4 credentials cannot be signed over plaintext HTTP unless allowPlaintextCredentials is true";
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: 4,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: msg,
            statusDetail: "credential_plaintext_denied",
            method,
            scheme,
            hostname,
            port,
            path: normalizedPath,
            resolvedSlots: allResolvedSecrets,
            responseCode: 403,
            firewallRuleName: policyName,
            firewallRuleType: "credential-binding",
            generation: ir.generation,
            policyHash: ir.policyHash,
            matchedPolicies,
            correlationUid: correlationId,
            requestSequence: nextSeq(),
          }),
        );
        return {
          response: jsonErrorResponse(403, "credential_plaintext_denied", msg),
          allowed: false,
          policyName,
          matchedPolicies,
          events,
          correlationId,
        };
      }

      if (sigv4IncomingContentSha) {
        workingHeaders.set("x-amz-content-sha256", sigv4IncomingContentSha);
      }

      const awsCreds = await this.resolveAwsSigV4Credentials(bestEndpoints);
      if (!awsCreds.ok) {
        if (awsCreds.endpointMismatch) {
          emit(
            createCredentialEndpointMismatchFinding({
              context: this.deviceContext,
              policy: policyName,
              host: hostname,
              protocol: ep.protocol,
              correlationUid: correlationId,
            }),
          );
        }
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: 4,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: awsCreds.message,
            statusDetail: awsCreds.errorCode,
            method,
            scheme,
            hostname,
            port,
            path: normalizedPath,
            resolvedSlots: allResolvedSecrets,
            responseCode: 403,
            firewallRuleName: policyName,
            firewallRuleType: "credential-binding",
            generation: ir.generation,
            policyHash: ir.policyHash,
            matchedPolicies,
            correlationUid: correlationId,
            requestSequence: nextSeq(),
          }),
        );
        return {
          response: jsonErrorResponse(403, awsCreds.errorCode, awsCreds.message),
          allowed: false,
          policyName,
          matchedPolicies,
          events,
          correlationId,
        };
      }

      allResolvedSecrets.push(awsCreds.secretAccessKey);
      if (awsCreds.sessionToken) {
        allResolvedSecrets.push(awsCreds.sessionToken);
      }

      try {
        const signed = await signAwsSigV4({
          method,
          url: workingUrl,
          headers: workingHeaders,
          bodyBytes,
          mode: credentialSigning.mode,
          service: credentialSigning.service,
          region: credentialSigning.region,
          accessKeyId: awsCreds.accessKeyId,
          secretAccessKey: awsCreds.secretAccessKey,
          sessionToken: awsCreds.sessionToken,
        });
        workingHeaders = signed.headers;
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : "AWS SigV4 signing failed";
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: 4,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: errMsg,
            statusDetail: "sigv4_signing_failed",
            method,
            scheme,
            hostname,
            port,
            path: normalizedPath,
            resolvedSlots: allResolvedSecrets,
            responseCode: 403,
            firewallRuleName: policyName,
            firewallRuleType: "credential-binding",
            generation: ir.generation,
            policyHash: ir.policyHash,
            matchedPolicies,
            correlationUid: correlationId,
            requestSequence: nextSeq(),
          }),
        );
        return {
          response: jsonErrorResponse(403, "sigv4_signing_failed", errMsg),
          allowed: false,
          policyName,
          matchedPolicies,
          events,
          correlationId,
        };
      }
    }

    // 13. Request ID & W3C Trace Context propagation (set after signing; tracestate already stripped)
    if (forwardRequestId) {
      workingHeaders.set("X-OpenShell-Request-ID", correlationId);
    }
    if (forwardTraceContext) {
      traceId = generateHexBytes(16);
      const spanId = generateHexBytes(8);
      workingHeaders.set("traceparent", `00-${traceId}-${spanId}-01`);
    }

    // 14. Upstream fetch with `{ redirect: "manual" }` (never auto-follow redirects)
    const canHaveBody = method !== "GET" && method !== "HEAD";
    let upstreamBody: BodyInit | undefined;
    if (canHaveBody) {
      if (bodyBytes !== null) {
        const copy = new Uint8Array(bodyBytes.byteLength);
        copy.set(bodyBytes);
        upstreamBody = copy;
      } else if (!needsBodyInspection && request.body !== null) {
        upstreamBody = request.body;
      }
    }

    const upstreamInit: RequestInit & { duplex?: "half" } = {
      method,
      headers: workingHeaders,
      redirect: "manual",
      ...(upstreamBody !== undefined ? { body: upstreamBody } : {}),
      ...(upstreamBody instanceof ReadableStream ? { duplex: "half" as const } : {}),
    };
    const upstreamRequest = new Request(workingUrl.toString(), upstreamInit);

    const rawResponse = federatedMatch
      ? await federatedMatch.fetcher(upstreamRequest)
      : await this.upstreamFetch(upstreamRequest, { redirect: "manual" });

    let finalResponse = rawResponse;

    // 15. Response-phase middlewares (null-body safe, SSE unbuffered, missing CT inspected, explicit binary fails closed when required)
    if (hasMiddlewares) {
      const allFailOpen = matchingMiddlewares.every((mw) => mw.onError === "fail_open");
      const contentType = finalResponse.headers.get("content-type");
      const isNullBody = NULL_BODY_STATUSES.has(finalResponse.status);
      const isMissingContentType = contentType === null || contentType.trim().length === 0;

      if (isNullBody) {
        const respMw = runMiddlewares(matchingMiddlewares, hostname, "response", {
          headers: finalResponse.headers,
          bodyText: "",
        });
        if (respMw.blocked) {
          emit(
            createHttpActivityEvent({
              context: this.deviceContext,
              severityId: 3,
              statusId: 2,
              actionId: 2,
              dispositionId: 2,
              message: `Response from ${hostname}${normalizedPath} blocked by middleware: ${respMw.reason ?? "middleware_blocked"}`,
              statusDetail: respMw.reason ?? "middleware_blocked",
              method,
              scheme,
              hostname,
              port,
              path: normalizedPath,
              resolvedSlots: allResolvedSecrets,
              responseCode: respMw.status,
              firewallRuleName: policyName,
              firewallRuleType: "middleware",
              generation: ir.generation,
              policyHash: ir.policyHash,
              matchedPolicies,
              httpEventKind: "middleware_invocation",
              correlationUid: correlationId,
              traceUid: traceId,
              requestSequence: nextSeq(),
            }),
          );
          return {
            response: jsonErrorResponse(
              respMw.status,
              "middleware_blocked",
              respMw.reason ?? "Response blocked by network middleware",
            ),
            allowed: false,
            policyName,
            matchedPolicies,
            events,
            correlationId,
          };
        }
        finalResponse = new Response(null, {
          status: finalResponse.status,
          statusText: finalResponse.statusText,
          headers: new Headers(respMw.headers),
        });
      } else if (isSseResponse(contentType)) {
        // Never buffer long-lived Server-Sent Events (SSE) streams such as LLM token streams.
      } else if (!isMissingContentType && !isInspectableTextResponse(contentType)) {
        if (!allFailOpen) {
          const reason = `response content-type '${contentType}' cannot be inspected by fail_closed middleware`;
          await finalResponse.body?.cancel().catch(() => {});
          emit(
            createHttpActivityEvent({
              context: this.deviceContext,
              severityId: 3,
              statusId: 2,
              actionId: 2,
              dispositionId: 2,
              message: `Response from ${hostname}${normalizedPath} blocked by middleware: ${reason}`,
              statusDetail: "middleware_uninspectable_response",
              method,
              scheme,
              hostname,
              port,
              path: normalizedPath,
              resolvedSlots: allResolvedSecrets,
              responseCode: 502,
              firewallRuleName: policyName,
              firewallRuleType: "middleware",
              generation: ir.generation,
              policyHash: ir.policyHash,
              matchedPolicies,
              httpEventKind: "middleware_invocation",
              correlationUid: correlationId,
              traceUid: traceId,
              requestSequence: nextSeq(),
            }),
          );
          return {
            response: jsonErrorResponse(502, "middleware_uninspectable_response", reason),
            allowed: false,
            policyName,
            matchedPolicies,
            events,
            correlationId,
          };
        }
      } else {
        const declaredLen = parseDeclaredContentLength(finalResponse.headers);
        if (declaredLen !== null && declaredLen > this.maxInspectResponseBytes && allFailOpen) {
          // Declared Content-Length exceeds inspection cap and all matching middlewares are fail_open:
          // pass the streaming response through untouched without buffering.
        } else {
          const respRead = await readBoundedBodyBytes(finalResponse, this.maxInspectResponseBytes);
          if (!respRead.ok) {
            const msg = `Response from ${hostname}${normalizedPath} (${respRead.byteLength} bytes) exceeds middleware inspection limit (${this.maxInspectResponseBytes} bytes)`;
            emit(
              createHttpActivityEvent({
                context: this.deviceContext,
                severityId: 3,
                statusId: 2,
                actionId: 2,
                dispositionId: 2,
                message: msg,
                statusDetail: "middleware_response_too_large",
                method,
                scheme,
                hostname,
                port,
                path: normalizedPath,
                resolvedSlots: allResolvedSecrets,
                responseCode: 502,
                firewallRuleName: policyName,
                firewallRuleType: "middleware",
                generation: ir.generation,
                policyHash: ir.policyHash,
                matchedPolicies,
                httpEventKind: "middleware_invocation",
                correlationUid: correlationId,
                traceUid: traceId,
                requestSequence: nextSeq(),
              }),
            );
            return {
              response: jsonErrorResponse(502, "middleware_response_too_large", msg),
              allowed: false,
              policyName,
              matchedPolicies,
              events,
              correlationId,
            };
          }

          const respBodyText = textDecoder.decode(respRead.bytes);
          const respMw = runMiddlewares(matchingMiddlewares, hostname, "response", {
            headers: finalResponse.headers,
            bodyText: respBodyText,
          });

          if (respMw.blocked) {
            emit(
              createHttpActivityEvent({
                context: this.deviceContext,
                severityId: 3,
                statusId: 2,
                actionId: 2,
                dispositionId: 2,
                message: `Response from ${hostname}${normalizedPath} blocked by middleware: ${respMw.reason ?? "middleware_blocked"}`,
                statusDetail: respMw.reason ?? "middleware_blocked",
                method,
                scheme,
                hostname,
                port,
                path: normalizedPath,
                resolvedSlots: allResolvedSecrets,
                responseCode: respMw.status,
                firewallRuleName: policyName,
                firewallRuleType: "middleware",
                generation: ir.generation,
                policyHash: ir.policyHash,
                matchedPolicies,
                httpEventKind: "middleware_invocation",
                correlationUid: correlationId,
                traceUid: traceId,
                requestSequence: nextSeq(),
              }),
            );
            return {
              response: jsonErrorResponse(
                respMw.status,
                "middleware_blocked",
                respMw.reason ?? "Response blocked by network middleware",
              ),
              allowed: false,
              policyName,
              matchedPolicies,
              events,
              correlationId,
            };
          }

          const outRespHeaders = new Headers(respMw.headers);
          if (respMw.modified) {
            outRespHeaders.delete("content-length");
          }
          finalResponse = new Response(respMw.bodyText ?? respBodyText, {
            status: finalResponse.status,
            statusText: finalResponse.statusText,
            headers: outRespHeaders,
          });
        }
      }
    }

    // 16. Emit OCSF 4002 decision event (redacted path, zero secrets/query strings)
    emit(
      createHttpActivityEvent({
        context: this.deviceContext,
        severityId: auditViolation ? 2 : 1,
        statusId: 1,
        actionId: auditViolation ? 3 : 1,
        dispositionId: auditViolation ? 17 : 1,
        message: auditViolation
          ? `Outbound ${method} ${scheme}://${hostname}${normalizedPath} allowed in audit mode (violation: ${auditViolation})`
          : `Outbound ${method} ${scheme}://${hostname}${normalizedPath} allowed`,
        statusDetail: auditViolation,
        method,
        scheme,
        hostname,
        port,
        path: normalizedPath,
        resolvedSlots: allResolvedSecrets,
        responseCode: finalResponse.status,
        firewallRuleName: policyName,
        firewallRuleType: "opa",
        generation: ir.generation,
        policyHash: ir.policyHash,
        matchedPolicies,
        correlationUid: correlationId,
        traceUid: traceId,
        requestSequence: nextSeq(),
      }),
    );

    return {
      response: finalResponse,
      allowed: true,
      policyName,
      matchedPolicies,
      events,
      correlationId,
      ...(auditViolation !== undefined ? { auditViolation } : {}),
    };
  }

  private findMatchingEndpoints(
    hostname: string,
    port: number,
    rawPathname: string,
  ): MatchedEndpointCandidate[] {
    const candidates: MatchedEndpointCandidate[] = [];
    const hostIsIp = isIpLiteral(hostname);
    const dotCollapsedPath = normalizeDotSegmentsOnly(rawPathname);

    for (const ep of this.ir.endpoints) {
      // Upstream OpenShell semantics: empty `binaries: []` matches NO binary (fail closed).
      if (ep.binaries.length === 0) {
        continue;
      }

      if (!ep.ports.includes(port)) {
        continue;
      }

      const hasHost = ep.host !== undefined && ep.host.trim().length > 0;
      if (hasHost) {
        if (!matchHostPattern(ep.host!, hostname)) {
          continue;
        }
      } else {
        if (
          !hostIsIp ||
          !ep.allowedIps ||
          ep.allowedIps.length === 0 ||
          !ep.allowedIps.some((cidr) => isIpInCidr(hostname, cidr))
        ) {
          continue;
        }
      }

      const norm = normalizeRequestPath(rawPathname, ep.allowEncodedSlash);
      if (!norm.ok) {
        if (matchEndpointSelectorPath(ep.pathSelector, dotCollapsedPath)) {
          candidates.push({ endpoint: ep, pathError: norm.reason });
        }
        continue;
      }

      if (!matchEndpointSelectorPath(ep.pathSelector, norm.path)) {
        continue;
      }

      candidates.push({
        endpoint: ep,
        normalizedPath: norm.path,
        encodedPath: norm.encodedPath,
      });
    }

    candidates.sort((a, b) => {
      const scoreDiff = b.endpoint.specificityScore - a.endpoint.specificityScore;
      if (scoreDiff !== 0) {
        return scoreDiff;
      }
      const keyDiff = a.endpoint.policyKey.localeCompare(b.endpoint.policyKey);
      return keyDiff !== 0 ? keyDiff : a.endpoint.id.localeCompare(b.endpoint.id);
    });

    return candidates;
  }

  private evaluateMatchedEndpointsL7(
    endpoints: readonly EndpointIr[],
    method: string,
    normalizedPath: string,
    searchParams: URLSearchParams,
    headers: Headers,
    bodyText: string,
  ): { allowed: boolean; enforceBlock: boolean; reason: string } | null {
    let anyL7 = false;
    let anyAllowed = false;
    let explicitDeny: { reason: string; enforceBlock: boolean } | null = null;
    let firstDenial: { reason: string; enforceBlock: boolean } | null = null;

    for (const candidateEp of endpoints) {
      const decision = this.evaluateEndpointL7(
        candidateEp,
        method,
        normalizedPath,
        searchParams,
        headers,
        bodyText,
      );
      if (decision === null) {
        anyAllowed = true;
        continue;
      }
      anyL7 = true;
      const enforceBlock = candidateEp.enforcement === "enforce";
      if (!decision.allowed) {
        if (decision.deniedByRule) {
          if (!explicitDeny || (enforceBlock && !explicitDeny.enforceBlock)) {
            explicitDeny = { reason: decision.reason, enforceBlock };
          }
        } else if (!firstDenial || (enforceBlock && !firstDenial.enforceBlock)) {
          firstDenial = { reason: decision.reason, enforceBlock };
        }
      } else {
        anyAllowed = true;
      }
    }

    if (explicitDeny) {
      return {
        allowed: false,
        enforceBlock: explicitDeny.enforceBlock,
        reason: explicitDeny.reason,
      };
    }

    if (!anyL7 || anyAllowed) {
      return null;
    }

    if (firstDenial) {
      return {
        allowed: false,
        enforceBlock: firstDenial.enforceBlock,
        reason: firstDenial.reason,
      };
    }

    return null;
  }

  private evaluateEndpointL7(
    ep: EndpointIr,
    method: string,
    normalizedPath: string,
    searchParams: URLSearchParams,
    headers: Headers,
    bodyText: string,
  ): L7Decision | null {
    switch (ep.protocol) {
      case "rest":
        return evaluateRest(ep, method, normalizedPath, searchParams);
      case "graphql":
        return evaluateGraphql(ep, bodyText);
      case "mcp":
        return evaluateMcp(ep, method, headers, bodyText);
      case "json-rpc":
        return evaluateJsonRpc(ep, bodyText);
      case "http-l4":
        return null;
    }
  }

  private findFederatedFetcher(endpoints: readonly EndpointIr[]): {
    binding: string;
    fetcher: FederatedFetcher;
    credentials: BoundCredentialIr[];
  } | null {
    if (this.ir.federatedCredentials.length === 0) {
      return null;
    }

    const declaredBindings = new Set(this.ir.federatedCredentials.map((f) => f.binding));

    for (const ep of endpoints) {
      const boundProvider = ep.credentialBindingProvider;
      if (boundProvider) {
        const fedEntry = this.ir.federatedCredentials.find(
          (f) => f.sourceProviderId === boundProvider,
        );
        if (fedEntry && this.federatedFetchers[fedEntry.binding]) {
          return {
            binding: fedEntry.binding,
            fetcher: this.federatedFetchers[fedEntry.binding]!,
            credentials: this.ir.credentials.filter((c) => c.providerId === boundProvider),
          };
        }
      }
    }

    const authorizedFedCreds = this.ir.credentials.filter(
      (c) =>
        c.federatedBinding !== undefined &&
        declaredBindings.has(c.federatedBinding) &&
        endpoints.some((ep) => isCredentialAuthorizedForEndpoint(c, ep)),
    );

    for (const cred of authorizedFedCreds) {
      const binding = cred.federatedBinding;
      if (binding && this.federatedFetchers[binding]) {
        return {
          binding,
          fetcher: this.federatedFetchers[binding]!,
          credentials: authorizedFedCreds,
        };
      }
    }

    return null;
  }

  private async resolveAwsSigV4Credentials(
    endpoints: readonly EndpointIr[],
  ): Promise<
    | { ok: true; accessKeyId: string; secretAccessKey: string; sessionToken?: string }
    | { ok: false; errorCode: string; message: string; endpointMismatch?: boolean }
  > {
    const isAuth = (c: BoundCredentialIr): boolean =>
      endpoints.some((ep) => isCredentialAuthorizedForEndpoint(c, ep));

    const accessCred = this.ir.credentials.find(
      (c) => c.envVar === "AWS_ACCESS_KEY_ID" && isAuth(c),
    );
    const secretCred = this.ir.credentials.find(
      (c) => c.envVar === "AWS_SECRET_ACCESS_KEY" && isAuth(c),
    );
    const sessionCred = this.ir.credentials.find(
      (c) => c.envVar === "AWS_SESSION_TOKEN" && isAuth(c),
    );

    if (!accessCred || !secretCred) {
      const hasUnauthorizedAws = this.ir.credentials.some(
        (c) => c.envVar === "AWS_ACCESS_KEY_ID" || c.envVar === "AWS_SECRET_ACCESS_KEY",
      );
      return {
        ok: false,
        errorCode: hasUnauthorizedAws
          ? "credential_endpoint_mismatch"
          : "sigv4_credentials_missing",
        message: hasUnauthorizedAws
          ? "Credential is not authorized for this request endpoint"
          : "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are required for SigV4 signing",
        endpointMismatch: hasUnauthorizedAws,
      };
    }

    const accessKeyId = await this.resolveSecret(accessCred.cloudflareSecretName);
    const secretAccessKey = await this.resolveSecret(secretCred.cloudflareSecretName);
    const sessionToken = sessionCred
      ? await this.resolveSecret(sessionCred.cloudflareSecretName)
      : undefined;

    if (!accessKeyId || !secretAccessKey) {
      return {
        ok: false,
        errorCode: "credential_secret_missing",
        message: "Configured AWS SigV4 secrets are unavailable",
      };
    }

    return {
      ok: true,
      accessKeyId,
      secretAccessKey,
      ...(sessionToken ? { sessionToken } : {}),
    };
  }
}
