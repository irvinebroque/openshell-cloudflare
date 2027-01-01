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
  evaluateSql,
  type L7Decision,
} from "./l7/index.js";
import {
  isAlwaysBlockedIp,
  isBlockedControlPlanePort,
  isIpInCidr,
  isIpLiteral,
  matchEndpointSelectorPath,
  matchHostPattern,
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

function parseHostHeaderHostname(hostHeader: string): string {
  const trimmed = hostHeader.trim();
  if (trimmed.startsWith("[")) {
    const close = trimmed.indexOf("]");
    if (close !== -1) {
      return normalizeHostname(trimmed.slice(0, close + 1));
    }
  }
  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx !== -1 && trimmed.indexOf(":") === colonIdx) {
    return normalizeHostname(trimmed.slice(0, colonIdx));
  }
  return normalizeHostname(trimmed);
}

function isTextLikeResponse(contentType: string | null): boolean {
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

  const pump = async (): Promise<boolean> => {
    const { done, value } = await reader.read();
    if (done) {
      return true;
    }
    if (value && value.byteLength > 0) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return false;
      }
      chunks.push(value);
    }
    return pump();
  };

  let withinLimit: boolean;
  try {
    withinLimit = await pump();
  } finally {
    reader.releaseLock();
  }

  if (!withinLimit) {
    return { ok: false, byteLength: total };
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
    const hostHeaderHostname = hostHeader ? parseHostHeaderHostname(hostHeader) : undefined;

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

    if (
      hostHeaderHostname !== undefined &&
      hostHeaderHostname.length > 0 &&
      hostHeaderHostname !== hostname
    ) {
      emit(
        createRequestAuthorityMismatchFinding({
          context: this.deviceContext,
          expectedHost: hostname,
          actualHost: hostHeaderHostname,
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
          message: `Outbound request denied: Host header '${hostHeaderHostname}' mismatches URL authority '${hostname}'`,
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
    const matchedPolicies = [
      ...new Set(bestCandidates.map((c) => c.endpoint.policyName)),
    ].toSorted();
    const policyName = matchedPolicies.length === 1 ? matchedPolicies[0]! : "-";

    // Optional strict binary-scope guard when VM-scoped enforcement is opted out
    if (!this.allowVmScopedBinaries) {
      const hasVmWidePolicy = bestCandidates.some(
        (c) =>
          c.endpoint.binaries.length === 0 ||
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

    // Check allowedIps when destination is an IP literal
    if (
      isIpLiteral(hostname) &&
      ep.allowedIps &&
      ep.allowedIps.length > 0 &&
      !ep.allowedIps.some((cidr) => isIpInCidr(hostname, cidr))
    ) {
      const statusDetail = `resolves to ${hostname} which is not in allowedIps, connection rejected`;
      emit(
        createHttpActivityEvent({
          context: this.deviceContext,
          severityId: 3,
          statusId: 2,
          actionId: 2,
          dispositionId: 2,
          message: `Outbound request to ${hostname}:${port} denied: IP not in allowedIps`,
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

    // Path normalization failure (e.g., forbidden `%2F` or NUL/backslash)
    if (chosen.pathError || chosen.normalizedPath === undefined) {
      const statusDetail = chosen.pathError ?? "request-target path normalization failed";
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

    const normalizedPath = chosen.normalizedPath;

    // 5. Reject HTTP `Upgrade` on non-WebSocket HTTP L7 endpoints
    const upgradeHeader = request.headers.get("upgrade");
    if (
      upgradeHeader &&
      upgradeHeader.trim().length > 0 &&
      NON_WS_HTTP_L7_PROTOCOLS.has(ep.protocol)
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

    // 6. Buffer request body once (bounded) when required for L7, middlewares, credentials, or SigV4
    const matchingMiddlewares = getMatchingMiddlewares(ir.middlewares, hostname);
    const hasMiddlewares = matchingMiddlewares.length > 0;
    const needsBodyInspection =
      ep.protocol === "graphql" ||
      ep.protocol === "mcp" ||
      ep.protocol === "json-rpc" ||
      ep.protocol === "sql" ||
      hasMiddlewares ||
      ep.requestBodyCredentialRewrite ||
      ep.credentialSigning !== undefined ||
      ir.credentials.length > 0;

    let bodyBytes: Uint8Array | null = null;
    let bodyText: string | undefined;

    if (needsBodyInspection && method !== "GET" && method !== "HEAD" && request.body !== null) {
      const readRes = await readBoundedBodyBytes(request, this.maxInspectRequestBytes);
      if (!readRes.ok) {
        const msg = `Outbound request body (${readRes.byteLength} bytes) exceeds inspection limit (${this.maxInspectRequestBytes} bytes)`;
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: 3,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: msg,
            statusDetail: "request_body_too_large",
            method,
            scheme,
            hostname,
            port,
            path: normalizedPath,
            responseCode: 413,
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
          response: jsonErrorResponse(413, "request_body_too_large", msg),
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

    // 7. L7 Protocol Inspection (`audit` vs `enforce`)
    let auditViolation: string | undefined;
    const l7Decision = this.evaluateEndpointL7(
      ep,
      method,
      normalizedPath,
      url.searchParams,
      request.headers,
      bodyText ?? "",
    );

    if (l7Decision && !l7Decision.allowed) {
      const enforceBlock = ep.enforcement === "enforce" && ep.protocol !== "sql";
      if (enforceBlock) {
        emit(
          createHttpActivityEvent({
            context: this.deviceContext,
            severityId: 3,
            statusId: 2,
            actionId: 2,
            dispositionId: 2,
            message: `Outbound ${ep.protocol} request to ${hostname}${normalizedPath} denied: ${l7Decision.reason}`,
            statusDetail: l7Decision.reason,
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
          response: jsonErrorResponse(403, "l7_policy_denied", l7Decision.reason),
          allowed: false,
          policyName,
          matchedPolicies,
          events,
          correlationId,
        };
      }
      auditViolation = l7Decision.reason;
    }

    // 8. Request-phase middlewares
    let workingHeaders = new Headers(request.headers);
    let workingUrl = new URL(url.toString());
    workingUrl.pathname = normalizedPath;

    if (hasMiddlewares) {
      const mwRes = runMiddlewares(ir.middlewares, hostname, "request", {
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

    // 9. Federated OIDC fetcher lookup & SigV4 incoming auth header stripping
    const federatedMatch = this.findFederatedFetcher(ep);

    const sigv4IncomingContentSha = ep.credentialSigning
      ? workingHeaders.get("x-amz-content-sha256")
      : null;
    if (ep.credentialSigning) {
      workingHeaders.delete("authorization");
      workingHeaders.delete("x-amz-security-token");
    }

    if (federatedMatch) {
      this.stripFederatedPlaceholderHeaders(workingHeaders, federatedMatch.credentials);
    }

    // 10. Credential placeholder resolution & BodyPlaceholderGuard
    const credRes = await resolveRequestCredentials({
      url: workingUrl,
      normalizedPath,
      headers: workingHeaders,
      bodyText,
      bodyBytesLength: bodyBytes?.byteLength,
      endpoint: ep,
      credentials: ir.credentials,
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
    if (credRes.bodyModified && credRes.bodyText !== undefined) {
      bodyText = credRes.bodyText;
      bodyBytes = textEncoder.encode(bodyText);
      workingHeaders.delete("content-length");
    }

    // 11. AWS SigV4 Proxy Re-Signing (when not handled by a federated binding)
    if (ep.credentialSigning && !federatedMatch) {
      if (scheme === "http" && !ep.allowPlaintextCredentials) {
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
            resolvedSlots: credRes.resolvedPathSlots,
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

      const awsCreds = await this.resolveAwsSigV4Credentials(ep);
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
            resolvedSlots: credRes.resolvedPathSlots,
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

      try {
        const signed = await signAwsSigV4({
          method,
          url: workingUrl,
          headers: workingHeaders,
          bodyBytes,
          mode: ep.credentialSigning.mode,
          service: ep.credentialSigning.service,
          region: ep.credentialSigning.region,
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
            resolvedSlots: credRes.resolvedPathSlots,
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

    // 12. Request ID & W3C Trace Context propagation
    let traceId: string | undefined;
    if (ep.forwardRequestId) {
      workingHeaders.set("X-OpenShell-Request-ID", correlationId);
    }
    if (ep.forwardTraceContext) {
      traceId = generateHexBytes(16);
      const spanId = generateHexBytes(8);
      workingHeaders.set("traceparent", `00-${traceId}-${spanId}-01`);
      workingHeaders.delete("tracestate");
    }

    // 13. Upstream fetch with `{ redirect: "manual" }` (never auto-follow redirects)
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

    // 14. Response-phase middlewares (SSE excluded via isTextLikeResponse; strictly bounded)
    if (hasMiddlewares && isTextLikeResponse(finalResponse.headers.get("content-type"))) {
      const allFailOpen = matchingMiddlewares.every((mw) => mw.onError === "fail_open");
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
              resolvedSlots: credRes.resolvedPathSlots,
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
              resolvedSlots: credRes.resolvedPathSlots,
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

    // 15. Emit OCSF 4002 decision event (redacted path, zero secrets/query strings)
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
        resolvedSlots: credRes.resolvedPathSlots,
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

    for (const ep of this.ir.endpoints) {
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
        if (matchEndpointSelectorPath(ep.pathSelector, rawPathname)) {
          candidates.push({ endpoint: ep, pathError: norm.reason });
        }
        continue;
      }

      if (!matchEndpointSelectorPath(ep.pathSelector, norm.path)) {
        continue;
      }

      candidates.push({ endpoint: ep, normalizedPath: norm.path });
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
      case "sql": {
        const cmd = headers.get("x-openshell-sql-command") ?? bodyText;
        return evaluateSql(ep, cmd);
      }
      case "http-l4":
        return null;
    }
  }

  private findFederatedFetcher(ep: EndpointIr): {
    binding: string;
    fetcher: FederatedFetcher;
    credentials: BoundCredentialIr[];
  } | null {
    const boundProvider = ep.credentialBindingProvider;
    if (boundProvider) {
      const direct = this.federatedFetchers[boundProvider];
      if (direct) {
        return {
          binding: boundProvider,
          fetcher: direct,
          credentials: this.ir.credentials.filter((c) => c.providerId === boundProvider),
        };
      }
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

    const authorizedFedCreds = this.ir.credentials.filter(
      (c) =>
        (c.federatedBinding !== undefined || c.federatedProvider !== undefined) &&
        isCredentialAuthorizedForEndpoint(c, ep),
    );

    for (const cred of authorizedFedCreds) {
      const keys = [
        cred.federatedBinding,
        cred.cloudflareSecretName,
        cred.providerId,
        cred.federatedProvider,
      ];
      for (const key of keys) {
        if (key && this.federatedFetchers[key]) {
          return {
            binding: key,
            fetcher: this.federatedFetchers[key]!,
            credentials: authorizedFedCreds,
          };
        }
      }
    }

    return null;
  }

  private stripFederatedPlaceholderHeaders(
    headers: Headers,
    credentials: readonly BoundCredentialIr[],
  ): void {
    const placeholders = new Set<string>();
    for (const cred of credentials) {
      if (cred.placeholder) {
        placeholders.add(cred.placeholder);
      }
      if (cred.aliasPlaceholder) {
        placeholders.add(cred.aliasPlaceholder);
      }
    }
    if (placeholders.size === 0) {
      return;
    }

    const toDelete: string[] = [];
    headers.forEach((value, name) => {
      for (const ph of placeholders) {
        if (value.includes(ph)) {
          toDelete.push(name);
          break;
        }
      }
    });
    for (const name of toDelete) {
      headers.delete(name);
    }
  }

  private async resolveAwsSigV4Credentials(
    ep: EndpointIr,
  ): Promise<
    | { ok: true; accessKeyId: string; secretAccessKey: string; sessionToken?: string }
    | { ok: false; errorCode: string; message: string; endpointMismatch?: boolean }
  > {
    const accessCred = this.ir.credentials.find(
      (c) => c.envVar === "AWS_ACCESS_KEY_ID" && isCredentialAuthorizedForEndpoint(c, ep),
    );
    const secretCred = this.ir.credentials.find(
      (c) => c.envVar === "AWS_SECRET_ACCESS_KEY" && isCredentialAuthorizedForEndpoint(c, ep),
    );
    const sessionCred = this.ir.credentials.find(
      (c) => c.envVar === "AWS_SESSION_TOKEN" && isCredentialAuthorizedForEndpoint(c, ep),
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
