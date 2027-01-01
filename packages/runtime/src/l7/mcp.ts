// SPDX-License-Identifier: Apache-2.0

/**
 * Pure MCP (Model Context Protocol 2025-03-26 .. 2026-07-28) L7 policy
 * evaluator operating directly on `EndpointIr`.
 */

import type { EndpointIr, L7MatcherIr, McpProtocolVersion, StringOrAny } from "../ir.js";
import { matchDottedPattern, matchPathPattern } from "../match.js";
import type { L7Decision } from "./index.js";

const DEFAULT_MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_MCP_VERSIONS: readonly McpProtocolVersion[] = ["2025-11-25"];
const MAX_MCP_LEGACY_BATCH_MESSAGES = 64;
const MAX_STRICT_TOOL_NAME_LENGTH = 128;

const KNOWN_MCP_METHODS_BASE = new Set<string>([
  "initialize",
  "notifications/initialized",
  "notifications/cancelled",
  "notifications/progress",
  "notifications/roots/list_changed",
  "ping",
  "tools/list",
  "tools/call",
  "resources/list",
  "resources/read",
  "resources/subscribe",
  "resources/unsubscribe",
  "resources/templates/list",
  "prompts/list",
  "prompts/get",
  "completion/complete",
  "logging/setLevel",
  "roots/list",
]);

const KNOWN_MCP_TASK_METHODS = new Set<string>([
  "tasks/get",
  "tasks/list",
  "tasks/cancel",
  "tasks/result",
]);

function isKnownMcpMethodForVersion(method: string, version: string): boolean {
  if (KNOWN_MCP_METHODS_BASE.has(method)) {
    return true;
  }
  if (version === "2025-11-25" || version === "2026-07-28") {
    return KNOWN_MCP_TASK_METHODS.has(method);
  }
  return false;
}

const textEncoder = new TextEncoder();

function isStrictToolName(name: string): boolean {
  if (name.length === 0 || name.length > MAX_STRICT_TOOL_NAME_LENGTH) {
    return false;
  }
  for (let i = 0; i < name.length; i += 1) {
    const code = name.charCodeAt(i);
    const valid =
      (code >= 0x41 && code <= 0x5a) || // A-Z
      (code >= 0x61 && code <= 0x7a) || // a-z
      (code >= 0x30 && code <= 0x39) || // 0-9
      code === 0x5f || // _
      code === 0x2e || // .
      code === 0x2d; // -
    if (!valid) {
      return false;
    }
  }
  return true;
}

function matchStringOrAny(matcher: StringOrAny, value: string): boolean {
  if (typeof matcher === "string") {
    return matchDottedPattern(matcher, value);
  }
  return matcher.any.some((pattern) => matchDottedPattern(pattern, value));
}

function matchParamValue(matcher: unknown, value: unknown): boolean {
  if (typeof matcher === "string") {
    return typeof value === "string" && matchDottedPattern(matcher, value);
  }
  if (matcher === null || typeof matcher !== "object" || Array.isArray(matcher)) {
    return matcher === value;
  }

  const matcherObj = matcher as Record<string, unknown>;
  const keys = Object.keys(matcherObj);
  if (
    keys.length === 1 &&
    keys[0] === "any" &&
    Array.isArray(matcherObj.any) &&
    matcherObj.any.every((entry): entry is string => typeof entry === "string")
  ) {
    return (
      typeof value === "string" &&
      matcherObj.any.some((pattern) => matchDottedPattern(pattern, value))
    );
  }

  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const valueObj = value as Record<string, unknown>;
  for (const [k, subMatcher] of Object.entries(matcherObj)) {
    if (!Object.hasOwn(valueObj, k)) {
      return false;
    }
    if (!matchParamValue(subMatcher, valueObj[k])) {
      return false;
    }
  }
  return true;
}

function matchMcpMethodPattern(pattern: string, method: string): boolean {
  if (pattern === method) {
    return true;
  }
  // OpenShell allows globs only under `tools/*` (bare `*` is forbidden).
  if (pattern.startsWith("tools/") && pattern.includes("*")) {
    return matchPathPattern(pattern, method);
  }
  return false;
}

function matchMcpRule(
  matcher: L7MatcherIr,
  method: string,
  params: Record<string, unknown> | undefined,
): boolean {
  const hasToolMatcher =
    matcher.tool !== undefined ||
    (matcher.params !== undefined && Object.hasOwn(matcher.params, "name"));

  if (matcher.method && matcher.method.length > 0) {
    if (!matchMcpMethodPattern(matcher.method, method)) {
      return false;
    }
  } else if (hasToolMatcher) {
    // Rules specifying `tool` or `params.name` implicitly target `tools/call`.
    if (method !== "tools/call") {
      return false;
    }
  } else {
    return false;
  }

  if (matcher.tool !== undefined) {
    const toolName = params && Object.hasOwn(params, "name") ? params.name : undefined;
    if (typeof toolName !== "string") {
      return false;
    }
    if (!matchStringOrAny(matcher.tool, toolName)) {
      return false;
    }
  }

  if (matcher.params !== undefined) {
    if (!params) {
      return false;
    }
    for (const [key, pMatcher] of Object.entries(matcher.params)) {
      if (!Object.hasOwn(params, key)) {
        return false;
      }
      if (!matchParamValue(pMatcher, params[key])) {
        return false;
      }
    }
  }

  return true;
}

/**
 * Evaluate OpenShell MCP L7 rules directly from `EndpointIr`:
 * - Validates `MCP-Protocol-Version` against `endpoint.mcp.versions`
 * - Enforces HTTP POST-only and header/body consistency for `2026-07-28`
 * - Enforces `endpoint.mcp.maxBodyBytes`
 * - Handles `2025-03-26` JSON-RPC batches (`<= 64`) while rejecting batches on newer versions
 * - Enforces `strictToolNames` (`^[A-Za-z0-9_.-]{1,128}$`)
 * - Supports version-scoped `allowAllKnownMcpMethods` without bypassing explicit `tools/call` rules
 * - Evaluates `method`, `tool`, and `params` allow & deny rules
 */
export function evaluateMcp(
  endpoint: EndpointIr,
  httpMethod: string,
  headers: Headers,
  bodyText: string,
): L7Decision {
  const auditOnly = endpoint.enforcement !== "enforce";
  const allowedVersions: readonly string[] =
    endpoint.mcp && endpoint.mcp.versions.length > 0 ? endpoint.mcp.versions : DEFAULT_MCP_VERSIONS;
  const maxBodyBytes =
    endpoint.mcp && endpoint.mcp.maxBodyBytes > 0
      ? endpoint.mcp.maxBodyBytes
      : DEFAULT_MAX_BODY_BYTES;
  const strictToolNames = endpoint.mcp?.strictToolNames ?? true;
  const allowAllKnown = endpoint.mcp?.allowAllKnownMcpMethods ?? false;

  const versionHeader = headers.get("mcp-protocol-version")?.trim();
  if (!versionHeader) {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: "missing MCP-Protocol-Version header",
    };
  }
  if (!allowedVersions.includes(versionHeader)) {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: `unsupported MCP-Protocol-Version '${versionHeader}'`,
    };
  }

  const upperHttpMethod = httpMethod.toUpperCase();
  if (versionHeader === "2026-07-28" && upperHttpMethod !== "POST") {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: `MCP 2026-07-28 requires HTTP POST (received ${upperHttpMethod})`,
    };
  }

  if (textEncoder.encode(bodyText).byteLength > maxBodyBytes) {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: `mcp body exceeds maxBodyBytes (${maxBodyBytes})`,
    };
  }

  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(bodyText);
  } catch {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: "invalid json in mcp request body",
    };
  }

  let messages: unknown[];
  if (Array.isArray(parsedBody)) {
    if (versionHeader !== "2025-03-26") {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: `JSON-RPC batch requests are not permitted in MCP ${versionHeader}`,
      };
    }
    if (parsedBody.length === 0) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "empty MCP JSON-RPC batch",
      };
    }
    if (parsedBody.length > MAX_MCP_LEGACY_BATCH_MESSAGES) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: `MCP batch exceeds max ${MAX_MCP_LEGACY_BATCH_MESSAGES} messages`,
      };
    }
    messages = parsedBody;
  } else if (parsedBody !== null && typeof parsedBody === "object") {
    messages = [parsedBody];
  } else {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: "invalid MCP JSON-RPC payload",
    };
  }

  // Ensure `allowAllKnownMcpMethods` does not bypass explicit `tools/call` allowlists.
  const hasExplicitToolsCallRules = endpoint.rules.some(
    (r) =>
      r.method === "tools/call" ||
      r.tool !== undefined ||
      (r.params !== undefined && Object.hasOwn(r.params, "name")),
  );

  for (const rawMsg of messages) {
    if (rawMsg === null || typeof rawMsg !== "object" || Array.isArray(rawMsg)) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "invalid MCP JSON-RPC message object",
      };
    }
    const msg = rawMsg as Record<string, unknown>;
    if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string" || msg.method.length === 0) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "invalid MCP JSON-RPC 2.0 request",
      };
    }

    const method = msg.method;
    const params =
      msg.params !== undefined &&
      msg.params !== null &&
      typeof msg.params === "object" &&
      !Array.isArray(msg.params)
        ? (msg.params as Record<string, unknown>)
        : undefined;

    if (method === "tools/call") {
      const toolName = params && Object.hasOwn(params, "name") ? params.name : undefined;
      if (typeof toolName !== "string" || toolName.length === 0) {
        return {
          allowed: false,
          deniedByRule: false,
          auditOnly,
          reason: "MCP tools/call missing params.name",
        };
      }
      if (strictToolNames && !isStrictToolName(toolName)) {
        return {
          allowed: false,
          deniedByRule: false,
          auditOnly,
          reason: `MCP tool name '${toolName}' violates strictToolNames pattern`,
        };
      }
    }

    if (versionHeader === "2026-07-28") {
      const mcpMethodHeader = headers.get("mcp-method")?.trim();
      if (!mcpMethodHeader || mcpMethodHeader !== method) {
        return {
          allowed: false,
          deniedByRule: false,
          auditOnly,
          reason: `MCP 2026-07-28 Mcp-Method header '${mcpMethodHeader ?? ""}' does not match JSON-RPC method '${method}'`,
        };
      }
      if (method === "tools/call") {
        const toolName = params && Object.hasOwn(params, "name") ? params.name : undefined;
        const mcpNameHeader = headers.get("mcp-name")?.trim();
        if (!mcpNameHeader || mcpNameHeader !== toolName) {
          return {
            allowed: false,
            deniedByRule: false,
            auditOnly,
            reason: `MCP 2026-07-28 Mcp-Name header '${mcpNameHeader ?? ""}' does not match tools/call params.name`,
          };
        }
      }
      const rawMeta = params && Object.hasOwn(params, "_meta") ? params["_meta"] : undefined;
      const meta =
        rawMeta !== undefined &&
        rawMeta !== null &&
        typeof rawMeta === "object" &&
        !Array.isArray(rawMeta)
          ? (rawMeta as Record<string, unknown>)
          : undefined;
      const metaVersion =
        meta && Object.hasOwn(meta, "io.modelcontextprotocol/protocolVersion")
          ? meta["io.modelcontextprotocol/protocolVersion"]
          : undefined;
      if (metaVersion !== undefined && metaVersion !== "2026-07-28") {
        return {
          allowed: false,
          deniedByRule: false,
          auditOnly,
          reason: "MCP 2026-07-28 params._meta protocolVersion mismatch",
        };
      }
    }

    for (let i = 0; i < endpoint.denyRules.length; i += 1) {
      if (matchMcpRule(endpoint.denyRules[i]!, method, params)) {
        return {
          allowed: false,
          deniedByRule: true,
          auditOnly,
          matchedRule: `deny_rule[${i}]`,
          reason: "l7 deny",
          metadata: { method, tool: params?.name },
        };
      }
    }

    let msgAllowed = endpoint.rules.some((r) => matchMcpRule(r, method, params));
    if (
      !msgAllowed &&
      allowAllKnown &&
      isKnownMcpMethodForVersion(method, versionHeader) &&
      !(method === "tools/call" && hasExplicitToolsCallRules)
    ) {
      msgAllowed = true;
    }

    if (!msgAllowed) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: `MCP method '${method}' not allowed by policy`,
        metadata: { method, tool: params?.name },
      };
    }
  }

  return {
    allowed: true,
    deniedByRule: false,
    auditOnly,
    reason: "allowed",
  };
}
