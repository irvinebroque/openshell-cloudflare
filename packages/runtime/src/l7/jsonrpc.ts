// SPDX-License-Identifier: Apache-2.0

/**
 * Pure JSON-RPC and SQL (audit-only) L7 policy evaluators operating directly
 * on `EndpointIr`.
 */

import type { EndpointIr } from "../ir.js";
import type { L7Decision } from "./index.js";

const DEFAULT_MAX_BODY_BYTES = 64 * 1024;
const textEncoder = new TextEncoder();

/**
 * Evaluate OpenShell JSON-RPC L7 rules (`jsonRpcMaxBodyBytes`, exact `method`
 * or `"*"`, `denyRules` before `rules`).
 */
export function evaluateJsonRpc(endpoint: EndpointIr, bodyText: string): L7Decision {
  const auditOnly = endpoint.enforcement !== "enforce";
  const maxBodyBytes =
    endpoint.jsonRpcMaxBodyBytes !== undefined && endpoint.jsonRpcMaxBodyBytes > 0
      ? endpoint.jsonRpcMaxBodyBytes
      : DEFAULT_MAX_BODY_BYTES;

  if (textEncoder.encode(bodyText).byteLength > maxBodyBytes) {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: `json-rpc body exceeds maxBodyBytes (${maxBodyBytes})`,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: "invalid json in json-rpc request body",
    };
  }

  const messages = Array.isArray(parsed) ? parsed : [parsed];
  if (messages.length === 0) {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: "empty json-rpc batch",
    };
  }

  for (const rawMsg of messages) {
    if (rawMsg === null || typeof rawMsg !== "object" || Array.isArray(rawMsg)) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "invalid json-rpc request object",
      };
    }
    const msg = rawMsg as Record<string, unknown>;
    if (typeof msg.method !== "string" || msg.method.length === 0) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "json-rpc request missing method",
      };
    }
    const method = msg.method;

    for (let i = 0; i < endpoint.denyRules.length; i += 1) {
      const denyMethod = endpoint.denyRules[i]!.method;
      if (denyMethod === "*" || denyMethod === method) {
        return {
          allowed: false,
          deniedByRule: true,
          auditOnly,
          matchedRule: `deny_rule[${i}]`,
          reason: "l7 deny",
          metadata: { method },
        };
      }
    }

    const allowed = endpoint.rules.some((r) => r.method === "*" || r.method === method);
    if (!allowed) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: `json-rpc method '${method}' not allowed by policy`,
        metadata: { method },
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

/**
 * Evaluate OpenShell SQL L7 rules (always audit-only per OpenShell spec).
 */
export function evaluateSql(endpoint: EndpointIr, command: string): L7Decision {
  const upperCmd = command.trim().toUpperCase();
  if (upperCmd.length === 0) {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly: true,
      reason: "empty sql command",
    };
  }

  for (let i = 0; i < endpoint.denyRules.length; i += 1) {
    const denyCmd = endpoint.denyRules[i]!.command?.toUpperCase();
    if (denyCmd === "*" || denyCmd === upperCmd) {
      return {
        allowed: false,
        deniedByRule: true,
        auditOnly: true,
        matchedRule: `deny_rule[${i}]`,
        reason: "l7 deny",
        metadata: { command: upperCmd },
      };
    }
  }

  let allowed = false;
  if (endpoint.access === "full") {
    allowed = true;
  } else if (endpoint.access === "read-only") {
    allowed =
      upperCmd === "SELECT" ||
      upperCmd === "SHOW" ||
      upperCmd === "DESCRIBE" ||
      upperCmd === "EXPLAIN";
  } else if (endpoint.access === "read-write") {
    allowed =
      upperCmd === "SELECT" ||
      upperCmd === "SHOW" ||
      upperCmd === "DESCRIBE" ||
      upperCmd === "EXPLAIN" ||
      upperCmd === "INSERT" ||
      upperCmd === "UPDATE" ||
      upperCmd === "DELETE";
  } else if (endpoint.rules.length > 0) {
    allowed = endpoint.rules.some((r) => {
      const allowCmd = r.command?.toUpperCase();
      return allowCmd === "*" || allowCmd === upperCmd;
    });
  }

  return {
    allowed,
    deniedByRule: false,
    auditOnly: true,
    reason: allowed ? "allowed" : `sql command '${upperCmd}' not allowed by policy`,
    metadata: { command: upperCmd },
  };
}
