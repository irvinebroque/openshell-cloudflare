// SPDX-License-Identifier: Apache-2.0

/**
 * Pure REST L7 policy evaluator operating directly on `EndpointIr`.
 */

import type { AccessPreset, EndpointIr, L7MatcherIr, StringOrAny } from "../ir.js";
import { matchDottedPattern, matchPathPattern } from "../match.js";
import type { L7Decision } from "./index.js";

function matchStringOrAny(matcher: StringOrAny, value: string): boolean {
  if (typeof matcher === "string") {
    return matchDottedPattern(matcher, value);
  }
  return matcher.any.some((pattern) => matchDottedPattern(pattern, value));
}

function restPresetAllows(preset: AccessPreset | undefined, upperMethod: string): boolean {
  switch (preset) {
    case "read-only":
      return upperMethod === "GET" || upperMethod === "HEAD" || upperMethod === "OPTIONS";
    case "read-write":
      return (
        upperMethod === "GET" ||
        upperMethod === "HEAD" ||
        upperMethod === "OPTIONS" ||
        upperMethod === "POST" ||
        upperMethod === "PUT" ||
        upperMethod === "PATCH"
      );
    case "full":
      return true;
    default:
      return false;
  }
}

function matchRestAllowQuery(
  queryMatchers: Record<string, StringOrAny> | undefined,
  searchParams: URLSearchParams,
): boolean {
  if (!queryMatchers) {
    return true;
  }
  for (const [key, matcher] of Object.entries(queryMatchers)) {
    const values = searchParams.getAll(key);
    // Allow requires the key to be present and ALL repeated values to match.
    if (values.length === 0) {
      return false;
    }
    if (!values.every((v) => matchStringOrAny(matcher, v))) {
      return false;
    }
  }
  return true;
}

function matchRestDenyQuery(
  queryMatchers: Record<string, StringOrAny> | undefined,
  searchParams: URLSearchParams,
): boolean {
  if (!queryMatchers) {
    return true;
  }
  for (const [key, matcher] of Object.entries(queryMatchers)) {
    const values = searchParams.getAll(key);
    // Deny requires ALL configured keys to be present with >= 1 matching value.
    if (values.length === 0) {
      return false;
    }
    if (!values.some((v) => matchStringOrAny(matcher, v))) {
      return false;
    }
  }
  return true;
}

function matchRestMatcher(
  matcher: L7MatcherIr,
  upperMethod: string,
  normalizedPath: string,
  searchParams: URLSearchParams,
  isDeny: boolean,
): boolean {
  if (!matcher.method || !matcher.path) {
    return false;
  }
  if (matcher.method !== "*" && matcher.method.toUpperCase() !== upperMethod) {
    return false;
  }
  if (!matchPathPattern(matcher.path, normalizedPath)) {
    return false;
  }
  return isDeny
    ? matchRestDenyQuery(matcher.query, searchParams)
    : matchRestAllowQuery(matcher.query, searchParams);
}

/**
 * Evaluate OpenShell REST L7 rules (`access` presets, explicit `rules`, and
 * `denyRules` with repeated query-parameter semantics).
 */
export function evaluateRest(
  endpoint: EndpointIr,
  method: string,
  normalizedPath: string,
  searchParams: URLSearchParams,
): L7Decision {
  const upperMethod = method.toUpperCase();
  const auditOnly = endpoint.enforcement !== "enforce";

  let allowedByRule = false;
  let matchedRule: string | undefined;

  if (endpoint.access !== undefined) {
    if (restPresetAllows(endpoint.access, upperMethod)) {
      allowedByRule = true;
      matchedRule = `access:${endpoint.access}`;
    }
  } else if (endpoint.rules.length > 0) {
    for (let i = 0; i < endpoint.rules.length; i += 1) {
      if (matchRestMatcher(endpoint.rules[i]!, upperMethod, normalizedPath, searchParams, false)) {
        allowedByRule = true;
        matchedRule = `rule[${i}]`;
        break;
      }
    }
  }

  // `denyRules` take precedence over allow presets and explicit allow rules.
  for (let i = 0; i < endpoint.denyRules.length; i += 1) {
    if (matchRestMatcher(endpoint.denyRules[i]!, upperMethod, normalizedPath, searchParams, true)) {
      return {
        allowed: false,
        deniedByRule: true,
        auditOnly,
        matchedRule: `deny_rule[${i}]`,
        reason: "l7 deny",
      };
    }
  }

  if (!allowedByRule) {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: `rest method ${upperMethod} path ${normalizedPath} not allowed by policy`,
    };
  }

  return {
    allowed: true,
    deniedByRule: false,
    auditOnly,
    matchedRule,
    reason: "allowed",
  };
}
