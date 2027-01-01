// SPDX-License-Identifier: Apache-2.0

/**
 * Pure request/response network middleware pipeline operating on `MiddlewareIr[]`.
 *
 * Literal `terms` are matched/replaced in strictly linear O(N) time via
 * `indexOf`; `patterns` compile user-specified regexes inside `try/catch`
 * respecting `fail_closed` vs `fail_open`.
 */

import type { MiddlewareIr } from "./ir.js";
import { matchHostPattern } from "./match.js";

export interface MiddlewareInvocation {
  key: string;
  name: string;
  middleware: string;
  phase: "request" | "response";
  action: "allow" | "redact" | "block" | "error_fail_closed" | "error_fail_open";
  matches: number;
  error?: string;
}

export interface MiddlewareResult {
  blocked: boolean;
  status: number;
  reason?: string;
  modified: boolean;
  headers: Headers;
  bodyText?: string;
  invocations: MiddlewareInvocation[];
}

function middlewareMatchesHost(mw: MiddlewareIr, hostname: string): boolean {
  if (mw.includeHosts.length > 0) {
    const included = mw.includeHosts.some((pat) => matchHostPattern(pat, hostname));
    if (!included) {
      return false;
    }
  }
  if (mw.excludeHosts.length > 0) {
    const excluded = mw.excludeHosts.some((pat) => matchHostPattern(pat, hostname));
    if (excluded) {
      return false;
    }
  }
  return true;
}

function isBuiltinContentGuard(middlewareId: string): boolean {
  return (
    middlewareId === "openshell/regex" ||
    middlewareId === "openshell/content-guard" ||
    middlewareId.startsWith("content-guard")
  );
}

/**
 * Linear-time literal substring count & replacement without constructing a RegExp.
 */
function applyLiteralTerm(
  text: string,
  term: string,
  replacement: string,
  mode: "redact" | "block",
): { count: number; output: string } {
  let idx = text.indexOf(term);
  if (idx === -1) {
    return { count: 0, output: text };
  }
  if (mode === "block") {
    return { count: 1, output: text };
  }

  let count = 0;
  let cursor = 0;
  let out = "";
  while (idx !== -1) {
    count += 1;
    out += text.slice(cursor, idx) + replacement;
    cursor = idx + term.length;
    idx = text.indexOf(term, cursor);
  }
  out += text.slice(cursor);
  return { count, output: out };
}

/**
 * Return matching middlewares for `hostname` sorted in deterministic execution order.
 */
export function getMatchingMiddlewares(
  middlewares: readonly MiddlewareIr[],
  hostname: string,
): MiddlewareIr[] {
  if (middlewares.length === 0) {
    return [];
  }
  return middlewares
    .filter((mw) => middlewareMatchesHost(mw, hostname))
    .toSorted((a, b) => {
      const orderDiff = a.order - b.order;
      return orderDiff !== 0 ? orderDiff : a.key.localeCompare(b.key);
    });
}

/**
 * Execute matching `MiddlewareIr` entries in ascending `order` (tie-broken by
 * `key`) for the given `hostname` and `phase` (`"request"` or `"response"`).
 */
export function runMiddlewares(
  middlewares: readonly MiddlewareIr[],
  hostname: string,
  phase: "request" | "response",
  payload: { headers: Headers; bodyText?: string },
): MiddlewareResult {
  const headers = new Headers(payload.headers);
  let bodyText = payload.bodyText;
  let modified = false;
  const invocations: MiddlewareInvocation[] = [];

  const ordered = getMatchingMiddlewares(middlewares, hostname);
  if (ordered.length === 0) {
    return { blocked: false, status: 200, modified, headers, bodyText, invocations };
  }

  for (const mw of ordered) {
    const onError = mw.onError;

    if (!isBuiltinContentGuard(mw.middleware)) {
      const errMsg = `middleware '${mw.middleware}' is not available in Cloudflare Workers runtime`;
      if (onError === "fail_open") {
        invocations.push({
          key: mw.key,
          name: mw.name,
          middleware: mw.middleware,
          phase,
          action: "error_fail_open",
          matches: 0,
          error: errMsg,
        });
        continue;
      }
      invocations.push({
        key: mw.key,
        name: mw.name,
        middleware: mw.middleware,
        phase,
        action: "error_fail_closed",
        matches: 0,
        error: errMsg,
      });
      return {
        blocked: true,
        status: 502,
        reason: errMsg,
        modified,
        headers,
        bodyText,
        invocations,
      };
    }

    try {
      const cfg = mw.config;
      const cfgPhase = typeof cfg.phase === "string" ? cfg.phase : "both";
      if (cfgPhase !== "both" && cfgPhase !== phase) {
        continue;
      }

      const mode: "redact" | "block" = cfg.mode === "block" ? "block" : "redact";
      const replacement = typeof cfg.replacement === "string" ? cfg.replacement : "[FILTERED]";
      const terms = Array.isArray(cfg.terms)
        ? cfg.terms.filter((t): t is string => typeof t === "string" && t.length > 0)
        : [];
      const patterns = Array.isArray(cfg.patterns)
        ? cfg.patterns.filter((p): p is string => typeof p === "string" && p.length > 0)
        : [];

      // Compile configured regex patterns up front so invalid patterns trigger `onError`
      // even when the body is empty.
      const regexes: RegExp[] = [];
      for (const pat of patterns) {
        regexes.push(new RegExp(pat, "g"));
      }

      if (
        bodyText === undefined ||
        bodyText.length === 0 ||
        (terms.length === 0 && regexes.length === 0)
      ) {
        invocations.push({
          key: mw.key,
          name: mw.name,
          middleware: mw.middleware,
          phase,
          action: "allow",
          matches: 0,
        });
        continue;
      }

      let matchCount = 0;
      let nextBody = bodyText;

      for (const term of terms) {
        const res = applyLiteralTerm(nextBody, term, replacement, mode);
        if (res.count > 0) {
          matchCount += res.count;
          if (mode === "block") {
            invocations.push({
              key: mw.key,
              name: mw.name,
              middleware: mw.middleware,
              phase,
              action: "block",
              matches: matchCount,
            });
            return {
              blocked: true,
              status: 403,
              reason: `blocked by middleware '${mw.name}' (${phase})`,
              modified,
              headers,
              bodyText,
              invocations,
            };
          }
          nextBody = res.output;
        }
      }

      for (const re of regexes) {
        const found = nextBody.match(re);
        if (found && found.length > 0) {
          matchCount += found.length;
          if (mode === "block") {
            invocations.push({
              key: mw.key,
              name: mw.name,
              middleware: mw.middleware,
              phase,
              action: "block",
              matches: matchCount,
            });
            return {
              blocked: true,
              status: 403,
              reason: `blocked by middleware '${mw.name}' (${phase})`,
              modified,
              headers,
              bodyText,
              invocations,
            };
          }
          nextBody = nextBody.replace(re, replacement);
        }
      }

      if (matchCount > 0 && nextBody !== bodyText) {
        bodyText = nextBody;
        modified = true;
        invocations.push({
          key: mw.key,
          name: mw.name,
          middleware: mw.middleware,
          phase,
          action: "redact",
          matches: matchCount,
        });
      } else {
        invocations.push({
          key: mw.key,
          name: mw.name,
          middleware: mw.middleware,
          phase,
          action: "allow",
          matches: 0,
        });
      }
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : "unknown middleware error";
      if (onError === "fail_open") {
        invocations.push({
          key: mw.key,
          name: mw.name,
          middleware: mw.middleware,
          phase,
          action: "error_fail_open",
          matches: 0,
          error: errMsg,
        });
        continue;
      }
      invocations.push({
        key: mw.key,
        name: mw.name,
        middleware: mw.middleware,
        phase,
        action: "error_fail_closed",
        matches: 0,
        error: errMsg,
      });
      return {
        blocked: true,
        status: 502,
        reason: `middleware '${mw.name}' failed (${errMsg})`,
        modified,
        headers,
        bodyText,
        invocations,
      };
    }
  }

  return {
    blocked: false,
    status: 200,
    modified,
    headers,
    bodyText,
    invocations,
  };
}
