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

export const MAX_REGEX_PATTERN_LENGTH = 512;
export const MAX_REGEX_PATTERNS_PER_MIDDLEWARE = 32;
export const MAX_REGEX_BODY_BYTES = 262_144; // 256 KiB
const MAX_REGEX_QUANTIFIERS = 16;
const MAX_REGEX_REPETITION_BOUND = 100;

const mwTextEncoder = new TextEncoder();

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

export function isBuiltinContentGuard(middlewareId: string): boolean {
  const lower = middlewareId.trim().toLowerCase();
  return (
    lower === "openshell/regex" ||
    lower === "content-guard" ||
    lower === "openshell/content-guard" ||
    lower.startsWith("openshell/regex") ||
    lower.startsWith("openshell/content-guard") ||
    lower.startsWith("content-guard")
  );
}

/**
 * Return matching middlewares for `hostname` (and optional `phase`: `"request"` or `"response"`)
 * sorted in deterministic execution order.
 */
export function getMatchingMiddlewares(
  middlewares: readonly MiddlewareIr[],
  hostname: string,
  phase?: "request" | "response",
): MiddlewareIr[] {
  if (middlewares.length === 0) {
    return [];
  }
  return middlewares
    .filter((mw) => {
      if (!middlewareMatchesHost(mw, hostname)) {
        return false;
      }
      if (!phase || !isBuiltinContentGuard(mw.middleware)) {
        return true;
      }
      const cfgPhase = typeof mw.config.phase === "string" ? mw.config.phase : "both";
      return cfgPhase === "both" || cfgPhase === phase;
    })
    .toSorted((a, b) => {
      const orderDiff = a.order - b.order;
      return orderDiff !== 0 ? orderDiff : a.key.localeCompare(b.key);
    });
}

/**
 * Static ReDoS complexity guard for user-supplied JS `RegExp` patterns:
 * - Caps pattern length (<= 512 chars) and total quantifiers (<= 16)
 * - Rejects backreferences (`\1`-`\9`, `\k<...>`) and lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`)
 * - Rejects nested quantifiers (e.g., `(a+)+`, `(a|aa)+`, `([a-z]+)*`)
 * - Rejects huge bounded repetitions `{m,n}` (> 100)
 */
export function validateSafeRegexPattern(pattern: string): void {
  if (pattern.length === 0 || pattern.length > MAX_REGEX_PATTERN_LENGTH) {
    throw new Error(`regex pattern length exceeds complexity limit (${MAX_REGEX_PATTERN_LENGTH})`);
  }

  interface GroupFrame {
    hasQuantifier: boolean;
    hasAlternation: boolean;
  }

  const stack: GroupFrame[] = [{ hasQuantifier: false, hasAlternation: false }];
  let inCharClass = false;
  let quantifierCount = 0;
  let lastAtomWasGroup: GroupFrame | null = null;
  let lastAtomWasQuantifier = false;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;

    if (ch === "\\") {
      if (i + 1 >= pattern.length) {
        throw new Error("unterminated escape in regex pattern");
      }
      const next = pattern[i + 1]!;
      if (!inCharClass && ((next >= "1" && next <= "9") || next === "k")) {
        throw new Error("regex backreferences are rejected by ReDoS complexity guard");
      }
      lastAtomWasGroup = null;
      lastAtomWasQuantifier = false;
      i += 1;
      continue;
    }

    if (inCharClass) {
      if (ch === "]") {
        inCharClass = false;
      }
      continue;
    }

    if (ch === "[") {
      inCharClass = true;
      lastAtomWasGroup = null;
      lastAtomWasQuantifier = false;
      continue;
    }

    if (ch === "(") {
      if (pattern[i + 1] === "?") {
        const flag = pattern[i + 2];
        if (flag === "=" || flag === "!" || flag === "<") {
          const nextAfterLt = flag === "<" ? pattern[i + 3] : undefined;
          if (flag !== "<" || nextAfterLt === "=" || nextAfterLt === "!") {
            throw new Error("regex lookarounds are rejected by ReDoS complexity guard");
          }
        }
      }
      stack.push({ hasQuantifier: false, hasAlternation: false });
      lastAtomWasGroup = null;
      lastAtomWasQuantifier = false;
      continue;
    }

    if (ch === ")") {
      if (stack.length <= 1) {
        throw new Error("unmatched ')' in regex pattern");
      }
      const finished = stack.pop()!;
      const parent = stack[stack.length - 1]!;
      if (finished.hasQuantifier) {
        parent.hasQuantifier = true;
      }
      lastAtomWasGroup = finished;
      lastAtomWasQuantifier = false;
      continue;
    }

    if (ch === "|") {
      stack[stack.length - 1]!.hasAlternation = true;
      lastAtomWasGroup = null;
      lastAtomWasQuantifier = false;
      continue;
    }

    const isQuant = ch === "*" || ch === "+" || ch === "?" || ch === "{";
    if (isQuant) {
      // Allow lazy modifier `?` right after `*`, `+`, `?`, or `{...}`
      if (ch === "?" && lastAtomWasQuantifier) {
        lastAtomWasQuantifier = false;
        continue;
      }

      let isRepetitive = ch === "*" || ch === "+";
      if (ch === "{") {
        const close = pattern.indexOf("}", i + 1);
        if (close === -1) {
          lastAtomWasGroup = null;
          lastAtomWasQuantifier = false;
          continue;
        }
        const spec = pattern.slice(i + 1, close);
        const match = /^(\d+)(,(\d*))?$/.exec(spec);
        if (!match) {
          lastAtomWasGroup = null;
          lastAtomWasQuantifier = false;
          continue;
        }
        const min = Number(match[1]);
        const hasComma = match[2] !== undefined;
        const maxStr = match[3] ?? "";
        if (min > MAX_REGEX_REPETITION_BOUND) {
          throw new Error(
            `regex repetition bound {${spec}} exceeds maximum (${MAX_REGEX_REPETITION_BOUND})`,
          );
        }
        if (hasComma && maxStr.length > 0) {
          const max = Number(maxStr);
          if (max > MAX_REGEX_REPETITION_BOUND) {
            throw new Error(
              `regex repetition bound {${spec}} exceeds maximum (${MAX_REGEX_REPETITION_BOUND})`,
            );
          }
          isRepetitive = max > 1;
        } else {
          isRepetitive = hasComma || min > 1;
        }
        i = close;
      }

      quantifierCount += 1;
      if (quantifierCount > MAX_REGEX_QUANTIFIERS) {
        throw new Error(`regex quantifier count exceeds maximum (${MAX_REGEX_QUANTIFIERS})`);
      }

      if (lastAtomWasQuantifier) {
        throw new Error("nested quantifiers are rejected by ReDoS complexity guard");
      }
      if (
        isRepetitive &&
        lastAtomWasGroup !== null &&
        (lastAtomWasGroup.hasQuantifier || lastAtomWasGroup.hasAlternation)
      ) {
        throw new Error(
          "quantified group with inner quantifier or alternation rejected by ReDoS complexity guard",
        );
      }

      if (isRepetitive) {
        stack[stack.length - 1]!.hasQuantifier = true;
      }
      lastAtomWasGroup = null;
      lastAtomWasQuantifier = true;
      continue;
    }

    lastAtomWasGroup = null;
    lastAtomWasQuantifier = false;
  }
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

  const ordered = getMatchingMiddlewares(middlewares, hostname, phase);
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

      if (patterns.length > MAX_REGEX_PATTERNS_PER_MIDDLEWARE) {
        throw new Error(
          `middleware regex pattern count exceeds maximum (${MAX_REGEX_PATTERNS_PER_MIDDLEWARE})`,
        );
      }

      // Validate & compile configured regex patterns up front so unsafe or invalid
      // patterns trigger `onError` even when the body is empty.
      const regexes: RegExp[] = [];
      for (const pat of patterns) {
        validateSafeRegexPattern(pat);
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

      if (regexes.length > 0 && mwTextEncoder.encode(bodyText).byteLength > MAX_REGEX_BODY_BYTES) {
        throw new Error(
          `middleware regex body exceeds maximum size (${MAX_REGEX_BODY_BYTES} bytes)`,
        );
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
          // Callback avoids `$&` / `$1` / `$$` replacement-string interpretation
          nextBody = nextBody.replace(re, () => replacement);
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
