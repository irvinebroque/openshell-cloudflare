// SPDX-License-Identifier: Apache-2.0

/**
 * Strictly linear-time / polynomial-DP, zero-dependency matchers for OpenShell
 * hostnames, paths, dotted patterns, CVE-2026-65092 path normalization,
 * IPv4/IPv6 CIDR matching, SSRF blocking, and control-plane port guards.
 *
 * Uses iterative DP and character-code scanning (zero backtracking regexes).
 */

const BLOCKED_CONTROL_PLANE_PORTS = new Set<number>([
  2379, // etcd client
  2380, // etcd peer
  6443, // Kubernetes API server
  10250, // kubelet API
  10255, // kubelet read-only
]);

const ALWAYS_BLOCKED_IPV4_CIDRS = [
  "127.0.0.0/8", // loopback
  "169.254.0.0/16", // link-local & cloud metadata (169.254.169.254)
  "0.0.0.0/8", // unspecified / "this" network
] as const;

const ALWAYS_BLOCKED_IPV6_CIDRS = [
  "::1/128", // loopback
  "fe80::/10", // link-local
  "::/128", // unspecified
] as const;

/**
 * Normalize a DNS hostname or IP literal by trimming whitespace, stripping
 * IPv6 brackets and trailing dots (FQDN form), and lowercasing.
 */
export function normalizeHostname(hostname: string): string {
  let normalized = hostname.trim();
  if (normalized.startsWith("[") && normalized.endsWith("]")) {
    normalized = normalized.slice(1, -1);
  }
  while (normalized.endsWith(".")) {
    normalized = normalized.slice(0, -1);
  }
  return normalized.toLowerCase();
}

interface ParsedCharClass {
  negated: boolean;
  chars: Set<string>;
  ranges: Array<[number, number]>;
  nextIndex: number;
}

function parseCharClass(pattern: string, start: number): ParsedCharClass | null {
  let i = start + 1;
  if (i >= pattern.length) {
    return null;
  }

  let negated = false;
  if (pattern[i] === "!" || pattern[i] === "^") {
    negated = true;
    i += 1;
  }

  const chars = new Set<string>();
  const ranges: Array<[number, number]> = [];
  let hasContent = false;

  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === "]" && hasContent) {
      return { negated, chars, ranges, nextIndex: i + 1 };
    }
    hasContent = true;
    if (i + 2 < pattern.length && pattern[i + 1] === "-" && pattern[i + 2] !== "]") {
      const startCode = ch.charCodeAt(0);
      const endCode = pattern[i + 2]!.charCodeAt(0);
      if (startCode <= endCode) {
        ranges.push([startCode, endCode]);
      } else {
        ranges.push([endCode, startCode]);
      }
      i += 3;
    } else {
      chars.add(ch);
      i += 1;
    }
  }

  return null;
}

function matchesCharClass(cc: ParsedCharClass, ch: string): boolean {
  let matched = cc.chars.has(ch);
  if (!matched) {
    const code = ch.charCodeAt(0);
    for (const [lo, hi] of cc.ranges) {
      if (code >= lo && code <= hi) {
        matched = true;
        break;
      }
    }
  }
  return cc.negated ? !matched : matched;
}

type CharGlobToken =
  | { kind: "star" }
  | { kind: "any" }
  | { kind: "char"; ch: string }
  | { kind: "class"; cc: ParsedCharClass };

function tokenizeCharGlob(pattern: string): CharGlobToken[] {
  const tokens: CharGlobToken[] = [];
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === "*") {
      // Collapse consecutive `*` so adversarial `***...***` patterns stay O(1).
      if (tokens.length === 0 || tokens[tokens.length - 1]!.kind !== "star") {
        tokens.push({ kind: "star" });
      }
      i += 1;
    } else if (ch === "?") {
      tokens.push({ kind: "any" });
      i += 1;
    } else if (ch === "[") {
      const parsed = parseCharClass(pattern, i);
      if (parsed !== null) {
        tokens.push({ kind: "class", cc: parsed });
        i = parsed.nextIndex;
      } else {
        tokens.push({ kind: "char", ch: "[" });
        i += 1;
      }
    } else {
      tokens.push({ kind: "char", ch });
      i += 1;
    }
  }
  return tokens;
}

/**
 * Iterative 2-row DP glob matcher for a single segment (`*`, `?`, `[...]`).
 * Zero recursion, zero backtracking, O(tokens * value.length) worst-case time
 * and O(value.length) space.
 */
function matchCharGlob(pattern: string, value: string, caseSensitive: boolean): boolean {
  const p = caseSensitive ? pattern : pattern.toLowerCase();
  const v = caseSensitive ? value : value.toLowerCase();
  const tokens = tokenizeCharGlob(p);
  const vLen = v.length;

  let prev = new Uint8Array(vLen + 1);
  let curr = new Uint8Array(vLen + 1);
  prev[0] = 1;

  for (const tok of tokens) {
    curr.fill(0);
    if (tok.kind === "star") {
      let seen = false;
      for (let vi = 0; vi <= vLen; vi += 1) {
        if (prev[vi] === 1) {
          seen = true;
        }
        if (seen) {
          curr[vi] = 1;
        }
      }
    } else if (tok.kind === "any") {
      for (let vi = 0; vi < vLen; vi += 1) {
        if (prev[vi] === 1) {
          curr[vi + 1] = 1;
        }
      }
    } else if (tok.kind === "char") {
      for (let vi = 0; vi < vLen; vi += 1) {
        if (prev[vi] === 1 && v[vi] === tok.ch) {
          curr[vi + 1] = 1;
        }
      }
    } else {
      for (let vi = 0; vi < vLen; vi += 1) {
        if (prev[vi] === 1 && matchesCharClass(tok.cc, v[vi]!)) {
          curr[vi + 1] = 1;
        }
      }
    }

    const tmp = prev;
    prev = curr;
    curr = tmp;
  }

  return prev[vLen] === 1;
}

/**
 * Iterative 2-row DP matcher for a single DNS host label supporting ONLY `*`
 * wildcards (case-insensitive; `?` and `[...]` are literal characters, not globs).
 */
function matchHostLabel(pattern: string, value: string): boolean {
  if (!pattern.includes("*")) {
    return pattern === value;
  }
  // Collapse consecutive `*` so adversarial `***` stays O(1)
  const parts: string[] = [];
  let i = 0;
  while (i < pattern.length) {
    if (pattern[i] === "*") {
      if (parts.length === 0 || parts[parts.length - 1] !== "*") {
        parts.push("*");
      }
      i += 1;
    } else {
      parts.push(pattern[i]!);
      i += 1;
    }
  }

  const vLen = value.length;
  let prev = new Uint8Array(vLen + 1);
  let curr = new Uint8Array(vLen + 1);
  prev[0] = 1;

  for (const tok of parts) {
    curr.fill(0);
    if (tok === "*") {
      let seen = false;
      for (let vi = 0; vi <= vLen; vi += 1) {
        if (prev[vi] === 1) {
          seen = true;
        }
        if (seen) {
          curr[vi] = 1;
        }
      }
    } else {
      for (let vi = 0; vi < vLen; vi += 1) {
        if (prev[vi] === 1 && value[vi] === tok) {
          curr[vi + 1] = 1;
        }
      }
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }

  return prev[vLen] === 1;
}

/**
 * Match a hostname against an OpenShell host pattern:
 * - Case-insensitive, `.`-delimited, trailing dots stripped
 * - `*` supported within the first label (`*.example.com`, `*-api.example.com`)
 *   or as a full non-first label (`api.*.example.com`)
 * - `**` supported as the full first label (`**.example.com`), matching 1+ labels
 */
export function matchHostPattern(pattern: string, hostname: string): boolean {
  const normPattern = normalizeHostname(pattern);
  const normHost = normalizeHostname(hostname);

  if (normPattern.length === 0 || normHost.length === 0) {
    return false;
  }
  if (normPattern === "**") {
    return true;
  }
  if (normPattern === normHost) {
    return true;
  }

  const pLabels = normPattern.split(".");
  const hLabels = normHost.split(".");

  if (pLabels.some((l) => l.length === 0) || hLabels.some((l) => l.length === 0)) {
    return false;
  }

  if (pLabels[0] === "**") {
    // `**.example.com` must match 1+ leading labels before the suffix.
    const suffix = pLabels.slice(1);
    if (hLabels.length < suffix.length + 1) {
      return false;
    }
    const offset = hLabels.length - suffix.length;
    for (let i = 0; i < suffix.length; i += 1) {
      const pSeg = suffix[i]!;
      const hSeg = hLabels[offset + i]!;
      if (pSeg === "*") {
        continue;
      }
      if (pSeg.includes("*")) {
        return false;
      }
      if (pSeg !== hSeg) {
        return false;
      }
    }
    return true;
  }

  if (pLabels.length !== hLabels.length) {
    return false;
  }

  for (let i = 0; i < pLabels.length; i += 1) {
    const pSeg = pLabels[i]!;
    const hSeg = hLabels[i]!;
    if (i === 0) {
      if (pSeg.includes("**")) {
        return false;
      }
      if (!matchHostLabel(pSeg, hSeg)) {
        return false;
      }
    } else {
      if (pSeg === "*") {
        continue;
      }
      if (pSeg.includes("*")) {
        return false;
      }
      if (pSeg !== hSeg) {
        return false;
      }
    }
  }

  return true;
}

/**
 * Match a path against an OpenShell `/`-delimited path glob using iterative
 * 2-row DP:
 * - Case-sensitive
 * - `*` matches a single non-empty segment (does not cross `/`)
 * - `**` matches one or more segments (`/repos/**` does NOT match `/repos`)
 * - Supports `?` and character classes `[...]`
 */
export function matchPathPattern(pattern: string, path: string): boolean {
  if (pattern.length === 0) {
    return false;
  }
  if (pattern === "**") {
    return path.length > 0;
  }

  const pSegs = pattern.split("/");
  const vSegs = path.split("/");
  const vLen = vSegs.length;

  let prev = new Uint8Array(vLen + 1);
  let curr = new Uint8Array(vLen + 1);
  prev[0] = 1;

  for (const pSeg of pSegs) {
    curr.fill(0);
    if (pSeg === "**") {
      // Whole-segment `**` requires >= 1 segment in vSegs.
      let seen = false;
      for (let vi = 1; vi <= vLen; vi += 1) {
        if (prev[vi - 1] === 1) {
          seen = true;
        }
        if (seen) {
          curr[vi] = 1;
        }
      }
    } else if (pSeg === "*") {
      for (let vi = 0; vi < vLen; vi += 1) {
        if (prev[vi] === 1 && vSegs[vi]!.length > 0) {
          curr[vi + 1] = 1;
        }
      }
    } else {
      for (let vi = 0; vi < vLen; vi += 1) {
        if (prev[vi] === 1 && matchCharGlob(pSeg, vSegs[vi]!, true)) {
          curr[vi + 1] = 1;
        }
      }
    }

    const tmp = prev;
    prev = curr;
    curr = tmp;
  }

  return prev[vLen] === 1;
}

/**
 * Match a request path against an endpoint selector `pathSelector`:
 * - `undefined`, `""`, `"**"`, `"/**"` match all paths
 * - `"/v1/**"` matches `"/v1"` AND descendants (`"/v1/..."`)
 * - `"*"` matches `"/"` and single-segment paths
 */
export function matchEndpointSelectorPath(pattern: string | undefined, path: string): boolean {
  if (pattern === undefined || pattern === "" || pattern === "**" || pattern === "/**") {
    return true;
  }

  if (pattern === "*") {
    if (path === "/") {
      return true;
    }
    return path.startsWith("/") && !path.slice(1).includes("/");
  }

  if (pattern.endsWith("/**")) {
    const prefix = pattern.slice(0, -3);
    if (prefix.length === 0) {
      return true;
    }
    if (matchPathPattern(prefix, path)) {
      return true;
    }
    return matchPathPattern(pattern, path);
  }

  return matchPathPattern(pattern, path);
}

type DottedGlobToken =
  | { kind: "double_star" }
  | { kind: "star" }
  | { kind: "any" }
  | { kind: "char"; ch: string }
  | { kind: "class"; cc: ParsedCharClass };

function tokenizeDottedPattern(pattern: string): DottedGlobToken[] {
  const tokens: DottedGlobToken[] = [];
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === "*" && pattern[i + 1] === "*") {
      // Collapse consecutive `**`
      if (tokens.length === 0 || tokens[tokens.length - 1]!.kind !== "double_star") {
        tokens.push({ kind: "double_star" });
      }
      i += 2;
    } else if (ch === "*") {
      if (
        tokens.length === 0 ||
        (tokens[tokens.length - 1]!.kind !== "star" &&
          tokens[tokens.length - 1]!.kind !== "double_star")
      ) {
        tokens.push({ kind: "star" });
      }
      i += 1;
    } else if (ch === "?") {
      tokens.push({ kind: "any" });
      i += 1;
    } else if (ch === "[") {
      const parsed = parseCharClass(pattern, i);
      if (parsed !== null) {
        tokens.push({ kind: "class", cc: parsed });
        i = parsed.nextIndex;
      } else {
        tokens.push({ kind: "char", ch: "[" });
        i += 1;
      }
    } else {
      tokens.push({ kind: "char", ch });
      i += 1;
    }
  }
  return tokens;
}

/**
 * Iterative 2-row DP matcher for `.`-delimited OpenShell patterns (query values,
 * GraphQL fields/operation names, MCP tool names):
 * - Case-sensitive
 * - `*` does NOT cross `.`
 * - `**` crosses `.`
 * - `?` and `[...]` match a single non-`.` character
 */
export function matchDottedPattern(pattern: string, value: string): boolean {
  if (pattern === "**") {
    return true;
  }
  if (pattern.length === 0) {
    return value.length === 0;
  }

  const tokens = tokenizeDottedPattern(pattern);
  const vLen = value.length;

  let prev = new Uint8Array(vLen + 1);
  let curr = new Uint8Array(vLen + 1);
  prev[0] = 1;

  for (const tok of tokens) {
    curr.fill(0);
    if (tok.kind === "double_star") {
      let seen = false;
      for (let vi = 0; vi <= vLen; vi += 1) {
        if (prev[vi] === 1) {
          seen = true;
        }
        if (seen) {
          curr[vi] = 1;
        }
      }
    } else if (tok.kind === "star") {
      let active = false;
      for (let vi = 0; vi <= vLen; vi += 1) {
        if (prev[vi] === 1) {
          active = true;
        }
        if (active) {
          curr[vi] = 1;
        }
        if (vi < vLen && value[vi] === ".") {
          active = false;
        }
      }
    } else if (tok.kind === "any") {
      for (let vi = 0; vi < vLen; vi += 1) {
        if (prev[vi] === 1 && value[vi] !== ".") {
          curr[vi + 1] = 1;
        }
      }
    } else if (tok.kind === "char") {
      for (let vi = 0; vi < vLen; vi += 1) {
        if (prev[vi] === 1 && value[vi] === tok.ch) {
          curr[vi + 1] = 1;
        }
      }
    } else {
      for (let vi = 0; vi < vLen; vi += 1) {
        const ch = value[vi]!;
        if (prev[vi] === 1 && ch !== "." && matchesCharClass(tok.cc, ch)) {
          curr[vi + 1] = 1;
        }
      }
    }

    const tmp = prev;
    prev = curr;
    curr = tmp;
  }

  return prev[vLen] === 1;
}

// ---------------------------------------------------------------------------
// Pre-Policy Path Normalization (CVE-2026-65092 Protection)
// ---------------------------------------------------------------------------

function isAsciiHex(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) || // 0-9
    (code >= 0x41 && code <= 0x46) || // A-F
    (code >= 0x61 && code <= 0x66) // a-f
  );
}

function hasForbiddenPathChars(str: string): boolean {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || code === 0x5c) {
      return true;
    }
  }
  return false;
}

function isEncodedHexPair(str: string, pctIndex: number, hi: number, lo: number): boolean {
  if (pctIndex + 2 >= str.length) {
    return false;
  }
  const c1 = str.charCodeAt(pctIndex + 1);
  const c2 = str.charCodeAt(pctIndex + 2);
  // Normalize ASCII uppercase A-F to lowercase a-f for comparison
  const n1 = c1 >= 0x41 && c1 <= 0x46 ? c1 + 32 : c1;
  const n2 = c2 >= 0x41 && c2 <= 0x46 ? c2 + 32 : c2;
  return n1 === hi && n2 === lo;
}

const pathTextEncoder = new TextEncoder();

/**
 * Re-encode a decoded path segment for RFC 3986 / WHATWG URL wire safety:
 * always encodes `%` -> `%25`, `/`, `\`, `?`, `#`, whitespace, control chars,
 * and non-ASCII UTF-8 bytes so assigning to `URL.pathname` can never trigger
 * secondary dot-segment (`%2e%2e` -> `..`) or `%2F` interpretation.
 */
export function encodeCanonicalPathSegment(decoded: string): string {
  const bytes = pathTextEncoder.encode(decoded);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i]!;
    const isSafePchar =
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x2d || // -
      b === 0x2e || // .
      b === 0x5f || // _
      b === 0x7e || // ~
      b === 0x21 || // !
      b === 0x24 || // $
      b === 0x26 || // &
      b === 0x27 || // '
      b === 0x28 || // (
      b === 0x29 || // )
      b === 0x2a || // *
      b === 0x2b || // +
      b === 0x2c || // ,
      b === 0x3b || // ;
      b === 0x3d || // =
      b === 0x3a || // :
      b === 0x40; // @
    if (isSafePchar) {
      out += String.fromCharCode(b);
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

function isReservedPcharByte(b: number): boolean {
  return (
    b === 0x21 || // !
    b === 0x24 || // $
    b === 0x26 || // &
    b === 0x27 || // '
    b === 0x28 || // (
    b === 0x29 || // )
    b === 0x2a || // *
    b === 0x2b || // +
    b === 0x2c || // ,
    b === 0x3b || // ;
    b === 0x3d || // =
    b === 0x3a || // :
    b === 0x40 // @
  );
}

function decodeHexDigit(code: number): number {
  if (code >= 0x30 && code <= 0x39) {
    return code - 0x30;
  }
  if (code >= 0x41 && code <= 0x46) {
    return code - 0x41 + 10;
  }
  if (code >= 0x61 && code <= 0x66) {
    return code - 0x61 + 10;
  }
  return -1;
}

function decodeAndEncodePathSegment(
  segment: string,
  preserveEncodedSlash: boolean,
): { decoded: string; encoded: string } | null {
  if (!segment.includes("%")) {
    return { decoded: segment, encoded: encodeCanonicalPathSegment(segment) };
  }

  // Validate every %XX sequence in a single linear pass
  for (let i = 0; i < segment.length; i += 1) {
    if (segment.charCodeAt(i) === 0x25) {
      if (
        i + 2 >= segment.length ||
        !isAsciiHex(segment.charCodeAt(i + 1)) ||
        !isAsciiHex(segment.charCodeAt(i + 2))
      ) {
        return null;
      }
      i += 2;
    }
  }

  // Walk linearly, preserving `%2F`/`%2f` (when allowed) verbatim in both
  // decoded and encoded output, and preserving RFC 3986 percent-encoded
  // reserved pchar bytes (such as `%3A` in AWS Bedrock model IDs) in `encoded`
  // while decoding them in `decoded` for policy matching. Every other byte
  // (including `%25` -> `%` -> `%25` and unreserved `%2e` -> `.`) goes through
  // `decodeURIComponent` + `encodeCanonicalPathSegment`.
  const decodedParts: string[] = [];
  const encodedParts: string[] = [];
  let cursor = 0;
  let i = 0;
  while (i < segment.length) {
    if (segment.charCodeAt(i) === 0x25 && i + 2 < segment.length) {
      const byte =
        (decodeHexDigit(segment.charCodeAt(i + 1)) << 4) |
        decodeHexDigit(segment.charCodeAt(i + 2));
      const isPreservedSlash = preserveEncodedSlash && byte === 0x2f;
      const isReservedPchar = isReservedPcharByte(byte);
      if (isPreservedSlash || isReservedPchar) {
        if (i > cursor) {
          try {
            const chunk = decodeURIComponent(segment.slice(cursor, i));
            decodedParts.push(chunk);
            encodedParts.push(encodeCanonicalPathSegment(chunk));
          } catch {
            return null;
          }
        }
        const lit = segment.slice(i, i + 3);
        decodedParts.push(isPreservedSlash ? lit : String.fromCharCode(byte));
        encodedParts.push(lit);
        i += 3;
        cursor = i;
        continue;
      }
      i += 3;
      continue;
    }
    i += 1;
  }

  if (cursor < segment.length) {
    try {
      const chunk = decodeURIComponent(segment.slice(cursor));
      decodedParts.push(chunk);
      encodedParts.push(encodeCanonicalPathSegment(chunk));
    } catch {
      return null;
    }
  }

  return { decoded: decodedParts.join(""), encoded: encodedParts.join("") };
}

/**
 * Collapse dot segments (`.`, `..`, `%2e`, `%2e%2e`) and duplicate slashes
 * without rejecting `%2F`, used solely to match an endpoint `pathSelector`
 * accurately when strict path normalization rejects a segment.
 */
export function normalizeDotSegmentsOnly(rawPathname: string): string {
  const input = rawPathname.length === 0 ? "/" : rawPathname;
  const trailingSlash = input.length > 1 && input.endsWith("/");
  const rawSegments = input.split("/");
  const stack: string[] = [];

  for (let i = 1; i < rawSegments.length; i += 1) {
    const seg = rawSegments[i]!;
    if (seg.length === 0) {
      continue;
    }
    const lower = seg.toLowerCase();
    if (lower === "." || lower === "%2e") {
      continue;
    }
    if (lower === ".." || lower === ".%2e" || lower === "%2e." || lower === "%2e%2e") {
      if (stack.length > 0) {
        stack.pop();
      }
      continue;
    }
    stack.push(seg);
  }

  if (stack.length === 0) {
    return "/";
  }
  return `/${stack.join("/")}${trailingSlash ? "/" : ""}`;
}

/**
 * Canonicalize an HTTP request pathname BEFORE policy evaluation (CVE-2026-65092):
 * - Rejects NUL bytes, ASCII control chars, and backslashes (raw or `%00`/`%5C`)
 * - Rejects `%2F`/`%2f` unless `allowEncodedSlash` is `true`
 * - Decodes percent-encoded segments (including `%2e`/`%2E`) before collapsing
 *   `.` and `..` traversal segments
 * - Collapses duplicate slashes (`//` -> `/`)
 * - Emits both `path` (canonical decoded form for policy rules) and `encodedPath`
 *   (wire-safe percent-encoded form immune to secondary WHATWG `URL` decoding)
 */
export function normalizeRequestPath(
  rawPathname: string,
  allowEncodedSlash: boolean,
): { ok: true; path: string; encodedPath: string } | { ok: false; reason: string } {
  const input = rawPathname.length === 0 ? "/" : rawPathname;

  if (!input.startsWith("/")) {
    return { ok: false, reason: "request-target path must start with '/'" };
  }

  if (hasForbiddenPathChars(input)) {
    return {
      ok: false,
      reason: "request-target contains forbidden control or backslash characters",
    };
  }

  // Linear scan for `%00`, `%5c`, and (when disallowed) `%2f`
  for (let i = 0; i < input.length; i += 1) {
    if (input.charCodeAt(i) === 0x25) {
      if (isEncodedHexPair(input, i, 0x30, 0x30) || isEncodedHexPair(input, i, 0x35, 0x63)) {
        return {
          ok: false,
          reason: "request-target contains forbidden control or backslash characters",
        };
      }
      if (!allowEncodedSlash && isEncodedHexPair(input, i, 0x32, 0x66)) {
        return {
          ok: false,
          reason: "request-target contains an encoded '/' (%2F)",
        };
      }
    }
  }

  const trailingSlash = input.length > 1 && input.endsWith("/");
  const rawSegments = input.split("/");
  const decodedStack: string[] = [];
  const encodedStack: string[] = [];

  for (let i = 1; i < rawSegments.length; i += 1) {
    const rawSeg = rawSegments[i]!;
    if (rawSeg.length === 0) {
      continue;
    }

    const seg = decodeAndEncodePathSegment(rawSeg, allowEncodedSlash);
    if (seg === null) {
      return {
        ok: false,
        reason: "request-target contains malformed percent-encoding",
      };
    }

    if (hasForbiddenPathChars(seg.decoded)) {
      return {
        ok: false,
        reason: "decoded request-target contains forbidden characters",
      };
    }

    if (seg.decoded === ".") {
      continue;
    }
    if (seg.decoded === "..") {
      if (decodedStack.length > 0) {
        decodedStack.pop();
        encodedStack.pop();
      }
      continue;
    }

    decodedStack.push(seg.decoded);
    encodedStack.push(seg.encoded);
  }

  if (decodedStack.length === 0) {
    return { ok: true, path: "/", encodedPath: "/" };
  }

  const suffix = trailingSlash ? "/" : "";
  return {
    ok: true,
    path: `/${decodedStack.join("/")}${suffix}`,
    encodedPath: `/${encodedStack.join("/")}${suffix}`,
  };
}

// ---------------------------------------------------------------------------
// IPv4 / IPv6 Parsing, CIDR Matching, SSRF & Control-Plane Port Guards
// ---------------------------------------------------------------------------

function isAllAsciiDigits(str: string): boolean {
  if (str.length === 0) {
    return false;
  }
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x30 || code > 0x39) {
      return false;
    }
  }
  return true;
}

function isAllAsciiHex(str: string): boolean {
  if (str.length === 0) {
    return false;
  }
  for (let i = 0; i < str.length; i += 1) {
    if (!isAsciiHex(str.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

/**
 * Parse a strict dotted-quad IPv4 address into a 32-bit unsigned bigint.
 */
export function parseIpv4(ip: string): bigint | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) {
    return null;
  }
  let result = 0n;
  for (const part of parts) {
    if (part.length === 0 || part.length > 3 || !isAllAsciiDigits(part)) {
      return null;
    }
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) {
      return null;
    }
    result = (result << 8n) | BigInt(num);
  }
  return result;
}

/**
 * Parse an IPv6 address (supporting `::`, optional `[...]` brackets, optional
 * `%zone`, and embedded IPv4 suffix such as `::ffff:127.0.0.1`) into a 128-bit
 * unsigned bigint.
 */
export function parseIpv6(rawIp: string): bigint | null {
  let ip = rawIp.trim();
  if (ip.startsWith("[") && ip.endsWith("]")) {
    ip = ip.slice(1, -1);
  }
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx !== -1) {
    ip = ip.slice(0, zoneIdx);
  }
  if (!ip.includes(":")) {
    return null;
  }

  // Handle embedded IPv4 suffix (e.g., `::ffff:127.0.0.1`)
  const lastColon = ip.lastIndexOf(":");
  const tail = ip.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4(tail);
    if (v4 === null) {
      return null;
    }
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = ip.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  let groups: string[];
  if (doubleColonParts.length === 2) {
    const leftRaw = doubleColonParts[0]!;
    const rightRaw = doubleColonParts[1]!;
    const left = leftRaw.length > 0 ? leftRaw.split(":") : [];
    const right = rightRaw.length > 0 ? rightRaw.split(":") : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return null;
    }
    groups = [...left, ...Array.from({ length: missing }, () => "0"), ...right];
  } else {
    groups = ip.split(":");
    if (groups.length !== 8) {
      return null;
    }
  }

  let result = 0n;
  for (const grp of groups) {
    if (grp.length === 0 || grp.length > 4 || !isAllAsciiHex(grp)) {
      return null;
    }
    result = (result << 16n) | BigInt(parseInt(grp, 16));
  }
  return result;
}

/**
 * Return `true` when `host` is a valid IPv4 or IPv6 literal.
 */
export function isIpLiteral(host: string): boolean {
  return parseIpv4(host) !== null || parseIpv6(host) !== null;
}

/**
 * Check whether an IPv4 or IPv6 address falls within a CIDR block (or exact IP).
 */
export function isIpInCidr(ip: string, cidr: string): boolean {
  const slashIdx = cidr.indexOf("/");
  const netStr = slashIdx === -1 ? cidr.trim() : cidr.slice(0, slashIdx).trim();
  const prefixStr = slashIdx === -1 ? null : cidr.slice(slashIdx + 1).trim();

  const ipV4 = parseIpv4(ip);
  const netV4 = parseIpv4(netStr);
  if (ipV4 !== null && netV4 !== null) {
    if (prefixStr !== null && !isAllAsciiDigits(prefixStr)) {
      return false;
    }
    const prefix = prefixStr === null ? 32 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      return false;
    }
    if (prefix === 0) {
      return true;
    }
    const shift = BigInt(32 - prefix);
    return ipV4 >> shift === netV4 >> shift;
  }

  const ipV6 = parseIpv6(ip);
  const netV6 = parseIpv6(netStr);
  if (ipV6 !== null && netV6 !== null) {
    if (prefixStr !== null && !isAllAsciiDigits(prefixStr)) {
      return false;
    }
    const prefix = prefixStr === null ? 128 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
      return false;
    }
    if (prefix === 0) {
      return true;
    }
    const shift = BigInt(128 - prefix);
    return ipV6 >> shift === netV6 >> shift;
  }

  return false;
}

/**
 * Check if an IP address falls in OpenShell's always-blocked SSRF ranges:
 * - IPv4: `127.0.0.0/8`, `169.254.0.0/16`, `0.0.0.0/8`
 * - IPv6: `::1/128`, `fe80::/10`, `::/128`
 * - IPv4-mapped IPv6 (`::ffff:0:0/96`) mapping to any blocked IPv4 range
 */
export function isAlwaysBlockedIp(ip: string): boolean {
  const v4 = parseIpv4(ip);
  if (v4 !== null) {
    return ALWAYS_BLOCKED_IPV4_CIDRS.some((cidr) => isIpInCidr(ip, cidr));
  }

  const v6 = parseIpv6(ip);
  if (v6 !== null) {
    if (ALWAYS_BLOCKED_IPV6_CIDRS.some((cidr) => isIpInCidr(ip, cidr))) {
      return true;
    }
    // Check IPv4-mapped IPv6 (`::ffff:0:0/96`)
    if (v6 >> 32n === 0xffffn) {
      const embedded = v6 & 0xffffffffn;
      const mappedIpv4 = [
        Number((embedded >> 24n) & 0xffn),
        Number((embedded >> 16n) & 0xffn),
        Number((embedded >> 8n) & 0xffn),
        Number(embedded & 0xffn),
      ].join(".");
      return ALWAYS_BLOCKED_IPV4_CIDRS.some((cidr) => isIpInCidr(mappedIpv4, cidr));
    }
  }

  return false;
}

/**
 * Return `true` if `port` is a blocked Kubernetes / etcd control-plane port:
 * `2379`, `2380`, `6443`, `10250`, `10255`.
 */
export function isBlockedControlPlanePort(port: number): boolean {
  return BLOCKED_CONTROL_PLANE_PORTS.has(port);
}
