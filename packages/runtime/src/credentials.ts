// SPDX-License-Identifier: Apache-2.0

/**
 * Strictly linear-time OpenShell credential placeholder parsing & resolution,
 * endpoint & placement authorization against `BoundCredentialIr`,
 * `BodyPlaceholderGuard`, CWE-113 header-injection validation, and pure
 * WebCrypto (`crypto.subtle`) AWS SigV4 proxy re-signing.
 *
 * Zero runtime dependencies; zero backtracking regexes.
 */

import type { BoundCredentialIr, CredentialSigningIr, EndpointIr } from "./ir.js";
import { encodeCanonicalPathSegment, normalizeHostname } from "./match.js";

export const PLACEHOLDER_PREFIX = "openshell:resolve:env:";
export const PROVIDER_ALIAS_MARKER = "OPENSHELL-RESOLVE-ENV-";
export const MAX_REWRITE_BODY_BYTES = 262_144; // 256 KiB
export const MAX_BODY_TOKEN_BYTES = 4096;
export const MAX_SIGV4_BODY_BYTES = 10 * 1024 * 1024; // 10 MiB

const textEncoder = new TextEncoder();

export type SecretResolver = (
  secretName: string,
) => string | undefined | Promise<string | undefined>;

export interface ParsedPlaceholder {
  raw: string;
  format: "canonical" | "revision" | "stable" | "alias";
  envKey: string;
  revision?: number;
  stableHandle?: string;
  aliasPrefix?: string;
}

function isAsciiLetter(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function isAsciiAlnum(code: number): boolean {
  return isAsciiLetter(code) || isAsciiDigit(code);
}

function isEnvKeyChar(code: number): boolean {
  return isAsciiAlnum(code) || code === 0x5f; // _
}

function isValidEnvKey(str: string): boolean {
  if (str.length === 0) {
    return false;
  }
  const first = str.charCodeAt(0);
  if (!isAsciiLetter(first) && first !== 0x5f) {
    return false;
  }
  for (let i = 1; i < str.length; i += 1) {
    if (!isEnvKeyChar(str.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

function isValidAliasPrefix(str: string): boolean {
  for (let i = 0; i < str.length; i += 1) {
    const c = str.charCodeAt(i);
    if (
      !isAsciiAlnum(c) &&
      c !== 0x5f && // _
      c !== 0x2e && // .
      c !== 0x3a && // :
      c !== 0x2d // -
    ) {
      return false;
    }
  }
  return true;
}

function parseSuffixPayload(
  suffix: string,
): { envKey: string; revision?: number; stableHandle?: string } | null {
  if (suffix.length === 0) {
    return null;
  }

  // Try `v<digits>_<ENV_KEY>`
  if (suffix.charCodeAt(0) === 0x76) {
    const underscore = suffix.indexOf("_", 1);
    if (underscore > 1) {
      let allDigits = true;
      for (let i = 1; i < underscore; i += 1) {
        if (!isAsciiDigit(suffix.charCodeAt(i))) {
          allDigits = false;
          break;
        }
      }
      if (allDigits) {
        const keyPart = suffix.slice(underscore + 1);
        if (isValidEnvKey(keyPart)) {
          return {
            envKey: keyPart,
            revision: Number(suffix.slice(1, underscore)),
          };
        }
      }
    }
  }

  // Try `s<alnum+>_<ENV_KEY>`
  if (suffix.charCodeAt(0) === 0x73) {
    const underscore = suffix.indexOf("_", 1);
    if (underscore > 1) {
      let allAlnum = true;
      for (let i = 1; i < underscore; i += 1) {
        if (!isAsciiAlnum(suffix.charCodeAt(i))) {
          allAlnum = false;
          break;
        }
      }
      if (allAlnum) {
        const keyPart = suffix.slice(underscore + 1);
        if (isValidEnvKey(keyPart)) {
          return {
            envKey: keyPart,
            stableHandle: suffix.slice(1, underscore),
          };
        }
      }
    }
  }

  // Plain `<ENV_KEY>`
  if (isValidEnvKey(suffix)) {
    return { envKey: suffix };
  }
  return null;
}

/**
 * Strictly O(N) parser for all 4 OpenShell placeholder token formats:
 * 1. `openshell:resolve:env:<KEY>`
 * 2. `openshell:resolve:env:v<REV>_<KEY>`
 * 3. `openshell:resolve:env:s<HANDLE>_<KEY>`
 * 4. `<prefix>OPENSHELL-RESOLVE-ENV-<KEY|v<REV>_KEY|s<HANDLE>_KEY>`
 */
export function parsePlaceholderToken(token: string): ParsedPlaceholder | null {
  if (token.startsWith(PLACEHOLDER_PREFIX)) {
    const suffix = token.slice(PLACEHOLDER_PREFIX.length);
    const parsed = parseSuffixPayload(suffix);
    if (!parsed) {
      return null;
    }
    if (parsed.revision !== undefined) {
      return {
        raw: token,
        format: "revision",
        envKey: parsed.envKey,
        revision: parsed.revision,
      };
    }
    if (parsed.stableHandle !== undefined) {
      return {
        raw: token,
        format: "stable",
        envKey: parsed.envKey,
        stableHandle: parsed.stableHandle,
      };
    }
    return {
      raw: token,
      format: "canonical",
      envKey: parsed.envKey,
    };
  }

  const aliasIdx = token.indexOf(PROVIDER_ALIAS_MARKER);
  if (aliasIdx !== -1) {
    const prefix = token.slice(0, aliasIdx);
    if (!isValidAliasPrefix(prefix)) {
      return null;
    }
    const suffix = token.slice(aliasIdx + PROVIDER_ALIAS_MARKER.length);
    const parsed = parseSuffixPayload(suffix);
    if (!parsed) {
      return null;
    }
    return {
      raw: token,
      format: "alias",
      envKey: parsed.envKey,
      ...(prefix.length > 0 ? { aliasPrefix: prefix } : {}),
      ...(parsed.revision !== undefined ? { revision: parsed.revision } : {}),
      ...(parsed.stableHandle !== undefined ? { stableHandle: parsed.stableHandle } : {}),
    };
  }

  return null;
}

/**
 * CWE-113 header-injection guard: reject resolved secrets containing CR, LF,
 * or NUL characters in strictly linear time.
 */
export function validateResolvedSecret(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c === 0x0d || c === 0x0a || c === 0x00) {
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Strictly Linear-Time Marker Scanner & BodyPlaceholderGuard
// ---------------------------------------------------------------------------

function isTokenStopCode(code: number): boolean {
  if (code <= 0x20 || code === 0x7f) {
    return true;
  }
  switch (code) {
    case 0x22: // "
    case 0x27: // '
    case 0x60: // `
    case 0x2c: // ,
    case 0x3b: // ;
    case 0x7b: // {
    case 0x7d: // }
    case 0x5b: // [
    case 0x5d: // ]
    case 0x28: // (
    case 0x29: // )
    case 0x3c: // <
    case 0x3e: // >
    case 0x2f: // /
    case 0x3f: // ?
    case 0x23: // #
    case 0x26: // &
    case 0x5c: // \
      return true;
    default:
      return false;
  }
}

function isAliasPrefixCode(code: number): boolean {
  return (
    isAsciiAlnum(code) ||
    code === 0x5f || // _
    code === 0x2e || // .
    code === 0x2d // -
  );
}

function isAsciiHexByte(code: number): number {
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

interface SparseDecodedAscii {
  text: string;
  escDecodedIdx: number[];
  decodedPercent: boolean;
}

function decodePrintableAsciiPercentPass(input: string): SparseDecodedAscii | null {
  let pct = input.indexOf("%");
  if (pct === -1) {
    return null;
  }

  let cursor = 0;
  let decodedLen = 0;
  let decodedPercent = false;
  const chunks: string[] = [];
  const escDecodedIdx: number[] = [];

  while (pct !== -1) {
    if (pct + 2 < input.length) {
      const hi = isAsciiHexByte(input.charCodeAt(pct + 1));
      const lo = isAsciiHexByte(input.charCodeAt(pct + 2));
      if (hi !== -1 && lo !== -1) {
        const byte = (hi << 4) | lo;
        if (byte >= 0x20 && byte <= 0x7e) {
          if (byte === 0x25) {
            decodedPercent = true;
          }
          if (pct > cursor) {
            const seg = input.slice(cursor, pct);
            chunks.push(seg);
            decodedLen += seg.length;
          }
          escDecodedIdx.push(decodedLen);
          chunks.push(String.fromCharCode(byte));
          decodedLen += 1;
          cursor = pct + 3;
          pct = input.indexOf("%", cursor);
          continue;
        }
      }
    }
    pct = input.indexOf("%", pct + 1);
  }

  if (escDecodedIdx.length === 0) {
    return null;
  }
  if (cursor < input.length) {
    chunks.push(input.slice(cursor));
  }
  return { text: chunks.join(""), escDecodedIdx, decodedPercent };
}

function countEscapesBeforeIdx(escDecodedIdx: readonly number[], target: number): number {
  let lo = 0;
  let hi = escDecodedIdx.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (escDecodedIdx[mid]! < target) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

function hasDecodedMarkerTouchingEscape(
  decoded: SparseDecodedAscii,
  requireEscapeOverlap: boolean,
): boolean {
  const lower = decoded.text.toLowerCase();
  const needles = ["openshell:resolve:env:", "openshell-resolve-env-"] as const;
  for (const needle of needles) {
    let pos = lower.indexOf(needle);
    while (pos !== -1) {
      if (!requireEscapeOverlap) {
        return true;
      }
      const beforeStart = countEscapesBeforeIdx(decoded.escDecodedIdx, pos);
      const beforeEnd = countEscapesBeforeIdx(decoded.escDecodedIdx, pos + needle.length);
      if (beforeEnd > beforeStart) {
        return true;
      }
      pos = lower.indexOf(needle, pos + 1);
    }
  }
  return false;
}

/**
 * Strictly linear O(N) detector for ANY percent-encoded OpenShell credential
 * marker (full, partial, letter-encoded `%XX`, or double-encoded `%25XX`
 * variants of `openshell:resolve:env:` or `OPENSHELL-RESOLVE-ENV-`), with zero
 * false positives when unrelated `%20` escapes coexist with raw placeholders.
 */
export function hasPercentEncodedMarker(text: string): boolean {
  if (!text.includes("%")) {
    return false;
  }
  const pass1 = decodePrintableAsciiPercentPass(text);
  if (pass1 === null) {
    return false;
  }
  if (hasDecodedMarkerTouchingEscape(pass1, true)) {
    return true;
  }
  if (pass1.decodedPercent) {
    const pass2 = decodePrintableAsciiPercentPass(pass1.text);
    if (pass2 !== null && hasDecodedMarkerTouchingEscape(pass2, true)) {
      return true;
    }
  }
  return false;
}

function buildIssuedPlaceholderMap(
  credentials: readonly BoundCredentialIr[],
): Map<string, BoundCredentialIr> {
  const map = new Map<string, BoundCredentialIr>();
  for (const cred of credentials) {
    if (cred.placeholder) {
      map.set(cred.placeholder, cred);
    }
    if (cred.aliasPlaceholder) {
      map.set(cred.aliasPlaceholder, cred);
    }
  }
  return map;
}

interface FoundMarker {
  raw: string;
  start: number;
  end: number;
  credential?: BoundCredentialIr;
  malformed?: boolean;
  tooLong?: boolean;
}

function isIssuedRightBoundary(code: number): boolean {
  return code === -1 || isTokenStopCode(code) || code === 0x3a; // `:` separates Basic user:pass
}

function scanGapForNonIssuedMarkers(
  text: string,
  gapStart: number,
  gapEnd: number,
  out: FoundMarker[],
  stopOnInvalid: boolean,
): boolean {
  if (gapEnd - gapStart < PROVIDER_ALIAS_MARKER.length) {
    return false;
  }

  const canonStarts: number[] = [];
  const canonEnds: number[] = [];
  let canonIdx = text.indexOf(PLACEHOLDER_PREFIX, gapStart);
  while (canonIdx !== -1 && canonIdx + PLACEHOLDER_PREFIX.length <= gapEnd) {
    let end = canonIdx + PLACEHOLDER_PREFIX.length;
    while (end < gapEnd && !isTokenStopCode(text.charCodeAt(end))) {
      end += 1;
    }
    canonStarts.push(canonIdx);
    canonEnds.push(end);
    canonIdx = text.indexOf(PLACEHOLDER_PREFIX, end);
  }

  const aliasStarts: number[] = [];
  const aliasEnds: number[] = [];
  let aliasIdx = text.indexOf(PROVIDER_ALIAS_MARKER, gapStart);
  while (aliasIdx !== -1 && aliasIdx + PROVIDER_ALIAS_MARKER.length <= gapEnd) {
    let start = aliasIdx;
    while (start > gapStart && isAliasPrefixCode(text.charCodeAt(start - 1))) {
      start -= 1;
    }
    let end = aliasIdx + PROVIDER_ALIAS_MARKER.length;
    while (end < gapEnd && !isTokenStopCode(text.charCodeAt(end))) {
      end += 1;
    }
    aliasStarts.push(start);
    aliasEnds.push(end);
    aliasIdx = text.indexOf(PROVIDER_ALIAS_MARKER, end);
  }

  let ci = 0;
  let ai = 0;
  let cursor = gapStart;
  while (ci < canonStarts.length || ai < aliasStarts.length) {
    let start: number;
    let end: number;
    if (ai >= aliasStarts.length) {
      start = canonStarts[ci]!;
      end = canonEnds[ci]!;
      ci += 1;
    } else if (ci >= canonStarts.length) {
      start = aliasStarts[ai]!;
      end = aliasEnds[ai]!;
      ai += 1;
    } else {
      const cs = canonStarts[ci]!;
      const ce = canonEnds[ci]!;
      const as = aliasStarts[ai]!;
      const ae = aliasEnds[ai]!;
      if (cs < as || (cs === as && ce >= ae)) {
        start = cs;
        end = ce;
        ci += 1;
      } else {
        start = as;
        end = ae;
        ai += 1;
      }
    }

    if (start < cursor) {
      continue;
    }
    cursor = end;

    const charLen = end - start;
    if (charLen > MAX_BODY_TOKEN_BYTES) {
      out.push({ raw: "", start, end, tooLong: true });
      if (stopOnInvalid) {
        return true;
      }
      continue;
    }
    const raw = text.slice(start, end);
    if (
      charLen * 3 > MAX_BODY_TOKEN_BYTES &&
      textEncoder.encode(raw).byteLength > MAX_BODY_TOKEN_BYTES
    ) {
      out.push({ raw, start, end, tooLong: true });
      if (stopOnInvalid) {
        return true;
      }
      continue;
    }
    const parsed = parsePlaceholderToken(raw);
    out.push({
      raw,
      start,
      end,
      malformed: parsed === null,
    });
    if (stopOnInvalid) {
      return true;
    }
  }

  return false;
}

function findMarkersInString(
  text: string,
  issuedMap: Map<string, BoundCredentialIr>,
  stopOnInvalid = false,
): FoundMarker[] {
  if (!text.includes(PLACEHOLDER_PREFIX) && !text.includes(PROVIDER_ALIAS_MARKER)) {
    return [];
  }

  // 1. Collect all exact issued placeholder matches with strict token boundaries.
  const rawIssued: FoundMarker[] = [];
  for (const [token, cred] of issuedMap.entries()) {
    const isAlias = !token.startsWith(PLACEHOLDER_PREFIX);
    let idx = text.indexOf(token);
    while (idx !== -1) {
      const end = idx + token.length;
      const nextCode = end < text.length ? text.charCodeAt(end) : -1;
      const prevCode = idx > 0 ? text.charCodeAt(idx - 1) : -1;
      const leftOk = !isAlias || prevCode === -1 || !isAliasPrefixCode(prevCode);
      const rightOk = isIssuedRightBoundary(nextCode);
      if (leftOk && rightOk) {
        rawIssued.push({
          raw: token,
          start: idx,
          end,
          credential: cred,
        });
      }
      idx = text.indexOf(token, idx + 1);
    }
  }

  // Select non-overlapping issued hits in a single sweep (longest first on ties).
  rawIssued.sort((a, b) => a.start - b.start || b.end - a.end);
  const issued: FoundMarker[] = [];
  let issuedCursor = 0;
  for (const hit of rawIssued) {
    if (hit.start >= issuedCursor) {
      issued.push(hit);
      issuedCursor = hit.end;
    }
  }

  // 2. Scan every uncovered gap between issued placeholders in strictly linear O(N) time.
  // Scanning gaps bounded by issued intervals prevents non-stop-code delimiters (such as
  // `:`, `=`, `.`, `-`) from merging adjacent unknown/malformed/oversized markers into an
  // issued hit and swallowing them.
  const found: FoundMarker[] = [];
  let gapStart = 0;
  for (const hit of issued) {
    if (scanGapForNonIssuedMarkers(text, gapStart, hit.start, found, stopOnInvalid)) {
      return found;
    }
    found.push(hit);
    gapStart = hit.end;
  }
  scanGapForNonIssuedMarkers(text, gapStart, text.length, found, stopOnInvalid);

  return found;
}

export interface BodyPlaceholderScanResult {
  ok: boolean;
  reason?: string;
  findingUid?: "openshell.credentials.traffic_uninspectable";
  validPlaceholdersFound: number;
}

/**
 * `BodyPlaceholderGuard` semantics (when `requestBodyCredentialRewrite` is `false`):
 * - Valid issued placeholders are permitted and left literal (NEVER resolved).
 * - Unknown, stale, malformed, overly long (`> 4096` bytes), or percent-encoded
 *   markers fail closed with `openshell.credentials.traffic_uninspectable`.
 */
export function scanBodyPlaceholders(
  bodyText: string,
  credentials: readonly BoundCredentialIr[],
): BodyPlaceholderScanResult {
  const issuedMap = buildIssuedPlaceholderMap(credentials);
  const markers = findMarkersInString(bodyText, issuedMap, true);
  let validCount = 0;

  for (const marker of markers) {
    if (marker.tooLong) {
      return {
        ok: false,
        reason: "token_too_long",
        findingUid: "openshell.credentials.traffic_uninspectable",
        validPlaceholdersFound: 0,
      };
    }
    if (marker.malformed) {
      return {
        ok: false,
        reason: "invalid_token",
        findingUid: "openshell.credentials.traffic_uninspectable",
        validPlaceholdersFound: 0,
      };
    }
    if (!marker.credential) {
      return {
        ok: false,
        reason: "known_unavailable",
        findingUid: "openshell.credentials.traffic_uninspectable",
        validPlaceholdersFound: 0,
      };
    }
    validCount += 1;
  }

  if (hasPercentEncodedMarker(bodyText)) {
    return {
      ok: false,
      reason: "encoded_token",
      findingUid: "openshell.credentials.traffic_uninspectable",
      validPlaceholdersFound: 0,
    };
  }

  return {
    ok: true,
    validPlaceholdersFound: validCount,
  };
}

// ---------------------------------------------------------------------------
// Endpoint & Placement Authorization Checks
// ---------------------------------------------------------------------------

/**
 * Verify that `cred` is authorized to be resolved for `endpoint` using the
 * pre-compiled `BoundCredentialIr.boundEndpointIds` and endpointless binding.
 */
export function isCredentialAuthorizedForEndpoint(
  cred: BoundCredentialIr,
  endpoint: EndpointIr,
): boolean {
  if (cred.boundEndpointIds.includes(endpoint.id)) {
    return true;
  }
  if (cred.endpointless && endpoint.credentialBindingProvider === cred.providerId) {
    return true;
  }
  return false;
}

type PlacementSurface =
  | { kind: "header"; headerName: string; headerValue: string; isBasicAuth: boolean }
  | { kind: "query"; paramName: string }
  | { kind: "path"; fullPath: string; placeholder: string }
  | { kind: "body" };

function hasBearerSchemePrefix(headerValue: string): boolean {
  const trimmed = headerValue.trim();
  if (trimmed.length < 7) {
    return false;
  }
  const scheme = trimmed.slice(0, 6).toLowerCase();
  const sep = trimmed.charCodeAt(6);
  return scheme === "bearer" && (sep === 0x20 || sep === 0x09);
}

function extractBasicAuthBase64(headerValue: string): string | null {
  const trimmed = headerValue.trim();
  if (trimmed.length < 7) {
    return null;
  }
  const scheme = trimmed.slice(0, 5).toLowerCase();
  const sep = trimmed.charCodeAt(5);
  if (scheme !== "basic" || (sep !== 0x20 && sep !== 0x09)) {
    return null;
  }
  let idx = 6;
  while (
    idx < trimmed.length &&
    (trimmed.charCodeAt(idx) === 0x20 || trimmed.charCodeAt(idx) === 0x09)
  ) {
    idx += 1;
  }
  const payload = trimmed.slice(idx);
  if (payload.length === 0) {
    return null;
  }
  for (let i = 0; i < payload.length; i += 1) {
    const c = payload.charCodeAt(i);
    if (!isAsciiAlnum(c) && c !== 0x2b && c !== 0x2f && c !== 0x3d) {
      return null;
    }
  }
  return payload;
}

function isPlacementAuthorized(
  cred: BoundCredentialIr,
  surface: PlacementSurface,
  endpoint: EndpointIr,
): boolean {
  const style = cred.authStyle;

  if (surface.kind === "body") {
    if (!endpoint.requestBodyCredentialRewrite) {
      return false;
    }
    return style === "default_authorization";
  }

  if (style === "default_authorization") {
    return surface.kind === "header" && surface.headerName.toLowerCase() === "authorization";
  }

  if (style === "bearer") {
    if (surface.kind !== "header" || surface.isBasicAuth) {
      return false;
    }
    const expectedHeader = (cred.headerName ?? "authorization").toLowerCase();
    if (surface.headerName.toLowerCase() !== expectedHeader) {
      return false;
    }
    if (expectedHeader === "authorization") {
      return hasBearerSchemePrefix(surface.headerValue);
    }
    return true;
  }

  if (style === "basic") {
    if (surface.kind !== "header" || !surface.isBasicAuth) {
      return false;
    }
    const expectedHeader = (cred.headerName ?? "authorization").toLowerCase();
    return surface.headerName.toLowerCase() === expectedHeader;
  }

  if (style === "header") {
    if (surface.kind !== "header" || surface.isBasicAuth) {
      return false;
    }
    const expectedHeader = (cred.headerName ?? "authorization").toLowerCase();
    return surface.headerName.toLowerCase() === expectedHeader;
  }

  if (style === "query") {
    return (
      surface.kind === "query" &&
      cred.queryParam !== undefined &&
      surface.paramName === cred.queryParam
    );
  }

  if (style === "path" || style === "path_subtree") {
    if (surface.kind !== "path" || !cred.pathTemplate) {
      return false;
    }
    const expanded = cred.pathTemplate.replace("{credential}", surface.placeholder);
    if (style === "path") {
      return surface.fullPath === expanded;
    }
    const prefix = expanded.endsWith("/") ? expanded : `${expanded}/`;
    return surface.fullPath === expanded || surface.fullPath.startsWith(prefix);
  }

  return false;
}

// ---------------------------------------------------------------------------
// Base64 Web-Standard Helpers
// ---------------------------------------------------------------------------

function decodeBase64Utf8(encoded: string): string | null {
  try {
    const binary = atob(encoded.trim());
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function encodeBase64Utf8(text: string): string {
  const bytes = textEncoder.encode(text);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function isRewritableBodyContentType(contentType: string | null): boolean {
  if (!contentType) {
    return true;
  }
  const lower = contentType.split(";")[0]!.trim().toLowerCase();
  return (
    lower === "application/json" ||
    lower.endsWith("+json") ||
    lower === "application/x-www-form-urlencoded" ||
    lower.startsWith("text/")
  );
}

// ---------------------------------------------------------------------------
// Request Credential Resolution Engine
// ---------------------------------------------------------------------------

export interface ResolveCredentialsInput {
  url: URL;
  normalizedPath: string;
  headers: Headers;
  bodyText?: string;
  bodyBytesLength?: number;
  endpoint: EndpointIr;
  /** All equally specific matched endpoints (defaults to `[endpoint]`). */
  authorizedEndpoints?: readonly EndpointIr[];
  credentials: readonly BoundCredentialIr[];
  /** Credentials handled by a Cloudflare Federated OIDC binding (validated before stripping). */
  federatedCredentials?: readonly BoundCredentialIr[];
  resolveSecret: SecretResolver;
}

export type ResolveCredentialsResult =
  | {
      ok: true;
      url: URL;
      headers: Headers;
      bodyText?: string;
      bodyModified: boolean;
      resolvedCredentials: BoundCredentialIr[];
      resolvedPathSlots: string[];
      resolvedSecretValues: string[];
    }
  | {
      ok: false;
      status: number;
      errorCode: string;
      message: string;
      findingUid?:
        | "openshell.provider_credential.endpoint_mismatch"
        | "openshell.provider_credential.placement_mismatch"
        | "openshell.credentials.traffic_uninspectable";
      surface?: string;
      credentialProvider?: string;
    };

function validatePathSecret(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (
      c <= 0x20 ||
      c === 0x7f ||
      c === 0x2f || // /
      c === 0x5c || // \
      c === 0x3f || // ?
      c === 0x23 || // #
      c === 0x25 // %
    ) {
      return false;
    }
  }
  return true;
}

function encodeReplacedPathForWire(replacedPath: string, preserveEncodedSlash: boolean): string {
  const trailingSlash = replacedPath.length > 1 && replacedPath.endsWith("/");
  const segments = replacedPath.split("/");
  const encodedSegs: string[] = [];

  for (let i = 1; i < segments.length; i += 1) {
    const seg = segments[i]!;
    if (seg.length === 0) {
      continue;
    }
    if (!preserveEncodedSlash || !seg.includes("%")) {
      encodedSegs.push(encodeCanonicalPathSegment(seg));
      continue;
    }
    let out = "";
    let cursor = 0;
    let idx = 0;
    while (idx < seg.length) {
      if (
        seg.charCodeAt(idx) === 0x25 &&
        idx + 2 < seg.length &&
        seg.charCodeAt(idx + 1) === 0x32 &&
        (seg.charCodeAt(idx + 2) === 0x46 || seg.charCodeAt(idx + 2) === 0x66)
      ) {
        if (idx > cursor) {
          out += encodeCanonicalPathSegment(seg.slice(cursor, idx));
        }
        out += seg.slice(idx, idx + 3);
        idx += 3;
        cursor = idx;
      } else {
        idx += 1;
      }
    }
    if (cursor < seg.length) {
      out += encodeCanonicalPathSegment(seg.slice(cursor));
    }
    encodedSegs.push(out);
  }

  if (encodedSegs.length === 0) {
    return "/";
  }
  return `/${encodedSegs.join("/")}${trailingSlash ? "/" : ""}`;
}

type CredFailure = Extract<ResolveCredentialsResult, { ok: false }>;

function encodedMarkerFailure(surfaceLabel: string): CredFailure {
  return {
    ok: false,
    status: 403,
    errorCode: "traffic_uninspectable",
    message: "Percent-encoded credential placeholder marker is not allowed",
    findingUid: "openshell.credentials.traffic_uninspectable",
    surface: surfaceLabel,
  };
}

/**
 * Scan and resolve OpenShell credential placeholders across HTTP headers
 * (including Base64-decoded `Authorization: Basic ...`), URL query parameters,
 * URL path, and optionally UTF-8 request bodies (`<= 256 KiB` when
 * `requestBodyCredentialRewrite` is `true`).
 */
export async function resolveRequestCredentials(
  input: ResolveCredentialsInput,
): Promise<ResolveCredentialsResult> {
  const issuedMap = buildIssuedPlaceholderMap(input.credentials);
  const federatedSet = new Set<BoundCredentialIr>(input.federatedCredentials ?? []);
  const candidateEndpoints =
    input.authorizedEndpoints && input.authorizedEndpoints.length > 0
      ? input.authorizedEndpoints
      : [input.endpoint];
  const outUrl = new URL(input.url.toString());
  const outHeaders = new Headers(input.headers);
  let outBodyText = input.bodyText;
  let bodyModified = false;

  const isPlaintextHttp = outUrl.protocol === "http:";
  const allowPlaintext = candidateEndpoints.every((ep) => ep.allowPlaintextCredentials);
  const allowBodyRewrite = candidateEndpoints.some((ep) => ep.requestBodyCredentialRewrite);
  const resolvedCredentials: BoundCredentialIr[] = [];
  const resolvedPathSlots: string[] = [];
  const neededSecrets = new Map<string, { cred: BoundCredentialIr; surfaceLabel: string }>();

  function validateMarkerSync(
    marker: FoundMarker,
    surface: PlacementSurface,
    surfaceLabel: string,
  ): { ok: true; cred: BoundCredentialIr } | CredFailure {
    if (marker.tooLong || marker.malformed || !marker.credential) {
      return {
        ok: false,
        status: 403,
        errorCode: "traffic_uninspectable",
        message: "Unknown, stale, or malformed credential placeholder",
        findingUid: "openshell.credentials.traffic_uninspectable",
        surface: surfaceLabel,
      };
    }

    const cred = marker.credential;
    const matchedAuthEndpoints = candidateEndpoints.filter((ep) =>
      isCredentialAuthorizedForEndpoint(cred, ep),
    );
    if (matchedAuthEndpoints.length === 0) {
      return {
        ok: false,
        status: 403,
        errorCode: "credential_endpoint_mismatch",
        message: "Credential is not authorized for this request endpoint",
        findingUid: "openshell.provider_credential.endpoint_mismatch",
        surface: surfaceLabel,
        credentialProvider: cred.providerId,
      };
    }

    const placementOk = matchedAuthEndpoints.some((ep) => isPlacementAuthorized(cred, surface, ep));
    if (!placementOk) {
      return {
        ok: false,
        status: 403,
        errorCode: "credential_placement_mismatch",
        message: "Credential is not authorized for this request location",
        findingUid: "openshell.provider_credential.placement_mismatch",
        surface: surfaceLabel,
        credentialProvider: cred.providerId,
      };
    }

    if (isPlaintextHttp && !allowPlaintext) {
      return {
        ok: false,
        status: 403,
        errorCode: "credential_plaintext_denied",
        message:
          "Credentials cannot be injected over plaintext HTTP unless allowPlaintextCredentials is true",
        surface: surfaceLabel,
        credentialProvider: cred.providerId,
      };
    }

    if (!federatedSet.has(cred) && !neededSecrets.has(cred.cloudflareSecretName)) {
      neededSecrets.set(cred.cloudflareSecretName, { cred, surfaceLabel });
    }
    if (!resolvedCredentials.includes(cred)) {
      resolvedCredentials.push(cred);
    }
    return { ok: true, cred };
  }

  function validateMarkers(
    markers: FoundMarker[],
    makeSurface: (marker: FoundMarker) => PlacementSurface,
    surfaceLabel: string,
  ): CredFailure | null {
    for (const marker of markers) {
      const check = validateMarkerSync(marker, makeSurface(marker), surfaceLabel);
      if (!check.ok) {
        return check;
      }
    }
    return null;
  }

  function applyMarkerReplacements(
    text: string,
    markers: FoundMarker[],
    secretMap: Map<string, string>,
    onResolvedSecret?: (secret: string) => void,
  ): string {
    let cursor = 0;
    let out = "";
    for (const marker of markers) {
      const secret = secretMap.get(marker.credential!.cloudflareSecretName)!;
      onResolvedSecret?.(secret);
      out += text.slice(cursor, marker.start) + secret;
      cursor = marker.end;
    }
    out += text.slice(cursor);
    return out;
  }

  // Phase 1: Synchronously scan & authorize all request surfaces, collecting needed secret names.
  interface HeaderPlan {
    name: string;
    isBasic: boolean;
    sourceText: string;
    markers: FoundMarker[];
    stripForFederated: boolean;
  }
  const headerPlans: HeaderPlan[] = [];
  const headerEntries: Array<[string, string]> = [];
  outHeaders.forEach((value, name) => {
    headerEntries.push([name, value]);
  });

  for (const [headerName, headerValue] of headerEntries) {
    const surfaceLabel = `header:${headerName.toLowerCase()}`;
    if (hasPercentEncodedMarker(headerValue)) {
      return encodedMarkerFailure(surfaceLabel);
    }

    const basicB64 = extractBasicAuthBase64(headerValue);
    if (basicB64 !== null) {
      const decodedBasic = decodeBase64Utf8(basicB64);
      if (decodedBasic !== null) {
        if (hasPercentEncodedMarker(decodedBasic)) {
          return encodedMarkerFailure(surfaceLabel);
        }
        const basicMarkers = findMarkersInString(decodedBasic, issuedMap);
        if (basicMarkers.length > 0) {
          const err = validateMarkers(
            basicMarkers,
            () => ({ kind: "header", headerName, headerValue, isBasicAuth: true }),
            surfaceLabel,
          );
          if (err) {
            return err;
          }
          const stripForFederated = basicMarkers.some(
            (m) => m.credential !== undefined && federatedSet.has(m.credential),
          );
          headerPlans.push({
            name: headerName,
            isBasic: true,
            sourceText: decodedBasic,
            markers: basicMarkers,
            stripForFederated,
          });
          continue;
        }
      }
    }

    const headerMarkers = findMarkersInString(headerValue, issuedMap);
    if (headerMarkers.length > 0) {
      const err = validateMarkers(
        headerMarkers,
        () => ({ kind: "header", headerName, headerValue, isBasicAuth: false }),
        surfaceLabel,
      );
      if (err) {
        return err;
      }
      const stripForFederated = headerMarkers.some(
        (m) => m.credential !== undefined && federatedSet.has(m.credential),
      );
      headerPlans.push({
        name: headerName,
        isBasic: false,
        sourceText: headerValue,
        markers: headerMarkers,
        stripForFederated,
      });
    }
  }

  interface QueryPlan {
    key: string;
    value: string;
    markers: FoundMarker[];
  }
  const queryPlans: QueryPlan[] = [];
  let queryHasMarkers = false;
  outUrl.searchParams.forEach((value, key) => {
    queryPlans.push({ key, value, markers: [] });
  });
  for (const entry of queryPlans) {
    if (hasPercentEncodedMarker(entry.value)) {
      return encodedMarkerFailure(`query:${entry.key}`);
    }
    const qMarkers = findMarkersInString(entry.value, issuedMap);
    if (qMarkers.length > 0) {
      const err = validateMarkers(
        qMarkers,
        () => ({ kind: "query", paramName: entry.key }),
        `query:${entry.key}`,
      );
      if (err) {
        return err;
      }
      entry.markers = qMarkers;
      queryHasMarkers = true;
    }
  }

  if (hasPercentEncodedMarker(outUrl.pathname) || hasPercentEncodedMarker(input.normalizedPath)) {
    return encodedMarkerFailure("http-request-path");
  }

  const pathMarkers = findMarkersInString(input.normalizedPath, issuedMap);
  if (pathMarkers.length > 0) {
    const err = validateMarkers(
      pathMarkers,
      (marker) => ({
        kind: "path",
        fullPath: input.normalizedPath,
        placeholder: marker.raw,
      }),
      "http-request-path",
    );
    if (err) {
      return err;
    }
  }

  let bodyMarkers: FoundMarker[] = [];
  if (outBodyText !== undefined && outBodyText.length > 0) {
    if (allowBodyRewrite) {
      const byteLen = input.bodyBytesLength ?? textEncoder.encode(outBodyText).byteLength;
      if (byteLen > MAX_REWRITE_BODY_BYTES) {
        const guard = scanBodyPlaceholders(outBodyText, input.credentials);
        if (!guard.ok || guard.validPlaceholdersFound > 0) {
          return {
            ok: false,
            status: 403,
            errorCode: "traffic_uninspectable",
            message: `Request body exceeds ${MAX_REWRITE_BODY_BYTES} byte credential rewrite limit`,
            findingUid: "openshell.credentials.traffic_uninspectable",
            surface: "http-request-body",
          };
        }
      } else if (!isRewritableBodyContentType(outHeaders.get("content-type"))) {
        const guard = scanBodyPlaceholders(outBodyText, input.credentials);
        if (!guard.ok) {
          return {
            ok: false,
            status: 403,
            errorCode: "traffic_uninspectable",
            message: "Credential placeholder found in non-rewritable content type",
            findingUid: "openshell.credentials.traffic_uninspectable",
            surface: "http-request-body",
          };
        }
      } else {
        if (hasPercentEncodedMarker(outBodyText)) {
          return encodedMarkerFailure("http-request-body");
        }
        bodyMarkers = findMarkersInString(outBodyText, issuedMap);
        if (bodyMarkers.length > 0) {
          const err = validateMarkers(bodyMarkers, () => ({ kind: "body" }), "http-request-body");
          if (err) {
            return err;
          }
        }
      }
    } else {
      const guard = scanBodyPlaceholders(outBodyText, input.credentials);
      if (!guard.ok) {
        return {
          ok: false,
          status: 403,
          errorCode: "traffic_uninspectable",
          message: `BodyPlaceholderGuard blocked request (${guard.reason ?? "invalid_token"})`,
          findingUid: "openshell.credentials.traffic_uninspectable",
          surface: "http-request-body",
        };
      }
    }
  }

  // Phase 2: Resolve all required unique secrets in parallel and validate CWE-113.
  const secretMap = new Map<string, string>();
  if (neededSecrets.size > 0) {
    const entries = [...neededSecrets.entries()];
    const values = await Promise.all(entries.map(([name]) => input.resolveSecret(name)));
    for (let i = 0; i < entries.length; i += 1) {
      const [secretName, meta] = entries[i]!;
      const fetched = values[i];
      if (fetched === undefined || fetched.length === 0) {
        return {
          ok: false,
          status: 403,
          errorCode: "credential_secret_missing",
          message: "Configured credential secret is unavailable",
          surface: meta.surfaceLabel,
          credentialProvider: meta.cred.providerId,
        };
      }
      if (!validateResolvedSecret(fetched)) {
        return {
          ok: false,
          status: 403,
          errorCode: "invalid_resolved_secret",
          message: "Resolved credential contains forbidden CR, LF, or NUL characters",
          surface: meta.surfaceLabel,
          credentialProvider: meta.cred.providerId,
        };
      }
      secretMap.set(secretName, fetched);
    }
  }

  // Phase 2b: Validate path-slot secrets against CWE-22 path traversal / URL metacharacters.
  for (const marker of pathMarkers) {
    const cred = marker.credential!;
    const secret = secretMap.get(cred.cloudflareSecretName);
    if (secret !== undefined && !validatePathSecret(secret)) {
      return {
        ok: false,
        status: 403,
        errorCode: "invalid_resolved_secret",
        message:
          "Resolved path credential contains forbidden URL path characters ('/', '\\', '?', '#', '%', or whitespace)",
        surface: "http-request-path",
        credentialProvider: cred.providerId,
      };
    }
  }

  // Phase 3: Apply synchronous replacements across headers, query, path, and body.
  for (const plan of headerPlans) {
    if (plan.stripForFederated) {
      outHeaders.delete(plan.name);
      continue;
    }
    const replaced = applyMarkerReplacements(plan.sourceText, plan.markers, secretMap);
    outHeaders.set(plan.name, plan.isBasic ? `Basic ${encodeBase64Utf8(replaced)}` : replaced);
  }

  if (queryHasMarkers) {
    const newParams = new URLSearchParams();
    for (const entry of queryPlans) {
      const val =
        entry.markers.length > 0
          ? applyMarkerReplacements(entry.value, entry.markers, secretMap)
          : entry.value;
      newParams.append(entry.key, val);
    }
    outUrl.search = newParams.toString();
  }

  if (pathMarkers.length > 0) {
    const replacedPath = applyMarkerReplacements(
      input.normalizedPath,
      pathMarkers,
      secretMap,
      (secret) => {
        resolvedPathSlots.push(secret);
      },
    );
    if (replacedPath.split("/").some((seg) => seg === "." || seg === "..")) {
      return {
        ok: false,
        status: 403,
        errorCode: "invalid_resolved_secret",
        message: "Resolved path credential produced a dot-segment traversal",
        surface: "http-request-path",
        credentialProvider: pathMarkers[0]?.credential?.providerId,
      };
    }
    outUrl.pathname = encodeReplacedPathForWire(replacedPath, input.endpoint.allowEncodedSlash);
  }

  if (bodyMarkers.length > 0 && outBodyText !== undefined) {
    outBodyText = applyMarkerReplacements(outBodyText, bodyMarkers, secretMap);
    bodyModified = true;
  }

  return {
    ok: true,
    url: outUrl,
    headers: outHeaders,
    bodyText: outBodyText,
    bodyModified,
    resolvedCredentials,
    resolvedPathSlots,
    resolvedSecretValues: [...secretMap.values()],
  };
}

// ---------------------------------------------------------------------------
// Pure WebCrypto AWS SigV4 Proxy Re-Signing
// ---------------------------------------------------------------------------

const SIGV4_STRIPPED_HEADERS = new Set<string>([
  "authorization",
  "x-amz-date",
  "x-amz-security-token",
  "x-amz-content-sha256",
  "expect",
]);

const SIGV4_UNSIGNED_HEADERS = new Set<string>([
  "connection",
  "accept-encoding",
  "transfer-encoding",
  "user-agent",
  "amz-sdk-invocation-id",
  "amz-sdk-request",
]);

const S3_SINGLE_ENCODE_SERVICES = new Set<string>(["s3", "s3-object-lambda", "s3-outposts"]);

const AWS_REGION_PREFIXES = new Set<string>([
  "us",
  "eu",
  "ap",
  "sa",
  "ca",
  "me",
  "af",
  "il",
  "cn",
  "us-gov",
  "us-iso",
  "us-isob",
  "eu-isoe",
  "us-isof",
]);

const EMPTY_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

function isAwsRegionLabel(label: string): boolean {
  const parts = label.split("-");
  if (parts.length < 3 || parts.length > 4) {
    return false;
  }
  const numPart = parts[parts.length - 1]!;
  const dirPart = parts[parts.length - 2]!;
  const prefixPart = parts.slice(0, parts.length - 2).join("-");

  if (!AWS_REGION_PREFIXES.has(prefixPart)) {
    return false;
  }
  if (dirPart.length === 0 || numPart.length === 0) {
    return false;
  }
  for (let i = 0; i < dirPart.length; i += 1) {
    const c = dirPart.charCodeAt(i);
    if (c < 0x61 || c > 0x7a) {
      return false;
    }
  }
  for (let i = 0; i < numPart.length; i += 1) {
    if (!isAsciiDigit(numPart.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

function isHexSha256(value: string): boolean {
  if (value.length !== 64) {
    return false;
  }
  for (let i = 0; i < 64; i += 1) {
    const c = value.charCodeAt(i);
    const hex = (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
    if (!hex) {
      return false;
    }
  }
  return true;
}

function collapseHeaderWhitespace(value: string): string {
  const trimmed = value.trim();
  let out = "";
  let inSpace = false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const c = trimmed.charCodeAt(i);
    if (c === 0x20 || c === 0x09 || c === 0x0d || c === 0x0a) {
      if (!inSpace) {
        out += " ";
        inSpace = true;
      }
    } else {
      out += trimmed[i]!;
      inSpace = false;
    }
  }
  return out;
}

/**
 * Extract AWS region from an AWS hostname (or return explicit `override`).
 */
export function extractAwsRegion(hostname: string, override?: string): string {
  if (override && override.trim().length > 0) {
    return override.trim();
  }

  const host = normalizeHostname(hostname);
  if (host === "s3.amazonaws.com" || host.endsWith(".s3.amazonaws.com")) {
    return "us-east-1";
  }

  let base = host;
  if (base.endsWith(".amazonaws.com.cn")) {
    base = base.slice(0, -".amazonaws.com.cn".length);
  } else if (base.endsWith(".amazonaws.com")) {
    base = base.slice(0, -".amazonaws.com".length);
  }

  const labels = base.split(".").filter((l) => l.length > 0);
  for (let i = labels.length - 1; i >= 0; i -= 1) {
    const label = labels[i]!;
    if (isAwsRegionLabel(label)) {
      return label;
    }
    if (label.startsWith("s3-fips-")) {
      const candidate = label.slice("s3-fips-".length);
      if (isAwsRegionLabel(candidate)) {
        return candidate;
      }
    } else if (label.startsWith("s3-")) {
      const candidate = label.slice("s3-".length);
      if (isAwsRegionLabel(candidate)) {
        return candidate;
      }
    }
  }

  return "us-east-1";
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
  const buf = new Uint8Array(bytes.byteLength);
  buf.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return bytesToHex(new Uint8Array(digest));
}

async function hmacSha256(keyBytes: Uint8Array, message: string): Promise<Uint8Array> {
  const keyBuf = new Uint8Array(keyBytes.byteLength);
  keyBuf.set(keyBytes);
  const msgBytes = textEncoder.encode(message);
  const msgBuf = new Uint8Array(msgBytes.byteLength);
  msgBuf.set(msgBytes);

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBuf,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, msgBuf);
  return new Uint8Array(sig);
}

function awsUriEncode(input: string, encodeSlash: boolean): string {
  const bytes = textEncoder.encode(input);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i]!;
    const isUnreserved =
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x5f || // _
      b === 0x2d || // -
      b === 0x7e || // ~
      b === 0x2e; // .
    if (isUnreserved) {
      out += String.fromCharCode(b);
    } else if (b === 0x2f && !encodeSlash) {
      out += "/";
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

function canonicalizeSigV4Path(rawPathname: string, service: string): string {
  const path = rawPathname.length === 0 ? "/" : rawPathname;
  if (S3_SINGLE_ENCODE_SERVICES.has(service)) {
    let decoded = path;
    try {
      decoded = decodeURIComponent(path);
    } catch {
      decoded = path;
    }
    return awsUriEncode(decoded, false);
  }

  const trailingSlash = path.length > 1 && path.endsWith("/");
  const segments = path.split("/");
  const stack: string[] = [];
  for (let i = 1; i < segments.length; i += 1) {
    const seg = segments[i]!;
    if (seg === "" || seg === ".") {
      continue;
    }
    if (seg === "..") {
      stack.pop();
      continue;
    }
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      decoded = seg;
    }
    const singleEncoded = awsUriEncode(decoded, true);
    const doubleEncoded = awsUriEncode(singleEncoded, true);
    stack.push(doubleEncoded);
  }
  if (stack.length === 0) {
    return "/";
  }
  return `/${stack.join("/")}${trailingSlash ? "/" : ""}`;
}

function canonicalizeSigV4Query(url: URL): string {
  const pairs: Array<[string, string]> = [];
  url.searchParams.forEach((value, key) => {
    pairs.push([awsUriEncode(key, true), awsUriEncode(value, true)]);
  });
  pairs.sort((a, b) => {
    const keyCmp = a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0;
    if (keyCmp !== 0) {
      return keyCmp;
    }
    return a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0;
  });
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const yyyy = date.getUTCFullYear().toString().padStart(4, "0");
  const mm = (date.getUTCMonth() + 1).toString().padStart(2, "0");
  const dd = date.getUTCDate().toString().padStart(2, "0");
  const hh = date.getUTCHours().toString().padStart(2, "0");
  const min = date.getUTCMinutes().toString().padStart(2, "0");
  const ss = date.getUTCSeconds().toString().padStart(2, "0");
  const dateStamp = `${yyyy}${mm}${dd}`;
  return {
    dateStamp,
    amzDate: `${dateStamp}T${hh}${min}${ss}Z`,
  };
}

export interface SignAwsSigV4Params {
  method: string;
  url: URL;
  headers: Headers;
  bodyBytes?: Uint8Array | null;
  mode: CredentialSigningIr["mode"];
  service: string;
  region?: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  now?: Date;
}

export interface SignAwsSigV4Result {
  headers: Headers;
  authorization: string;
  amzDate: string;
  payloadHash: string;
  region: string;
  service: string;
  signedHeaders: string;
}

/**
 * Compute and attach AWS Signature Version 4 headers using pure WebCrypto.
 */
export async function signAwsSigV4(params: SignAwsSigV4Params): Promise<SignAwsSigV4Result> {
  if (
    !validateResolvedSecret(params.accessKeyId) ||
    !validateResolvedSecret(params.secretAccessKey) ||
    (params.sessionToken !== undefined && !validateResolvedSecret(params.sessionToken))
  ) {
    throw new Error("AWS credentials contain forbidden CR, LF, or NUL characters");
  }

  const incomingContentSha = params.headers.get("x-amz-content-sha256")?.trim();
  if (incomingContentSha === "STREAMING-AWS4-HMAC-SHA256-PAYLOAD") {
    throw new Error(
      "Chunk-signed streaming (STREAMING-AWS4-HMAC-SHA256-PAYLOAD) is unsupported; use sigv4:no_body",
    );
  }

  const hasContentLength = params.headers.has("content-length");
  const bodyBytes = params.bodyBytes ?? new Uint8Array(0);

  let signBody: boolean;
  if (params.mode === "sigv4:no_body") {
    signBody = false;
  } else if (params.mode === "sigv4:body") {
    signBody = true;
  } else {
    if (
      incomingContentSha === "UNSIGNED-PAYLOAD" ||
      incomingContentSha === "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
    ) {
      signBody = false;
    } else if (incomingContentSha && isHexSha256(incomingContentSha)) {
      signBody = true;
    } else {
      signBody = hasContentLength || bodyBytes.byteLength > 0;
    }
  }

  let payloadHash: string;
  if (signBody) {
    if (bodyBytes.byteLength > MAX_SIGV4_BODY_BYTES) {
      throw new Error(
        `SigV4 request body exceeds maximum allowed size (${MAX_SIGV4_BODY_BYTES} bytes)`,
      );
    }
    payloadHash = bodyBytes.byteLength === 0 ? EMPTY_SHA256_HEX : await sha256Hex(bodyBytes);
  } else {
    payloadHash = "UNSIGNED-PAYLOAD";
  }

  const region = extractAwsRegion(params.url.hostname, params.region);
  const service = params.service.trim();
  const { amzDate, dateStamp } = formatAmzDate(params.now ?? new Date());

  const outHeaders = new Headers();
  params.headers.forEach((value, name) => {
    if (!SIGV4_STRIPPED_HEADERS.has(name.toLowerCase())) {
      outHeaders.append(name, value);
    }
  });

  if (!outHeaders.has("host")) {
    outHeaders.set("host", params.url.host);
  }
  outHeaders.set("x-amz-date", amzDate);
  outHeaders.set("x-amz-content-sha256", payloadHash);
  if (params.sessionToken && params.sessionToken.length > 0) {
    outHeaders.set("x-amz-security-token", params.sessionToken);
  }

  const headerMap = new Map<string, string[]>();
  outHeaders.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (SIGV4_UNSIGNED_HEADERS.has(lower)) {
      return;
    }
    const normalizedValue = collapseHeaderWhitespace(value);
    const existing = headerMap.get(lower);
    if (existing) {
      existing.push(normalizedValue);
    } else {
      headerMap.set(lower, [normalizedValue]);
    }
  });

  const sortedNames = [...headerMap.keys()].toSorted();
  const canonicalHeaders = sortedNames
    .map((name) => `${name}:${headerMap.get(name)!.join(",")}\n`)
    .join("");
  const signedHeaders = sortedNames.join(";");

  const canonicalUri = canonicalizeSigV4Path(params.url.pathname, service);
  const canonicalQuery = canonicalizeSigV4Query(params.url);

  const canonicalRequest = [
    params.method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const canonicalRequestHash = await sha256Hex(canonicalRequest);
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, canonicalRequestHash].join(
    "\n",
  );

  const kDate = await hmacSha256(textEncoder.encode(`AWS4${params.secretAccessKey}`), dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, service);
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signatureBytes = await hmacSha256(kSigning, stringToSign);
  const signature = bytesToHex(signatureBytes);

  const authorization = `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  outHeaders.set("authorization", authorization);

  return {
    headers: outHeaders,
    authorization,
    amzDate,
    payloadHash,
    region,
    service,
    signedHeaders,
  };
}
