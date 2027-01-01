// SPDX-License-Identifier: Apache-2.0

/**
 * Pure GraphQL tokenizer, operation/root-field parser, and L7 policy evaluator
 * operating directly on `EndpointIr`.
 */

import type { AccessPreset, EndpointIr, L7MatcherIr } from "../ir.js";
import { matchDottedPattern } from "../match.js";
import type { L7Decision } from "./index.js";

const DEFAULT_MAX_BODY_BYTES = 64 * 1024;
const textEncoder = new TextEncoder();

export interface ParsedGraphqlOperation {
  operationType: "query" | "mutation" | "subscription";
  operationName?: string;
  fields: string[];
}

export class GraphqlParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GraphqlParseError";
  }
}

type GqlTokenKind = "NAME" | "PUNCT" | "STRING" | "NUMBER" | "EOF";

interface GqlToken {
  kind: GqlTokenKind;
  value: string;
}

function tokenizeGraphql(source: string): GqlToken[] {
  const tokens: GqlToken[] = [];
  const len = source.length;
  let i = 0;

  while (i < len) {
    const ch = source[i]!;

    // Whitespace, commas, and BOM are insignificant in GraphQL
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "," || ch === "\ufeff") {
      i += 1;
      continue;
    }

    // Comments: `#` through end of line
    if (ch === "#") {
      while (i < len && source[i] !== "\n" && source[i] !== "\r") {
        i += 1;
      }
      continue;
    }

    // Spread operator `...`
    if (ch === "." && source[i + 1] === "." && source[i + 2] === ".") {
      tokens.push({ kind: "PUNCT", value: "..." });
      i += 3;
      continue;
    }

    // Single-char punctuators
    if ("!$&():=@[]{|}".includes(ch)) {
      tokens.push({ kind: "PUNCT", value: ch });
      i += 1;
      continue;
    }

    // Block string `"""..."""` or regular string `"..."`
    if (ch === '"') {
      if (source[i + 1] === '"' && source[i + 2] === '"') {
        i += 3;
        let str = "";
        let closed = false;
        while (i < len) {
          if (
            source[i] === "\\" &&
            source[i + 1] === '"' &&
            source[i + 2] === '"' &&
            source[i + 3] === '"'
          ) {
            str += '"""';
            i += 4;
            continue;
          }
          if (source[i] === '"' && source[i + 1] === '"' && source[i + 2] === '"') {
            i += 3;
            closed = true;
            break;
          }
          str += source[i]!;
          i += 1;
        }
        if (!closed) {
          throw new GraphqlParseError("Unterminated GraphQL block string");
        }
        tokens.push({ kind: "STRING", value: str });
        continue;
      }

      i += 1;
      let str = "";
      let closed = false;
      while (i < len) {
        const sc = source[i]!;
        if (sc === "\n" || sc === "\r") {
          throw new GraphqlParseError("Unterminated GraphQL string literal");
        }
        if (sc === "\\") {
          if (i + 1 >= len) {
            throw new GraphqlParseError("Unterminated escape in GraphQL string");
          }
          str += source[i + 1]!;
          i += 2;
          continue;
        }
        if (sc === '"') {
          i += 1;
          closed = true;
          break;
        }
        str += sc;
        i += 1;
      }
      if (!closed) {
        throw new GraphqlParseError("Unterminated GraphQL string literal");
      }
      tokens.push({ kind: "STRING", value: str });
      continue;
    }

    // Names: `[A-Za-z_][A-Za-z0-9_]*`
    if ((ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || ch === "_") {
      const start = i;
      i += 1;
      while (i < len) {
        const nc = source[i]!;
        if (
          (nc >= "A" && nc <= "Z") ||
          (nc >= "a" && nc <= "z") ||
          (nc >= "0" && nc <= "9") ||
          nc === "_"
        ) {
          i += 1;
        } else {
          break;
        }
      }
      tokens.push({ kind: "NAME", value: source.slice(start, i) });
      continue;
    }

    // Numbers
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      const start = i;
      if (ch === "-") {
        i += 1;
      }
      if (i >= len || source[i]! < "0" || source[i]! > "9") {
        throw new GraphqlParseError(`Unexpected character '${ch}' in GraphQL`);
      }
      while (i < len && source[i]! >= "0" && source[i]! <= "9") {
        i += 1;
      }
      if (i < len && source[i] === ".") {
        i += 1;
        while (i < len && source[i]! >= "0" && source[i]! <= "9") {
          i += 1;
        }
      }
      if (i < len && (source[i] === "e" || source[i] === "E")) {
        i += 1;
        if (i < len && (source[i] === "+" || source[i] === "-")) {
          i += 1;
        }
        while (i < len && source[i]! >= "0" && source[i]! <= "9") {
          i += 1;
        }
      }
      tokens.push({ kind: "NUMBER", value: source.slice(start, i) });
      continue;
    }

    throw new GraphqlParseError(`Unexpected token '${ch}' in GraphQL query`);
  }

  tokens.push({ kind: "EOF", value: "" });
  return tokens;
}

interface RawSelectionSet {
  fields: string[];
  fragmentSpreads: string[];
}

/**
 * Parse a GraphQL document and extract every operation's `operationType`,
 * optional `operationName`, and resolved root selection `fields` (resolving
 * aliases to real field names and expanding named/inline fragment spreads).
 */
export function parseGraphqlOperations(query: string): ParsedGraphqlOperation[] {
  const tokens = tokenizeGraphql(query);
  let pos = 0;

  function peek(offset = 0): GqlToken {
    return tokens[pos + offset] ?? { kind: "EOF", value: "" };
  }

  function next(): GqlToken {
    const tok = peek();
    if (tok.kind !== "EOF") {
      pos += 1;
    }
    return tok;
  }

  function expectPunct(value: string): void {
    const tok = next();
    if (tok.kind !== "PUNCT" || tok.value !== value) {
      throw new GraphqlParseError(
        `Expected '${value}' in GraphQL document, got '${tok.value || "EOF"}'`,
      );
    }
  }

  function skipBalanced(open: string, close: string): void {
    expectPunct(open);
    let depth = 1;
    while (depth > 0) {
      const tok = next();
      if (tok.kind === "EOF") {
        throw new GraphqlParseError(`Unclosed '${open}' in GraphQL document`);
      }
      if (tok.kind === "PUNCT" && tok.value === open) {
        depth += 1;
      } else if (tok.kind === "PUNCT" && tok.value === close) {
        depth -= 1;
      }
    }
  }

  function skipDirectives(): void {
    while (peek().kind === "PUNCT" && peek().value === "@") {
      next();
      const name = next();
      if (name.kind !== "NAME") {
        throw new GraphqlParseError("Expected directive name after '@'");
      }
      if (peek().kind === "PUNCT" && peek().value === "(") {
        skipBalanced("(", ")");
      }
    }
  }

  const MAX_SELECTION_SET_DEPTH = 64;

  function parseSelectionSet(depth = 0): RawSelectionSet {
    if (depth > MAX_SELECTION_SET_DEPTH) {
      throw new GraphqlParseError(
        `GraphQL selection set nesting exceeds maximum depth (${MAX_SELECTION_SET_DEPTH})`,
      );
    }
    expectPunct("{");
    const fields: string[] = [];
    const fragmentSpreads: string[] = [];

    while (true) {
      const tok = peek();
      if (tok.kind === "EOF") {
        throw new GraphqlParseError("Unterminated selection set '{'");
      }
      if (tok.kind === "PUNCT" && tok.value === "}") {
        next();
        break;
      }

      if (tok.kind === "PUNCT" && tok.value === "...") {
        next();
        const afterSpread = peek();
        if (afterSpread.kind === "NAME" && afterSpread.value !== "on") {
          const fragName = next().value;
          skipDirectives();
          fragmentSpreads.push(fragName);
        } else {
          if (afterSpread.kind === "NAME" && afterSpread.value === "on") {
            next();
            const typeName = next();
            if (typeName.kind !== "NAME") {
              throw new GraphqlParseError("Expected type name after 'on' in inline fragment");
            }
          }
          skipDirectives();
          const inlineSel = parseSelectionSet(depth + 1);
          for (const field of inlineSel.fields) {
            fields.push(field);
          }
          for (const spread of inlineSel.fragmentSpreads) {
            fragmentSpreads.push(spread);
          }
        }
        continue;
      }

      if (tok.kind === "NAME") {
        const firstName = next().value;
        let realFieldName = firstName;
        if (peek().kind === "PUNCT" && peek().value === ":") {
          next();
          const realTok = next();
          if (realTok.kind !== "NAME") {
            throw new GraphqlParseError("Expected real field name after alias ':'");
          }
          realFieldName = realTok.value;
        }
        fields.push(realFieldName);

        if (peek().kind === "PUNCT" && peek().value === "(") {
          skipBalanced("(", ")");
        }
        skipDirectives();
        if (peek().kind === "PUNCT" && peek().value === "{") {
          skipBalanced("{", "}");
        }
        continue;
      }

      throw new GraphqlParseError(`Unexpected token '${tok.value}' in GraphQL selection set`);
    }

    return { fields, fragmentSpreads };
  }

  const rawOps: Array<{
    operationType: "query" | "mutation" | "subscription";
    operationName?: string;
    selection: RawSelectionSet;
  }> = [];
  const fragments = new Map<string, RawSelectionSet>();

  while (peek().kind !== "EOF") {
    const tok = peek();
    if (tok.kind === "PUNCT" && tok.value === "{") {
      const selection = parseSelectionSet();
      rawOps.push({ operationType: "query", selection });
      continue;
    }

    if (tok.kind === "NAME") {
      if (tok.value === "query" || tok.value === "mutation" || tok.value === "subscription") {
        const opType = next().value as "query" | "mutation" | "subscription";
        let opName: string | undefined;
        if (peek().kind === "NAME") {
          opName = next().value;
        }
        if (peek().kind === "PUNCT" && peek().value === "(") {
          skipBalanced("(", ")");
        }
        skipDirectives();
        const selection = parseSelectionSet();
        rawOps.push({
          operationType: opType,
          ...(opName !== undefined ? { operationName: opName } : {}),
          selection,
        });
        continue;
      }

      if (tok.value === "fragment") {
        next();
        const fragNameTok = next();
        if (fragNameTok.kind !== "NAME" || fragNameTok.value === "on") {
          throw new GraphqlParseError("Invalid fragment name in GraphQL");
        }
        const onTok = next();
        if (onTok.kind !== "NAME" || onTok.value !== "on") {
          throw new GraphqlParseError("Expected 'on' in fragment definition");
        }
        const typeTok = next();
        if (typeTok.kind !== "NAME") {
          throw new GraphqlParseError("Expected type condition in fragment definition");
        }
        skipDirectives();
        const selection = parseSelectionSet();
        if (fragments.has(fragNameTok.value)) {
          throw new GraphqlParseError(
            `Duplicate fragment definition '${fragNameTok.value}' in GraphQL document`,
          );
        }
        fragments.set(fragNameTok.value, selection);
        continue;
      }
    }

    throw new GraphqlParseError(`Unexpected top-level token '${tok.value}' in GraphQL document`);
  }

  const seenOpNames = new Set<string>();
  for (const op of rawOps) {
    if (op.operationName !== undefined) {
      if (seenOpNames.has(op.operationName)) {
        throw new GraphqlParseError(
          `Duplicate operation name '${op.operationName}' in GraphQL document`,
        );
      }
      seenOpNames.add(op.operationName);
    }
  }

  const resolvedFragmentCache = new Map<string, string[]>();

  function resolveFields(sel: RawSelectionSet, visiting: Set<string>): string[] {
    const outSet = new Set<string>(sel.fields);
    for (const fragName of sel.fragmentSpreads) {
      if (visiting.has(fragName)) {
        throw new GraphqlParseError(`Cyclic fragment spread '...${fragName}' in GraphQL document`);
      }
      const cached = resolvedFragmentCache.get(fragName);
      if (cached !== undefined) {
        for (const f of cached) {
          outSet.add(f);
        }
        continue;
      }
      const frag = fragments.get(fragName);
      if (!frag) {
        throw new GraphqlParseError(`Unknown fragment spread '...${fragName}' in GraphQL document`);
      }
      visiting.add(fragName);
      const fragFields = resolveFields(frag, visiting);
      visiting.delete(fragName);
      resolvedFragmentCache.set(fragName, fragFields);
      for (const f of fragFields) {
        outSet.add(f);
      }
    }
    return [...outSet];
  }

  return rawOps.map((op) => {
    const parsed: ParsedGraphqlOperation = {
      operationType: op.operationType,
      fields: resolveFields(op.selection, new Set()),
    };
    if (op.operationName !== undefined) {
      parsed.operationName = op.operationName;
    }
    return parsed;
  });
}

function graphqlPresetAllows(
  preset: AccessPreset | undefined,
  opType: "query" | "mutation" | "subscription",
): boolean {
  switch (preset) {
    case "read-only":
      return opType === "query";
    case "read-write":
      return opType === "query" || opType === "mutation";
    case "full":
      return true;
    default:
      return false;
  }
}

function matchGraphqlAllowRule(matcher: L7MatcherIr, op: ParsedGraphqlOperation): boolean {
  if (!matcher.operationType) {
    return false;
  }
  if (matcher.operationType !== "*" && matcher.operationType !== op.operationType) {
    return false;
  }
  if (matcher.operationName && matcher.operationName.length > 0) {
    if (!op.operationName || !matchDottedPattern(matcher.operationName, op.operationName)) {
      return false;
    }
  }
  if (matcher.fields && matcher.fields.length > 0) {
    // Allow rules require EVERY root field to match at least one allowed pattern.
    if (op.fields.length === 0) {
      return false;
    }
    const allAllowed = op.fields.every((field) =>
      matcher.fields!.some((pat) => matchDottedPattern(pat, field)),
    );
    if (!allAllowed) {
      return false;
    }
  }
  return true;
}

function matchGraphqlDenyRule(matcher: L7MatcherIr, op: ParsedGraphqlOperation): boolean {
  if (!matcher.operationType) {
    return false;
  }
  if (matcher.operationType !== "*" && matcher.operationType !== op.operationType) {
    return false;
  }
  if (matcher.operationName && matcher.operationName.length > 0) {
    if (!op.operationName || !matchDottedPattern(matcher.operationName, op.operationName)) {
      return false;
    }
  }
  if (matcher.fields && matcher.fields.length > 0) {
    // Deny rules block if ANY root field matches a denied pattern.
    const anyDenied = op.fields.some((field) =>
      matcher.fields!.some((pat) => matchDottedPattern(pat, field)),
    );
    if (!anyDenied) {
      return false;
    }
  }
  return true;
}

/**
 * Evaluate OpenShell GraphQL L7 rules directly from `EndpointIr`.
 */
export function evaluateGraphql(endpoint: EndpointIr, bodyText: string): L7Decision {
  const auditOnly = endpoint.enforcement !== "enforce";
  const maxBytes =
    endpoint.graphql && endpoint.graphql.maxBodyBytes > 0
      ? endpoint.graphql.maxBodyBytes
      : DEFAULT_MAX_BODY_BYTES;

  if (textEncoder.encode(bodyText).byteLength > maxBytes) {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: `graphql body exceeds maxBodyBytes (${maxBytes})`,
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
      reason: "invalid json in graphql request body",
    };
  }

  const items: unknown[] = Array.isArray(parsedBody) ? parsedBody : [parsedBody];
  if (items.length === 0) {
    return {
      allowed: false,
      deniedByRule: false,
      auditOnly,
      reason: "empty graphql batch",
    };
  }

  const resolvedOps: ParsedGraphqlOperation[] = [];

  for (const item of items) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "invalid graphql request object",
      };
    }

    const payload = item as Record<string, unknown>;
    if (
      payload.operationName !== undefined &&
      payload.operationName !== null &&
      typeof payload.operationName !== "string"
    ) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "invalid graphql operationName",
      };
    }
    const rawQuery = typeof payload.query === "string" ? payload.query : "";
    const operationName =
      typeof payload.operationName === "string" && payload.operationName.length > 0
        ? payload.operationName
        : undefined;

    const extensions =
      payload.extensions &&
      typeof payload.extensions === "object" &&
      !Array.isArray(payload.extensions)
        ? (payload.extensions as Record<string, unknown>)
        : undefined;
    const hasPersistedExtension =
      extensions !== undefined &&
      Object.hasOwn(extensions, "persistedQuery") &&
      extensions.persistedQuery !== undefined &&
      extensions.persistedQuery !== null;
    const persistedQuery =
      hasPersistedExtension &&
      typeof extensions.persistedQuery === "object" &&
      !Array.isArray(extensions.persistedQuery)
        ? (extensions.persistedQuery as Record<string, unknown>)
        : undefined;

    const hasPersistedQueryField =
      hasPersistedExtension ||
      (Object.hasOwn(payload, "id") && payload.id !== undefined && payload.id !== null) ||
      (Object.hasOwn(payload, "documentId") &&
        payload.documentId !== undefined &&
        payload.documentId !== null);

    const persistedId =
      (typeof persistedQuery?.sha256Hash === "string" ? persistedQuery.sha256Hash : undefined) ??
      (typeof payload.id === "string" ? payload.id : undefined) ??
      (typeof payload.documentId === "string" ? payload.documentId : undefined);

    if (rawQuery.trim().length > 0 && (persistedId !== undefined || hasPersistedQueryField)) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "graphql request cannot combine inline query with persisted query identifier",
      };
    }

    if (rawQuery.trim().length === 0) {
      if (!persistedId) {
        return {
          allowed: false,
          deniedByRule: false,
          auditOnly,
          reason: "graphql request missing query",
        };
      }
      if (endpoint.graphql?.persistedQueries !== "allow_registered") {
        return {
          allowed: false,
          deniedByRule: false,
          auditOnly,
          reason: "graphql persisted queries are denied",
        };
      }
      const registry = endpoint.graphql.persistedRegistry;
      const registered = Object.hasOwn(registry, persistedId) ? registry[persistedId] : undefined;
      if (!registered) {
        return {
          allowed: false,
          deniedByRule: false,
          auditOnly,
          reason: `unregistered graphql persisted query '${persistedId}'`,
        };
      }
      if (
        operationName !== undefined &&
        registered.operationName !== undefined &&
        registered.operationName !== operationName
      ) {
        return {
          allowed: false,
          deniedByRule: false,
          auditOnly,
          reason: `graphql persisted query operationName '${operationName}' does not match registered '${registered.operationName}'`,
        };
      }
      resolvedOps.push({
        operationType: registered.operationType,
        ...(registered.operationName !== undefined
          ? { operationName: registered.operationName }
          : operationName !== undefined
            ? { operationName }
            : {}),
        fields: registered.fields,
      });
      continue;
    }

    let docOps: ParsedGraphqlOperation[];
    try {
      docOps = parseGraphqlOperations(rawQuery);
    } catch (err) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason:
          err instanceof Error ? `graphql parse error: ${err.message}` : "graphql parse error",
      };
    }

    if (docOps.length === 0) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "graphql document contains no operations",
      };
    }

    if (operationName !== undefined) {
      const selected = docOps.find((o) => o.operationName === operationName);
      if (!selected) {
        return {
          allowed: false,
          deniedByRule: false,
          auditOnly,
          reason: `graphql operationName '${operationName}' not found in document`,
        };
      }
      resolvedOps.push(selected);
    } else if (docOps.length === 1) {
      resolvedOps.push(docOps[0]!);
    } else {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: "graphql document has multiple operations without operationName",
      };
    }
  }

  // Evaluate denyRules first across the entire batch (any matching op denies the batch)
  if (endpoint.denyRules.length > 0) {
    for (const op of resolvedOps) {
      for (let i = 0; i < endpoint.denyRules.length; i += 1) {
        if (matchGraphqlDenyRule(endpoint.denyRules[i]!, op)) {
          return {
            allowed: false,
            deniedByRule: true,
            auditOnly,
            matchedRule: `deny_rule[${i}]`,
            reason: "l7 deny",
            metadata: {
              operationType: op.operationType,
              operationName: op.operationName,
              fields: op.fields,
            },
          };
        }
      }
    }
  }

  // Evaluate allow presets or explicit rules across every operation in the batch
  for (const op of resolvedOps) {
    let opAllowed = false;
    if (endpoint.access !== undefined) {
      opAllowed = graphqlPresetAllows(endpoint.access, op.operationType);
    } else if (endpoint.rules.length > 0) {
      opAllowed = endpoint.rules.some((rule) => matchGraphqlAllowRule(rule, op));
    }

    if (!opAllowed) {
      return {
        allowed: false,
        deniedByRule: false,
        auditOnly,
        reason: `graphql ${op.operationType}${op.operationName ? ` ${op.operationName}` : ""} not allowed by policy`,
        metadata: {
          operationType: op.operationType,
          operationName: op.operationName,
          fields: op.fields,
        },
      };
    }
  }

  return {
    allowed: true,
    deniedByRule: false,
    auditOnly,
    reason: "allowed",
    metadata: { operations: resolvedOps },
  };
}
