// SPDX-License-Identifier: Apache-2.0

/**
 * Shared L7 decision contract and barrel exports for per-protocol OpenShell
 * L7 evaluators (REST, GraphQL, MCP, JSON-RPC, SQL).
 */

export interface L7Decision {
  allowed: boolean;
  reason: string;
  matchedRule?: string;
  deniedByRule?: boolean;
  auditOnly?: boolean;
  metadata?: Record<string, unknown>;
}

export { evaluateRest } from "./rest.js";
export {
  evaluateGraphql,
  GraphqlParseError,
  parseGraphqlOperations,
  type ParsedGraphqlOperation,
} from "./graphql.js";
export { evaluateMcp } from "./mcp.js";
export { evaluateJsonRpc, evaluateSql } from "./jsonrpc.js";
