// SPDX-License-Identifier: Apache-2.0

/**
 * OCSF v1.8.0 schema-validated audit event builders, strictly linear-time
 * secret/placeholder redaction helpers, and OpenShell shorthand formatters.
 *
 * Every emitted event conforms strictly (`additionalProperties: false`) to
 * NVIDIA's official OCSF v1.8.0 JSON Schemas in `conformance/ocsf-v1.8.0/`:
 * - `4002` (`http_activity@container+host+network_proxy+security_control[+trace].json`)
 * - `4001` (`network_activity@container+host+network_proxy+security_control.json`)
 * - `2004` (`detection_finding@container+host+security_control.json`)
 * - `5019` (`device_config_state_change@container+host+security_control.json`)
 */

export type OcsfClassUid = 2004 | 4001 | 4002 | 5019;
export type OcsfSeverityId = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 99;
export type OcsfStatusId = 0 | 1 | 2 | 99;
export type OcsfActionId = 0 | 1 | 2 | 3 | 4 | 99;
export type OcsfDispositionId = 0 | 1 | 2 | 15 | 17 | 19 | 25 | 26 | 27 | 99;
export type OcsfHttpActivityId = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 99;
export type OcsfNetworkActivityId = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 99;
export type OcsfFindingActivityId = 0 | 1 | 2 | 3 | 99;
export type OcsfConfigActivityId = 0 | 1 | 2 | 99;
export type OcsfConfigStateId = 0 | 1 | 2 | 99;

export type OcsfStandardHttpMethod =
  | "CONNECT"
  | "DELETE"
  | "GET"
  | "HEAD"
  | "OPTIONS"
  | "PATCH"
  | "POST"
  | "PUT"
  | "TRACE";

export interface OcsfMetadata {
  version: "1.8.0";
  product: {
    name: string;
    vendor_name: string;
    version: string;
  };
  profiles: string[];
  uid: string;
  correlation_uid?: string;
}

export interface OcsfDevice {
  hostname: string;
  type_id: 99;
  type: string;
  os: {
    name: string;
    type_id: 200;
    type: string;
  };
  container: {
    uid: string;
    name: string;
  };
}

export interface OcsfNetworkEndpoint {
  domain?: string;
  ip?: string;
  port?: number;
}

export interface OcsfUrl {
  hostname: string;
  path: string;
  port?: number;
  scheme?: string;
}

export interface OcsfHttpRequest {
  http_method?: OcsfStandardHttpMethod;
  url: OcsfUrl;
}

export interface OcsfHttpResponse {
  code: number;
}

export interface OcsfFirewallRule {
  name: string;
  type: string;
  version?: string;
}

export interface OcsfFindingInfo {
  uid: string;
  title: string;
  desc?: string;
}

export interface OcsfEvidence {
  data: Record<string, unknown>;
}

export interface OcsfTrace {
  uid: string;
}

export interface OcsfEvent {
  class_uid: OcsfClassUid;
  class_name: string;
  category_uid: 2 | 4 | 5;
  category_name: string;
  activity_id: number;
  activity_name: string;
  type_uid: number;
  type_name: string;
  time: number;
  severity_id: OcsfSeverityId;
  severity: string;
  status_id: OcsfStatusId;
  status: string;
  status_detail?: string;
  message: string;
  action_id?: OcsfActionId;
  action?: string;
  disposition_id?: OcsfDispositionId;
  disposition?: string;
  confidence_id?: 0 | 1 | 2 | 3 | 99;
  confidence?: string;
  is_alert?: boolean;
  state_id?: OcsfConfigStateId;
  state?: string;
  metadata: OcsfMetadata;
  device: OcsfDevice;
  dst_endpoint?: OcsfNetworkEndpoint;
  http_request?: OcsfHttpRequest;
  http_response?: OcsfHttpResponse;
  firewall_rule?: OcsfFirewallRule;
  finding_info?: OcsfFindingInfo;
  evidences?: OcsfEvidence[];
  remediation?: { desc: string };
  trace?: OcsfTrace;
  unmapped?: Record<string, unknown>;
}

export interface OcsfDeviceContext {
  sandboxId: string;
  sandboxName: string;
  hostname?: string;
  productName?: string;
  productVersion?: string;
}

const DEFAULT_PRODUCT_NAME = "OpenShell Cloudflare Outbound Proxy";
const DEFAULT_PRODUCT_VERSION = "0.1.0";
const DEFAULT_HOSTNAME = "cloudflare-container";

const SEVERITY_LABELS: Record<OcsfSeverityId, string> = {
  0: "Unknown",
  1: "Informational",
  2: "Low",
  3: "Medium",
  4: "High",
  5: "Critical",
  6: "Fatal",
  99: "Other",
};

const SEVERITY_SHORT: Record<OcsfSeverityId, string> = {
  0: "UNKNOWN",
  1: "INFO",
  2: "LOW",
  3: "MED",
  4: "HIGH",
  5: "CRIT",
  6: "FATAL",
  99: "OTHER",
};

const STATUS_LABELS: Record<OcsfStatusId, string> = {
  0: "Unknown",
  1: "Success",
  2: "Failure",
  99: "Other",
};

const ACTION_LABELS: Record<OcsfActionId, string> = {
  0: "Unknown",
  1: "Allowed",
  2: "Denied",
  3: "Observed",
  4: "Modified",
  99: "Other",
};

const DISPOSITION_LABELS: Record<OcsfDispositionId, string> = {
  0: "Unknown",
  1: "Allowed",
  2: "Blocked",
  15: "Detected",
  17: "Logged",
  19: "Alert",
  25: "Rejected",
  26: "Unauthorized",
  27: "Error",
  99: "Other",
};

const HTTP_METHOD_TO_ACTIVITY: Record<
  OcsfStandardHttpMethod,
  { id: OcsfHttpActivityId; name: string }
> = {
  CONNECT: { id: 1, name: "Connect" },
  DELETE: { id: 2, name: "Delete" },
  GET: { id: 3, name: "Get" },
  HEAD: { id: 4, name: "Head" },
  OPTIONS: { id: 5, name: "Options" },
  POST: { id: 6, name: "Post" },
  PUT: { id: 7, name: "Put" },
  TRACE: { id: 8, name: "Trace" },
  PATCH: { id: 9, name: "Patch" },
};

const HTTP_ACTIVITY_LABELS: Record<OcsfHttpActivityId, string> = {
  0: "Unknown",
  1: "Connect",
  2: "Delete",
  3: "Get",
  4: "Head",
  5: "Options",
  6: "Post",
  7: "Put",
  8: "Trace",
  9: "Patch",
  99: "Other",
};

const NETWORK_ACTIVITY_LABELS: Record<OcsfNetworkActivityId, string> = {
  0: "Unknown",
  1: "Open",
  2: "Close",
  3: "Reset",
  4: "Fail",
  5: "Refuse",
  6: "Traffic",
  7: "Listen",
  99: "Other",
};

const FINDING_ACTIVITY_LABELS: Record<OcsfFindingActivityId, string> = {
  0: "Unknown",
  1: "Create",
  2: "Update",
  3: "Close",
  99: "Other",
};

const CONFIG_ACTIVITY_LABELS: Record<OcsfConfigActivityId, string> = {
  0: "Unknown",
  1: "Log",
  2: "Collect",
  99: "Other",
};

const CLASS_SHORTHAND_PREFIX: Record<OcsfClassUid, string> = {
  2004: "FINDING",
  4001: "NET",
  4002: "HTTP",
  5019: "CONFIG",
};

const CANONICAL_PLACEHOLDER_PREFIX = "openshell:resolve:env:";
const ALIAS_PLACEHOLDER_MARKER = "OPENSHELL-RESOLVE-ENV-";
const ENCODED_CANONICAL_PREFIX = "openshell%3aresolve%3aenv%3a";
const ENCODED_ALIAS_MARKERS = [
  "openshell%2dresolve%2denv%2d",
  "openshell%2dresolve-env%2d",
  "openshell%2dresolve%2denv-",
  "openshell%2dresolve-env-",
  "openshell-resolve%2denv%2d",
  "openshell-resolve%2denv-",
  "openshell-resolve-env%2d",
] as const;

function isScrubStopCode(code: number): boolean {
  if (code <= 0x20 || code === 0x7f) {
    return true;
  }
  switch (code) {
    case 0x2f: // /
    case 0x3f: // ?
    case 0x23: // #
    case 0x26: // &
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
    case 0x5c: // \
      return true;
    default:
      return false;
  }
}

function isScrubAliasPrefixCode(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) || // A-Z
    (code >= 0x61 && code <= 0x7a) || // a-z
    (code >= 0x30 && code <= 0x39) || // 0-9
    code === 0x5f || // _
    code === 0x2d || // -
    code === 0x2e // .
  );
}

function scrubPlaceholdersLinear(input: string): string {
  const hasRaw =
    input.includes(CANONICAL_PLACEHOLDER_PREFIX) || input.includes(ALIAS_PLACEHOLDER_MARKER);
  const hasPct = input.includes("%");
  if (!hasRaw && !hasPct) {
    return input;
  }

  const ranges: Array<[number, number]> = [];

  if (hasRaw) {
    let idx = input.indexOf(CANONICAL_PLACEHOLDER_PREFIX);
    while (idx !== -1) {
      let end = idx + CANONICAL_PLACEHOLDER_PREFIX.length;
      while (end < input.length && !isScrubStopCode(input.charCodeAt(end))) {
        end += 1;
      }
      ranges.push([idx, end]);
      idx = input.indexOf(CANONICAL_PLACEHOLDER_PREFIX, end);
    }

    idx = input.indexOf(ALIAS_PLACEHOLDER_MARKER);
    while (idx !== -1) {
      let start = idx;
      while (start > 0 && isScrubAliasPrefixCode(input.charCodeAt(start - 1))) {
        start -= 1;
      }
      let end = idx + ALIAS_PLACEHOLDER_MARKER.length;
      while (end < input.length && !isScrubStopCode(input.charCodeAt(end))) {
        end += 1;
      }
      ranges.push([start, end]);
      idx = input.indexOf(ALIAS_PLACEHOLDER_MARKER, end);
    }
  }

  if (hasPct) {
    const lower = input.toLowerCase();
    let idx = lower.indexOf(ENCODED_CANONICAL_PREFIX);
    while (idx !== -1) {
      let end = idx + ENCODED_CANONICAL_PREFIX.length;
      while (end < input.length && !isScrubStopCode(input.charCodeAt(end))) {
        end += 1;
      }
      ranges.push([idx, end]);
      idx = lower.indexOf(ENCODED_CANONICAL_PREFIX, end);
    }

    for (const marker of ENCODED_ALIAS_MARKERS) {
      let mIdx = lower.indexOf(marker);
      while (mIdx !== -1) {
        let start = mIdx;
        while (start > 0 && isScrubAliasPrefixCode(input.charCodeAt(start - 1))) {
          start -= 1;
        }
        let end = mIdx + marker.length;
        while (end < input.length && !isScrubStopCode(input.charCodeAt(end))) {
          end += 1;
        }
        ranges.push([start, end]);
        mIdx = lower.indexOf(marker, end);
      }
    }
  }

  if (ranges.length === 0) {
    return input;
  }

  ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  let out = "";
  let cursor = 0;
  for (const [start, end] of ranges) {
    if (start < cursor) {
      continue;
    }
    out += input.slice(cursor, start) + "[CREDENTIAL]";
    cursor = end;
  }
  out += input.slice(cursor);
  return out;
}

/**
 * Strictly linear-time scrubber removing resolved credential values (raw and
 * percent-encoded) and raw/encoded OpenShell placeholders so zero secrets,
 * placeholders, or env keys leak into any OCSF field.
 */
export function scrubSensitiveText(text: string, resolvedSlots?: readonly string[]): string {
  let clean = text;
  if (resolvedSlots && resolvedSlots.length > 0) {
    const sorted = resolvedSlots
      .filter((s) => s.length > 0)
      .toSorted((a, b) => b.length - a.length);
    for (const slot of sorted) {
      if (clean.includes(slot)) {
        clean = clean.split(slot).join("[CREDENTIAL]");
      }
      const encoded = encodeURIComponent(slot);
      if (encoded !== slot && clean.includes(encoded)) {
        clean = clean.split(encoded).join("[CREDENTIAL]");
      }
    }
  }
  return scrubPlaceholdersLinear(clean);
}

/**
 * Redact a URL path for OCSF logging:
 * - Always strips query strings (`?...`) and fragments (`#...`)
 * - Scrubs resolved secret slots and raw/encoded placeholders
 */
export function redactPathForLog(path: string, resolvedSlots?: readonly string[]): string {
  let clean = path;
  const queryIdx = clean.indexOf("?");
  if (queryIdx !== -1) {
    clean = clean.slice(0, queryIdx);
  }
  const hashIdx = clean.indexOf("#");
  if (hashIdx !== -1) {
    clean = clean.slice(0, hashIdx);
  }
  clean = scrubSensitiveText(clean, resolvedSlots);
  return clean.length > 0 ? clean : "/";
}

function scrubRecord(
  obj: Record<string, unknown>,
  resolvedSlots?: readonly string[],
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    out[k] = scrubUnknown(v, resolvedSlots);
  }
  return out;
}

function scrubUnknown(value: unknown, resolvedSlots?: readonly string[]): unknown {
  if (typeof value === "string") {
    return scrubSensitiveText(value, resolvedSlots);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubUnknown(item, resolvedSlots));
  }
  if (value !== null && typeof value === "object") {
    return scrubRecord(value as Record<string, unknown>, resolvedSlots);
  }
  return value;
}

function isStandardHttpMethod(method: string): method is OcsfStandardHttpMethod {
  return method in HTTP_METHOD_TO_ACTIVITY;
}

function buildDevice(ctx: OcsfDeviceContext): OcsfDevice {
  return {
    hostname: ctx.hostname ?? DEFAULT_HOSTNAME,
    type_id: 99,
    type: "Sandbox",
    os: { name: "Linux", type_id: 200, type: "Linux" },
    container: {
      uid: ctx.sandboxId,
      name: ctx.sandboxName,
    },
  };
}

function buildMetadata(
  ctx: OcsfDeviceContext,
  profiles: string[],
  correlationUid?: string,
): OcsfMetadata {
  const metadata: OcsfMetadata = {
    version: "1.8.0",
    product: {
      name: ctx.productName ?? DEFAULT_PRODUCT_NAME,
      vendor_name: "OpenShell",
      version: ctx.productVersion ?? DEFAULT_PRODUCT_VERSION,
    },
    profiles,
    uid: crypto.randomUUID(),
  };
  if (correlationUid !== undefined) {
    metadata.correlation_uid = correlationUid;
  }
  return metadata;
}

export interface HttpActivityEventParams {
  context: OcsfDeviceContext;
  activityId?: OcsfHttpActivityId;
  severityId: OcsfSeverityId;
  statusId: OcsfStatusId;
  actionId: OcsfActionId;
  dispositionId: OcsfDispositionId;
  message: string;
  statusDetail?: string;
  method: string;
  scheme?: string;
  hostname: string;
  port?: number;
  path: string;
  resolvedSlots?: readonly string[];
  responseCode?: number;
  firewallRuleName: string;
  firewallRuleType: string;
  generation: number;
  policyHash: string;
  matchedPolicies: readonly string[];
  httpEventKind?: string;
  correlationUid?: string;
  traceUid?: string;
  requestSequence?: number;
  extraUnmapped?: Record<string, unknown>;
}

/**
 * Create an OCSF v1.8.0 `HTTP Activity` (`class_uid: 4002`) event conforming to
 * `http_activity@container+host+network_proxy+security_control.json` (or
 * `+trace.json` when `traceUid` is provided).
 */
export function createHttpActivityEvent(params: HttpActivityEventParams): OcsfEvent {
  const upperMethod = params.method.toUpperCase();
  const methodIsStandard = isStandardHttpMethod(upperMethod);
  const activityId: OcsfHttpActivityId =
    params.activityId ?? (methodIsStandard ? HTTP_METHOD_TO_ACTIVITY[upperMethod].id : 99);
  const activityName = HTTP_ACTIVITY_LABELS[activityId];
  const redactedPath = redactPathForLog(params.path, params.resolvedSlots);

  const profiles =
    params.traceUid !== undefined
      ? ["container", "host", "network_proxy", "security_control", "trace"]
      : ["container", "host", "network_proxy", "security_control"];

  const httpRequest: OcsfHttpRequest = {
    ...(methodIsStandard ? { http_method: upperMethod } : {}),
    url: {
      hostname: params.hostname,
      path: redactedPath,
      ...(params.port !== undefined ? { port: params.port } : {}),
      ...(params.scheme !== undefined ? { scheme: params.scheme } : {}),
    },
  };

  const unmapped: Record<string, unknown> = {
    ...(params.extraUnmapped ? scrubRecord(params.extraUnmapped, params.resolvedSlots) : {}),
    ...(!methodIsStandard ? { http_method: upperMethod } : {}),
    matched_policies: [...params.matchedPolicies].toSorted(),
    http_event_kind: params.httpEventKind ?? "decision",
    active_generation: params.generation,
    policy_hash: params.policyHash,
    ...(params.requestSequence !== undefined ? { request_sequence: params.requestSequence } : {}),
  };

  const event: OcsfEvent = {
    class_uid: 4002,
    class_name: "HTTP Activity",
    category_uid: 4,
    category_name: "Network Activity",
    activity_id: activityId,
    activity_name: activityName,
    type_uid: 4002 * 100 + activityId,
    type_name: `HTTP Activity: ${activityName}`,
    time: Date.now(),
    severity_id: params.severityId,
    severity: SEVERITY_LABELS[params.severityId],
    status_id: params.statusId,
    status: STATUS_LABELS[params.statusId],
    message: scrubSensitiveText(params.message, params.resolvedSlots),
    action_id: params.actionId,
    action: ACTION_LABELS[params.actionId],
    disposition_id: params.dispositionId,
    disposition: DISPOSITION_LABELS[params.dispositionId],
    metadata: buildMetadata(params.context, profiles, params.correlationUid),
    device: buildDevice(params.context),
    dst_endpoint: {
      domain: params.hostname,
      ...(params.port !== undefined ? { port: params.port } : {}),
    },
    http_request: httpRequest,
    firewall_rule: {
      name: params.firewallRuleName,
      type: params.firewallRuleType,
      version: String(params.generation),
    },
    unmapped,
  };

  if (params.statusDetail !== undefined) {
    event.status_detail = scrubSensitiveText(params.statusDetail, params.resolvedSlots);
  }
  if (params.responseCode !== undefined) {
    event.http_response = { code: params.responseCode };
  }
  if (params.traceUid !== undefined) {
    event.trace = { uid: params.traceUid };
  }

  return event;
}

export interface NetworkActivityEventParams {
  context: OcsfDeviceContext;
  activityId?: OcsfNetworkActivityId;
  severityId: OcsfSeverityId;
  statusId: OcsfStatusId;
  actionId: OcsfActionId;
  dispositionId: OcsfDispositionId;
  message: string;
  statusDetail?: string;
  domain?: string;
  ip?: string;
  port?: number;
  firewallRuleName?: string;
  firewallRuleType?: string;
  generation?: number;
  policyHash?: string;
  matchedPolicies?: readonly string[];
  correlationUid?: string;
  extraUnmapped?: Record<string, unknown>;
}

/**
 * Create an OCSF v1.8.0 `Network Activity` (`class_uid: 4001`) event conforming
 * to `network_activity@container+host+network_proxy+security_control.json`.
 */
export function createNetworkActivityEvent(params: NetworkActivityEventParams): OcsfEvent {
  const activityId: OcsfNetworkActivityId = params.activityId ?? 1;
  const activityName = NETWORK_ACTIVITY_LABELS[activityId];

  const event: OcsfEvent = {
    class_uid: 4001,
    class_name: "Network Activity",
    category_uid: 4,
    category_name: "Network Activity",
    activity_id: activityId,
    activity_name: activityName,
    type_uid: 4001 * 100 + activityId,
    type_name: `Network Activity: ${activityName}`,
    time: Date.now(),
    severity_id: params.severityId,
    severity: SEVERITY_LABELS[params.severityId],
    status_id: params.statusId,
    status: STATUS_LABELS[params.statusId],
    message: scrubSensitiveText(params.message),
    action_id: params.actionId,
    action: ACTION_LABELS[params.actionId],
    disposition_id: params.dispositionId,
    disposition: DISPOSITION_LABELS[params.dispositionId],
    metadata: buildMetadata(
      params.context,
      ["container", "host", "network_proxy", "security_control"],
      params.correlationUid,
    ),
    device: buildDevice(params.context),
  };

  if (params.statusDetail !== undefined) {
    event.status_detail = scrubSensitiveText(params.statusDetail);
  }
  if (params.domain !== undefined || params.ip !== undefined || params.port !== undefined) {
    event.dst_endpoint = {
      ...(params.domain !== undefined ? { domain: params.domain } : {}),
      ...(params.ip !== undefined ? { ip: params.ip } : {}),
      ...(params.port !== undefined ? { port: params.port } : {}),
    };
  }
  if (params.firewallRuleName !== undefined) {
    event.firewall_rule = {
      name: params.firewallRuleName,
      type: params.firewallRuleType ?? "opa",
      ...(params.generation !== undefined ? { version: String(params.generation) } : {}),
    };
  }
  if (
    params.generation !== undefined ||
    params.policyHash !== undefined ||
    params.matchedPolicies !== undefined ||
    params.extraUnmapped !== undefined
  ) {
    event.unmapped = {
      ...(params.extraUnmapped ? scrubRecord(params.extraUnmapped) : {}),
      ...(params.matchedPolicies !== undefined
        ? { matched_policies: [...params.matchedPolicies].toSorted() }
        : {}),
      ...(params.generation !== undefined ? { active_generation: params.generation } : {}),
      ...(params.policyHash !== undefined ? { policy_hash: params.policyHash } : {}),
    };
  }

  return event;
}

export interface DetectionFindingEventParams {
  context: OcsfDeviceContext;
  activityId?: OcsfFindingActivityId;
  findingUid: string;
  findingTitle: string;
  findingDesc?: string;
  message: string;
  severityId?: OcsfSeverityId;
  statusId?: OcsfStatusId;
  actionId?: OcsfActionId;
  dispositionId?: OcsfDispositionId;
  statusDetail?: string;
  evidences?: OcsfEvidence[];
  remediationDesc?: string;
  isAlert?: boolean;
  correlationUid?: string;
  unmapped?: Record<string, unknown>;
}

/**
 * Create an OCSF v1.8.0 `Detection Finding` (`class_uid: 2004`) event conforming
 * to `detection_finding@container+host+security_control.json`.
 */
export function createDetectionFindingEvent(params: DetectionFindingEventParams): OcsfEvent {
  const activityId: OcsfFindingActivityId = params.activityId ?? 1;
  const activityName = FINDING_ACTIVITY_LABELS[activityId];
  const severityId: OcsfSeverityId = params.severityId ?? 4;
  const statusId: OcsfStatusId = params.statusId ?? 2;
  const actionId: OcsfActionId = params.actionId ?? 2;
  const dispositionId: OcsfDispositionId = params.dispositionId ?? 2;

  const event: OcsfEvent = {
    class_uid: 2004,
    class_name: "Detection Finding",
    category_uid: 2,
    category_name: "Findings",
    activity_id: activityId,
    activity_name: activityName,
    type_uid: 2004 * 100 + activityId,
    type_name: `Detection Finding: ${activityName}`,
    time: Date.now(),
    severity_id: severityId,
    severity: SEVERITY_LABELS[severityId],
    status_id: statusId,
    status: STATUS_LABELS[statusId],
    message: scrubSensitiveText(params.message),
    action_id: actionId,
    action: ACTION_LABELS[actionId],
    disposition_id: dispositionId,
    disposition: DISPOSITION_LABELS[dispositionId],
    confidence_id: 3,
    confidence: "High",
    is_alert: params.isAlert ?? true,
    metadata: buildMetadata(
      params.context,
      ["container", "host", "security_control"],
      params.correlationUid,
    ),
    device: buildDevice(params.context),
    finding_info: {
      uid: params.findingUid,
      title: params.findingTitle,
      ...(params.findingDesc !== undefined ? { desc: scrubSensitiveText(params.findingDesc) } : {}),
    },
  };

  if (params.statusDetail !== undefined) {
    event.status_detail = scrubSensitiveText(params.statusDetail);
  }
  if (params.evidences !== undefined) {
    event.evidences = params.evidences.map((ev) => ({
      data: scrubRecord(ev.data),
    }));
  }
  if (params.remediationDesc !== undefined) {
    event.remediation = { desc: scrubSensitiveText(params.remediationDesc) };
  }
  if (params.unmapped !== undefined) {
    event.unmapped = scrubRecord(params.unmapped);
  }

  return event;
}

// ---------------------------------------------------------------------------
// OpenShell Detection Finding Factories
// ---------------------------------------------------------------------------

export function createCredentialEndpointMismatchFinding(params: {
  context: OcsfDeviceContext;
  policy: string;
  host: string;
  protocol?: string;
  correlationUid?: string;
}): OcsfEvent {
  return createDetectionFindingEvent({
    context: params.context,
    findingUid: "openshell.provider_credential.endpoint_mismatch",
    findingTitle: "Provider credential used at an unauthorized endpoint",
    message: `Provider credential blocked for unauthorized endpoint ${params.host}`,
    statusDetail: "credential_endpoint_mismatch",
    evidences: [
      {
        data: {
          policy: params.policy,
          host: params.host,
          ...(params.protocol ? { protocol: params.protocol } : {}),
          disposition: "denied",
        },
      },
    ],
    correlationUid: params.correlationUid,
  });
}

export function createCredentialPlacementMismatchFinding(params: {
  context: OcsfDeviceContext;
  policy: string;
  host: string;
  protocol?: string;
  correlationUid?: string;
}): OcsfEvent {
  return createDetectionFindingEvent({
    context: params.context,
    findingUid: "openshell.provider_credential.placement_mismatch",
    findingTitle: "Provider credential used at an unauthorized request location",
    message: `Provider credential blocked for unauthorized placement at ${params.host}`,
    statusDetail: "credential_placement_mismatch",
    evidences: [
      {
        data: {
          policy: params.policy,
          host: params.host,
          ...(params.protocol ? { protocol: params.protocol } : {}),
          disposition: "denied",
        },
      },
    ],
    correlationUid: params.correlationUid,
  });
}

export function createTrafficUninspectableFinding(params: {
  context: OcsfDeviceContext;
  policy: string;
  host: string;
  surface: string;
  reason: string;
  correlationUid?: string;
}): OcsfEvent {
  return createDetectionFindingEvent({
    context: params.context,
    findingUid: "openshell.credentials.traffic_uninspectable",
    findingTitle: "Credential-bearing traffic cannot be inspected",
    message: `Credential-bearing traffic on ${params.surface} blocked for ${params.host}: ${params.reason}`,
    statusDetail: "traffic_uninspectable",
    evidences: [
      {
        data: {
          policy: params.policy,
          host: params.host,
          surface: params.surface,
          reason: params.reason,
          disposition: "denied",
        },
      },
    ],
    correlationUid: params.correlationUid,
  });
}

export function createRequestAuthorityMismatchFinding(params: {
  context: OcsfDeviceContext;
  expectedHost: string;
  actualHost: string;
  correlationUid?: string;
}): OcsfEvent {
  return createDetectionFindingEvent({
    context: params.context,
    findingUid: "openshell.http.request_authority_mismatch",
    findingTitle: "HTTP request authority does not match the authorized tunnel endpoint",
    message: `HTTP Host '${params.actualHost}' does not match authorized TLS SNI '${params.expectedHost}'`,
    statusDetail: "request_authority_mismatch",
    evidences: [
      {
        data: {
          expected_host: params.expectedHost,
          actual_host: params.actualHost,
          disposition: "denied",
        },
      },
    ],
    correlationUid: params.correlationUid,
  });
}

export function createLandlockUnavailableFinding(params: {
  context: OcsfDeviceContext;
  reason: string;
  remediation?: string;
}): OcsfEvent {
  return createDetectionFindingEvent({
    context: params.context,
    findingUid: "landlock-unavailable",
    findingTitle: "Landlock Filesystem Sandbox Unavailable",
    findingDesc: params.reason,
    message: `Landlock filesystem sandbox unavailable: ${params.reason}`,
    severityId: 4,
    statusId: 2,
    actionId: 3,
    dispositionId: 19,
    remediationDesc:
      params.remediation ??
      "Rely on Cloudflare Container Firecracker microVM isolation or bake read-only mounts into the image.",
  });
}

export interface ConfigStateChangeEventParams {
  context: OcsfDeviceContext;
  activityId?: OcsfConfigActivityId;
  state: string;
  stateId?: OcsfConfigStateId;
  severityId?: OcsfSeverityId;
  statusId?: OcsfStatusId;
  actionId?: OcsfActionId;
  dispositionId?: OcsfDispositionId;
  message: string;
  statusDetail?: string;
  activeGeneration: number;
  policyHash: string;
  candidatePolicyHash?: string;
  extraUnmapped?: Record<string, unknown>;
}

/**
 * Create an OCSF v1.8.0 `Device Config State Change` (`class_uid: 5019`) event
 * conforming to `device_config_state_change@container+host+security_control.json`.
 */
export function createConfigStateChangeEvent(params: ConfigStateChangeEventParams): OcsfEvent {
  const activityId: OcsfConfigActivityId = params.activityId ?? 1;
  const activityName = CONFIG_ACTIVITY_LABELS[activityId];
  const severityId: OcsfSeverityId = params.severityId ?? 1;
  const statusId: OcsfStatusId = params.statusId ?? 1;
  const stateId: OcsfConfigStateId =
    params.stateId ??
    (params.state === "enabled" || params.state === "applying" || params.state === "built"
      ? 2
      : params.state === "disabled"
        ? 1
        : 99);

  const event: OcsfEvent = {
    class_uid: 5019,
    class_name: "Device Config State Change",
    category_uid: 5,
    category_name: "Discovery",
    activity_id: activityId,
    activity_name: activityName,
    type_uid: 5019 * 100 + activityId,
    type_name: `Device Config State Change: ${activityName}`,
    time: Date.now(),
    severity_id: severityId,
    severity: SEVERITY_LABELS[severityId],
    status_id: statusId,
    status: STATUS_LABELS[statusId],
    message: scrubSensitiveText(params.message),
    state_id: stateId,
    state: params.state,
    metadata: buildMetadata(params.context, ["container", "host", "security_control"]),
    device: buildDevice(params.context),
    unmapped: {
      ...(params.extraUnmapped ? scrubRecord(params.extraUnmapped) : {}),
      active_generation: params.activeGeneration,
      policy_hash: params.policyHash,
      ...(params.candidatePolicyHash !== undefined
        ? { candidate_policy_hash: params.candidatePolicyHash }
        : {}),
    },
  };

  if (params.actionId !== undefined) {
    event.action_id = params.actionId;
    event.action = ACTION_LABELS[params.actionId];
  }
  if (params.dispositionId !== undefined) {
    event.disposition_id = params.dispositionId;
    event.disposition = DISPOSITION_LABELS[params.dispositionId];
  }
  if (params.statusDetail !== undefined) {
    event.status_detail = scrubSensitiveText(params.statusDetail);
  }

  return event;
}

/**
 * Format an OCSF v1.8.0 event into OpenShell's human-readable shorthand log line.
 */
export function formatOcsfShorthand(event: OcsfEvent): string {
  const prefix = CLASS_SHORTHAND_PREFIX[event.class_uid] ?? "EVENT";
  const activity = event.activity_name.toUpperCase();
  const header = `${prefix}:${activity}`;
  const sev = `[${SEVERITY_SHORT[event.severity_id] ?? "UNKNOWN"}]`;
  const verdict = (event.action ?? event.status).toUpperCase();

  const parts: string[] = [header, sev, verdict];

  if (event.class_uid === 4002 && event.http_request) {
    const req = event.http_request;
    const scheme = req.url.scheme ?? "https";
    const defaultPort = scheme === "http" ? 80 : 443;
    const portSuffix =
      req.url.port !== undefined && req.url.port !== defaultPort ? `:${req.url.port}` : "";
    const urlStr = `${scheme}://${req.url.hostname}${portSuffix}${req.url.path}`;
    const methodStr =
      req.http_method ??
      (typeof event.unmapped?.http_method === "string" ? event.unmapped.http_method : "HTTP");
    parts.push(methodStr, urlStr);
    if (event.firewall_rule) {
      const genPart = event.firewall_rule.version ? ` gen:${event.firewall_rule.version}` : "";
      parts.push(`[policy:${event.firewall_rule.name}${genPart}]`);
    }
  } else if (event.class_uid === 4001 && event.dst_endpoint) {
    const target = event.dst_endpoint.domain ?? event.dst_endpoint.ip ?? "-";
    const portSuffix = event.dst_endpoint.port !== undefined ? `:${event.dst_endpoint.port}` : "";
    parts.push(`${target}${portSuffix}`);
    if (event.firewall_rule) {
      const genPart = event.firewall_rule.version ? ` gen:${event.firewall_rule.version}` : "";
      parts.push(`[policy:${event.firewall_rule.name}${genPart}]`);
    }
  } else if (event.class_uid === 2004 && event.finding_info) {
    parts.push(event.finding_info.uid, event.message);
  } else if (event.class_uid === 5019) {
    if (event.state) {
      parts.push(`[state:${event.state}]`);
    }
    parts.push(event.message);
    const gen = event.unmapped?.active_generation;
    if (typeof gen === "number") {
      parts.push(`[gen:${gen}]`);
    }
  } else {
    parts.push(event.message);
  }

  return parts.join(" ");
}
