// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv, type ValidateFunction } from "ajv";
import addFormatsMod from "ajv-formats";
import { describe, expect, it } from "vitest";
import {
  OpenShellRuntimeEngine,
  createConfigStateChangeEvent,
  createCredentialEndpointMismatchFinding,
  createCredentialPlacementMismatchFinding,
  createHttpActivityEvent,
  createLandlockUnavailableFinding,
  createNetworkActivityEvent,
  createRequestAuthorityMismatchFinding,
  createTrafficUninspectableFinding,
  type OcsfDeviceContext,
  type OcsfEvent,
  type PolicyIR,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "../../..");
const OCSF_DIR = path.join(REPO_ROOT, "conformance/ocsf-v1.8.0");

const addFormats =
  (addFormatsMod as unknown as { default?: (ajv: Ajv) => void }).default ??
  (addFormatsMod as unknown as (ajv: Ajv) => void);

function compileOcsfSchema(filename: string): ValidateFunction {
  const schemaPath = path.join(OCSF_DIR, filename);
  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8")) as Record<string, unknown>;
  expect(schema.$schema).toBe("http://json-schema.org/draft-07/schema#");
  const ajv = new Ajv({ allErrors: true, strict: false });
  addFormats(ajv);
  return ajv.compile(schema);
}

const validators = {
  httpActivity: compileOcsfSchema(
    "http_activity@container+host+network_proxy+security_control.json",
  ),
  httpActivityTrace: compileOcsfSchema(
    "http_activity@container+host+network_proxy+security_control+trace.json",
  ),
  networkActivity: compileOcsfSchema(
    "network_activity@container+host+network_proxy+security_control.json",
  ),
  detectionFinding: compileOcsfSchema("detection_finding@container+host+security_control.json"),
  deviceConfigStateChange: compileOcsfSchema(
    "device_config_state_change@container+host+security_control.json",
  ),
};

function selectValidator(event: OcsfEvent): { name: string; validate: ValidateFunction } {
  if (event.class_uid === 4002) {
    const hasTrace = event.metadata.profiles.includes("trace") || event.trace !== undefined;
    return hasTrace
      ? { name: "http_activity+trace", validate: validators.httpActivityTrace }
      : { name: "http_activity", validate: validators.httpActivity };
  }
  if (event.class_uid === 4001) {
    return { name: "network_activity", validate: validators.networkActivity };
  }
  if (event.class_uid === 2004) {
    return { name: "detection_finding", validate: validators.detectionFinding };
  }
  if (event.class_uid === 5019) {
    return { name: "device_config_state_change", validate: validators.deviceConfigStateChange };
  }
  throw new Error(`Unsupported OCSF class_uid: ${String(event.class_uid)}`);
}

function assertValidOcsfEvent(event: OcsfEvent, label: string): void {
  const { name, validate } = selectValidator(event);
  const ok = validate(event);
  if (!ok) {
    throw new Error(
      `OCSF v1.8.0 schema (${name}) validation failed for [${label}]:\n${JSON.stringify(validate.errors, null, 2)}\nEvent:\n${JSON.stringify(event, null, 2)}`,
    );
  }
}

const deviceContext: OcsfDeviceContext = {
  sandboxId: "sbx-ocsf-001",
  sandboxName: "ocsf-validator",
  hostname: "cf-sandbox-01",
};

const sampleHash = "a".repeat(64);

function makeSampleIr(): PolicyIR {
  return {
    irVersion: 1,
    policyHash: sampleHash,
    generation: 1,
    appName: "ocsf-test",
    compatibilityDate: "2026-12-30",
    mode: "strict",
    immutableStartup: {
      filesystem: { includeWorkdir: true, readOnly: ["/usr"], readWrite: ["/workspace"] },
      landlock: { compatibility: "best_effort" },
      process: { runAsUser: "sandbox", runAsGroup: "sandbox" },
    },
    container: {
      schedulingPolicy: "durable_object",
      image: "debian:trixie-slim",
      instance: "standard-1",
      enableInternet: false,
      sshEnabled: false,
      inactivityTimeoutMs: 600_000,
      workdir: "/workspace",
      caTrustMode: "direct-wildcard",
      trustEnv: {},
      placeholderEnv: {},
    },
    intercepts: [{ kind: "https", target: "*", entriesUsed: 2, policyKeys: ["api"] }],
    endpoints: [
      {
        id: "ep-enforce",
        policyKey: "api",
        policyName: "enforced-api",
        host: "api.enforced.example",
        ports: [443],
        pathSelector: "/**",
        specificityScore: 100,
        protocol: "rest",
        enforcement: "enforce",
        access: "read-only",
        allowEncodedSlash: false,
        forwardRequestId: true,
        forwardTraceContext: false,
        requestBodyCredentialRewrite: false,
        allowUninspectedCredentials: false,
        allowPlaintextCredentials: false,
        rules: [],
        denyRules: [],
        binaries: ["/**"],
      },
      {
        id: "ep-trace-audit",
        policyKey: "audit_trace",
        policyName: "audited-trace-api",
        host: "trace.audit.example",
        ports: [443],
        pathSelector: "/**",
        specificityScore: 100,
        protocol: "rest",
        enforcement: "audit",
        access: "read-only",
        allowEncodedSlash: false,
        forwardRequestId: true,
        forwardTraceContext: true,
        requestBodyCredentialRewrite: false,
        allowUninspectedCredentials: false,
        allowPlaintextCredentials: false,
        rules: [],
        denyRules: [],
        binaries: ["/**"],
      },
    ],
    middlewares: [],
    credentials: [],
    secretsRequired: [],
    federatedCredentials: [],
    compatibility: {
      compatible: true,
      summary: { native: 2, degraded: 0, unsupported: 0 },
      interceptBudget: { strategy: "wildcard", usedEntries: 2, maxEntries: 128 },
      findings: [],
    },
  };
}

describe("OCSF v1.8.0 schema validation with OpenShell fixtures", () => {
  it("compiles all 5 official upstream OCSF v1.8.0 JSON schemas", () => {
    const schemaFiles = fs.readdirSync(OCSF_DIR).filter((f) => f.endsWith(".json"));
    expect(schemaFiles).toHaveLength(5);
    expect(typeof validators.httpActivity).toBe("function");
    expect(typeof validators.httpActivityTrace).toBe("function");
    expect(typeof validators.networkActivity).toBe("function");
    expect(typeof validators.detectionFinding).toBe("function");
    expect(typeof validators.deviceConfigStateChange).toBe("function");
  });

  it("validates 4002 HTTP Activity events (allowed, denied, audited, non-standard method, and +trace)", async () => {
    const engine = new OpenShellRuntimeEngine({
      ir: makeSampleIr(),
      sandboxId: deviceContext.sandboxId,
      sandboxName: deviceContext.sandboxName,
      hostname: deviceContext.hostname,
      resolveSecret: () => undefined,
      upstreamFetch: async () => new Response("ok", { status: 200 }),
    });

    // Allowed (4002 without trace)
    const allowed = await engine.handleRequest(
      new Request("https://api.enforced.example/items?secret=123", { method: "GET" }),
    );
    expect(allowed.allowed).toBe(true);
    expect(allowed.events.length).toBeGreaterThan(0);
    for (const ev of allowed.events) {
      assertValidOcsfEvent(ev, "4002 allowed");
      expect(ev.http_request?.url.path).toBe("/items");
    }

    // Denied (4002 without trace)
    const denied = await engine.handleRequest(
      new Request("https://api.enforced.example/items", { method: "DELETE" }),
    );
    expect(denied.allowed).toBe(false);
    for (const ev of denied.events) {
      assertValidOcsfEvent(ev, "4002 denied");
    }

    // Audited + forwardTraceContext: true (4002 +trace schema!)
    const auditedTrace = await engine.handleRequest(
      new Request("https://trace.audit.example/items", {
        method: "POST",
        body: "payload",
      }),
    );
    expect(auditedTrace.allowed).toBe(true);
    expect(auditedTrace.auditViolation).toBeDefined();
    expect(auditedTrace.events).toHaveLength(1);
    const traceEvent = auditedTrace.events[0]!;
    expect(traceEvent.trace?.uid).toMatch(/^[0-9a-f]{32}$/);
    expect(traceEvent.metadata.profiles).toContain("trace");
    assertValidOcsfEvent(traceEvent, "4002 audited +trace");

    // Non-standard HTTP method (PROPFIND) routed to unmapped.http_method & activity_id=99
    const customMethodEv = createHttpActivityEvent({
      context: deviceContext,
      severityId: 3,
      statusId: 2,
      actionId: 2,
      dispositionId: 2,
      message: "Custom HTTP method denied",
      statusDetail: "l7_policy_denied",
      method: "PROPFIND",
      scheme: "https",
      hostname: "api.enforced.example",
      port: 443,
      path: "/dav/root",
      responseCode: 403,
      firewallRuleName: "enforced-api",
      firewallRuleType: "opa",
      generation: 1,
      policyHash: sampleHash,
      matchedPolicies: ["enforced-api"],
      correlationUid: crypto.randomUUID(),
      requestSequence: 1,
    });
    assertValidOcsfEvent(customMethodEv, "4002 custom HTTP method");
  });

  it("validates 4001 Network Activity events (allowed & denied)", () => {
    const allowedNet = createNetworkActivityEvent({
      context: deviceContext,
      activityId: 1,
      severityId: 1,
      statusId: 1,
      actionId: 1,
      dispositionId: 1,
      message: "TCP connection opened to api.enforced.example:443",
      domain: "api.enforced.example",
      port: 443,
      firewallRuleName: "enforced-api",
      firewallRuleType: "opa",
      generation: 1,
      policyHash: sampleHash,
      matchedPolicies: ["enforced-api"],
    });
    assertValidOcsfEvent(allowedNet, "4001 allowed");

    const deniedNet = createNetworkActivityEvent({
      context: deviceContext,
      activityId: 5,
      severityId: 4,
      statusId: 2,
      actionId: 2,
      dispositionId: 2,
      message: "TCP connection refused to 169.254.169.254:80",
      statusDetail: "always_blocked_ip",
      ip: "169.254.169.254",
      port: 80,
      firewallRuleName: "-",
      firewallRuleType: "mechanistic",
      generation: 1,
      policyHash: sampleHash,
      matchedPolicies: [],
    });
    assertValidOcsfEvent(deniedNet, "4001 denied");
  });

  it("validates all 5 OpenShell 2004 Detection Finding event types", () => {
    const findings: Array<[string, OcsfEvent]> = [
      [
        "openshell.provider_credential.endpoint_mismatch",
        createCredentialEndpointMismatchFinding({
          context: deviceContext,
          policy: "github-api",
          host: "evil.example.com",
          protocol: "rest",
          correlationUid: crypto.randomUUID(),
        }),
      ],
      [
        "openshell.provider_credential.placement_mismatch",
        createCredentialPlacementMismatchFinding({
          context: deviceContext,
          policy: "github-api",
          host: "api.github.com",
          protocol: "rest",
          correlationUid: crypto.randomUUID(),
        }),
      ],
      [
        "openshell.credentials.traffic_uninspectable",
        createTrafficUninspectableFinding({
          context: deviceContext,
          policy: "github-api",
          host: "api.github.com",
          surface: "http-request-body",
          reason: "Compressed request body cannot be inspected for credential placeholders",
          correlationUid: crypto.randomUUID(),
        }),
      ],
      [
        "openshell.http.request_authority_mismatch",
        createRequestAuthorityMismatchFinding({
          context: deviceContext,
          expectedHost: "api.enforced.example",
          actualHost: "evil.example.com",
          correlationUid: crypto.randomUUID(),
        }),
      ],
      [
        "landlock-unavailable",
        createLandlockUnavailableFinding({
          context: deviceContext,
          reason:
            "The dedicated microVM isolates the container. Guest Landlock rules are unavailable.",
        }),
      ],
    ];

    for (const [expectedUid, ev] of findings) {
      expect(ev.class_uid).toBe(2004);
      expect(ev.finding_info?.uid).toBe(expectedUid);
      assertValidOcsfEvent(ev, `2004 ${expectedUid}`);
    }
  });

  it("validates 5019 Device Config State Change events (hot-reload enabled and retained_last_valid)", () => {
    const enabledEvent = createConfigStateChangeEvent({
      context: deviceContext,
      state: "enabled",
      stateId: 2,
      severityId: 1,
      statusId: 1,
      actionId: 4,
      dispositionId: 1,
      message: "Policy hot-reloaded to generation 2",
      activeGeneration: 2,
      policyHash: "b".repeat(64),
    });
    assertValidOcsfEvent(enabledEvent, "5019 enabled");

    const rejectedEvent = createConfigStateChangeEvent({
      context: deviceContext,
      state: "retained_last_valid",
      stateId: 99,
      severityId: 3,
      statusId: 2,
      actionId: 2,
      dispositionId: 25,
      message: "Policy hot reload rejected (1 violation(s)); retained generation 2",
      statusDetail: "immutable_filesystem",
      activeGeneration: 2,
      policyHash: "b".repeat(64),
      candidatePolicyHash: "c".repeat(64),
      extraUnmapped: {
        violations: [
          {
            code: "immutable_filesystem",
            path: "filesystem",
            message: "filesystem policy is startup-immutable",
          },
        ],
      },
    });
    assertValidOcsfEvent(rejectedEvent, "5019 retained_last_valid");
  });
});
