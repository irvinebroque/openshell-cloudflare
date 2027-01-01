// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv, type ValidateFunction } from "ajv";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormatsMod from "ajv-formats";
import { afterAll, describe, expect, it } from "vitest";
import { OpenShellRuntimeEngine, type OcsfEvent, type PolicyIR } from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "../../..");
const CLI_BIN = path.join(REPO_ROOT, "target/release/openshell-cf");
const IR_SCHEMA_PATH = path.join(REPO_ROOT, "spec/policy-ir.schema.json");
const OCSF_DIR = path.join(REPO_ROOT, "conformance/ocsf-v1.8.0");
const SCENARIOS_PATH = path.join(REPO_ROOT, "conformance/scenarios.json");

interface ConformanceScenario {
  id: string;
  upstreamSource: string;
  category: string;
  policyYaml: string;
  providerYamls: string[];
  secrets: Record<string, string>;
  request: {
    method: string;
    url: string;
    headers: Record<string, string>;
    body: string | null;
    expectedSniHost: string | null;
  };
  expected: {
    allowed: boolean;
    status: number;
    auditViolation: boolean;
    errorCode: string | null;
    findingUid: string | null;
  };
}

interface ScenariosCorpus {
  upstreamRepo: string;
  upstreamRev: string;
  scenarios: ConformanceScenario[];
}

const corpus = JSON.parse(fs.readFileSync(SCENARIOS_PATH, "utf8")) as ScenariosCorpus;

const ajv2020 = new Ajv2020({ allErrors: true, strict: false });
const validatePolicyIr = ajv2020.compile(
  JSON.parse(fs.readFileSync(IR_SCHEMA_PATH, "utf8")) as Record<string, unknown>,
);

const addFormats =
  (addFormatsMod as unknown as { default?: (ajv: Ajv) => void }).default ??
  (addFormatsMod as unknown as (ajv: Ajv) => void);

function compileOcsf(filename: string): ValidateFunction {
  const schema = JSON.parse(fs.readFileSync(path.join(OCSF_DIR, filename), "utf8")) as Record<
    string,
    unknown
  >;
  const ajv = new Ajv({ allErrors: true, strict: false });
  addFormats(ajv);
  return ajv.compile(schema);
}

const ocsfValidators = {
  httpActivity: compileOcsf("http_activity@container+host+network_proxy+security_control.json"),
  httpActivityTrace: compileOcsf(
    "http_activity@container+host+network_proxy+security_control+trace.json",
  ),
  networkActivity: compileOcsf(
    "network_activity@container+host+network_proxy+security_control.json",
  ),
  detectionFinding: compileOcsf("detection_finding@container+host+security_control.json"),
  deviceConfigStateChange: compileOcsf(
    "device_config_state_change@container+host+security_control.json",
  ),
};

function assertValidOcsf(event: OcsfEvent, scenarioId: string): void {
  const classUid: number = event.class_uid;
  let validate: ValidateFunction;
  if (classUid === 4002) {
    validate =
      event.metadata.profiles.includes("trace") || event.trace !== undefined
        ? ocsfValidators.httpActivityTrace
        : ocsfValidators.httpActivity;
  } else if (classUid === 4001) {
    validate = ocsfValidators.networkActivity;
  } else if (classUid === 2004) {
    validate = ocsfValidators.detectionFinding;
  } else if (classUid === 5019) {
    validate = ocsfValidators.deviceConfigStateChange;
  } else {
    throw new Error(`[${scenarioId}] Unknown OCSF class_uid ${String(classUid)}`);
  }

  if (!validate(event)) {
    throw new Error(
      `[${scenarioId}] OCSF validation failed for class ${classUid}:\n${JSON.stringify(validate.errors, null, 2)}`,
    );
  }
}

const scratchRoot = fs.mkdtempSync(path.join(os.tmpdir(), "openshell-conformance-"));

afterAll(() => {
  fs.rmSync(scratchRoot, { recursive: true, force: true });
});

function compileScenarioToIr(scenario: ConformanceScenario): PolicyIR {
  const dir = path.join(scratchRoot, scenario.id);
  fs.mkdirSync(dir, { recursive: true });
  const policyPath = path.join(dir, "policy.yaml");
  fs.writeFileSync(policyPath, scenario.policyYaml, "utf8");

  const args = ["emit-ir", policyPath, "--mode", "best-effort", "--allow-vm-scoped-binaries"];
  scenario.providerYamls.forEach((yamlText, idx) => {
    const providerPath = path.join(dir, `provider-${idx}.yaml`);
    fs.writeFileSync(providerPath, yamlText, "utf8");
    args.push("--provider", providerPath);
  });

  const stdout = execFileSync(CLI_BIN, args, {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  const ir = JSON.parse(stdout) as PolicyIR;
  if (!validatePolicyIr(ir)) {
    throw new Error(
      `[${scenario.id}] PolicyIR schema validation failed:\n${JSON.stringify(validatePolicyIr.errors, null, 2)}`,
    );
  }
  return ir;
}

describe("Upstream NVIDIA OpenShell Policy Conformance Suite (45 scenarios)", () => {
  it("loads all 45 upstream conformance scenarios", () => {
    expect(corpus.scenarios).toHaveLength(45);
  });

  it.each(corpus.scenarios)("$category :: $id", async (scenario) => {
    const ir = compileScenarioToIr(scenario);

    const engine = new OpenShellRuntimeEngine({
      ir,
      sandboxId: `sbx-${scenario.id}`,
      sandboxName: scenario.id,
      resolveSecret: (secretName) => {
        if (secretName in scenario.secrets) {
          return scenario.secrets[secretName];
        }
        const stripped = secretName.startsWith("OPENSHELL_SECRET_")
          ? secretName.slice("OPENSHELL_SECRET_".length)
          : secretName;
        return scenario.secrets[stripped];
      },
      upstreamFetch: async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });

    const method = scenario.request.method.toUpperCase();
    const canHaveBody = method !== "GET" && method !== "HEAD";
    const init: RequestInit = {
      method,
      headers: scenario.request.headers,
      ...(canHaveBody && scenario.request.body !== null ? { body: scenario.request.body } : {}),
    };
    const req = new Request(scenario.request.url, init);
    const decision = await engine.handleRequest(req, {
      expectedSniHost: scenario.request.expectedSniHost ?? undefined,
    });

    expect(decision.allowed).toBe(scenario.expected.allowed);
    expect(decision.response.status).toBe(scenario.expected.status);
    expect(Boolean(decision.auditViolation)).toBe(Boolean(scenario.expected.auditViolation));

    if (scenario.expected.errorCode) {
      const payload = (await decision.response.clone().json()) as { error?: string };
      expect(payload.error).toBe(scenario.expected.errorCode);
    }

    if (scenario.expected.findingUid) {
      const finding = decision.events.find(
        (ev) => ev.class_uid === 2004 && ev.finding_info?.uid === scenario.expected.findingUid,
      );
      expect(
        finding,
        `expected 2004 DetectionFinding with uid=${scenario.expected.findingUid}`,
      ).toBeDefined();
    }

    expect(decision.events.length).toBeGreaterThan(0);
    for (const ev of decision.events) {
      assertValidOcsf(ev, scenario.id);
    }
  });
});
