// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import { beforeAll, describe, expect, it } from "vitest";
import {
  OpenShellSandboxController,
  OpenShellWasmCompiler,
  type DurableObjectStateLike,
  type FetcherLike,
  type OcsfEvent,
  type PolicyIR,
} from "../src/index.js";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, "../../..");
const CLI_BIN = path.join(REPO_ROOT, "target/release/openshell-cf");
const WASM_PATH = path.join(
  REPO_ROOT,
  "target/wasm32-unknown-unknown/wasm-release/openshell_cf_wasm.wasm",
);
const IR_SCHEMA_PATH = path.join(REPO_ROOT, "spec/policy-ir.schema.json");
const SRE_POLICY_PATH = path.join(REPO_ROOT, "examples/sre-agent/policy.yaml");
const AWS_PROVIDER_PATH = path.join(REPO_ROOT, "examples/providers/aws.yaml");

const ajv2020 = new Ajv2020({ allErrors: true, strict: false });
const irSchema = JSON.parse(fs.readFileSync(IR_SCHEMA_PATH, "utf8")) as Record<string, unknown>;
const validatePolicyIr = ajv2020.compile(irSchema);

const SRE_POLICY_YAML = fs.readFileSync(SRE_POLICY_PATH, "utf8");
const AWS_PROVIDER_YAML = fs.readFileSync(AWS_PROVIDER_PATH, "utf8");

function createInMemoryDoState(name = "wasm-hot-reload-test"): {
  ctx: DurableObjectStateLike;
  storageMap: Map<string, unknown>;
} {
  const storageMap = new Map<string, unknown>();
  const ctx: DurableObjectStateLike = {
    id: {
      name,
      toString: () => `do-id-${name}`,
    },
    storage: {
      async get<T = unknown>(key: string): Promise<T | undefined> {
        const value = storageMap.get(key);
        return value === undefined ? undefined : (structuredClone(value) as T);
      },
      async put<T = unknown>(key: string, value: T): Promise<void> {
        storageMap.set(key, structuredClone(value));
      },
      async delete(key: string): Promise<boolean> {
        return storageMap.delete(key);
      },
    },
    async blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T> {
      return callback();
    },
  };
  return { ctx, storageMap };
}

function appendStatuspageEndpoint(baseYaml: string): string {
  return `${baseYaml.trimEnd()}

  statuspage_api:
    name: statuspage-readonly
    endpoints:
      - host: api.statuspage.io
        port: 443
        protocol: rest
        enforcement: enforce
        rules:
          - allow:
              method: GET
              path: /v1/pages/**
    binaries:
      - path: "/**"
`;
}

function mutateFilesystemReadOnly(baseYaml: string): string {
  const updated = baseYaml.replace(
    "read_only: [/bin, /usr, /lib, /etc, /app, /var/log]",
    "read_only: [/bin, /usr, /lib, /etc, /app, /var/log, /opt]",
  );
  if (updated === baseYaml) {
    throw new Error("Failed to mutate filesystem_policy.read_only in SRE policy fixture");
  }
  return updated;
}

describe("OpenShell Wasm Compiler + Live YAML Hot-Reload", () => {
  let compiler: OpenShellWasmCompiler;
  let wasmBytes: Uint8Array<ArrayBuffer>;

  beforeAll(async () => {
    wasmBytes = new Uint8Array(fs.readFileSync(WASM_PATH));
    compiler = await OpenShellWasmCompiler.fromBytes(wasmBytes);
  });

  it("produces byte-for-byte identical PolicyIR JSON and policyHash compared to native openshell-cf emit-ir", () => {
    const nativeStdout = execFileSync(
      CLI_BIN,
      ["emit-ir", SRE_POLICY_PATH, "--provider", AWS_PROVIDER_PATH],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    const nativeIr = JSON.parse(nativeStdout) as PolicyIR;

    const wasmResult = compiler.compilePolicyYaml({
      policyYaml: SRE_POLICY_YAML,
      providerYamls: [AWS_PROVIDER_YAML],
    });
    expect(wasmResult.ok).toBe(true);
    if (!wasmResult.ok) {
      throw new Error(wasmResult.error);
    }

    expect(wasmResult.ir.policyHash).toBe(nativeIr.policyHash);
    expect(JSON.stringify(wasmResult.ir)).toBe(JSON.stringify(nativeIr));

    const schemaValid = validatePolicyIr(wasmResult.ir);
    if (!schemaValid) {
      throw new Error(
        `Wasm PolicyIR schema validation failed:\n${JSON.stringify(validatePolicyIr.errors, null, 2)}`,
      );
    }
    expect(schemaValid).toBe(true);
  });

  it("classifies network-only vs filesystem_policy changes via diffPolicyYaml", () => {
    const networkOnlyYaml = appendStatuspageEndpoint(SRE_POLICY_YAML);
    const networkDiff = compiler.diffPolicyYaml(SRE_POLICY_YAML, networkOnlyYaml);
    expect(networkDiff.ok).toBe(true);
    expect(networkDiff.hotReloadable).toBe(true);
    expect(networkDiff.violations).toHaveLength(0);

    const fsMutatedYaml = mutateFilesystemReadOnly(SRE_POLICY_YAML);
    const fsDiff = compiler.diffPolicyYaml(SRE_POLICY_YAML, fsMutatedYaml);
    expect(fsDiff.ok).toBe(true);
    expect(fsDiff.hotReloadable).toBe(false);
    expect(fsDiff.violations.length).toBeGreaterThan(0);
    expect(
      fsDiff.violations.some(
        (v) =>
          v.path.includes("filesystem") ||
          v.code.includes("filesystem") ||
          v.code.includes("immutable"),
      ),
    ).toBe(true);
  });

  it("handles live POST /_openshell/policy with text/yaml: 200 reload, 400 invalid YAML, 409 immutable edit", async () => {
    const initial = compiler.compilePolicyYaml({
      policyYaml: SRE_POLICY_YAML,
      providerYamls: [AWS_PROVIDER_YAML],
    });
    expect(initial.ok).toBe(true);
    if (!initial.ok) {
      throw new Error(initial.error);
    }

    const events: OcsfEvent[] = [];
    const { ctx, storageMap } = createInMemoryDoState("sre-wasm-yaml");
    const dummyBinding: FetcherLike = {
      fetch: async () => new Response("ok"),
    };

    const controller = new OpenShellSandboxController({
      ctx,
      ir: initial.ir,
      controlAuth: { allowUnauthenticated: true },
      maxPolicyPayloadBytes: 64 * 1024,
      yamlCompiler: compiler,
      providerYamls: [AWS_PROVIDER_YAML],
      createOutboundBinding: () => dummyBinding,
      onEvent: (ev) => events.push(ev),
    });

    // 0. Oversized YAML body -> HTTP 413 before entering Wasm linear memory
    const oversizedYamlResp = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/policy", {
        method: "POST",
        headers: { "content-type": "text/yaml; charset=utf-8" },
        body: `# ${"a".repeat(70 * 1024)}\n`,
      }),
    );
    expect(oversizedYamlResp.status).toBe(413);

    // 1. Valid network-only YAML edit -> HTTP 200, generation 2, persisted to storage, OCSF 5019 enabled
    const networkOnlyYaml = appendStatuspageEndpoint(SRE_POLICY_YAML);
    const okResp = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/policy", {
        method: "POST",
        headers: { "content-type": "text/yaml; charset=utf-8" },
        body: networkOnlyYaml,
      }),
    );
    expect(okResp.status).toBe(200);
    const okBody = (await okResp.json()) as {
      ok: boolean;
      generation: number;
      policyHash: string;
    };
    expect(okBody.ok).toBe(true);
    expect(okBody.generation).toBe(2);
    expect(okBody.policyHash).not.toBe(initial.ir.policyHash);

    const persisted = storageMap.get("openshell:policy_ir") as PolicyIR | undefined;
    expect(persisted).toBeDefined();
    expect(persisted?.generation).toBe(2);
    expect(persisted?.policyHash).toBe(okBody.policyHash);
    expect(persisted?.endpoints.some((ep) => ep.host === "api.statuspage.io")).toBe(true);

    const enabledEvent = events.at(-1);
    expect(enabledEvent?.class_uid).toBe(5019);
    expect(enabledEvent?.state).toBe("enabled");
    expect(enabledEvent?.status_id).toBe(1);

    // 2. Invalid YAML / unknown field -> HTTP 400 (yaml_compile_failed), generation remains 2
    const invalidYaml = `${SRE_POLICY_YAML.trimEnd()}\nunknown_top_level_field: true\n`;
    const badResp = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/policy", {
        method: "POST",
        headers: { "content-type": "text/yaml" },
        body: invalidYaml,
      }),
    );
    expect(badResp.status).toBe(400);
    const badBody = (await badResp.json()) as {
      ok: boolean;
      error: string;
      message: string;
    };
    expect(badBody.ok).toBe(false);
    expect(badBody.error).toBe("yaml_compile_failed");
    expect(controller.getActivePolicyIR().generation).toBe(2);

    // 3. Immutable filesystem_policy edit -> HTTP 409, retains generation 2, OCSF 5019 retained_last_valid
    const fsMutatedYaml = mutateFilesystemReadOnly(networkOnlyYaml);
    const conflictResp = await controller.handleControlRequest(
      new Request("https://sandbox.internal/_openshell/policy", {
        method: "POST",
        headers: { "content-type": "text/yaml" },
        body: fsMutatedYaml,
      }),
    );
    expect(conflictResp.status).toBe(409);
    const conflictBody = (await conflictResp.json()) as {
      ok: boolean;
      generation: number;
      policyHash: string;
      violations: Array<{ code: string; path: string }>;
    };
    expect(conflictBody.ok).toBe(false);
    expect(conflictBody.generation).toBe(2);
    expect(conflictBody.policyHash).toBe(okBody.policyHash);
    expect(conflictBody.violations.some((v) => v.code === "immutable_filesystem")).toBe(true);

    expect(controller.getActivePolicyIR().generation).toBe(2);
    const rejectedEvent = events.at(-1);
    expect(rejectedEvent?.class_uid).toBe(5019);
    expect(rejectedEvent?.state).toBe("retained_last_valid");
    expect(rejectedEvent?.status_id).toBe(2);
  });

  it("compiles 20 consecutive SRE YAML policies in Wasm with average latency < 15 ms", () => {
    // Warm up one compilation before timing
    const warmup = compiler.compilePolicyYaml({
      policyYaml: SRE_POLICY_YAML,
      providerYamls: [AWS_PROVIDER_YAML],
    });
    expect(warmup.ok).toBe(true);

    const iterations = 20;
    const t0 = performance.now();
    for (let i = 0; i < iterations; i++) {
      const res = compiler.compilePolicyYaml({
        policyYaml: SRE_POLICY_YAML,
        providerYamls: [AWS_PROVIDER_YAML],
        options: { generation: i + 1 },
      });
      expect(res.ok).toBe(true);
    }
    const elapsedMs = performance.now() - t0;
    const avgMs = elapsedMs / iterations;

    console.log(
      `[openshell-cf-wasm] size=${wasmBytes.byteLength} bytes | ${iterations} compiles in ${elapsedMs.toFixed(2)} ms (avg ${avgMs.toFixed(3)} ms/compile)`,
    );
    expect(avgMs).toBeLessThan(15);
  });

  it("C5: raw Wasm compile_policy_json(0, 0) and diff_policies_json(0, 0) never trap on null/empty input", async () => {
    const mod = await WebAssembly.compile(wasmBytes);
    const instance = await WebAssembly.instantiate(mod, {});
    const exports = instance.exports as {
      memory: WebAssembly.Memory;
      compile_policy_json: (ptr: number, len: number) => bigint;
      diff_policies_json: (ptr: number, len: number) => bigint;
      dealloc: (ptr: number, len: number) => void;
    };
    const decoder = new TextDecoder();

    const readPacked = (packed: bigint): Record<string, unknown> => {
      const outPtr = Number((packed >> 32n) & 0xffffffffn);
      const outLen = Number(packed & 0xffffffffn);
      const slice = new Uint8Array(exports.memory.buffer, outPtr, outLen);
      const text = decoder.decode(slice);
      exports.dealloc(outPtr, outLen);
      return JSON.parse(text) as Record<string, unknown>;
    };

    const compileNullEmpty = readPacked(exports.compile_policy_json(0, 0));
    expect(compileNullEmpty.ok).toBe(false);
    expect(typeof compileNullEmpty.error).toBe("string");

    const compileNullNonEmpty = readPacked(exports.compile_policy_json(0, 8));
    expect(compileNullNonEmpty.ok).toBe(false);
    expect(compileNullNonEmpty.error).toBe("null input pointer");

    const diffNullEmpty = readPacked(exports.diff_policies_json(0, 0));
    expect(diffNullEmpty.ok).toBe(false);
    expect(diffNullEmpty.hotReloadable).toBe(false);
  });

  it("C6: rejects a 14-level provider YAML Billion Laughs alias bomb in Wasm without memory blowup", () => {
    const bombLines = [
      "id: bomb",
      "a0: &a0 [x, x, x, x]",
      ...Array.from(
        { length: 13 },
        (_, i) => `a${i + 1}: &a${i + 1} [*a${i}, *a${i}, *a${i}, *a${i}]`,
      ),
      "credentials: []",
    ];
    const result = compiler.compilePolicyYaml({
      policyYaml: "version: 1\nnetwork_policies: {}\n",
      providerYamls: [bombLines.join("\n")],
    });
    expect(result.ok).toBe(false);
  });
});
