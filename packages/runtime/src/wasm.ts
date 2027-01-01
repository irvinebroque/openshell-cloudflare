// SPDX-License-Identifier: Apache-2.0

/**
 * Zero-dependency WebAssembly bridge for `openshell-cf-wasm` (compiling
 * upstream NVIDIA `openshell-policy-schema` + `openshell-cf-ir` into
 * `wasm32-unknown-unknown`).
 *
 * Works identically in:
 * - Cloudflare Workers (`workerd`): pass the statically imported
 *   `WebAssembly.Module` to `OpenShellWasmCompiler.fromModule(wasmModule)`
 * - Node.js 22 / Deno / Bun / browsers: pass raw `.wasm` bytes to
 *   `OpenShellWasmCompiler.fromBytes(bytes)`
 */

import {
  assertValidPolicyIR,
  type CloudflareCustomResources,
  type CloudflareInstanceType,
  type PolicyIR,
  type TranslationMode,
} from "./ir.js";

/** Maximum UTF-8 byte length accepted by the Wasm JSON bridge (4 MiB). */
export const MAX_WASM_INPUT_BYTES = 4 * 1024 * 1024;

export interface WasmPolicyViolation {
  code: string;
  path: string;
  message: string;
}

export interface WasmCompileOptions {
  mode?: TranslationMode;
  allowVmScopedBinaries?: boolean;
  enableHotReload?: boolean;
  appName?: string;
  image?: string;
  dockerfile?: string;
  cpu?: number;
  memoryMib?: number;
  instance?: CloudflareInstanceType | CloudflareCustomResources;
  inactivityTimeoutMs?: number;
  useFederatedCredentials?: boolean;
  compatibilityDate?: string;
  workdir?: string;
  credentialRevision?: number;
  generation?: number;
}

export interface WasmCompilePolicyInput {
  policyYaml: string;
  providerYamls?: string[];
  options?: WasmCompileOptions;
}

export type WasmCompilePolicyResult =
  | { ok: true; ir: PolicyIR }
  | { ok: false; error: string; violations: WasmPolicyViolation[] };

export interface WasmDiffPolicyResult {
  ok: boolean;
  hotReloadable: boolean;
  violations: WasmPolicyViolation[];
  error?: string;
}

interface RawWasmExports {
  memory: WebAssembly.Memory;
  alloc(len: number): number;
  dealloc(ptr: number, len: number): void;
  compile_policy_json(ptr: number, len: number): bigint;
  diff_policies_json(ptr: number, len: number): bigint;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");

function isRawWasmExports(
  exports: WebAssembly.Exports,
): exports is RawWasmExports & WebAssembly.Exports {
  return (
    exports.memory instanceof WebAssembly.Memory &&
    typeof exports.alloc === "function" &&
    typeof exports.dealloc === "function" &&
    typeof exports.compile_policy_json === "function" &&
    typeof exports.diff_policies_json === "function"
  );
}

/**
 * In-process Rust `openshell-cf-ir` + upstream `openshell-policy-schema`
 * compiler executing inside WebAssembly (`workerd` or Node.js).
 */
export class OpenShellWasmCompiler {
  private readonly module: WebAssembly.Module;
  private exports: RawWasmExports;
  private poisoned = false;

  private constructor(module: WebAssembly.Module, exports: RawWasmExports) {
    this.module = module;
    this.exports = exports;
  }

  /**
   * Instantiate from a pre-compiled `WebAssembly.Module` (required in
   * Cloudflare Workers `workerd`, where `.wasm` files are imported statically).
   */
  static async fromModule(mod: WebAssembly.Module): Promise<OpenShellWasmCompiler> {
    const instance = await WebAssembly.instantiate(mod, {});
    if (!isRawWasmExports(instance.exports)) {
      throw new TypeError("WebAssembly module does not expose required openshell-cf-wasm exports");
    }
    return new OpenShellWasmCompiler(mod, instance.exports);
  }

  /**
   * Synchronous instantiation from a pre-compiled `WebAssembly.Module`
   * (ideal for Cloudflare Workers top-level / DO constructor initialization).
   */
  static fromModuleSync(mod: WebAssembly.Module): OpenShellWasmCompiler {
    const instance = new WebAssembly.Instance(mod, {});
    if (!isRawWasmExports(instance.exports)) {
      throw new TypeError("WebAssembly module does not expose required openshell-cf-wasm exports");
    }
    return new OpenShellWasmCompiler(mod, instance.exports);
  }

  /**
   * Compile and instantiate from raw `.wasm` bytes (for Node.js, Deno, or tests).
   */
  static async fromBytes(bytes: BufferSource): Promise<OpenShellWasmCompiler> {
    const mod = await WebAssembly.compile(bytes);
    return OpenShellWasmCompiler.fromModule(mod);
  }

  private ensureFreshInstance(): void {
    if (!this.poisoned) {
      return;
    }
    const fresh = new WebAssembly.Instance(this.module, {});
    if (!isRawWasmExports(fresh.exports)) {
      throw new TypeError("WebAssembly module does not expose required openshell-cf-wasm exports");
    }
    this.exports = fresh.exports;
    this.poisoned = false;
  }

  private callJsonBridge(fn: (ptr: number, len: number) => bigint, payload: unknown): string {
    const encoded = textEncoder.encode(JSON.stringify(payload));
    if (encoded.byteLength > MAX_WASM_INPUT_BYTES) {
      throw new RangeError(
        `Wasm compiler input (${encoded.byteLength} bytes) exceeds ${MAX_WASM_INPUT_BYTES}-byte limit`,
      );
    }

    this.ensureFreshInstance();

    let inPtr = 0;
    let outPtr = 0;
    let outLen = 0;
    let trapped = false;

    try {
      inPtr = this.exports.alloc(encoded.byteLength);
      if (inPtr === 0 && encoded.byteLength > 0) {
        this.poisoned = true;
        throw new Error("Wasm linear memory allocation returned null pointer");
      }
      new Uint8Array(this.exports.memory.buffer, inPtr, encoded.byteLength).set(encoded);
      const packed = fn(inPtr, encoded.byteLength);
      outPtr = Number((packed >> 32n) & 0xffffffffn);
      outLen = Number(packed & 0xffffffffn);

      const outView = new Uint8Array(this.exports.memory.buffer, outPtr, outLen);
      // Copy before deallocating Wasm linear memory
      const copy = new Uint8Array(outLen);
      copy.set(outView);
      return textDecoder.decode(copy);
    } catch (err) {
      // A Wasm trap (panic / OOM / out-of-bounds) leaves linear memory and the
      // Rust allocator in an undefined state; never invoke `dealloc` on it.
      trapped = true;
      this.poisoned = true;
      throw err;
    } finally {
      if (!trapped) {
        try {
          if (inPtr !== 0) {
            this.exports.dealloc(inPtr, encoded.byteLength);
          }
          if (outPtr !== 0 && outLen > 0) {
            this.exports.dealloc(outPtr, outLen);
          }
        } catch {
          this.poisoned = true;
        }
      }
    }
  }

  /**
   * Parse, validate, and compile OpenShell YAML (+ optional provider profiles)
   * directly into canonical `PolicyIR` v1 inside WebAssembly.
   */
  compilePolicyYaml(input: WasmCompilePolicyInput): WasmCompilePolicyResult {
    const raw = this.callJsonBridge((ptr, len) => this.exports.compile_policy_json(ptr, len), {
      policyYaml: input.policyYaml,
      providerYamls: input.providerYamls ?? [],
      options: input.options ?? {},
    });

    const parsed = JSON.parse(raw) as WasmCompilePolicyResult;
    if (parsed.ok) {
      assertValidPolicyIR(parsed.ir);
    }
    return parsed;
  }

  /**
   * Verify whether `candidateYaml` can hot-reload over `currentYaml` without
   * mutating startup-immutable sections (`filesystem_policy`, `landlock`, `process`).
   */
  diffPolicyYaml(currentYaml: string, candidateYaml: string): WasmDiffPolicyResult {
    const raw = this.callJsonBridge((ptr, len) => this.exports.diff_policies_json(ptr, len), {
      currentYaml,
      candidateYaml,
    });
    return JSON.parse(raw) as WasmDiffPolicyResult;
  }
}
