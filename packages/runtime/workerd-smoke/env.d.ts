// SPDX-License-Identifier: Apache-2.0

/// <reference types="@cloudflare/vitest-plugin/types" />

declare module "*.wasm" {
  const mod: WebAssembly.Module;
  export default mod;
}

declare module "*.yaml" {
  const yaml: string;
  export default yaml;
}
