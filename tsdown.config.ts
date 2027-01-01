// SPDX-License-Identifier: Apache-2.0

import { defineConfig } from "tsdown";

export default defineConfig({
  entry: ["packages/runtime/src/index.ts"],
  outDir: "packages/runtime/dist",
  format: ["esm"],
  dts: true,
  clean: true,
  sourcemap: true,
  target: "es2023",
  platform: "neutral",
  treeshake: true,
});
