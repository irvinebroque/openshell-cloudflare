// SPDX-License-Identifier: Apache-2.0

import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: {
        configPath: "./packages/runtime/workerd-smoke/wrangler.jsonc",
      },
    }),
  ],
  test: {
    include: ["packages/runtime/workerd-smoke/**/*.test.ts"],
    testTimeout: 30_000,
  },
});
