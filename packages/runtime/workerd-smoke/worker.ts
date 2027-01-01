// SPDX-License-Identifier: Apache-2.0

import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import awsProviderYaml from "../../../examples/providers/aws.yaml";
import srePolicyYaml from "../../../examples/sre-agent/policy.yaml";
import wasmModule from "../../../target/wasm32-unknown-unknown/wasm-release/openshell_cf_wasm.wasm";
import {
  OpenShellOutboundController,
  OpenShellSandboxController,
  OpenShellWasmCompiler,
  createOpenShellOutboundHandler,
  type OutboundControllerProps,
  type PolicyIR,
} from "../src/index.js";

export interface SmokeEnv {
  SANDBOX: DurableObjectNamespace<SmokeSandboxDO>;
  OPENSHELL_CONTROL_TOKEN?: string;
  AWS_ACCESS_KEY_ID: string;
  AWS_SECRET_ACCESS_KEY: string;
  AWS_SESSION_TOKEN: string;
  [key: string]: unknown;
}

// Instantiate zero-import Rust Wasm compiler synchronously inside workerd
const WASM_COMPILER = OpenShellWasmCompiler.fromModuleSync(wasmModule);

const INITIAL_COMPILED = WASM_COMPILER.compilePolicyYaml({
  policyYaml: srePolicyYaml,
  providerYamls: [awsProviderYaml],
  options: {
    appName: "openshell-workerd-smoke",
  },
});

if (!INITIAL_COMPILED.ok) {
  throw new Error(
    `Failed to compile initial SRE policy in workerd Wasm: ${INITIAL_COMPILED.error}`,
  );
}

const INITIAL_POLICY_IR: PolicyIR = INITIAL_COMPILED.ir;

export class SmokeOutboundHandler extends WorkerEntrypoint<SmokeEnv, OutboundControllerProps> {
  override async fetch(request: Request): Promise<Response> {
    const handler = createOpenShellOutboundHandler({
      env: this.env,
      props: this.ctx.props,
    });
    return handler.fetch(request);
  }
}

interface OutboundTestPayload {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  expectedSniHost?: string;
}

export class SmokeSandboxDO extends DurableObject<SmokeEnv> {
  private readonly controller: OpenShellSandboxController;
  private readonly ready: Promise<void>;

  constructor(ctx: DurableObjectState, env: SmokeEnv) {
    super(ctx, env);
    this.controller = new OpenShellSandboxController({
      ctx,
      ir: INITIAL_POLICY_IR,
      sandboxName: "openshell-workerd-smoke",
      controlAuth: { bearerToken: env.OPENSHELL_CONTROL_TOKEN },
      yamlCompiler: WASM_COMPILER,
      providerYamls: [awsProviderYaml],
      createOutboundBinding: (props) =>
        createOpenShellOutboundHandler({
          env: this.env,
          props,
          getPolicyIR: () => this.controller.getActivePolicyIR(),
          onEvent: (event) => this.controller.recordEvent(event),
        }),
    });
    this.ready = this.controller.onDurableObjectWake();
  }

  override async fetch(request: Request): Promise<Response> {
    await this.ready;
    const url = new URL(request.url);

    if (url.pathname === "/_test/outbound" && request.method === "POST") {
      const payload = (await request.json()) as OutboundTestPayload;
      const outbound = new OpenShellOutboundController({
        env: this.env,
        props: {
          ir: this.controller.getActivePolicyIR(),
          sandboxId: this.ctx.id.toString(),
          sandboxName: "openshell-workerd-smoke",
          expectedSniHost: payload.expectedSniHost,
        },
        getPolicyIR: () => this.controller.getActivePolicyIR(),
        onEvent: (event) => this.controller.recordEvent(event),
      });

      const method = (payload.method ?? "GET").toUpperCase();
      const init: RequestInit = {
        method,
        headers: payload.headers,
      };
      if (payload.body !== undefined && method !== "GET" && method !== "HEAD") {
        init.body = payload.body;
      }

      const targetReq = new Request(payload.url, init);
      return outbound.fetch(targetReq, { expectedSniHost: payload.expectedSniHost });
    }

    return this.controller.handleControlRequest(request);
  }
}

export default {
  async fetch(request: Request, env: SmokeEnv): Promise<Response> {
    const sandboxName = request.headers.get("X-OpenShell-Sandbox") ?? "default";
    const id = env.SANDBOX.idFromName(sandboxName);
    return env.SANDBOX.get(id).fetch(request);
  },
};
