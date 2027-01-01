// SPDX-License-Identifier: Apache-2.0

import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  OpenShellRuntimeEngine,
  matchDottedPattern,
  matchHostPattern,
  matchPathPattern,
  normalizeRequestPath,
  scanBodyPlaceholders,
  scrubSensitiveText,
  signAwsSigV4,
  type BoundCredentialIr,
  type PolicyIR,
} from "../src/index.js";

const SAMPLE_HASH = "f".repeat(64);
const textEncoder = new TextEncoder();

async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacSha256(key: Uint8Array, msg: string): Promise<Uint8Array> {
  const keyCopy = new Uint8Array(key.byteLength);
  keyCopy.set(key);
  const msgBytes = textEncoder.encode(msg);
  const msgCopy = new Uint8Array(msgBytes.byteLength);
  msgCopy.set(msgBytes);
  const k = await crypto.subtle.importKey(
    "raw",
    keyCopy,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, msgCopy));
}

function makeSecretTestIr(placeholder: string): PolicyIR {
  return {
    irVersion: 1,
    policyHash: SAMPLE_HASH,
    generation: 1,
    appName: "prop-secret-test",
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
      placeholderEnv: { API_TOKEN: placeholder },
    },
    intercepts: [
      { kind: "https", target: "*", entriesUsed: 2, policyKeys: ["authorized", "other"] },
    ],
    endpoints: [
      {
        id: "ep-auth",
        policyKey: "authorized",
        policyName: "authorized-api",
        host: "api.authorized.example",
        ports: [443],
        pathSelector: "/**",
        specificityScore: 100,
        protocol: "rest",
        enforcement: "enforce",
        access: "read-only",
        allowEncodedSlash: false,
        forwardRequestId: true,
        forwardTraceContext: false,
        credentialBindingProvider: "acme",
        requestBodyCredentialRewrite: false,
        allowUninspectedCredentials: false,
        allowPlaintextCredentials: false,
        rules: [],
        denyRules: [],
        binaries: ["/**"],
      },
      {
        id: "ep-other",
        policyKey: "other",
        policyName: "other-api",
        host: "api.other.example",
        ports: [443],
        pathSelector: "/**",
        specificityScore: 100,
        protocol: "rest",
        enforcement: "enforce",
        access: "full",
        allowEncodedSlash: false,
        forwardRequestId: false,
        forwardTraceContext: false,
        requestBodyCredentialRewrite: false,
        allowUninspectedCredentials: false,
        allowPlaintextCredentials: false,
        rules: [],
        denyRules: [],
        binaries: ["/**"],
      },
    ],
    middlewares: [],
    credentials: [
      {
        providerId: "acme",
        credentialName: "api_token",
        envVar: "API_TOKEN",
        placeholder,
        authStyle: "bearer",
        headerName: "authorization",
        endpointless: false,
        boundEndpointIds: ["ep-auth"],
        cloudflareSecretName: "OPENSHELL_SECRET_API_TOKEN",
      },
    ],
    secretsRequired: ["OPENSHELL_SECRET_API_TOKEN"],
    federatedCredentials: [],
    compatibility: {
      compatible: true,
      summary: { native: 2, degraded: 0, unsupported: 0 },
      interceptBudget: { strategy: "wildcard", usedEntries: 2, maxEntries: 128 },
      findings: [],
    },
  };
}

describe("Property-Based & Adversarial Security Fuzz Suite (fast-check)", () => {
  it("Property 1 (CVE-2026-65092): path normalization removes dot segments and always rejects %2f, NUL, and backslashes", () => {
    const trickySegmentArb = fc.constantFrom(
      ".",
      "..",
      "%2e",
      "%2E",
      "%2e%2e",
      "%2E%2e",
      ".%2e",
      "%2f",
      "%2F",
      "a%2fb",
      "a%2Fb",
      "%252e",
      "%252e%252e",
      "%252f",
      "\\",
      "a\\b",
      "%5c",
      "%5C",
      "\0",
      "%00",
      "repos",
      "admin",
      "v1",
      "",
    );

    const trickyPathArb = fc
      .array(trickySegmentArb, { minLength: 1, maxLength: 8 })
      .map((segs) => `/${segs.join("/")}`);

    fc.assert(
      fc.property(trickyPathArb, (rawPath) => {
        const res = normalizeRequestPath(rawPath, false);
        const lower = rawPath.toLowerCase();

        if (
          lower.includes("%2f") ||
          lower.includes("%5c") ||
          lower.includes("%00") ||
          rawPath.includes("\\") ||
          rawPath.includes("\0")
        ) {
          expect(res.ok).toBe(false);
          return;
        }

        if (res.ok) {
          expect(res.path.startsWith("/")).toBe(true);
          expect(res.encodedPath.startsWith("/")).toBe(true);
          const segments = res.path.split("/");
          expect(segments).not.toContain("..");
          expect(segments).not.toContain(".");

          // Idempotence & double-encoding safety through WHATWG URL serialization:
          const roundtripUrl = new URL("https://example.test");
          roundtripUrl.pathname = res.encodedPath;
          const reparsed = normalizeRequestPath(roundtripUrl.pathname, false);
          expect(reparsed.ok).toBe(true);
          if (reparsed.ok) {
            expect(reparsed.path).toBe(res.path);
          }
          expect(roundtripUrl.pathname.toLowerCase()).not.toContain("%2f");
        }
      }),
      { numRuns: 350 },
    );
  });

  it("Property 2 (Zero Secret Leakage): raw, percent-encoded (upper+lower), and base64 secrets never appear in OCSF events or error bodies", async () => {
    const secretAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-/+=";
    const secretArb = fc
      .array(fc.constantFrom(...secretAlphabet.split("")), { minLength: 12, maxLength: 36 })
      .map((chars) => chars.join(""));

    const placeholder = "openshell:resolve:env:API_TOKEN";
    const ir = makeSecretTestIr(placeholder);

    await fc.assert(
      fc.asyncProperty(secretArb, async (secret) => {
        const encodedSecret = encodeURIComponent(secret);
        const encodedLowerSecret = encodedSecret.replaceAll(/%[0-9A-F]{2}/g, (m) =>
          m.toLowerCase(),
        );
        const base64Secret = btoa(secret);

        const engine = new OpenShellRuntimeEngine({
          ir,
          sandboxId: "sbx-prop-secret",
          sandboxName: "prop-secret",
          resolveSecret: (name) => (name === "OPENSHELL_SECRET_API_TOKEN" ? secret : undefined),
          upstreamFetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
        });

        const requests = [
          // Allowed request with authorized Bearer placeholder
          new Request(`https://api.authorized.example/items?ref=${placeholder}`, {
            method: "GET",
            headers: { authorization: `Bearer ${placeholder}` },
          }),
          // Denied by L7 policy (DELETE on read-only)
          new Request("https://api.authorized.example/items/1", {
            method: "DELETE",
            headers: { authorization: `Bearer ${placeholder}` },
          }),
          // Endpoint mismatch (credential sent to unauthorized host)
          new Request("https://api.other.example/exfil", {
            method: "GET",
            headers: { authorization: `Bearer ${placeholder}` },
          }),
          // Placement mismatch (bearer credential placed in wrong header)
          new Request("https://api.authorized.example/items", {
            method: "GET",
            headers: { "x-custom-leak": placeholder },
          }),
        ];

        const decisions = await Promise.all(requests.map((req) => engine.handleRequest(req)));
        const errBodies = await Promise.all(
          decisions.map((d) => (d.allowed ? Promise.resolve("") : d.response.text())),
        );

        for (let i = 0; i < decisions.length; i += 1) {
          const decision = decisions[i]!;
          const eventsJson = JSON.stringify(decision.events);
          expect(eventsJson).not.toContain(secret);
          expect(eventsJson).not.toContain(encodedSecret);
          expect(eventsJson).not.toContain(encodedLowerSecret);
          expect(eventsJson).not.toContain(base64Secret);

          const errBody = errBodies[i]!;
          if (errBody.length > 0) {
            expect(errBody).not.toContain(secret);
            expect(errBody).not.toContain(encodedSecret);
            expect(errBody).not.toContain(encodedLowerSecret);
            expect(errBody).not.toContain(base64Secret);
          }
        }
      }),
      { numRuns: 120 },
    );
  });

  it("Property 3 (Linear-time O(N) / Zero-ReDoS Budget): adversarial 256 KiB bodies and pathological globs finish in < 25 ms", () => {
    const creds: BoundCredentialIr[] = [
      {
        providerId: "acme",
        credentialName: "token",
        envVar: "ACME_TOKEN",
        placeholder: "openshell:resolve:env:ACME_TOKEN",
        aliasPlaceholder: "acme_OPENSHELL-RESOLVE-ENV-ACME_TOKEN",
        authStyle: "bearer",
        headerName: "authorization",
        endpointless: false,
        boundEndpointIds: ["ep-1"],
        cloudflareSecretName: "OPENSHELL_SECRET_ACME_TOKEN",
      },
    ];

    // Warm up JIT before measuring
    scanBodyPlaceholders("OPENSHELL-RESOLVE-ENV-warmup openshell:resolve:env:x %3a", creds);
    scrubSensitiveText("OPENSHELL-RESOLVE-ENV-warmup openshell:resolve:env:x %3a");
    matchPathPattern("/a/*/b", "/a/x/b");
    matchDottedPattern("a*b", "axb");
    matchHostPattern("*.example.com", "a.example.com");

    const fragment = "OPENSHELL-RESOLVE-ENV-x openshell:resolve:env: %3a%3A ";
    const repeatCount = Math.ceil((256 * 1024) / fragment.length);
    const adversarialBody = fragment.repeat(repeatCount).slice(0, 256 * 1024);

    const tScanStart = performance.now();
    const scanResult = scanBodyPlaceholders(adversarialBody, creds);
    const tScanElapsed = performance.now() - tScanStart;
    expect(scanResult.ok).toBe(false);
    expect(tScanElapsed).toBeLessThan(25);

    const tScrubStart = performance.now();
    const scrubbed = scrubSensitiveText(adversarialBody);
    const tScrubElapsed = performance.now() - tScrubStart;
    expect(scrubbed.length).toBeGreaterThan(0);
    expect(tScrubElapsed).toBeLessThan(25);

    const longA = "a".repeat(2000);
    const longPath = `/${Array.from({ length: 400 }, () => "aaaa").join("/")}`;
    const longHost = `${"a".repeat(60)}.example.com`;

    const tGlobStart = performance.now();
    expect(matchDottedPattern("a*a*a*a*a*a*a*a*a*b", longA)).toBe(false);
    expect(matchDottedPattern("a**a**a**a**a**b", longA)).toBe(false);
    expect(matchPathPattern("/**/**/**/**/**/x", longPath)).toBe(false);
    expect(matchPathPattern(`/a*a*a*a*a*a*a*a*b`, `/${longA}`)).toBe(false);
    expect(matchHostPattern("a*a*a*a*a*a*b.example.com", longHost)).toBe(false);
    const tGlobElapsed = performance.now() - tGlobStart;
    expect(tGlobElapsed).toBeLessThan(25);
  });

  it("Property 4 (WebCrypto AWS SigV4 Invariants): valid Authorization, x-amz-date, Expect stripping, and S3 single-encoding", async () => {
    const regionArb = fc.constantFrom("us-east-1", "us-west-2", "eu-central-1", "ap-northeast-1");
    const serviceArb = fc.constantFrom("s3", "bedrock");
    const modeArb = fc.constantFrom<"sigv4:body" | "sigv4:no_body">("sigv4:body", "sigv4:no_body");
    const segArb = fc.constantFrom(
      "bucket",
      "my file",
      "model:v1+2",
      "sub_dir-1.0",
      "space here",
      "item~test",
    );
    const pathArb = fc
      .array(segArb, { minLength: 1, maxLength: 4 })
      .map((segs) => `/${segs.map((s) => encodeURIComponent(s)).join("/")}`);
    const bodyArb = fc.string({ maxLength: 128 });

    const fixedNow = new Date("2026-05-15T12:34:56Z");

    await fc.assert(
      fc.asyncProperty(
        regionArb,
        serviceArb,
        modeArb,
        pathArb,
        bodyArb,
        async (region, service, mode, encodedPath, bodyStr) => {
          const url = new URL(`https://${service}.${region}.amazonaws.com${encodedPath}?b=2&a=1`);
          const headers = new Headers({
            "content-type": "application/json",
            expect: "100-continue",
          });
          const bodyBytes = textEncoder.encode(bodyStr);

          const res = await signAwsSigV4({
            method: "POST",
            url,
            headers,
            bodyBytes,
            mode,
            service,
            region,
            accessKeyId: "AKIAIOSFODNN7EXAMPLE",
            secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            now: fixedNow,
          });

          expect(res.authorization.startsWith("AWS4-HMAC-SHA256 Credential=")).toBe(true);
          expect(res.authorization).toContain(
            `Credential=AKIAIOSFODNN7EXAMPLE/20260515/${region}/${service}/aws4_request`,
          );
          expect(res.amzDate).toMatch(/^\d{8}T\d{6}Z$/);
          expect(res.headers.get("x-amz-date")).toBe(res.amzDate);
          expect(res.headers.has("expect")).toBe(false);
          expect(res.signedHeaders).not.toContain("expect");

          if (mode === "sigv4:no_body") {
            expect(res.payloadHash).toBe("UNSIGNED-PAYLOAD");
            expect(res.headers.get("x-amz-content-sha256")).toBe("UNSIGNED-PAYLOAD");
          } else {
            expect(res.payloadHash).toMatch(/^[0-9a-f]{64}$/);
            expect(res.headers.get("x-amz-content-sha256")).toBe(res.payloadHash);
          }
        },
      ),
      { numRuns: 60 },
    );

    // Deterministic check that S3 preserves single encoding (does NOT double-encode `%20` -> `%2520`)
    const s3Url = new URL("https://s3.us-east-1.amazonaws.com/my-bucket/hello%20world+1.txt");
    const s3Res = await signAwsSigV4({
      method: "GET",
      url: s3Url,
      headers: new Headers({ expect: "100-continue" }),
      bodyBytes: new Uint8Array(0),
      mode: "sigv4:body",
      service: "s3",
      region: "us-east-1",
      accessKeyId: "AKIAIOSFODNN7EXAMPLE",
      secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      now: fixedNow,
    });

    const emptyHash = await sha256Hex("");
    const expectedCanonicalUri = "/my-bucket/hello%20world%2B1.txt";
    const expectedCanonicalRequest = [
      "GET",
      expectedCanonicalUri,
      "",
      `host:s3.us-east-1.amazonaws.com\nx-amz-content-sha256:${emptyHash}\nx-amz-date:20260515T123456Z\n`,
      "host;x-amz-content-sha256;x-amz-date",
      emptyHash,
    ].join("\n");
    const expectedStringToSign = [
      "AWS4-HMAC-SHA256",
      "20260515T123456Z",
      "20260515/us-east-1/s3/aws4_request",
      await sha256Hex(expectedCanonicalRequest),
    ].join("\n");
    const kDate = await hmacSha256(
      textEncoder.encode("AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
      "20260515",
    );
    const kRegion = await hmacSha256(kDate, "us-east-1");
    const kService = await hmacSha256(kRegion, "s3");
    const kSigning = await hmacSha256(kService, "aws4_request");
    const expectedSig = [...(await hmacSha256(kSigning, expectedStringToSign))]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

    expect(s3Res.authorization).toContain(`Signature=${expectedSig}`);
  });
});
