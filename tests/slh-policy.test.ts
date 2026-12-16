/**
 * The SLH-DSA checkpoint key in the hybrid policy: the SLH-DSA SPKI kinds,
 * `checkpointSlh` in `createHybridPolicy` with its refusals in order, the
 * SLH-DSA verification probe, a configuration without `checkpointSlh`,
 * which reads and decides exactly as before, and `policyHasCheckpointSlh`.
 */
import { spawnSync } from "node:child_process";
import { createPublicKey } from "node:crypto";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import * as coseModule from "@cedulon/cose";
import { HybridPolicy, createHybridPolicy, type HybridPolicyConfig, type HybridPolicyResult } from "@cedulon/cose";
import * as policyModule from "../packages/cose/dist/pq-policy.js";
import { parsePublicSpki } from "../packages/cose/dist/pq-spki.js";
import { goPins, pemOf, requirePositiveRuntime } from "./pq-fixtures.ts";

const SHA2_PREFIX = "3050300b0609608648016503040318034100";
const SHAKE_PREFIX = "3050300b060960864801650304031e034100";

function slhDer(prefixHex: string, fill: number): Buffer {
  return Buffer.concat([Buffer.from(prefixHex, "hex"), Buffer.alloc(64, fill)]);
}

const SHA2_PEM = pemOf(slhDer(SHA2_PREFIX, 1), "PUBLIC KEY");
const SHA2_OTHER_PEM = pemOf(slhDer(SHA2_PREFIX, 3), "PUBLIC KEY");
const SHAKE_BASE64 = slhDer(SHAKE_PREFIX, 2).toString("base64");

function pairPin(): { ed25519Spki: string; mlDsa87Spki: string } {
  const pins = goPins();
  return { ed25519Spki: pins.ed25519SpkiPem, mlDsa87Spki: pins.mlDsa87SpkiPem };
}

/** A configuration the previous behaviour accepts: one pair in each role. */
function baseConfig(): Record<string, unknown> {
  const pin = pairPin();
  return { mode: "hybrid", issuerId: "issuer-a", receiptPairs: [pin], checkpointPairs: [pin] };
}

function withSlh(checkpointSlh: unknown): Record<string, unknown> {
  const config = baseConfig();
  Object.defineProperty(config, "checkpointSlh", { value: checkpointSlh, enumerable: true, writable: true, configurable: true });
  return config;
}

function create(config: unknown): HybridPolicyResult {
  return createHybridPolicy(config as HybridPolicyConfig);
}

function outcome(result: HybridPolicyResult): { ok: true } | { code: string; detail: string } {
  return result.ok ? { ok: true } : { code: result.code, detail: result.detail };
}

function refusedAs(config: unknown, code: string, detail: string, label: string): void {
  assert.deepEqual(outcome(create(config)), { code, detail }, label);
}

/** An own enumerable accessor that counts its calls. */
function countingGetter(target: object, name: string, value: unknown): { calls: number } {
  const counter = { calls: 0 };
  Object.defineProperty(target, name, {
    enumerable: true,
    configurable: true,
    get() {
      counter.calls += 1;
      return value;
    },
  });
  return counter;
}

const SLH_RUNTIME = (() => {
  try {
    return (createPublicKey({ key: slhDer(SHA2_PREFIX, 1), format: "der", type: "spki" }).asymmetricKeyType as string | undefined) === "slh-dsa-sha2-256s";
  } catch {
    return false;
  }
})();

/** Positive SLH-DSA work needs a runtime with SLH-DSA; CEDULON_REQUIRE_PQ makes its absence a failure. */
function requireSlhRuntime(): boolean {
  if (!requirePositiveRuntime()) return false;
  if (SLH_RUNTIME) return true;
  if (process.env.CEDULON_REQUIRE_PQ === "1") {
    assert.fail(`SLH-DSA positive tests did not run on Node ${process.versions.node}`);
  }
  return false;
}

function probeChild(set: string, fault?: string) {
  const args = ["--experimental-strip-types", fileURLToPath(new URL("./slh-probe-child.ts", import.meta.url)), set];
  if (fault !== undefined) args.push(fault);
  const run = spawnSync(process.execPath, args, { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout) as {
    first: { ok: boolean; code?: string; detail?: string };
    second: { ok: boolean; code?: string; detail?: string };
    pinKeyImports: number;
    verifyProbeAttempts: number;
    slh: { probeAttempts: Record<string, number> };
  };
}

describe("SLH-DSA SPKI kinds", () => {
  it("parses the canonical SPKI of each parameter set, PEM or padded base64, only as its own kind and only at 82 octets", () => {
    const sha2 = parsePublicSpki(SHA2_PEM, "slh-dsa-sha2-256s" as never);
    assert.equal(sha2.ok, true);
    assert.equal(sha2.ok && sha2.der.length, 82);
    assert.equal(parsePublicSpki(SHAKE_BASE64, "slh-dsa-shake-256s" as never).ok, true);
    assert.deepEqual(parsePublicSpki(SHA2_PEM, "slh-dsa-shake-256s" as never), { ok: false, detail: "spki-der" });
    assert.deepEqual(parsePublicSpki(SHAKE_BASE64, "slh-dsa-sha2-256s" as never), { ok: false, detail: "spki-der" });
    const short = slhDer(SHA2_PREFIX, 1).subarray(0, 81).toString("base64");
    const long = Buffer.concat([slhDer(SHA2_PREFIX, 1), Buffer.from([0])]).toString("base64");
    assert.deepEqual(parsePublicSpki(short, "slh-dsa-sha2-256s" as never), { ok: false, detail: "spki-der" });
    assert.deepEqual(parsePublicSpki(long, "slh-dsa-sha2-256s" as never), { ok: false, detail: "spki-der" });
  });
});

describe("checkpointSlh in createHybridPolicy", () => {
  it("accepts SLH-DSA pins of both parameter sets, with and without required", () => {
    if (!requireSlhRuntime()) return;
    assert.deepEqual(outcome(create(withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }], required: true }))), { ok: true });
    assert.deepEqual(outcome(create(withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }, { slhDsaSpki: SHAKE_BASE64 }] }))), {
      ok: true,
    });
  });

  it("accepts the same SLH-DSA DER repeated, as a pair may repeat", () => {
    if (!requireSlhRuntime()) return;
    const result = create(withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }, { slhDsaSpki: SHA2_PEM }] }));
    assert.deepEqual(outcome(result), { ok: true });
  });

  it("does not expose the SLH-DSA keys: classicIssuerKeys gives the pair's Ed25519 key only", () => {
    if (!requireSlhRuntime()) return;
    const plain = create(baseConfig());
    const slh = create(withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }], required: true }));
    assert.ok(plain.ok && slh.ok);
    assert.deepEqual(slh.policy.classicIssuerKeys(), plain.policy.classicIssuerKeys());
    assert.deepEqual(Object.keys(slh.policy), Object.keys(plain.policy));
  });

  it("refuses a checkpointSlh that is not a plain object as slh-config", () => {
    for (const [label, value] of [
      ["null", null],
      ["undefined", undefined],
      ["array", [{ slhDsaSpki: SHA2_PEM }]],
      ["string", SHA2_PEM],
      ["number", 1],
      ["class instance", new (class Config { pins = [{ slhDsaSpki: SHA2_PEM }] })()],
      ["object with another prototype", Object.create({ pins: [{ slhDsaSpki: SHA2_PEM }] })],
    ] as const) {
      refusedAs(withSlh(value), "hybrid-policy-invalid", "slh-config", label);
    }
  });

  it("refuses a checkpointSlh accessor as slh-config without calling it", () => {
    const config = baseConfig();
    const counter = countingGetter(config, "checkpointSlh", { pins: [{ slhDsaSpki: SHA2_PEM }] });
    refusedAs(config, "hybrid-policy-invalid", "slh-config", "accessor");
    assert.equal(counter.calls, 0);
  });

  it("refuses an accessor on pins or on required as slh-config without calling it", () => {
    const pins = { required: true } as Record<string, unknown>;
    const pinsCounter = countingGetter(pins, "pins", [{ slhDsaSpki: SHA2_PEM }]);
    refusedAs(withSlh(pins), "hybrid-policy-invalid", "slh-config", "pins accessor");
    assert.equal(pinsCounter.calls, 0);
    const required = { pins: [{ slhDsaSpki: SHA2_PEM }] } as Record<string, unknown>;
    const requiredCounter = countingGetter(required, "required", true);
    refusedAs(withSlh(required), "hybrid-policy-invalid", "slh-config", "required accessor");
    assert.equal(requiredCounter.calls, 0);
  });

  it("refuses a missing pins, an extra member, a symbol key or a non-enumerable member as slh-config", () => {
    const pins = [{ slhDsaSpki: SHA2_PEM }];
    const hidden = { pins } as Record<string, unknown>;
    Object.defineProperty(hidden, "required", { value: true, enumerable: false });
    for (const [label, value] of [
      ["empty", {}],
      ["required only", { required: true }],
      ["extra member", { pins, strict: true }],
      ["symbol key", { pins, [Symbol("required")]: true }],
      ["non-enumerable required", hidden],
    ] as const) {
      refusedAs(withSlh(value), "hybrid-policy-invalid", "slh-config", label);
    }
  });

  it("refuses a required or pins inherited from Object.prototype as slh-config, never as the requirement", () => {
    const proto = Object.prototype as Record<string, unknown>;
    try {
      proto.required = true;
      refusedAs(withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }] }), "hybrid-policy-invalid", "slh-config", "inherited required");
    } finally {
      delete proto.required;
    }
    try {
      proto.pins = [{ slhDsaSpki: SHA2_PEM }];
      refusedAs(withSlh({ required: true }), "hybrid-policy-invalid", "slh-config", "inherited pins");
    } finally {
      delete proto.pins;
    }
  });

  it("refuses a required other than the literal true as slh-required", () => {
    for (const value of ["yes", false, 1, null, undefined]) {
      refusedAs(withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }], required: value }), "hybrid-policy-invalid", "slh-required", String(value));
    }
  });

  it("refuses pins that are not a list as slh-config", () => {
    for (const value of [{ slhDsaSpki: SHA2_PEM }, SHA2_PEM, null]) {
      refusedAs(withSlh({ pins: value }), "hybrid-policy-invalid", "slh-config", String(value));
    }
  });

  it("refuses 0 and 33 pins as slh-pin-count, before entry 0 is read", () => {
    refusedAs(withSlh({ pins: [] }), "hybrid-pin-invalid", "slh-pin-count", "0 pins");
    const many = Array.from({ length: 33 }, () => ({ slhDsaSpki: SHA2_PEM }));
    const counter = countingGetter(many, "0", { slhDsaSpki: SHA2_PEM });
    refusedAs(withSlh({ pins: many }), "hybrid-pin-invalid", "slh-pin-count", "33 pins");
    assert.equal(counter.calls, 0);
  });

  it("accepts 32 pins, the bound", () => {
    if (!requireSlhRuntime()) return;
    const pins = Array.from({ length: 32 }, () => ({ slhDsaSpki: SHA2_PEM }));
    assert.deepEqual(outcome(create(withSlh({ pins }))), { ok: true });
  });

  it("refuses a pin entry that is not exactly one own slhDsaSpki member as slh-pin-members", () => {
    const hole = [{ slhDsaSpki: SHA2_PEM }, { slhDsaSpki: SHA2_PEM }];
    delete (hole as unknown[])[0];
    const hidden = {};
    Object.defineProperty(hidden, "slhDsaSpki", { value: SHA2_PEM, enumerable: false });
    for (const [label, pins] of [
      ["empty entry", [{}]],
      ["extra member", [{ slhDsaSpki: SHA2_PEM, kid: "00" }]],
      ["pair member", [{ ed25519Spki: SHA2_PEM }]],
      ["symbol key", [{ slhDsaSpki: SHA2_PEM, [Symbol("kid")]: 1 }]],
      ["non-enumerable", [hidden]],
      ["inherited", [Object.create({ slhDsaSpki: SHA2_PEM })]],
      ["null entry", [null]],
      ["string entry", [SHA2_PEM]],
      ["hole", hole],
    ] as const) {
      refusedAs(withSlh({ pins }), "hybrid-pin-invalid", "slh-pin-members", label);
    }
  });

  it("refuses an accessor entry or an accessor slhDsaSpki as slh-pin-members without calling it", () => {
    const list = [{ slhDsaSpki: SHA2_PEM }];
    const entryCounter = countingGetter(list, "0", { slhDsaSpki: SHA2_PEM });
    refusedAs(withSlh({ pins: list }), "hybrid-pin-invalid", "slh-pin-members", "entry accessor");
    assert.equal(entryCounter.calls, 0);
    const entry = {};
    const valueCounter = countingGetter(entry, "slhDsaSpki", SHA2_PEM);
    refusedAs(withSlh({ pins: [entry] }), "hybrid-pin-invalid", "slh-pin-members", "value accessor");
    assert.equal(valueCounter.calls, 0);
  });

  it("refuses an Ed25519 or ML-DSA-87 SPKI, or a malformed text, as slh-spki", () => {
    const pins = goPins();
    for (const [label, value] of [
      ["Ed25519 SPKI", pins.ed25519SpkiPem],
      ["ML-DSA-87 SPKI", pins.mlDsa87SpkiPem],
      ["number", 82],
      ["empty", ""],
      ["over the text bound", "A".repeat(4097)],
      ["base64 without padding", SHAKE_BASE64.replace(/=+$/, "")],
      ["63-octet key", slhDer(SHA2_PREFIX, 1).subarray(0, 81).toString("base64")],
    ] as const) {
      refusedAs(withSlh({ pins: [{ slhDsaSpki: value }] }), "hybrid-pin-invalid", "slh-spki", label);
    }
  });

  it("finds two different SLH-DSA DERs with one kid through the kid seam, and allows one DER twice", () => {
    const seam = (policyModule as Record<string, unknown>).ambiguousSlhKid as
      | ((pins: readonly { der: Buffer; kid: Buffer }[]) => boolean)
      | undefined;
    assert.equal(typeof seam, "function");
    const kid = Buffer.alloc(8, 7);
    const a = slhDer(SHA2_PREFIX, 1);
    const b = slhDer(SHAKE_PREFIX, 1);
    assert.equal(seam!([{ der: a, kid }, { der: b, kid }]), true);
    assert.equal(seam!([{ der: a, kid }, { der: a, kid }]), false);
    assert.equal(seam!([{ der: a, kid }, { der: b, kid: Buffer.alloc(8, 8) }]), false);
  });

  it("checks both pair roles before checkpointSlh", () => {
    const config = withSlh({ pins: [] });
    config.receiptPairs = "not a list";
    refusedAs(config, "hybrid-pin-invalid", "pair-type", "bad receipt pairs");
    const second = withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }], required: "yes" });
    second.checkpointPairs = [];
    refusedAs(second, "hybrid-pin-invalid", "pair-empty", "empty checkpoint pairs");
  });

  it("names distinct SLH-DSA keys of one parameter set by their own kids", () => {
    if (!requireSlhRuntime()) return;
    assert.deepEqual(outcome(create(withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }, { slhDsaSpki: SHA2_OTHER_PEM }] }))), {
      ok: true,
    });
  });
});

describe("the SLH-DSA verification probe", () => {
  it("runs once per process for each configured parameter set, after the ML-DSA-87 probe", () => {
    if (!requireSlhRuntime()) return;
    const sha2 = probeChild("sha2");
    assert.deepEqual([sha2.first, sha2.second], [{ ok: true }, { ok: true }]);
    assert.deepEqual(sha2.slh.probeAttempts, { "slh-dsa-sha2-256s": 1, "slh-dsa-shake-256s": 0 });
    assert.equal(sha2.verifyProbeAttempts, 1);
    // Two pair keys and one SLH-DSA key, each imported once per policy.
    assert.equal(sha2.pinKeyImports, 6);
    const both = probeChild("both");
    assert.deepEqual(both.slh.probeAttempts, { "slh-dsa-sha2-256s": 1, "slh-dsa-shake-256s": 1 });
  });

  it("refuses a runtime whose SLH-DSA probe fails as slh-runtime and imports no key", () => {
    if (!requirePositiveRuntime()) return;
    const run = probeChild("sha2", "slh-dsa-sha2-256s");
    assert.deepEqual(run.first, { ok: false, code: "pq-unsupported-runtime", detail: "slh-runtime" });
    assert.deepEqual(run.second, { ok: false, code: "pq-unsupported-runtime", detail: "slh-runtime" });
    assert.equal(run.pinKeyImports, 0);
    assert.deepEqual(run.slh.probeAttempts, { "slh-dsa-sha2-256s": 1, "slh-dsa-shake-256s": 0 });
    const shake = probeChild("shake", "both");
    assert.deepEqual(shake.first, { ok: false, code: "pq-unsupported-runtime", detail: "slh-runtime" });
  });

  it("keeps the ML-DSA-87 probe first: its failure is runtime, and no SLH-DSA probe runs", () => {
    const run = probeChild("sha2", "ml-dsa-verify");
    assert.deepEqual(run.first, { ok: false, code: "pq-unsupported-runtime", detail: "runtime" });
    assert.deepEqual(run.slh.probeAttempts, { "slh-dsa-sha2-256s": 0, "slh-dsa-shake-256s": 0 });
  });
});

/**
 * The reads of a configuration without `checkpointSlh`, recorded on the build before `checkpointSlh` existed,
 * after `createHybridPolicy` was changed to read `issuerId` once (the read that ended this list is gone).
 */
const READS_WITHOUT_SLH = [
  "config gopd mode", "config get mode", "config gopd issuerId", "config get issuerId", "config ownKeys",
  "config gopd mode", "config gopd issuerId", "config gopd receiptPairs", "config gopd checkpointPairs",
  "config gopd receiptPairs", "config gopd checkpointPairs", "config get receiptPairs",
  "receiptPairs get length", "receiptPairs get length", "receiptPairs get length", "receiptPairs gopd 0",
  "receiptPairs get 0", "pin ownKeys", "pin gopd ed25519Spki", "pin gopd mlDsa87Spki", "pin gopd ed25519Spki",
  "pin gopd mlDsa87Spki", "pin get ed25519Spki", "pin get mlDsa87Spki", "receiptPairs get length",
  "config get checkpointPairs", "checkpointPairs get length", "checkpointPairs get length",
  "checkpointPairs get length", "checkpointPairs gopd 0", "checkpointPairs get 0", "pin ownKeys",
  "pin gopd ed25519Spki", "pin gopd mlDsa87Spki", "pin gopd ed25519Spki", "pin gopd mlDsa87Spki",
  "pin get ed25519Spki", "pin get mlDsa87Spki", "checkpointPairs get length",
];

function logged<T extends object>(target: T, name: string, log: string[]): T {
  return new Proxy(target, {
    get(t, k, r) {
      log.push(`${name} get ${String(k)}`);
      return Reflect.get(t, k, r);
    },
    getOwnPropertyDescriptor(t, k) {
      log.push(`${name} gopd ${String(k)}`);
      return Reflect.getOwnPropertyDescriptor(t, k);
    },
    ownKeys(t) {
      log.push(`${name} ownKeys`);
      return Reflect.ownKeys(t);
    },
    has(t, k) {
      log.push(`${name} has ${String(k)}`);
      return Reflect.has(t, k);
    },
    getPrototypeOf(t) {
      log.push(`${name} proto`);
      return Reflect.getPrototypeOf(t);
    },
  });
}

describe("compatibility: a configuration without checkpointSlh", () => {
  it("is read with the same reads in the same order as before checkpointSlh existed", () => {
    if (!requirePositiveRuntime()) return;
    const log: string[] = [];
    const pin = logged(pairPin(), "pin", log);
    const config = logged(
      {
        mode: "hybrid",
        issuerId: "issuer-a",
        receiptPairs: logged([pin], "receiptPairs", log),
        checkpointPairs: logged([pin], "checkpointPairs", log),
      },
      "config",
      log,
    );
    assert.deepEqual(outcome(create(config)), { ok: true });
    assert.deepEqual(log, READS_WITHOUT_SLH);
  });

  it("keeps every refusal it gave before checkpointSlh existed", () => {
    if (!requirePositiveRuntime()) return;
    const pin = pairPin();
    const cases: [string, unknown, { ok: true } | { code: string; detail: string }][] = [
      ["not an object", "hybrid", { code: "hybrid-policy-invalid", detail: "config-type" }],
      ["mode", { ...baseConfig(), mode: "classic" }, { code: "hybrid-policy-invalid", detail: "mode" }],
      ["issuer", { ...baseConfig(), issuerId: "" }, { code: "hybrid-policy-invalid", detail: "issuer-id" }],
      ["extra member", { ...baseConfig(), strict: true }, { code: "hybrid-policy-invalid", detail: "config-shape" }],
      ["checkpointSlhPins", { ...baseConfig(), checkpointSlhPins: [] }, { code: "hybrid-policy-invalid", detail: "config-shape" }],
      ["no pairs", { mode: "hybrid", issuerId: "a" }, { code: "hybrid-pin-invalid", detail: "pair-missing" }],
      ["pair type", { ...baseConfig(), receiptPairs: pin }, { code: "hybrid-pin-invalid", detail: "pair-type" }],
      ["pair empty", { ...baseConfig(), checkpointPairs: [] }, { code: "hybrid-pin-invalid", detail: "pair-empty" }],
      ["pair entry", { ...baseConfig(), receiptPairs: [{ ...pin, x: 1 }] }, { code: "hybrid-pin-invalid", detail: "pair-entry" }],
      ["accepted", baseConfig(), { ok: true }],
    ];
    for (const [label, config, expected] of cases) {
      assert.deepEqual(outcome(create(config)), expected, label);
    }
  });

  it("does not read a checkpointSlh that is not an own enumerable member", () => {
    if (!requirePositiveRuntime()) return;
    const hidden = baseConfig();
    let calls = 0;
    Object.defineProperty(hidden, "checkpointSlh", {
      enumerable: false,
      get() {
        calls += 1;
        return { pins: [] };
      },
    });
    assert.deepEqual(outcome(create(hidden)), { ok: true });
    const inherited = Object.assign(Object.create({ checkpointSlh: { pins: [] } }), baseConfig());
    assert.deepEqual(outcome(create(inherited)), { ok: true });
    assert.equal(calls, 0);
  });

  it("runs no SLH-DSA probe and imports no SLH-DSA key", () => {
    if (!requirePositiveRuntime()) return;
    const run = probeChild("none");
    assert.deepEqual(run.first, { ok: true });
    assert.deepEqual(run.slh.probeAttempts, { "slh-dsa-sha2-256s": 0, "slh-dsa-shake-256s": 0 });
    assert.equal(run.pinKeyImports, 4);
  });
});

/** Read from the package namespace, so a build without the name fails by assertion. */
function hasCheckpointSlh(value: unknown): boolean {
  const predicate = (coseModule as unknown as { policyHasCheckpointSlh?: (policy: unknown) => boolean }).policyHasCheckpointSlh;
  assert.equal(typeof predicate, "function", "policyHasCheckpointSlh is exported from @cedulon/cose");
  return predicate!(value);
}

/** A Proxy whose every trap counts, so a test can assert that none ran. */
function trapCountingProxy<T extends object>(target: T, counter: { traps: number }): T {
  const handler: ProxyHandler<T> = {};
  for (const trap of ["get", "getOwnPropertyDescriptor", "has", "ownKeys", "getPrototypeOf", "set", "defineProperty"] as const) {
    (handler as Record<string, unknown>)[trap] = (...args: unknown[]) => {
      counter.traps += 1;
      return (Reflect[trap] as (...a: unknown[]) => unknown)(...args);
    };
  }
  return new Proxy(target, handler);
}

describe("policyHasCheckpointSlh", () => {
  it("is true for a policy built with checkpointSlh, required or not, and false for a policy built without it", () => {
    if (!requireSlhRuntime()) return;
    const plain = create(baseConfig());
    const optional = create(withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }] }));
    const required = create(withSlh({ pins: [{ slhDsaSpki: SHAKE_BASE64 }], required: true }));
    assert.ok(plain.ok && optional.ok && required.ok);
    assert.equal(hasCheckpointSlh(plain.policy), false, "plain policy");
    assert.equal(hasCheckpointSlh(optional.policy), true, "optional SLH policy");
    assert.equal(hasCheckpointSlh(required.policy), true, "required SLH policy");
  });

  it("is false for a value createHybridPolicy did not return, and reads none of it", () => {
    const counter = { traps: 0 };
    const config = withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }], required: true });
    const refused = create(withSlh({ pins: [] }));
    assert.equal(refused.ok, false, "a refused configuration gives a refusal, not a policy");
    const cases: [string, unknown][] = [
      ["undefined", undefined],
      ["null", null],
      ["a number", 1],
      ["a string", "hybrid"],
      ["a configuration with checkpointSlh", config],
      ["a configuration with checkpointSlh behind a Proxy", trapCountingProxy(config, counter)],
      ["the refusal createHybridPolicy returned", refused],
      ["an object with the HybridPolicy prototype", Object.create(HybridPolicy.prototype)],
    ];
    if (requireSlhRuntime()) {
      const slh = create(withSlh({ pins: [{ slhDsaSpki: SHA2_PEM }], required: true }));
      assert.ok(slh.ok);
      cases.push(
        ["a copy of an SLH policy", { ...slh.policy }],
        ["a Proxy over an SLH policy", trapCountingProxy(slh.policy, counter)],
        ["the result object that holds an SLH policy", slh],
      );
    }
    for (const [label, value] of cases) {
      assert.equal(hasCheckpointSlh(value), false, label);
    }
    assert.equal(counter.traps, 0, "no Proxy trap runs");
  });
});
