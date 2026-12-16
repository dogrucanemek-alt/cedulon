import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { readdirSync } from "node:fs";
import { describe, it } from "node:test";
import * as coseModule from "@cedulon/cose";
import {
  COSE_HDR_KCWT,
  COSE_HDR_SD_CLAIMS,
  CTY_BLINDED_RECEIPT,
  CTY_CHECKPOINT,
  CTY_RECEIPT,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1AllowingUnprotected,
  encodeCbor,
  hexToBytes,
  isCborMap,
  mapGet,
  pemPqSigner,
  pemSigner,
  pqRuntimeAccounting,
  verifyHybridEnvelope,
  verifyHybridEnvelopeWithClassic,
  verifyHybridEnvelopeWithPair,
  verifyPqHalf,
  type HybridEnvelopePairResult,
  type HybridPolicy,
  type HybridRole,
  type HybridVerifyResult,
} from "@cedulon/cose";
import { buildCheckpointClaims, signHybridCheckpoint } from "@cedulon/checkpoint";
import { presentHybridBlindedReceipt, signHybridBlindedReceipt, signHybridReceipt } from "@cedulon/receipts";
import { PQ_V1, ed25519Pair, goPins, mlDsa87Pair, readJson, receiptClaims, requirePositiveRuntime } from "./pq-fixtures.ts";
import { observe, wrapperCases, type ReadCase } from "./read-log.ts";

type Pem = { publicKeyPem: string; privateKeyPem: string };

function policyOf(pairs: Array<{ ed: string; pq: string }>, issuerId = "pair-test"): HybridPolicy {
  const pins = pairs.map((pair) => ({ ed25519Spki: pair.ed, mlDsa87Spki: pair.pq }));
  const created = createHybridPolicy({ mode: "hybrid", issuerId, receiptPairs: pins, checkpointPairs: pins });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function signWith(ed: Pem, pq: Pem) {
  return signHybridReceipt(
    receiptClaims(),
    pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
  );
}

/** A claims check that reads the nested receipt, so the logs include the callback's reads. */
function encodingCheck(_payload: Uint8Array, nested: Record<string, unknown>): HybridVerifyResult | null {
  return nested.encoding === "cose" ? null : { ok: false, code: "pq-suite-mismatch", detail: "receipt-encoding" };
}

function oldTwin(policy: HybridPolicy) {
  return (input: unknown) => verifyHybridEnvelope(input, policy, "receipt", CTY_RECEIPT, encodingCheck);
}

function newTwin(policy: HybridPolicy) {
  return (input: unknown) => verifyHybridEnvelopeWithPair(input, policy, "receipt", CTY_RECEIPT, encodingCheck);
}

function assertSameAsOld(cases: ReadCase[], policy: HybridPolicy): number {
  for (const c of cases) {
    const old = observe(c, oldTwin(policy));
    const next = observe(c, newTwin(policy));
    assert.deepEqual(next.result, old.result, c.name);
    assert.deepEqual(next.log, old.log, c.name);
  }
  return cases.length;
}

function sameKey(actual: unknown, pem: string): boolean {
  return (actual as { equals(other: unknown): boolean }).equals(createPublicKey(pem));
}

describe("verifyHybridEnvelopeWithPair: which pair verified", () => {
  it("returns the pair that verified when the policy pins two pairs sharing one Ed25519 key", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pqA = mlDsa87Pair();
    const pqB = mlDsa87Pair();
    const policy = policyOf([
      { ed: ed.publicKeyPem, pq: pqA.publicKeyPem },
      { ed: ed.publicKeyPem, pq: pqB.publicKeyPem },
    ]);
    for (const [pq, other] of [
      [pqA, pqB],
      [pqB, pqA],
    ] as const) {
      const evidence = signWith(ed, pq);
      assert.equal(verifyHybridEnvelope(evidence, policy, "receipt", CTY_RECEIPT, encodingCheck).ok, true);
      const result = verifyHybridEnvelopeWithPair(evidence, policy, "receipt", CTY_RECEIPT, encodingCheck);
      assert.equal(result.ok, true);
      if (!result.ok) return;
      assert.equal(sameKey(result.pair.edKey, ed.publicKeyPem), true);
      assert.equal(sameKey(result.pair.pqKey, pq.publicKeyPem), true);
      assert.equal(sameKey(result.pair.pqKey, other.publicKeyPem), false);
      assert.deepEqual(Object.keys(result).sort(), ["ok", "pair"]);
      assert.equal(Object.isFrozen(result.pair), true);
    }
  });

  it("returns the keys as the policy holds them: the same key objects on every call for one pair", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const first = verifyHybridEnvelopeWithPair(signWith(ed, pq), policy, "receipt", encodingCheck);
    const second = verifyHybridEnvelopeWithPair(signWith(ed, pq), policy, "receipt", encodingCheck);
    assert.equal(first.ok && second.ok, true);
    if (!first.ok || !second.ok) return;
    assert.equal(first.pair.edKey, second.pair.edKey);
    assert.equal(first.pair.pqKey, second.pair.pqKey);
    assert.equal(first.pair.edKey.asymmetricKeyType, "ed25519");
    assert.equal(first.pair.pqKey.asymmetricKeyType, "ml-dsa-87");
  });

  it("refuses with the code and detail verifyHybridEnvelope returns, and carries no pair", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const unpinned = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq);
    const otherPq = signWith(ed, unpinned);
    const flipped = good.pqCoseHex.slice(0, -2) + (good.pqCoseHex.endsWith("00") ? "01" : "00");
    const refused: Array<[string, unknown, string, string]> = [
      ["ML-DSA half removed", { hybrid: 1, receipt: good.receipt }, "pq-signature-missing", "pq-absent"],
      ["classic receipt only", good.receipt, "pq-signature-missing", "legacy-object"],
      ["ML-DSA half by an unpinned key", otherPq, "issuer-key-mismatch", "kid"],
      ["ML-DSA signature changed", { ...good, pqCoseHex: flipped }, "pq-signature-bad", "pq-verify"],
      ["receipt not cose", { ...good, receipt: { ...good.receipt, encoding: "json" } }, "pq-suite-mismatch", "receipt-encoding"],
    ];
    for (const [name, evidence, code, detail] of refused) {
      const old = verifyHybridEnvelope(evidence, policy, "receipt", CTY_RECEIPT, encodingCheck);
      const next = verifyHybridEnvelopeWithPair(evidence, policy, "receipt", CTY_RECEIPT, encodingCheck);
      assert.deepEqual(old, { ok: false, code, detail }, name);
      assert.deepEqual(next, old, name);
      assert.equal("pair" in next, false, name);
    }
    const accepted = verifyHybridEnvelopeWithPair(good, policy, "receipt", CTY_RECEIPT, encodingCheck);
    assert.equal(accepted.ok, true);
  });

  it("matches verifyHybridEnvelope on every interop fixture: same result and same reads", () => {
    if (!requirePositiveRuntime()) return;
    const go = goPins();
    const node = readJson("node-pins.json") as { ed25519SpkiPem: string; mlDsa87SpkiPem: string };
    const policies = [
      policyOf([{ ed: go.ed25519SpkiPem, pq: go.mlDsa87SpkiPem }], "go"),
      policyOf([{ ed: node.ed25519SpkiPem, pq: node.mlDsa87SpkiPem }], "node"),
    ];
    let compared = 0;
    for (const file of readdirSync(PQ_V1).filter((name) => name.endsWith(".json")).sort()) {
      const json = readJson(file) as Record<string, unknown>;
      const evidence = (json.evidence ?? (json.hybrid === 1 ? json : undefined)) as Record<string, unknown> | undefined;
      if (evidence === undefined || evidence.receipt === null || typeof evidence.receipt !== "object") continue;
      const pins = json.pins as { ed25519SpkiPem: string; mlDsa87SpkiPem: string } | undefined;
      const own = pins === undefined ? policies : [policyOf([{ ed: pins.ed25519SpkiPem, pq: pins.mlDsa87SpkiPem }], file)];
      for (const policy of own) {
        compared += assertSameAsOld(wrapperCases(file, evidence), policy);
        const four: HybridEnvelopePairResult = verifyHybridEnvelopeWithPair(evidence, policy, "receipt", () => null);
        const fourOld: HybridVerifyResult = verifyHybridEnvelope(evidence, policy, "receipt", () => null);
        assert.deepEqual(four.ok ? { ok: true } : four, fourOld, file);
      }
    }
    assert.ok(compared > 300, `compared ${compared}`);
  });

  it("matches verifyHybridEnvelope on built inputs: getters, a logging Proxy, prototype fields, changed prototypes, revoked Proxy", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq) as unknown as Record<string, unknown>;
    const cases = wrapperCases("built", good);
    assert.equal(assertSameAsOld(cases, policy), cases.length);
    // The accepted inputs are accepted by both, with the pair.
    const plain = observe(cases[0]!, newTwin(policy));
    assert.equal(plain.result.ok, true);
    assert.ok(observe(cases[1]!, oldTwin(policy)).log.length > 0);
  });

  it("gives the same first refusal as verifyHybridEnvelope when two faults are present", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq);
    const twoFaults: Array<[string, unknown]> = [
      ["wrapper version and no ML-DSA half", { hybrid: 2, receipt: good.receipt }],
      ["extra member and no ML-DSA half", { hybrid: 1, receipt: good.receipt, extra: true }],
      ["no ML-DSA half and receipt not cose", { hybrid: 1, receipt: { ...good.receipt, encoding: "json" } }],
      ["receipt not cose and ML-DSA hex not text", { ...good, receipt: { ...good.receipt, encoding: "json" }, pqCoseHex: 7 }],
    ];
    for (const [name, evidence] of twoFaults) {
      const old = verifyHybridEnvelope(evidence, policy, "receipt", CTY_RECEIPT, encodingCheck);
      const next = verifyHybridEnvelopeWithPair(evidence, policy, "receipt", CTY_RECEIPT, encodingCheck);
      assert.equal(old.ok, false, name);
      assert.deepEqual(next, old, name);
    }
  });

  it("builds its result as own data: setters on Object.prototype do not run", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq);
    const calls: string[] = [];
    const names = ["pair", "edKey", "pqKey"];
    for (const name of names) {
      Object.defineProperty(Object.prototype, name, {
        set() {
          calls.push(name);
        },
        configurable: true,
      });
    }
    try {
      const result = verifyHybridEnvelopeWithPair(good, policy, "receipt", CTY_RECEIPT, encodingCheck);
      assert.equal(result.ok, true);
      if (result.ok) {
        assert.equal(Object.hasOwn(result, "pair"), true);
        assert.equal(Object.hasOwn(result.pair, "edKey") && Object.hasOwn(result.pair, "pqKey"), true);
      }
    } finally {
      for (const name of names) delete (Object.prototype as Record<string, unknown>)[name];
    }
    assert.deepEqual(calls, []);
  });

  it("reads `ok` once on a refusal the claims callback returns, as 0.22.0 did, in both functions and both call forms", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const evidence = signWith(ed, pq);
    for (const [label, run] of [
      ["old, five arguments", (check: never) => verifyHybridEnvelope(evidence, policy, "receipt", CTY_RECEIPT, check)],
      ["old, four arguments", (check: never) => verifyHybridEnvelope(evidence, policy, "receipt", check)],
      ["with pair, five arguments", (check: never) => verifyHybridEnvelopeWithPair(evidence, policy, "receipt", CTY_RECEIPT, check)],
      ["with pair, four arguments", (check: never) => verifyHybridEnvelopeWithPair(evidence, policy, "receipt", check)],
    ] as const) {
      let okReads = 0;
      const refusal = {
        get ok() {
          okReads += 1;
          return false;
        },
        code: "pq-suite-mismatch",
        detail: "callback-refusal",
      };
      const result = run((() => refusal) as never);
      assert.equal(okReads, 1, label);
      assert.equal(result, refusal, label);
    }
  });

  it("does not take an earlier call's success object, changed and returned by the callback, as this call's success", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const evidence = signWith(ed, pq);
    const earlier = verifyHybridEnvelopeWithPair(evidence, policy, "receipt", CTY_RECEIPT, encodingCheck);
    assert.equal(earlier.ok, true);
    const reused = earlier as unknown as { ok: boolean; code?: string; detail?: string };
    reused.ok = false;
    reused.code = "pq-suite-mismatch";
    reused.detail = "callback-refusal";
    const check = (() => reused) as never;
    const old = verifyHybridEnvelope(evidence, policy, "receipt", CTY_RECEIPT, check);
    assert.equal(old.ok, false);
    assert.equal(old, reused);
    const withPair = verifyHybridEnvelopeWithPair(evidence, policy, "receipt", CTY_RECEIPT, check);
    assert.equal(withPair.ok, false);
    assert.equal(withPair, reused);
  });
});

type ClassicResult =
  | { ok: true; pair: { edKey: unknown; pqKey: unknown }; classicOctets: Uint8Array }
  | { ok: false; code: string; detail: string };

type ClaimsCheck = (payload: Uint8Array, nested: Record<string, unknown>) => HybridVerifyResult | null;

/** Read from the package namespace, so a build without the name fails by assertion. */
function withClassic(evidence: unknown, policy: HybridPolicy, check: ClaimsCheck = encodingCheck): ClassicResult {
  const fn = (coseModule as unknown as {
    verifyHybridEnvelopeWithClassic?: (
      evidence: unknown,
      policy: HybridPolicy,
      role: "receipt",
      expectedContentType: string,
      checkClaims: ClaimsCheck,
    ) => ClassicResult;
  }).verifyHybridEnvelopeWithClassic;
  assert.equal(typeof fn, "function", "verifyHybridEnvelopeWithClassic is exported from @cedulon/cose");
  return fn!(evidence, policy, "receipt", CTY_RECEIPT, check);
}

/** The classic COSE hex of a signed receipt, which every receipt signed here carries. */
function hexOf(receipt: { coseHex?: string }): string {
  assert.equal(typeof receipt.coseHex, "string");
  return receipt.coseHex!;
}

function octetsOf(receipt: { coseHex?: string }): Buffer {
  return Buffer.from(hexOf(receipt), "hex");
}

describe("verifyHybridEnvelopeWithClassic: the classic octets that verified", () => {
  it("returns the classic COSE_Sign1 octets of coseHex beside the pair verifyHybridEnvelopeWithPair returns", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq);
    const result = withClassic(good, policy);
    const withPair = verifyHybridEnvelopeWithPair(good, policy, "receipt", CTY_RECEIPT, encodingCheck);
    assert.equal(result.ok && withPair.ok, true);
    if (!result.ok || !withPair.ok) return;
    assert.deepEqual(Object.keys(result).sort(), ["classicOctets", "ok", "pair"]);
    assert.equal(result.classicOctets instanceof Uint8Array, true);
    assert.equal(Buffer.from(result.classicOctets).equals(octetsOf(good.receipt)), true);
    assert.equal(result.pair.edKey, withPair.pair.edKey);
    assert.equal(result.pair.pqKey, withPair.pair.pqKey);
    assert.equal(Object.isFrozen(result.pair), true);
  });

  it("refuses with the code and detail verifyHybridEnvelope returns, and carries no octets", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq);
    const otherPq = signWith(ed, mlDsa87Pair());
    const flipped = good.pqCoseHex.slice(0, -2) + (good.pqCoseHex.endsWith("00") ? "01" : "00");
    const refused: Array<[string, unknown, string, string]> = [
      ["ML-DSA half removed", { hybrid: 1, receipt: good.receipt }, "pq-signature-missing", "pq-absent"],
      ["classic receipt only", good.receipt, "pq-signature-missing", "legacy-object"],
      ["ML-DSA half by an unpinned key", otherPq, "issuer-key-mismatch", "kid"],
      ["ML-DSA signature changed", { ...good, pqCoseHex: flipped }, "pq-signature-bad", "pq-verify"],
      ["receipt not cose", { ...good, receipt: { ...good.receipt, encoding: "json" } }, "pq-suite-mismatch", "receipt-encoding"],
      ["classic hex uppercase", { ...good, receipt: { ...good.receipt, coseHex: hexOf(good.receipt).toUpperCase() } }, "pq-suite-mismatch", "hex-not-lowercase"],
    ];
    for (const [name, evidence, code, detail] of refused) {
      const old = verifyHybridEnvelope(evidence, policy, "receipt", CTY_RECEIPT, encodingCheck);
      const next = withClassic(evidence, policy);
      assert.deepEqual(old, { ok: false, code, detail }, name);
      assert.deepEqual(next, old, name);
      assert.equal("classicOctets" in next, false, name);
    }
  });

  it("matches verifyHybridEnvelope on built inputs: getters, a logging Proxy, prototype fields, changed prototypes, revoked Proxy", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq) as unknown as Record<string, unknown>;
    const cases = wrapperCases("built", good);
    for (const c of cases) {
      const old = observe(c, oldTwin(policy));
      const next = observe(c, (input) => withClassic(input, policy));
      assert.deepEqual(next.result, old.result, c.name);
      assert.deepEqual(next.log, old.log, c.name);
    }
    assert.equal(observe(cases[0]!, (input) => withClassic(input, policy)).result.ok, true);
  });

  it("reads coseHex once and returns the octets that verified when a Proxy answers a later read with another receipt's octets", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq);
    const other = signWith(ed, pq);
    assert.notEqual(other.receipt.coseHex, good.receipt.coseHex);
    let reads = 0;
    const answer = (): string => {
      reads += 1;
      return reads === 1 ? hexOf(good.receipt) : hexOf(other.receipt);
    };
    const nested = new Proxy(
      { ...good.receipt },
      {
        get(t, p, r) {
          return p === "coseHex" ? answer() : Reflect.get(t, p, r);
        },
        getOwnPropertyDescriptor(t, p) {
          const desc = Reflect.getOwnPropertyDescriptor(t, p);
          return p === "coseHex" && desc !== undefined ? { ...desc, value: answer() } : desc;
        },
      },
    );
    const result = withClassic({ ...good, receipt: nested }, policy);
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(reads, 1);
    assert.equal(Buffer.from(result.classicOctets).equals(octetsOf(good.receipt)), true);
  });

  it("gives each call its own array: changing one result's octets changes neither a later call's octets nor its verdict", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq);
    const first = withClassic(good, policy);
    assert.equal(first.ok, true);
    if (!first.ok) return;
    first.classicOctets.fill(0);
    const second = withClassic(good, policy);
    assert.equal(second.ok, true);
    if (!second.ok) return;
    assert.notEqual(second.classicOctets, first.classicOctets);
    assert.equal(Buffer.from(second.classicOctets).equals(octetsOf(good.receipt)), true);
  });

  it("builds its result as own data: a setter for classicOctets on Object.prototype does not run", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const good = signWith(ed, pq);
    const calls: string[] = [];
    Object.defineProperty(Object.prototype, "classicOctets", {
      set() {
        calls.push("classicOctets");
      },
      configurable: true,
    });
    try {
      const result = withClassic(good, policy);
      assert.equal(result.ok, true);
      assert.equal(Object.hasOwn(result, "classicOctets"), true);
    } finally {
      delete (Object.prototype as Record<string, unknown>).classicOctets;
    }
    assert.deepEqual(calls, []);
  });
});

function sameOctets(actual: Uint8Array, expected: Uint8Array): boolean {
  return Buffer.from(actual).equals(Buffer.from(expected));
}

/** The issued SD-CWT: the COSE_Sign1 with an empty unprotected header. */
function issuedSdCwt(bytes: Uint8Array): Uint8Array {
  const msg = decodeCoseSign1AllowingUnprotected(bytes);
  return encodeCbor([msg.protectedHeader, cborMap([]), msg.payload, msg.signature]);
}

/** The issued SD-CWT restored from a presentation's `kcwt`, not the KBT octets. */
function issuedFromPresentation(kbt: Uint8Array): Uint8Array {
  const outer = decodeCoseSign1AllowingUnprotected(kbt);
  const header = decodeCbor(outer.protectedHeader);
  assert.equal(isCborMap(header), true);
  if (!isCborMap(header)) throw new Error("header");
  const kcwt = mapGet(header, COSE_HDR_KCWT);
  assert.equal(Array.isArray(kcwt) && kcwt.length === 4, true);
  if (!Array.isArray(kcwt) || kcwt.length !== 4) throw new Error("kcwt");
  const protectedHeader = kcwt[0];
  const payload = kcwt[2];
  const signature = kcwt[3];
  assert.equal(protectedHeader instanceof Uint8Array, true);
  assert.equal(payload instanceof Uint8Array, true);
  assert.equal(signature instanceof Uint8Array, true);
  if (!(protectedHeader instanceof Uint8Array) || !(payload instanceof Uint8Array) || !(signature instanceof Uint8Array)) {
    throw new Error("kcwt-part");
  }
  return encodeCbor([protectedHeader, cborMap([]), payload, signature]);
}

/**
 * Both APIs against octets the test computed itself. The second `verifyPqHalf`
 * is a cache hit: the PQ signature is not checked again, and the octets are
 * still that expected value.
 */
function assertBothClassicOctets(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  contentType: string,
  expected: Uint8Array,
): void {
  const classic = verifyHybridEnvelopeWithClassic(evidence, policy, role, contentType, () => null);
  assert.equal(classic.ok, true, classic.ok ? "" : `${classic.code}/${classic.detail}`);
  if (!classic.ok) return;
  assert.equal(
    sameOctets(classic.classicOctets, expected),
    true,
    `verifyHybridEnvelopeWithClassic returned ${classic.classicOctets.length} octets, expected ${expected.length}`,
  );
  const cache = new Map<string, HybridVerifyResult>();
  const before = pqRuntimeAccounting().pqEvidenceVerifyCalls;
  const first = verifyPqHalf(evidence, policy, role, contentType, cache);
  assert.equal(first.ok, true, first.ok ? "" : `${first.code}/${first.detail}`);
  if (!first.ok) return;
  assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls, before + 1);
  assert.equal(
    sameOctets(first.classicOctets, expected),
    true,
    `verifyPqHalf returned ${first.classicOctets.length} octets, expected ${expected.length}`,
  );
  const cached = verifyPqHalf(evidence, policy, role, contentType, cache);
  assert.equal(cached.ok, true, cached.ok ? "" : `${cached.code}/${cached.detail}`);
  if (!cached.ok) return;
  assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls, before + 1);
  assert.equal(cache.size, 1);
  assert.notEqual(cached.classicOctets, first.classicOctets);
  assert.equal(
    sameOctets(cached.classicOctets, expected),
    true,
    `verifyPqHalf from the cache returned ${cached.classicOctets.length} octets, expected ${expected.length}`,
  );
}

describe("classicOctets is the COSE_Sign1 both verifiers checked", () => {
  it("returns the hybrid receipt's coseHex octets from both APIs, including a cache hit", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const signed = signWith(ed, pq);
    const expected = Buffer.from(hexOf(signed.receipt), "hex");
    assertBothClassicOctets(signed, policy, "receipt", CTY_RECEIPT, expected);
  });

  it("returns the hybrid checkpoint's coseHex octets from both APIs, including a cache hit", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const signed = signHybridCheckpoint(
      buildCheckpointClaims(0, [], 1_700_000_000_000, 1_700_010_000_000, null),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const expected = Buffer.from(signed.checkpoint.coseHex, "hex");
    assertBothClassicOctets(signed, policy, "checkpoint", CTY_CHECKPOINT, expected);
  });

  it("returns the issued SD-CWT of an issued blinded receipt from both APIs, including a cache hit", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const holder = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const signed = signHybridBlindedReceipt(
      receiptClaims(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      holder.publicKeyPem,
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const expected = issuedSdCwt(signed.issued);
    assert.equal(Buffer.from(expected).equals(Buffer.from(signed.issued)), true);
    const evidence = {
      hybrid: 1 as const,
      receipt: { encoding: "cose" as const, coseHex: Buffer.from(signed.issued).toString("hex") },
      pqCoseHex: signed.pqCoseHex,
    };
    assertBothClassicOctets(evidence, policy, "receipt", CTY_BLINDED_RECEIPT, expected);
  });

  it("returns the issued SD-CWT of a blinded holder presentation from both APIs, not the KBT, including a cache hit", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const holder = ed25519Pair();
    const pq = mlDsa87Pair();
    const holderPq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const issuer = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const signed = signHybridBlindedReceipt(
      receiptClaims(),
      issuer,
      holder.publicKeyPem,
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const presentation = presentHybridBlindedReceipt(
      signed.issued,
      signed.disclosures,
      pemSigner(holder.privateKeyPem, holder.publicKeyPem),
      pemPqSigner(holderPq.privateKeyPem, holderPq.publicKeyPem),
      { aud: "recipient-1", iat: 1_700_000_000 },
    );
    const kbt = hexToBytes(presentation.coseHex);
    const expected = issuedFromPresentation(kbt);
    assert.equal(Buffer.from(expected).equals(Buffer.from(signed.issued)), true);
    assert.notEqual(expected.length, kbt.length);
    const evidence = { hybrid: 1 as const, receipt: presentation, pqCoseHex: signed.pqCoseHex };
    assertBothClassicOctets(evidence, policy, "receipt", CTY_BLINDED_RECEIPT, expected);
  });

  it("refuses a blinded holder presentation whose PQ signature byte changed, and carries no classicOctets", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const holder = ed25519Pair();
    const pq = mlDsa87Pair();
    const holderPq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const signed = signHybridBlindedReceipt(
      receiptClaims(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      holder.publicKeyPem,
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const presentation = presentHybridBlindedReceipt(
      signed.issued,
      signed.disclosures,
      pemSigner(holder.privateKeyPem, holder.publicKeyPem),
      pemPqSigner(holderPq.privateKeyPem, holderPq.publicKeyPem),
      { aud: "recipient-1", iat: 1_700_000_000 },
    );
    const flipped = signed.pqCoseHex.slice(0, -2) + (signed.pqCoseHex.endsWith("00") ? "01" : "00");
    const evidence = { hybrid: 1 as const, receipt: presentation, pqCoseHex: flipped };
    const classic = verifyHybridEnvelopeWithClassic(evidence, policy, "receipt", CTY_BLINDED_RECEIPT, () => null);
    const half = verifyPqHalf(evidence, policy, "receipt", CTY_BLINDED_RECEIPT);
    assert.deepEqual(classic, { ok: false, code: "pq-signature-bad", detail: "pq-verify" });
    assert.deepEqual(half, classic);
    assert.equal("classicOctets" in half, false);
  });

  it("returns the empty-unprotected issued octets when an issued blinded receipt is presented with disclosures in the unprotected header", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const holder = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = policyOf([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const signed = signHybridBlindedReceipt(
      receiptClaims(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      holder.publicKeyPem,
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const msg = decodeCoseSign1AllowingUnprotected(signed.issued);
    const presented = encodeCbor([
      msg.protectedHeader,
      cborMap([[COSE_HDR_SD_CLAIMS, signed.disclosures]]),
      msg.payload,
      msg.signature,
    ]);
    const expected = issuedSdCwt(signed.issued);
    assert.equal(Buffer.from(expected).equals(Buffer.from(signed.issued)), true);
    assert.notEqual(presented.length, expected.length);
    const evidence = {
      hybrid: 1 as const,
      receipt: { encoding: "cose" as const, coseHex: Buffer.from(presented).toString("hex") },
      pqCoseHex: signed.pqCoseHex,
    };
    assertBothClassicOctets(evidence, policy, "receipt", CTY_BLINDED_RECEIPT, expected);
  });
});
