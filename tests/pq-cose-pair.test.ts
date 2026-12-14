import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { readdirSync } from "node:fs";
import { describe, it } from "node:test";
import {
  CTY_RECEIPT,
  createHybridPolicy,
  pemPqSigner,
  pemSigner,
  verifyHybridEnvelope,
  verifyHybridEnvelopeWithPair,
  type HybridEnvelopePairResult,
  type HybridPolicy,
  type HybridVerifyResult,
} from "@cedulon/cose";
import { signHybridReceipt } from "@cedulon/receipts";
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
