import assert from "node:assert/strict";
import { createHash, createPublicKey } from "node:crypto";
import { describe, it } from "node:test";
import {
  CTY_BLINDED_RECEIPT,
  bytesToHex,
  createHybridPolicy,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  signPqCoseSign1,
  type HybridPolicy,
} from "@cedulon/cose";
import {
  presentBlindedReceipt,
  receiptHash,
  signHybridBlindedReceipt,
  verifyHybridBlindedReceipt,
  verifyHybridBlindedReceiptStructured,
  type BlindedSignOptions,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { TEST_HASH } from "./hash-fixtures.ts";
import { ed25519Pair, mlDsa87Pair, readJson, requirePositiveRuntime } from "./pq-fixtures.ts";
import { loggedObject, observe, wrapperCases, type ReadCase } from "./read-log.ts";

const AUD = "recipient-1";
const CLAIM_ORDER = [
  "payer",
  "payee",
  "amount",
  "currency",
  "policyHash",
  "manifestHash",
  "noManifest",
  "x402PaymentRef",
  "timestampMs",
  "nonce",
  "prevReceiptHash",
  "outcome",
];
const BUSINESS = ["payer", "payee", "amount", "currency", "x402PaymentRef"];

function claims(): SpendReceiptClaims {
  return {
    payer: "payer-one",
    payee: "payee-one",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-structured-1",
    timestampMs: 1_700_000_000_000,
    nonce: "n0--------------",
    prevReceiptHash: null,
    outcome: "settled",
  };
}

type Pem = { publicKeyPem: string; privateKeyPem: string };

function material(options?: BlindedSignOptions, pqs: Pem[] = [mlDsa87Pair()]) {
  const issuer = ed25519Pair();
  const holder = ed25519Pair();
  const issuerSigner = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
  const holderSigner = pemSigner(holder.privateKeyPem, holder.publicKeyPem);
  const pq = pqs[pqs.length - 1]!;
  const signed = signHybridBlindedReceipt(claims(), issuerSigner, holder.publicKeyPem, pemPqSigner(pq.privateKeyPem, pq.publicKeyPem), options);
  const pins = pqs.map((item) => ({ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: item.publicKeyPem }));
  const created = createHybridPolicy({ mode: "hybrid", issuerId: "structured", receiptPairs: pins, checkpointPairs: pins });
  if (!created.ok) throw new Error(created.code);
  const present = (disclosures: readonly Uint8Array[], aud = AUD): Uint8Array =>
    presentBlindedReceipt(signed.issued, disclosures, holderSigner, { aud });
  const evidence = (classic: Uint8Array, pqCoseHex: string | null = signed.pqCoseHex): Record<string, unknown> =>
    pqCoseHex === null
      ? { hybrid: 1, receipt: { coseHex: bytesToHex(classic) } }
      : { hybrid: 1, receipt: { coseHex: bytesToHex(classic) }, pqCoseHex };
  const resign = () =>
    signHybridBlindedReceipt(claims(), issuerSigner, holder.publicKeyPem, pemPqSigner(pq.privateKeyPem, pq.publicKeyPem), options);
  return { issuer, holder, pq, signed, policy: created.policy, present, evidence, resign };
}

function asSigned(coseHex: string): SignedReceipt {
  return { claims: claims() as never, signature: "", publicKeyPem: "", encoding: "cose", coseHex };
}

function sameKey(actual: unknown, pem: string): boolean {
  return (actual as { equals(other: unknown): boolean }).equals(createPublicKey(pem));
}

function assertSameAsOld(cases: ReadCase[], policy: HybridPolicy): number {
  for (const c of cases) {
    const old = observe(c, (input) => verifyHybridBlindedReceipt(input, policy, AUD));
    const next = observe(c, (input) => verifyHybridBlindedReceiptStructured(input, policy, AUD));
    assert.deepEqual(next.result, old.result, c.name);
    assert.deepEqual(next.log, old.log, c.name);
  }
  return cases.length;
}

describe("verifyHybridBlindedReceiptStructured: accepted presentations", () => {
  it("returns every verified claim as a list with its key and disclosed flag, the gaps, the pair and the receipt hash", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const result = verifyHybridBlindedReceiptStructured(m.evidence(m.present(m.signed.disclosures)), m.policy, AUD);
    assert.equal(result.ok, true, JSON.stringify(result));
    if (!result.ok) return;
    assert.deepEqual(result.claims.map((claim) => claim.name), CLAIM_ORDER);
    const expected = claims() as unknown as Record<string, unknown>;
    for (const claim of result.claims) {
      assert.equal(claim.value, expected[claim.name], claim.name);
      assert.equal(claim.disclosed, BUSINESS.includes(claim.name), claim.name);
      assert.equal(claim.key, -70001 - CLAIM_ORDER.indexOf(claim.name), claim.name);
    }
    assert.equal(result.gaps.size, 0);
    assert.equal(sameKey(result.pair.edKey, m.issuer.publicKeyPem), true);
    assert.equal(sameKey(result.pair.pqKey, m.pq.publicKeyPem), true);
    assert.equal(result.receiptHash, m.signed.receiptHash);
    assert.equal(Object.isFrozen(result.claims) && Object.isFrozen(result.claims[0]), true);
  });

  it("lists only what was disclosed or clear; an undisclosed redacted claim is a gap", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const amount = m.signed.disclosures.filter((_, i) => i === 2);
    const result = verifyHybridBlindedReceiptStructured(m.evidence(m.present(amount)), m.policy, AUD);
    assert.equal(result.ok, true, JSON.stringify(result));
    if (!result.ok) return;
    const business = result.claims.filter((claim) => BUSINESS.includes(claim.name));
    assert.deepEqual(business.map((claim) => [claim.name, claim.disclosed]), [["amount", true]]);
    assert.deepEqual([...result.gaps].sort(), ["currency", "payee", "payer", "x402PaymentRef"]);
  });

  it("marks a business claim left clear by the redactable subset as clear, not disclosed", () => {
    if (!requirePositiveRuntime()) return;
    const m = material({ redactable: ["amount"] });
    const result = verifyHybridBlindedReceiptStructured(m.evidence(m.present(m.signed.disclosures)), m.policy, AUD);
    assert.equal(result.ok, true, JSON.stringify(result));
    if (!result.ok) return;
    const disclosed = result.claims.filter((claim) => claim.disclosed).map((claim) => claim.name);
    assert.deepEqual(disclosed, ["amount"]);
    assert.deepEqual(
      result.claims.filter((claim) => BUSINESS.includes(claim.name) && !claim.disclosed).map((claim) => claim.name),
      ["payer", "payee", "currency", "x402PaymentRef"],
    );
  });

  it("returns the pair that verified when the policy pins two pairs sharing one Ed25519 key", () => {
    if (!requirePositiveRuntime()) return;
    const pqA = mlDsa87Pair();
    const pqB = mlDsa87Pair();
    const m = material(undefined, [pqA, pqB]);
    const result = verifyHybridBlindedReceiptStructured(m.evidence(m.present(m.signed.disclosures)), m.policy, AUD);
    assert.equal(result.ok, true, JSON.stringify(result));
    if (!result.ok) return;
    assert.equal(sameKey(result.pair.pqKey, pqB.publicKeyPem), true);
    assert.equal(sameKey(result.pair.pqKey, pqA.publicKeyPem), false);
    assert.equal(sameKey(result.pair.edKey, m.issuer.publicKeyPem), true);
  });

  it("builds its result as own data: setters on Object.prototype do not run", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const evidence = m.evidence(m.present(m.signed.disclosures));
    const names = ["claims", "gaps", "pair", "receiptHash", "cause", "name", "key", "value", "disclosed", "edKey", "pqKey"];
    const calls: string[] = [];
    for (const name of names) {
      Object.defineProperty(Object.prototype, name, {
        __proto__: null,
        set() {
          calls.push(name);
        },
        configurable: true,
      } as PropertyDescriptor);
    }
    let result;
    try {
      result = verifyHybridBlindedReceiptStructured(evidence, m.policy, AUD);
    } finally {
      for (const name of names) delete (Object.prototype as Record<string, unknown>)[name];
    }
    assert.deepEqual(calls, []);
    assert.equal(result.ok, true);
    if (result.ok) assert.equal(result.claims.length, 12);
  });
});

describe("verifyHybridBlindedReceiptStructured: refusals keep the 0.22.0 code and detail and add a cause", () => {
  it("names the envelope's code as the cause when the envelope refuses", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const stranger = mlDsa87Pair();
    const presented = m.present(m.signed.disclosures);
    const foreign = bytesToHex(
      signPqCoseSign1(m.signed.issued, pemPqSigner(stranger.privateKeyPem, stranger.publicKeyPem), CTY_BLINDED_RECEIPT),
    );
    const cases: Array<[string, unknown, string, string]> = [
      ["ML-DSA half removed", m.evidence(presented, null), "pq-signature-missing", "pq-absent"],
      [
        "classic fields without the hybrid wrapper",
        { receipt: { coseHex: bytesToHex(presented) }, coseHex: bytesToHex(presented) },
        "pq-signature-missing",
        "legacy-object",
      ],
      ["ML-DSA half by an unpinned key", m.evidence(presented, foreign), "issuer-key-mismatch", "kid"],
      ["wrapper version", { ...m.evidence(presented), hybrid: 2 }, "pq-suite-mismatch", "wrapper-version"],
    ];
    for (const [name, evidence, code, detail] of cases) {
      const old = verifyHybridBlindedReceipt(evidence, m.policy, AUD);
      assert.deepEqual(old, { ok: false, code, detail }, name);
      const next = verifyHybridBlindedReceiptStructured(evidence, m.policy, AUD);
      assert.deepEqual(next, { ok: false, code, detail, cause: code }, name);
    }
  });

  it("names the presentation reader's code as the cause when verifyBlindedReceipt refuses", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const other = m.resign();
    const d = m.signed.disclosures;
    const cases: Array<[string, Uint8Array, string]> = [
      ["KBT for another audience", m.present(d, "other-verifier"), "kbt-aud"],
      ["the same disclosure twice", m.present([d[0]!, d[0]!]), "duplicate-disclosure"],
      ["two disclosures for one claim key", m.present([d[0]!, other.disclosures[0]!]), "duplicate-disclosure"],
      ["a disclosure from another issuance", m.present([other.disclosures[1]!]), "disclosure-digest-mismatch"],
    ];
    for (const [name, presented, code] of cases) {
      const old = verifyHybridBlindedReceipt(m.evidence(presented), m.policy, AUD);
      assert.deepEqual(old, { ok: false, code: "pq-suite-mismatch", detail: code }, name);
      const next = verifyHybridBlindedReceiptStructured(m.evidence(presented), m.policy, AUD);
      assert.deepEqual(next, { ok: false, code: "pq-suite-mismatch", detail: code, cause: code }, name);
    }
  });

  it("names the detail as the cause for a check of the hybrid blinded verifier itself", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const presented = m.evidence(m.present(m.signed.disclosures));
    const polluted = { ...presented };
    Object.defineProperty(polluted, "__proto__", { value: {}, enumerable: true, writable: true, configurable: true });
    const { proxy: revoked, revoke } = Proxy.revocable({}, {});
    revoke();
    const cases: Array<[string, unknown, string, string?]> = [
      ["issued SD-CWT with aud", m.evidence(m.signed.issued), "missing-kbt"],
      ["empty audience", presented, "kbt-aud", ""],
      ["own __proto__ key", polluted, "presented-object"],
      ["revoked Proxy", revoked, "presented-object"],
    ];
    for (const [name, evidence, detail, aud] of cases) {
      const old = verifyHybridBlindedReceipt(evidence, m.policy, aud ?? AUD);
      assert.deepEqual(old, { ok: false, code: "pq-suite-mismatch", detail }, name);
      const next = verifyHybridBlindedReceiptStructured(evidence, m.policy, aud ?? AUD);
      assert.deepEqual(next, { ok: false, code: "pq-suite-mismatch", detail, cause: detail }, name);
    }
  });

  it("gives the same first refusal as verifyHybridBlindedReceipt when two faults are present", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const d = m.signed.disclosures;
    const cases: Array<[string, unknown]> = [
      ["no ML-DSA half and an issued SD-CWT", m.evidence(m.signed.issued, null)],
      ["another audience and a repeated disclosure", m.evidence(m.present([d[0]!, d[0]!], "other-verifier"))],
      ["a repeated disclosure and a foreign one", m.evidence(m.present([d[0]!, d[0]!, m.resign().disclosures[1]!]))],
      ["extra wrapper member and no ML-DSA half", { ...m.evidence(m.present(d), null), extra: 1 }],
    ];
    for (const [name, evidence] of cases) {
      const old = verifyHybridBlindedReceipt(evidence, m.policy, AUD);
      const next = verifyHybridBlindedReceiptStructured(evidence, m.policy, AUD);
      assert.equal(old.ok, false, name);
      assert.equal(next.ok, false, name);
      if (!old.ok && !next.ok) assert.deepEqual({ ok: next.ok, code: next.code, detail: next.detail }, old, name);
    }
  });
});

describe("verifyHybridBlindedReceiptStructured: compatibility with verifyHybridBlindedReceipt with aud", () => {
  it("reads the same fields in the same order and count, and returns the same result, on the built corpus", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const d = m.signed.disclosures;
    const inputs: Array<[string, Record<string, unknown>]> = [
      ["accepted", m.evidence(m.present(d))],
      ["other audience", m.evidence(m.present(d, "other-verifier"))],
      ["issued", m.evidence(m.signed.issued)],
      ["repeated disclosure", m.evidence(m.present([d[0]!, d[0]!]))],
    ];
    let compared = 0;
    for (const [name, evidence] of inputs) compared += assertSameAsOld(wrapperCases(name, evidence), m.policy);
    assert.ok(compared >= 60, `compared ${compared}`);
    const proxied = observe(wrapperCases("accepted", inputs[0]![1])[1]!, (input) =>
      verifyHybridBlindedReceiptStructured(input, m.policy, AUD),
    );
    assert.equal(proxied.result.ok, true);
    assert.ok(proxied.log.length > 0);
  });

  it("leaves verifyHybridBlindedReceipt without aud unchanged: an issued receipt is accepted, a presentation is kbt-aud", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    assert.deepEqual(verifyHybridBlindedReceipt(m.evidence(m.signed.issued), m.policy), { ok: true });
    assert.deepEqual(verifyHybridBlindedReceipt(m.evidence(m.present(m.signed.disclosures)), m.policy), {
      ok: false,
      code: "pq-suite-mismatch",
      detail: "kbt-aud",
    });
    assert.deepEqual(verifyHybridBlindedReceipt(m.evidence(m.present(m.signed.disclosures)), m.policy, AUD), { ok: true });
  });
});

describe("receipt hash of a verified presentation", () => {
  it("is one hash for two presentations of one issued receipt, equal to receiptHash on each, not the presentation's own SHA-256", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const first = m.present(m.signed.disclosures, AUD);
    const second = m.present([m.signed.disclosures[2]!], "recipient-2");
    const a = verifyHybridBlindedReceiptStructured(m.evidence(first), m.policy, AUD);
    const b = verifyHybridBlindedReceiptStructured(m.evidence(second), m.policy, "recipient-2");
    assert.equal(a.ok && b.ok, true);
    if (!a.ok || !b.ok) return;
    assert.equal(a.receiptHash, b.receiptHash);
    assert.equal(a.receiptHash, m.signed.receiptHash);
    assert.equal(a.receiptHash, receiptHash(asSigned(bytesToHex(first))));
    assert.equal(b.receiptHash, receiptHash(asSigned(bytesToHex(second))));
    const raw = createHash("sha256").update(first).digest("hex");
    assert.notEqual(raw, a.receiptHash);
    assert.notEqual(createHash("sha256").update(second).digest("hex"), b.receiptHash);
  });

  it("receiptHash reads encoding, coseHex, coseHex in that order and hashes the second coseHex read", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const first = bytesToHex(m.present(m.signed.disclosures));
    const log: string[] = [];
    assert.equal(receiptHash(loggedObject(asSigned(first), "receipt", log)), m.signed.receiptHash);
    assert.deepEqual(log, ["receipt get encoding", "receipt get coseHex", "receipt get coseHex"]);
    const classic = readJson("node-hybrid-receipt.json") as { receipt: { coseHex: string } };
    let reads = 0;
    const changing = { ...asSigned(first) } as Record<string, unknown>;
    Object.defineProperty(changing, "coseHex", {
      get() {
        reads += 1;
        return reads === 1 ? first : classic.receipt.coseHex;
      },
      enumerable: true,
    });
    const expected = createHash("sha256").update(hexToBytes(classic.receipt.coseHex)).digest("hex");
    assert.equal(receiptHash(changing as unknown as SignedReceipt), expected);
    assert.equal(reads, 2);
  });

  it("receiptHash on an object with only coseHex takes the JSON branch and throws unencodable", () => {
    const m = { coseHex: "00" } as unknown as SignedReceipt;
    assert.throws(() => receiptHash(m), { message: "unencodable" });
  });

  it("receiptHash on the interop fixtures gives the values of the previous build", () => {
    const expected: Record<string, string> = {
      "crit-content-type.json": "6a8abb344bbda7edbcc2eee037295d2551310f7dd675fbf065c492492489e897",
      "go-hybrid-receipt.json": "e3e66ab3f2f0b8bd3c07ca4ed125c5d4326611b1c52fbc85df9103fb585e613c",
      "neg-receipt-encoding.json": "931b91cb5405d781bca762510d6afd7b379c4979c3040b12cc3bcfdd61a9b1d6",
      "node-hybrid-receipt.json": "73898fa0a295e59da3d21fc98b8233c1a7e4066cb33bd4ac3efc23596a513bb7",
    };
    for (const [file, hash] of Object.entries(expected)) {
      const json = readJson(file) as { receipt?: SignedReceipt; evidence?: { receipt: SignedReceipt } };
      const receipt = (json.evidence ?? json).receipt as SignedReceipt;
      assert.equal(receiptHash(receipt), hash, file);
    }
  });
});
