import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import type { HybridCounterSignedReceipt, HybridWitnessedInclusionReceipt } from "@cedulon/audit";
import * as checkpointApi from "@cedulon/checkpoint";
import { MemoryTransparencyService, verifyInclusion, verifyInclusionEnvelope, type InclusionReceipt } from "@cedulon/checkpoint";
import {
  CBOR_MAX_BYTES,
  COSE_HDR_CONTENT_TYPE,
  CTY_COUNTERSIGN,
  CTY_INCLUSION,
  HybridPolicy,
  asMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  hexToBytes,
  mapGet,
  pemPqSigner,
  pemSigner,
  signPqCoseSign1,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import * as receiptsApi from "@cedulon/receipts";
import {
  COUNTERSIGN_CLAIM,
  counterSign,
  countersignDeliveredHashHex,
  receiptHash,
  signHybridReceipt,
  verifyCounterSignature,
  verifyHybridReceipt,
  type HybridReceipt,
  type SignedReceipt,
} from "@cedulon/receipts";
import { ed25519Pair, mlDsa87Pair, receiptClaims, requirePositiveRuntime } from "./pq-fixtures.ts";
import { withObjectPrototype } from "./read-log.ts";

type Pem = { publicKeyPem: string; privateKeyPem: string };
type Party = { ed: Pem; pq: Pem; signer: Signer; pqSigner: PqSigner; policy: HybridPolicy };
type Outcome = { ok: boolean; code?: string; detail?: string };
type Plain = Record<string, unknown>;

const DELIVERED = "ab".repeat(32);
const HEX_CAP = 2 * CBOR_MAX_BYTES;

function policyOf(parties: Array<{ ed: Pem; pq: Pem }>, issuerId: string): HybridPolicy {
  const pins = parties.map((p) => ({ ed25519Spki: p.ed.publicKeyPem, mlDsa87Spki: p.pq.publicKeyPem }));
  const created = createHybridPolicy({ mode: "hybrid", issuerId, receiptPairs: pins, checkpointPairs: pins });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function party(name: string): Party {
  const ed = ed25519Pair();
  const pq = mlDsa87Pair();
  return {
    ed,
    pq,
    signer: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pqSigner: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    policy: policyOf([{ ed, pq }], name),
  };
}

type Fixture = {
  issuer: Party;
  payee: Party;
  otherPayee: Party;
  witness: Party;
  otherWitness: Party;
  hybrid: HybridReceipt;
  second: HybridReceipt;
};

let cached: Fixture | undefined;

function fx(): Fixture {
  if (cached !== undefined) return cached;
  const issuer = party("issuer");
  cached = {
    issuer,
    payee: party("payee"),
    otherPayee: party("other-payee"),
    witness: party("witness"),
    otherWitness: party("other-witness"),
    hybrid: signHybridReceipt(receiptClaims(), issuer.signer, issuer.pqSigner),
    second: signHybridReceipt(receiptClaims(), issuer.signer, issuer.pqSigner),
  };
  return cached;
}

function outcome(result: Outcome): Outcome {
  return result.ok ? { ok: true } : { ok: false, code: result.code, detail: result.detail };
}

function refusal(code: string, detail: string): Outcome {
  return { ok: false, code, detail };
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function sha384(bytes: Uint8Array): Buffer {
  return createHash("sha384").update(bytes).digest();
}

function protectedHeader(coseHex: string) {
  return asMap(decodeCbor(decodeCoseSign1(hexToBytes(coseHex)).protectedHeader));
}

function without(value: Plain, name: string): Plain {
  const copy = { ...value };
  delete copy[name];
  return copy;
}

/** Every member of `base` behind a getter that counts its calls. */
function countingGetters(base: Plain): { input: object; calls: () => number } {
  let calls = 0;
  const input = {};
  for (const [key, value] of Object.entries(base)) {
    Object.defineProperty(input, key, {
      enumerable: true,
      get() {
        calls += 1;
        return value;
      },
    });
  }
  return { input, calls: () => calls };
}

function countersigned(receipt: SignedReceipt, by: Party, deliveredHash?: string) {
  const f = fx();
  return receiptsApi.counterSignHybrid(receipt, by.signer, by.pqSigner, f.issuer.ed.publicKeyPem, deliveredHash);
}

function verifyCounter(signed: unknown, policy: HybridPolicy): Outcome {
  return outcome(receiptsApi.verifyHybridCounterSignature(signed, policy));
}

function witnessed(ts: MemoryTransparencyService, statementHex: string, pqSigner: PqSigner) {
  return ts.registerHybrid(statementHex, pqSigner);
}

function verifyWitness(receipt: unknown, policy: HybridPolicy): Outcome {
  return outcome(checkpointApi.verifyHybridInclusionEnvelope(receipt, policy));
}

/** The classic countersignature of `receipt` by `classic`, with a PQ half by `pq`. */
function mixedCountersignature(receipt: SignedReceipt, classic: Party, pq: Party): Plain {
  const f = fx();
  const signed = counterSign(receipt, classic.ed.privateKeyPem, classic.ed.publicKeyPem, f.issuer.ed.publicKeyPem);
  const pqHalf = signPqCoseSign1(hexToBytes(signed.counterCoseHex!), pq.pqSigner, CTY_COUNTERSIGN);
  return { ...signed, counterPqCoseHex: hex(pqHalf) };
}

/** A classic witness envelope by `log`, with a PQ half by `pq`. */
function mixedEnvelope(log: Party, pq: Party, statementHex: string): Plain {
  const classic = new MemoryTransparencyService(log.ed).register(statementHex);
  const pqHalf = signPqCoseSign1(hexToBytes(classic.coseHex), pq.pqSigner, CTY_INCLUSION);
  return { ...classic, witnessPqCoseHex: hex(pqHalf) };
}

describe("hybrid countersignature and witness envelope: the new names", () => {
  it("exports counterSignHybrid and verifyHybridCounterSignature from @cedulon/receipts", () => {
    assert.equal(typeof receiptsApi.counterSignHybrid, "function");
    assert.equal(typeof receiptsApi.verifyHybridCounterSignature, "function");
  });

  it("exports verifyHybridInclusionEnvelope and MemoryTransparencyService#registerHybrid from @cedulon/checkpoint", () => {
    assert.equal(typeof checkpointApi.verifyHybridInclusionEnvelope, "function");
    assert.equal(typeof MemoryTransparencyService.prototype.registerHybrid, "function");
  });

  it("types a countersigned hybrid receipt and a witnessed inclusion receipt, with and without the PQ member", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const counter = countersigned(f.hybrid.receipt, f.payee);
    const typed: HybridCounterSignedReceipt = { ...f.hybrid, receipt: counter };
    const { counterPqCoseHex: _counterPq, ...classicCounter } = counter;
    const stripped: HybridCounterSignedReceipt = { ...f.hybrid, receipt: classicCounter };
    const envelope = witnessed(new MemoryTransparencyService(f.witness.ed), f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    const typedEnvelope: HybridWitnessedInclusionReceipt = envelope;
    const { witnessPqCoseHex: _witnessPq, ...classicEnvelope } = envelope;
    const strippedEnvelope: HybridWitnessedInclusionReceipt = classicEnvelope;
    assert.equal(typed.receipt.counterPqCoseHex, counter.counterPqCoseHex);
    assert.equal(stripped.receipt.counterPqCoseHex, undefined);
    assert.equal(typedEnvelope.witnessPqCoseHex, envelope.witnessPqCoseHex);
    assert.equal(strippedEnvelope.witnessPqCoseHex, undefined);
  });
});

describe("hybrid payee countersignature", () => {
  it("is accepted under the payee's pair", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assert.deepEqual(verifyCounter(countersigned(f.hybrid.receipt, f.payee), f.payee.policy), { ok: true });
  });

  it("is accepted under the payee's pair with a delivered hash, which the classic half carries", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const signed = countersigned(f.hybrid.receipt, f.payee, DELIVERED);
    assert.deepEqual(verifyCounter(signed, f.payee.policy), { ok: true });
    assert.equal(countersignDeliveredHashHex(signed), DELIVERED);
  });

  it("keeps every 0.23.0 member, and its classic half verifies as a 0.23.0 countersignature", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const signed = countersigned(f.hybrid.receipt, f.payee);
    assert.deepEqual(Object.keys(signed).sort(), [...Object.keys(f.hybrid.receipt), "counterCoseHex", "counterPqCoseHex", "payeePublicKeyPem"].sort());
    assert.equal(signed.payeePublicKeyPem, f.payee.ed.publicKeyPem);
    assert.equal(verifyCounterSignature(signed, f.payee.ed.publicKeyPem), true);
    assert.equal(receiptHash(signed), receiptHash(f.hybrid.receipt));
  });

  it("binds the receipt's classic COSE octets, not the receipt object around them", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const signed = countersigned(f.hybrid.receipt, f.payee);
    const payload = asMap(decodeCbor(decodeCoseSign1(hexToBytes(signed.counterCoseHex)).payload));
    assert.deepEqual(mapGet(payload, COUNTERSIGN_CLAIM.receiptCose), hexToBytes(f.hybrid.receipt.coseHex!));
  });

  it("binds its PQ half to the classic countersignature octets, with the countersign content type in both halves", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const signed = countersigned(f.hybrid.receipt, f.payee);
    const pqHeader = protectedHeader(signed.counterPqCoseHex);
    const pair = mapGet(pqHeader, "cedulon-pair") as unknown[];
    assert.deepEqual(Buffer.from(pair[2] as Uint8Array), sha384(hexToBytes(signed.counterCoseHex)));
    assert.equal(mapGet(pqHeader, COSE_HDR_CONTENT_TYPE), CTY_COUNTERSIGN);
    assert.equal(mapGet(protectedHeader(signed.counterCoseHex), COSE_HDR_CONTENT_TYPE), CTY_COUNTERSIGN);
  });

  it("leaves the issuer's halves of a countersigned hybrid receipt valid", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const receipt: HybridCounterSignedReceipt = { ...f.hybrid, receipt: countersigned(f.hybrid.receipt, f.payee) };
    assert.deepEqual(outcome(verifyHybridReceipt(receipt, f.issuer.policy)), { ok: true });
  });

  it("with counterPqCoseHex removed is pq-signature-missing / legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const stripped = without(countersigned(f.hybrid.receipt, f.payee), "counterPqCoseHex");
    assert.deepEqual(verifyCounter(stripped, f.payee.policy), refusal("pq-signature-missing", "legacy-object"));
  });

  it("with counterPqCoseHex as the empty string is pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const empty = { ...countersigned(f.hybrid.receipt, f.payee), counterPqCoseHex: "" };
    assert.deepEqual(verifyCounter(empty, f.payee.policy), refusal("pq-signature-missing", "pq-absent"));
  });

  it("refuses a 0.23.0 classic countersignature under the payee's pair as legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const classic = counterSign(f.hybrid.receipt, f.payee.ed.privateKeyPem, f.payee.ed.publicKeyPem, f.issuer.ed.publicKeyPem);
    assert.deepEqual(verifyCounter(classic, f.payee.policy), refusal("pq-signature-missing", "legacy-object"));
  });

  it("by another payee's pair is issuer-key-mismatch under the payee's pair", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const other = countersigned(f.hybrid.receipt, f.otherPayee);
    assert.deepEqual(verifyCounter(other, f.payee.policy), refusal("issuer-key-mismatch", "kid"));
  });

  it("by another payee's pair is accepted under that payee's own pair", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assert.deepEqual(verifyCounter(countersigned(f.hybrid.receipt, f.otherPayee), f.otherPayee.policy), { ok: true });
  });

  it("with the payee's Ed25519 half and another ML-DSA-87 half is issuer-key-mismatch", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const mixed = mixedCountersignature(f.hybrid.receipt, f.payee, f.otherPayee);
    assert.deepEqual(verifyCounter(mixed, f.payee.policy), refusal("issuer-key-mismatch", "kid"));
  });

  it("with halves from two different pinned pairs is issuer-key-mismatch", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const both = policyOf([f.payee, f.otherPayee], "two-payees");
    const mixed = mixedCountersignature(f.hybrid.receipt, f.payee, f.otherPayee);
    assert.deepEqual(verifyCounter(mixed, both), refusal("issuer-key-mismatch", "kid"));
  });

  it("refuses a policy carried on the receipt that names the signing payee's pair as pq-suite-mismatch / wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const carried = { ...countersigned(f.hybrid.receipt, f.otherPayee), payeePolicy: f.otherPayee.policy, policy: f.otherPayee.policy };
    assert.deepEqual(verifyCounter(carried, f.payee.policy), refusal("pq-suite-mismatch", "wrapper-members"));
  });

  it("moved onto another receipt is classic-signature-bad / classic-record", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const signed = countersigned(f.hybrid.receipt, f.payee);
    const moved = {
      ...f.second.receipt,
      counterCoseHex: signed.counterCoseHex,
      payeePublicKeyPem: signed.payeePublicKeyPem,
      counterPqCoseHex: signed.counterPqCoseHex,
    };
    assert.deepEqual(verifyCounter(moved, f.payee.policy), refusal("classic-signature-bad", "classic-record"));
  });

  it("with the PQ half of another countersignature is pq-suite-mismatch / payload", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const first = countersigned(f.hybrid.receipt, f.payee);
    const other = countersigned(f.second.receipt, f.payee);
    const swapped = { ...first, counterPqCoseHex: other.counterPqCoseHex };
    assert.deepEqual(verifyCounter(swapped, f.payee.policy), refusal("pq-suite-mismatch", "payload"));
  });

  it("on a receipt in the JSON encoding is classic-signature-bad / classic-record", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const json = { ...countersigned(f.hybrid.receipt, f.payee), encoding: "json" };
    assert.deepEqual(verifyCounter(json, f.payee.policy), refusal("classic-signature-bad", "classic-record"));
  });

  it("bounds the receipt's coseHex before it is scanned: over the per-envelope cap is classic-hex-too-long", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const long = { ...countersigned(f.hybrid.receipt, f.payee), coseHex: "z".repeat(HEX_CAP + 1) };
    assert.deepEqual(verifyCounter(long, f.payee.policy), refusal("pq-suite-mismatch", "classic-hex-too-long"));
  });

  it("without counterCoseHex is pq-suite-mismatch / classic-hex-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const noClassic = without(countersigned(f.hybrid.receipt, f.payee), "counterCoseHex");
    assert.deepEqual(verifyCounter(noClassic, f.payee.policy), refusal("pq-suite-mismatch", "classic-hex-absent"));
  });
});

describe("counterSignHybrid refusals", () => {
  it("refuses a receipt the issuer key does not verify, before either signer is called", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    let classicCalls = 0;
    let pqCalls = 0;
    const countingClassic: Signer = { ...f.payee.signer, sign: (tbs) => ((classicCalls += 1), f.payee.signer.sign(tbs)) };
    const countingPq: PqSigner = { ...f.payee.pqSigner, sign: (tbs) => ((pqCalls += 1), f.payee.pqSigner.sign(tbs)) };
    assert.throws(
      () => receiptsApi.counterSignHybrid(f.hybrid.receipt, countingClassic, countingPq, f.otherPayee.ed.publicKeyPem),
      /countersign-unsigned-receipt/,
    );
    assert.deepEqual({ classicCalls, pqCalls }, { classicCalls: 0, pqCalls: 0 });
  });

  it("refuses an Ed25519 key as the PQ signer", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const wrong = { alg: -50, publicKeyPem: f.payee.ed.publicKeyPem, sign: f.payee.signer.sign } as PqSigner;
    assert.throws(() => receiptsApi.counterSignHybrid(f.hybrid.receipt, f.payee.signer, wrong), /cose-key-type/);
  });

  it("refuses a PQ signer whose signature does not verify under its public key", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const lying: PqSigner = { ...f.otherPayee.pqSigner, publicKeyPem: f.payee.pq.publicKeyPem };
    assert.throws(() => receiptsApi.counterSignHybrid(f.hybrid.receipt, f.payee.signer, lying), /pq-signer-failed/);
  });
});

describe("hybrid witness envelope", () => {
  it("is accepted under the witness's pair", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const envelope = witnessed(new MemoryTransparencyService(f.witness.ed), f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    assert.deepEqual(verifyWitness(envelope, f.witness.policy), { ok: true });
  });

  it("keeps every 0.23.0 member, and its classic half verifies as a 0.23.0 envelope and inclusion", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const ts = new MemoryTransparencyService(f.witness.ed);
    const envelope = witnessed(ts, f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    const classic = new MemoryTransparencyService(f.witness.ed).register(f.hybrid.receipt.coseHex!);
    assert.deepEqual(Object.keys(envelope).sort(), [...Object.keys(classic), "witnessPqCoseHex"].sort());
    assert.equal(verifyInclusionEnvelope(envelope, f.witness.ed.publicKeyPem), true);
    assert.equal(verifyInclusion(envelope, f.hybrid.receipt.coseHex!, f.witness.ed.publicKeyPem), true);
    assert.equal(ts.verifyInclusion(envelope, f.hybrid.receipt.coseHex!), true);
  });

  it("hashes the statement's classic octets: the statement hash of a hybrid receipt is its receiptHash", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const envelope = witnessed(new MemoryTransparencyService(f.witness.ed), f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    assert.equal(envelope.statementHash, receiptHash(f.hybrid.receipt));
  });

  it("binds its PQ half to the classic envelope octets, with the inclusion content type in both halves", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const envelope = witnessed(new MemoryTransparencyService(f.witness.ed), f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    const pqHeader = protectedHeader(envelope.witnessPqCoseHex);
    const pair = mapGet(pqHeader, "cedulon-pair") as unknown[];
    assert.deepEqual(Buffer.from(pair[2] as Uint8Array), sha384(hexToBytes(envelope.coseHex)));
    assert.equal(mapGet(pqHeader, COSE_HDR_CONTENT_TYPE), CTY_INCLUSION);
    assert.equal(mapGet(protectedHeader(envelope.coseHex), COSE_HDR_CONTENT_TYPE), CTY_INCLUSION);
  });

  it("appends one leaf per registration, and a failing PQ signer appends none", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const ts = new MemoryTransparencyService(f.witness.ed);
    witnessed(ts, f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    assert.equal(ts.size(), 1);
    const lying: PqSigner = { ...f.otherWitness.pqSigner, publicKeyPem: f.witness.pq.publicKeyPem };
    assert.throws(() => witnessed(ts, f.second.receipt.coseHex!, lying), /pq-signer-failed/);
    assert.equal(ts.size(), 1);
    const next = witnessed(ts, f.second.receipt.coseHex!, f.witness.pqSigner);
    assert.equal(next.index, 1);
    assert.equal(ts.size(), 2);
  });

  it("with witnessPqCoseHex removed is pq-signature-missing / legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const envelope = witnessed(new MemoryTransparencyService(f.witness.ed), f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    assert.deepEqual(verifyWitness(without(envelope, "witnessPqCoseHex"), f.witness.policy), refusal("pq-signature-missing", "legacy-object"));
  });

  it("with witnessPqCoseHex as the empty string is pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const envelope = witnessed(new MemoryTransparencyService(f.witness.ed), f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    assert.deepEqual(verifyWitness({ ...envelope, witnessPqCoseHex: "" }, f.witness.policy), refusal("pq-signature-missing", "pq-absent"));
  });

  it("refuses a 0.23.0 classic envelope under the witness's pair as legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const classic = new MemoryTransparencyService(f.witness.ed).register(f.hybrid.receipt.coseHex!);
    assert.deepEqual(verifyWitness(classic, f.witness.policy), refusal("pq-signature-missing", "legacy-object"));
  });

  it("by another witness's pair is issuer-key-mismatch under the witness's pair", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const other = witnessed(new MemoryTransparencyService(f.otherWitness.ed), f.hybrid.receipt.coseHex!, f.otherWitness.pqSigner);
    assert.deepEqual(verifyWitness(other, f.witness.policy), refusal("issuer-key-mismatch", "kid"));
  });

  it("by another witness's pair is accepted under that witness's own pair", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const other = witnessed(new MemoryTransparencyService(f.otherWitness.ed), f.hybrid.receipt.coseHex!, f.otherWitness.pqSigner);
    assert.deepEqual(verifyWitness(other, f.otherWitness.policy), { ok: true });
  });

  it("with the witness's Ed25519 half and another ML-DSA-87 half is issuer-key-mismatch", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const mixed = mixedEnvelope(f.witness, f.otherWitness, f.hybrid.receipt.coseHex!);
    assert.deepEqual(verifyWitness(mixed, f.witness.policy), refusal("issuer-key-mismatch", "kid"));
  });

  it("with halves from two different pinned pairs is issuer-key-mismatch", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const both = policyOf([f.witness, f.otherWitness], "two-witnesses");
    const mixed = mixedEnvelope(f.witness, f.otherWitness, f.hybrid.receipt.coseHex!);
    assert.deepEqual(verifyWitness(mixed, both), refusal("issuer-key-mismatch", "kid"));
  });

  it("refuses a policy carried on the receipt that names the signing witness's pair as pq-suite-mismatch / wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const other = witnessed(new MemoryTransparencyService(f.otherWitness.ed), f.hybrid.receipt.coseHex!, f.otherWitness.pqSigner);
    const carried = { ...other, witnessPolicy: f.otherWitness.policy, policy: f.otherWitness.policy };
    assert.deepEqual(verifyWitness(carried, f.witness.policy), refusal("pq-suite-mismatch", "wrapper-members"));
  });

  it("carrying another key as issuerPublicKeyPem is classic-signature-bad / classic-record", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const envelope = witnessed(new MemoryTransparencyService(f.witness.ed), f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    const swapped = { ...envelope, issuerPublicKeyPem: f.otherWitness.ed.publicKeyPem };
    assert.deepEqual(verifyWitness(swapped, f.witness.policy), refusal("classic-signature-bad", "classic-record"));
  });

  it("with a statement hash the log did not sign is classic-signature-bad / classic-record", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const envelope = witnessed(new MemoryTransparencyService(f.witness.ed), f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    const changed = { ...envelope, statementHash: receiptHash(f.second.receipt) };
    assert.deepEqual(verifyWitness(changed, f.witness.policy), refusal("classic-signature-bad", "classic-record"));
  });

  it("with the PQ half of another envelope is pq-suite-mismatch / payload", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const ts = new MemoryTransparencyService(f.witness.ed);
    const first = witnessed(ts, f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    const second = witnessed(ts, f.second.receipt.coseHex!, f.witness.pqSigner);
    assert.deepEqual(verifyWitness({ ...first, witnessPqCoseHex: second.witnessPqCoseHex }, f.witness.policy), refusal("pq-suite-mismatch", "payload"));
  });

  it("without coseHex is pq-suite-mismatch / classic-hex-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const envelope = witnessed(new MemoryTransparencyService(f.witness.ed), f.hybrid.receipt.coseHex!, f.witness.pqSigner);
    assert.deepEqual(verifyWitness(without(envelope, "coseHex"), f.witness.policy), refusal("pq-suite-mismatch", "classic-hex-absent"));
  });
});

type Subject = {
  name: string;
  pqMember: string;
  classicMember: string;
  valid(): Plain;
  policy(): HybridPolicy;
  verify(input: unknown, policy: HybridPolicy): Outcome;
};

const SUBJECTS: Subject[] = [
  {
    name: "verifyHybridCounterSignature",
    pqMember: "counterPqCoseHex",
    classicMember: "counterCoseHex",
    valid: () => ({ ...countersigned(fx().hybrid.receipt, fx().payee) }),
    policy: () => fx().payee.policy,
    verify: verifyCounter,
  },
  {
    name: "verifyHybridInclusionEnvelope",
    pqMember: "witnessPqCoseHex",
    classicMember: "coseHex",
    valid: () => ({ ...witnessed(new MemoryTransparencyService(fx().witness.ed), fx().hybrid.receipt.coseHex!, fx().witness.pqSigner) }),
    policy: () => fx().witness.policy,
    verify: verifyWitness,
  },
];

for (const subject of SUBJECTS) {
  describe(`${subject.name} edge-case inputs and refusals`, () => {
    for (const [label, value] of [["null", null], ["a string", "x"], ["an array", []], ["a number", 1]] as const) {
      it(`refuses ${label} as pq-suite-mismatch / wrapper-type`, () => {
        if (!requirePositiveRuntime()) return;
        assert.deepEqual(subject.verify(value, subject.policy()), refusal("pq-suite-mismatch", "wrapper-type"));
      });
    }

    for (const member of [subject.pqMember, subject.classicMember]) {
      it(`never calls a getter on ${member} and refuses it as wrapper-members`, () => {
        if (!requirePositiveRuntime()) return;
        const valid = subject.valid();
        let calls = 0;
        const input = without(valid, member);
        Object.defineProperty(input, member, { enumerable: true, get: () => ((calls += 1), valid[member]) });
        assert.deepEqual(subject.verify(input, subject.policy()), refusal("pq-suite-mismatch", "wrapper-members"));
        assert.equal(calls, 0);
      });
    }

    it(`refuses ${subject.pqMember} held only on the prototype as wrapper-members`, () => {
      if (!requirePositiveRuntime()) return;
      const valid = subject.valid();
      const input = Object.assign(Object.create({ [subject.pqMember]: valid[subject.pqMember] }), without(valid, subject.pqMember));
      assert.deepEqual(subject.verify(input, subject.policy()), refusal("pq-suite-mismatch", "wrapper-members"));
    });

    it(`does not take ${subject.pqMember} from a changed Object.prototype`, () => {
      if (!requirePositiveRuntime()) return;
      const valid = subject.valid();
      const classic = without(valid, subject.pqMember);
      let result: Outcome | undefined;
      withObjectPrototype(subject.pqMember, valid[subject.pqMember])(() => {
        result = subject.verify(classic, subject.policy());
      });
      assert.deepEqual(result, refusal("pq-suite-mismatch", "wrapper-members"));
    });

    it(`refuses ${subject.pqMember} as a non-enumerable own member as wrapper-members`, () => {
      if (!requirePositiveRuntime()) return;
      const valid = subject.valid();
      const input = without(valid, subject.pqMember);
      Object.defineProperty(input, subject.pqMember, { value: valid[subject.pqMember], enumerable: false });
      assert.deepEqual(subject.verify(input, subject.policy()), refusal("pq-suite-mismatch", "wrapper-members"));
    });

    it("refuses a symbol key as wrapper-members", () => {
      if (!requirePositiveRuntime()) return;
      const input = { ...subject.valid(), [Symbol("extra")]: 1 };
      assert.deepEqual(subject.verify(input, subject.policy()), refusal("pq-suite-mismatch", "wrapper-members"));
    });

    for (const trap of ["ownKeys", "getOwnPropertyDescriptor"] as const) {
      it(`refuses a Proxy whose ${trap} trap throws as wrapper-members`, () => {
        if (!requirePositiveRuntime()) return;
        const input = new Proxy(subject.valid(), {
          [trap]() {
            throw new Error("trap");
          },
        });
        assert.deepEqual(subject.verify(input, subject.policy()), refusal("pq-suite-mismatch", "wrapper-members"));
      });
    }

    it("refuses a revoked Proxy as wrapper-members", () => {
      if (!requirePositiveRuntime()) return;
      const { proxy, revoke } = Proxy.revocable(subject.valid(), {});
      revoke();
      assert.deepEqual(subject.verify(proxy, subject.policy()), refusal("pq-suite-mismatch", "wrapper-members"));
    });

    it("reads each member through its descriptor once and never through get", () => {
      if (!requirePositiveRuntime()) return;
      const descriptorReads = new Map<string | symbol, number>();
      let gets = 0;
      const input = new Proxy(subject.valid(), {
        get(target, key, receiver) {
          gets += 1;
          return Reflect.get(target, key, receiver);
        },
        getOwnPropertyDescriptor(target, key) {
          descriptorReads.set(key, (descriptorReads.get(key) ?? 0) + 1);
          return Reflect.getOwnPropertyDescriptor(target, key);
        },
      });
      assert.deepEqual(subject.verify(input, subject.policy()), { ok: true });
      assert.equal(gets, 0);
      assert.deepEqual([...descriptorReads.values()].filter((n) => n !== 1), []);
    });

    it(`refuses a ${subject.pqMember} that is not a string as pq-signature-bad / pq-hex-type`, () => {
      if (!requirePositiveRuntime()) return;
      const input = { ...subject.valid(), [subject.pqMember]: 7 };
      assert.deepEqual(subject.verify(input, subject.policy()), refusal("pq-signature-bad", "pq-hex-type"));
    });

    it(`bounds ${subject.pqMember} before it is scanned: over the per-envelope cap is pq-hex-too-long`, () => {
      if (!requirePositiveRuntime()) return;
      const input = { ...subject.valid(), [subject.pqMember]: "z".repeat(HEX_CAP + 1) };
      assert.deepEqual(subject.verify(input, subject.policy()), refusal("pq-signature-bad", "pq-hex-too-long"));
    });

    it(`bounds ${subject.classicMember} before it is scanned: over the per-envelope cap is classic-hex-too-long`, () => {
      if (!requirePositiveRuntime()) return;
      const input = { ...subject.valid(), [subject.classicMember]: "z".repeat(HEX_CAP + 1) };
      assert.deepEqual(subject.verify(input, subject.policy()), refusal("pq-suite-mismatch", "classic-hex-too-long"));
    });

    const badPolicies: Array<[string, () => unknown]> = [
      ["a plain object", () => ({ mode: "hybrid", issuerId: "x", receiptPairs: [], checkpointPairs: [] })],
      ["a JSON round trip of the pair's policy", () => JSON.parse(JSON.stringify(subject.policy()))],
      ["an object made from the HybridPolicy prototype", () => Object.create(HybridPolicy.prototype)],
    ];
    for (const [label, make] of badPolicies) {
      it(`refuses ${label} as the policy before reading any member of the input`, () => {
        if (!requirePositiveRuntime()) return;
        const { input, calls } = countingGetters(without(subject.valid(), subject.pqMember));
        assert.deepEqual(subject.verify(input, make() as HybridPolicy), refusal("hybrid-policy-invalid", "policy"));
        assert.equal(calls(), 0);
      });
    }
  });
}

describe("0.23.0 compatibility of the countersignature and the witness envelope", () => {
  it("a 0.23.0 receipt with counterCoseHex keeps its classic result", () => {
    const issuer = ed25519Pair();
    const payee = ed25519Pair();
    const signed = receiptsApi.signReceiptCose(receiptClaims(), issuer.privateKeyPem, issuer.publicKeyPem);
    const counter = counterSign(signed, payee.privateKeyPem, payee.publicKeyPem, issuer.publicKeyPem, DELIVERED);
    assert.deepEqual(Object.keys(counter).sort(), [...Object.keys(signed), "counterCoseHex", "payeePublicKeyPem"].sort());
    assert.equal(verifyCounterSignature(counter, payee.publicKeyPem), true);
    assert.equal(verifyCounterSignature(counter), true);
    assert.equal(verifyCounterSignature(counter, issuer.publicKeyPem), false);
    assert.equal(countersignDeliveredHashHex(counter), DELIVERED);
    assert.equal(receiptHash(counter), receiptHash(signed));
    assert.throws(() => counterSign(signed, payee.privateKeyPem, payee.publicKeyPem, payee.publicKeyPem), /countersign-unsigned-receipt/);
    assert.throws(() => counterSign(signed, payee.privateKeyPem, payee.publicKeyPem, undefined, "zz"), /malformed/);
  });

  it("a 0.23.0 witness envelope keeps its classic members and result, and each registration appends one leaf", () => {
    const witness = ed25519Pair();
    const issuer = ed25519Pair();
    const signed = receiptsApi.signReceiptCose(receiptClaims(), issuer.privateKeyPem, issuer.publicKeyPem);
    const ts = new MemoryTransparencyService(witness);
    const envelope: InclusionReceipt = ts.register(signed.coseHex!);
    assert.deepEqual(Object.keys(envelope), [
      "statementHash",
      "leafHash",
      "index",
      "treeHead",
      "treeSize",
      "alg",
      "issuerPublicKeyPem",
      "coseHex",
      "inclusionProof",
    ]);
    assert.equal(ts.size(), 1);
    assert.equal(verifyInclusionEnvelope(envelope, witness.publicKeyPem), true);
    assert.equal(verifyInclusion(envelope, signed.coseHex!, witness.publicKeyPem), true);
    assert.equal(ts.verifyInclusion(envelope, signed.coseHex!), true);
    assert.throws(() => ts.register("zz"), /statement-hex/);
    assert.equal(ts.size(), 1);
  });
});

/** A 0.23.0-style subclass that keeps its own list under the name `envelope`. */
class EnvelopeFieldLog extends MemoryTransparencyService {
  readonly envelope: string[] = [];
}

/** A 0.23.0-style subclass with its own `envelope` method of another signature. */
class EnvelopeMethodLog extends MemoryTransparencyService {
  envelope(statementHex: string): string {
    return `own:${statementHex}`;
  }
}

/** A 0.23.0-style subclass with its own `envelope` accessor. */
class EnvelopeAccessorLog extends MemoryTransparencyService {
  get envelope(): number {
    return 7;
  }
}

describe("0.23.0 compatibility of MemoryTransparencyService subclasses with their own envelope member", () => {
  it("register on a subclass with an envelope field gives the 0.23.0 envelope and appends one leaf", () => {
    const witness = ed25519Pair();
    const log = new EnvelopeFieldLog(witness);
    const plain = new MemoryTransparencyService(witness);
    assert.deepEqual(log.register("00"), plain.register("00"));
    assert.equal(log.size(), 1);
    assert.deepEqual(log.envelope, []);
  });

  it("register on a subclass with an envelope method gives the 0.23.0 envelope and leaves the method its own", () => {
    const witness = ed25519Pair();
    const log = new EnvelopeMethodLog(witness);
    const plain = new MemoryTransparencyService(witness);
    assert.deepEqual(log.register("00"), plain.register("00"));
    assert.equal(log.size(), 1);
    assert.equal(log.envelope("00"), "own:00");
  });

  it("register on a subclass with an envelope accessor gives the 0.23.0 envelope and leaves the accessor its own", () => {
    const witness = ed25519Pair();
    const log = new EnvelopeAccessorLog(witness);
    const plain = new MemoryTransparencyService(witness);
    assert.deepEqual(log.register("00"), plain.register("00"));
    assert.equal(log.size(), 1);
    assert.equal(log.envelope, 7);
  });

  it("registerHybrid on a subclass with an envelope field gives an envelope the witness's pair accepts", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const log = new EnvelopeFieldLog(f.witness.ed);
    const receipt = log.registerHybrid("00", f.witness.pqSigner);
    assert.deepEqual(verifyWitness(receipt, f.witness.policy), { ok: true });
    assert.equal(log.size(), 1);
    assert.deepEqual(log.envelope, []);
  });
});

describe("the classic half of each hybrid form is the 0.23.0 classic form, byte for byte", () => {
  for (const delivered of [undefined, DELIVERED]) {
    it(`counterSignHybrid's counterCoseHex is counterSign's under the same key${delivered === undefined ? "" : ", with a delivered hash"}`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const hybrid = countersigned(f.hybrid.receipt, f.payee, delivered);
      const classic = counterSign(f.hybrid.receipt, f.payee.ed.privateKeyPem, f.payee.ed.publicKeyPem, f.issuer.ed.publicKeyPem, delivered);
      assert.deepEqual(without(hybrid, "counterPqCoseHex"), classic);
    });
  }

  it("registerHybrid's classic members are register's on a log with the same key and leaves", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const hybridLog = new MemoryTransparencyService(f.witness.ed);
    const classicLog = new MemoryTransparencyService(f.witness.ed);
    assert.deepEqual(hybridLog.register("01"), classicLog.register("01"));
    const hybrid = hybridLog.registerHybrid("02", f.witness.pqSigner);
    assert.deepEqual(without(hybrid, "witnessPqCoseHex"), classicLog.register("02"));
  });
});

/**
 * Each member a presented sibling form could carry trust in: a label, the member, and a thunk for the value it carries.
 * The values are built only when a test body calls the thunk, after requirePositiveRuntime(), so defining these tests
 * generates no ML-DSA key on a runtime without the algorithm.
 */
function carriedTrust(subject: CarrySubject): Array<[string, string, () => unknown]> {
  const own = (): unknown => subject.policy();
  const pin = (): { ed25519Spki: string; mlDsa87Spki: string } => ({
    ed25519Spki: subject.party().ed.publicKeyPem,
    mlDsa87Spki: subject.party().pq.publicKeyPem,
  });
  const config = (): unknown => {
    const carried = pin();
    return { mode: "hybrid", issuerId: "carried", receiptPairs: [carried], checkpointPairs: [carried] };
  };
  return [
    ["policy holding the caller's HybridPolicy", "policy", own],
    ["policy holding a plain policy config", "policy", config],
    [`${subject.policyParam} holding the caller's HybridPolicy`, subject.policyParam, own],
    [`${subject.policyParam} holding a plain policy config`, subject.policyParam, config],
    ["receiptPairs holding the caller's pin", "receiptPairs", () => [pin()]],
    ["checkpointPairs holding the caller's pin", "checkpointPairs", () => [pin()]],
    ["ed25519Spki holding the caller's Ed25519 key", "ed25519Spki", () => pin().ed25519Spki],
    ["mlDsa87Spki holding the caller's ML-DSA-87 key", "mlDsa87Spki", () => pin().mlDsa87Spki],
    ["the caller's HybridPolicy under another name", "trust", own],
  ];
}

type CarrySubject = Subject & { policyParam: string; party(): Party };

const CARRY_SUBJECTS: CarrySubject[] = [
  { ...SUBJECTS[0], policyParam: "payeePolicy", party: () => fx().payee },
  { ...SUBJECTS[1], policyParam: "witnessPolicy", party: () => fx().witness },
];

for (const subject of CARRY_SUBJECTS) {
  describe(`${subject.name} refusals of trust carried in the presented input`, () => {
    it("accepts the record under the caller's pair when it carries no trust member", () => {
      if (!requirePositiveRuntime()) return;
      assert.deepEqual(subject.verify(subject.valid(), subject.policy()), { ok: true });
    });

    for (const [label, name, value] of carriedTrust(subject)) {
      it(`refuses ${label}, carried as an own member, as pq-suite-mismatch / wrapper-members`, () => {
        if (!requirePositiveRuntime()) return;
        const input = { ...subject.valid(), [name]: value() };
        assert.deepEqual(subject.verify(input, subject.policy()), refusal("pq-suite-mismatch", "wrapper-members"));
      });
    }

    it("does not take a policy from a changed Object.prototype: a name only there is not presented", () => {
      if (!requirePositiveRuntime()) return;
      const input = subject.valid();
      let result: Outcome | undefined;
      withObjectPrototype("policy", subject.policy())(() => {
        result = subject.verify(input, subject.policy());
      });
      assert.deepEqual(result, { ok: true });
    });
  });
}
