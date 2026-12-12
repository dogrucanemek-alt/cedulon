import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  CBOR_MAX_STRING,
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_87,
  CTY_CHECKPOINT,
  CTY_RECEIPT,
  cborMap,
  HybridPolicy,
  createHybridPolicy,
  isBlindedHybridClassic,
  verifyHybridEnvelope,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  isCborMap,
  mapGet,
  encodeCoseSign1,
  hexToBytes,
  kidFromPublicKeyPem,
  pemPqSigner,
  pemSigner,
  pqRuntimeAccounting,
  sigStructure,
  verifyPqHalf,
  type HybridVerifyResult,
  type PqSigner,
} from "@cedulon/cose";
import {
  buildCheckpointClaims,
  checkpointHash,
  signHybridCheckpoint,
  verifyCheckpoint,
  verifyHybridCheckpoint,
  type CheckpointClaims,
  type HybridCheckpoint,
} from "@cedulon/checkpoint";
import {
  counterSign,
  publicAnchorEncoding,
  receiptHash,
  scittAnchorStub,
  signHybridReceipt,
  signReceiptCose,
  signReceiptUnchecked,
  verifyCounterSignature,
  verifyHybridReceipt,
  verifyReceipt,
  type HybridReceipt,
  type SignedReceipt,
} from "@cedulon/receipts";
import {
  PQ_RUNTIME,
  PQ_V1,
  ed25519Pair,
  goPins,
  mlDsa87Pair,
  readJson,
  receiptClaims,
  type PinFile,
  replaceSignature,
  requirePositiveRuntime,
  sha384,
  signedPq,
} from "./pq-fixtures.ts";

const ML_DSA_LEN = 4627;

function pin(ed: string, pq: string) {
  return { ed25519Spki: ed, mlDsa87Spki: pq };
}

function bothRoles(pairs: Array<{ ed: string; pq: string }>, issuerId = "issuer"): HybridPolicy {
  const pins = pairs.map((p) => pin(p.ed, p.pq));
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId,
    receiptPairs: pins,
    checkpointPairs: pins,
  });
  if (!created.ok) {
    assert.fail(`${created.code} ${created.detail}`);
  }
  return created.policy;
}

function oneRole(receipt: Array<{ ed: string; pq: string }>, checkpoint: Array<{ ed: string; pq: string }>): HybridPolicy {
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "roles",
    receiptPairs: receipt.map((p) => pin(p.ed, p.pq)),
    checkpointPairs: checkpoint.map((p) => pin(p.ed, p.pq)),
  });
  if (!created.ok) {
    assert.fail(`${created.code} ${created.detail}`);
  }
  return created.policy;
}

function refused(result: { ok: boolean; code?: string; detail?: string }, code: string, detail: string): void {
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, code);
    assert.equal(result.detail, detail);
  }
}

function goPolicy(): HybridPolicy {
  const pins = goPins();
  return bothRoles([{ ed: pins.ed25519SpkiPem, pq: pins.mlDsa87SpkiPem }], "go-v1");
}

describe("Go hybrid vector", () => {
  it("verifies the classic half on every runtime and the hybrid on ML-DSA", () => {
    const hybrid = readJson("go-hybrid-receipt.json");
    const receipt = (hybrid as { receipt: SignedReceipt }).receipt;
    assert.equal(verifyReceipt(receipt), true);
    const pins = goPins();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "go-v1",
      receiptPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
      checkpointPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
    });
    if (!created.ok) {
      if (process.env.CEDULON_REQUIRE_PQ === "1") {
        assert.fail(`Go vector did not verify on Node ${process.versions.node}: ${created.code}`);
      }
      assert.equal(PQ_RUNTIME, false);
      assert.equal(created.code, "pq-unsupported-runtime");
      assert.equal(created.detail, "runtime");
      return;
    }
    assert.equal(PQ_RUNTIME, true);
    assert.deepEqual(verifyHybridReceipt(hybrid, created.policy), { ok: true });
    const vector = readJson("go-vector.json") as { evidence: unknown; sigStructureHex: string };
    assert.equal(vector.sigStructureHex, "00");
    assert.deepEqual(verifyHybridReceipt(vector.evidence, created.policy), { ok: true });
    const swapped = structuredClone(hybrid) as { receipt: { publicKeyPem: string } };
    swapped.receipt.publicKeyPem = ed25519Pair().publicKeyPem;
    assert.deepEqual(verifyHybridReceipt(swapped, created.policy), { ok: true });
    assert.notEqual(swapped.receipt.publicKeyPem, receipt.publicKeyPem);
  });

  it("matches each committed negative", () => {
    const pins = goPins();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "go-neg",
      receiptPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
      checkpointPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
    });
    const names = [
      "neg-wrong-context",
      "neg-alg-48",
      "neg-alg-49",
      "neg-content-type",
      "neg-digest",
      "neg-noncanonical-head",
      "neg-noncanonical-length",
      "neg-truncated-array",
      "neg-truncated-map",
      "neg-truncated-string",
      "neg-crit-unknown",
      "neg-crit-empty",
      "neg-wrapper-version",
      "neg-wrapper-members",
      "neg-claims-amount",
      "neg-receipt-encoding",
      "neg-checkpoint-claims",
      "neg-pq-hex-too-long",
    ];
    if (!created.ok) {
      if (requirePositiveRuntime()) {
        assert.fail(created.code);
      }
      assert.equal(created.code, "pq-unsupported-runtime");
      return;
    }
    for (const name of names) {
      const file = readJson(`${name}.json`) as { expected: { code: string; detail: string }; evidence: unknown };
      if (name === "neg-pq-hex-too-long") {
        const hex = (file.evidence as { pqCoseHex: string }).pqCoseHex;
        assert.equal(hex.length, 131_074);
        // A string of `a` is also past the CBOR byte cap. A non-hex string of
        // this length can only be refused by the character cap.
        assert.equal(/^[0-9a-f]+$/.test(hex), false);
      }
      const result: HybridVerifyResult =
        name === "neg-checkpoint-claims"
          ? verifyHybridCheckpoint(file.evidence, created.policy)
          : verifyHybridReceipt(file.evidence, created.policy);
      assert.deepEqual(result, { ok: false, code: file.expected.code, detail: file.expected.detail }, name);
    }
    const crit = readJson("crit-content-type.json") as {
      pqCoseHex: string;
      receipt: { coseHex: string };
    };
    assert.deepEqual(verifyHybridReceipt(crit, created.policy), { ok: true });
    for (const hex of [crit.pqCoseHex, crit.receipt.coseHex]) {
      const header = decodeCbor(decodeCoseSign1(hexToBytes(hex)).protectedHeader);
      assert.equal(isCborMap(header), true);
      if (isCborMap(header)) {
        assert.deepEqual(mapGet(header, 2), [3]);
      }
    }
  });

  it("accepts hybrid version 1.0", () => {
    const pins = goPins();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "one-point-zero",
      receiptPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
      checkpointPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
    });
    if (!created.ok) {
      if (requirePositiveRuntime()) {
        assert.fail(created.code);
      }
      assert.equal(created.code, "pq-unsupported-runtime");
      return;
    }
    const raw = readFileSync(join(PQ_V1, "hybrid-one-point-zero.json"), "utf8");
    assert.match(raw, /^\{\n  "hybrid": 1\.0,/);
    assert.deepEqual(verifyHybridReceipt(JSON.parse(raw), created.policy), { ok: true });
    const provenance = readFileSync(join(PQ_V1, "PROVENANCE.md"), "utf8");
    assert.match(provenance, /`hybrid-one-point-zero\.json` is `go-hybrid-receipt\.json`/);
    const one = JSON.parse(raw) as { pqCoseHex: string; receipt: { coseHex: string } };
    const goFile = readJson("go-hybrid-receipt.json") as { pqCoseHex: string; receipt: { coseHex: string } };
    const crit = readJson("crit-content-type.json") as { pqCoseHex: string; receipt: { coseHex: string } };
    assert.equal(one.receipt.coseHex, goFile.receipt.coseHex);
    assert.equal(one.pqCoseHex, goFile.pqCoseHex);
    assert.notEqual(one.pqCoseHex, crit.pqCoseHex);
  });

  it("accepts the vector whose outer signature copy differs from the COSE signature", () => {
    if (!requirePositiveRuntime()) return;
    const ignored = readJson("signature-copy-ignored.json") as {
      pqCoseHex: string;
      receipt: { coseHex: string; signature: string };
    };
    const goFile = readJson("go-hybrid-receipt.json") as {
      pqCoseHex: string;
      receipt: { coseHex: string; signature: string };
    };
    assert.equal(ignored.receipt.coseHex, goFile.receipt.coseHex);
    assert.equal(ignored.pqCoseHex, goFile.pqCoseHex);
    assert.notEqual(ignored.receipt.signature, goFile.receipt.signature);
    assert.deepEqual(verifyHybridReceipt(ignored, goPolicy()), { ok: true });
  });

  it("names a fractional timestamp before CBOR encoding", () => {
    const keys = ed25519Pair();
    assert.throws(
      () => signReceiptCose({ ...receiptClaims(), timestampMs: 1.5 }, keys.privateKeyPem, keys.publicKeyPem),
      /malformed-timestampMs/,
    );
  });

  it("refuses the outer wrapper when a nested evidence member is present", () => {
    const pins = goPins();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "outer-evidence",
      receiptPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
      checkpointPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
    });
    if (!created.ok) {
      if (requirePositiveRuntime()) {
        assert.fail(created.code);
      }
      assert.equal(created.code, "pq-unsupported-runtime");
      return;
    }
    const outer = readJson("neg-outer-evidence.json") as { evidence: unknown };
    assert.deepEqual(verifyHybridReceipt(outer, created.policy), {
      ok: false,
      code: "pq-suite-mismatch",
      detail: "wrapper-members",
    });
    assert.deepEqual(verifyHybridReceipt(outer.evidence, created.policy), { ok: true });
  });

  it("refuses a pin PEM past the text bound before parsing", () => {
    const pins = readJson("neg-spki-bound-pins.json") as PinFile;
    assert.equal(pins.ed25519SpkiPem.length > 4096, true);
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "spki-bound",
      receiptPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
      checkpointPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
    });
    assert.equal(created.ok, false);
    if (!created.ok) {
      assert.equal(created.code, "hybrid-pin-invalid");
      assert.equal(created.detail, "spki-bound");
    }
  });
});

describe("hybrid receipts and checkpoints", () => {
  it("verifies, hedges the PQ half, and leaves classic identity unchanged", () => {
    if (!requirePositiveRuntime()) {
      const pins = goPins();
      const created = createHybridPolicy({
        mode: "hybrid",
        issuerId: "runtime",
        receiptPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
        checkpointPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
      });
      assert.equal(created.ok, false);
      if (!created.ok) {
        assert.equal(created.code, "pq-unsupported-runtime");
      }
      return;
    }
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classic = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSignerOf(pq);
    const claims = receiptClaims();
    const first = signHybridReceipt(claims, classic, pqSigner);
    const second = signHybridReceipt(claims, classic, pqSigner);
    const policy = bothRoles([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    assert.deepEqual(verifyHybridReceipt(first, policy), { ok: true });
    assert.deepEqual(verifyHybridReceipt(second, policy), { ok: true });
    assert.equal(first.receipt.coseHex, second.receipt.coseHex);
    assert.equal(first.receipt.signature, second.receipt.signature);
    assert.equal(receiptHash(first.receipt), receiptHash(second.receipt));
    assert.notEqual(first.pqCoseHex, second.pqCoseHex);
    const a = decodeCoseSign1(hexToBytes(first.pqCoseHex));
    const b = decodeCoseSign1(hexToBytes(second.pqCoseHex));
    assert.equal(Buffer.from(a.protectedHeader).equals(b.protectedHeader), true);
    assert.equal(Buffer.from(a.payload).equals(b.payload), true);
    assert.equal(Buffer.from(a.signature).equals(b.signature), false);
    assert.equal(JSON.stringify(publicAnchorEncoding(first.receipt, "public-hash")).includes("pqCoseHex"), false);
    assert.equal(JSON.stringify(publicAnchorEncoding(first.receipt, "public-hash")).includes("ml-dsa"), false);
    assert.deepEqual(scittAnchorStub(first.receipt), scittAnchorStub(second.receipt));
    const payee = ed25519Pair();
    const countersigned = counterSign(first.receipt, payee.privateKeyPem, payee.publicKeyPem, ed.publicKeyPem);
    assert.equal(verifyCounterSignature(countersigned, payee.publicKeyPem), true);
    const swapped: HybridReceipt = { ...first, pqCoseHex: second.pqCoseHex };
    assert.deepEqual(verifyHybridReceipt(swapped, policy), { ok: true });
    assert.equal(verifyCounterSignature(countersigned, payee.publicKeyPem), true);
    assert.equal(verifyReceipt(first.receipt), true);

    const cpClaims = checkpointClaims();
    const cp1 = signHybridCheckpoint(cpClaims, classic, pqSigner);
    const cp2 = signHybridCheckpoint(cpClaims, classic, pqSigner);
    assert.deepEqual(verifyHybridCheckpoint(cp1, policy), { ok: true });
    assert.equal(checkpointHash(cp1.checkpoint), checkpointHash(cp2.checkpoint));
    assert.notEqual(cp1.pqCoseHex, cp2.pqCoseHex);
    assert.equal(verifyCheckpoint(cp1.checkpoint, ed.publicKeyPem), true);
    const cpSwapped: HybridCheckpoint = { ...cp1, pqCoseHex: cp2.pqCoseHex };
    assert.deepEqual(verifyHybridCheckpoint(cpSwapped, policy), { ok: true });
    // `encoding` is not read on a checkpoint (core-06, Changes since -05).
    const noEncoding = { ...cp1, checkpoint: { ...cp1.checkpoint } };
    delete (noEncoding.checkpoint as { encoding?: unknown }).encoding;
    assert.deepEqual(verifyHybridCheckpoint(noEncoding, policy), { ok: true });
  });

  it("refuses a hybrid checkpoint whose retention claim changed and whose classic bytes did not", () => {
    if (!requirePositiveRuntime()) {
      assertRuntimeRefusal();
      return;
    }
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classic = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const policy = bothRoles([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const signed = signHybridCheckpoint(
      { ...checkpointClaims(), retentionUntilMs: 1_700_000_120_000 },
      classic,
      pemPqSignerOf(pq),
    );
    assert.equal(verifyCheckpoint(signed.checkpoint, ed.publicKeyPem), true);
    assert.deepEqual(verifyHybridCheckpoint(signed, policy), { ok: true });
    const tampered: HybridCheckpoint = {
      ...signed,
      checkpoint: {
        ...signed.checkpoint,
        claims: { ...signed.checkpoint.claims, retentionUntilMs: 1_700_000_180_000 },
      },
    };
    assert.equal(tampered.checkpoint.coseHex, signed.checkpoint.coseHex);
    assert.equal(tampered.pqCoseHex, signed.pqCoseHex);
    assert.equal(verifyCheckpoint(tampered.checkpoint, ed.publicKeyPem), false);
    const refused = verifyHybridCheckpoint(tampered, policy);
    assert.equal(refused.ok, false);
    if (!refused.ok) {
      assert.equal(refused.code, "pq-suite-mismatch");
      assert.equal(refused.detail, "claims");
    }
  });

  it("keeps one policy's PQ verdict away from another policy sharing the cache", () => {
    if (!requirePositiveRuntime()) return;
    const evidence = readJson("go-hybrid-receipt.json");
    const nodePins = readJson("node-pins.json") as { ed25519SpkiPem: string; mlDsa87SpkiPem: string };
    const goSide = goPolicy();
    const nodeSide = bothRoles([{ ed: nodePins.ed25519SpkiPem, pq: nodePins.mlDsa87SpkiPem }], "node-v1");
    const cache = new Map<string, HybridVerifyResult>();
    assert.equal(verifyPqHalf(evidence, goSide, "receipt", CTY_RECEIPT, cache).ok, true);
    assert.equal(verifyPqHalf(evidence, nodeSide, "receipt", CTY_RECEIPT).ok, false);
    assert.equal(verifyPqHalf(evidence, nodeSide, "receipt", CTY_RECEIPT, cache).ok, false);
  });

  it("selects one configured pair and ignores a carried key", () => {
    if (!requirePositiveRuntime()) {
      assertRuntimeRefusal();
      return;
    }
    const aEd = ed25519Pair();
    const bEd = ed25519Pair();
    const aPq = mlDsa87Pair();
    const bPq = mlDsa87Pair();
    const cPq = mlDsa87Pair();
    const claims = receiptClaims();
    const receiptA = signHybridReceipt(claims, pemSigner(aEd.privateKeyPem, aEd.publicKeyPem), pemPqSignerOf(aPq));
    const crossed = cross(receiptA, bPq, aEd.publicKeyPem);
    const separate = bothRoles([
      { ed: aEd.publicKeyPem, pq: aPq.publicKeyPem },
      { ed: bEd.publicKeyPem, pq: bPq.publicKeyPem },
    ]);
    const before = pqRuntimeAccounting().pqEvidenceVerifyCalls;
    refused(verifyHybridReceipt(crossed, separate), "issuer-key-mismatch", "kid");
    assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls, before);
    const rotation = bothRoles([
      { ed: aEd.publicKeyPem, pq: aPq.publicKeyPem },
      { ed: aEd.publicKeyPem, pq: bPq.publicKeyPem },
    ]);
    const rotated = cross(receiptA, bPq, aEd.publicKeyPem);
    assert.deepEqual(verifyHybridReceipt(receiptA, rotation), { ok: true });
    assert.deepEqual(verifyHybridReceipt(rotated, rotation), { ok: true });
    const roles = oneRole(
      [{ ed: bEd.publicKeyPem, pq: bPq.publicKeyPem }],
      [{ ed: aEd.publicKeyPem, pq: aPq.publicKeyPem }],
    );
    refused(verifyHybridReceipt(receiptA, roles), "issuer-key-mismatch", "kid");
    const cp = signHybridCheckpoint(
      checkpointClaims(),
      pemSigner(aEd.privateKeyPem, aEd.publicKeyPem),
      pemPqSignerOf(aPq),
    );
    assert.deepEqual(verifyHybridCheckpoint(cp, roles), { ok: true });
    const carried = structuredClone(receiptA);
    carried.receipt.publicKeyPem = cPq.publicKeyPem;
    assert.deepEqual(verifyHybridReceipt(carried, rotation), { ok: true });
    refused(
      verifyHybridReceipt({ ...receiptA, mlDsa87Spki: aPq.publicKeyPem }, rotation),
      "pq-suite-mismatch",
      "wrapper-members",
    );
  });
});

describe("hybrid signing bounds", () => {
  it("checks CBOR size before either signer", () => {
    if (!requirePositiveRuntime()) {
      assertRuntimeRefusal();
      return;
    }
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const realClassic = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const realPq = pemPqSignerOf(pq);
    let classicCalls = 0;
    let pqCalls = 0;
    const classic = {
      publicKeyPem: realClassic.publicKeyPem,
      sign(payload: Uint8Array) {
        classicCalls += 1;
        return realClassic.sign(payload);
      },
    };
    const pqSigner: PqSigner = {
      alg: -50,
      publicKeyPem: realPq.publicKeyPem,
      sign(bytes) {
        pqCalls += 1;
        return realPq.sign(bytes);
      },
    };
    const oversized = "p".repeat(CBOR_MAX_STRING + 1);
    assert.equal(messageOf(() => signHybridReceipt(receiptClaims({ payer: oversized }), classic, pqSigner)), "cbor-too-large");
    assert.equal(classicCalls, 0);
    assert.equal(pqCalls, 0);
    const checkpoint = checkpointClaims();
    checkpoint.totals = { USD: "1".repeat(CBOR_MAX_STRING + 1) };
    assert.equal(messageOf(() => signHybridCheckpoint(checkpoint, classic, pqSigner)), "cbor-too-large");
    assert.equal(classicCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("signs the bytes that passed the bound when a later read grows", () => {
    const ed = ed25519Pair();
    const realClassic = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    let classicCalls = 0;
    let signedUnchecked = false;
    const classic = {
      publicKeyPem: realClassic.publicKeyPem,
      sign(payload: Uint8Array) {
        classicCalls += 1;
        try {
          decodeCbor(payload);
        } catch (err) {
          if (err instanceof Error && err.message === "cbor-too-large") {
            signedUnchecked = true;
          }
        }
        return realClassic.sign(payload);
      },
    };
    const pqSigner: PqSigner = {
      alg: -50,
      publicKeyPem: goPins().mlDsa87SpkiPem,
      sign() {
        return new Uint8Array(ML_DSA_LEN);
      },
    };
    const claims = receiptClaims();
    let reads = 0;
    const longPayer = "p".repeat(CBOR_MAX_STRING + 1);
    Object.defineProperty(claims, "payer", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return reads === 1 ? "payer" : longPayer;
      },
    });
    assert.throws(() => signHybridReceipt(claims, classic, pqSigner));
    assert.equal(reads >= 2, true);
    assert.equal(classicCalls, 1);
    assert.equal(signedUnchecked, false);
    classicCalls = 0;
    const checkpoint = checkpointClaims();
    let totalsReads = 0;
    checkpoint.totals = {
      get USD() {
        totalsReads += 1;
        return totalsReads === 1 ? "1" : "1".repeat(CBOR_MAX_STRING + 1);
      },
    };
    assert.throws(() => signHybridCheckpoint(checkpoint, classic, pqSigner));
    assert.equal(totalsReads >= 1, true);
    assert.equal(classicCalls, 1);
    assert.equal(signedUnchecked, false);
  });
});

describe("hybrid refusal precedence", () => {
  it("refuses the wrapper before the bytes", () => {
    const policy = runtimePolicy();
    if (policy === null) return;
    const hybrid = sample(policy);
    refused(verifyHybridReceipt(hybrid.receipt, policy), "pq-signature-missing", "legacy-object");
    refused(verifyHybridReceipt(null, policy), "pq-suite-mismatch", "wrapper-type");
    refused(verifyHybridReceipt([], policy), "pq-suite-mismatch", "wrapper-type");
    refused(verifyHybridReceipt({ hybrid: 1, receipt: hybrid.receipt }, policy), "pq-signature-missing", "pq-absent");
    refused(verifyHybridReceipt({ hybrid: 1, receipt: hybrid.receipt, pqCoseHex: "" }, policy), "pq-signature-missing", "pq-absent");
    refused(verifyHybridReceipt({ hybrid: 1, receipt: hybrid.receipt, pqCoseHex: null }, policy), "pq-signature-bad", "pq-hex-type");
    refused(verifyHybridReceipt({ hybrid: 1, receipt: hybrid.receipt, pqCoseHex: 1 }, policy), "pq-signature-bad", "pq-hex-type");
    refused(verifyHybridReceipt({ hybrid: 1, receipt: hybrid.receipt, pqCoseHex: { hex: "aa" } }, policy), "pq-signature-bad", "pq-hex-type");
    refused(verifyHybridReceipt({ hybrid: 2, receipt: hybrid.receipt, pqCoseHex: "" }, policy), "pq-suite-mismatch", "wrapper-version");
    refused(verifyHybridReceipt({ hybrid: 1, checkpoint: hybrid.receipt, pqCoseHex: "" }, policy), "pq-suite-mismatch", "wrapper-role");
    refused(verifyHybridReceipt({ hybrid: 1, receipt: hybrid.receipt, pqCoseHex: "", extra: true }, policy), "pq-suite-mismatch", "wrapper-members");
    refused(verifyHybridReceipt({ hybrid: 1, receipt: "x", pqCoseHex: "aa" }, policy), "pq-suite-mismatch", "wrapper-role");
    const corrupt = { ...hybrid, receipt: { ...hybrid.receipt, coseHex: "zz" }, pqCoseHex: "" };
    refused(verifyHybridReceipt(corrupt, policy), "pq-signature-missing", "pq-absent");
    refused(
      verifyHybridReceipt({ ...hybrid, receipt: { ...hybrid.receipt, coseHex: "zz" }, pqCoseHex: "zz" }, policy),
      "pq-suite-mismatch",
      "hex-not-hex",
    );
  });

  it("caps each hex envelope before it scans", () => {
    const policy = runtimePolicy();
    if (policy === null) return;
    const hybrid = sample(policy);
    const over = "g".repeat(131074);
    assert.equal(over.length, 131074);
    assert.equal(/^[0-9a-f]+$/.test(over), false);
    refused(verifyHybridReceipt({ ...hybrid, pqCoseHex: over }, policy), "pq-signature-bad", "pq-hex-too-long");
    let classicReads = 0;
    const nested = new Proxy(hybrid.receipt, {
      get(target, prop, receiver) {
        if (prop === "coseHex") classicReads += 1;
        return Reflect.get(target, prop, receiver);
      },
    });
    refused(
      verifyHybridReceipt({ ...hybrid, receipt: nested, pqCoseHex: over }, policy),
      "pq-signature-bad",
      "pq-hex-too-long",
    );
    assert.equal(classicReads, 0);
    refused(
      verifyHybridReceipt({ ...hybrid, receipt: { ...hybrid.receipt, coseHex: over } }, policy),
      "pq-suite-mismatch",
      "classic-hex-too-long",
    );
    refused(verifyHybridReceipt({ ...hybrid, pqCoseHex: "abc" }, policy), "pq-signature-bad", "hex-odd");
    refused(verifyHybridReceipt({ ...hybrid, pqCoseHex: "AA" }, policy), "pq-signature-bad", "hex-not-lowercase");
    refused(verifyHybridReceipt({ ...hybrid, pqCoseHex: "zz" }, policy), "pq-signature-bad", "hex-not-hex");
    refused(verifyHybridReceipt({ ...hybrid, pqCoseHex: "aa  bb" }, policy), "pq-signature-bad", "hex-not-hex");
  });

  it("isolates profile mismatches that still carry a valid signature", () => {
    if (!requirePositiveRuntime()) {
      assertRuntimeRefusal();
      return;
    }
    const ed = ed25519Pair();
    const other = ed25519Pair();
    const pq = mlDsa87Pair();
    const signer = pemPqSignerOf(pq);
    const policy = bothRoles([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const hybrid = signHybridReceipt(receiptClaims(), pemSigner(ed.privateKeyPem, ed.publicKeyPem), signer);
    const classicBytes = hexToBytes(hybrid.receipt.coseHex!);
    const payload = decodeCoseSign1(classicBytes).payload;

    const flipped = Buffer.from(classicBytes);
    flipped[flipped.length - 2] ^= 0x01;
    refused(
      verifyHybridReceipt({ ...hybrid, receipt: { ...hybrid.receipt, coseHex: flipped.toString("hex") } }, policy),
      "pq-suite-mismatch",
      "pair-digest",
    );

    const otherReceipt = signHybridReceipt(hybrid.receipt.claims, pemSigner(other.privateKeyPem, other.publicKeyPem), signer);
    refused(
      verifyHybridReceipt({ ...otherReceipt, pqCoseHex: hybrid.pqCoseHex }, policy),
      "pq-suite-mismatch",
      "pair-digest",
    );

    const otherPayload = new Uint8Array(payload);
    otherPayload[0] ^= 0xff;
    const digest = sha384(classicBytes);
    const differentPayload = signedPq({ payload: otherPayload, pq: signer, classicBytes, digest });
    refused(
      verifyHybridReceipt({ ...hybrid, pqCoseHex: Buffer.from(differentPayload).toString("hex") }, policy),
      "pq-suite-mismatch",
      "payload",
    );

    const wrongOrder = signedPq({
      payload,
      pq: signer,
      classicBytes,
      pair: [1, [COSE_ALG_ML_DSA_87, COSE_ALG_ED25519], new Uint8Array(digest)],
    });
    refused(
      verifyHybridReceipt({ ...hybrid, pqCoseHex: Buffer.from(wrongOrder).toString("hex") }, policy),
      "pq-suite-mismatch",
      "pair-value",
    );

    const wrongType = signedPq({ payload, pq: signer, classicBytes, contentType: CTY_CHECKPOINT });
    refused(
      verifyHybridReceipt({ ...hybrid, pqCoseHex: Buffer.from(wrongType).toString("hex") }, policy),
      "pq-suite-mismatch",
      "content-type",
    );

    const crit = signedPq({ payload, pq: signer, classicBytes, crit: ["cedulon-pair"] });
    refused(
      verifyHybridReceipt({ ...hybrid, pqCoseHex: Buffer.from(crit).toString("hex") }, policy),
      "pq-signature-bad",
      "cose-protected-header",
    );
    const outsideCrit = signedPq({ payload, pq: signer, classicBytes, extra: [[99, 1]] });
    refused(
      verifyHybridReceipt({ ...hybrid, pqCoseHex: Buffer.from(outsideCrit).toString("hex") }, policy),
      "pq-suite-mismatch",
      "protected-label",
    );

    const dup = Buffer.from(
      "a26c636564756c6f6e2d70616972016c636564756c6f6e2d7061697201",
      "hex",
    );
    const duplicate = encodeCoseSign1({
      protectedHeader: dup,
      unprotected: {},
      payload,
      signature: new Uint8Array([0]),
    });
    refused(
      verifyHybridReceipt({ ...hybrid, pqCoseHex: Buffer.from(duplicate).toString("hex") }, policy),
      "pq-signature-bad",
      "cbor-duplicate-key",
    );

    const header = decodeCoseSign1(hexToBytes(hybrid.pqCoseHex)).protectedHeader;
    const unprotected = encodeCbor([
      header,
      cborMap([["cedulon-pair", 1]]),
      payload,
      signer.sign(sigStructure(header, payload)),
    ]);
    refused(
      verifyHybridReceipt({ ...hybrid, pqCoseHex: Buffer.from(unprotected).toString("hex") }, policy),
      "pq-signature-bad",
      "cose-sign1-unprotected",
    );

    const classicHeader = encodeCbor(cborMap([
      [1, COSE_ALG_ED25519],
      [3, CTY_RECEIPT],
      [4, kidFromPublicKeyPem(ed.publicKeyPem)],
      ["cedulon-pair", [1, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(48)]],
    ]));
    const classicSig = pemSigner(ed.privateKeyPem, ed.publicKeyPem).sign(sigStructure(classicHeader, payload));
    const labeled = encodeCoseSign1({
      protectedHeader: classicHeader,
      unprotected: {},
      payload,
      signature: classicSig,
    });
    const labeledPq = signedPq({ payload, pq: signer, classicBytes: labeled });
    refused(
      verifyHybridReceipt({
        ...hybrid,
        receipt: {
          ...hybrid.receipt,
          coseHex: Buffer.from(labeled).toString("hex"),
          signature: Buffer.from(classicSig).toString("base64"),
        },
        pqCoseHex: Buffer.from(labeledPq).toString("hex"),
      }, policy),
      "pq-suite-mismatch",
      "classic-pair-label",
    );
  });

  it("checks lengths before either verifier and classic before PQ", () => {
    if (!requirePositiveRuntime()) {
      assertRuntimeRefusal();
      return;
    }
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signer = pemPqSignerOf(pq);
    const policy = bothRoles([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const hybrid = signHybridReceipt(receiptClaims(), pemSigner(ed.privateKeyPem, ed.publicKeyPem), signer);
    const classicBytes = hexToBytes(hybrid.receipt.coseHex!);
    const payload = decodeCoseSign1(classicBytes).payload;

    const shortBoth = wrap(hybrid, replaceSignature(classicBytes, new Uint8Array(8)), signer, new Uint8Array(8));
    const before = pqRuntimeAccounting();
    refused(verifyHybridReceipt(shortBoth.evidence, policy), "pq-signature-bad", "pq-signature-length");
    assert.equal(pqRuntimeAccounting().classicEvidenceVerifyCalls, before.classicEvidenceVerifyCalls);
    assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls, before.pqEvidenceVerifyCalls);

    const shortPq = wrap(hybrid, classicBytes, signer, new Uint8Array(8));
    const mid = pqRuntimeAccounting();
    refused(verifyHybridReceipt(shortPq.evidence, policy), "pq-signature-bad", "pq-signature-length");
    assert.equal(pqRuntimeAccounting().classicEvidenceVerifyCalls, mid.classicEvidenceVerifyCalls);

    const shortClassic = wrap(hybrid, replaceSignature(classicBytes, new Uint8Array(8)), signer);
    refused(verifyHybridReceipt(shortClassic.evidence, policy), "classic-signature-bad", "classic-signature-length");
    assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls, mid.pqEvidenceVerifyCalls);

    const garbageClassic = replaceSignature(classicBytes, Buffer.alloc(64, 9));
    const garbage = wrap(hybrid, garbageClassic, signer, Buffer.alloc(ML_DSA_LEN, 3));
    const atClassic = pqRuntimeAccounting();
    refused(verifyHybridReceipt(garbage.evidence, policy), "classic-signature-bad", "classic-verify");
    assert.equal(pqRuntimeAccounting().classicEvidenceVerifyCalls, atClassic.classicEvidenceVerifyCalls + 1);
    assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls, atClassic.pqEvidenceVerifyCalls);

    const badCopy = {
      ...hybrid,
      receipt: { ...hybrid.receipt, signature: "AAAA" },
    };
    // The outer signature copy is an unsigned surface, not an acceptance
    // condition (core-06): a wrong copy verifies, both signatures checked once.
    const atCopy = pqRuntimeAccounting();
    assert.deepEqual(verifyHybridReceipt(badCopy, policy), { ok: true });
    assert.equal(pqRuntimeAccounting().classicEvidenceVerifyCalls, atCopy.classicEvidenceVerifyCalls + 1);
    assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls, atCopy.pqEvidenceVerifyCalls + 1);

    const flipped = Buffer.from(hexToBytes(hybrid.pqCoseHex));
    const msg = decodeCoseSign1(flipped);
    const badSig = new Uint8Array(msg.signature);
    badSig[0] ^= 0x01;
    const resigned = encodeCoseSign1({ ...msg, signature: badSig });
    const atPq = pqRuntimeAccounting();
    refused(
      verifyHybridReceipt({ ...hybrid, pqCoseHex: Buffer.from(resigned).toString("hex") }, policy),
      "pq-signature-bad",
      "pq-verify",
    );
    assert.equal(pqRuntimeAccounting().classicEvidenceVerifyCalls, atPq.classicEvidenceVerifyCalls + 1);
    assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls, atPq.pqEvidenceVerifyCalls + 1);

    const wrongKid = signedPq({
      payload,
      pq: signer,
      classicBytes,
      kid: new Uint8Array(8).fill(0x11),
      signature: new Uint8Array(4),
    });
    const atKid = pqRuntimeAccounting();
    refused(
      verifyHybridReceipt({ ...hybrid, pqCoseHex: Buffer.from(wrongKid).toString("hex") }, policy),
      "issuer-key-mismatch",
      "kid",
    );
    assert.equal(pqRuntimeAccounting().classicEvidenceVerifyCalls, atKid.classicEvidenceVerifyCalls);
    assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls, atKid.pqEvidenceVerifyCalls);

    const presented = structuredClone(hybrid);
    presented.receipt.claims.policyHash = "zz";
    refused(verifyHybridReceipt(presented, policy), "pq-suite-mismatch", "malformed-policy-hash");
    presented.receipt.claims.policyHash = hybrid.receipt.claims.policyHash;
    presented.receipt.claims.noManifest = false;
    refused(verifyHybridReceipt(presented, policy), "pq-suite-mismatch", "no-manifest");
    const encoded = structuredClone(hybrid);
    encoded.receipt.encoding = "json";
    refused(verifyHybridReceipt(encoded, policy), "pq-suite-mismatch", "receipt-encoding");

    const unchecked = signReceiptUnchecked(
      receiptClaims({ nonce: "short" }),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    );
    const uncheckedPq = signedPq({
      payload: decodeCoseSign1(hexToBytes(unchecked.coseHex!)).payload,
      pq: signer,
      classicBytes: hexToBytes(unchecked.coseHex!),
    });
    refused(
      verifyHybridReceipt({ hybrid: 1, receipt: unchecked, pqCoseHex: Buffer.from(uncheckedPq).toString("hex") }, policy),
      "pq-suite-mismatch",
      "nonce-too-short",
    );
  });

  it("does not accept a pair supplied by replacing policy.find", () => {
    if (!requirePositiveRuntime()) {
      assertRuntimeRefusal();
      return;
    }
    const attackerEd = ed25519Pair();
    const attackerPq = mlDsa87Pair();
    const forged = signHybridReceipt(
      receiptClaims(),
      pemSigner(attackerEd.privateKeyPem, attackerEd.publicKeyPem),
      pemPqSigner(attackerPq.privateKeyPem, attackerPq.publicKeyPem),
    );
    const policy = samplePolicy().policy;
    policy.find = () => ({
      edKey: createPublicKey(attackerEd.publicKeyPem),
      pqKey: createPublicKey(attackerPq.publicKeyPem),
    });
    assert.equal(verifyHybridReceipt(forged, policy).ok, false);
  });

  it("does not accept a positive verdict planted in the caller cache", () => {
    if (!requirePositiveRuntime()) {
      assertRuntimeRefusal();
      return;
    }
    const { policy, hybrid } = samplePolicy();
    const bytes = Buffer.from(hybrid.pqCoseHex, "hex");
    bytes[bytes.length - 1] ^= 0x01;
    const bad = { ...hybrid, pqCoseHex: bytes.toString("hex") };
    const cache = new Map<string, HybridVerifyResult>();
    cache.get = () => ({ ok: true });
    const result = verifyPqHalf(bad, policy, "receipt", CTY_RECEIPT, cache);
    assert.equal(result.ok, false);
  });

  it("decides the PQ length before it reads the classic bytes, and reads them once", () => {
    if (!requirePositiveRuntime()) {
      assertRuntimeRefusal();
      return;
    }
    const { policy, hybrid } = samplePolicy();
    const counted = (target: Record<string, unknown>) => {
      let reads = 0;
      const proxy = new Proxy(target, {
        getOwnPropertyDescriptor(t, key) {
          if (key === "coseHex") reads += 1;
          return Reflect.getOwnPropertyDescriptor(t, key);
        },
      });
      return { proxy, reads: () => reads };
    };
    const longPq = "00".repeat(65_537);
    const full = counted({ ...(hybrid as { receipt: Record<string, unknown> }).receipt });
    const tooLong = verifyHybridReceipt({ ...hybrid, receipt: full.proxy, pqCoseHex: longPq }, policy);
    assert.equal(tooLong.ok, false);
    if (!tooLong.ok) assert.equal(tooLong.detail, "pq-hex-too-long");
    assert.equal(full.reads(), 0);
    const half = counted({ ...(hybrid as { receipt: Record<string, unknown> }).receipt });
    assert.equal(verifyPqHalf({ ...hybrid, receipt: half.proxy, pqCoseHex: longPq }, policy, "receipt", CTY_RECEIPT).ok, false);
    assert.equal(half.reads(), 0);
    const { coseHex: _drop, ...without } = (hybrid as { receipt: Record<string, unknown> }).receipt;
    const missing = counted(without);
    assert.equal(verifyPqHalf({ ...hybrid, receipt: missing.proxy }, policy, "receipt", CTY_RECEIPT).ok, false);
    assert.equal(missing.reads(), 1);
  });

  it("keeps its own verdict when an entry it wrote is changed in a reused cache", () => {
    if (!requirePositiveRuntime()) {
      assertRuntimeRefusal();
      return;
    }
    const { policy, hybrid } = samplePolicy();
    const bytes = Buffer.from(hybrid.pqCoseHex, "hex");
    bytes[bytes.length - 1] ^= 0x01;
    const bad = { ...hybrid, pqCoseHex: bytes.toString("hex") };
    const cache = new Map<string, HybridVerifyResult>();
    assert.equal(verifyPqHalf(bad, policy, "receipt", CTY_RECEIPT, cache).ok, false);
    assert.ok(cache.size > 0, "the module wrote its verdict into the cache");
    // Other code with the same cache turns every entry the module wrote into a pass.
    for (const key of cache.keys()) cache.set(key, { ok: true });
    assert.equal(verifyPqHalf(bad, policy, "receipt", CTY_RECEIPT, cache).ok, false);
    // An honest receipt still passes through the same, reused cache.
    assert.equal(verifyPqHalf(hybrid, policy, "receipt", CTY_RECEIPT, cache).ok, true);
    assert.equal(verifyPqHalf(hybrid, policy, "receipt", CTY_RECEIPT, cache).ok, true);
    // The caller's map stays the store: what it clears or deletes is computed again.
    cache.clear();
    assert.equal(verifyPqHalf(hybrid, policy, "receipt", CTY_RECEIPT, cache).ok, true);
    assert.equal(cache.size, 1);
    for (const key of [...cache.keys()]) cache.delete(key);
    assert.equal(verifyPqHalf(hybrid, policy, "receipt", CTY_RECEIPT, cache).ok, true);
    assert.equal(cache.size, 1);
    // Bytes swapped by the cache's own get between the key and the check: the
    // verdict covers the bytes it was keyed on, so a tampered receipt stays refused.
    const goodHex = (hybrid as { receipt: { coseHex: string } }).receipt.coseHex;
    const tamperedBytes = Buffer.from(goodHex, "hex");
    tamperedBytes[tamperedBytes.length - 1] ^= 0x01;
    const tamperedHex = tamperedBytes.toString("hex");
    const swapped = { ...(hybrid as { receipt: Record<string, unknown> }).receipt, coseHex: tamperedHex };
    class Swapping extends Map<string, HybridVerifyResult> {
      armed = true;
      override get(key: string): HybridVerifyResult | undefined {
        if (this.armed) {
          this.armed = false;
          swapped.coseHex = goodHex;
        }
        return super.get(key);
      }
    }
    const swapCache = new Swapping();
    assert.equal(verifyPqHalf({ ...hybrid, receipt: swapped }, policy, "receipt", CTY_RECEIPT, swapCache).ok, false);
    const tamperedAgain = { ...hybrid, receipt: { ...swapped, coseHex: tamperedHex } };
    assert.equal(verifyPqHalf(tamperedAgain, policy, "receipt", CTY_RECEIPT, swapCache).ok, false);
    // The other way round: good bytes checked, then swapped for tampered ones before the
    // hand-over. The inner object no longer holds the bytes the verdict covers.
    const handedOver = { ...(hybrid as { receipt: Record<string, unknown> }).receipt };
    const flipCache = new (class extends Map<string, HybridVerifyResult> {
      override set(key: string, value: HybridVerifyResult): this {
        handedOver.coseHex = tamperedHex;
        return super.set(key, value);
      }
    })();
    const flipped = verifyPqHalf({ ...hybrid, receipt: handedOver }, policy, "receipt", CTY_RECEIPT, flipCache);
    assert.equal(flipped.ok, false);
    if (!flipped.ok) assert.equal(flipped.detail, "classic-hex-changed");
    // A non-enumerable own coseHex is still own data, accepted as in 0.21.0, and inner is the caller's object.
    const hidden = { ...(hybrid as { receipt: Record<string, unknown> }).receipt };
    Object.defineProperty(hidden, "coseHex", { value: goodHex, enumerable: false, writable: true, configurable: true });
    const fromHidden = verifyPqHalf({ ...hybrid, receipt: hidden }, policy, "receipt", CTY_RECEIPT);
    assert.equal(fromHidden.ok, true);
    if (fromHidden.ok) assert.equal(fromHidden.inner, hidden);
    // A capped cache keeps its cap: the module writes through the cache's own set.
    class OneEntry extends Map<string, HybridVerifyResult> {
      sets = 0;
      override set(key: string, value: HybridVerifyResult): this {
        this.sets += 1;
        this.clear();
        return super.set(key, value);
      }
    }
    const capped = new OneEntry();
    assert.equal(verifyPqHalf(hybrid, policy, "receipt", CTY_RECEIPT, capped).ok, true);
    assert.equal(verifyPqHalf(bad, policy, "receipt", CTY_RECEIPT, capped).ok, false);
    assert.equal(capped.sets, 2);
    assert.equal(capped.size, 1);
    // A verdict the module made for one key, moved to another key, is not trusted there.
    const [[goodKey, goodVerdict]] = [...cache.entries()];
    const other = new Map<string, HybridVerifyResult>();
    assert.equal(verifyPqHalf(bad, policy, "receipt", CTY_RECEIPT, other).ok, false);
    for (const key of [...other.keys()]) if (key !== goodKey) other.set(key, goodVerdict);
    assert.equal(verifyPqHalf(bad, policy, "receipt", CTY_RECEIPT, other).ok, false);
  });
});

function messageOf(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    return err instanceof Error ? err.message : "throw";
  }
  return "";
}

function pemPqSignerOf(keys: { privateKeyPem: string; publicKeyPem: string }): PqSigner {
  return pemPqSigner(keys.privateKeyPem, keys.publicKeyPem);
}

function assertRuntimeRefusal(): void {
  const pins = goPins();
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "runtime",
    receiptPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
    checkpointPairs: [pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
  });
  assert.equal(created.ok, false);
  if (!created.ok) {
    assert.equal(created.code, "pq-unsupported-runtime");
    assert.equal(created.detail, "runtime");
  }
}

function checkpointClaims(): CheckpointClaims {
  return buildCheckpointClaims(1, [], 1_700_000_000_000, 1_700_000_060_000, null);
}

let cached: { policy: HybridPolicy; hybrid: HybridReceipt } | null = null;

function runtimePolicy(): HybridPolicy | null {
  if (!requirePositiveRuntime()) {
    assertRuntimeRefusal();
    return null;
  }
  return samplePolicy().policy;
}

function samplePolicy(): { policy: HybridPolicy; hybrid: HybridReceipt } {
  if (cached !== null) return cached;
  const ed = ed25519Pair();
  const pq = mlDsa87Pair();
  const hybrid = signHybridReceipt(
    receiptClaims(),
    pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
  );
  cached = { policy: bothRoles([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]), hybrid };
  return cached;
}

function sample(policy: HybridPolicy): HybridReceipt {
  void policy;
  return samplePolicy().hybrid;
}

function cross(receipt: HybridReceipt, pq: { privateKeyPem: string; publicKeyPem: string }, edPem: string): HybridReceipt {
  void edPem;
  const bytes = hexToBytes(receipt.receipt.coseHex!);
  const signed = signedPq({
    payload: decodeCoseSign1(bytes).payload,
    pq: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    classicBytes: bytes,
  });
  return { ...receipt, pqCoseHex: Buffer.from(signed).toString("hex") };
}

function wrap(
  hybrid: HybridReceipt,
  classic: Uint8Array,
  pq: PqSigner,
  signature?: Uint8Array,
): { evidence: HybridReceipt } {
  const payload = decodeCoseSign1(classic).payload;
  const signed = signedPq({ payload, pq, classicBytes: classic, signature });
  const msg = decodeCoseSign1(classic);
  return {
    evidence: {
      ...hybrid,
      receipt: {
        ...hybrid.receipt,
        coseHex: Buffer.from(classic).toString("hex"),
        signature: Buffer.from(msg.signature).toString("base64"),
      },
      pqCoseHex: Buffer.from(signed).toString("hex"),
    },
  };
}

describe("0.21.0 hybrid call shape", () => {
  it("accepts verifyPqHalf and verifyHybridEnvelope without a content type", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const policy = bothRoles([{ ed: ed.publicKeyPem, pq: pq.publicKeyPem }]);
    const evidence = signHybridReceipt(
      receiptClaims(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    assert.equal(verifyPqHalf(evidence, policy, "receipt").ok, true);
    assert.equal(verifyHybridEnvelope(evidence, policy, "receipt", () => null).ok, true);
    assert.equal(verifyPqHalf(evidence, policy, "receipt", CTY_RECEIPT).ok, true);
  });

  it("does not throw when a receipt getter throws", () => {
    const evidence = {
      get receipt() {
        throw new Error("boom");
      },
    };
    assert.equal(isBlindedHybridClassic(evidence), false);
  });

  it("refuses a HybridPolicy constructed beside createHybridPolicy", () => {
    const Policy = HybridPolicy as unknown as new (...args: unknown[]) => HybridPolicy;
    assert.throws(() => new Policy("forged", new Map(), new Map()), /hybrid-policy-invalid/);
  });
});
