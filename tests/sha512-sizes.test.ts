/**
 * Size limits of the SHA-512 fixture, split by payload and envelope.
 * The record signers of later parts are not used: the fixture builds
 * payloads and signs them with the internal version 2 signer.
 */
import { createHash, createPublicKey, verify } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CBOR_MAX_BYTES,
  CBOR_MAX_STRING,
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_87,
  createHybridPolicy as createHybridPolicyPkg,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  verifyHybridEnvelope,
  type HybridExtractClassic,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
} from "@cedulon/cose";
import { createHybridPolicy } from "../packages/cose/src/pq-policy.ts";
import { HYBRID_HEX_MAX, openCose, verifyHybridEnvelopeVersion2 } from "../packages/cose/src/pq-cose.ts";
import { verifyHybridExtractEnvelopeVersion2 } from "../packages/cose/src/pq-extract.ts";
import { canonical } from "@cedulon/core";
import { ed25519Pair, mlDsa87Pair, receiptClaims, requirePositiveRuntime, signedPq } from "./pq-fixtures.ts";
import { signHybridReceipt } from "@cedulon/receipts";
import {
  CTY_CHECKPOINT,
  CTY_DECISION_RECORD,
  CTY_EFFECT_EXTRACT,
  bodyWithRows,
  countedSigners,
  extractBodyOctets,
  largestCheckpointPayload,
  largestDecisionRecordPayload,
  largestHybridExtractBody,
  oneOverCheckpointPayload,
  oneOverDecisionRecordPayload,
  oneOverHybridExtractBody,
  oneRowExtractBody,
  representativeKt,
  representativeT,
  checkpointSha512ToCbor,
  decisionRecordSha512ToCbor,
  signCborVersion2,
  signExtractVersion2,
  wrapCheckpoint,
  wrapReceipt,
} from "./fixtures/sha512-sizes.ts";
import { anchoredExtractOctets } from "@cedulon/checkpoint";

function policySrc(ed: string, pq: string): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "sha512-sizes",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function policyPkg(ed: string, pq: string): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const created = createHybridPolicyPkg({
    mode: "hybrid",
    issuerId: "sha512-sizes-pkg",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function acceptClaims(): HybridVerifyResult | null {
  return null;
}

function refused(result: HybridVerifyResult, code: string, detail: string): void {
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, code);
    assert.equal(result.detail, detail);
  }
}

function throwsNamed(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    return err instanceof Error ? err.message : "throw";
  }
  assert.fail("expected a throw");
}

function sha512(bytes: Uint8Array): Buffer {
  return createHash("sha512").update(bytes).digest();
}

/** Classic and PQ halves over `payload`, built without the hybrid payload bound. */
function pairBelowApi(
  payload: Uint8Array,
  classic: ReturnType<typeof pemSigner>,
  pq: PqSigner,
  contentType: string,
): { classicBytes: Uint8Array; pqBytes: Uint8Array } {
  const classicBytes = signCoseSign1(payload, classic, contentType);
  const pqBytes = signedPq({
    payload,
    pq,
    classicBytes,
    contentType,
    pair: [2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(sha512(classicBytes))],
  });
  return { classicBytes, pqBytes };
}

describe("SHA-512 sizes, payload limit", () => {
  it("largest valid SHA-512 decision record payload is 16384 octets, signs and verifies", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    const largest = largestDecisionRecordPayload();
    assert.equal(largest.payload.length, CBOR_MAX_STRING);
    const signed = signCborVersion2(largest.payload, keys.classic, keys.pq, CTY_DECISION_RECORD);
    assert.ok(keys.classicCalls() > 0);
    assert.ok(keys.pqCalls() > 0);
    const evidence = wrapReceipt(signed.classicBytes, signed.pqBytes, ed.publicKeyPem, largest.claims);
    assert.deepEqual(
      verifyHybridEnvelopeVersion2(evidence, policySrc(ed.publicKeyPem, pq.publicKeyPem), "receipt", CTY_DECISION_RECORD, acceptClaims),
      { ok: true },
    );
    assert.equal(signed.pqBytes.length > 0, true);
  });

  it("one-over SHA-512 decision record payload throws cbor-too-large with 0 signer calls", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    const over = oneOverDecisionRecordPayload();
    assert.equal(over.payload.length, CBOR_MAX_STRING + 1);
    assert.equal(throwsNamed(() => signCborVersion2(over.payload, keys.classic, keys.pq, CTY_DECISION_RECORD)), "cbor-too-large");
    assert.equal(keys.classicCalls(), 0);
    assert.equal(keys.pqCalls(), 0);
  });

  it("decision record pair built below the API over 16385 octets is cbor-too-large", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classicSigner = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const over = oneOverDecisionRecordPayload();
    const { classicBytes, pqBytes } = pairBelowApi(over.payload, classicSigner, pqSigner, CTY_DECISION_RECORD);
    refused(
      verifyHybridEnvelopeVersion2(
        wrapReceipt(classicBytes, pqBytes, ed.publicKeyPem, over.claims),
        policySrc(ed.publicKeyPem, pq.publicKeyPem),
        "receipt",
        CTY_DECISION_RECORD,
        acceptClaims,
      ),
      "pq-suite-mismatch",
      "cbor-too-large",
    );
  });

  it("largest valid SHA-512 checkpoint payload is 16384 octets, signs and verifies", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    const largest = largestCheckpointPayload();
    assert.equal(largest.payload.length, CBOR_MAX_STRING);
    const signed = signCborVersion2(largest.payload, keys.classic, keys.pq, CTY_CHECKPOINT);
    const evidence = wrapCheckpoint(signed.classicBytes, signed.pqBytes, ed.publicKeyPem, largest.claims);
    assert.deepEqual(
      verifyHybridEnvelopeVersion2(evidence, policySrc(ed.publicKeyPem, pq.publicKeyPem), "checkpoint", CTY_CHECKPOINT, acceptClaims),
      { ok: true },
    );
  });

  it("one-over SHA-512 checkpoint payload throws cbor-too-large with 0 signer calls", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    const over = oneOverCheckpointPayload();
    assert.equal(over.payload.length, CBOR_MAX_STRING + 1);
    assert.equal(throwsNamed(() => signCborVersion2(over.payload, keys.classic, keys.pq, CTY_CHECKPOINT)), "cbor-too-large");
    assert.equal(keys.classicCalls(), 0);
    assert.equal(keys.pqCalls(), 0);
  });

  it("checkpoint pair built below the API over 16385 octets is cbor-too-large", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classicSigner = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const over = oneOverCheckpointPayload();
    const { classicBytes, pqBytes } = pairBelowApi(over.payload, classicSigner, pqSigner, CTY_CHECKPOINT);
    refused(
      verifyHybridEnvelopeVersion2(
        wrapCheckpoint(classicBytes, pqBytes, ed.publicKeyPem, over.claims),
        policySrc(ed.publicKeyPem, pq.publicKeyPem),
        "checkpoint",
        CTY_CHECKPOINT,
        acceptClaims,
      ),
      "pq-suite-mismatch",
      "cbor-too-large",
    );
  });

  it("largest valid hybrid SHA-512 extract body signs without a CBOR decode of the payload", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    const largest = largestHybridExtractBody();
    assert.ok(largest.payload.length <= CBOR_MAX_STRING);
    assert.ok(largest.rows > 0);
    const signed = signExtractVersion2(largest.body, keys.classic, keys.pq);
    assert.ok(keys.classicCalls() > 0);
    assert.ok(keys.pqCalls() > 0);
    assert.equal(signed.payload.length, largest.payload.length);
    const anchored = anchoredExtractOctets({
      body: largest.body,
      signature: signed.signature,
      publicKeyPem: signed.publicKeyPem,
    });
    if (anchored === null) throw new Error("anchored-octets");
    const readClassic = (): HybridExtractClassic => ({ ok: true, payload: signed.payload, anchoredOctets: anchored });
    assert.deepEqual(
      verifyHybridExtractEnvelopeVersion2(
        {
          body: largest.body,
          signature: signed.signature,
          publicKeyPem: signed.publicKeyPem,
          pqCoseHex: signed.pqCoseHex,
        },
        policySrc(ed.publicKeyPem, pq.publicKeyPem),
        CTY_EFFECT_EXTRACT,
        readClassic,
      ),
      { ok: true },
    );
  });

  it("one-over hybrid extract body throws cbor-too-large with 0 Ed25519 and 0 PQ signer calls", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    const over = oneOverHybridExtractBody();
    assert.equal(over.payload.length, CBOR_MAX_STRING + 1);
    assert.equal(throwsNamed(() => signExtractVersion2(over.body, keys.classic, keys.pq)), "cbor-too-large");
    assert.equal(keys.classicCalls(), 0);
    assert.equal(keys.pqCalls(), 0);
  });

  it("a PQ half built below the API over the 16385-octet extract body is refused by openCose as cbor-too-large", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classicSigner = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const over = oneOverHybridExtractBody();
    const signature = Buffer.from(classicSigner.sign(over.payload)).toString("base64");
    const anchored = anchoredExtractOctets({
      body: over.body,
      signature,
      publicKeyPem: ed.publicKeyPem,
    });
    if (anchored === null) throw new Error("anchored-octets");
    const pqBytes = signedPq({
      payload: over.payload,
      pq: pqSigner,
      classicBytes: anchored,
      contentType: CTY_EFFECT_EXTRACT,
      pair: [2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(sha512(anchored))],
    });
    const opened = openCose(pqBytes);
    assert.equal(opened.ok, false);
    if (!opened.ok) assert.equal(opened.detail, "cbor-too-large");
  });
});

describe("SHA-512 sizes, envelope limit", () => {
  it("pqCoseHex of 131074 hex characters is pq-hex-too-long before any decode", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const hybrid = signHybridReceipt(receiptClaims(), pemSigner(ed.privateKeyPem, ed.publicKeyPem), pemPqSigner(pq.privateKeyPem, pq.publicKeyPem));
    const tooLong = "gg".repeat(HYBRID_HEX_MAX / 2 + 1);
    assert.equal(tooLong.length, 131074);
    refused(
      verifyHybridEnvelope({ ...hybrid, pqCoseHex: tooLong }, policyPkg(ed.publicKeyPem, pq.publicKeyPem), "receipt", "application/cedulon-receipt+cbor", acceptClaims),
      "pq-signature-bad",
      "pq-hex-too-long",
    );
  });

  it("pqCoseHex of 131072 hex characters passes the hex length check", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const hybrid = signHybridReceipt(receiptClaims(), pemSigner(ed.privateKeyPem, ed.publicKeyPem), pemPqSigner(pq.privateKeyPem, pq.publicKeyPem));
    const atCap = "aa".repeat(HYBRID_HEX_MAX / 2);
    assert.equal(atCap.length, 131072);
    const result = verifyHybridEnvelope(
      { ...hybrid, pqCoseHex: atCap },
      policyPkg(ed.publicKeyPem, pq.publicKeyPem),
      "receipt",
      "application/cedulon-receipt+cbor",
      acceptClaims,
    );
    assert.equal(result.ok, false);
    if (!result.ok) {
      assert.notEqual(result.detail, "pq-hex-too-long");
    }
  });
});

describe("SHA-512 sizes, representative objects and the 4096-row Ed25519 extract", () => {
  it("records payload and envelope sizes of T, K_T with its mark, and a one-row extract", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classic = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const t = representativeT();
    const tPayload = decisionRecordSha512ToCbor(t);
    const tSigned = signCborVersion2(tPayload, classic, pqSigner, CTY_DECISION_RECORD);
    const kt = representativeKt();
    const ktPayload = checkpointSha512ToCbor(kt);
    const ktSigned = signCborVersion2(ktPayload, classic, pqSigner, CTY_CHECKPOINT);
    const row = oneRowExtractBody();
    const extract = signExtractVersion2(row, classic, pqSigner);
    assert.ok(tPayload.length > 0 && tPayload.length <= CBOR_MAX_STRING);
    assert.ok(ktPayload.length > 0 && ktPayload.length <= CBOR_MAX_STRING);
    assert.ok(extract.payload.length > 0 && extract.payload.length <= CBOR_MAX_STRING);
    assert.ok(tSigned.pqBytes.length < CBOR_MAX_BYTES);
    assert.ok(ktSigned.pqBytes.length < CBOR_MAX_BYTES);
    assert.ok(extract.pqBytes.length < CBOR_MAX_BYTES);
    const extractAnchored = anchoredExtractOctets({
      body: row,
      signature: extract.signature,
      publicKeyPem: extract.publicKeyPem,
    });
    if (extractAnchored === null) throw new Error("anchored-octets");
    const readExtract = (): HybridExtractClassic => ({
      ok: true,
      payload: extract.payload,
      anchoredOctets: extractAnchored,
    });
    assert.deepEqual(
      verifyHybridExtractEnvelopeVersion2(
        {
          body: row,
          signature: extract.signature,
          publicKeyPem: extract.publicKeyPem,
          pqCoseHex: extract.pqCoseHex,
        },
        policySrc(ed.publicKeyPem, pq.publicKeyPem),
        CTY_EFFECT_EXTRACT,
        readExtract,
      ),
      { ok: true },
    );
    assert.deepEqual(
      verifyHybridEnvelopeVersion2(
        wrapReceipt(tSigned.classicBytes, tSigned.pqBytes, ed.publicKeyPem, t),
        policySrc(ed.publicKeyPem, pq.publicKeyPem),
        "receipt",
        CTY_DECISION_RECORD,
        acceptClaims,
      ),
      { ok: true },
    );
    assert.deepEqual(
      verifyHybridEnvelopeVersion2(
        wrapCheckpoint(ktSigned.classicBytes, ktSigned.pqBytes, ed.publicKeyPem, kt),
        policySrc(ed.publicKeyPem, pq.publicKeyPem),
        "checkpoint",
        CTY_CHECKPOINT,
        acceptClaims,
      ),
      { ok: true },
    );
  });

  it("a 4096-row Ed25519 SHA-512 extract signs and verifies over canonical(body)", () => {
    const ed = ed25519Pair();
    const body = bodyWithRows(4096);
    const payload = extractBodyOctets(body);
    const signature = pemSigner(ed.privateKeyPem, ed.publicKeyPem).sign(payload);
    assert.equal(payload.length, Buffer.from(canonical(body), "utf8").length);
    assert.equal(verify(null, Buffer.from(payload), createPublicKey(ed.publicKeyPem), Buffer.from(signature)), true);
    assert.equal(body.effects.length, 4096);
  });
});
