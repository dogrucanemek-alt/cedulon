/**
 * Compatibility pin P1: every exported hybrid verifier that checks a pair
 * refuses a version 2 `cedulon-pair` as `pq-suite-mismatch` / `pair-value`.
 * Green on the 0.25.0 base by design.
 */
import { createHash, createPublicKey } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_87,
  CTY_CHECKPOINT,
  CTY_EFFECT_EXTRACT,
  CTY_KBT,
  CTY_RECEIPT,
  createHybridPolicy,
  decodeCoseSign1,
  hexToBytes,
  kidFromPublicKeyPem,
  openHybridSibling,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  verifyHolderPqHalf,
  verifyHybridEnvelope,
  verifyHybridEnvelopeWithClassic,
  verifyHybridEnvelopeWithPair,
  verifyHybridExtractEnvelope,
  verifyPqHalf,
  type HybridExtractClassic,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
} from "@cedulon/cose";
import { buildCheckpointClaims, signHybridCheckpoint } from "@cedulon/checkpoint";
import { anchoredExtractOctets } from "@cedulon/checkpoint";
import { canonical } from "@cedulon/core";
import { signHybridReceipt } from "@cedulon/receipts";
import { handBuiltHolder } from "./helpers/blinded-holder.ts";
import { ed25519Pair, mlDsa87Pair, receiptClaims, requirePositiveRuntime, signedPq } from "./pq-fixtures.ts";

function sha512(bytes: Uint8Array): Buffer {
  return createHash("sha512").update(bytes).digest();
}

function policyOf(ed: string, pq: string): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "pair-v2-compat",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function refused(result: HybridVerifyResult, code: string, detail: string): void {
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, code);
    assert.equal(result.detail, detail);
  }
}

function version2Pq(opts: {
  payload: Uint8Array;
  pq: PqSigner;
  classicBytes: Uint8Array;
  contentType: string;
}): Uint8Array {
  return signedPq({
    payload: opts.payload,
    pq: opts.pq,
    classicBytes: opts.classicBytes,
    contentType: opts.contentType,
    pair: [2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(sha512(opts.classicBytes))],
  });
}

function acceptClaims(): HybridVerifyResult | null {
  return null;
}

describe("P1: version 1 verifiers refuse a version 2 pair as pair-value", () => {
  it("verifyHybridEnvelope refuses a version 2 receipt half as pair-value", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const hybrid = signHybridReceipt(receiptClaims(), pemSigner(ed.privateKeyPem, ed.publicKeyPem), pqSigner);
    const classicBytes = hexToBytes(hybrid.receipt.coseHex!);
    const payload = decodeCoseSign1(classicBytes).payload;
    const pqBytes = version2Pq({ payload, pq: pqSigner, classicBytes, contentType: CTY_RECEIPT });
    const evidence = { ...hybrid, pqCoseHex: Buffer.from(pqBytes).toString("hex") };
    refused(
      verifyHybridEnvelope(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem), "receipt", CTY_RECEIPT, acceptClaims),
      "pq-suite-mismatch",
      "pair-value",
    );
  });

  it("verifyHybridEnvelopeWithPair refuses a version 2 receipt half as pair-value", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const hybrid = signHybridReceipt(receiptClaims(), pemSigner(ed.privateKeyPem, ed.publicKeyPem), pqSigner);
    const classicBytes = hexToBytes(hybrid.receipt.coseHex!);
    const payload = decodeCoseSign1(classicBytes).payload;
    const pqBytes = version2Pq({ payload, pq: pqSigner, classicBytes, contentType: CTY_RECEIPT });
    const evidence = { ...hybrid, pqCoseHex: Buffer.from(pqBytes).toString("hex") };
    refused(
      verifyHybridEnvelopeWithPair(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem), "receipt", CTY_RECEIPT, acceptClaims),
      "pq-suite-mismatch",
      "pair-value",
    );
  });

  it("verifyHybridEnvelopeWithClassic refuses a version 2 receipt half as pair-value", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const hybrid = signHybridReceipt(receiptClaims(), pemSigner(ed.privateKeyPem, ed.publicKeyPem), pqSigner);
    const classicBytes = hexToBytes(hybrid.receipt.coseHex!);
    const payload = decodeCoseSign1(classicBytes).payload;
    const pqBytes = version2Pq({ payload, pq: pqSigner, classicBytes, contentType: CTY_RECEIPT });
    const evidence = { ...hybrid, pqCoseHex: Buffer.from(pqBytes).toString("hex") };
    refused(
      verifyHybridEnvelopeWithClassic(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem), "receipt", CTY_RECEIPT, acceptClaims),
      "pq-suite-mismatch",
      "pair-value",
    );
  });

  it("verifyPqHalf refuses a version 2 receipt half as pair-value", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const hybrid = signHybridReceipt(receiptClaims(), pemSigner(ed.privateKeyPem, ed.publicKeyPem), pqSigner);
    const classicBytes = hexToBytes(hybrid.receipt.coseHex!);
    const payload = decodeCoseSign1(classicBytes).payload;
    const pqBytes = version2Pq({ payload, pq: pqSigner, classicBytes, contentType: CTY_RECEIPT });
    const evidence = { ...hybrid, pqCoseHex: Buffer.from(pqBytes).toString("hex") };
    refused(
      verifyPqHalf(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem), "receipt", CTY_RECEIPT),
      "pq-suite-mismatch",
      "pair-value",
    );
  });

  it("verifyHybridEnvelope refuses a version 2 checkpoint half as pair-value", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const hybrid = signHybridCheckpoint(
      buildCheckpointClaims(0, [], 1, 2, null),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pqSigner,
    );
    const classicBytes = hexToBytes(hybrid.checkpoint.coseHex);
    const payload = decodeCoseSign1(classicBytes).payload;
    const pqBytes = version2Pq({ payload, pq: pqSigner, classicBytes, contentType: CTY_CHECKPOINT });
    const evidence = { ...hybrid, pqCoseHex: Buffer.from(pqBytes).toString("hex") };
    refused(
      verifyHybridEnvelope(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem), "checkpoint", CTY_CHECKPOINT, acceptClaims),
      "pq-suite-mismatch",
      "pair-value",
    );
  });

  it("verifyHolderPqHalf refuses a version 2 holder half as pair-value", () => {
    if (!requirePositiveRuntime()) return;
    const f = handBuiltHolder();
    const payload = decodeCoseSign1(f.kbt).payload;
    const pqBytes = version2Pq({
      payload,
      pq: f.holderPqSigner,
      classicBytes: f.kbt,
      contentType: CTY_KBT,
    });
    refused(
      verifyHolderPqHalf(f.kbt, Buffer.from(pqBytes).toString("hex"), createPublicKey(f.holderPq.publicKeyPem)),
      "pq-suite-mismatch",
      "pair-value",
    );
  });

  it("verifyHybridExtractEnvelope refuses a version 2 extract with effects: [] as pair-value", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const body = {
      deciderId: "d",
      channelId: "c",
      windowStartMs: 1,
      windowEndMs: 2,
      effects: [] as unknown[],
    };
    const payload = Buffer.from(canonical(body), "utf8");
    const signature = Buffer.from(pemSigner(ed.privateKeyPem, ed.publicKeyPem).sign(payload)).toString("base64");
    const extractClassic = { body, signature, publicKeyPem: ed.publicKeyPem };
    const anchored = anchoredExtractOctets(extractClassic);
    if (anchored === null) throw new Error("anchored-octets");
    const pqBytes = signedPq({
      payload,
      pq: pqSigner,
      classicBytes: anchored,
      contentType: CTY_EFFECT_EXTRACT,
      kid: kidFromPublicKeyPem(pq.publicKeyPem),
      pair: [2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(sha512(anchored))],
    });
    const extract = { ...extractClassic, pqCoseHex: Buffer.from(pqBytes).toString("hex") };
    const readClassic = (): HybridExtractClassic => ({ ok: true, payload, anchoredOctets: anchored });
    refused(
      verifyHybridExtractEnvelope(extract, policyOf(ed.publicKeyPem, pq.publicKeyPem), CTY_EFFECT_EXTRACT, readClassic),
      "pq-suite-mismatch",
      "pair-value",
    );
  });

  it("openHybridSibling refuses a version 2 receipt half as pair-value", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const hybrid = signHybridReceipt(receiptClaims(), pemSigner(ed.privateKeyPem, ed.publicKeyPem), pqSigner);
    const classicBytes = hexToBytes(hybrid.receipt.coseHex!);
    const payload = decodeCoseSign1(classicBytes).payload;
    const pqBytes = version2Pq({ payload, pq: pqSigner, classicBytes, contentType: CTY_RECEIPT });
    refused(
      openHybridSibling(
        { coseHex: hybrid.receipt.coseHex, pqCoseHex: Buffer.from(pqBytes).toString("hex") },
        {
          members: ["coseHex", "pqCoseHex"],
          classicMember: "coseHex",
          pqMember: "pqCoseHex",
          policyMember: "policy",
        },
        policyOf(ed.publicKeyPem, pq.publicKeyPem),
        CTY_RECEIPT,
      ),
      "pq-suite-mismatch",
      "pair-value",
    );
  });
});
