/**
 * Size limits of the SHA-512 decision record, measured through
 * signHybridDecisionRecordSha512. The octet counts are those of the H1
 * fixture signed with the internal version 2 signer.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { decisionRecordToCbor, type DecisionRecordClaims, type SignedDecisionRecord } from "@cedulon/core";
import {
  CBOR_MAX_STRING,
  CTY_DECISION_RECORD,
  createHybridPolicy,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
} from "@cedulon/cose";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime, signedPq } from "./pq-fixtures.ts";
import {
  countedSigners,
  largestDecisionRecordPayload,
  oneOverDecisionRecordPayload,
  representativeT,
  wrapReceipt,
} from "./fixtures/sha512-sizes.ts";
import { COSE_ALG_ED25519, COSE_ALG_ML_DSA_87 } from "@cedulon/cose";
import { createHash } from "node:crypto";

type Sha512Api = {
  signHybridDecisionRecordSha512: (
    claims: DecisionRecordClaims,
    signer: ReturnType<typeof pemSigner>,
    pqSigner: ReturnType<typeof pemPqSigner>,
  ) => { hybrid: 1; receipt: SignedDecisionRecord; pqCoseHex: string };
  verifyHybridDecisionRecordSha512: (evidence: unknown, policy: HybridPolicy) => HybridVerifyResult;
};

async function coreSha512(): Promise<Sha512Api> {
  return (await import("@cedulon/core/decision-record-sha512")) as Sha512Api;
}

function policyOf(ed: string, pq: string): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "decision-sha512-sizes",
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

function throwsNamed(fn: () => void): string {
  try {
    fn();
  } catch (err) {
    return err instanceof Error ? err.message : "threw";
  }
  return "did-not-throw";
}

function sha512(bytes: Uint8Array): Buffer {
  return createHash("sha512").update(bytes).digest();
}

function pairBelowApi(
  payload: Uint8Array,
  classic: ReturnType<typeof pemSigner>,
  pq: PqSigner,
): { classicBytes: Uint8Array; pqBytes: Uint8Array } {
  const classicBytes = signCoseSign1(payload, classic, CTY_DECISION_RECORD);
  const pqBytes = signedPq({
    payload,
    pq,
    classicBytes,
    contentType: CTY_DECISION_RECORD,
    pair: [2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(sha512(classicBytes))],
  });
  return { classicBytes, pqBytes };
}

describe("SHA-512 decision record sizes through the H2 signer", () => {
  it("the largest valid SHA-512 decision record payload signs and verifies", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    const largest = largestDecisionRecordPayload();
    assert.equal(largest.payload.length, CBOR_MAX_STRING);
    assert.equal(decisionRecordToCbor(largest.claims as DecisionRecordClaims).length, CBOR_MAX_STRING);
    const signed = api.signHybridDecisionRecordSha512(largest.claims as DecisionRecordClaims, keys.classic, keys.pq);
    assert.ok(keys.classicCalls() > 0);
    assert.ok(keys.pqCalls() > 0);
    assert.deepEqual(api.verifyHybridDecisionRecordSha512(signed, policyOf(ed.publicKeyPem, pq.publicKeyPem)), { ok: true });
    assert.equal(Buffer.from(signed.receipt.coseHex, "hex").length, 16513);
    assert.equal(Buffer.from(signed.pqCoseHex, "hex").length, 21163);
  });

  it("the one-over payload throws cbor-too-large with 0 signer calls", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    const over = oneOverDecisionRecordPayload();
    assert.equal(over.payload.length, CBOR_MAX_STRING + 1);
    assert.equal(
      throwsNamed(() => api.signHybridDecisionRecordSha512(over.claims as DecisionRecordClaims, keys.classic, keys.pq)),
      "cbor-too-large",
    );
    assert.equal(keys.classicCalls(), 0);
    assert.equal(keys.pqCalls(), 0);
  });

  it("the pair built below the API at 16385 octets is pq-suite-mismatch / cbor-too-large", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const over = oneOverDecisionRecordPayload();
    const { classicBytes, pqBytes } = pairBelowApi(
      over.payload,
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    refused(
      api.verifyHybridDecisionRecordSha512(
        wrapReceipt(classicBytes, pqBytes, ed.publicKeyPem, over.claims),
        policyOf(ed.publicKeyPem, pq.publicKeyPem),
      ),
      "pq-suite-mismatch",
      "cbor-too-large",
    );
  });

  it("the representative T gives the H1 payload and envelope octet counts", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const claims = representativeT() as DecisionRecordClaims;
    const payload = decisionRecordToCbor(claims);
    assert.equal(payload.length, 658);
    const signed = api.signHybridDecisionRecordSha512(
      claims,
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    assert.equal(Buffer.from(signed.receipt.coseHex, "hex").length, 787);
    assert.equal(Buffer.from(signed.pqCoseHex, "hex").length, 5437);
    assert.deepEqual(api.verifyHybridDecisionRecordSha512(signed, policyOf(ed.publicKeyPem, pq.publicKeyPem)), { ok: true });
  });
});
