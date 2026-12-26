/**
 * Pair version 2, internal to `@cedulon/cose`. The version 2 signer and the
 * version 2 envelope checks are imported from the source module; they are not
 * package exports. Version 1 stays on the exported functions.
 */
import { createHash, createPublicKey } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_87,
  CTY_EFFECT_EXTRACT,
  CTY_KBT,
  CTY_RECEIPT,
  decodeCoseSign1,
  hexToBytes,
  kidFromPublicKeyPem,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  type HybridExtractClassic,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
} from "@cedulon/cose";
import { createHybridPolicy as createHybridPolicySrc } from "../packages/cose/src/pq-policy.ts";
import {
  pairProblemVersion2,
  signPqCoseSign1Version2,
  verifyHolderPqHalfVersion2,
  verifyHybridEnvelopeVersion2,
  verifyPqHalfVersion2,
} from "../packages/cose/src/pq-cose.ts";
import {
  signPqExtractSign1Version2,
  verifyHybridExtractEnvelopeVersion2,
} from "../packages/cose/src/pq-extract.ts";
import { anchoredExtractOctets } from "@cedulon/checkpoint";
import { canonical } from "@cedulon/core";
import { handBuiltHolder } from "./helpers/blinded-holder.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime, sha384, signedPq } from "./pq-fixtures.ts";

function sha512(bytes: Uint8Array): Buffer {
  return createHash("sha512").update(bytes).digest();
}

function policyOf(ed: string, pq: string): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const created = createHybridPolicySrc({
    mode: "hybrid",
    issuerId: "pair-v2",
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

function acceptClaims(): HybridVerifyResult | null {
  return null;
}

function receiptHalf(): {
  ed: ReturnType<typeof ed25519Pair>;
  pq: ReturnType<typeof mlDsa87Pair>;
  pqSigner: PqSigner;
  classicBytes: Uint8Array;
  payload: Uint8Array;
  policy: HybridPolicy;
} {
  const ed = ed25519Pair();
  const pq = mlDsa87Pair();
  const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
  const payload = Uint8Array.from([0xa0]);
  const classicBytes = signCoseSign1(payload, pemSigner(ed.privateKeyPem, ed.publicKeyPem), CTY_RECEIPT);
  return { ed, pq, pqSigner, classicBytes, payload, policy: policyOf(ed.publicKeyPem, pq.publicKeyPem) };
}

function wrap(classicBytes: Uint8Array, pqBytes: Uint8Array, publicKeyPem: string) {
  return {
    hybrid: 1 as const,
    receipt: {
      claims: {},
      publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(classicBytes).toString("hex"),
    },
    pqCoseHex: Buffer.from(pqBytes).toString("hex"),
  };
}

describe("pair version 2 internal signer and check", () => {
  it("a version 2 half from the internal signer verifies under the internal version 2 check", () => {
    if (!requirePositiveRuntime()) return;
    const h = receiptHalf();
    const pqBytes = signPqCoseSign1Version2(h.classicBytes, h.pqSigner, CTY_RECEIPT);
    const headerPair = (() => {
      const msg = decodeCoseSign1(pqBytes);
      return msg;
    })();
    assert.ok(headerPair.payload);
    assert.deepEqual(
      verifyHybridEnvelopeVersion2(wrap(h.classicBytes, pqBytes, h.ed.publicKeyPem), h.policy, "receipt", CTY_RECEIPT, acceptClaims),
      { ok: true },
    );
  });

  it("verifyPqHalfVersion2 accepts a version 2 half from the internal signer", () => {
    if (!requirePositiveRuntime()) return;
    const h = receiptHalf();
    const pqBytes = signPqCoseSign1Version2(h.classicBytes, h.pqSigner, CTY_RECEIPT);
    const result = verifyPqHalfVersion2(wrap(h.classicBytes, pqBytes, h.ed.publicKeyPem), h.policy, "receipt", CTY_RECEIPT);
    assert.equal(result.ok, true);
  });

  it("verifyHolderPqHalfVersion2 accepts a version 2 holder half from the internal signer", () => {
    if (!requirePositiveRuntime()) return;
    const f = handBuiltHolder();
    const pqBytes = signPqCoseSign1Version2(f.kbt, f.holderPqSigner, CTY_KBT);
    assert.deepEqual(
      verifyHolderPqHalfVersion2(f.kbt, Buffer.from(pqBytes).toString("hex"), createPublicKey(f.holderPq.publicKeyPem)),
      { ok: true },
    );
  });

  it("verifyHybridExtractEnvelopeVersion2 accepts a version 2 extract half from the internal extract signer", () => {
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
    const classic = { body, signature, publicKeyPem: ed.publicKeyPem };
    const anchored = anchoredExtractOctets(classic);
    if (anchored === null) throw new Error("anchored-octets");
    const pqBytes = signPqExtractSign1Version2(payload, anchored, pqSigner, CTY_EFFECT_EXTRACT);
    const extract = { ...classic, pqCoseHex: Buffer.from(pqBytes).toString("hex") };
    const readClassic = (): HybridExtractClassic => ({ ok: true, payload, anchoredOctets: anchored });
    assert.deepEqual(
      verifyHybridExtractEnvelopeVersion2(extract, policyOf(ed.publicKeyPem, pq.publicKeyPem), CTY_EFFECT_EXTRACT, readClassic),
      { ok: true },
    );
  });
});

describe("version 2 pair check, one result per value", () => {
  it("row 1: a first item other than 1 or 2 is pair-value", () => {
    const classic = Uint8Array.from([1, 2, 3]);
    assert.equal(pairProblemVersion2([3, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], sha512(classic)], classic), "pair-value");
  });

  it("row 1: a value that is not an array of three items is pair-value", () => {
    const classic = Uint8Array.from([1, 2, 3]);
    assert.equal(pairProblemVersion2([2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87]], classic), "pair-value");
  });

  it("row 1: an algorithm item other than [-19, -50] is pair-value", () => {
    const classic = Uint8Array.from([1, 2, 3]);
    assert.equal(pairProblemVersion2([2, [COSE_ALG_ML_DSA_87, COSE_ALG_ED25519], sha512(classic)], classic), "pair-value");
  });

  it("row 2: a well-formed version 1 value is pair-version", () => {
    const classic = Uint8Array.from([1, 2, 3]);
    assert.equal(
      pairProblemVersion2([1, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], sha384(classic)], classic),
      "pair-version",
    );
  });

  it("row 2: first item 1 with a digest that is not 48 octets is pair-value", () => {
    const classic = Uint8Array.from([1, 2, 3]);
    assert.equal(
      pairProblemVersion2([1, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], sha512(classic)], classic),
      "pair-value",
    );
  });

  it("row 3: first item 2 with a 48-octet SHA-384 digest is pair-value", () => {
    const classic = Uint8Array.from([1, 2, 3]);
    assert.equal(
      pairProblemVersion2([2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], sha384(classic)], classic),
      "pair-value",
    );
  });

  it("row 4: first item 2 with 64 octets that are not the SHA-512 is pair-digest", () => {
    const classic = Uint8Array.from([1, 2, 3]);
    const wrong = sha512(Uint8Array.from([9, 9, 9]));
    assert.equal(pairProblemVersion2([2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], wrong], classic), "pair-digest");
  });

  it("a well-formed version 2 value whose digest is the SHA-512 of the classic bytes is accepted", () => {
    const classic = Uint8Array.from([1, 2, 3]);
    assert.equal(pairProblemVersion2([2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], sha512(classic)], classic), null);
  });

  it("the version 2 envelope check refuses a well-formed version 1 half as pair-version", () => {
    if (!requirePositiveRuntime()) return;
    const h = receiptHalf();
    const pqBytes = signedPq({
      payload: h.payload,
      pq: h.pqSigner,
      classicBytes: h.classicBytes,
      contentType: CTY_RECEIPT,
      kid: kidFromPublicKeyPem(h.pq.publicKeyPem),
    });
    refused(
      verifyHybridEnvelopeVersion2(wrap(h.classicBytes, pqBytes, h.ed.publicKeyPem), h.policy, "receipt", CTY_RECEIPT, acceptClaims),
      "pq-suite-mismatch",
      "pair-version",
    );
  });
});
