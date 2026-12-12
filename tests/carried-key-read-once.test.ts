/**
 * The carried key is read once. A pinned verifier compares the carried PEM with
 * the pin and verifies the signature under that same value: a getter that shows
 * the issuer's key on the first read and the signer's key afterwards does not
 * get a checkpoint or receipt signed by someone else accepted under the pin.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { buildCheckpointClaims, signCheckpoint, verifyCheckpoint, verifyCheckpointIgnoringFurtherLabels } from "@cedulon/checkpoint";
import { generateReceiptKeys, signReceipt, signReceiptJson, verifyReceiptCose, verifyReceiptJson } from "@cedulon/receipts";
import { TEST_HASH } from "./hash-fixtures.ts";

const T0 = 1_700_000_000_000;

function claims() {
  return {
    payer: "payer",
    payee: "payee-1",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-1",
    timestampMs: T0 + 1,
    nonce: "n1".padEnd(16, "-"),
    prevReceiptHash: null,
    outcome: "settled" as const,
  };
}

/** The issuer's key for the checks that compare it, the real signer's key for the read that verifies. */
function switching<T extends { publicKeyPem: string }>(signed: T, shownFirst: string): T {
  let reads = 0;
  const copy = { ...signed } as T;
  Object.defineProperty(copy, "publicKeyPem", {
    enumerable: true,
    configurable: true,
    get() {
      reads += 1;
      return reads <= 2 ? shownFirst : signed.publicKeyPem;
    },
  });
  return copy;
}

describe("a pinned verifier reads the carried key once", () => {
  const issuer = generateReceiptKeys();
  const attacker = generateReceiptKeys();

  it("checkpoints", () => {
    const receipt = signReceipt(claims(), issuer.privateKeyPem, issuer.publicKeyPem);
    const forged = signCheckpoint(buildCheckpointClaims(1, [receipt], T0, T0 + 10, null), attacker.privateKeyPem, attacker.publicKeyPem);
    assert.equal(verifyCheckpoint(switching(forged, issuer.publicKeyPem), issuer.publicKeyPem), false);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(switching(forged, issuer.publicKeyPem), issuer.publicKeyPem), false);
    const honest = signCheckpoint(buildCheckpointClaims(1, [receipt], T0, T0 + 10, null), issuer.privateKeyPem, issuer.publicKeyPem);
    assert.equal(verifyCheckpoint(honest, issuer.publicKeyPem), true);
  });

  it("COSE and JSON receipts", () => {
    const forgedCose = signReceipt(claims(), attacker.privateKeyPem, attacker.publicKeyPem);
    assert.equal(verifyReceiptCose(switching(forgedCose, issuer.publicKeyPem), issuer.publicKeyPem), false);
    const forgedJson = signReceiptJson(claims(), attacker.privateKeyPem, attacker.publicKeyPem);
    assert.equal(verifyReceiptJson(switching(forgedJson, issuer.publicKeyPem), issuer.publicKeyPem), false);
    assert.equal(verifyReceiptCose(signReceipt(claims(), issuer.privateKeyPem, issuer.publicKeyPem), issuer.publicKeyPem), true);
  });

  it("checks the carried key before it reads the claims, as 0.21.0 did", () => {
    const signed = signReceiptJson(claims(), issuer.privateKeyPem, issuer.publicKeyPem);
    let reads = 0;
    const probe = { ...signed, publicKeyPem: "not a key" } as typeof signed;
    Object.defineProperty(probe, "claims", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        throw new Error("claims read");
      },
    });
    assert.equal(verifyReceiptJson(probe, issuer.publicKeyPem), false);
    assert.equal(reads, 0);
  });

  it("reads the carried key only as the object's own data: an inherited one is refused, and a spread copy verifies", () => {
    const issuer = generateReceiptKeys();
    const receipt = signReceipt(claims(), issuer.privateKeyPem, issuer.publicKeyPem);
    const checkpoint = signCheckpoint(buildCheckpointClaims(1, [receipt], T0, T0 + 10, null), issuer.privateKeyPem, issuer.publicKeyPem);
    const inherit = <T extends { publicKeyPem: string }>(signed: T): T => {
      const { publicKeyPem, ...rest } = signed;
      return Object.assign(Object.create({ publicKeyPem }), rest) as T;
    };
    const receiptChild = inherit(receipt);
    const checkpointChild = inherit(checkpoint);
    assert.equal(receiptChild.publicKeyPem, issuer.publicKeyPem);
    assert.equal(verifyReceiptCose(receiptChild, issuer.publicKeyPem), false);
    assert.equal(verifyCheckpoint(checkpointChild, issuer.publicKeyPem), false);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(checkpointChild, issuer.publicKeyPem), false);
    // The migration UPGRADING names: a spread copy holds the key as its own data.
    assert.equal(verifyReceiptCose({ ...receiptChild, publicKeyPem: receiptChild.publicKeyPem }, issuer.publicKeyPem), true);
    assert.equal(verifyCheckpoint({ ...checkpointChild, publicKeyPem: checkpointChild.publicKeyPem }, issuer.publicKeyPem), true);
  });
});
