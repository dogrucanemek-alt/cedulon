/**
 * Reviewer inputs from the core-06 and checkpoint-02 readings of afa9725.
 * Each case is the input named in that reading. The assertion is the rule
 * the draft already states, which HEAD did not enforce.
 */
import { strict as assert } from "node:assert";
import { createHash, sign } from "node:crypto";
import { describe, it } from "node:test";

import { audit } from "@cedulon/audit";
import {
  buildCheckpointClaims,
  rfc9162LeafHash,
  signCheckpoint,
  validInclusionProof,
  verifyInclusionDetailed,
  type InclusionReceipt,
} from "@cedulon/checkpoint";
import {
  PolicyEngine,
  decisionTokenToCbor,
  signDecisionToken,
  verifyDecisionToken,
  type DecisionTokenClaims,
} from "@cedulon/core";
import {
  COSE_ALG_ED25519,
  CTY_COUNTERSIGN,
  CTY_DECISION,
  CTY_INCLUSION,
  CTY_MANIFEST,
  CTY_RECEIPT,
  cborMap,
  encodeCbor,
  encodeCoseSign1,
  fixtureEd25519Pems,
  kidFromPublicKeyPem,
  sigStructure,
  signCoseSign1,
  verifyCoseSign1,
} from "@cedulon/cose";
import {
  manifestBodyDiffers,
  manifestHash,
  manifestToCbor,
  signManifest,
  type TradeManifestBody,
} from "@cedulon/manifest";
import {
  COUNTERSIGN_CLAIM,
  generateReceiptKeys,
  signReceipt,
  signReceiptUnchecked,
  verifyReceipt,
  verifyReceiptUnderPin,
  type SignedReceipt,
} from "@cedulon/receipts";
import { gatedSettle, generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";
import { TEST_HASH } from "./hash-fixtures.ts";

const NOW = 1_700_000_000_000;
const WINDOW_END = NOW + 3_600_000;

function receiptClaims(over: Record<string, unknown> = {}) {
  return {
    payer: "payer",
    payee: "payee",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-1",
    timestampMs: NOW,
    nonce: "n".padEnd(16, "0"),
    prevReceiptHash: null,
    outcome: "settled" as const,
    ...over,
  };
}

function engine() {
  return new PolicyEngine({
    maxAmount: 100n,
    maxCumulative: 100n,
    maxPayments: 10,
    windowMs: 60_000,
  });
}

describe("core-06 c10 reviewer inputs", () => {
  it("C9-1: a signed nonce under 16 UTF-8 bytes does not verify, and eight é do", () => {
    const keys = generateReceiptKeys();
    const empty = signReceiptUnchecked(receiptClaims({ nonce: "" }) as SignedReceipt["claims"], keys.privateKeyPem, keys.publicKeyPem);
    const fifteen = signReceiptUnchecked(
      receiptClaims({ nonce: "123456789012345" }) as SignedReceipt["claims"],
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    assert.equal(verifyReceipt(empty, keys.publicKeyPem), false);
    assert.equal(verifyReceiptUnderPin(empty, keys.publicKeyPem), false);
    assert.equal(verifyReceipt(fifteen, keys.publicKeyPem), false);
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [fifteen], NOW, WINDOW_END, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const report = audit({
      receipts: [fifteen],
      checkpoints: [checkpoint],
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
    });
    assert.equal(report.ok === true && report.guarantee === "unconditional", false);

    const wide = "éééééééé";
    assert.equal(Buffer.byteLength(wide, "utf8"), 16);
    const passed = signReceipt(receiptClaims({ nonce: wide }) as SignedReceipt["claims"], keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyReceipt(passed, keys.publicKeyPem), true);
  });

  it("C9-4: a signer refuses a claim whose type is not the table's, and omits a null payee", () => {
    const keys = generateReceiptKeys();
    assert.throws(
      () => signReceipt(receiptClaims({ amount: 1 }) as SignedReceipt["claims"], keys.privateKeyPem, keys.publicKeyPem),
      (e: unknown) => e instanceof Error && e.message === "amount grammar",
    );
    assert.throws(
      () => signReceipt(receiptClaims({ payer: 1 }) as SignedReceipt["claims"], keys.privateKeyPem, keys.publicKeyPem),
      (e: unknown) => e instanceof Error && /tstr/.test(e.message),
    );
    const body: TradeManifestBody = {
      description: "d",
      amount: "1",
      currency: "USD",
      acceptanceCriteriaHash: TEST_HASH,
      cancelCondition: "none",
      expiresAtMs: NOW + 60_000,
    };
    assert.throws(
      () => signManifest({ ...body, description: 1 as unknown as string }, keys.privateKeyPem, keys.publicKeyPem),
      (e: unknown) => e instanceof Error && e.message === "manifest-tstr",
    );
    const tokenClaims: DecisionTokenClaims = {
      requestHash: TEST_HASH,
      policyHash: TEST_HASH,
      expiryMs: NOW,
      nonce: 1 as unknown as string,
      singleUseId: "once",
    };
    assert.throws(
      () => signDecisionToken(tokenClaims, keys.privateKeyPem, keys.publicKeyPem),
      (e: unknown) => e instanceof Error && e.message === "decision-tstr",
    );
    const presented = signManifest(
      { ...body, payee: null as unknown as string },
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    assert.equal("payee" in presented.body, false);
    assert.equal(manifestBodyDiffers(presented), false);
  });

  it("B3: crit listing only the content type is accepted; an unknown critical label is not", () => {
    const k = fixtureEd25519Pems();
    const kid = kidFromPublicKeyPem(k.publicKeyPem);
    const payload = encodeCbor(1);
    const header = encodeCbor(
      cborMap([
        [1, COSE_ALG_ED25519],
        [2, [3]],
        [3, CTY_RECEIPT],
        [4, kid],
      ]),
    );
    const signature = new Uint8Array(sign(null, Buffer.from(sigStructure(header, payload)), k.privateKeyPem));
    const msg = encodeCoseSign1({ protectedHeader: header, unprotected: {}, payload, signature });
    assert.equal(verifyCoseSign1(msg, k.publicKeyPem, CTY_RECEIPT), true);

    const unknown = encodeCbor(
      cborMap([[1, COSE_ALG_ED25519], [2, [99]], [3, CTY_RECEIPT], [4, kid], [99, true]]),
    );
    const signatureUnknown = new Uint8Array(sign(null, Buffer.from(sigStructure(unknown, payload)), k.privateKeyPem));
    const refused = encodeCoseSign1({
      protectedHeader: unknown,
      unprotected: {},
      payload,
      signature: signatureUnknown,
    });
    assert.equal(verifyCoseSign1(refused, k.publicKeyPem, CTY_RECEIPT), false);
  });

  it("B4: an empty requestHash does not verify, and a bad acceptance hash does not settle", () => {
    const keys = generateReceiptKeys();
    const claims: DecisionTokenClaims = {
      requestHash: "",
      policyHash: TEST_HASH,
      expiryMs: 1_000,
      nonce: "n".padEnd(16, "0"),
      singleUseId: "once",
    };
    const cose = signCoseSign1(decisionTokenToCbor(claims), keys.privateKeyPem, CTY_DECISION);
    const token = {
      claims,
      publicKeyPem: keys.publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(cose).toString("hex"),
    };
    assert.equal(verifyDecisionToken(token, 1_000, keys.publicKeyPem), false);

    const body: TradeManifestBody = {
      description: "d",
      amount: "1",
      currency: "USD",
      acceptanceCriteriaHash: "bad",
      cancelCondition: "none",
      expiresAtMs: 10_000,
    };
    const manifestCose = signCoseSign1(manifestToCbor(body), keys.privateKeyPem, CTY_MANIFEST);
    const settled = gatedSettle(
      engine(),
      {
        req: { amount: 1n, currency: "USD", payee: "q", nonce: "n".padEnd(16, "1"), nowMs: 1 },
        payer: "p",
        paymentHeader: "mock",
        manifest: {
          body,
          signature: "",
          publicKeyPem: keys.publicKeyPem,
          encoding: "cose",
          coseHex: Buffer.from(manifestCose).toString("hex"),
        },
        manifestTrust: keys.publicKeyPem,
      },
      { receiptPrivatePem: keys.privateKeyPem, receiptPublicPem: keys.publicKeyPem },
      1,
    );
    assert.equal(settled.status, 402);
    assert.equal(settled.reason, "malformed-acceptance-criteria-hash");
  });

  it("B5: a manifest hash with no manifest is refused before the PDP", () => {
    const keys = generateReceiptKeys();
    const result = gatedSettle(
      engine(),
      {
        req: {
          amount: 1n,
          currency: "USD",
          payee: "q",
          nonce: "n".padEnd(16, "2"),
          nowMs: 1,
          manifestHash: TEST_HASH,
        },
        payer: "p",
        paymentHeader: "mock",
      },
      { receiptPrivatePem: keys.privateKeyPem, receiptPublicPem: keys.publicKeyPem },
      1,
    );
    assert.equal(result.status, 402);
    assert.equal(result.reason, "manifest-hash-without-manifest");
  });

  it("B6: settlement rows that differ by U+0000 are not the same row", () => {
    const honest = generateReceiptKeys();
    const rail = generateExtractKeys();
    const rowA = { ref: "1", amount: "2", currency: "3\u00004", timestampMs: NOW };
    const rowB = { ref: "1\u00002", amount: "3", currency: "4", timestampMs: NOW };
    const receipt = signReceipt(
      receiptClaims({
        amount: rowA.amount,
        currency: rowA.currency,
        x402PaymentRef: rowA.ref,
        nonce: "n".padEnd(16, "3"),
      }) as SignedReceipt["claims"],
      honest.privateKeyPem,
      honest.publicKeyPem,
    );
    const extract = signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: NOW,
        windowEndMs: WINDOW_END,
        clockSkewMs: 0,
        settlements: [rowA],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const report = audit({
      receipts: [receipt],
      checkpoints: [
        signCheckpoint(
          buildCheckpointClaims(1, [receipt], NOW, WINDOW_END, null),
          honest.privateKeyPem,
          honest.publicKeyPem,
        ),
      ],
      settlements: [rowB],
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct",
        railId: "rail",
        windowStartMs: NOW,
        windowEndMs: WINDOW_END,
      },
      issuerTrust: { publicKeyPem: honest.publicKeyPem },
    });
    assert.equal(report.ok === true && report.guarantee === "unconditional", false);
    assert.equal(report.findings.some((f) => f.code === "extract-settlement-mismatch"), true);
  });

  it("B7: an expected window that is not two safe integers with start < end does not guarantee", () => {
    const rail = generateExtractKeys();
    const extract = signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: 0,
        windowEndMs: 100,
        settlements: [],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const base = {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct",
      railId: "rail",
    };
    for (const ends of [
      { windowStartMs: null, windowEndMs: null },
      { windowStartMs: "", windowEndMs: "" },
      { windowStartMs: Number.NaN, windowEndMs: Number.NaN },
      { windowStartMs: 101, windowEndMs: 100 },
    ]) {
      const report = audit({
        receipts: [],
        checkpoints: [],
        extract,
        trust: { ...base, ...ends } as never,
      });
      assert.equal(report.ok === true && report.guarantee === "unconditional", false, JSON.stringify(ends));
      assert.equal(
        report.findings.some((f) => f.code === "extract-scope-mismatch"),
        true,
        JSON.stringify(ends),
      );
    }
    const missing = audit({
      receipts: [],
      checkpoints: [],
      extract,
      trust: base,
    });
    assert.equal(missing.ok, true);
    assert.equal(missing.guarantee, "conditional");
    assert.equal(missing.warnings.some((w) => w.code === "unstated-audit-window"), true);
  });

  it("B4 and M16: a malformed acceptance digest is not a delivery mismatch, and an inconsistent noManifest is still compared for terms", () => {
    const issuer = generateReceiptKeys();
    const payee = generateReceiptKeys();
    const body: TradeManifestBody = {
      description: "d",
      amount: "9",
      currency: "USD",
      acceptanceCriteriaHash: "bad",
      cancelCondition: "none",
      expiresAtMs: NOW + 60_000,
      payee: "merchant",
    };
    const manifestCose = signCoseSign1(manifestToCbor(body), issuer.privateKeyPem, CTY_MANIFEST);
    const manifest = {
      body,
      signature: "",
      publicKeyPem: issuer.publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(manifestCose).toString("hex"),
    };
    const named = manifestHash(manifest);
    const receipt = signReceiptUnchecked(
      receiptClaims({
        payee: "someone-else",
        amount: "1",
        manifestHash: named,
        noManifest: true,
        nonce: "n".padEnd(16, "4"),
      }) as SignedReceipt["claims"],
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const delivered = createHash("sha256").update("bytes").digest();
    const counterPayload = encodeCbor(
      cborMap([
        [COUNTERSIGN_CLAIM.receiptCose, Buffer.from(receipt.coseHex!, "hex")],
        [COUNTERSIGN_CLAIM.deliveredHash, new Uint8Array(delivered)],
      ]),
    );
    const counter = signCoseSign1(counterPayload, payee.privateKeyPem, CTY_COUNTERSIGN);
    const countersigned: SignedReceipt = {
      ...receipt,
      counterCoseHex: Buffer.from(counter).toString("hex"),
      payeePublicKeyPem: payee.publicKeyPem,
    };
    const report = audit({
      receipts: [countersigned],
      checkpoints: [],
      manifest,
      payeeTrust: { "someone-else": payee.publicKeyPem },
    });
    assert.equal(report.findings.some((f) => f.code === "delivery-mismatch"), false);
    assert.equal(report.findings.some((f) => f.code === "manifest-terms-mismatch"), false);
    assert.equal(report.warnings.some((w) => w.code === "manifest-terms-mismatch"), true);
    assert.equal(
      report.findings.some((f) => f.code === "malformed-acceptance-criteria-hash"),
      true,
    );
  });
});

describe("checkpoint-02 legacy proof keeps one rule", () => {
  it("a legacy proof is prefixless and has no treeSize; the RFC 9162 leaf is a different form", () => {
    assert.equal(validInclusionProof({ leafIndex: 0, siblings: [] }), true);
    assert.equal(validInclusionProof({ leafIndex: 0, siblings: [], treeSize: null }), false);

    const keys = generateReceiptKeys();
    const candidate = Buffer.from("legacy-candidate");
    const statementHex = candidate.toString("hex");
    const statementHash = createHash("sha256").update(candidate).digest("hex");
    const prefixed = rfc9162LeafHash(candidate);
    assert.notEqual(prefixed, statementHash);
    const payload = encodeCbor(
      cborMap([
        [1, statementHash],
        [2, 0],
        [3, statementHash],
      ]),
    );
    const cose = signCoseSign1(payload, keys.privateKeyPem, CTY_INCLUSION);
    const legacy: InclusionReceipt = {
      statementHash,
      index: 0,
      treeHead: statementHash,
      issuerPublicKeyPem: keys.publicKeyPem,
      coseHex: Buffer.from(cose).toString("hex"),
      inclusionProof: { leafIndex: 0, siblings: [] },
    };
    assert.deepEqual(verifyInclusionDetailed(legacy, statementHex, keys.publicKeyPem), {
      ok: true,
      legacyTree: true,
    });
    const withTreeSize: InclusionReceipt = {
      ...legacy,
      inclusionProof: { leafIndex: 0, siblings: [], treeSize: null as unknown as number },
    };
    assert.equal(verifyInclusionDetailed(withTreeSize, statementHex, keys.publicKeyPem).ok, false);
  });
});

describe("core-06 names are not reported in every case", () => {
  it("eleven foreign receipts collapse, and an unreadable pin does not name each refusal", () => {
    const pinned = generateReceiptKeys();
    const foreign = generateReceiptKeys();
    const receipts = [];
    for (let i = 0; i < 11; i++) {
      receipts.push(
        signReceipt(
          receiptClaims({
            nonce: `f${i}`.padEnd(16, "q"),
            x402PaymentRef: `ref-${i}`,
            timestampMs: NOW + i,
          }) as SignedReceipt["claims"],
          foreign.privateKeyPem,
          foreign.publicKeyPem,
        ),
      );
    }
    const collapsed = audit({
      receipts,
      checkpoints: [],
      issuerTrust: { publicKeyPem: pinned.publicKeyPem },
    });
    const mismatches = collapsed.findings.filter((f) => f.code === "issuer-key-mismatch");
    assert.equal(mismatches.length, 1);
    assert.equal(mismatches[0]?.id, "receipts");
    assert.equal(collapsed.findings.some((f) => f.detail.includes("refused:")), false);

    const one = signReceipt(
      receiptClaims({ nonce: "u".padEnd(16, "z") }) as SignedReceipt["claims"],
      foreign.privateKeyPem,
      foreign.publicKeyPem,
    );
    const unread = audit({
      receipts: [one],
      checkpoints: [],
      issuerTrust: { publicKeyPem: "not-a-key" },
    });
    assert.equal(unread.findings.some((f) => f.code === "trust-key-unreadable"), true);
    assert.equal(
      unread.findings.some((f) => f.detail.includes("refused:") || f.detail.includes("cbor-too-large")),
      false,
    );
  });
});
