/**
 * Blinded spend receipt (SD-CWT, draft-ietf-spice-sd-cwt-09).
 * Each refusal sits beside an accepted presentation of the same receipt.
 */
import { createHash, randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { audit, formatAudit, type AuditReport } from "@cedulon/audit";
import {
  buildCheckpointClaims,
  redactCheckpointTotals,
  signCheckpoint,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  CTY_BLINDED_RECEIPT,
  asMap,
  bytesToHex,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  signPqCoseSign1,
  type CborVal,
} from "@cedulon/cose";
import { generateManifestKeys, manifestHash, signManifest } from "@cedulon/manifest";
import {
  RECEIPT_CLAIM,
  presentBlindedReceipt,
  receiptHash,
  sdCwtRedactedClaimHash,
  signBlindedReceipt,
  signHybridBlindedReceipt,
  signReceipt,
  verifyBlindedReceipt,
  verifyHybridBlindedReceipt,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract, type RailSettlement } from "@cedulon/x402-adapter";
import { TEST_HASH } from "./hash-fixtures.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const T0 = 1_700_000_000_000;
const AUD = "recipient-1";

function claims(over: Partial<SpendReceiptClaims> = {}): SpendReceiptClaims {
  return {
    payer: "payer-one",
    payee: "payee-one",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-blind-1",
    timestampMs: T0,
    nonce: "n0--------------",
    prevReceiptHash: null,
    outcome: "settled",
    ...over,
  };
}

function keys() {
  const issuer = ed25519Pair();
  const holder = ed25519Pair();
  return {
    issuer,
    holder,
    issuerSigner: pemSigner(issuer.privateKeyPem, issuer.publicKeyPem),
    holderSigner: pemSigner(holder.privateKeyPem, holder.publicKeyPem),
  };
}

function disclosureKey(inner: Uint8Array): number {
  const decoded = decodeCbor(inner);
  if (!Array.isArray(decoded) || typeof decoded[2] !== "number") {
    throw new Error("disclosure-shape");
  }
  return decoded[2];
}

function asSigned(cose: Uint8Array, pem: string, body: SpendReceiptClaims): SignedReceipt {
  return {
    claims: body,
    signature: "",
    publicKeyPem: pem,
    encoding: "cose",
    coseHex: bytesToHex(cose),
  };
}

function row(ref: string, over: Partial<RailSettlement> = {}): RailSettlement {
  return { ref, amount: "1", currency: "USD", timestampMs: T0, beneficiary: "payee-one", ...over };
}

function auditOne(opts: {
  issuer: { publicKeyPem: string; privateKeyPem: string };
  receipt: SignedReceipt;
  checkpointReceipt: SignedReceipt;
  rows: RailSettlement[];
  redactTotals?: boolean;
  manifest?: ReturnType<typeof signManifest>;
  manifestKey?: string;
}): AuditReport {
  const rail = generateExtractKeys();
  const built = buildCheckpointClaims(1, [opts.checkpointReceipt], T0, T0 + 10_000, null);
  const checkpoint: SignedCheckpoint = signCheckpoint(
    opts.redactTotals ? redactCheckpointTotals(built) : built,
    opts.issuer.privateKeyPem,
    opts.issuer.publicKeyPem,
  );
  const extract = signRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: T0,
      windowEndMs: T0 + 10_000,
      settlements: opts.rows,
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  return audit({
    receipts: [opts.receipt],
    checkpoints: [checkpoint],
    extract,
    trust: {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: T0,
      windowEndMs: T0 + 10_000,
    },
    issuerTrust: { publicKeyPem: opts.issuer.publicKeyPem },
    presentationAudience: AUD,
    ...(opts.manifest !== undefined ? { manifest: opts.manifest } : {}),
    ...(opts.manifestKey !== undefined ? { manifestTrust: { publicKeyPem: opts.manifestKey } } : {}),
  });
}

describe("SD-CWT blinded receipt", () => {
  it("hashes a disclosure as the encoded bstr, including the bstr head (draft Figure 8)", () => {
    const salt = hexToBytes("bae611067bb823486797da1ebbb52f83");
    const inner = encodeCbor([salt, "ABCD-123456", 501]);
    assert.equal(inner.length, 33);
    assert.equal(
      bytesToHex(sdCwtRedactedClaimHash(inner)),
      "af375dc3fba1d082448642c00be7b2f7bb05c9d8fb61cfc230ddfdfb4616a693",
    );
  });

  it("returns the twelve claims from a presentation of every disclosure", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem);
    assert.equal("claims" in signed, false);
    const presented = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    const verified = verifyBlindedReceipt(presented, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(verified.ok, true);
    if (!verified.ok) return;
    for (const field of [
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
    ] as const) {
      assert.deepEqual(verified.claims[field], body[field], field);
    }
    assert.equal(verified.gaps.size, 0);
    const withDecoy = presentBlindedReceipt(
      signed.issued,
      [...signed.disclosures, signed.decoys[0]!],
      k.holderSigner,
      { aud: AUD },
    );
    const decoyVerified = verifyBlindedReceipt(withDecoy, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(decoyVerified.ok, true);
    if (decoyVerified.ok) assert.equal(decoyVerified.claims.payer, body.payer);
  });

  it("keeps one receiptHash across two presentations and two ML-DSA-87 signatures", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem);
    const payerOnly = signed.disclosures.filter((item) => disclosureKey(item) === RECEIPT_CLAIM.payer);
    const first = presentBlindedReceipt(signed.issued, payerOnly, k.holderSigner, { aud: AUD });
    const second = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    assert.equal(bytesToHex(first) === bytesToHex(second), false);
    const left = asSigned(first, k.issuer.publicKeyPem, body);
    const right = asSigned(second, k.issuer.publicKeyPem, body);
    assert.equal(receiptHash(left), receiptHash(right));
    assert.equal(receiptHash(left), signed.receiptHash);
    const pqA = signPqCoseSign1(signed.issued, pqSigner, CTY_BLINDED_RECEIPT);
    const pqB = signPqCoseSign1(signed.issued, pqSigner, CTY_BLINDED_RECEIPT);
    assert.equal(bytesToHex(pqA) === bytesToHex(pqB), false);
    assert.equal(receiptHash(asSigned(signed.issued, k.issuer.publicKeyPem, body)), signed.receiptHash);
  });

  it("gives the same payer unrelated digests on two receipts", () => {
    const k = keys();
    const first = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const second = signBlindedReceipt(
      claims({ nonce: "n1--------------", x402PaymentRef: "ref-blind-2" }),
      k.issuerSigner,
      k.holder.publicKeyPem,
    );
    const digest = (bundle: { disclosures: Uint8Array[] }) => {
      const payer = bundle.disclosures.find((item) => disclosureKey(item) === RECEIPT_CLAIM.payer);
      assert.ok(payer);
      return bytesToHex(sdCwtRedactedClaimHash(payer));
    };
    assert.equal(digest(first) === digest(second), false);
  });

  it("refuses a decoy-shaped disclosure whose digest the receipt does not list", () => {
    const k = keys();
    const signed = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const strayDecoy = encodeCbor([new Uint8Array(randomBytes(16))]);
    const presented = presentBlindedReceipt(signed.issued, [...signed.disclosures, strayDecoy], k.holderSigner, { aud: AUD });
    const result = verifyBlindedReceipt(presented, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "disclosure-digest-mismatch");
  });

  it("refuses a disclosure from another receipt, a changed amount, and a changed clear claim", () => {
    const k = keys();
    const left = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const right = signBlindedReceipt(
      claims({ nonce: "n1--------------", x402PaymentRef: "ref-blind-2", payer: "payer-two" }),
      k.issuerSigner,
      k.holder.publicKeyPem,
    );
    const foreign = left.disclosures.find((item) => disclosureKey(item) === RECEIPT_CLAIM.payer)!;
    const swapped = presentBlindedReceipt(right.issued, [foreign], k.holderSigner, { aud: AUD });
    const swappedResult = verifyBlindedReceipt(swapped, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(swappedResult.ok, false);
    if (!swappedResult.ok) assert.equal(swappedResult.code, "disclosure-digest-mismatch");

    const amount = left.disclosures.find((item) => disclosureKey(item) === RECEIPT_CLAIM.amount)!;
    const decoded = decodeCbor(amount);
    assert.ok(Array.isArray(decoded));
    const changed = encodeCbor([decoded[0] as Uint8Array, "2", decoded[2] as number]);
    const rest = left.disclosures.filter((item) => item !== amount);
    const presented = presentBlindedReceipt(left.issued, [...rest, changed], k.holderSigner, { aud: AUD });
    const changedResult = verifyBlindedReceipt(presented, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(changedResult.ok, false);
    if (!changedResult.ok) assert.equal(changedResult.code, "disclosure-digest-mismatch");

    const honest = presentBlindedReceipt(left.issued, left.disclosures, k.holderSigner, { aud: AUD });
    const honestResult = verifyBlindedReceipt(honest, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(honestResult.ok, true);

    const msg = decodeCoseSign1(left.issued);
    const payload = asMap(decodeCbor(msg.payload));
    const next = cborMap(
      payload.$map.map(([label, value]) =>
        label === RECEIPT_CLAIM.nonce ? [label, "n-tampered------"] : [label, value],
      ) as Array<[CborVal, CborVal]>,
    );
    const tamperedIssued = encodeCbor([msg.protectedHeader, cborMap([]), encodeCbor(next), msg.signature]);
    const tampered = presentBlindedReceipt(tamperedIssued, left.disclosures, k.holderSigner, { aud: AUD });
    const tamperedResult = verifyBlindedReceipt(tampered, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(tamperedResult.ok, false);
    if (!tamperedResult.ok) assert.equal(tamperedResult.code, "issuer-signature");
  });

  it("refuses a missing KBT, a KBT for another audience, and a KBT signed by a key other than cnf", () => {
    const k = keys();
    const other = ed25519Pair();
    const otherSigner = pemSigner(other.privateKeyPem, other.publicKeyPem);
    const signed = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const accepted = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    assert.equal(verifyBlindedReceipt(accepted, { aud: AUD, pins: [k.issuer.publicKeyPem] }).ok, true);

    const missing = verifyBlindedReceipt(signed.issued, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(missing.ok, false);
    if (!missing.ok) assert.equal(missing.code, "missing-kbt");

    const otherAud = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: "someone-else" });
    const audResult = verifyBlindedReceipt(otherAud, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(audResult.ok, false);
    if (!audResult.ok) assert.equal(audResult.code, "kbt-aud");

    const wrongKey = presentBlindedReceipt(signed.issued, signed.disclosures, otherSigner, { aud: AUD });
    const keyResult = verifyBlindedReceipt(wrongKey, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(keyResult.ok, false);
    if (!keyResult.ok) assert.equal(keyResult.code, "kbt-cnf");
  });

  it("refuses a structural disclosure and a duplicate disclosure", () => {
    const k = keys();
    const signed = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const structural = encodeCbor([randomBytes(16), "x", RECEIPT_CLAIM.nonce]);
    const structuralPresented = presentBlindedReceipt(signed.issued, [structural], k.holderSigner, { aud: AUD });
    const structuralResult = verifyBlindedReceipt(structuralPresented, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(structuralResult.ok, false);
    if (!structuralResult.ok) assert.equal(structuralResult.code, "disclosure-structural");

    const payer = signed.disclosures.find((item) => disclosureKey(item) === RECEIPT_CLAIM.payer)!;
    const duplicated = presentBlindedReceipt(signed.issued, [payer, payer], k.holderSigner, { aud: AUD });
    const duplicateResult = verifyBlindedReceipt(duplicated, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(duplicateResult.ok, false);
    if (!duplicateResult.ok) assert.equal(duplicateResult.code, "duplicate-disclosure");

    const once = presentBlindedReceipt(signed.issued, [payer], k.holderSigner, { aud: AUD });
    assert.equal(verifyBlindedReceipt(once, { aud: AUD, pins: [k.issuer.publicKeyPem] }).ok, true);
  });

  it("refuses a derivable ref, a redactable structural claim, and a retained clear copy", () => {
    const k = keys();
    const nonce = "n0--------------";
    assert.throws(
      () =>
        signBlindedReceipt(
          claims({ nonce, x402PaymentRef: `x402-${nonce}` }),
          k.issuerSigner,
          k.holder.publicKeyPem,
        ),
      { message: "derivable-ref" },
    );
    assert.throws(
      () => signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem, { redactable: ["nonce"] }),
      { message: "redactable-structural" },
    );
    assert.throws(
      () => signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem, { retainClearCopy: true }),
      { message: "blinded-clear-copy" },
    );
    const accepted = signBlindedReceipt(
      claims({ nonce, x402PaymentRef: "ref-not-the-nonce" }),
      k.issuerSigner,
      k.holder.publicKeyPem,
    );
    assert.equal(accepted.disclosures.length, 5);
    assert.equal(accepted.decoys.length, 2);
  });

  it("audits a fully disclosed receipt as balanced and leaves amount checks open when amount is hidden", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem);
    const full = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    const lying = claims({ amount: "999", currency: "EUR" });
    const checkpointReceipt = asSigned(signed.issued, k.issuer.publicKeyPem, body);
    const balanced = auditOne({
      issuer: k.issuer,
      receipt: asSigned(full, k.issuer.publicKeyPem, lying),
      checkpointReceipt,
      rows: [row("ref-blind-1")],
    });
    assert.equal(balanced.ok, true);
    assert.equal(balanced.summary, "audit: balanced");
    assert.equal(balanced.warnings.some((item) => item.code === "disclosure-absent"), false);
    assert.equal(balanced.findings.some((item) => item.code === "receipt-chain-break"), false);
    assert.equal(balanced.findings.some((item) => item.code === "window-coverage"), false);
    assert.equal(balanced.findings.some((item) => item.id === "epoch-1-count"), false);

    const hiddenAmount = signed.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.amount);
    const partial = presentBlindedReceipt(signed.issued, hiddenAmount, k.holderSigner, { aud: AUD });
    const open = auditOne({
      issuer: k.issuer,
      receipt: asSigned(partial, k.issuer.publicKeyPem, lying),
      checkpointReceipt,
      rows: [row("ref-blind-1")],
    });
    const openChecks = open.warnings.filter((item) => item.code === "disclosure-absent").map((item) => item.detail);
    assert.equal(openChecks.some((detail) => detail.includes("totals")), true);
    assert.equal(openChecks.some((detail) => detail.includes("step 8")), true);
    assert.equal(open.ok, true);
    assert.equal(open.guarantee, "conditional");
    assert.equal(open.summary, "audit: conditional disclosure-absent");
    assert.equal(formatAudit(open).includes("result\tconditional findings=0\tdisclosure-absent"), true);
    assert.equal(open.findings.some((item) => item.code === "checkpoint-total-mismatch"), false);
    assert.equal(open.findings.some((item) => item.code === "settlement-mismatch"), false);
    assert.equal(open.findings.some((item) => item.code === "receipt-chain-break"), false);
    assert.equal(open.findings.some((item) => item.code === "window-coverage"), false);
    assert.equal(open.findings.some((item) => item.id === "epoch-1-count"), false);
    assert.equal((open.checksNotRun ?? []).some((item) => item.check === "count"), false);
    assert.equal((open.checksNotRun ?? []).some((item) => item.check === "window"), false);

    const merchant = generateManifestKeys();
    const manifest = signManifest(
      {
        description: "blinded terms",
        amount: "1",
        currency: "USD",
        acceptanceCriteriaHash: TEST_HASH,
        cancelCondition: "none",
        expiresAtMs: T0 + 10_000,
        payee: "payee-one",
      },
      merchant.privateKeyPem,
      merchant.publicKeyPem,
    );
    const named = claims({ manifestHash: manifestHash(manifest), noManifest: false });
    const namedSigned = signBlindedReceipt(named, k.issuerSigner, k.holder.publicKeyPem);
    const namedHidden = namedSigned.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.amount);
    const namedPresentation = presentBlindedReceipt(namedHidden.length ? namedSigned.issued : namedSigned.issued, namedHidden, k.holderSigner, {
      aud: AUD,
    });
    const terms = auditOne({
      issuer: k.issuer,
      receipt: asSigned(namedPresentation, k.issuer.publicKeyPem, { ...named, amount: "999" }),
      checkpointReceipt: asSigned(namedSigned.issued, k.issuer.publicKeyPem, named),
      rows: [row("ref-blind-1")],
      manifest,
      manifestKey: merchant.publicKeyPem,
    });
    assert.equal(
      terms.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("step 4")),
      true,
    );
    assert.equal(terms.findings.some((item) => item.code === "manifest-terms-mismatch"), false);

    const mismatch = auditOne({
      issuer: k.issuer,
      receipt: asSigned(partial, k.issuer.publicKeyPem, lying),
      checkpointReceipt,
      rows: [row("ref-blind-1", { beneficiary: "someone-else" })],
    });
    assert.equal(mismatch.findings.some((item) => item.code === "beneficiary-mismatch"), true);
    assert.equal(mismatch.warnings.some((item) => item.code === "disclosure-absent"), true);
    assert.equal(mismatch.guarantee, "conditional");
  });

  it("does not sum a hidden currency, and keeps public checkpoint totals null", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem);
    const hiddenCurrency = signed.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.currency);
    const presented = presentBlindedReceipt(signed.issued, hiddenCurrency, k.holderSigner, { aud: AUD });
    const report = auditOne({
      issuer: k.issuer,
      receipt: asSigned(presented, k.issuer.publicKeyPem, { ...body, currency: "EUR", amount: "0" }),
      checkpointReceipt: asSigned(signed.issued, k.issuer.publicKeyPem, body),
      rows: [row("ref-blind-1")],
      redactTotals: true,
    });
    assert.equal(report.findings.some((item) => item.code === "checkpoint-total-mismatch"), false);
    assert.equal(report.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("totals")), true);
    assert.equal(report.warnings.some((item) => item.code === "checkpoint-totals-redacted"), true);
    assert.equal(report.summary === "audit: balanced", false);
    assert.equal(report.guarantee, "conditional");
  });

  it("verifies both hybrid halves and refuses a missing PQ half", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const signed = signHybridBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem, pqSigner);
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "b1-blinded",
      receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const evidence = {
      hybrid: 1 as const,
      receipt: { coseHex: bytesToHex(signed.issued) },
      pqCoseHex: signed.pqCoseHex,
    };
    const verified = verifyHybridBlindedReceipt(evidence, created.policy);
    assert.equal(verified.ok, true);
    const removed = verifyHybridBlindedReceipt(
      { hybrid: 1 as const, receipt: { coseHex: bytesToHex(signed.issued) } },
      created.policy,
    );
    assert.equal(removed.ok, false);
    if (!removed.ok) assert.equal(removed.code, "pq-signature-missing");
  });

  it("leaves a classic twelve-label receipt hash equal to the hash of its COSE bytes", () => {
    const issuer = ed25519Pair();
    const classic = signReceipt(claims({ x402PaymentRef: "ref-classic" }), issuer.privateKeyPem, issuer.publicKeyPem);
    const direct = createHash("sha256").update(hexToBytes(classic.coseHex!)).digest("hex");
    assert.equal(receiptHash(classic), direct);
  });
});
