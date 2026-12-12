/**
 * Blinded spend receipt (SD-CWT, draft-ietf-spice-sd-cwt-09).
 * Each refusal sits beside an accepted presentation of the same receipt.
 */
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { audit, auditWindows, formatAudit, formatWindows, type AuditReport } from "@cedulon/audit";
import {
  buildCheckpointClaims,
  checkpointHash,
  redactCheckpointTotals,
  signCheckpoint,
  signHybridCheckpoint,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  COSE_HDR_KCWT,
  COSE_HDR_TYP,
  CTY_BLINDED_RECEIPT,
  KBT_TYP,
  asMap,
  bytesToHex,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  decodeCoseSign1AllowingUnprotected,
  encodeCbor,
  isCborMap,
  hexToBytes,
  mapGet,
  isCborSimple,
  pemPqSigner,
  pemSigner,
  signCoseSign1WithHeader,
  signPqCoseSign1,
  verifyPqHalf,
  toSpkiDer,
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
  verifyHybridReceipt,
  type BlindedReceipt,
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
  payeeTrust?: Record<string, string>;
  clockSkewMs?: number;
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
      ...(opts.clockSkewMs !== undefined ? { clockSkewMs: opts.clockSkewMs } : {}),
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
    ...(opts.payeeTrust !== undefined ? { payeeTrust: opts.payeeTrust } : {}),
  });
}

const CWT_ISS = 1;
const CWT_SUB = 2;
const CWT_AUD = 3;
const REDACTED_CLAIM_KEYS = 59;

function thumb(prefix: string, pem: string): string {
  const der = toSpkiDer(pem);
  if (der === null) throw new Error("thumb");
  return prefix + createHash("sha256").update(der).digest("hex");
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && Buffer.from(a).equals(Buffer.from(b));
}

type Entries = Array<[CborVal, CborVal]>;

function payloadEntries(issued: Uint8Array): Entries {
  const msg = decodeCoseSign1(issued);
  return asMap(decodeCbor(msg.payload)).$map.map(([label, value]) => [label, value]);
}

function replaceEntry(entries: Entries, label: CborVal, value: CborVal): Entries {
  let found = false;
  const next = entries.map(([key, current]) => {
    if (key === label) {
      found = true;
      return [key, value] as [CborVal, CborVal];
    }
    return [key, current] as [CborVal, CborVal];
  });
  if (!found) next.push([label, value]);
  return next;
}

function digestEntries(entries: Entries): Uint8Array[] {
  for (const [key, value] of entries) {
    if (isCborSimple(key) && key.$simple === REDACTED_CLAIM_KEYS && Array.isArray(value)) {
      return value.filter((item): item is Uint8Array => item instanceof Uint8Array);
    }
  }
  throw new Error("digests");
}

function setDigests(entries: Entries, digests: CborVal[]): Entries {
  let found = false;
  const next = entries.map(([key, value]) => {
    if (isCborSimple(key) && key.$simple === REDACTED_CLAIM_KEYS) {
      found = true;
      return [key, digests] as [CborVal, CborVal];
    }
    return [key, value] as [CborVal, CborVal];
  });
  if (!found) throw new Error("digests");
  return next;
}

function presentResigned(
  bundle: BlindedReceipt,
  k: ReturnType<typeof keys>,
  entries: Entries,
  disclosures: readonly Uint8Array[],
): Uint8Array {
  const msg = decodeCoseSign1(bundle.issued);
  const issued = signCoseSign1WithHeader(encodeCbor(cborMap(entries)), k.issuerSigner, msg.protectedHeader);
  return presentBlindedReceipt(issued, disclosures, k.holderSigner, { aud: AUD });
}

function codeOf(result: ReturnType<typeof verifyBlindedReceipt>): string | null {
  return result.ok ? null : result.code;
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

    const rail = generateExtractKeys();
    const hiddenWindow = {
      receipts: [asSigned(partial, k.issuer.publicKeyPem, lying)],
      checkpoints: [
        signCheckpoint(
          buildCheckpointClaims(1, [checkpointReceipt], T0, T0 + 10_000, null),
          k.issuer.privateKeyPem,
          k.issuer.publicKeyPem,
        ),
      ],
      extract: signRailExtract(
        {
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: T0,
          windowEndMs: T0 + 10_000,
          settlements: [row("ref-blind-1")],
        },
        rail.privateKeyPem,
        rail.publicKeyPem,
      ),
    };
    const run = auditWindows({
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
      },
      issuerTrust: { publicKeyPem: k.issuer.publicKeyPem },
      presentationAudience: AUD,
      windows: [hiddenWindow],
    });
    assert.equal(run.windows[0]?.warnings.some((item) => item.code === "disclosure-absent"), true);
    assert.equal(run.findings.length, 0, JSON.stringify(run.findings));
    assert.equal(run.summary.includes("disclosure-absent"), true);
    const resultLine = formatWindows(run).split("\n")[1] ?? "";
    assert.equal(resultLine.includes("disclosure-absent"), true);
    assert.equal(resultLine.startsWith("result\tbalanced"), false);
    assert.equal(resultLine.includes("counterparty-unbound"), false);
    assert.equal(run.windows[0]?.summary, "audit: conditional disclosure-absent");

    // Asking for more evidence cannot make the window read stronger: a missing
    // time proof adds a warning, and the open disclosure reason stays named.
    const timed = auditWindows({
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
      },
      issuerTrust: { publicKeyPem: k.issuer.publicKeyPem },
      presentationAudience: AUD,
      requireTimeAnchor: true,
      windows: [hiddenWindow],
    });
    const timedWindow = timed.windows[0]!;
    assert.equal(timedWindow.warnings.some((item) => item.code === "time-anchor-missing"), true, JSON.stringify(timedWindow.warnings));
    assert.equal(timedWindow.warnings.some((item) => item.code === "disclosure-absent"), true);
    assert.equal(timedWindow.guarantee, "conditional");
    assert.equal(timedWindow.summary, "audit: conditional disclosure-absent");
    assert.equal(timed.summary.includes("disclosure-absent"), true);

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

  it("takes a blinded receipt's claims and chain bytes from one copy of the presented object", () => {
    const k = keys();
    // An hour-long window, so a reference that does not match is a finding and
    // not a deferral at the window's edge.
    const HOUR = 3_600_000;
    const MID = T0 + HOUR / 2;
    const bodyA = claims({ x402PaymentRef: "ref-blind-A", nonce: "nA--------------", timestampMs: MID });
    const bodyB = claims({ x402PaymentRef: "ref-blind-B", nonce: "nB--------------", timestampMs: MID });
    const signedA = signBlindedReceipt(bodyA, k.issuerSigner, k.holder.publicKeyPem);
    const signedB = signBlindedReceipt(bodyB, k.issuerSigner, k.holder.publicKeyPem);
    const presentedA = asSigned(
      presentBlindedReceipt(signedA.issued, signedA.disclosures, k.holderSigner, { aud: AUD }),
      k.issuer.publicKeyPem,
      bodyA,
    );
    const presentedB = asSigned(
      presentBlindedReceipt(signedB.issued, signedB.disclosures, k.holderSigner, { aud: AUD }),
      k.issuer.publicKeyPem,
      bodyB,
    );
    // An ordinary read shows A; once the object is copied (its keys listed), every read shows B.
    let listed = false;
    const twoFaced = new Proxy(presentedB, {
      ownKeys(target) {
        listed = true;
        return Reflect.ownKeys(target);
      },
      get(target, key, receiver) {
        if (key === "coseHex" && !listed) return presentedA.coseHex;
        return Reflect.get(target, key, receiver);
      },
    }) as SignedReceipt;
    const rail = generateExtractKeys();
    // The checkpoint commits to B; the rail settled A's reference.
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [asSigned(signedB.issued, k.issuer.publicKeyPem, bodyB)], T0, T0 + HOUR, null),
      k.issuer.privateKeyPem,
      k.issuer.publicKeyPem,
    );
    const run = (receipt: SignedReceipt, settledRef: string) =>
      audit({
        receipts: [receipt],
        checkpoints: [checkpoint],
        extract: signRailExtract(
          {
            accountId: "acct-1",
            railId: "mock-rail",
            windowStartMs: T0,
            windowEndMs: T0 + HOUR,
            settlements: [row(settledRef, { timestampMs: MID })],
          },
          rail.privateKeyPem,
          rail.publicKeyPem,
        ),
        trust: { publicKeyPem: rail.publicKeyPem, accountId: "acct-1", railId: "mock-rail", windowStartMs: T0, windowEndMs: T0 + HOUR },
        issuerTrust: { publicKeyPem: k.issuer.publicKeyPem },
        presentationAudience: AUD,
      });
    // A's verified claims must not be audited against B's place in the chain:
    // the receipt in the chain is B, and the rail settled A.
    const report = run(twoFaced, "ref-blind-A");
    assert.equal(report.ok, false, JSON.stringify(report.findings));
    assert.deepEqual(
      report.findings.map((item) => item.code).sort(),
      ["receipt-without-settlement", "settlement-without-receipt"],
    );
    const honest = run(presentedB, "ref-blind-B");
    assert.equal(honest.ok, true, JSON.stringify(honest.findings));
    assert.equal(honest.warnings.length, 0, JSON.stringify(honest.warnings));
    // A path switch: the first read of coseHex shows one encoding and every later
    // read the other. A pass is only ever the honest presentation's own result:
    // its claims come from the disclosures that verified, never from the switch.
    const classic = signReceipt(bodyB, k.issuer.privateKeyPem, k.issuer.publicKeyPem);
    const flipping = (first: string, later: string) => {
      let reads = 0;
      return new Proxy({ ...presentedB }, {
        get(target, key, receiver) {
          if (key === "coseHex") {
            reads += 1;
            return reads === 1 ? first : later;
          }
          return Reflect.get(target, key, receiver);
        },
      }) as SignedReceipt;
    };
    const orders = [
      ["classic first, presentation later", flipping(classic.coseHex!, presentedB.coseHex!)],
      ["presentation first, classic later", flipping(presentedB.coseHex!, classic.coseHex!)],
    ] as const;
    for (const [order, switched] of orders) {
      const report = run(switched, "ref-blind-B");
      if (report.ok && report.guarantee === "unconditional") {
        assert.deepEqual(
          { findings: report.findings, warnings: report.warnings, counts: report.counts },
          { findings: honest.findings, warnings: honest.warnings, counts: honest.counts },
          order,
        );
      }
      // Claims that are not the disclosed ones never pass on either order.
      const lying = new Proxy({ ...presentedB, claims: { ...bodyB, x402PaymentRef: "ref-blind-X" } }, {
        get: (target, key, receiver) => (key === "coseHex" ? (switched as SignedReceipt).coseHex : Reflect.get(target, key, receiver)),
      }) as SignedReceipt;
      const lied = run(lying, "ref-blind-X");
      assert.equal(lied.ok && lied.guarantee === "unconditional", false, `${order}, lying claims: ${JSON.stringify(lied.findings)}`);
    }
  });

  it("binds iss and sub on the issued path too, with both hybrid halves valid", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const other = ed25519Pair();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "b1-blinded",
      receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const signed = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const header = decodeCoseSign1(signed.issued).protectedHeader;
    // Re-sign the issued credential under the pinned pair with one identity claim swapped.
    const resigned = (label: CborVal, value: CborVal) => {
      const issued = signCoseSign1WithHeader(
        encodeCbor(cborMap(replaceEntry(payloadEntries(signed.issued), label, value))),
        k.issuerSigner,
        header,
      );
      return {
        hybrid: 1 as const,
        receipt: { coseHex: bytesToHex(issued) },
        pqCoseHex: bytesToHex(signPqCoseSign1(issued, pqSigner, CTY_BLINDED_RECEIPT)),
      };
    };
    const swappedIss = verifyHybridBlindedReceipt(resigned(CWT_ISS, thumb("cedulon:issuer:", other.publicKeyPem)), created.policy);
    assert.equal(swappedIss.ok, false, "an issued credential whose iss names another key");
    if (!swappedIss.ok) assert.equal(swappedIss.detail, "issuer-signature");
    const swappedSub = verifyHybridBlindedReceipt(resigned(CWT_SUB, thumb("cedulon:holder:", other.publicKeyPem)), created.policy);
    assert.equal(swappedSub.ok, false, "an issued credential whose sub is not its cnf key");
    if (!swappedSub.ok) assert.equal(swappedSub.detail, "kbt-cnf");
    const honest = verifyHybridBlindedReceipt(resigned(CWT_SUB, thumb("cedulon:holder:", k.holder.publicKeyPem)), created.policy);
    assert.equal(honest.ok, true);
  });

  it("leaves a classic twelve-label receipt hash equal to the hash of its COSE bytes", () => {
    const issuer = ed25519Pair();
    const classic = signReceipt(claims({ x402PaymentRef: "ref-classic" }), issuer.privateKeyPem, issuer.publicKeyPem);
    const direct = createHash("sha256").update(hexToBytes(classic.coseHex!)).digest("hex");
    assert.equal(receiptHash(classic), direct);
  });

  it("binds iss to the key that verified and sub to the cnf key", () => {
    const k = keys();
    const other = ed25519Pair();
    const signed = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const swappedIss = presentResigned(
      signed,
      k,
      replaceEntry(payloadEntries(signed.issued), CWT_ISS, thumb("cedulon:issuer:", other.publicKeyPem)),
      signed.disclosures,
    );
    const cross = verifyBlindedReceipt(swappedIss, { aud: AUD, pins: [k.issuer.publicKeyPem, other.publicKeyPem] });
    assert.equal(cross.ok, false);
    assert.equal(codeOf(cross), "issuer-signature");

    const swappedSub = presentResigned(
      signed,
      k,
      replaceEntry(payloadEntries(signed.issued), CWT_SUB, thumb("cedulon:holder:", other.publicKeyPem)),
      signed.disclosures,
    );
    const subject = verifyBlindedReceipt(swappedSub, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(subject.ok, false);
    assert.equal(codeOf(subject), "kbt-cnf");

    const honest = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    assert.equal(verifyBlindedReceipt(honest, { aud: AUD, pins: [other.publicKeyPem, k.issuer.publicKeyPem] }).ok, true);
  });

  it("enforces an issued aud and refuses a wrong KBT typ when the content type is right", () => {
    const k = keys();
    const signed = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const restricted = presentResigned(
      signed,
      k,
      replaceEntry(payloadEntries(signed.issued), CWT_AUD, "other-recipient"),
      signed.disclosures,
    );
    const aud = verifyBlindedReceipt(restricted, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(aud.ok, false);
    assert.equal(codeOf(aud), "kbt-aud");

    const admitted = presentResigned(
      signed,
      k,
      replaceEntry(payloadEntries(signed.issued), CWT_AUD, AUD),
      signed.disclosures,
    );
    assert.equal(verifyBlindedReceipt(admitted, { aud: AUD, pins: [k.issuer.publicKeyPem] }).ok, true);

    const presented = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    const outer = decodeCoseSign1(presented);
    const header = asMap(decodeCbor(outer.protectedHeader));
    const wrongTyp = signCoseSign1WithHeader(
      outer.payload,
      k.holderSigner,
      encodeCbor(cborMap(header.$map.map(([label, value]) => (label === COSE_HDR_TYP ? [label, 0] : [label, value])) as Entries)),
    );
    const typ = verifyBlindedReceipt(wrongTyp, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(typ.ok, false);
    assert.equal(codeOf(typ), "missing-kbt");
  });

  it("checks disclosure shape, signed claim rules, and does not skip an inconsistent manifest", () => {
    const k = keys();
    const signed = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const amount = signed.disclosures.find((item) => disclosureKey(item) === RECEIPT_CLAIM.amount)!;
    const decoded = decodeCbor(amount);
    assert.ok(Array.isArray(decoded));
    const badSalt = encodeCbor([new Uint8Array(15), decoded[1] as CborVal, decoded[2] as number]);
    const oldHash = sdCwtRedactedClaimHash(amount);
    const badHash = sdCwtRedactedClaimHash(badSalt);
    const entries = payloadEntries(signed.issued);
    const salted = presentResigned(
      signed,
      k,
      setDigests(
        entries,
        digestEntries(entries).map((item) => (sameBytes(item, oldHash) ? badHash : item)),
      ),
      signed.disclosures.map((item) => (item === amount ? badSalt : item)),
    );
    assert.equal(codeOf(verifyBlindedReceipt(salted, { aud: AUD, pins: [k.issuer.publicKeyPem] })), "disclosure-digest-mismatch");

    const shortDigest = setDigests(payloadEntries(signed.issued), [...digestEntries(payloadEntries(signed.issued)), new Uint8Array(31)]);
    const listed = presentResigned(signed, k, shortDigest, signed.disclosures);
    assert.equal(codeOf(verifyBlindedReceipt(listed, { aud: AUD, pins: [k.issuer.publicKeyPem] })), "issuer-signature");

    const collided = presentResigned(
      signed,
      k,
      replaceEntry(payloadEntries(signed.issued), RECEIPT_CLAIM.amount, "1"),
      signed.disclosures,
    );
    assert.equal(codeOf(verifyBlindedReceipt(collided, { aud: AUD, pins: [k.issuer.publicKeyPem] })), "disclosure-structural");

    const badAmount = encodeCbor([decoded[0] as Uint8Array, "01", decoded[2] as number]);
    const amountHash = sdCwtRedactedClaimHash(badAmount);
    const amountEntries = payloadEntries(signed.issued);
    const grammar = presentResigned(
      signed,
      k,
      setDigests(
        amountEntries,
        digestEntries(amountEntries).map((item) => (sameBytes(item, oldHash) ? amountHash : item)),
      ),
      signed.disclosures.map((item) => (item === amount ? badAmount : item)),
    );
    assert.equal(codeOf(verifyBlindedReceipt(grammar, { aud: AUD, pins: [k.issuer.publicKeyPem] })), "issuer-signature");

    const shortNonce = presentResigned(
      signed,
      k,
      replaceEntry(payloadEntries(signed.issued), RECEIPT_CLAIM.nonce, "short"),
      signed.disclosures,
    );
    assert.equal(codeOf(verifyBlindedReceipt(shortNonce, { aud: AUD, pins: [k.issuer.publicKeyPem] })), "issuer-signature");

    const negativeTime = presentResigned(
      signed,
      k,
      replaceEntry(payloadEntries(signed.issued), RECEIPT_CLAIM.timestampMs, -1),
      signed.disclosures,
    );
    assert.equal(codeOf(verifyBlindedReceipt(negativeTime, { aud: AUD, pins: [k.issuer.publicKeyPem] })), "issuer-signature");

    const inconsistent = presentResigned(
      signed,
      k,
      replaceEntry(
        replaceEntry(payloadEntries(signed.issued), RECEIPT_CLAIM.noManifest, true),
        RECEIPT_CLAIM.manifestHash,
        TEST_HASH,
      ),
      signed.disclosures,
    );
    assert.equal(codeOf(verifyBlindedReceipt(inconsistent, { aud: AUD, pins: [k.issuer.publicKeyPem] })), "issuer-signature");

    const merchant = generateManifestKeys();
    const manifest = signManifest(
      {
        description: "inconsistent terms",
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
    const classic = signReceipt(claims({ amount: "1", manifestHash: null, noManifest: true }), k.issuer.privateKeyPem, k.issuer.publicKeyPem);
    const lying = {
      ...classic,
      claims: { ...classic.claims, noManifest: true, manifestHash: manifestHash(manifest), amount: "9" },
    };
    const report = audit({
      receipts: [lying],
      checkpoints: [],
      manifest,
      manifestTrust: { publicKeyPem: merchant.publicKeyPem },
    });
    const terms = [...report.findings, ...report.warnings].filter((item) => item.code === "manifest-terms-mismatch");
    assert.equal(terms.length > 0, true);
    assert.equal(terms.some((item) => item.detail.includes("amount")), true);
  });

  it("passes a fully disclosed hybrid blinded receipt through the normal audit", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const body = claims();
    const signed = signHybridBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem, pqSigner);
    const presented = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    const issuedReceipt = asSigned(signed.issued, k.issuer.publicKeyPem, body);
    const rail = generateExtractKeys();
    const anchor = signHybridCheckpoint(
      buildCheckpointClaims(0, [], T0 - 10_000, T0, null),
      k.issuerSigner,
      pqSigner,
    );
    const checkpoint = signHybridCheckpoint(
      buildCheckpointClaims(1, [issuedReceipt], T0, T0 + 10_000, checkpointHash(anchor.checkpoint)),
      k.issuerSigner,
      pqSigner,
    );
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
        settlements: [row("ref-blind-1")],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const policy = {
      mode: "hybrid" as const,
      issuerId: "blinded-audit",
      receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    };
    const report = audit(
      {
        receipts: [
          {
            hybrid: 1 as const,
            receipt: asSigned(presented, k.issuer.publicKeyPem, body),
            pqCoseHex: signed.pqCoseHex,
          },
        ],
        checkpoints: [checkpoint],
        anchorCheckpoint: anchor,
        extract,
        trust: {
          publicKeyPem: rail.publicKeyPem,
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: T0,
          windowEndMs: T0 + 10_000,
        },
        presentationAudience: AUD,
      },
      policy,
    );
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.equal(report.summary, "audit: balanced");
    assert.equal(report.findings.some((item) => item.code.startsWith("pq-")), false);

    const created = createHybridPolicy(policy);
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const asClassicApi = verifyHybridReceipt(
      { hybrid: 1 as const, receipt: { coseHex: bytesToHex(signed.issued) }, pqCoseHex: signed.pqCoseHex },
      created.policy,
    );
    assert.equal(asClassicApi.ok, false);
    if (!asClassicApi.ok) assert.equal(asClassicApi.detail, "content-type");
  });

  it("keeps a blinded receipt in scope when publicKeyPem is missing or different", () => {
    const k = keys();
    const other = ed25519Pair();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem);
    const full = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    const checkpointReceipt = asSigned(signed.issued, k.issuer.publicKeyPem, body);
    const different = auditOne({
      issuer: k.issuer,
      receipt: asSigned(full, other.publicKeyPem, body),
      checkpointReceipt,
      rows: [row("ref-blind-1")],
    });
    assert.equal(different.ok, true, JSON.stringify(different.findings));
    assert.equal(different.findings.some((item) => item.code === "issuer-key-mismatch"), false);
    assert.equal(different.summary, "audit: balanced");

    const carried = asSigned(full, k.issuer.publicKeyPem, body);
    const missingPem = { ...carried } as Partial<SignedReceipt>;
    delete missingPem.publicKeyPem;
    const missing = auditOne({
      issuer: k.issuer,
      receipt: missingPem as SignedReceipt,
      checkpointReceipt,
      rows: [row("ref-blind-1")],
    });
    assert.equal(missing.ok, true, JSON.stringify(missing.findings));
    assert.equal(missing.findings.some((item) => item.code === "issuer-key-mismatch"), false);
  });

  it("does not split a hidden payment ref into two unmatched sides, and warns when payee is hidden", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem);
    const hiddenRef = signed.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.x402PaymentRef);
    const refReport = auditOne({
      issuer: k.issuer,
      receipt: asSigned(
        presentBlindedReceipt(signed.issued, hiddenRef, k.holderSigner, { aud: AUD }),
        k.issuer.publicKeyPem,
        body,
      ),
      checkpointReceipt: asSigned(signed.issued, k.issuer.publicKeyPem, body),
      rows: [row("ref-blind-1")],
      clockSkewMs: 0,
    });
    assert.equal(refReport.findings.some((item) => item.code === "receipt-without-settlement"), false);
    assert.equal(refReport.findings.some((item) => item.code === "settlement-without-receipt"), false);
    assert.equal(
      refReport.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("step 8 match")),
      true,
    );
    assert.equal(
      [...refReport.findings, ...refReport.warnings].some((item) => item.detail.includes("null rail ref")),
      false,
    );
    assert.equal(refReport.counts.receipts.unmatched, 0);
    assert.equal(refReport.counts.settlements.unmatched, 0);
    assert.equal(refReport.counts.receipts.matched, 1);
    assert.equal(refReport.counts.settlements.matched, 1);

    const payeeKey = ed25519Pair();
    const hiddenPayee = signed.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.payee);
    const payeeReport = auditOne({
      issuer: k.issuer,
      receipt: asSigned(
        presentBlindedReceipt(signed.issued, hiddenPayee, k.holderSigner, { aud: AUD }),
        k.issuer.publicKeyPem,
        body,
      ),
      checkpointReceipt: asSigned(signed.issued, k.issuer.publicKeyPem, body),
      rows: [row("ref-blind-1")],
      payeeTrust: { "payee-one": payeeKey.publicKeyPem },
    });
    const absent = payeeReport.warnings.filter((item) => item.code === "disclosure-absent").map((item) => item.detail);
    assert.equal(absent.some((detail) => detail.includes("countersign")), true);
    assert.equal(absent.some((detail) => detail.includes("payee pin")), true);
    assert.equal(payeeReport.warnings.some((item) => item.code === "countersign-missing"), false);
  });

  it("still totals a window when only an aborted amount is hidden, and still checks clear manifest fields", () => {
    const k = keys();
    const settledBody = claims();
    const settled = signBlindedReceipt(settledBody, k.issuerSigner, k.holder.publicKeyPem);
    const settledIssued = asSigned(settled.issued, k.issuer.publicKeyPem, settledBody);
    const abortedBody = claims({
      outcome: "aborted",
      x402PaymentRef: null,
      nonce: "n1--------------",
      prevReceiptHash: receiptHash(settledIssued),
      timestampMs: T0 + 1,
      amount: "5",
    });
    const aborted = signBlindedReceipt(abortedBody, k.issuerSigner, k.holder.publicKeyPem);
    const abortedIssued = asSigned(aborted.issued, k.issuer.publicKeyPem, abortedBody);
    const hiddenAmount = aborted.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.amount);
    const rail = generateExtractKeys();
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [settledIssued, abortedIssued], T0, T0 + 10_000, null, () => ({ USD: "9" })),
      k.issuer.privateKeyPem,
      k.issuer.publicKeyPem,
    );
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
        settlements: [row("ref-blind-1")],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const totals = audit({
      receipts: [
        asSigned(presentBlindedReceipt(settled.issued, settled.disclosures, k.holderSigner, { aud: AUD }), k.issuer.publicKeyPem, settledBody),
        asSigned(presentBlindedReceipt(aborted.issued, hiddenAmount, k.holderSigner, { aud: AUD }), k.issuer.publicKeyPem, abortedBody),
      ],
      checkpoints: [checkpoint],
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
      },
      issuerTrust: { publicKeyPem: k.issuer.publicKeyPem },
      presentationAudience: AUD,
    });
    assert.equal(totals.findings.some((item) => item.code === "checkpoint-total-mismatch" && item.detail.includes("USD")), true);
    assert.equal(
      totals.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("totals")),
      false,
    );

    const merchant = generateManifestKeys();
    const manifest = signManifest(
      {
        description: "clear fields stay checked",
        amount: "1",
        currency: "USD",
        acceptanceCriteriaHash: TEST_HASH,
        cancelCondition: "none",
        expiresAtMs: T0 - 1,
        payee: "payee-one",
      },
      merchant.privateKeyPem,
      merchant.publicKeyPem,
    );
    const named = claims({ manifestHash: manifestHash(manifest), noManifest: false, amount: "2" });
    const namedSigned = signBlindedReceipt(named, k.issuerSigner, k.holder.publicKeyPem);
    const payeeHidden = namedSigned.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.payee);
    const terms = auditOne({
      issuer: k.issuer,
      receipt: asSigned(
        presentBlindedReceipt(namedSigned.issued, payeeHidden, k.holderSigner, { aud: AUD }),
        k.issuer.publicKeyPem,
        named,
      ),
      checkpointReceipt: asSigned(namedSigned.issued, k.issuer.publicKeyPem, named),
      rows: [row("ref-blind-1", { amount: "2" })],
      manifest,
      manifestKey: merchant.publicKeyPem,
    });
    const mismatch = terms.findings.find((item) => item.code === "manifest-terms-mismatch");
    assert.ok(mismatch);
    assert.equal(mismatch.detail.includes("amount"), true);
    assert.equal(mismatch.detail.includes("expired"), true);
    assert.equal(terms.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("step 4")), true);
  });

  it("reports a signed checkpoint total that still names a currency when currency is hidden", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem);
    const hiddenCurrency = signed.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.currency);
    const report = auditOne({
      issuer: k.issuer,
      receipt: asSigned(
        presentBlindedReceipt(signed.issued, hiddenCurrency, k.holderSigner, { aud: AUD }),
        k.issuer.publicKeyPem,
        body,
      ),
      checkpointReceipt: asSigned(signed.issued, k.issuer.publicKeyPem, body),
      rows: [row("ref-blind-1")],
    });
    const leaked = report.findings.find((item) => item.code === "checkpoint-total-mismatch" && item.detail.includes("USD"));
    assert.ok(leaked);
    assert.equal(report.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("totals")), true);
  });

  it("keeps business fields outside a redactable subset in the clear payload", () => {
    const k = keys();
    const body = claims({ payer: "payer-subset", amount: "7", currency: "EUR", x402PaymentRef: "ref-subset" });
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem, { redactable: ["payee"] });
    assert.equal(signed.disclosures.length, 1);
    assert.equal(disclosureKey(signed.disclosures[0]!), RECEIPT_CLAIM.payee);
    const presented = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    const verified = verifyBlindedReceipt(presented, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(verified.ok, true);
    if (!verified.ok) return;
    assert.equal(verified.gaps.size, 0);
    for (const field of ["payer", "payee", "amount", "currency", "x402PaymentRef", "outcome"] as const) {
      assert.deepEqual(verified.claims[field], body[field], field);
    }
  });

  it("a partial disclosure returns no undisclosed claim, and the type says the claim may be absent", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem, { redactable: ["amount", "amount"] });
    // The name listed twice makes one disclosure, which the verifier accepts.
    const presented = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    const full = verifyBlindedReceipt(presented, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(full.ok, true, JSON.stringify(full));
    const hidden = verifyBlindedReceipt(
      presentBlindedReceipt(signed.issued, [], k.holderSigner, { aud: AUD }),
      { aud: AUD, pins: [k.issuer.publicKeyPem] },
    );
    assert.equal(hidden.ok, true);
    if (!hidden.ok) return;
    assert.equal(hidden.gaps.has("amount"), true);
    assert.equal("amount" in hidden.claims, false);
    // @ts-expect-error amount is optional on a verified blinded receipt: it may be undisclosed.
    const amount: string = hidden.claims.amount;
    assert.equal(amount, undefined);
  });

  it("a rejected blinded presentation does not mark the caller's object for a later audit", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem);
    // Presented to another audience: this audit (audience AUD) refuses it.
    const reused = asSigned(
      presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: "someone-else" }),
      k.issuer.publicKeyPem,
      body,
    );
    const classic = signReceipt(body, k.issuer.privateKeyPem, k.issuer.publicKeyPem);
    auditOne({ issuer: k.issuer, receipt: reused, checkpointReceipt: classic, rows: [row(body.x402PaymentRef as string)] });
    // The same object, now holding a valid classic receipt, is judged like a fresh one.
    Object.assign(reused, classic);
    const again = auditOne({ issuer: k.issuer, receipt: reused, checkpointReceipt: classic, rows: [row(body.x402PaymentRef as string)] });
    const fresh = auditOne({ issuer: k.issuer, receipt: { ...classic }, checkpointReceipt: classic, rows: [row(body.x402PaymentRef as string)] });
    assert.equal(fresh.ok, true, JSON.stringify(fresh.findings));
    assert.equal(again.ok, fresh.ok, JSON.stringify(again.findings));
    assert.deepEqual(again.counts, fresh.counts);
    assert.deepEqual(again.warnings.map((w) => w.code), fresh.warnings.map((w) => w.code));
  });

  it("a hidden currency does not silence a visible amount that differs on a shared ref", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem, { redactable: ["currency"] });
    const report = auditOne({
      issuer: k.issuer,
      receipt: asSigned(
        presentBlindedReceipt(signed.issued, [], k.holderSigner, { aud: AUD }),
        k.issuer.publicKeyPem,
        body,
      ),
      checkpointReceipt: asSigned(signed.issued, k.issuer.publicKeyPem, body),
      rows: [row(body.x402PaymentRef as string, { amount: "9" })],
      clockSkewMs: 0,
    });
    assert.equal(report.ok, false, JSON.stringify(report.findings));
    assert.equal(report.findings.some((item) => item.code === "settlement-mismatch" && item.detail.includes("amount")), true);
    assert.equal(
      report.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("step 8 match")),
      true,
    );
  });

  it("step 9 leaves open only the currency a hidden amount belongs to", () => {
    const k = keys();
    const first = claims({ x402PaymentRef: "rep", currency: "USD", amount: "3", nonce: "nUSD------------" });
    const signedFirst = signBlindedReceipt(first, k.issuerSigner, k.holder.publicKeyPem);
    const second = claims({
      x402PaymentRef: "rep",
      currency: "EUR",
      amount: "5",
      nonce: "nEUR------------",
      prevReceiptHash: signedFirst.receiptHash,
    });
    const signedSecond = signBlindedReceipt(second, k.issuerSigner, k.holder.publicKeyPem);
    const hiddenAmount = signedFirst.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.amount);
    const receipts = [
      asSigned(presentBlindedReceipt(signedFirst.issued, hiddenAmount, k.holderSigner, { aud: AUD }), k.issuer.publicKeyPem, first),
      asSigned(presentBlindedReceipt(signedSecond.issued, signedSecond.disclosures, k.holderSigner, { aud: AUD }), k.issuer.publicKeyPem, second),
    ];
    const rail = generateExtractKeys();
    const run = (eurSettled: string, presentedReceipts = receipts) =>
      audit({
        receipts: presentedReceipts,
        checkpoints: [
          signCheckpoint(
            buildCheckpointClaims(
              1,
              [asSigned(signedFirst.issued, k.issuer.publicKeyPem, first), asSigned(signedSecond.issued, k.issuer.publicKeyPem, second)],
              T0,
              T0 + 10_000,
              null,
            ),
            k.issuer.privateKeyPem,
            k.issuer.publicKeyPem,
          ),
        ],
        extract: signRailExtract(
          {
            accountId: "acct-1",
            railId: "mock-rail",
            windowStartMs: T0,
            windowEndMs: T0 + 10_000,
            settlements: [row("rep", { amount: "3", currency: "USD" }), row("rep", { amount: eurSettled, currency: "EUR" })],
            clockSkewMs: 0,
          },
          rail.privateKeyPem,
          rail.publicKeyPem,
        ),
        trust: { publicKeyPem: rail.publicKeyPem, accountId: "acct-1", railId: "mock-rail", windowStartMs: T0, windowEndMs: T0 + 10_000 },
        issuerTrust: { publicKeyPem: k.issuer.publicKeyPem },
        presentationAudience: AUD,
      });
    // EUR is all in the clear: 9 settled against 5 receipted is a finding,
    // whatever the hidden USD amount is.
    const short = run("9");
    assert.equal(
      short.findings.some((item) => item.code === "settlement-without-receipt" && item.detail.includes("EUR")),
      true,
      JSON.stringify(short.findings),
    );
    assert.equal(short.findings.some((item) => item.detail.includes("USD")), false, JSON.stringify(short.findings));
    assert.equal(
      short.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("step 9")),
      true,
      JSON.stringify(short.warnings),
    );
    // EUR balanced: the hidden USD amount still leaves the group open, with no finding.
    const even = run("5");
    assert.equal(even.findings.some((item) => item.id === "rep" && item.code !== "duplicate-ref"), false, JSON.stringify(even.findings));
    assert.equal(even.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("step 9")), true);
    // A hidden currency could be any currency: the ref stays open, and the
    // report is never an unconditional pass, whichever way the rows fall.
    const hiddenCurrency = signedFirst.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.currency);
    const currencyHidden = [
      asSigned(presentBlindedReceipt(signedFirst.issued, hiddenCurrency, k.holderSigner, { aud: AUD }), k.issuer.publicKeyPem, first),
      receipts[1]!,
    ];
    for (const eur of ["5", "9"]) {
      const open = run(eur, currencyHidden);
      assert.equal(open.ok && open.guarantee === "unconditional", false, JSON.stringify(open));
      assert.equal(open.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("step 9")), true);
    }
  });

  it("two extract rows with one ref are counted apart when a hidden-ref receipt takes one", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem, { redactable: ["x402PaymentRef"] });
    const report = auditOne({
      issuer: k.issuer,
      receipt: asSigned(
        presentBlindedReceipt(signed.issued, [], k.holderSigner, { aud: AUD }),
        k.issuer.publicKeyPem,
        body,
      ),
      checkpointReceipt: asSigned(signed.issued, k.issuer.publicKeyPem, body),
      rows: [row("shared-row", {}), row("shared-row", { amount: "5" })],
      clockSkewMs: 0,
    });
    const s = report.counts.settlements;
    assert.equal(s.rows, 2, JSON.stringify(s));
    assert.equal(s.matched + s.deferred + s.unmatched + s.repeated + s.unreconciled, s.rows, JSON.stringify(s));
  });

  it("a hidden ref does not absorb a settlement row whose amount does not fit", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem, { redactable: ["x402PaymentRef"] });
    const report = auditOne({
      issuer: k.issuer,
      receipt: asSigned(
        presentBlindedReceipt(signed.issued, [], k.holderSigner, { aud: AUD }),
        k.issuer.publicKeyPem,
        body,
      ),
      checkpointReceipt: asSigned(signed.issued, k.issuer.publicKeyPem, body),
      rows: [row("ghost-row", { amount: "9" })],
      clockSkewMs: 0,
    });
    assert.equal(report.ok, false);
    assert.equal(report.findings.some((item) => item.code === "settlement-without-receipt"), true);
    assert.equal(report.counts.settlements.unmatched, 1);
    assert.equal(report.counts.receipts.unmatched, 1);
    assert.equal(report.counts.receipts.matched, 0);
    assert.equal(report.counts.receipts.matched, report.counts.settlements.matched);
    assert.equal(
      report.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("step 8 match")),
      true,
    );
  });

  it("names every fitting hidden-ref row and does not depend on row order", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem, { redactable: ["x402PaymentRef"] });
    const receipt = asSigned(
      presentBlindedReceipt(signed.issued, [], k.holderSigner, { aud: AUD }),
      k.issuer.publicKeyPem,
      body,
    );
    const checkpointReceipt = asSigned(signed.issued, k.issuer.publicKeyPem, body);
    const forward = auditOne({
      issuer: k.issuer,
      receipt,
      checkpointReceipt,
      rows: [row("alpha"), row("beta")],
      clockSkewMs: 0,
    });
    const reverse = auditOne({
      issuer: k.issuer,
      receipt,
      checkpointReceipt,
      rows: [row("beta"), row("alpha")],
      clockSkewMs: 0,
    });
    const stamp = (report: AuditReport) =>
      JSON.stringify({ findings: report.findings, warnings: report.warnings, counts: report.counts });
    assert.equal(stamp(forward), stamp(reverse));
    assert.equal(forward.counts.receipts.matched, 0);
    assert.equal(forward.counts.settlements.unmatched, 2);
    assert.equal(forward.counts.receipts.unmatched, 1);
    const named = forward.findings.filter((item) => item.code === "settlement-without-receipt");
    assert.equal(named.length, 2);
    assert.equal(named.every((item) => item.detail.includes("alpha") && item.detail.includes("beta")), true);
    assert.equal(forward.ok, false);
  });

  it("counts a hidden-ref receipt unmatched when the statement has no settlement rows", () => {
    const k = keys();
    const body = claims();
    const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem, { redactable: ["x402PaymentRef"] });
    const report = auditOne({
      issuer: k.issuer,
      receipt: asSigned(
        presentBlindedReceipt(signed.issued, [], k.holderSigner, { aud: AUD }),
        k.issuer.publicKeyPem,
        body,
      ),
      checkpointReceipt: asSigned(signed.issued, k.issuer.publicKeyPem, body),
      rows: [],
      clockSkewMs: 0,
    });
    assert.equal(report.counts.receipts.unmatched, 1);
    assert.equal(report.counts.settlements.rows, 0);
    assert.equal(report.counts.receipts.settled, 1);
    assert.equal(
      report.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("step 8 match")),
      true,
    );
    assert.equal(
      [...report.findings, ...report.warnings].some((item) => item.detail.includes("null rail ref")),
      false,
    );
  });

  it("refuses empty totals and a currency hidden only on an aborted receipt", () => {
    const k = keys();
    const settledBody = claims();
    const settled = signReceipt(settledBody, k.issuer.privateKeyPem, k.issuer.publicKeyPem);
    const abortedBody = claims({
      outcome: "aborted",
      x402PaymentRef: null,
      nonce: "n1--------------",
      prevReceiptHash: receiptHash(settled),
      timestampMs: T0 + 1,
      currency: "EUR",
    });
    const aborted = signBlindedReceipt(abortedBody, k.issuerSigner, k.holder.publicKeyPem, { redactable: ["currency"] });
    const abortedPresented = asSigned(
      presentBlindedReceipt(aborted.issued, [], k.holderSigner, { aud: AUD }),
      k.issuer.publicKeyPem,
      abortedBody,
    );
    const abortedIssued = asSigned(aborted.issued, k.issuer.publicKeyPem, abortedBody);
    const rail = generateExtractKeys();
    const built = buildCheckpointClaims(1, [settled, abortedIssued], T0, T0 + 10_000, null);
    const checkpoint = signCheckpoint({ ...built, totals: {} }, k.issuer.privateKeyPem, k.issuer.publicKeyPem);
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
        settlements: [row("ref-blind-1")],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const emptyTotals = audit({
      receipts: [settled, abortedPresented],
      checkpoints: [checkpoint],
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
      },
      issuerTrust: { publicKeyPem: k.issuer.publicKeyPem },
      presentationAudience: AUD,
    });
    assert.equal(emptyTotals.findings.some((item) => item.code === "checkpoint-total-mismatch"), true);
    assert.equal(
      emptyTotals.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("totals")),
      true,
    );

    const matching = signCheckpoint({ ...built, totals: { USD: "1" } }, k.issuer.privateKeyPem, k.issuer.publicKeyPem);
    const abortedCurrency = audit({
      receipts: [settled, abortedPresented],
      checkpoints: [matching],
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
      },
      issuerTrust: { publicKeyPem: k.issuer.publicKeyPem },
      presentationAudience: AUD,
    });
    assert.equal(abortedCurrency.findings.some((item) => item.code === "checkpoint-total-mismatch"), true);
    assert.equal(
      abortedCurrency.warnings.some((item) => item.code === "disclosure-absent" && item.detail.includes("totals")),
      true,
    );
  });

  it("refuses a presentation whose PQ-verified credential is not the audited receipt", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const inner = signBlindedReceipt(claims({ amount: "1" }), k.issuerSigner, k.holder.publicKeyPem);
    const outer = signReceipt(
      claims({ amount: "9", x402PaymentRef: "ref-outer", nonce: "n9--------------" }),
      k.issuer.privateKeyPem,
      k.issuer.publicKeyPem,
    );
    const outerMsg = decodeCoseSign1(hexToBytes(outer.coseHex!));
    const header = decodeCbor(outerMsg.protectedHeader);
    if (!isCborMap(header)) throw new Error("header");
    const protectedHeader = encodeCbor(cborMap([...header.$map, [COSE_HDR_KCWT, decodeCbor(inner.issued)]]));
    const outerBytes = signCoseSign1WithHeader(outerMsg.payload, k.issuerSigner, protectedHeader);
    const outerSigned = { ...outer, coseHex: bytesToHex(outerBytes) };
    const pqBytes = signPqCoseSign1(inner.issued, pqSigner, CTY_BLINDED_RECEIPT);
    const rail = generateExtractKeys();
    const checkpoint = signHybridCheckpoint(
      buildCheckpointClaims(1, [outerSigned], T0, T0 + 10_000, null),
      k.issuerSigner,
      pqSigner,
    );
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
        settlements: [row("ref-outer", { amount: "9" })],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const report = audit(
      {
        receipts: [{ hybrid: 1 as const, receipt: outerSigned, pqCoseHex: bytesToHex(pqBytes) }],
        checkpoints: [checkpoint],
        extract,
        trust: {
          publicKeyPem: rail.publicKeyPem,
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: T0,
          windowEndMs: T0 + 10_000,
        },
      },
      {
        mode: "hybrid",
        issuerId: "split-bytes",
        receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
        checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      },
    );
    assert.equal(report.ok, false);
    assert.equal(report.findings.some((item) => item.code.startsWith("pq-")), true);
  });

  it("runs the presentation checks when verifyHybridBlindedReceipt is given an audience", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const signed = signHybridBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem, pqSigner);
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "b1-present",
      receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const presented = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    const evidence = { hybrid: 1 as const, receipt: { coseHex: bytesToHex(presented) }, pqCoseHex: signed.pqCoseHex };
    const noAud = verifyHybridBlindedReceipt(evidence, created.policy);
    assert.equal(noAud.ok, false);
    if (!noAud.ok) assert.equal(noAud.detail, "kbt-aud");
    const stranger = ed25519Pair();
    const wrongHolder = presentBlindedReceipt(
      signed.issued,
      signed.disclosures,
      pemSigner(stranger.privateKeyPem, stranger.publicKeyPem),
      { aud: AUD },
    );
    const wrong = verifyHybridBlindedReceipt(
      { hybrid: 1 as const, receipt: { coseHex: bytesToHex(wrongHolder) }, pqCoseHex: signed.pqCoseHex },
      created.policy,
      AUD,
    );
    assert.equal(wrong.ok, false);
    const accepted = verifyHybridBlindedReceipt(evidence, created.policy, AUD);
    assert.equal(accepted.ok, true);
  });

  it("verifies a hybrid receipt that redacts only payee", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const signed = signHybridBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem, pqSigner, {
      redactable: ["payee"],
    });
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "b1-subset",
      receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const verified = verifyHybridBlindedReceipt(
      { hybrid: 1 as const, receipt: { coseHex: bytesToHex(signed.issued) }, pqCoseHex: signed.pqCoseHex },
      created.policy,
    );
    assert.equal(verified.ok, true, JSON.stringify(verified));
  });

  it("refuses an inherited redactable name as redactable-structural", () => {
    const k = keys();
    assert.throws(
      () => signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem, { redactable: ["toString"] }),
      { message: "redactable-structural" },
    );
  });

  it("refuses an issued SD-CWT and a stripped KBT when aud is supplied", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const signed = signHybridBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem, pqSigner);
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "b4-aud",
      receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const issued = verifyHybridBlindedReceipt(
      { hybrid: 1 as const, receipt: { coseHex: bytesToHex(signed.issued) }, pqCoseHex: signed.pqCoseHex },
      created.policy,
      AUD,
    );
    assert.equal(issued.ok, false);
    if (!issued.ok) assert.equal(issued.detail, "missing-kbt");
    const withoutAud = verifyHybridBlindedReceipt(
      { hybrid: 1 as const, receipt: { coseHex: bytesToHex(signed.issued) }, pqCoseHex: signed.pqCoseHex },
      created.policy,
    );
    assert.equal(withoutAud.ok, true);

    const forOther = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: "other-verifier" });
    const kbt = decodeCoseSign1AllowingUnprotected(forOther);
    const kcwt = mapGet(asMap(decodeCbor(kbt.protectedHeader)), COSE_HDR_KCWT);
    if (!Array.isArray(kcwt)) throw new Error("kcwt");
    const stripped = encodeCbor(kcwt);
    const hybridStripped = verifyHybridBlindedReceipt(
      { hybrid: 1 as const, receipt: { coseHex: bytesToHex(stripped) }, pqCoseHex: signed.pqCoseHex },
      created.policy,
      AUD,
    );
    const classicStripped = verifyBlindedReceipt(stripped, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(hybridStripped.ok, false);
    if (!hybridStripped.ok) assert.equal(hybridStripped.detail, "missing-kbt");
    assert.equal(classicStripped.ok, false);
    if (!classicStripped.ok) assert.equal(classicStripped.code, "missing-kbt");
  });

  it("reads the inner coseHex once and refuses a __proto__ key", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const signed = signHybridBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem, pqSigner);
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "b4-snap",
      receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const forOther = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: "other-verifier" });
    let reads = 0;
    const proxied = new Proxy(
      { coseHex: bytesToHex(forOther) },
      {
        getOwnPropertyDescriptor(target, key) {
          if (key !== "coseHex") return Reflect.getOwnPropertyDescriptor(target, key);
          reads += 1;
          return {
            value: reads === 1 ? bytesToHex(forOther) : "00",
            writable: true,
            enumerable: true,
            configurable: true,
          };
        },
      },
    );
    const proxiedResult = verifyHybridBlindedReceipt(
      { hybrid: 1 as const, receipt: proxied, pqCoseHex: signed.pqCoseHex },
      created.policy,
      AUD,
    );
    assert.equal(reads, 1);
    assert.equal(proxiedResult.ok, false);
    if (!proxiedResult.ok) assert.equal(proxiedResult.detail, "kbt-aud");

    const honest = presentBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, { aud: AUD });
    const polluted: { hybrid: 1; receipt: { coseHex: string }; pqCoseHex: string } = {
      hybrid: 1,
      receipt: { coseHex: bytesToHex(honest) },
      pqCoseHex: signed.pqCoseHex,
    };
    Object.defineProperty(polluted, "__proto__", {
      value: { admin: true },
      writable: true,
      enumerable: true,
      configurable: true,
    });
    const proto = verifyHybridBlindedReceipt(polluted, created.policy, AUD);
    assert.equal(proto.ok, false);
    if (!proto.ok) assert.equal(proto.detail, "presented-object");

    // A presented object that throws while it is read is a named refusal, not an exception.
    const throwing = new Proxy({}, { ownKeys() { throw new Error("boom"); } });
    const { proxy: revoked, revoke } = Proxy.revocable({}, {});
    revoke();
    for (const hostile of [
      throwing,
      revoked,
      { hybrid: 1, receipt: throwing, pqCoseHex: signed.pqCoseHex },
      { hybrid: 1, receipt: revoked, pqCoseHex: signed.pqCoseHex },
    ]) {
      const result = verifyHybridBlindedReceipt(hostile, created.policy, AUD);
      assert.equal(result.ok, false);
      if (!result.ok) assert.equal(result.detail, "presented-object");
    }
    // The caller's pin list is read inside the refusal path as well.
    const pinsThatThrow = new Proxy([] as string[], { get() { throw new Error("boom"); } });
    const pinned = verifyBlindedReceipt(honest, { aud: AUD, pins: pinsThatThrow });
    assert.equal(pinned.ok, false);
    if (!pinned.ok) assert.equal(pinned.code, "issuer-signature");
    const audThatThrows = { get aud(): string { throw new Error("boom"); }, pins: [k.issuer.publicKeyPem] };
    const audResult = verifyBlindedReceipt(honest, audThatThrows);
    assert.equal(audResult.ok, false);
    if (!audResult.ok) assert.equal(audResult.code, "kbt-aud");
  });

  it("refuses typ=KBT plus kcwt on a twelve-label receipt by name, and does not report the outer amount", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const inner = signBlindedReceipt(claims({ amount: "1" }), k.issuerSigner, k.holder.publicKeyPem);
    const outer = signReceipt(
      claims({ amount: "9", x402PaymentRef: "ref-outer", nonce: "n9--------------" }),
      k.issuer.privateKeyPem,
      k.issuer.publicKeyPem,
    );
    const outerMsg = decodeCoseSign1(hexToBytes(outer.coseHex!));
    const header = decodeCbor(outerMsg.protectedHeader);
    if (!isCborMap(header)) throw new Error("header");
    const protectedHeader = encodeCbor(
      cborMap([
        ...header.$map.filter((entry) => entry[0] !== COSE_HDR_KCWT && entry[0] !== COSE_HDR_TYP),
        [COSE_HDR_KCWT, decodeCbor(inner.issued)],
        [COSE_HDR_TYP, KBT_TYP],
      ]),
    );
    const outerBytes = signCoseSign1WithHeader(outerMsg.payload, k.issuerSigner, protectedHeader);
    const outerSigned = { ...outer, coseHex: bytesToHex(outerBytes) };
    const pqBytes = signPqCoseSign1(inner.issued, pqSigner, CTY_BLINDED_RECEIPT);
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "b4-classify",
      receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const half = verifyPqHalf(
      { hybrid: 1 as const, receipt: outerSigned, pqCoseHex: bytesToHex(pqBytes) },
      created.policy,
      "receipt",
      CTY_BLINDED_RECEIPT,
    );
    const reported = half.ok ? (half.inner.claims as { amount?: string }).amount : undefined;
    assert.equal(half.ok, false);
    if (!half.ok) assert.equal(half.detail, "protected-label");
    assert.notEqual(reported, "9");
    const classic = verifyBlindedReceipt(outerBytes, { aud: AUD, pins: [k.issuer.publicKeyPem] });
    assert.equal(classic.ok, false);
    if (!classic.ok) assert.equal(classic.code, "missing-kbt");

    const rail = generateExtractKeys();
    const checkpoint = signHybridCheckpoint(
      buildCheckpointClaims(1, [outerSigned], T0, T0 + 10_000, null),
      k.issuerSigner,
      pqSigner,
    );
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
        settlements: [row("ref-outer", { amount: "9" })],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const report = audit(
      {
        receipts: [{ hybrid: 1 as const, receipt: outerSigned, pqCoseHex: bytesToHex(pqBytes) }],
        checkpoints: [checkpoint],
        extract,
        trust: {
          publicKeyPem: rail.publicKeyPem,
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: T0,
          windowEndMs: T0 + 10_000,
        },
      },
      {
        mode: "hybrid",
        issuerId: "b4-classify-audit",
        receiptPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
        checkpointPairs: [{ ed25519Spki: k.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      },
    );
    assert.equal(report.ok, false);
    assert.equal(report.findings.some((item) => item.code.startsWith("pq-")), true);
  });

  it("names a hidden-ref receipt that accounted for a row apart from a match", () => {
    const k = keys();
    const weak = (redactable: Array<"x402PaymentRef" | "amount" | "currency" | "payee" | "payer">, nonce: string, settlement: ReturnType<typeof row>) => {
      const body = claims({ nonce });
      const signed = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem, { redactable });
      const shown = signed.disclosures.filter((item) => !redactable.some((name) => disclosureKey(item) === RECEIPT_CLAIM[name]));
      return auditOne({
        issuer: k.issuer,
        receipt: asSigned(presentBlindedReceipt(signed.issued, shown, k.holderSigner, { aud: AUD }), k.issuer.publicKeyPem, body),
        checkpointReceipt: asSigned(signed.issued, k.issuer.publicKeyPem, body),
        rows: [settlement],
        clockSkewMs: 0,
        redactTotals: true,
      });
    };
    const amountHidden = weak(
      ["x402PaymentRef", "amount"],
      "n7--------------",
      row("ghost-big", { amount: "1000000" }),
    );
    assert.equal(amountHidden.ok, true, JSON.stringify(amountHidden.findings));
    assert.equal(amountHidden.guarantee, "conditional");
    assert.notEqual(amountHidden.summary, "audit: balanced");
    assert.equal(amountHidden.counts.settlements.matched, 0);
    assert.equal(amountHidden.counts.receipts.matched, 0);
    const named = amountHidden.warnings.find((item) => item.detail.includes("accounted for settlement"));
    assert.ok(named, JSON.stringify(amountHidden.warnings));
    assert.equal(named.detail.includes("hidden-ref receipt nonce=n7--------------"), true);
    assert.equal(named.detail.includes("ghost-big"), true);
    assert.equal(named.detail.includes("not a matched ref"), true);
    assert.equal(named.detail.includes("step 8 match"), false);
    assert.equal(amountHidden.findings.some((item) => item.code === "settlement-without-receipt"), false);

    const allHidden = weak(
      ["x402PaymentRef", "amount", "currency", "payee", "payer"],
      "n8--------------",
      row("ghost-all", { amount: "777", currency: "EUR", beneficiary: "attacker" }),
    );
    assert.equal(allHidden.ok, true, JSON.stringify(allHidden.findings));
    assert.equal(allHidden.counts.settlements.matched, 0);
    const namedAll = allHidden.warnings.find((item) => item.detail.includes("accounted for settlement ghost-all"));
    assert.ok(namedAll, JSON.stringify(allHidden.warnings));
    assert.equal(namedAll.detail.includes("nonce=n8--------------"), true);
    assert.equal(namedAll.detail.includes("not a matched ref"), true);
    assert.equal(allHidden.findings.some((item) => item.code === "beneficiary-mismatch"), false);
  });

  it("lists the optional hybrid content type and verifyHybridBlindedReceipt aud in UPGRADING.md", () => {
    const md = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "docs", "UPGRADING.md"), "utf8");
    const section = md.slice(md.indexOf("## Prepared after 0.21.1: hybrid content type and a blinded audience"));
    assert.equal(section.startsWith("## Prepared after 0.21.1: hybrid content type and a blinded audience"), true);
    const body = section.slice(0, section.indexOf("\n## ", 4));
    assert.equal(body.includes("verifyPqHalf"), true);
    assert.equal(body.includes("verifyHybridEnvelope"), true);
    assert.equal(body.includes("optional content type"), true);
    assert.equal(body.includes("verifyHybridBlindedReceipt"), true);
    assert.equal(body.includes("`aud`"), true);
    assert.equal(body.includes("missing-kbt"), true);
  });
});
