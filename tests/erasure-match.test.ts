/**
 * An erasure record matches the receipt the walk verified.
 * A read of coseHex before or after the verification is not the receipt's hash.
 * A receipt or presentation that fails verification is not matched.
 * Every erasure decision reads the signed values that verification kept.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { audit, auditWindows, formatAudit, formatWindows, type AuditReport, type WindowsReport } from "@cedulon/audit";
import {
  buildCheckpointClaims,
  checkpointClaimsFor0210Verifier,
  checkpointHash,
  signCheckpoint,
  verifyCheckpoint,
  verifyCheckpointIgnoringFurtherLabels,
  verifyCheckpointUnderPin as verifyCheckpointPin,
  type CheckpointClaims,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { createHybridPolicy, hexToBytes, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import {
  RECEIPT_CLAIM,
  blindedIssuedOctets,
  generateReceiptKeys,
  keyThumbprint,
  presentBlindedReceipt,
  receiptHash,
  sha256Hex,
  signBlindedReceipt,
  signErasureRecord,
  signReceipt,
  verifyReceiptUnderPin,
  type ErasureRecord,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";
import { TEST_HASH } from "./hash-fixtures.ts";
import { AUD, asSigned, disclosureKey } from "./helpers/blinded-present.ts";

const T0 = 1_700_000_000_000;
/** Gets of coseHex before the round-7 erasure hash on a single reconciled audit. */
const SINGLE_LATE = 14;
/** Gets of coseHex before the round-7 erasure hash on one reconciled window. */
const WINDOW_LATE = 16;

function spend(nonce: string, ref: string, timestampMs: number): SpendReceiptClaims {
  return {
    payer: "payer-1",
    payee: "payee-1",
    amount: "10",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: ref,
    timestampMs,
    nonce,
    prevReceiptHash: null,
    outcome: "settled",
  };
}

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value !== null && typeof value === "object") {
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src).sort()) {
      if (src[key] !== undefined) out[key] = canonical(src[key]);
    }
    return out;
  }
  return value;
}

function unmatched(report: { warnings: { code: string }[] }): number {
  return report.warnings.filter((item) => item.code === "erasure-record-unmatched").length;
}

/**
 * The descriptor stays the target, so verification consumes the target.
 * Gets through `switchAt` return the target hex. Later gets return the other receipt.
 */
function lateProxy(target: SignedReceipt, other: SignedReceipt, switchAt: number): SignedReceipt {
  let n = 0;
  return new Proxy(target, {
    get(obj, prop, receiver) {
      if (prop === "coseHex") {
        n += 1;
        return n > switchAt ? other.coseHex : obj.coseHex;
      }
      return Reflect.get(obj, prop, receiver);
    },
  }) as SignedReceipt;
}

describe("erasure match uses the verified bytes", () => {
  const issuer = ed25519Pair();
  const holder = ed25519Pair();
  const issuerSigner = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
  const holderSigner = pemSigner(holder.privateKeyPem, holder.publicKeyPem);
  let policy!: HybridPolicy;
  let pqPrivate = "";
  let pqPublic = "";
  let ready = false;

  function arm(): boolean {
    if (!requirePositiveRuntime()) return false;
    if (ready) return true;
    const pq = mlDsa87Pair();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "erasure-match",
      receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    if (!created.ok) throw new Error(created.code);
    pqPrivate = pq.privateKeyPem;
    pqPublic = pq.publicKeyPem;
    policy = created.policy;
    ready = true;
    return true;
  }

  function signed(nonce: string, ref: string, timestampMs = T0 + 1_000): SignedReceipt {
    return signReceipt(spend(nonce.padEnd(16, "-"), ref, timestampMs), issuer.privateKeyPem, issuer.publicKeyPem);
  }

  function recordFor(receipt: SignedReceipt): ErasureRecord {
    const hash = receiptHash(receipt);
    return signErasureRecord(
      {
        receiptHashes: [hash],
        claims: [{ receiptHash: hash, claims: ["payer"] }],
        erasedAtMs: T0 + 2_000,
        basis: "subject-request",
        signer: keyThumbprint(issuer.publicKeyPem),
      },
      issuerSigner,
      pemPqSigner(pqPrivate, pqPublic),
    );
  }

  function railFor(ref: string, start: number, end: number) {
    const rail = generateExtractKeys();
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: start,
        windowEndMs: end,
        settlements: [{ ref, amount: "10", currency: "USD", timestampMs: start + 1_000, beneficiary: "payee-1" }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const trust = {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: start,
      windowEndMs: end,
    };
    return { extract, trust };
  }

  function checkpointFor(receipt: SignedReceipt, start: number, end: number): SignedCheckpoint {
    return signCheckpoint(
      buildCheckpointClaims(1, [receipt], start, end, null),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  }

  function single(receipt: SignedReceipt, record: ErasureRecord, presented: SignedReceipt = receipt): AuditReport {
    const rail = railFor(receipt.claims.x402PaymentRef as string, T0, T0 + 10_000);
    return audit({
      receipts: [presented],
      checkpoints: [checkpointFor(receipt, T0, T0 + 10_000)],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      erasureRecords: [record],
      erasurePolicy: policy,
      trustedNowMs: T0 + 100_000,
    } as never);
  }

  function windowsOf(
    windows: Array<{ receipt: SignedReceipt; presented?: SignedReceipt; start: number; end: number }>,
    record: ErasureRecord,
    trustStart: number,
    trustEnd: number,
  ): WindowsReport {
    const rail = generateExtractKeys();
    const trust = {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: trustStart,
      windowEndMs: trustEnd,
    };
    let prev: string | null = null;
    const built = windows.map((window, index) => {
      const checkpoint = signCheckpoint(
        buildCheckpointClaims(index + 1, [window.receipt], window.start, window.end, prev),
        issuer.privateKeyPem,
        issuer.publicKeyPem,
      );
      prev = checkpointHash(checkpoint);
      return { window, checkpoint };
    });
    return auditWindows({
      windows: built.map(({ window, checkpoint }) => ({
        receipts: [window.presented ?? window.receipt],
        checkpoints: [checkpoint],
        extract: signRailExtract(
          {
            accountId: "acct-1",
            railId: "mock-rail",
            windowStartMs: window.start,
            windowEndMs: window.end,
            settlements: [
              {
                ref: window.receipt.claims.x402PaymentRef as string,
                amount: "10",
                currency: "USD",
                timestampMs: window.start + 1_000,
                beneficiary: "payee-1",
              },
            ],
          },
          rail.privateKeyPem,
          rail.publicKeyPem,
        ),
      })),
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      erasureRecords: [record],
      erasurePolicy: policy,
      trustedNowMs: T0 + 100_000,
    } as never);
  }

  it("hashes the bytes verification consumed the way receiptHash does", () => {
    const receipt = signed("n-hash-def------", "ref-hash-def");
    let seen: Uint8Array | undefined;
    assert.equal(
      verifyReceiptUnderPin(receipt, issuer.publicKeyPem, (bytes) => {
        seen = bytes;
      }),
      true,
    );
    assert.ok(seen);
    assert.equal(sha256Hex(Buffer.from(blindedIssuedOctets(seen) ?? seen)), receiptHash(receipt));
    const body = spend("n-hash-blind----", "ref-hash-blind", T0 + 1_000);
    const bundle = signBlindedReceipt(body, issuerSigner, holder.publicKeyPem);
    const presentation = asSigned(
      presentBlindedReceipt(bundle.issued, bundle.disclosures, holderSigner, { aud: AUD }),
      issuer.publicKeyPem,
      body,
    );
    const coseHex = presentation.coseHex;
    if (typeof coseHex !== "string") throw new Error("presentation has no coseHex");
    const issued = blindedIssuedOctets(hexToBytes(coseHex));
    assert.ok(issued);
    assert.equal(sha256Hex(Buffer.from(issued)), receiptHash(presentation));
  });

  it("matches one receipt in a single audit", () => {
    if (!arm()) return;
    const receipt = signed("n-match-one-----", "ref-match-one");
    const report = single(receipt, recordFor(receipt));
    assert.equal(unmatched(report), 0);
  });

  it("a late coseHex read does not replace the verified receipt", () => {
    if (!arm()) return;
    const verified = signed("n-match-early---", "ref-match-early");
    const late = signed("n-match-late----", "ref-match-late");
    const record = recordFor(late);
    const plain = single(verified, record);
    const proxied = single(verified, record, lateProxy(verified, late, SINGLE_LATE));
    assert.equal(unmatched(plain), 1);
    assert.equal(JSON.stringify(canonical(proxied)), JSON.stringify(canonical(plain)));
  });

  it("a late coseHex read in the other direction keeps the verified receipt", () => {
    if (!arm()) return;
    const early = signed("n-rev-early", "ref-rev-early");
    const verified = signed("n-rev-verified", "ref-rev-verified");
    const record = recordFor(early);
    const plain = single(verified, record);
    const proxied = single(verified, record, lateProxy(verified, early, SINGLE_LATE));
    assert.equal(unmatched(plain), 1);
    assert.equal(JSON.stringify(canonical(proxied)), JSON.stringify(canonical(plain)));
  });

  it("matches a receipt only in the second window", () => {
    if (!arm()) return;
    const first = signed("n-win-first-----", "ref-win-first", T0 + 1_000);
    const second = signed("n-win-second----", "ref-win-second", T0 + 11_000);
    const report = windowsOf(
      [
        { receipt: first, start: T0, end: T0 + 10_000 },
        { receipt: second, start: T0 + 10_000, end: T0 + 20_000 },
      ],
      recordFor(second),
      T0,
      T0 + 20_000,
    );
    assert.equal(unmatched(report), 0);
  });

  it("warns once when the receipt is in no window", () => {
    if (!arm()) return;
    const present = signed("n-win-present---", "ref-win-present", T0 + 1_000);
    const missing = signed("n-win-missing---", "ref-win-missing");
    const report = windowsOf(
      [{ receipt: present, start: T0, end: T0 + 10_000 }],
      recordFor(missing),
      T0,
      T0 + 10_000,
    );
    assert.equal(unmatched(report), 1);
    assert.equal(report.guarantee, "conditional");
    assert.match(report.summary, /erasure-record-unmatched/);
    assert.equal(report.summary.includes("audit: balanced"), false);
    const printed = formatWindows(report);
    assert.match(printed, /erasure-record-unmatched/);
    assert.equal(printed.startsWith(`summary\t${report.summary}`), true);
  });

  it("warns once when a run has zero windows", () => {
    if (!arm()) return;
    const missing = signed("n-win-zero------", "ref-win-zero");
    const report = auditWindows({
      windows: [],
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      erasureRecords: [recordFor(missing)],
      erasurePolicy: policy,
      trustedNowMs: T0 + 100_000,
    } as never);
    assert.equal(unmatched(report), 1);
    assert.equal(report.guarantee, "conditional");
    assert.equal(report.summary.includes("audit: balanced"), false);
    const printed = formatWindows(report);
    assert.equal(printed.startsWith(`summary\t${report.summary}`), true);
    assert.equal(printed.includes("audit: balanced"), false);
  });

  it("treats the same receipt hash twice as one subject", () => {
    if (!arm()) return;
    const receipt = signed("n-match-twice----", "ref-match-twice");
    const rail = railFor("ref-match-twice", T0, T0 + 10_000);
    const report = audit({
      receipts: [receipt, { ...receipt }],
      checkpoints: [checkpointFor(receipt, T0, T0 + 10_000)],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      erasureRecords: [recordFor(receipt)],
      erasurePolicy: policy,
      trustedNowMs: T0 + 100_000,
    } as never);
    assert.equal(unmatched(report), 0);
    assert.equal(formatAudit(report).split("erasure-record-unmatched").length, 1);
  });

  it("a window's late coseHex read does not replace the verified receipt", () => {
    if (!arm()) return;
    const verified = signed("n-win-early-----", "ref-win-early", T0 + 1_000);
    const late = signed("n-win-late------", "ref-win-late", T0 + 1_000);
    const record = recordFor(late);
    const plain = windowsOf([{ receipt: verified, start: T0, end: T0 + 10_000 }], record, T0, T0 + 10_000);
    const proxied = windowsOf(
      [{ receipt: verified, presented: lateProxy(verified, late, WINDOW_LATE), start: T0, end: T0 + 10_000 }],
      record,
      T0,
      T0 + 10_000,
    );
    assert.equal(unmatched(plain), 1);
    assert.equal(JSON.stringify(canonical(proxied)), JSON.stringify(canonical(plain)));
  });

  it("a window's early coseHex read does not replace the verified receipt", () => {
    if (!arm()) return;
    const a = signed("n-win-first-a---", "ref-win-first-a", T0 + 1_000);
    const b = signed("n-win-first-b---", "ref-win-first-b", T0 + 1_000);
    // The descriptor stays a's. Only the first two gets of coseHex return b's hex.
    let reads = 0;
    const presented = new Proxy(a, {
      get(obj, key, receiver) {
        if (key === "coseHex" && ++reads <= 2) return b.coseHex;
        return Reflect.get(obj, key, receiver);
      },
    });
    const report = windowsOf([{ receipt: a, presented, start: T0, end: T0 + 10_000 }], recordFor(b), T0, T0 + 10_000);
    assert.equal(report.ok, true);
    assert.equal(unmatched(report), 1);
    assert.equal(report.guarantee, "conditional");
  });
});

describe("erasure match indexes only receipts whose verification succeeded", () => {
  const issuer = ed25519Pair();
  const holder = ed25519Pair();
  const issuerSigner = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
  const holderSigner = pemSigner(holder.privateKeyPem, holder.publicKeyPem);
  /** The presentations below are made for AUD. An audit for this audience refuses them. */
  const OTHER_AUD = "recipient-2";
  const ERASURE_CODES: ReadonlySet<string> = new Set([
    "erasure-record-invalid",
    "erasure-record-unmatched",
    "claim-erased",
    "erasure-of-financial-claim",
  ]);
  let policy!: HybridPolicy;
  let pqSigner!: ReturnType<typeof pemPqSigner>;
  let ready = false;

  function arm(): boolean {
    if (!requirePositiveRuntime()) return false;
    if (ready) return true;
    const pq = mlDsa87Pair();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "erasure-verified-index",
      receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    if (!created.ok) throw new Error(created.code);
    policy = created.policy;
    pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    ready = true;
    return true;
  }

  function classic(nonce: string, ref: string): SignedReceipt {
    return signReceipt(spend(nonce.padEnd(16, "-"), ref, T0 + 1_000), issuer.privateKeyPem, issuer.publicKeyPem);
  }

  /** The issued form the checkpoint commits to, and the holder's presentation to AUD. */
  function blinded(nonce: string, ref: string): { issued: SignedReceipt; presentation: SignedReceipt } {
    const body = spend(nonce.padEnd(16, "-"), ref, T0 + 1_000);
    const bundle = signBlindedReceipt(body, issuerSigner, holder.publicKeyPem);
    const presented = presentBlindedReceipt(bundle.issued, bundle.disclosures, holderSigner, { aud: AUD });
    return { issued: asSigned(bundle.issued, issuer.publicKeyPem, body), presentation: asSigned(presented, issuer.publicKeyPem, body) };
  }

  /** The same object with a later presented timestampMs. The signed bytes, and so the hash, are unchanged. */
  function retimed(receipt: SignedReceipt): SignedReceipt {
    return { ...receipt, claims: { ...receipt.claims, timestampMs: T0 + 3_000 } };
  }

  /** A valid record for the receipt: erasedAtMs is after its signed timestamp and before the presented one. */
  function recordFor(receipt: SignedReceipt): ErasureRecord {
    const hash = receiptHash(receipt);
    return signErasureRecord(
      {
        receiptHashes: [hash],
        claims: [{ receiptHash: hash, claims: ["payer"] }],
        erasedAtMs: T0 + 2_000,
        basis: "subject-request",
        signer: keyThumbprint(issuer.publicKeyPem),
      },
      issuerSigner,
      pqSigner,
    );
  }

  function evidence(subject: SignedReceipt) {
    const rail = generateExtractKeys();
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
        settlements: [
          {
            ref: subject.claims.x402PaymentRef as string,
            amount: "10",
            currency: "USD",
            timestampMs: T0 + 1_000,
            beneficiary: "payee-1",
          },
        ],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [subject], T0, T0 + 10_000, null),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const trust = {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: T0,
      windowEndMs: T0 + 10_000,
    };
    return { extract, checkpoint, trust };
  }

  /** `subject` is what the issuer signed; `presented` is what the caller hands over. */
  function singleInput(subject: SignedReceipt, presented: SignedReceipt, audience?: string): Record<string, unknown> {
    const { extract, checkpoint, trust } = evidence(subject);
    return {
      receipts: [presented],
      checkpoints: [checkpoint],
      extract,
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      ...(audience === undefined ? {} : { presentationAudience: audience }),
      trustedNowMs: T0 + 100_000,
    };
  }

  /** The same receipt as the one window of a run. */
  function windowInput(subject: SignedReceipt, presented: SignedReceipt, audience?: string): Record<string, unknown> {
    const { extract, checkpoint, trust } = evidence(subject);
    return {
      windows: [{ receipts: [presented], checkpoints: [checkpoint], extract }],
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      ...(audience === undefined ? {} : { presentationAudience: audience }),
      trustedNowMs: T0 + 100_000,
    };
  }

  function withRecord(input: Record<string, unknown>, record: ErasureRecord): Record<string, unknown> {
    return { ...input, erasureRecords: [record], erasurePolicy: policy };
  }

  /** Every place a code can sit: the report, its windows, findings and warnings. */
  function countOf(report: AuditReport | WindowsReport, code: string): number {
    const reports: Array<{ findings: { code: string }[]; warnings: { code: string }[] }> = [report];
    if ("windows" in report) reports.push(...report.windows);
    return reports.flatMap((item) => [...item.findings, ...item.warnings]).filter((item) => item.code === code).length;
  }

  /** The receipt's own findings and warnings: everything that is not about an erasure record. */
  function ownFindings(report: AuditReport | WindowsReport): string[] {
    const reports: Array<{ findings: AuditReport["findings"]; warnings: AuditReport["warnings"] }> = [];
    if ("windows" in report) reports.push(...report.windows);
    reports.push(report);
    return reports
      .flatMap((item) => [...item.findings, ...item.warnings])
      .filter((item) => !ERASURE_CODES.has(item.code))
      .map((item) => `${item.code}|${item.id}|${item.severity ?? ""}|${item.detail}`);
  }

  function assertMatched(report: AuditReport | WindowsReport): void {
    assert.equal(countOf(report, "erasure-record-unmatched"), 0);
    assert.equal(countOf(report, "erasure-record-invalid"), 0);
    assert.equal(report.ok, true);
  }

  /** The record is unmatched; the refusal of the receipt is what it was without the record. */
  function assertNotIndexed(report: AuditReport | WindowsReport, without: AuditReport | WindowsReport): void {
    assert.equal(countOf(report, "erasure-record-unmatched"), 1);
    assert.equal(countOf(report, "erasure-record-invalid"), 0);
    assert.equal(report.guarantee, "conditional");
    assert.equal(report.ok, false);
    assert.equal(ownFindings(without).some((line) => line.startsWith("receipt-chain-break|")), true);
    assert.deepEqual(ownFindings(report), ownFindings(without));
  }

  it("matches a receipt that verifies under the issuer pin in a single audit", () => {
    if (!arm()) return;
    const receipt = classic("n-pin-kept-one", "ref-pin-kept-one");
    assertMatched(audit(withRecord(singleInput(receipt, receipt), recordFor(receipt)) as never));
  });

  it("does not match a receipt whose presented timestamp fails verification in a single audit", () => {
    if (!arm()) return;
    const receipt = classic("n-pin-retimed-one", "ref-pin-retimed-one");
    const input = singleInput(receipt, retimed(receipt));
    assertNotIndexed(audit(withRecord(input, recordFor(receipt)) as never), audit(input as never));
  });

  it("matches a receipt that verifies under the issuer pin in a window run", () => {
    if (!arm()) return;
    const receipt = classic("n-pin-kept-win", "ref-pin-kept-win");
    assertMatched(auditWindows(withRecord(windowInput(receipt, receipt), recordFor(receipt)) as never));
  });

  it("does not match a receipt whose presented timestamp fails verification in a window run", () => {
    if (!arm()) return;
    const receipt = classic("n-pin-retimed-win", "ref-pin-retimed-win");
    const input = windowInput(receipt, retimed(receipt));
    assertNotIndexed(auditWindows(withRecord(input, recordFor(receipt)) as never), auditWindows(input as never));
  });

  it("matches a blinded presentation verified for its audience in a single audit", () => {
    if (!arm()) return;
    const { issued, presentation } = blinded("n-blind-kept-one", "ref-blind-kept-one");
    assertMatched(audit(withRecord(singleInput(issued, presentation, AUD), recordFor(presentation)) as never));
  });

  it("does not match a refused blinded presentation in a single audit", () => {
    if (!arm()) return;
    const { issued, presentation } = blinded("n-blind-refused-one", "ref-blind-refused-one");
    const input = singleInput(issued, retimed(presentation), OTHER_AUD);
    assertNotIndexed(audit(withRecord(input, recordFor(presentation)) as never), audit(input as never));
  });

  it("matches a blinded presentation verified for its audience in a window run", () => {
    if (!arm()) return;
    const { issued, presentation } = blinded("n-blind-kept-win", "ref-blind-kept-win");
    assertMatched(auditWindows(withRecord(windowInput(issued, presentation, AUD), recordFor(presentation)) as never));
  });

  it("does not match a refused blinded presentation in a window run", () => {
    if (!arm()) return;
    const { issued, presentation } = blinded("n-blind-refused-win", "ref-blind-refused-win");
    const input = windowInput(issued, retimed(presentation), OTHER_AUD);
    assertNotIndexed(auditWindows(withRecord(input, recordFor(presentation)) as never), auditWindows(input as never));
  });
});

/**
 * The caller's object holds the signed claims as its own `claims` data, which is what
 * verification reads. Every later [[Get]] of `claims` answers with another claim set, so a
 * decision that read the presented object again would see the other value. The signed
 * value decides in both directions: a presented value later than the signed one, and earlier.
 */
describe("erasure decisions read the signed values verification kept", () => {
  const issuer = ed25519Pair();
  const holder = ed25519Pair();
  const issuerSigner = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
  const holderSigner = pemSigner(holder.privateKeyPem, holder.publicKeyPem);
  const APIS = ["audit", "auditWindows"] as const;
  type Api = (typeof APIS)[number];
  type Report = AuditReport | WindowsReport;
  type Item = { code: string; id: string; detail: string };
  const END = T0 + 10_000;
  const CLOCK = T0 + 100_000;
  /** The signed timestampMs of the classic receipts below. */
  const SIGNED_TS = T0 + 5_000;
  /** Erasure time of the retention cases. */
  const ERASED = T0 + 30_000;
  /** A signed retention later than ERASED: a financial erasure is premature. */
  const KEPT_UNTIL = T0 + 50_000;
  /** A signed retention at or before ERASED: a financial erasure is allowed. */
  const ENDED_AT = T0 + 20_000;
  const ERASURE_CODES: ReadonlySet<string> = new Set([
    "erasure-record-invalid",
    "erasure-record-unmatched",
    "claim-erased",
    "erasure-of-financial-claim",
  ]);
  let policy!: HybridPolicy;
  let pqSigner!: ReturnType<typeof pemPqSigner>;
  let ready = false;

  function arm(): boolean {
    if (!requirePositiveRuntime()) return false;
    if (ready) return true;
    const pq = mlDsa87Pair();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "erasure-signed-values",
      receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    if (!created.ok) throw new Error(created.code);
    policy = created.policy;
    pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    ready = true;
    return true;
  }

  /** Verification reads the own `claims` descriptor, the signed set. Every [[Get]] of `claims` answers `shown`. */
  function presenting<T extends object>(signed: T, shown: object): T {
    return new Proxy(signed, {
      get(target, key, receiver) {
        return key === "claims" ? shown : Reflect.get(target, key, receiver);
      },
    });
  }

  /** The checkpoint presented with other values for some claims. `undefined` leaves the claim out. */
  function shownCheckpoint(checkpoint: SignedCheckpoint, over: Record<string, number | undefined>): SignedCheckpoint {
    const shown: Record<string, unknown> = { ...checkpoint.claims };
    for (const [key, value] of Object.entries(over)) {
      if (value === undefined) delete shown[key];
      else shown[key] = value;
    }
    return presenting(checkpoint, shown);
  }

  /** The receipt presented with another timestampMs. */
  function shownReceipt(receipt: SignedReceipt, timestampMs: number): SignedReceipt {
    return presenting(receipt, { ...receipt.claims, timestampMs });
  }

  function classic(nonce: string, timestampMs = SIGNED_TS): SignedReceipt {
    return signReceipt(spend(nonce.padEnd(16, "-"), `ref-${nonce}`, timestampMs), issuer.privateKeyPem, issuer.publicKeyPem);
  }

  /**
   * A presentation for AUD with `amount` undisclosed, and the issued form the checkpoint commits to.
   * A blinded ref must not contain the nonce, so the ref is passed apart from it.
   */
  function hiddenAmount(
    nonce: string,
    ref: string,
    outcome: SpendReceiptClaims["outcome"],
  ): { issued: SignedReceipt; presentation: SignedReceipt } {
    const body: SpendReceiptClaims = { ...spend(nonce.padEnd(16, "-"), ref, T0 + 1_000), outcome };
    const bundle = signBlindedReceipt(body, issuerSigner, holder.publicKeyPem);
    const shown = bundle.disclosures.filter((item) => disclosureKey(item) !== RECEIPT_CLAIM.amount);
    const presented = presentBlindedReceipt(bundle.issued, shown, holderSigner, { aud: AUD });
    return {
      issued: asSigned(bundle.issued, issuer.publicKeyPem, body),
      presentation: asSigned(presented, issuer.publicKeyPem, body),
    };
  }

  function checkpointOver(
    receipt: SignedReceipt,
    signed: { startMs?: number; endMs?: number; retentionUntilMs?: number },
  ): SignedCheckpoint {
    const claims = buildCheckpointClaims(1, [receipt], signed.startMs ?? T0, signed.endMs ?? END, null);
    const withRetention = signed.retentionUntilMs === undefined ? claims : { ...claims, retentionUntilMs: signed.retentionUntilMs };
    return signCheckpoint(withRetention, issuer.privateKeyPem, issuer.publicKeyPem);
  }

  function erasure(
    hash: string,
    names: string[],
    erasedAtMs: number,
    basis: "subject-request" | "retention-ended" = "subject-request",
  ): ErasureRecord {
    return signErasureRecord(
      {
        receiptHashes: [hash],
        claims: [{ receiptHash: hash, claims: names }],
        erasedAtMs,
        basis,
        signer: keyThumbprint(issuer.publicKeyPem),
      },
      issuerSigner,
      pqSigner,
    );
  }

  /**
   * One rail extract per scenario, so a run with the record and a run without it see the
   * same evidence. `ref` null is an extract with no settlement row.
   */
  function scenario(
    receipt: SignedReceipt,
    checkpoint: SignedCheckpoint,
    ref: string | null,
    audience?: string,
  ): (api: Api, record?: ErasureRecord) => Report {
    const rail = generateExtractKeys();
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: END,
        settlements:
          ref === null ? [] : [{ ref, amount: "10", currency: "USD", timestampMs: T0 + 1_000, beneficiary: "payee-1" }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const trust = { publicKeyPem: rail.publicKeyPem, accountId: "acct-1", railId: "mock-rail", windowStartMs: T0, windowEndMs: END };
    return (api, record) => {
      const shared = {
        trust,
        issuerTrust: { publicKeyPem: issuer.publicKeyPem },
        trustedNowMs: CLOCK,
        ...(audience === undefined ? {} : { presentationAudience: audience }),
        ...(record === undefined ? {} : { erasureRecords: [record], erasurePolicy: policy }),
      };
      if (api === "audit") return audit({ ...shared, receipts: [receipt], checkpoints: [checkpoint], extract } as never);
      return auditWindows({ ...shared, windows: [{ receipts: [receipt], checkpoints: [checkpoint], extract }] } as never);
    };
  }

  /** A receipt that follows `prev` on the issuer chain. Its ref and nonce are its own. */
  function chained(nonce: string, prev: string): SignedReceipt {
    return signReceipt(
      { ...spend(nonce.padEnd(16, "-"), `ref-${nonce}`, SIGNED_TS), prevReceiptHash: prev },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  }

  /**
   * Several receipts, one checkpoint, and one settlement row per ref.
   * Chain order is the prevReceiptHash links [[Get]] sees, not the verified bytes.
   */
  function scenarioPair(
    receipts: readonly SignedReceipt[],
    checkpoint: SignedCheckpoint,
    refs: readonly string[],
  ): (api: Api, record?: ErasureRecord) => Report {
    const rail = generateExtractKeys();
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: END,
        settlements: refs.map((ref) => ({
          ref,
          amount: "10",
          currency: "USD",
          timestampMs: T0 + 1_000,
          beneficiary: "payee-1",
        })),
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const trust = {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: T0,
      windowEndMs: END,
    };
    return (api, record) => {
      const shared = {
        trust,
        issuerTrust: { publicKeyPem: issuer.publicKeyPem },
        trustedNowMs: CLOCK,
        ...(record === undefined ? {} : { erasureRecords: [record], erasurePolicy: policy }),
      };
      const window = { receipts: [...receipts], checkpoints: [checkpoint], extract };
      if (api === "audit") return audit({ ...shared, ...window } as never);
      return auditWindows({ ...shared, windows: [window] } as never);
    };
  }

  /** Every finding and warning of the report and of its windows. */
  function itemsOf(report: Report): Item[] {
    const reports: Array<{ findings: Item[]; warnings: Item[] }> = [report];
    if ("windows" in report) reports.push(...report.windows);
    return reports.flatMap((item) => [...item.findings, ...item.warnings]);
  }

  function coded(report: Report, code: string): Item[] {
    return itemsOf(report).filter((item) => item.code === code);
  }

  /** What the checks other than the erasure review said. */
  function oldFindings(report: Report): string[] {
    return itemsOf(report)
      .filter((item) => !ERASURE_CODES.has(item.code))
      .map((item) => `${item.code}|${item.id}|${item.detail}`);
  }

  function assertOnly(report: Report, code: string, id: string, detail: string): void {
    const erasureItems = itemsOf(report).filter((item) => ERASURE_CODES.has(item.code));
    assert.deepEqual(
      erasureItems.map((item) => `${item.code}|${item.id}|${item.detail}`),
      [`${code}|${id}|${detail}`],
    );
    assert.equal(report.ok, false);
  }

  function assertNoErasureFinding(report: Report): void {
    assert.deepEqual(itemsOf(report).filter((item) => ERASURE_CODES.has(item.code)), []);
  }

  /**
   * A visible amount erased at ERASED, against a checkpoint whose signed retention is `until`.
   * `until` undefined signs no retention.
   */
  function visibleAmount(
    api: Api,
    until: number | undefined,
    shown: Record<string, number | undefined>,
    basis: "subject-request" | "retention-ended" = "subject-request",
  ): { report: Report; hash: string } {
    const receipt = classic("sv-amount");
    const checkpoint = checkpointOver(receipt, { retentionUntilMs: until });
    const hash = receiptHash(receipt);
    const run = scenario(receipt, shownCheckpoint(checkpoint, shown), "ref-sv-amount");
    return { report: run(api, erasure(hash, ["amount"], ERASED, basis)), hash };
  }

  /** A visible payer erased at `erasedAtMs`, from a receipt presented with timestampMs `shownTs`. */
  function receiptTime(api: Api, erasedAtMs: number, shownTs: number): { report: Report; hash: string } {
    const receipt = classic("sv-time");
    const hash = receiptHash(receipt);
    const run = scenario(shownReceipt(receipt, shownTs), checkpointOver(receipt, {}), "ref-sv-time");
    return { report: run(api, erasure(hash, ["payer"], erasedAtMs)), hash };
  }

  /**
   * A visible payer erased at ERASED with basis retention-ended, against a signed retention `until`.
   * `until` undefined signs no retention.
   */
  function retentionEnded(
    api: Api,
    until: number | undefined,
    shown: Record<string, number | undefined>,
  ): { report: Report; hash: string } {
    const receipt = classic("sv-basis");
    const checkpoint = checkpointOver(receipt, { retentionUntilMs: until });
    const hash = receiptHash(receipt);
    const run = scenario(receipt, shownCheckpoint(checkpoint, shown), "ref-sv-basis");
    return { report: run(api, erasure(hash, ["payer"], ERASED, "retention-ended")), hash };
  }

  /**
   * A visible amount erased at ERASED after a signed retention ENDED_AT, with the receipt and
   * the checkpoint window given separately. The run without the record is returned beside it.
   */
  function windowed(
    api: Api,
    receipt: SignedReceipt,
    presented: SignedReceipt,
    signed: { startMs?: number; endMs?: number },
    shown: Record<string, number | undefined>,
  ): { report: Report; without: Report; hash: string } {
    const checkpoint = checkpointOver(receipt, { ...signed, retentionUntilMs: ENDED_AT });
    const hash = receiptHash(receipt);
    const run = scenario(presented, shownCheckpoint(checkpoint, shown), receipt.claims.x402PaymentRef as string);
    return { report: run(api, erasure(hash, ["amount"], ERASED)), without: run(api), hash };
  }

  /**
   * A blinded receipt with amount undisclosed, erased at ERASED, against a signed retention `until`.
   * `until` undefined signs no retention.
   */
  function hidden(
    api: Api,
    outcome: SpendReceiptClaims["outcome"],
    until: number | undefined,
    shown: Record<string, number | undefined>,
  ): { report: Report; hash: string } {
    const ref = `rail-ref-${outcome}`;
    const { issued, presentation } = hiddenAmount(`sv-hidden-${outcome}`, ref, outcome);
    const checkpoint = checkpointOver(issued, { retentionUntilMs: until });
    const hash = receiptHash(issued);
    const run = scenario(presentation, shownCheckpoint(checkpoint, shown), outcome === "settled" ? ref : null, AUD);
    return { report: run(api, erasure(hash, ["amount"], ERASED)), hash };
  }

  function premature(hash: string, until: number): string {
    return `receipt ${hash} claim amount erasedAtMs ${ERASED} before retentionUntilMs ${until}`;
  }

  function unsigned(hash: string): string {
    return `receipt ${hash} claim amount erasedAtMs ${ERASED} no retentionUntilMs is signed`;
  }

  /** Own enumerable getters over the same values, each counting its calls. */
  function countedClaims(source: object): { claims: object; counts: Record<string, number> } {
    const counts: Record<string, number> = {};
    const claims = {};
    for (const [key, value] of Object.entries(source)) {
      counts[key] = 0;
      Object.defineProperty(claims, key, {
        enumerable: true,
        configurable: true,
        get: () => {
          counts[key] = (counts[key] ?? 0) + 1;
          return value;
        },
      });
    }
    return { claims, counts };
  }

  /** Each own descriptor read and each [[Get]] on the object itself, counted by name. */
  function countedObject<T extends object>(target: T): { object: T; counts: Record<string, number> } {
    const counts: Record<string, number> = {};
    const bump = (name: string): void => {
      counts[name] = (counts[name] ?? 0) + 1;
    };
    const object = new Proxy(target, {
      get(inner, key, receiver) {
        bump(`get ${String(key)}`);
        return Reflect.get(inner, key, receiver);
      },
      getOwnPropertyDescriptor(inner, key) {
        bump(`own ${String(key)}`);
        return Reflect.getOwnPropertyDescriptor(inner, key);
      },
    });
    return { object, counts };
  }

  for (const api of APIS) {
    it(`${api}: a financial erasure before the signed retention is refused when the presented retention is not later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = visibleAmount(api, KEPT_UNTIL, { retentionUntilMs: T0 + 20_000 });
      assertOnly(report, "erasure-of-financial-claim", hash, premature(hash, KEPT_UNTIL));
    });

    it(`${api}: a financial erasure at or after the signed retention is allowed when the presented retention is later than the erasure`, () => {
      if (!arm()) return;
      const { report } = visibleAmount(api, ENDED_AT, { retentionUntilMs: T0 + 40_000 });
      assertNoErasureFinding(report);
      assert.equal(report.ok, true);
    });

    it(`${api}: a financial erasure before the signed retention is refused, naming the signed retention, when the presented retention is later`, () => {
      if (!arm()) return;
      const { report, hash } = visibleAmount(api, KEPT_UNTIL, { retentionUntilMs: T0 + 60_000 });
      assertOnly(report, "erasure-of-financial-claim", hash, premature(hash, KEPT_UNTIL));
    });

    it(`${api}: a financial erasure at or after the signed retention is allowed when the presented retention is earlier`, () => {
      if (!arm()) return;
      const { report } = visibleAmount(api, ENDED_AT, { retentionUntilMs: T0 + 15_000 });
      assertNoErasureFinding(report);
      assert.equal(report.ok, true);
    });

    it(`${api}: a financial erasure before the signed retention is refused, naming the signed retention, when the presented retention is absent`, () => {
      if (!arm()) return;
      const { report, hash } = visibleAmount(api, KEPT_UNTIL, { retentionUntilMs: undefined });
      assertOnly(report, "erasure-of-financial-claim", hash, premature(hash, KEPT_UNTIL));
    });

    it(`${api}: a financial erasure at or after the signed retention is allowed when the presented retention is absent`, () => {
      if (!arm()) return;
      const { report } = visibleAmount(api, ENDED_AT, { retentionUntilMs: undefined });
      assertNoErasureFinding(report);
      assert.equal(report.ok, true);
    });

    it(`${api}: a financial erasure with no signed retention is refused when the presented retention is not later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = visibleAmount(api, undefined, { retentionUntilMs: T0 + 20_000 });
      assertOnly(report, "erasure-of-financial-claim", hash, unsigned(hash));
    });

    it(`${api}: a financial erasure with no signed retention is refused, saying none is signed, when the presented retention is later`, () => {
      if (!arm()) return;
      const { report, hash } = visibleAmount(api, undefined, { retentionUntilMs: T0 + 60_000 });
      assertOnly(report, "erasure-of-financial-claim", hash, unsigned(hash));
    });

    it(`${api}: an erasure earlier than the signed receipt time is invalid when the presented time is not later than the erasure`, () => {
      if (!arm()) return;
      const erasedAtMs = T0 + 3_000;
      const { report, hash } = receiptTime(api, erasedAtMs, T0 + 2_000);
      assertOnly(report, "erasure-record-invalid", hash, `erasedAtMs ${erasedAtMs} is earlier than receipt ${hash} timestampMs ${SIGNED_TS}`);
    });

    it(`${api}: an erasure at or after the signed receipt time is valid when the presented time is later than the erasure`, () => {
      if (!arm()) return;
      const { report } = receiptTime(api, T0 + 6_000, T0 + 8_000);
      assertNoErasureFinding(report);
      assert.equal(report.ok, true);
    });

    it(`${api}: an erasure earlier than the signed receipt time is invalid, naming the signed time, when the presented time is later`, () => {
      if (!arm()) return;
      const erasedAtMs = T0 + 3_000;
      const { report, hash } = receiptTime(api, erasedAtMs, T0 + 8_000);
      assertOnly(report, "erasure-record-invalid", hash, `erasedAtMs ${erasedAtMs} is earlier than receipt ${hash} timestampMs ${SIGNED_TS}`);
    });

    it(`${api}: an erasure at or after the signed receipt time is valid when the presented time is earlier`, () => {
      if (!arm()) return;
      const { report } = receiptTime(api, T0 + 6_000, T0 + 2_000);
      assertNoErasureFinding(report);
      assert.equal(report.ok, true);
    });

    it(`${api}: basis retention-ended before the signed retention is invalid when the presented retention is not later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = retentionEnded(api, KEPT_UNTIL, { retentionUntilMs: T0 + 20_000 });
      assertOnly(report, "erasure-record-invalid", hash, `basis retention-ended erasedAtMs ${ERASED} is before retentionUntilMs ${KEPT_UNTIL}`);
    });

    it(`${api}: basis retention-ended at or after the signed retention is valid when the presented retention is later than the erasure`, () => {
      if (!arm()) return;
      const { report } = retentionEnded(api, ENDED_AT, { retentionUntilMs: T0 + 40_000 });
      assertNoErasureFinding(report);
      assert.equal(report.ok, true);
    });

    it(`${api}: basis retention-ended before the signed retention is invalid, naming the signed retention, when the presented retention is later`, () => {
      if (!arm()) return;
      const { report, hash } = retentionEnded(api, KEPT_UNTIL, { retentionUntilMs: T0 + 60_000 });
      assertOnly(report, "erasure-record-invalid", hash, `basis retention-ended erasedAtMs ${ERASED} is before retentionUntilMs ${KEPT_UNTIL}`);
    });

    it(`${api}: basis retention-ended at or after the signed retention is valid when the presented retention is earlier`, () => {
      if (!arm()) return;
      const { report } = retentionEnded(api, ENDED_AT, { retentionUntilMs: T0 + 15_000 });
      assertNoErasureFinding(report);
      assert.equal(report.ok, true);
    });

    it(`${api}: basis retention-ended before the signed retention is invalid, naming the signed retention, when the presented retention is absent`, () => {
      if (!arm()) return;
      const { report, hash } = retentionEnded(api, KEPT_UNTIL, { retentionUntilMs: undefined });
      assertOnly(report, "erasure-record-invalid", hash, `basis retention-ended erasedAtMs ${ERASED} is before retentionUntilMs ${KEPT_UNTIL}`);
    });

    it(`${api}: basis retention-ended at or after the signed retention is valid when the presented retention is absent`, () => {
      if (!arm()) return;
      const { report } = retentionEnded(api, ENDED_AT, { retentionUntilMs: undefined });
      assertNoErasureFinding(report);
      assert.equal(report.ok, true);
    });

    it(`${api}: basis retention-ended with no signed retention is invalid when the presented retention is not later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = retentionEnded(api, undefined, { retentionUntilMs: T0 + 20_000 });
      assertOnly(report, "erasure-record-invalid", hash, `basis retention-ended erasedAtMs ${ERASED} has no signed retentionUntilMs`);
    });

    it(`${api}: basis retention-ended with no signed retention is invalid, saying none is signed, when the presented retention is later`, () => {
      if (!arm()) return;
      const { report, hash } = retentionEnded(api, undefined, { retentionUntilMs: T0 + 60_000 });
      assertOnly(report, "erasure-record-invalid", hash, `basis retention-ended erasedAtMs ${ERASED} has no signed retentionUntilMs`);
    });

    it(`${api}: basis retention-ended on a financial claim with no signed retention is invalid, not a financial finding, when the presented retention is not later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = visibleAmount(api, undefined, { retentionUntilMs: T0 + 20_000 }, "retention-ended");
      assertOnly(report, "erasure-record-invalid", hash, `basis retention-ended erasedAtMs ${ERASED} has no signed retentionUntilMs`);
    });

    it(`${api}: basis retention-ended on a financial claim at or after the signed retention is allowed when the presented retention is later than the erasure`, () => {
      if (!arm()) return;
      const { report } = visibleAmount(api, ENDED_AT, { retentionUntilMs: T0 + 40_000 }, "retention-ended");
      assertNoErasureFinding(report);
      assert.equal(report.ok, true);
    });

    it(`${api}: a signed startMs after the receipt leaves no signed retention, although the presented startMs holds the receipt`, () => {
      if (!arm()) return;
      const receipt = classic("sv-start");
      const { report, hash } = windowed(api, receipt, receipt, { startMs: T0 + 6_000 }, { startMs: T0 });
      assertOnly(report, "erasure-of-financial-claim", hash, unsigned(hash));
    });

    it(`${api}: a signed startMs that holds the receipt gives the signed retention, although the presented startMs does not`, () => {
      if (!arm()) return;
      const receipt = classic("sv-start");
      const { report, without } = windowed(api, receipt, receipt, {}, { startMs: T0 + 6_000 });
      assertNoErasureFinding(report);
      assert.deepEqual(oldFindings(report), oldFindings(without));
    });

    it(`${api}: a signed endMs at the receipt leaves no signed retention, although the presented endMs holds the receipt`, () => {
      if (!arm()) return;
      const receipt = classic("sv-end");
      const { report, hash } = windowed(api, receipt, receipt, { endMs: SIGNED_TS }, { endMs: END });
      assertOnly(report, "erasure-of-financial-claim", hash, unsigned(hash));
    });

    it(`${api}: a signed endMs that holds the receipt gives the signed retention, although the presented endMs does not`, () => {
      if (!arm()) return;
      const receipt = classic("sv-end");
      const { report, without } = windowed(api, receipt, receipt, {}, { endMs: SIGNED_TS });
      assertNoErasureFinding(report);
      assert.deepEqual(oldFindings(report), oldFindings(without));
    });

    it(`${api}: a signed receipt time outside the signed window leaves no signed retention, although the presented time is inside`, () => {
      if (!arm()) return;
      const receipt = classic("sv-lookup", T0 + 12_000);
      const { report, hash } = windowed(api, receipt, shownReceipt(receipt, SIGNED_TS), {}, {});
      assertOnly(report, "erasure-of-financial-claim", hash, unsigned(hash));
    });

    it(`${api}: a signed receipt time inside the signed window gives the signed retention, although the presented time is outside`, () => {
      if (!arm()) return;
      const receipt = classic("sv-lookup");
      const { report, without } = windowed(api, receipt, shownReceipt(receipt, T0 + 12_000), {}, {});
      assertNoErasureFinding(report);
      assert.deepEqual(oldFindings(report), oldFindings(without));
    });

    it(`${api}: a hidden amount erased before the signed retention is refused, not claim-erased, when the presented retention is not later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = hidden(api, "settled", KEPT_UNTIL, { retentionUntilMs: T0 + 20_000 });
      assertOnly(report, "erasure-of-financial-claim", hash, premature(hash, KEPT_UNTIL));
      assert.equal(coded(report, "disclosure-absent").length, 0);
    });

    it(`${api}: a hidden amount erased at or after the signed retention is claim-erased when the presented retention is later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = hidden(api, "settled", ENDED_AT, { retentionUntilMs: T0 + 40_000 });
      assert.deepEqual(
        coded(report, "claim-erased").map((item) => `${item.id}|${item.detail}`),
        [
          `${hash}|receipt ${hash} claim amount basis subject-request; step 8 match was not run`,
          `${hash}|receipt ${hash} claim amount basis subject-request; totals was not run`,
        ],
      );
      assert.equal(coded(report, "erasure-of-financial-claim").length, 0);
      assert.equal(coded(report, "disclosure-absent").length, 0);
      assert.equal(report.ok, true);
      assert.equal(report.guarantee, "conditional");
    });

    it(`${api}: a hidden amount with no signed retention is refused, not claim-erased, when the presented retention is not later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = hidden(api, "settled", undefined, { retentionUntilMs: T0 + 20_000 });
      assertOnly(report, "erasure-of-financial-claim", hash, unsigned(hash));
      assert.equal(coded(report, "disclosure-absent").length, 0);
    });

    it(`${api}: an aborted hidden amount erased before the signed retention is not claim-erased for totals when the presented retention is not later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = hidden(api, "aborted", KEPT_UNTIL, { retentionUntilMs: T0 + 20_000 });
      assertOnly(report, "erasure-of-financial-claim", hash, premature(hash, KEPT_UNTIL));
    });

    it(`${api}: an aborted hidden amount erased at or after the signed retention is claim-erased for totals when the presented retention is later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = hidden(api, "aborted", ENDED_AT, { retentionUntilMs: T0 + 40_000 });
      assert.deepEqual(
        coded(report, "claim-erased").map((item) => `${item.id}|${item.detail}`),
        [`${hash}|receipt ${hash} claim amount basis subject-request; totals was not run`],
      );
      assert.equal(coded(report, "erasure-of-financial-claim").length, 0);
      assert.equal(report.ok, true);
      assert.equal(report.guarantee, "conditional");
    });

    it(`${api}: an aborted hidden amount with no signed retention is not claim-erased for totals when the presented retention is not later than the erasure`, () => {
      if (!arm()) return;
      const { report, hash } = hidden(api, "aborted", undefined, { retentionUntilMs: T0 + 20_000 });
      assertOnly(report, "erasure-of-financial-claim", hash, unsigned(hash));
    });

    it(`${api}: the erasure review reads no presented receipt claim`, () => {
      if (!arm()) return;
      const receipt = classic("sv-reads-receipt");
      const checkpoint = checkpointOver(receipt, { retentionUntilMs: ENDED_AT });
      const record = erasure(receiptHash(receipt), ["amount"], ERASED);
      const runWith = (withRecord: boolean): Record<string, number> => {
        const counted = countedClaims(receipt.claims);
        const run = scenario({ ...receipt, claims: counted.claims } as SignedReceipt, checkpoint, "ref-sv-reads-receipt");
        const report = run(api, withRecord ? record : undefined);
        assert.equal(report.ok, true, JSON.stringify(itemsOf(report)));
        return counted.counts;
      };
      assert.deepEqual(runWith(true), runWith(false));
    });

    it(`${api}: the erasure review reads no presented checkpoint field and verifies no checkpoint again`, () => {
      if (!arm()) return;
      const receipt = classic("sv-reads-checkpoint");
      const checkpoint = checkpointOver(receipt, { retentionUntilMs: ENDED_AT });
      const record = erasure(receiptHash(receipt), ["amount"], ERASED);
      const runWith = (withRecord: boolean): { claims: Record<string, number>; object: Record<string, number> } => {
        const counted = countedClaims(checkpoint.claims);
        const outer = countedObject({ ...checkpoint, claims: counted.claims } as SignedCheckpoint);
        const run = scenario(receipt, outer.object, "ref-sv-reads-checkpoint");
        const report = run(api, withRecord ? record : undefined);
        assert.equal(report.ok, true, JSON.stringify(itemsOf(report)));
        return { claims: counted.counts, object: outer.counts };
      };
      assert.deepEqual(runWith(true), runWith(false));
    });
  }

  // A block, not a nested describe. Node's JUnit reporter counts the child
  // suite in the parent suite's tests attribute, so the attribute sum is one
  // higher than the <testcase> elements and the implementation-status gate
  // refuses the run. These cases stay in the parent suite: signed values as
  // own, single, and order-free.
  {
    /** The erasure time of the round-trip cases: between the two signed retentions below. */
    const E28 = T0 + 28_000;
    const R15 = T0 + 15_000;
    const R46 = T0 + 46_000;

    /** Erasure findings, and window-coverage only where the erasure review names the receipt. */
    function erasureItems(report: Report, hash: string): string[] {
      return itemsOf(report)
        .filter((item) => ERASURE_CODES.has(item.code) || (item.code === "window-coverage" && item.id === hash))
        .map((item) => `${item.code}|${item.id}|${item.detail}`)
        .sort();
    }

    function malformed(report: Report): string[] {
      return coded(report, "presented-object-malformed").map((item) => `${item.code}|${item.id}|${item.detail}`);
    }

    /** Names only on Object.prototype while `run` runs, set by assignment as a polluted realm would; removed after. */
    function withInheritedNames<T>(values: Record<string, unknown>, run: () => T): T {
      const proto = Object.prototype as Record<string, unknown>;
      for (const [key, value] of Object.entries(values)) proto[key] = value;
      try {
        return run();
      } finally {
        for (const key of Object.keys(values)) delete proto[key];
      }
    }

    /** A rail extract with one settlement for `ref` and a run over the given checkpoints. */
    function scenarioOver(
      receipt: SignedReceipt,
      checkpoints: readonly SignedCheckpoint[],
      ref: string,
      anchor?: SignedCheckpoint,
    ): (api: Api, record?: ErasureRecord) => Report {
      const rail = generateExtractKeys();
      const extract = signRailExtract(
        {
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: T0,
          windowEndMs: END,
          settlements: [{ ref, amount: "10", currency: "USD", timestampMs: T0 + 1_000, beneficiary: "payee-1" }],
        },
        rail.privateKeyPem,
        rail.publicKeyPem,
      );
      const trust = { publicKeyPem: rail.publicKeyPem, accountId: "acct-1", railId: "mock-rail", windowStartMs: T0, windowEndMs: END };
      return (api, record) => {
        const shared = {
          trust,
          issuerTrust: { publicKeyPem: issuer.publicKeyPem },
          trustedNowMs: CLOCK,
          ...(anchor === undefined ? {} : { anchorCheckpoint: anchor }),
          ...(record === undefined ? {} : { erasureRecords: [record], erasurePolicy: policy }),
        };
        const window = { receipts: [receipt], checkpoints: [...checkpoints], extract };
        if (api === "audit") return audit({ ...shared, ...window } as never);
        return auditWindows({ ...shared, windows: [window] } as never);
      };
    }

    /** A receipt, its checkpoint (signed retention `until`, none when undefined) and a record, all signed now; `run` audits them later. */
    function builtBefore(
      nonce: string,
      until: number | undefined,
      names: string[],
      erasedAtMs: number,
      basis: "subject-request" | "retention-ended" = "subject-request",
    ): { hash: string; run: (api: Api) => Report } {
      const receipt = classic(nonce);
      const hash = receiptHash(receipt);
      const audited = scenario(receipt, checkpointOver(receipt, { retentionUntilMs: until }), `ref-${nonce}`);
      const record = erasure(hash, names, erasedAtMs, basis);
      return { hash, run: (api) => audited(api, record) };
    }

    type Reader = "callback" | "direct" | "other";

    /** Which code reads a checkpoint descriptor: a pin verification through the attestation helper, a direct one, or neither. */
    function readerNow(): Reader {
      const limit = Error.stackTraceLimit;
      Error.stackTraceLimit = 64;
      const stack = new Error().stack ?? "";
      Error.stackTraceLimit = limit;
      if (!stack.includes("verifyCheckpointUnderPin")) return "other";
      return stack.includes("checkpointAttestedByPins") ? "callback" : "direct";
    }

    /**
     * One checkpoint object whose own `coseHex` and `claims` descriptors answer `later` when
     * `useLater` says so and `first` otherwise. `pinReads` counts the pin verifications so far,
     * this one included. The counts of each reader are returned beside it.
     */
    function switching(
      first: SignedCheckpoint,
      later: SignedCheckpoint,
      useLater: (reader: Reader, pinReads: number) => boolean,
    ): { checkpoint: SignedCheckpoint; reads: Record<Reader, number> } {
      const reads: Record<Reader, number> = { callback: 0, direct: 0, other: 0 };
      let current = first;
      const checkpoint = new Proxy({ ...first } as SignedCheckpoint, {
        getOwnPropertyDescriptor(target, key) {
          if (key === "coseHex") {
            const reader = readerNow();
            reads[reader] += 1;
            current = useLater(reader, reads.callback + reads.direct) ? later : first;
          }
          if (key === "coseHex" || key === "claims") {
            return { value: current[key], writable: true, enumerable: true, configurable: true };
          }
          return Reflect.getOwnPropertyDescriptor(target, key);
        },
      });
      return { checkpoint, reads };
    }

    function disagreed(epoch: number, startMs: number, first: string, later: string): string {
      return `presented-object-malformed|epoch-${epoch}|checkpoint epoch ${epoch} gave different signed values in one audit: startMs ${startMs} ${first}, then startMs ${startMs} ${later}`;
    }

    type ReceiptReader = "callback" | "direct" | "chain" | "other";

    /** Which code reads a receipt descriptor: attestation, the chain walk, the direct pin check, or neither. */
    function receiptReaderNow(): ReceiptReader {
      const limit = Error.stackTraceLimit;
      Error.stackTraceLimit = 80;
      const stack = new Error().stack ?? "";
      Error.stackTraceLimit = limit;
      if (!stack.includes("verifyReceiptUnderPin")) return "other";
      if (stack.includes("receiptAttestedByPins")) return "callback";
      if (stack.includes("receiptVerifiesForChain")) return "chain";
      return "direct";
    }

    /**
     * One receipt object whose descriptors answer `later` when `useLater` says so and `first`
     * otherwise. Verification reads `encoding` before `claims` and `coseHex`, so the switch is
     * armed on `encoding` and both later reads use it. Reads outside verification stay on `first`.
     */
    function switchingReceipt(
      first: SignedReceipt,
      later: SignedReceipt,
      useLater: (index: number, reader: ReceiptReader, seen: number) => boolean,
    ): { receipt: SignedReceipt; seq: ReceiptReader[] } {
      const seq: ReceiptReader[] = [];
      let armed = first;
      const receipt = new Proxy({ ...first } as SignedReceipt, {
        getOwnPropertyDescriptor(target, key) {
          const reader = receiptReaderNow();
          const inVerify = reader !== "other";
          if (key === "encoding" && inVerify) {
            seq.push(reader);
            const seen = seq.filter((item) => item === reader).length;
            armed = useLater(seq.length, reader, seen) ? later : first;
          }
          if (inVerify && (key === "encoding" || key === "coseHex" || key === "claims")) {
            return { value: armed[key], writable: true, enumerable: true, configurable: true };
          }
          return Reflect.getOwnPropertyDescriptor(target, key);
        },
      });
      return { receipt, seq };
    }

    const RECEIPT_READERS: ReceiptReader[] = ["callback", "callback", "direct", "callback", "chain"];

    function receiptDisagreed(first: string, other: string): string {
      return `presented-object-malformed|${first}|receipt ${first} gave different signed values in one audit: hash ${first}, then hash ${other}`;
    }

    /** Setters that would shrink the window and replace the retention, removed after `run`. */
    function withClaimSetters<T>(retentionUntilMs: number, run: () => T): T {
      const proto = Object.prototype as unknown as Record<string, PropertyDescriptor>;
      const poison: Record<string, number> = { retentionUntilMs, startMs: T0 + 9_000, endMs: T0 + 1_000 };
      for (const key of Object.keys(poison)) {
        Object.defineProperty(Object.prototype, key, {
          configurable: true,
          set() {
            Object.defineProperty(this, key, {
              value: poison[key],
              writable: true,
              enumerable: true,
              configurable: true,
            });
          },
        });
      }
      try {
        return run();
      } finally {
        for (const key of Object.keys(poison)) delete proto[key];
      }
    }

    /**
     * `Array.prototype[0]` for the length of `run`, then removed.
     * Deleting the index leaves `length` at 1, so the previous length is restored too.
     */
    function withArrayHead<T>(value: unknown, run: () => T): T {
      const proto = Array.prototype as unknown as Record<number, unknown> & { length: number };
      const previous = proto.length;
      proto[0] = value;
      try {
        return run();
      } finally {
        delete proto[0];
        proto.length = previous;
      }
    }

    it("restores Array.prototype.length after the prototype index is removed", () => {
      const proto = Array.prototype as unknown as Record<number, unknown> & { length: number };
      const previous = proto.length;
      try {
        withArrayHead("cedulon-length", () => {
          assert.equal(proto[0], "cedulon-length");
          assert.equal(proto.length >= 1, true);
        });
        assert.equal(proto.length, previous);
        assert.equal(proto[0], undefined);
      } finally {
        delete proto[0];
        proto.length = previous;
      }
    });

    for (const api of APIS) {
      // Item 1: a signed name the decoded claims do not hold is not read from a prototype.
      // Every artifact is signed before the names are inherited, so the signer never sees them.
      it(`${api}: a financial erasure with no signed retention is refused while Object.prototype holds an earlier retention`, () => {
        if (!arm()) return;
        const built = builtBefore("sv-proto-amount", undefined, ["amount"], ERASED);
        const report = withInheritedNames({ retentionUntilMs: T0 + 20_000, timestampMs: T0 + 1, outcome: "aborted" }, () => built.run(api));
        assertOnly(report, "erasure-of-financial-claim", built.hash, unsigned(built.hash));
      });

      it(`${api}: a financial erasure after its own signed retention is allowed while Object.prototype holds a later retention`, () => {
        if (!arm()) return;
        const built = builtBefore("sv-proto-amount-ok", ENDED_AT, ["amount"], ERASED);
        const report = withInheritedNames({ retentionUntilMs: T0 + 60_000, timestampMs: T0 + 1, outcome: "aborted" }, () => built.run(api));
        assertNoErasureFinding(report);
      });

      it(`${api}: basis retention-ended with no signed retention is invalid while Object.prototype holds an earlier retention`, () => {
        if (!arm()) return;
        const built = builtBefore("sv-proto-basis", undefined, ["payer"], ERASED, "retention-ended");
        const report = withInheritedNames({ retentionUntilMs: T0 + 20_000, timestampMs: T0 + 1, outcome: "aborted" }, () => built.run(api));
        assertOnly(report, "erasure-record-invalid", built.hash, `basis retention-ended erasedAtMs ${ERASED} has no signed retentionUntilMs`);
      });

      it(`${api}: basis retention-ended after its own signed retention is valid while Object.prototype holds a later retention`, () => {
        if (!arm()) return;
        const built = builtBefore("sv-proto-basis-ok", ENDED_AT, ["payer"], ERASED, "retention-ended");
        const report = withInheritedNames({ retentionUntilMs: T0 + 60_000, timestampMs: T0 + 1, outcome: "aborted" }, () => built.run(api));
        assertNoErasureFinding(report);
      });

      it(`${api}: an erasure earlier than the signed receipt time is invalid while Object.prototype holds an earlier timestampMs`, () => {
        if (!arm()) return;
        const built = builtBefore("sv-proto-time", ENDED_AT, ["payer"], T0 + 3_900);
        const report = withInheritedNames({ retentionUntilMs: T0 + 1, timestampMs: T0 + 1, outcome: "aborted" }, () => built.run(api));
        assertOnly(
          report,
          "erasure-record-invalid",
          built.hash,
          `erasedAtMs ${T0 + 3_900} is earlier than receipt ${built.hash} timestampMs ${SIGNED_TS}`,
        );
      });

      it(`${api}: an erasure after the signed receipt time is valid while Object.prototype holds a later timestampMs`, () => {
        if (!arm()) return;
        const built = builtBefore("sv-proto-time-ok", ENDED_AT, ["payer"], T0 + 6_100);
        const report = withInheritedNames({ retentionUntilMs: T0 + 1, timestampMs: T0 + 9_000, outcome: "aborted" }, () => built.run(api));
        assertNoErasureFinding(report);
      });

      // Item 2: every verification of one checkpoint object in a walk must give the same signed values.
      it(`${api}: a checkpoint whose first verification signs an ended retention and later ones a running retention is refused`, () => {
        if (!arm()) return;
        const receipt = classic("sv-disagree");
        const hash = receiptHash(receipt);
        const first = checkpointOver(receipt, { retentionUntilMs: R15 });
        const later = checkpointOver(receipt, { retentionUntilMs: R46 });
        const probe = switching(first, later, (reader, pinReads) => reader === "other" || pinReads > 1);
        const report = scenarioOver(receipt, [probe.checkpoint], "ref-sv-disagree")(api, erasure(hash, ["amount"], E28));
        assert.ok(probe.reads.callback > 1, JSON.stringify(probe.reads));
        assert.deepEqual(malformed(report), [disagreed(1, T0, `endMs ${END} retentionUntilMs ${R15}`, `endMs ${END} retentionUntilMs ${R46}`)]);
        assert.deepEqual(erasureItems(report, hash), []);
        assert.equal(report.ok, false);
      });

      it(`${api}: a checkpoint whose verifications all sign the same ended retention is accepted`, () => {
        if (!arm()) return;
        const receipt = classic("sv-agree");
        const hash = receiptHash(receipt);
        const first = checkpointOver(receipt, { retentionUntilMs: R15 });
        const probe = switching(first, checkpointOver(receipt, { retentionUntilMs: R46 }), () => false);
        const report = scenarioOver(receipt, [probe.checkpoint], "ref-sv-agree")(api, erasure(hash, ["amount"], E28));
        assert.ok(probe.reads.callback > 1, JSON.stringify(probe.reads));
        assert.deepEqual(malformed(report), []);
        assert.deepEqual(erasureItems(report, hash), []);
        assert.equal(report.ok, true, JSON.stringify(itemsOf(report)));
      });

      it(`${api}: a checkpoint whose verifications sign the same retention over different window bounds is refused`, () => {
        if (!arm()) return;
        const receipt = classic("sv-bounds");
        const hash = receiptHash(receipt);
        const first = checkpointOver(receipt, { retentionUntilMs: ENDED_AT });
        const later = checkpointOver(receipt, { endMs: T0 + 9_000, retentionUntilMs: ENDED_AT });
        const probe = switching(first, later, (reader, pinReads) => reader === "other" || pinReads > 1);
        const report = scenarioOver(receipt, [probe.checkpoint], "ref-sv-bounds")(api, erasure(hash, ["amount"], ERASED));
        assert.deepEqual(malformed(report), [
          disagreed(1, T0, `endMs ${END} retentionUntilMs ${ENDED_AT}`, `endMs ${T0 + 9_000} retentionUntilMs ${ENDED_AT}`),
        ]);
        assert.deepEqual(erasureItems(report, hash), []);
        assert.equal(report.ok, false);
      });

      it(`${api}: a checkpoint that disagrees only in the direct verification beside the attestation helper is refused`, () => {
        if (!arm()) return;
        const receipt = classic("sv-direct");
        const hash = receiptHash(receipt);
        const first = checkpointOver(receipt, { retentionUntilMs: R15 });
        const later = checkpointOver(receipt, { retentionUntilMs: R46 });
        const probe = switching(first, later, (reader) => reader === "direct");
        const report = scenarioOver(receipt, [probe.checkpoint], "ref-sv-direct")(api, erasure(hash, ["amount"], E28));
        assert.ok(probe.reads.direct > 0, JSON.stringify(probe.reads));
        assert.deepEqual(malformed(report), [disagreed(1, T0, `endMs ${END} retentionUntilMs ${R15}`, `endMs ${END} retentionUntilMs ${R46}`)]);
        assert.deepEqual(erasureItems(report, hash), []);
        assert.equal(report.ok, false);
      });

      it(`${api}: an anchor checkpoint that disagrees only in its direct verification is refused`, () => {
        if (!arm()) return;
        const receipt = classic("sv-anchor");
        const hash = receiptHash(receipt);
        const anchorAt = (until: number): SignedCheckpoint =>
          signCheckpoint(
            { ...buildCheckpointClaims(0, [], T0 - 10_000, T0, null), retentionUntilMs: until },
            issuer.privateKeyPem,
            issuer.publicKeyPem,
          );
        const first = anchorAt(R15);
        const listed = signCheckpoint(
          { ...buildCheckpointClaims(1, [receipt], T0, END, checkpointHash(first)), retentionUntilMs: R15 },
          issuer.privateKeyPem,
          issuer.publicKeyPem,
        );
        const probe = switching(first, anchorAt(R46), (reader) => reader === "direct");
        const report = scenarioOver(receipt, [listed], "ref-sv-anchor", probe.checkpoint)(api, erasure(hash, ["amount"], E28));
        assert.ok(probe.reads.direct > 0, JSON.stringify(probe.reads));
        assert.deepEqual(malformed(report), [disagreed(0, T0 - 10_000, `endMs ${T0} retentionUntilMs ${R15}`, `endMs ${T0} retentionUntilMs ${R46}`)]);
        assert.equal(report.ok, false);
      });

      it(`${api}: an anchor checkpoint whose verifications agree is not refused`, () => {
        if (!arm()) return;
        const receipt = classic("sv-anchor-ok");
        const hash = receiptHash(receipt);
        const anchorAt = (until: number): SignedCheckpoint =>
          signCheckpoint(
            { ...buildCheckpointClaims(0, [], T0 - 10_000, T0, null), retentionUntilMs: until },
            issuer.privateKeyPem,
            issuer.publicKeyPem,
          );
        const first = anchorAt(R15);
        const listed = signCheckpoint(
          { ...buildCheckpointClaims(1, [receipt], T0, END, checkpointHash(first)), retentionUntilMs: R15 },
          issuer.privateKeyPem,
          issuer.publicKeyPem,
        );
        const probe = switching(first, anchorAt(R46), () => false);
        const report = scenarioOver(receipt, [listed], "ref-sv-anchor-ok", probe.checkpoint)(api, erasure(hash, ["amount"], E28));
        assert.ok(probe.reads.direct > 0, JSON.stringify(probe.reads));
        assert.deepEqual(malformed(report), []);
        assert.deepEqual(erasureItems(report, hash), []);
      });

      // Item 3: overlapping signed windows decide the same in both orders.
      /** Two checkpoints over one receipt; `b` starts later and ends later, so both hold the receipt. */
      const overlapping = (
        nonce: string,
        a: number | undefined,
        b: number | undefined,
        names: string[],
        basis: "subject-request" | "retention-ended" = "subject-request",
      ): { forward: Report; reverse: Report; hash: string } => {
        const receipt = classic(nonce);
        const hash = receiptHash(receipt);
        const first = checkpointOver(receipt, { retentionUntilMs: a });
        const second = signCheckpoint(
          {
            ...buildCheckpointClaims(2, [receipt], T0 + 1_000, T0 + 12_000, null),
            ...(b === undefined ? {} : { retentionUntilMs: b }),
          },
          issuer.privateKeyPem,
          issuer.publicKeyPem,
        );
        const record = erasure(hash, names, ERASED, basis);
        return {
          forward: scenarioOver(receipt, [first, second], `ref-${nonce}`)(api, record),
          reverse: scenarioOver(receipt, [second, first], `ref-${nonce}`)(api, record),
          hash,
        };
      };

      function ambiguity(hash: string, listed: string): string {
        return `window-coverage|${hash}|receipt ${hash} signed timestampMs ${SIGNED_TS} is in verified checkpoint windows with different signed retentionUntilMs (${listed}); no erasure of it is allowed`;
      }

      it(`${api}: overlapping windows with different signed retentions refuse a financial erasure in both orders`, () => {
        if (!arm()) return;
        const { forward, reverse, hash } = overlapping("sv-overlap-differ", ENDED_AT, KEPT_UNTIL, ["amount"]);
        const expected = [
          `erasure-of-financial-claim|${hash}|receipt ${hash} claim amount erasedAtMs ${ERASED} signed retentionUntilMs is ambiguous`,
          ambiguity(hash, `${ENDED_AT}, ${KEPT_UNTIL}`),
        ];
        assert.deepEqual(erasureItems(forward, hash), expected);
        assert.deepEqual(erasureItems(reverse, hash), expected);
      });

      it(`${api}: overlapping windows where only one signs a retention refuse a financial erasure in both orders`, () => {
        if (!arm()) return;
        const { forward, reverse, hash } = overlapping("sv-overlap-missing", ENDED_AT, undefined, ["amount"]);
        const expected = [
          `erasure-of-financial-claim|${hash}|receipt ${hash} claim amount erasedAtMs ${ERASED} signed retentionUntilMs is ambiguous`,
          ambiguity(hash, `${ENDED_AT}, none`),
        ];
        assert.deepEqual(erasureItems(forward, hash), expected);
        assert.deepEqual(erasureItems(reverse, hash), expected);
      });

      it(`${api}: overlapping windows with different signed retentions make basis retention-ended invalid in both orders`, () => {
        if (!arm()) return;
        const { forward, reverse, hash } = overlapping("sv-overlap-basis", ENDED_AT, KEPT_UNTIL, ["payer"], "retention-ended");
        const expected = [
          `erasure-record-invalid|${hash}|basis retention-ended erasedAtMs ${ERASED} has an ambiguous signed retentionUntilMs`,
          ambiguity(hash, `${ENDED_AT}, ${KEPT_UNTIL}`),
        ];
        assert.deepEqual(erasureItems(forward, hash), expected);
        assert.deepEqual(erasureItems(reverse, hash), expected);
      });

      it(`${api}: overlapping windows with different signed retentions do not touch a payer erasure that needs no retention`, () => {
        if (!arm()) return;
        const { forward, reverse, hash } = overlapping("sv-overlap-payer", ENDED_AT, KEPT_UNTIL, ["payer"]);
        assert.deepEqual(erasureItems(forward, hash), []);
        assert.deepEqual(erasureItems(reverse, hash), []);
      });

      it(`${api}: overlapping windows that differ only in their bounds allow a financial erasure in both orders while the audit still fails`, () => {
        if (!arm()) return;
        const { forward, reverse, hash } = overlapping("sv-overlap-bounds", ENDED_AT, ENDED_AT, ["amount"]);
        for (const report of [forward, reverse]) {
          assert.deepEqual(erasureItems(report, hash), []);
          assert.ok(coded(report, "window-coverage").some((item) => item.id !== hash));
          assert.equal(report.ok, false);
        }
      });

      // Round 8's regressions, with the reviewer's numbers (milliseconds after T0).
      it(`${api}: signed retention 46000 with presented 14000 and erasure 28000 is a financial refusal`, () => {
        if (!arm()) return;
        const receipt = classic("sv-r8-refused");
        const hash = receiptHash(receipt);
        const checkpoint = checkpointOver(receipt, { retentionUntilMs: R46 });
        const run = scenario(receipt, shownCheckpoint(checkpoint, { retentionUntilMs: T0 + 14_000 }), "ref-sv-r8-refused");
        const report = run(api, erasure(hash, ["amount"], E28));
        assertOnly(report, "erasure-of-financial-claim", hash, `receipt ${hash} claim amount erasedAtMs ${E28} before retentionUntilMs ${R46}`);
      });

      it(`${api}: signed retention 16500 with presented 57000 and erasure 28000 is accepted`, () => {
        if (!arm()) return;
        const receipt = classic("sv-r8-allowed");
        const hash = receiptHash(receipt);
        const checkpoint = checkpointOver(receipt, { retentionUntilMs: T0 + 16_500 });
        const run = scenario(receipt, shownCheckpoint(checkpoint, { retentionUntilMs: T0 + 57_000 }), "ref-sv-r8-allowed");
        const report = run(api, erasure(hash, ["amount"], E28));
        assertNoErasureFinding(report);
        assert.equal(report.ok, true);
      });

      it(`${api}: signed time 5000 with presented 1800 and erasure 3900 is an invalid record`, () => {
        if (!arm()) return;
        const { report, hash } = receiptTime(api, T0 + 3_900, T0 + 1_800);
        assertOnly(report, "erasure-record-invalid", hash, `erasedAtMs ${T0 + 3_900} is earlier than receipt ${hash} timestampMs ${SIGNED_TS}`);
      });

      it(`${api}: signed time 5000 with presented 7400 and erasure 6100 is accepted`, () => {
        if (!arm()) return;
        const { report } = receiptTime(api, T0 + 6_100, T0 + 7_400);
        assertNoErasureFinding(report);
        assert.equal(report.ok, true);
      });

      // Round 12. An empty signed-window match must not read Array.prototype[0].
      it(`${api}: an empty signed-window match ignores a retention stored on Array.prototype[0]`, () => {
        if (!arm()) return;
        const receipt = classic("sv-empty-match");
        const hash = receiptHash(receipt);
        const checkpoint = checkpointOver(receipt, { startMs: T0, endMs: T0 + 4_000, retentionUntilMs: KEPT_UNTIL });
        const shown = shownCheckpoint(checkpoint, { startMs: T0, endMs: END, retentionUntilMs: ENDED_AT });
        const run = scenario(receipt, shown, "ref-sv-empty-match");
        const report = withArrayHead(ENDED_AT, () => run(api, erasure(hash, ["amount"], ERASED)));
        assertOnly(report, "erasure-of-financial-claim", hash, unsigned(hash));
      });

      it(`${api}: a signed window that holds the receipt keeps that retention when Array.prototype[0] would refuse it`, () => {
        if (!arm()) return;
        const receipt = classic("sv-array-ok");
        const hash = receiptHash(receipt);
        const run = scenario(receipt, checkpointOver(receipt, { retentionUntilMs: ENDED_AT }), "ref-sv-array-ok");
        const report = withArrayHead(KEPT_UNTIL, () => run(api, erasure(hash, ["amount"], ERASED)));
        assertNoErasureFinding(report);
        assert.equal(report.ok, true);
      });

      // A setter on Object.prototype must not replace the retention or the window the signature decoded.
      it(`${api}: a setter for retentionUntilMs and the window bounds does not remove a financial refusal`, () => {
        if (!arm()) return;
        const receipt = classic("sv-set-refused");
        const hash = receiptHash(receipt);
        const run = scenario(receipt, checkpointOver(receipt, { retentionUntilMs: R46 }), "ref-sv-set-refused");
        const report = withClaimSetters(R15, () => run(api, erasure(hash, ["amount"], E28)));
        assertOnly(report, "erasure-of-financial-claim", hash, `receipt ${hash} claim amount erasedAtMs ${E28} before retentionUntilMs ${R46}`);
      });

      it(`${api}: a setter for retentionUntilMs and the window bounds does not refuse an ended financial erasure`, () => {
        if (!arm()) return;
        const receipt = classic("sv-set-allowed");
        const hash = receiptHash(receipt);
        const run = scenario(receipt, checkpointOver(receipt, { retentionUntilMs: R15 }), "ref-sv-set-allowed");
        const report = withClaimSetters(R46, () => run(api, erasure(hash, ["amount"], E28)));
        assertNoErasureFinding(report);
        assert.equal(report.ok, true);
      });

      it(`${api}: a setter for retentionUntilMs and the window bounds does not remove a retention-ended refusal`, () => {
        if (!arm()) return;
        const receipt = classic("sv-set-basis");
        const hash = receiptHash(receipt);
        const run = scenario(receipt, checkpointOver(receipt, { retentionUntilMs: R46 }), "ref-sv-set-basis");
        const report = withClaimSetters(R15, () => run(api, erasure(hash, ["payer"], E28, "retention-ended")));
        assertOnly(
          report,
          "erasure-record-invalid",
          hash,
          `basis retention-ended erasedAtMs ${E28} is before retentionUntilMs ${R46}`,
        );
      });

      it(`${api}: a setter for retentionUntilMs and the window bounds does not invalidate an ended retention-ended basis`, () => {
        if (!arm()) return;
        const receipt = classic("sv-set-basis-ok");
        const hash = receiptHash(receipt);
        const run = scenario(receipt, checkpointOver(receipt, { retentionUntilMs: R15 }), "ref-sv-set-basis-ok");
        const report = withClaimSetters(R46, () => run(api, erasure(hash, ["payer"], E28, "retention-ended")));
        assertNoErasureFinding(report);
        assert.equal(report.ok, true);
      });

      // One receipt object, two verified hashes. Every successful verification is part of the comparison.
      it(`${api}: a receipt whose verifications give hash A, then B, then A is refused`, () => {
        if (!arm()) return;
        const first = classic("sv-aba");
        const later = classic("sv-aba-b");
        const hash = receiptHash(first);
        const other = receiptHash(later);
        const probe = switchingReceipt(first, later, (index) => index === 2);
        const checkpoint = checkpointOver(first, { retentionUntilMs: KEPT_UNTIL });
        const report = scenario(probe.receipt, checkpoint, "ref-sv-aba")(api, erasure(hash, ["amount"], ERASED));
        assert.deepEqual(probe.seq, RECEIPT_READERS);
        assert.deepEqual(malformed(report), [receiptDisagreed(hash, other)]);
        assert.deepEqual(erasureItems(report, hash), []);
        assert.equal(report.ok, false);
      });

      it(`${api}: a receipt whose verifications give the same hash is accepted`, () => {
        if (!arm()) return;
        const first = classic("sv-aa");
        const later = classic("sv-aa-b");
        const hash = receiptHash(first);
        const probe = switchingReceipt(first, later, () => false);
        const checkpoint = checkpointOver(first, { retentionUntilMs: ENDED_AT });
        const report = scenario(probe.receipt, checkpoint, "ref-sv-aa")(api, erasure(hash, ["amount"], ERASED));
        assert.deepEqual(probe.seq, RECEIPT_READERS);
        assert.deepEqual(malformed(report), []);
        assert.deepEqual(erasureItems(report, hash), []);
        assert.equal(report.ok, true, JSON.stringify(itemsOf(report)));
      });

      it(`${api}: a receipt whose direct verification gives a different hash is refused`, () => {
        if (!arm()) return;
        const first = classic("sv-direct-hash");
        const later = classic("sv-direct-hash-b");
        const hash = receiptHash(first);
        const other = receiptHash(later);
        const probe = switchingReceipt(first, later, (_index, reader) => reader === "direct");
        const checkpoint = checkpointOver(first, { retentionUntilMs: KEPT_UNTIL });
        const report = scenario(probe.receipt, checkpoint, "ref-sv-direct-hash")(api, erasure(hash, ["amount"], ERASED));
        assert.deepEqual(probe.seq, RECEIPT_READERS);
        assert.equal(probe.seq.filter((reader) => reader === "direct").length, 1);
        assert.deepEqual(malformed(report), [receiptDisagreed(hash, other)]);
        assert.deepEqual(erasureItems(report, hash), []);
        assert.equal(report.ok, false);
      });

      it(`${api}: a receipt whose chain verification gives a different hash is refused`, () => {
        if (!arm()) return;
        const first = classic("sv-chain-hash");
        const later = classic("sv-chain-hash-b");
        const hash = receiptHash(first);
        const other = receiptHash(later);
        const probe = switchingReceipt(first, later, (_index, reader) => reader === "chain");
        const checkpoint = checkpointOver(first, { retentionUntilMs: KEPT_UNTIL });
        const report = scenario(probe.receipt, checkpoint, "ref-sv-chain-hash")(api, erasure(hash, ["amount"], ERASED));
        assert.deepEqual(probe.seq, RECEIPT_READERS);
        assert.equal(probe.seq.filter((reader) => reader === "chain").length, 1);
        assert.deepEqual(malformed(report), [receiptDisagreed(hash, other)]);
        assert.deepEqual(erasureItems(report, hash), []);
        assert.equal(report.ok, false);
      });

      it(`${api}: a receipt whose third attestation gives a different hash is refused`, () => {
        if (!arm()) return;
        const first = classic("sv-third-hash");
        const later = classic("sv-third-hash-b");
        const hash = receiptHash(first);
        const other = receiptHash(later);
        const probe = switchingReceipt(first, later, (_index, reader, seen) => reader === "callback" && seen === 3);
        const checkpoint = checkpointOver(first, { retentionUntilMs: KEPT_UNTIL });
        const report = scenario(probe.receipt, checkpoint, "ref-sv-third-hash")(api, erasure(hash, ["amount"], ERASED));
        assert.deepEqual(probe.seq, RECEIPT_READERS);
        assert.equal(probe.seq.filter((reader) => reader === "callback").length, 3);
        assert.deepEqual(malformed(report), [receiptDisagreed(hash, other)]);
        assert.deepEqual(erasureItems(report, hash), []);
        assert.equal(report.ok, false);
      });

      /**
       * Head is receipt A. The tail's [[Get]] view is receipt B, linked to A, so the walk's
       * chain is A then B and the refs differ. Presenting A twice would be duplicate-ref.
       * Verification of the tail is what `useLater` switches; [[Get]] stays on B.
       * `useLater` true on the first read only is A then B; always true is A every time.
       */
      function twoObjects(nonce: string, useLater: (index: number) => boolean): {
        run: (which: Api) => Report;
        hashA: string;
        hashB: string;
        seq: ReceiptReader[];
      } {
        const head = classic(`${nonce}-a`);
        const body = chained(`${nonce}-b`, receiptHash(head));
        const hashA = receiptHash(head);
        const hashB = receiptHash(body);
        const probe = switchingReceipt(body, head, (index) => useLater(index));
        const checkpoint = signCheckpoint(
          { ...buildCheckpointClaims(1, [head, probe.receipt], T0, END, null), retentionUntilMs: ENDED_AT },
          issuer.privateKeyPem,
          issuer.publicKeyPem,
        );
        const run = scenarioPair(
          [head, probe.receipt],
          checkpoint,
          [head.claims.x402PaymentRef as string, body.claims.x402PaymentRef as string],
        );
        return { hashA, hashB, seq: probe.seq, run: (which) => run(which, erasure(hashA, ["amount"], ERASED)) };
      }

      it(`${api}: a second receipt whose first verified hash is already stored, and later hashes differ, is refused`, () => {
        if (!arm()) return;
        const built = twoObjects(`sv-stored-${api}`, (index) => index === 1);
        const report = built.run(api);
        assert.deepEqual(built.seq, RECEIPT_READERS);
        assert.deepEqual(coded(report, "duplicate-ref"), []);
        assert.deepEqual(coded(report, "receipt-chain-break"), []);
        assert.deepEqual(malformed(report), [receiptDisagreed(built.hashA, built.hashB)]);
        assert.deepEqual(erasureItems(report, built.hashA), []);
        assert.equal(report.ok, false);
      });

      it(`${api}: a second receipt whose verifications all repeat an already stored hash is accepted`, () => {
        if (!arm()) return;
        const built = twoObjects(`sv-stored-same-${api}`, () => true);
        const report = built.run(api);
        assert.deepEqual(built.seq, RECEIPT_READERS);
        assert.deepEqual(coded(report, "duplicate-ref"), []);
        assert.deepEqual(coded(report, "receipt-chain-break"), []);
        assert.deepEqual(malformed(report), []);
        assert.deepEqual(erasureItems(report, built.hashA), []);
        assert.equal(report.ok, true, JSON.stringify(itemsOf(report)));
      });

      for (const key of ["retentionUntilMs", "disputePeriodMs", "countAudience", "identifierScope", "timingAudience"] as const) {
        it(`${api}: a checkpoint signed with ${key} set to undefined is accepted`, () => {
          if (!arm()) return;
          const receipt = classic(`sv-undef-${api}-${key}`);
          const hash = receiptHash(receipt);
          const claims = { ...buildCheckpointClaims(1, [receipt], T0, END, null), [key]: undefined };
          assert.equal(Object.hasOwn(claims, key), true);
          assert.equal((claims as Record<string, unknown>)[key], undefined);
          const signed = signCheckpoint(claims, issuer.privateKeyPem, issuer.publicKeyPem);
          const report = scenario(receipt, signed, receipt.claims.x402PaymentRef as string)(api, erasure(hash, ["payer"], ERASED));
          assert.equal(coded(report, "issuer-key-mismatch").length, 0, JSON.stringify(itemsOf(report)));
          assert.equal(coded(report, "window-coverage").length, 0, JSON.stringify(itemsOf(report)));
          assert.equal(report.ok, true, JSON.stringify(itemsOf(report)));
        });
      }
    }
  }
});

describe("verifyCheckpointUnderPin keeps decoded claims off the prototype", () => {
  const keys = generateReceiptKeys();
  const T = 1_700_000_000_000;
  const structural = buildCheckpointClaims(1, [], T, T + 10_000, null);
  const optional = {
    retentionUntilMs: T + 46_000,
    disputePeriodMs: 5_000,
    countAudience: "auditor" as const,
    identifierScope: "domain" as const,
    timingAudience: "parties" as const,
  };
  const full = signCheckpoint({ ...structural, ...optional }, keys.privateKeyPem, keys.publicKeyPem);
  const bare = signCheckpoint(structural, keys.privateKeyPem, keys.publicKeyPem);

  function withSetter<T>(key: string, poisoned: unknown, run: () => T): { calls: number; result: T } {
    let calls = 0;
    Object.defineProperty(Object.prototype, key, {
      configurable: true,
      set() {
        calls += 1;
        Object.defineProperty(this, key, {
          value: poisoned,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      },
    });
    try {
      const result = run();
      return { calls, result };
    } finally {
      delete (Object.prototype as unknown as Record<string, unknown>)[key];
    }
  }

  function withGetter<T>(key: string, run: () => T): { calls: number; result: T } {
    let calls = 0;
    Object.defineProperty(Object.prototype, key, {
      configurable: true,
      get() {
        calls += 1;
        return "inherited";
      },
    });
    try {
      const result = run();
      return { calls, result };
    } finally {
      delete (Object.prototype as unknown as Record<string, unknown>)[key];
    }
  }

  const OPTIONAL = [
    ["retentionUntilMs", T + 46_000, T + 15_000],
    ["disputePeriodMs", 5_000, 1],
    ["countAudience", "auditor", "public"],
    ["identifierScope", "domain", "global"],
    ["timingAudience", "parties", "public"],
  ] as const;

  for (const [key, signed, poisoned] of OPTIONAL) {
    it(`does not run an Object.prototype setter while verifying a signed ${key}`, () => {
      let seen: unknown;
      const measured = withSetter(key, poisoned, () =>
        verifyCheckpointPin(full, keys.publicKeyPem, (claims) => {
          seen = (claims as Record<string, unknown>)[key];
        }),
      );
      assert.equal(measured.result, true);
      assert.equal(measured.calls, 0);
      assert.equal(seen, signed);
    });

    it(`does not run an inherited getter when signed claims omit ${key}`, () => {
      let own = true;
      const measured = withGetter(key, () =>
        verifyCheckpointPin(bare, keys.publicKeyPem, (claims) => {
          own = Object.hasOwn(claims, key);
        }),
      );
      assert.equal(measured.result, true);
      assert.equal(measured.calls, 0);
      assert.equal(own, false);
    });
  }

  const structuralPoisons: Array<[string, unknown]> = [
    ["epoch", 2],
    ["startMs", 1],
    ["endMs", 1],
    ["receiptCount", 2],
    ["chainHeadHash", "ab".repeat(32)],
    ["totals", { USD: "1" }],
    ["prevCheckpointHash", "cd".repeat(32)],
  ];

  for (const [key, poisoned] of structuralPoisons) {
    it(`does not run an Object.prototype setter while verifying a signed ${key}`, () => {
      const expected = (full.claims as Record<string, unknown>)[key];
      let seen: unknown;
      const measured = withSetter(key, poisoned, () =>
        verifyCheckpointPin(full, keys.publicKeyPem, (claims) => {
          seen = (claims as Record<string, unknown>)[key];
        }),
      );
      assert.equal(measured.result, true);
      assert.equal(measured.calls, 0);
      assert.deepEqual(seen, expected);
    });
  }

  for (const key of ["retentionUntilMs", "disputePeriodMs", "countAudience", "identifierScope", "timingAudience"] as const) {
    it(`verifyCheckpointUnderPin accepts a checkpoint signed with ${key} set to undefined`, () => {
      const claims = { ...structural, [key]: undefined };
      assert.equal(Object.hasOwn(claims, key), true);
      const signed = signCheckpoint(claims, keys.privateKeyPem, keys.publicKeyPem);
      let owned = true;
      const ok = verifyCheckpointPin(signed, keys.publicKeyPem, (decoded) => {
        owned = Object.hasOwn(decoded, key);
      });
      assert.equal(ok, true);
      assert.equal(owned, false);
    });
  }
});

/**
 * The 0.21.0 claims view is own data. A name that is not an own data property, or a proxy
 * on the claims object or its prototype chain, is not a signed claim: the copy fails
 * verification and is still a CheckpointClaims object. An own data value is copied with
 * defineProperty, so a setter on Object.prototype does not run. A field that appears,
 * disappears, or changes value while epoch is read fails verification too.
 */
describe("checkpointClaimsFor0210Verifier copies own data only", () => {
  const keys = generateReceiptKeys();
  const T = 1_700_000_000_000;
  const FIELDS = [
    ["retentionUntilMs", T + 46_000, 1],
    ["disputePeriodMs", 5_000, 1],
    ["countAudience", "auditor", "public"],
  ] as const;

  function structuralData(source: CheckpointClaims): CheckpointClaims {
    return {
      epoch: source.epoch,
      startMs: source.startMs,
      endMs: source.endMs,
      receiptCount: source.receiptCount,
      chainHeadHash: source.chainHeadHash,
      totals: source.totals !== null && typeof source.totals === "object" ? { ...source.totals } : source.totals,
      prevCheckpointHash: source.prevCheckpointHash,
    };
  }

  function signedBare(): SignedCheckpoint {
    return signCheckpoint(buildCheckpointClaims(1, [], T, T + 10_000, null), keys.privateKeyPem, keys.publicKeyPem);
  }

  function signedField(field: string, value: unknown): SignedCheckpoint {
    const claims = { ...buildCheckpointClaims(1, [], T, T + 10_000, null), [field]: value };
    return signCheckpoint(claims as CheckpointClaims, keys.privateKeyPem, keys.publicKeyPem);
  }

  function defineData(target: object, key: string, value: unknown): void {
    Object.defineProperty(target, key, { value, writable: true, enumerable: true, configurable: true });
  }

  function viewOf(claims: CheckpointClaims): CheckpointClaims | null {
    return checkpointClaimsFor0210Verifier(claims);
  }

  /** A setter on Object.prototype for `field` while `run` runs. The call count includes every invocation. */
  function withSetter(field: string, set: (this: object, value: unknown) => void, run: () => void): number {
    let calls = 0;
    Object.defineProperty(Object.prototype, field, {
      configurable: true,
      set(value: unknown) {
        calls += 1;
        set.call(this, value);
      },
    });
    try {
      run();
      return calls;
    } finally {
      delete (Object.prototype as unknown as Record<string, unknown>)[field];
    }
  }

  /** The copy is not a view either verifier accepts, including the structural one. */
  function assertCopyRefused(checkpoint: SignedCheckpoint, copy: CheckpointClaims | null): void {
    assert.ok(copy);
    const presented = { ...checkpoint, claims: copy };
    assert.equal(verifyCheckpoint(presented), false);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(presented), false);
  }

  /**
   * `epoch` is an accessor while `run` runs. `mutate` runs inside that accessor.
   * The returned count is how many times the accessor itself ran.
   */
  function withEpochGetter(claims: CheckpointClaims, mutate: () => void, run: () => void): number {
    const epoch = claims.epoch;
    let calls = 0;
    Object.defineProperty(claims, "epoch", {
      configurable: true,
      enumerable: true,
      get() {
        calls += 1;
        mutate();
        return epoch;
      },
    });
    try {
      run();
      return calls;
    } finally {
      Object.defineProperty(claims, "epoch", {
        value: epoch,
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
  }

  for (const [field, signedValue, standin] of FIELDS) {
    for (const present of [true, false] as const) {
      const which = present ? "present" : "absent";
      const signed = (): SignedCheckpoint => (present ? signedField(field, signedValue) : signedBare());

      it(`copies own data ${field} when the signed value is ${which}, and does not run a setter`, () => {
        const checkpoint = signed();
        const claims = structuralData(checkpoint.claims);
        const value = present ? signedValue : standin;
        defineData(claims, field, value);
        const calls = withSetter(field, function (this: object, assigned: unknown) {
          defineData(this, field, assigned);
        }, () => {
          const copy = viewOf(claims);
          assert.ok(copy);
          assert.equal(Object.hasOwn(copy, field), true);
          assert.equal((copy as Record<string, unknown>)[field], value);
          assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), present);
        });
        assert.equal(calls, 0);
      });

      it(`does not copy ${field} when it is absent everywhere and the signed value is ${which}`, () => {
        const checkpoint = signed();
        const claims = structuralData(checkpoint.claims);
        const copy = viewOf(claims);
        assert.ok(copy);
        assert.equal(Object.hasOwn(copy, field), false);
        assert.equal((copy as Record<string, unknown>)[field], undefined);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), !present);
      });

      it(`refuses an own getter for ${field} when the signed value is ${which}`, () => {
        const checkpoint = signed();
        const claims = structuralData(checkpoint.claims);
        let calls = 0;
        Object.defineProperty(claims, field, {
          configurable: true,
          enumerable: true,
          get() {
            calls += 1;
            return present ? signedValue : standin;
          },
        });
        const copy = viewOf(claims);
        assert.ok(copy);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), false);
        assert.equal(calls, 0);
      });

      it(`refuses an inherited data ${field} when the signed value is ${which}`, () => {
        const checkpoint = signed();
        const proto = {};
        defineData(proto, field, present ? signedValue : standin);
        const claims = structuralData(checkpoint.claims);
        Object.setPrototypeOf(claims, proto);
        let calls = 0;
        Object.defineProperty(proto, "__probe", {
          configurable: true,
          get() {
            calls += 1;
            return standin;
          },
        });
        const copy = viewOf(claims);
        assert.ok(copy);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), false);
        assert.equal(calls, 0);
      });

      it(`refuses an inherited getter for ${field} when the signed value is ${which}`, () => {
        const checkpoint = signed();
        const proto = {};
        let calls = 0;
        Object.defineProperty(proto, field, {
          configurable: true,
          enumerable: true,
          get() {
            calls += 1;
            return present ? signedValue : standin;
          },
        });
        const claims = structuralData(checkpoint.claims);
        Object.setPrototypeOf(claims, proto);
        const copy = viewOf(claims);
        assert.ok(copy);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), false);
        assert.equal(calls, 0);
      });

      it(`refuses an inherited setter that would swallow ${field} when the signed value is ${which}`, () => {
        const checkpoint = signed();
        const proto = {};
        let calls = 0;
        Object.defineProperty(proto, field, {
          configurable: true,
          set() {
            calls += 1;
          },
        });
        const claims = structuralData(checkpoint.claims);
        Object.setPrototypeOf(claims, proto);
        const copy = viewOf(claims);
        assert.ok(copy);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), false);
        assert.equal(calls, 0);
      });

      it(`refuses a proxy whose get misleads about ${field} when the signed value is ${which}`, () => {
        const checkpoint = signed();
        const target = structuralData(checkpoint.claims);
        if (present) defineData(target, field, signedValue);
        let calls = 0;
        const claims = new Proxy(target, {
          get(obj, prop, receiver) {
            calls += 1;
            if (prop === field) return standin;
            return Reflect.get(obj, prop, receiver);
          },
        });
        const copy = viewOf(claims as CheckpointClaims);
        assert.ok(copy);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), false);
        assert.equal(calls, 0);
      });

      it(`refuses a proxy on the prototype chain of claims that name ${field} when the signed value is ${which}`, () => {
        const checkpoint = signed();
        let calls = 0;
        const link = new Proxy(
          {},
          {
            get(_obj, prop) {
              calls += 1;
              return prop === field ? standin : undefined;
            },
          },
        );
        const claims = structuralData(checkpoint.claims);
        Object.setPrototypeOf(claims, link);
        const copy = viewOf(claims);
        assert.ok(copy);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), false);
        assert.equal(calls, 0);
      });

      it(`refuses an epoch getter that adds ${field} while the copy is made when the signed value is ${which}`, () => {
        const checkpoint = signed();
        const claims = structuralData(checkpoint.claims);
        const added = present ? signedValue : standin;
        const calls = withEpochGetter(claims, () => {
          defineData(claims, field, added);
        }, () => {
          assertCopyRefused(checkpoint, viewOf(claims));
        });
        assert.equal(calls, 1);
      });

      it(`refuses an epoch getter that removes ${field} while the copy is made when the signed value is ${which}`, () => {
        const checkpoint = signed();
        const claims = structuralData(checkpoint.claims);
        defineData(claims, field, present ? signedValue : standin);
        const calls = withEpochGetter(claims, () => {
          Reflect.deleteProperty(claims, field);
        }, () => {
          assertCopyRefused(checkpoint, viewOf(claims));
        });
        assert.equal(calls, 1);
      });

      it(`refuses an epoch getter that changes ${field} while the copy is made when the signed value is ${which}`, () => {
        const checkpoint = signed();
        const claims = structuralData(checkpoint.claims);
        const before = present ? signedValue : standin;
        const after = present ? standin : signedValue;
        defineData(claims, field, before);
        const calls = withEpochGetter(claims, () => {
          defineData(claims, field, after);
        }, () => {
          assertCopyRefused(checkpoint, viewOf(claims));
        });
        assert.equal(calls, 1);
      });
    }

    it(`refuses an epoch getter that changes ${field} to the signed value while the copy is made`, () => {
      const checkpoint = signedField(field, signedValue);
      const claims = structuralData(checkpoint.claims);
      defineData(claims, field, standin);
      const calls = withEpochGetter(claims, () => {
        defineData(claims, field, signedValue);
      }, () => {
        assertCopyRefused(checkpoint, viewOf(claims));
      });
      assert.equal(calls, 1);
    });

    it(`accepts an own signed ${field} when an Object.prototype setter would swallow the value`, () => {
      const checkpoint = signedField(field, signedValue);
      const claims = structuralData(checkpoint.claims);
      defineData(claims, field, signedValue);
      const calls = withSetter(field, () => undefined, () => {
        const copy = viewOf(claims);
        assert.ok(copy);
        assert.equal(Object.hasOwn(copy, field), true);
        assert.equal((copy as Record<string, unknown>)[field], signedValue);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), true);
      });
      assert.equal(calls, 0);
    });

    it(`accepts an own signed ${field} when an Object.prototype setter would change the value`, () => {
      const checkpoint = signedField(field, signedValue);
      const claims = structuralData(checkpoint.claims);
      defineData(claims, field, signedValue);
      const calls = withSetter(field, function (this: object) {
        defineData(this, field, standin);
      }, () => {
        const copy = viewOf(claims);
        assert.ok(copy);
        assert.equal((copy as Record<string, unknown>)[field], signedValue);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), true);
      });
      assert.equal(calls, 0);
    });

    it(`accepts an own signed ${field} when an Object.prototype setter would change epoch`, () => {
      const checkpoint = signedField(field, signedValue);
      const claims = structuralData(checkpoint.claims);
      defineData(claims, field, signedValue);
      const calls = withSetter(field, function (this: object, assigned: unknown) {
        defineData(this, field, assigned);
        defineData(this, "epoch", 999);
      }, () => {
        const copy = viewOf(claims);
        assert.ok(copy);
        assert.equal(copy.epoch, checkpoint.claims.epoch);
        assert.equal((copy as Record<string, unknown>)[field], signedValue);
        assert.equal(verifyCheckpoint({ ...checkpoint, claims: copy }), true);
      });
      assert.equal(calls, 0);
    });
  }
});
