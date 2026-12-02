import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { audit, auditWindows, type AuditReport } from "@cedulon/audit";
import { buildCheckpointClaims, checkpointHash, signCheckpoint } from "@cedulon/checkpoint";
import {
  generateReceiptKeys,
  receiptHash,
  signReceipt,
  signReceiptUnchecked,
  type SignedReceipt,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";

import { TEST_HASH } from "./hash-fixtures.ts";

const NOW = 1_700_000_000_000;
const END = NOW + 3_600_000;

function nonce(label: string): string {
  return label.padEnd(16, "-");
}

function world() {
  const issuer = generateReceiptKeys();
  const rail = generateExtractKeys();
  const signed = (
    id: string,
    ref: string,
    prev: string | null,
    at: number,
    amount = "1",
  ): SignedReceipt =>
    signReceipt(
      {
        payer: "p",
        payee: "q",
        amount,
        currency: "USD",
        policyHash: TEST_HASH,
        manifestHash: null,
        noManifest: true,
        x402PaymentRef: ref,
        nonce: nonce(id),
        prevReceiptHash: prev,
        timestampMs: at,
        outcome: "settled",
      },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  const checkpoint = (receipts: SignedReceipt[]) =>
    signCheckpoint(
      buildCheckpointClaims(1, receipts, NOW, END, null),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  const extract = (rows: Array<{ ref: string; amount: string; timestampMs: number }>) =>
    signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: NOW,
        windowEndMs: END,
        settlements: rows.map((row) => ({
          ref: row.ref,
          amount: row.amount,
          currency: "USD",
          timestampMs: row.timestampMs,
        })),
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
  const trust = {
    publicKeyPem: rail.publicKeyPem,
    accountId: "acct",
    railId: "rail",
    windowStartMs: NOW,
    windowEndMs: END,
  };
  return { issuer, checkpoint, extract, trust, signed };
}

function codes(report: AuditReport, code: string): { findings: number; warnings: number } {
  return {
    findings: report.findings.filter((finding) => finding.code === code).length,
    warnings: report.warnings.filter((finding) => finding.code === code).length,
  };
}

describe("duplicate-nonce", () => {
  it("two settled receipts, two refs, one nonce, pinned issuer and rail, fails the audit", () => {
    const { issuer, signed, checkpoint, extract, trust } = world();
    const shared = "shared";
    const first = signed(shared, "ref-a", null, NOW);
    const second = signed(shared, "ref-b", receiptHash(first), NOW + 1);
    const receipts = [first, second];
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([
        { ref: "ref-a", amount: "1", timestampMs: NOW },
        { ref: "ref-b", amount: "1", timestampMs: NOW + 1 },
      ]),
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    });
    const hit = report.findings.find((finding) => finding.code === "duplicate-nonce");
    assert.ok(hit, JSON.stringify(report.findings));
    assert.equal(hit.id, nonce(shared));
    assert.match(hit.detail, /ref-a/);
    assert.match(hit.detail, /ref-b/);
    assert.equal(codes(report, "duplicate-nonce").warnings, 0);
    assert.equal(report.ok, false);
  });

  it("the same pair without an issuer pin reports duplicate-nonce as a warning", () => {
    const { signed, checkpoint, extract, trust } = world();
    const shared = "shared";
    const first = signed(shared, "ref-a", null, NOW);
    const second = signed(shared, "ref-b", receiptHash(first), NOW + 1);
    const receipts = [first, second];
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([
        { ref: "ref-a", amount: "1", timestampMs: NOW },
        { ref: "ref-b", amount: "1", timestampMs: NOW + 1 },
      ]),
      trust,
    });
    assert.equal(codes(report, "duplicate-nonce").findings, 0);
    const hit = report.warnings.find((finding) => finding.code === "duplicate-nonce");
    assert.ok(hit, JSON.stringify(report.warnings));
    assert.equal(hit.severity, "warn");
    assert.equal(hit.id, nonce(shared));
    assert.match(hit.detail, /ref-a/);
    assert.match(hit.detail, /ref-b/);
  });

  it("two refs and two nonces do not report duplicate-nonce and the audit stays balanced", () => {
    const { issuer, signed, checkpoint, extract, trust } = world();
    const first = signed("nonce-a", "ref-a", null, NOW);
    const second = signed("nonce-b", "ref-b", receiptHash(first), NOW + 1);
    const receipts = [first, second];
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([
        { ref: "ref-a", amount: "1", timestampMs: NOW },
        { ref: "ref-b", amount: "1", timestampMs: NOW + 1 },
      ]),
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    });
    assert.equal(codes(report, "duplicate-nonce").findings, 0);
    assert.equal(codes(report, "duplicate-nonce").warnings, 0);
    assert.deepEqual(
      report.findings.map((finding) => finding.code),
      [],
    );
    assert.equal(report.ok, true);
    assert.equal(report.guarantee, "unconditional");
  });

  it("one ref and one nonce on two receipts is duplicate-ref and not duplicate-nonce", () => {
    const { issuer, signed, checkpoint, extract, trust } = world();
    const first = signed("shared", "ref-dup", null, NOW, "1");
    const second = signed("shared", "ref-dup", receiptHash(first), NOW + 1, "1");
    const receipts = [first, second];
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([{ ref: "ref-dup", amount: "2", timestampMs: NOW }]),
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    });
    assert.deepEqual(
      report.findings.map((finding) => finding.code),
      ["duplicate-ref"],
    );
    assert.equal(report.findings[0]?.id, "ref-dup");
    assert.equal(codes(report, "duplicate-nonce").findings, 0);
    assert.equal(codes(report, "duplicate-nonce").warnings, 0);
  });

  it("two settled receipts with the same nonce and null refs are duplicate-nonce", () => {
    const { issuer, checkpoint, extract, trust } = world();
    const shared = nonce("nulls");
    const claims = (prev: string | null, at: number): SignedReceipt["claims"] => ({
      payer: "p",
      payee: "q",
      amount: "1",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: null,
      nonce: shared,
      prevReceiptHash: prev,
      timestampMs: at,
      outcome: "settled",
    });
    const first = signReceiptUnchecked(claims(null, NOW), issuer.privateKeyPem, issuer.publicKeyPem);
    const second = signReceiptUnchecked(
      claims(receiptHash(first), NOW + 1),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const receipts = [first, second];
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([]),
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    });
    const hit = report.findings.find((finding) => finding.code === "duplicate-nonce");
    assert.ok(hit, JSON.stringify(report.findings));
    assert.equal(hit.id, shared);
    assert.equal(codes(report, "duplicate-nonce").warnings, 0);
  });

  it("three settled receipts with refs A, A, B are duplicate-nonce", () => {
    const { issuer, signed, checkpoint, extract, trust } = world();
    const shared = "triple";
    const first = signed(shared, "ref-a", null, NOW);
    const second = signed(shared, "ref-a", receiptHash(first), NOW + 1);
    const third = signed(shared, "ref-b", receiptHash(second), NOW + 2);
    const receipts = [first, second, third];
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([
        { ref: "ref-a", amount: "2", timestampMs: NOW },
        { ref: "ref-b", amount: "1", timestampMs: NOW + 2 },
      ]),
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    });
    const hit = report.findings.find((finding) => finding.code === "duplicate-nonce");
    assert.ok(hit, JSON.stringify(report.findings));
    assert.equal(hit.id, nonce(shared));
    assert.match(hit.detail, /ref-a/);
    assert.match(hit.detail, /ref-b/);
  });

  it("two clashing receipts outside the extract window are still duplicate-nonce", () => {
    const { issuer, signed, extract, trust } = world();
    const shared = "outside";
    const first = signed(shared, "ref-a", null, END + 400_000);
    const second = signed(shared, "ref-b", receiptHash(first), END + 400_001);
    const receipts = [first, second];
    const report = audit({
      receipts,
      checkpoints: [
        signCheckpoint(
          buildCheckpointClaims(1, receipts, NOW, END + 500_000, null),
          issuer.privateKeyPem,
          issuer.publicKeyPem,
        ),
      ],
      extract: extract([]),
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    });
    assert.equal(report.counts.receipts.inScope, 0);
    const hit = report.findings.find((finding) => finding.code === "duplicate-nonce");
    assert.ok(hit, JSON.stringify(report.findings));
    assert.equal(hit.id, nonce(shared));
    assert.equal(codes(report, "duplicate-nonce").warnings, 0);
  });
});

describe("duplicate-nonce across a run of windows", () => {
  const H = 3_600_000;
  const S0 = NOW;
  const S1 = S0 + H;
  const S2 = S1 + H;

  function runOf(split: "across" | "inside" | "same-ref", pin: boolean) {
    const issuer = generateReceiptKeys();
    const rail = generateExtractKeys();
    const shared = nonce(
      split === "across" ? (pin ? "cross" : "open") : split === "same-ref" ? (pin ? "sameref" : "openref") : "inside",
    );
    const refA = split === "same-ref" ? "ref-same" : "ref-a";
    const refB = split === "same-ref" ? "ref-same" : "ref-b";
    const across = split !== "inside";
    const sign = (ref: string, at: number, prev: SignedReceipt | null): SignedReceipt =>
      signReceipt(
        {
          payer: "p",
          payee: "q",
          amount: "1",
          currency: "USD",
          policyHash: TEST_HASH,
          manifestHash: null,
          noManifest: true,
          x402PaymentRef: ref,
          nonce: shared,
          prevReceiptHash: prev ? receiptHash(prev) : null,
          timestampMs: at,
          outcome: "settled",
        },
        issuer.privateKeyPem,
        issuer.publicKeyPem,
      );
    const firstAt = across ? S0 + 600_000 : S0 + 100_000;
    const secondAt = across ? S1 + 600_000 : S0 + 200_000;
    const first = sign(refA, firstAt, null);
    // Without a usable pin, window 1 is not anchored, so a prev hash would be
    // receipt-chain-break and the warning would not be the run's only fault.
    const second = sign(refB, secondAt, pin ? first : null);
    const checkpoint = (
      epoch: number,
      receipts: SignedReceipt[],
      start: number,
      end: number,
      prev: ReturnType<typeof signCheckpoint> | null,
    ) =>
      signCheckpoint(
        buildCheckpointClaims(epoch, receipts, start, end, prev ? checkpointHash(prev) : null),
        issuer.privateKeyPem,
        issuer.publicKeyPem,
      );
    const extract = (start: number, end: number, receipts: SignedReceipt[]) =>
      signRailExtract(
        {
          accountId: "acct",
          railId: "rail",
          windowStartMs: start,
          windowEndMs: end,
          settlements: receipts.map((receipt) => ({
            ref: receipt.claims.x402PaymentRef ?? "",
            amount: "1",
            currency: "USD",
            timestampMs: receipt.claims.timestampMs,
          })),
        },
        rail.privateKeyPem,
        rail.publicKeyPem,
      );
    const c0 = across
      ? checkpoint(1, [first], S0, S1, null)
      : checkpoint(1, [first, second], S0, S1, null);
    // Same pinless walk for the checkpoint: window 1 is handed c0 and it does
    // not bind, so the chain is genesis. A prev of c0 is broken-link at 0.
    // The pinned run keeps c0 -> c1.
    const c1 = across
      ? checkpoint(2, [second], S1, S2, pin ? c0 : null)
      : checkpoint(2, [], S1, S2, c0);
    const windows = across
      ? [
          { receipts: [first], checkpoints: [c0], extract: extract(S0, S1, [first]) },
          { receipts: [second], checkpoints: [c1], extract: extract(S1, S2, [second]) },
        ]
      : [
          { receipts: [first, second], checkpoints: [c0], extract: extract(S0, S1, [first, second]) },
          { receipts: [], checkpoints: [c1], extract: extract(S1, S2, []) },
        ];
    const report = auditWindows({
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct",
        railId: "rail",
        windowStartMs: S0,
        windowEndMs: S2,
      },
      ...(pin ? { issuerTrust: { publicKeyPem: issuer.publicKeyPem } } : {}),
      windows,
    });
    return { report, shared };
  }

  function nonceHits(report: ReturnType<typeof auditWindows>, code = "duplicate-nonce") {
    return {
      runFindings: report.findings.filter((finding) => finding.code === code),
      runWarnings: report.warnings.filter((finding) => finding.code === code),
      windowFindings: report.windows.flatMap((window) => window.findings.filter((finding) => finding.code === code)),
      windowWarnings: report.windows.flatMap((window) => window.warnings.filter((finding) => finding.code === code)),
    };
  }

  it("two windows, one receipt each, same nonce and different refs, fail the run under a usable issuer pin", () => {
    const { report, shared } = runOf("across", true);
    const hits = nonceHits(report);
    assert.equal(report.ok, false, JSON.stringify(report.findings));
    assert.equal(hits.runFindings.length, 1, JSON.stringify(report.findings));
    assert.equal(hits.runFindings[0]?.id, shared);
    assert.match(hits.runFindings[0]?.detail ?? "", /ref-a/);
    assert.match(hits.runFindings[0]?.detail ?? "", /ref-b/);
    assert.equal(hits.runWarnings.length, 0);
    assert.equal(hits.windowFindings.length, 0, JSON.stringify(hits.windowFindings));
    assert.equal(hits.windowWarnings.length, 0);
  });

  it("the same two windows without an issuer pin report duplicate-nonce as a warning and stay conditional", () => {
    const { report, shared } = runOf("across", false);
    const hits = nonceHits(report);
    assert.equal(hits.runFindings.length, 0, JSON.stringify(report.findings));
    assert.equal(hits.windowFindings.length, 0, JSON.stringify(hits.windowFindings));
    assert.equal(hits.windowWarnings.length, 0, JSON.stringify(hits.windowWarnings));
    assert.equal(hits.runWarnings.length, 1, JSON.stringify(report.warnings));
    assert.equal(hits.runWarnings[0]?.severity, "warn");
    assert.equal(hits.runWarnings[0]?.id, shared);
    assert.match(hits.runWarnings[0]?.detail ?? "", /ref-a/);
    assert.match(hits.runWarnings[0]?.detail ?? "", /ref-b/);
    assert.equal(report.ok, true, JSON.stringify(report.windows.map((window) => window.findings)));
    assert.equal(report.guarantee, "conditional");
  });

  it("a nonce clash inside one window of a run is reported once", () => {
    const { report } = runOf("inside", true);
    const hits = nonceHits(report);
    assert.equal(hits.windowFindings.length, 1, JSON.stringify(hits.windowFindings));
    assert.equal(hits.runFindings.length, 0, JSON.stringify(report.findings));
    assert.equal(hits.runWarnings.length, 0);
    assert.equal(hits.windowWarnings.length, 0);
    assert.equal(
      hits.runFindings.length + hits.runWarnings.length + hits.windowFindings.length + hits.windowWarnings.length,
      1,
    );
  });

  it("two windows, one settled receipt each, same nonce and same ref, fail the run under a usable issuer pin", () => {
    const { report } = runOf("same-ref", true);
    const hits = nonceHits(report, "duplicate-ref");
    assert.equal(report.ok, false, JSON.stringify(report.findings));
    assert.equal(hits.runFindings.length, 1, JSON.stringify(report.findings));
    assert.equal(hits.runFindings[0]?.id, "ref-same");
    assert.match(hits.runFindings[0]?.detail ?? "", /receipt ref ref-same appears 2 times/);
    assert.equal(hits.runWarnings.length, 0);
    assert.equal(hits.windowFindings.length, 0, JSON.stringify(hits.windowFindings));
    assert.equal(hits.windowWarnings.length, 0);
    assert.equal(nonceHits(report).runFindings.length, 0);
    assert.equal(nonceHits(report).windowFindings.length, 0);
  });

  it("the same two windows without an issuer pin report duplicate-ref as a warning", () => {
    const { report } = runOf("same-ref", false);
    const hits = nonceHits(report, "duplicate-ref");
    assert.equal(hits.runFindings.length, 0, JSON.stringify(report.findings));
    assert.equal(hits.windowFindings.length, 0, JSON.stringify(hits.windowFindings));
    assert.equal(hits.windowWarnings.length, 0, JSON.stringify(hits.windowWarnings));
    assert.equal(hits.runWarnings.length, 1, JSON.stringify(report.warnings));
    assert.equal(hits.runWarnings[0]?.severity, "warn");
    assert.equal(hits.runWarnings[0]?.id, "ref-same");
    assert.match(hits.runWarnings[0]?.detail ?? "", /receipt ref ref-same appears 2 times/);
    assert.equal(report.ok, true, JSON.stringify(report.windows.map((window) => window.findings)));
    assert.equal(report.guarantee, "conditional");
    assert.equal(nonceHits(report).runWarnings.length, 0);
    assert.equal(nonceHits(report).windowWarnings.length, 0);
  });
});
