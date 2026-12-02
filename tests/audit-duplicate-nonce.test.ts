import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { audit, type AuditReport } from "@cedulon/audit";
import { buildCheckpointClaims, signCheckpoint } from "@cedulon/checkpoint";
import { generateReceiptKeys, receiptHash, signReceipt, type SignedReceipt } from "@cedulon/receipts";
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
});
