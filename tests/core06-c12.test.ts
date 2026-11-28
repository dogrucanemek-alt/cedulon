/**
 * CORE06-c12. The behaviour assertions are the outcomes the rewritten
 * MUST-T10-17 row and the repeated-ref rule name. On 82223e5 the row
 * still gives two outcomes for one record, and a repeated ref with
 * nothing on the other side is not named.
 */
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { audit, auditWindows, type AuditCounts, type AuditReport, type Finding } from "@cedulon/audit";
import { buildCheckpointClaims, signCheckpoint } from "@cedulon/checkpoint";
import { generateReceiptKeys, receiptHash, signReceipt, type SignedReceipt } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract, type SignedRailExtract } from "@cedulon/x402-adapter";

import { TEST_HASH } from "./hash-fixtures.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const coreText = () => readFileSync(join(root, "spec/draft-dogru-cedulon-core-06.md"), "utf8");
const flat = (s: string) => s.replace(/\s+/g, " ").trim();

function between(text: string, start: string, end: string): string {
  const normalized = text.replace(/\r\n/g, "\n");
  const i = normalized.indexOf(start);
  assert.notEqual(i, -1, `missing start: ${start}`);
  const j = normalized.indexOf(end, i + start.length);
  assert.notEqual(j, -1, `missing end: ${end}`);
  return normalized.slice(i, j);
}

function lineStarting(text: string, prefix: string): string {
  const line = text.split("\n").find((entry) => entry.startsWith(prefix));
  assert.ok(line, prefix);
  return line;
}

function has(report: { findings: Finding[]; warnings?: Finding[] }, code: string, id?: string): boolean {
  return [...report.findings, ...(report.warnings ?? [])].some(
    (f) => f.code === code && (id === undefined || f.id === id),
  );
}

function conserved(counts: AuditCounts): void {
  const r = counts.receipts;
  const s = counts.settlements;
  assert.equal(r.inScope, r.aborted + r.settled);
  assert.equal(
    r.settled,
    r.matched + r.deferred + r.carried + r.unmatched + r.repeated + r.unreconciled,
  );
  assert.equal(s.rows, s.matched + s.deferred + s.unmatched + s.repeated + s.unreconciled);
  assert.equal(r.matched, s.matched);
}

const START = 1_700_000_000_000;
const END = START + 3_600_000;
const MID = START + 1_800_000;

function world() {
  const issuer = generateReceiptKeys();
  const rail = generateExtractKeys();
  const trust = {
    publicKeyPem: rail.publicKeyPem,
    accountId: "acct",
    railId: "rail",
    windowStartMs: START,
    windowEndMs: END,
  };
  const signed = (nonce: string, amount: string, at: number, prev: string | null, ref = "dup") =>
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
        nonce: nonce.padEnd(16, "-"),
        prevReceiptHash: prev,
        timestampMs: at,
        outcome: "settled",
      },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  const chain = (amount: string, at: number, ref = "dup"): [SignedReceipt, SignedReceipt] => {
    const first = signed("na", amount, at, null, ref);
    const second = signed("nb", amount, at + 1, receiptHash(first), ref);
    return [first, second];
  };
  const checkpoint = (receipts: SignedReceipt[], start = START, end = END) =>
    signCheckpoint(
      buildCheckpointClaims(0, receipts, start, end, null),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  const extract = (
    rows: Array<{ ref: string; amount: string; timestampMs: number }> = [],
    start = START,
    end = END,
    clockSkewMs?: number,
  ) =>
    signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: start,
        windowEndMs: end,
        ...(clockSkewMs !== undefined ? { clockSkewMs } : {}),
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
  return { issuer, rail, trust, chain, checkpoint, extract, signed };
}

function codesOf(report: AuditReport, code: string): Finding[] {
  return report.findings.filter((f) => f.code === code);
}

describe("core-06 c12", () => {
  it("MUST-T10-17: each listed case has one outcome, in the row's order of precedence", () => {
    const { issuer, chain, checkpoint, extract, trust } = world();
    const pin = (start: number, end: number) => ({
      publicKeyPem: trust.publicKeyPem,
      accountId: "acct",
      railId: "rail",
      windowStartMs: start,
      windowEndMs: end,
    });
    const ex = (
      rows: Array<{ ref: string; amount?: string; timestampMs: number }>,
      start: number,
      end: number,
      clockSkewMs: number,
    ): SignedRailExtract =>
      extract(
        rows.map((row) => ({ ref: row.ref, amount: row.amount ?? "1", timestampMs: row.timestampMs })),
        start,
        end,
        clockSkewMs,
      );
    const [late] = chain("1", 95, "late");
    const covered = checkpoint([late], 0, 100);
    const base = {
      receipts: [late],
      checkpoints: [covered],
      extract: ex([], 0, 100, 10),
      trust: pin(0, 100),
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    };
    const empty = audit({ ...base, nextExtract: ex([], 100, 200, 10) });
    const outside = audit({ ...base, nextExtract: ex([{ ref: "other", timestampMs: 99 }], 100, 200, 10) });
    assert.equal(empty.ok, false);
    assert.equal(has(empty, "receipt-without-settlement"), true);
    assert.equal(has(empty, "boundary-deferred"), false);
    assert.equal(outside.ok, false);
    assert.equal(outside.guarantee, "conditional");
    assert.equal(has(outside, "boundary-deferred"), true);
    assert.equal(has(outside, "receipt-without-settlement"), false);
    assert.equal(has(outside, "extract-scope-mismatch", "other"), true);

    const windows = [
      { receipts: [], checkpoints: [], extract: ex([{ ref: "both", timestampMs: 5 }], 0, 10, 6) },
      { receipts: [], checkpoints: [], extract: ex([], 10, 20, 6) },
    ];
    const both = auditWindows({ windows, trust: pin(0, 20), issuerTrust: { publicKeyPem: issuer.publicKeyPem } });
    assert.equal(both.ok, true);
    assert.equal(both.guarantee, "conditional");
    assert.equal(has(both.windows[0]!, "boundary-deferred", "both"), true);
    assert.equal(both.findings.some((f) => f.code === "settlement-without-receipt"), false);

    const inner = auditWindows({
      windows: [
        { receipts: [], checkpoints: [], extract: ex([], 0, 1000, 10) },
        { receipts: [], checkpoints: [], extract: ex([{ ref: "inner", timestampMs: 1005 }], 1000, 2000, 10) },
      ],
      trust: pin(0, 2000),
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    });
    assert.equal(inner.ok, false);
    assert.deepEqual(
      inner.findings.filter((f) => f.code === "settlement-without-receipt").map((f) => [f.id, f.window]),
      [["inner", 1]],
    );

    const tile = auditWindows({ windows, trust: pin(0, 19), issuerTrust: { publicKeyPem: issuer.publicKeyPem } });
    assert.equal(tile.ok, false);
    assert.equal(tile.findings.some((f) => f.code === "extract-scope-mismatch" && f.id === "windows"), true);

    const must = flat(lineStarting(coreText(), "| MUST-T10-17 |"));
    const bothAt = must.indexOf("both the inner band and the outer band");
    const otherwiseAt = must.indexOf("otherwise the completeness finding");
    assert.ok(bothAt !== -1 && otherwiseAt !== -1 && bothAt < otherwiseAt, must);
    assert.match(must, /order of precedence/);
    assert.match(must, /the first that matches is the only outcome/);
    assert.match(
      must,
      /A signed neighbour extract that verifies, abuts, and carries no row hardens the deferred receipt to `receipt-without-settlement`/,
    );
    assert.match(
      must,
      /A neighbour whose every row falls outside its own window leaves the receipt `boundary-deferred`/,
    );
    assert.match(must, /single-window warning stands when the adjacent extract is not presented/);
    assert.match(must, /`\[0, 20\)` does not cover an expected `\[0, 19\)`/);
    const step5 = flat(between(coreText(), "5. Scope the receipts.", "6. Walk the receipts"));
    assert.match(step5, /order of precedence/);
    assert.match(step5, /the first that matches is the only outcome/);
    assert.match(step5, /every row falls outside its own window leaves the receipt `boundary-deferred`/);
    const stepBoth = step5.indexOf("both the inner band and the outer band");
    const stepOtherwise = step5.indexOf("otherwise the completeness finding");
    assert.ok(stepBoth !== -1 && stepOtherwise !== -1 && stepBoth < stepOtherwise, step5);
  });

  it("RA1: two zero-amount receipts, one ref, empty extract fails as receipt-without-settlement", () => {
    const { trust, chain, checkpoint, extract } = world();
    const receipts = chain("0", MID);
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([]),
      trust,
    });
    conserved(report.counts);
    assert.equal(report.ok, false);
    assert.equal(has(report, "duplicate-ref", "dup"), true);
    assert.equal(has(report, "unauthenticated-issuer"), true);
    assert.equal(has(report, "settlement-mismatch"), false);
    assert.deepEqual(
      codesOf(report, "receipt-without-settlement").map((f) => f.id),
      receipts.map((r) => r.claims.nonce),
    );
    assert.equal(report.counts.receipts.repeated, 0);
    assert.equal(report.counts.receipts.unmatched, 2);
  });

  it("RB1: two zero-amount rows, one ref, no receipt also fails as settlement-without-receipt", () => {
    const { trust, extract } = world();
    const report = audit({
      receipts: [],
      checkpoints: [],
      extract: extract([
        { ref: "dup", amount: "0", timestampMs: MID },
        { ref: "dup", amount: "0", timestampMs: MID + 1 },
      ]),
      trust,
    });
    conserved(report.counts);
    assert.equal(report.ok, false);
    assert.equal(has(report, "duplicate-ref", "dup"), true);
    assert.deepEqual(
      codesOf(report, "settlement-without-receipt").map((f) => f.detail),
      [
        "settlement dup 0 USD has no spend receipt",
        "settlement dup 0 USD has no spend receipt",
      ],
    );
    assert.equal(report.counts.settlements.repeated, 0);
    assert.equal(report.counts.settlements.unmatched, 2);
  });

  it("a repeated receipt ref with a non-zero amount and no row is receipt-without-settlement", () => {
    const { trust, chain, checkpoint, extract } = world();
    const receipts = chain("7", MID);
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([]),
      trust,
    });
    conserved(report.counts);
    assert.equal(has(report, "settlement-mismatch"), false);
    assert.deepEqual(
      codesOf(report, "receipt-without-settlement").map((f) => f.id),
      receipts.map((r) => r.claims.nonce),
    );
    assert.equal(report.counts.receipts.unmatched, 2);
    assert.equal(report.counts.receipts.repeated, 0);
  });

  it("a repeated extract ref with a non-zero amount and no receipt is settlement-without-receipt", () => {
    const { trust, extract } = world();
    const report = audit({
      receipts: [],
      checkpoints: [],
      extract: extract([
        { ref: "dup", amount: "3", timestampMs: MID },
        { ref: "dup", amount: "4", timestampMs: MID + 1 },
      ]),
      trust,
    });
    conserved(report.counts);
    assert.equal(has(report, "duplicate-ref", "dup"), true);
    assert.equal(codesOf(report, "settlement-without-receipt").some((f) => /unaccounted/.test(f.detail)), false);
    assert.deepEqual(
      codesOf(report, "settlement-without-receipt").map((f) => f.detail),
      [
        "settlement dup 3 USD has no spend receipt",
        "settlement dup 4 USD has no spend receipt",
      ],
    );
    assert.equal(report.counts.settlements.unmatched, 2);
    assert.equal(report.counts.settlements.repeated, 0);
  });

  it("a repeated ref with records on both sides is still reconciled by amount", () => {
    const { trust, chain, checkpoint, extract } = world();
    const receipts = chain("5", MID);
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([
        { ref: "dup", amount: "4", timestampMs: MID },
        { ref: "dup", amount: "4", timestampMs: MID + 1 },
      ]),
      trust,
    });
    conserved(report.counts);
    assert.equal(has(report, "receipt-without-settlement"), false);
    assert.equal(has(report, "settlement-without-receipt"), false);
    const mismatch = codesOf(report, "settlement-mismatch");
    assert.equal(mismatch.length, 1);
    assert.match(mismatch[0]!.detail, /settled 8 USD against 10 USD receipted/);
    assert.equal(report.counts.receipts.repeated, 2);
    assert.equal(report.counts.settlements.repeated, 2);
    const step9 = flat(between(coreText(), "9. ", "10. Aborted receipts"));
    assert.match(step9, /does not replace those findings/);
    assert.match(step9, /whose other side has no record at all/);
    const step8 = flat(between(coreText(), "8. For each", "9. "));
    assert.match(step8, /whether or not its `ref` repeats/);
    assert.match(step8, /Step 9 adds the amount comparison/);
    assert.match(step8, /does not replace/);
  });

  it("a repeated ref inside the edge band stays boundary-deferred", () => {
    const { trust, chain, checkpoint, extract } = world();
    const receipts = chain("1", END - 2);
    const report = audit({
      receipts,
      checkpoints: [checkpoint(receipts)],
      extract: extract([]),
      trust,
    });
    conserved(report.counts);
    assert.equal(report.ok, true);
    assert.equal(report.guarantee, "conditional");
    assert.equal(has(report, "settlement-mismatch"), false);
    assert.equal(has(report, "receipt-without-settlement"), false);
    assert.deepEqual(
      report.warnings.filter((f) => f.code === "boundary-deferred").map((f) => f.id),
      receipts.map((r) => r.claims.nonce),
    );
    assert.equal(report.counts.receipts.deferred, 2);
    assert.equal(report.counts.receipts.repeated, 0);
    assert.equal(report.counts.receipts.unmatched, 0);
  });

  it("a repeated ref outside the window is still sieved out of the completeness finding", () => {
    const { trust, chain, extract } = world();
    const receipts = chain("1", END + 1000);
    const report = audit({
      receipts,
      checkpoints: [],
      extract: extract([]),
      trust,
    });
    conserved(report.counts);
    assert.equal(has(report, "receipt-without-settlement"), false);
    assert.equal(has(report, "settlement-mismatch"), false);
    assert.equal(report.counts.receipts.inScope, 0);
    assert.equal(has(report, "duplicate-ref", "dup"), true);
  });
});
