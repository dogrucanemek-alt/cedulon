/**
 * Locks six rows of spec/notes/control-fields.md: the step 5 ref sieve,
 * the step 8 match, step 9, window coverage, checkpoint totals, and
 * duplicate nonce. Each case re-signs the receipt after changing one claim.
 * A claim the row lists makes that check's finding appear. A claim the row
 * does not list leaves that check's result as it was.
 */
import { TEST_HASH } from "./hash-fixtures.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { audit, type AuditReport } from "@cedulon/audit";
import { buildCheckpointClaims, signCheckpoint } from "@cedulon/checkpoint";
import {
  generateReceiptKeys,
  receiptHash,
  signReceipt,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract, type RailSettlement } from "@cedulon/x402-adapter";

const T0 = 1_700_000_000_000;
const TEND = T0 + 1_000_000;
const INSIDE = T0 + 1_000;
const NONCE_A = "nonce-a-0123456789";
const NONCE_B = "nonce-b-0123456789";
/** HMAC of a domain key and an interaction id, rendered as text. */
const PSEUDONYM = "ab".repeat(32);

const issuer = generateReceiptKeys();
const rail = generateExtractKeys();

const MATCH = ["settlement-mismatch", "settlement-without-receipt", "receipt-without-settlement"] as const;
const STEP9 = ["settlement-mismatch", "settlement-without-receipt", "malformed-amount"] as const;

function listed(report: AuditReport, wanted: readonly string[]): string[] {
  return [...report.findings, ...report.warnings]
    .map((finding) => finding.code)
    .filter((code) => wanted.includes(code))
    .sort();
}

function has(report: AuditReport, code: string): boolean {
  return listed(report, [code]).length > 0;
}

/** The totals comparison, as distinct from the count comparison that shares the code. */
function totalsRow(report: AuditReport): string[] {
  return report.findings
    .filter((finding) => finding.code === "checkpoint-total-mismatch" && finding.id === "epoch-1")
    .map((finding) => finding.id);
}

function claims(over: Partial<SpendReceiptClaims> = {}): SpendReceiptClaims {
  return {
    payer: "p",
    payee: "q",
    amount: "10",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-1",
    timestampMs: INSIDE,
    nonce: "n0--------------",
    prevReceiptHash: null,
    outcome: "settled",
    ...over,
  };
}

function linked(partials: Array<Partial<SpendReceiptClaims>>): SignedReceipt[] {
  const out: SignedReceipt[] = [];
  let prev: string | null = null;
  partials.forEach((partial, i) => {
    const signed = signReceipt(
      claims({
        nonce: `n${i}`.padEnd(16, "-"),
        x402PaymentRef: `ref-${i}`,
        timestampMs: INSIDE + i,
        ...partial,
        prevReceiptHash: partial.prevReceiptHash === undefined ? prev : partial.prevReceiptHash,
      }),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    out.push(signed);
    prev = receiptHash(signed);
  });
  return out;
}

function row(ref: string, amount = "10", currency = "USD", timestampMs = INSIDE): RailSettlement {
  return { ref, amount, currency, timestampMs };
}

function matching(receipts: SignedReceipt[]): RailSettlement[] {
  return receipts.map((receipt) =>
    row(receipt.claims.x402PaymentRef ?? "missing", receipt.claims.amount, receipt.claims.currency),
  );
}

function auditSpend(
  receipts: SignedReceipt[],
  rows: RailSettlement[],
  opts?: {
    totals?: Record<string, string>;
    windowEnd?: number;
    checkpointStart?: number;
    checkpointEnd?: number;
    extractStart?: number;
    extractEnd?: number;
  },
): AuditReport {
  const checkpointStart = opts?.checkpointStart ?? T0;
  const checkpointEnd = opts?.checkpointEnd ?? opts?.windowEnd ?? TEND;
  const extractStart = opts?.extractStart ?? T0;
  const extractEnd = opts?.extractEnd ?? opts?.windowEnd ?? TEND;
  const checkpointClaims = buildCheckpointClaims(1, receipts, checkpointStart, checkpointEnd, null);
  const checkpoint = signCheckpoint(
    opts?.totals === undefined ? checkpointClaims : { ...checkpointClaims, totals: opts.totals },
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const extract = signRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: extractStart,
      windowEndMs: extractEnd,
      clockSkewMs: 0,
      settlements: rows,
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  return audit({
    receipts,
    checkpoints: [checkpoint],
    settlements: rows,
    extract,
    trust: {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: extractStart,
      windowEndMs: extractEnd,
    },
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
  });
}

describe("step 5 ref sieve", () => {
  it("an unnamed receipt inside the window raises receipt-without-settlement", () => {
    const [receipt] = linked([{ x402PaymentRef: "not-on-extract", timestampMs: INSIDE }]);
    const report = auditSpend([receipt], [row("other-row")]);
    assert.equal(report.counts.receipts.inScope, 1);
    assert.equal(has(report, "receipt-without-settlement"), true);
  });

  it("moving timestampMs outside the window removes receipt-without-settlement", () => {
    const [receipt] = linked([{ x402PaymentRef: "not-on-extract", timestampMs: T0 - 1 }]);
    const report = auditSpend([receipt], [row("other-row")]);
    assert.equal(report.counts.receipts.inScope, 0);
    assert.equal(has(report, "receipt-without-settlement"), false);
  });

  it("windowEndMs decides an unnamed receipt", () => {
    const [receipt] = linked([{ x402PaymentRef: "not-on-extract", timestampMs: INSIDE }]);
    const rows = [row("other-row", "10", "USD", T0)];
    const inside = auditSpend([receipt], rows);
    const excluded = auditSpend([receipt], rows, { windowEnd: INSIDE });
    assert.equal(inside.counts.receipts.inScope, 1);
    assert.equal(has(inside, "receipt-without-settlement"), true);
    assert.equal(excluded.counts.receipts.inScope, 0);
    assert.equal(has(excluded, "receipt-without-settlement"), false);
  });

  it("a ref on the extract keeps an out-of-window receipt in scope", () => {
    const [receipt] = linked([{ x402PaymentRef: "ref-1", timestampMs: T0 - 1, amount: "10" }]);
    const report = auditSpend([receipt], [row("ref-1", "10")]);
    assert.equal(report.counts.receipts.inScope, 1);
    assert.equal(has(report, "receipt-without-settlement"), false);
    assert.equal(has(report, "settlement-without-receipt"), false);
  });

  it("changing x402PaymentRef off the extract drops that out-of-window receipt", () => {
    const [receipt] = linked([{ x402PaymentRef: "not-on-extract", timestampMs: T0 - 1 }]);
    const report = auditSpend([receipt], [row("ref-1")]);
    assert.equal(report.counts.receipts.inScope, 0);
    assert.equal(has(report, "settlement-without-receipt"), true);
  });

  it("amount does not change who is in scope", () => {
    const rows = [row("ref-1", "10")];
    const [same] = linked([{ x402PaymentRef: "ref-1", timestampMs: T0 - 1, amount: "10" }]);
    const [differ] = linked([{ x402PaymentRef: "ref-1", timestampMs: T0 - 1, amount: "11" }]);
    const matched = auditSpend([same], rows);
    const differed = auditSpend([differ], rows);
    assert.equal(matched.counts.receipts.inScope, 1);
    assert.equal(differed.counts.receipts.inScope, 1);
    assert.equal(has(differed, "settlement-without-receipt"), false);
    assert.equal(has(differed, "settlement-mismatch"), true);
  });

  it("payee does not change who is in scope", () => {
    const rows = [row("ref-1", "10")];
    const [clear] = linked([{ x402PaymentRef: "ref-1", timestampMs: T0 - 1, payee: "q" }]);
    const [pseudo] = linked([{ x402PaymentRef: "ref-1", timestampMs: T0 - 1, payee: PSEUDONYM }]);
    assert.equal(auditSpend([clear], rows).counts.receipts.inScope, 1);
    assert.equal(auditSpend([pseudo], rows).counts.receipts.inScope, 1);
  });
});

describe("step 8 match", () => {
  const rows = [row("ref-1", "10", "USD")];

  it("equal ref, amount and currency raise no settlement finding", () => {
    const [receipt] = linked([{ amount: "10", currency: "USD", x402PaymentRef: "ref-1" }]);
    assert.deepEqual(listed(auditSpend([receipt], rows), MATCH), []);
  });

  it("changing amount raises settlement-mismatch", () => {
    const [receipt] = linked([{ amount: "11", currency: "USD", x402PaymentRef: "ref-1" }]);
    assert.deepEqual(listed(auditSpend([receipt], rows), MATCH), ["settlement-mismatch"]);
  });

  it("changing currency raises settlement-mismatch", () => {
    const [receipt] = linked([{ amount: "10", currency: "EUR", x402PaymentRef: "ref-1" }]);
    assert.deepEqual(listed(auditSpend([receipt], rows), MATCH), ["settlement-mismatch"]);
  });

  it("changing x402PaymentRef raises the two completeness findings", () => {
    const [receipt] = linked([{ amount: "10", currency: "USD", x402PaymentRef: "other-ref" }]);
    assert.deepEqual(listed(auditSpend([receipt], rows), MATCH), [
      "receipt-without-settlement",
      "settlement-without-receipt",
    ]);
  });

  it("changing payee leaves the match result unchanged", () => {
    const [clear] = linked([{ amount: "10", currency: "USD", x402PaymentRef: "ref-1", payee: "q" }]);
    const [pseudo] = linked([{ amount: "10", currency: "USD", x402PaymentRef: "ref-1", payee: PSEUDONYM }]);
    assert.deepEqual(listed(auditSpend([clear], rows), MATCH), []);
    assert.deepEqual(listed(auditSpend([pseudo], rows), MATCH), []);
  });

  it("changing payer leaves the match result unchanged", () => {
    const [receipt] = linked([{ amount: "10", currency: "USD", x402PaymentRef: "ref-1", payer: "someone-else" }]);
    assert.deepEqual(listed(auditSpend([receipt], rows), MATCH), []);
  });

  it("a receipt and its row may differ in time and still match", () => {
    const [paid] = linked([{ amount: "10", currency: "USD", x402PaymentRef: "ref-1", timestampMs: INSIDE }]);
    const report = auditSpend([paid], [row("ref-1", "10", "USD", INSIDE + 60_000)]);
    assert.deepEqual(listed(report, MATCH), []);
  });
});

describe("step 9 repeated ref", () => {
  const rows = [row("rep", "3", "USD", INSIDE), row("rep", "4", "USD", INSIDE + 1)];

  function pair(overSecond: Partial<SpendReceiptClaims> = {}): SignedReceipt[] {
    return linked([
      { amount: "3", currency: "USD", x402PaymentRef: "rep", nonce: NONCE_A },
      { amount: "4", currency: "USD", x402PaymentRef: "rep", nonce: NONCE_B, ...overSecond },
    ]);
  }

  it("equal per-currency totals raise no aggregate finding", () => {
    const report = auditSpend(pair(), rows);
    assert.equal(has(report, "duplicate-ref"), true);
    assert.deepEqual(listed(report, STEP9), []);
  });

  it("changing amount raises settlement-mismatch", () => {
    const report = auditSpend(pair({ amount: "9" }), rows);
    assert.deepEqual(listed(report, STEP9), ["settlement-mismatch"]);
  });

  it("changing currency raises both aggregate findings", () => {
    const report = auditSpend(pair({ currency: "EUR" }), rows);
    assert.deepEqual(listed(report, STEP9), ["settlement-mismatch", "settlement-without-receipt"]);
  });

  it("changing x402PaymentRef off the repeated ref raises the aggregate shortfall", () => {
    const report = auditSpend(pair({ x402PaymentRef: "other-ref" }), rows);
    assert.equal(
      report.findings.some(
        (finding) => finding.code === "settlement-without-receipt" && finding.detail.includes("unaccounted"),
      ),
      true,
    );
  });

  it("changing payee leaves the aggregate result unchanged", () => {
    const balanced = auditSpend(pair(), rows);
    const pseudo = auditSpend(pair({ payee: PSEUDONYM }), rows);
    assert.deepEqual(listed(pseudo, STEP9), listed(balanced, STEP9));
  });

  it("redistributing row amounts with the same per-currency total still passes", () => {
    const receipts = linked([
      { amount: "3", currency: "USD", x402PaymentRef: "rep", nonce: NONCE_A },
      { amount: "4", currency: "USD", x402PaymentRef: "rep", nonce: NONCE_B },
    ]);
    const redistributed = [row("rep", "1", "USD", INSIDE), row("rep", "6", "USD", INSIDE + 1)];
    assert.deepEqual(listed(auditSpend(receipts, redistributed), STEP9), []);
  });
});

describe("window", () => {
  it("timestampMs outside the checkpoint window raises window-coverage", () => {
    const [inside] = linked([{ timestampMs: INSIDE }]);
    const [outside] = linked([{ timestampMs: TEND }]);
    assert.equal(has(auditSpend([inside], matching([inside])), "window-coverage"), false);
    assert.equal(has(auditSpend([outside], matching([outside])), "window-coverage"), true);
  });

  it("checkpoint endMs excludes a receipt at that instant", () => {
    const [receipt] = linked([{ timestampMs: INSIDE }]);
    const wide = auditSpend([receipt], matching([receipt]));
    const tight = auditSpend([receipt], matching([receipt]), { windowEnd: INSIDE });
    assert.equal(has(wide, "window-coverage"), false);
    assert.equal(has(tight, "window-coverage"), true);
  });

  it("amount leaves window-coverage unchanged", () => {
    const [ten] = linked([{ amount: "10", timestampMs: INSIDE }]);
    const [eleven] = linked([{ amount: "11", timestampMs: INSIDE }]);
    assert.deepEqual(listed(auditSpend([ten], matching([ten])), ["window-coverage"]), []);
    assert.deepEqual(listed(auditSpend([eleven], matching([eleven])), ["window-coverage"]), []);
  });

  it("moving only the checkpoint end changes window coverage and leaves the sieve", () => {
    const [paid] = linked([{ timestampMs: INSIDE, x402PaymentRef: "ref-1" }]);
    const rows = [row("ref-1", "10", "USD", INSIDE)];
    const wide = auditSpend([paid], rows);
    const checkpointOnly = auditSpend([paid], rows, { checkpointEnd: INSIDE });
    assert.equal(has(wide, "window-coverage"), false);
    assert.equal(has(checkpointOnly, "window-coverage"), true);
    assert.deepEqual(
      listed(checkpointOnly, ["receipt-without-settlement"]),
      listed(wide, ["receipt-without-settlement"]),
    );
  });

  it("moving only the extract end drops an unnamed receipt and leaves window coverage", () => {
    const [paid] = linked([{ timestampMs: INSIDE, x402PaymentRef: "not-on-extract" }]);
    const rows = [row("other-row", "10", "USD", T0)];
    const wide = auditSpend([paid], rows);
    const extractOnly = auditSpend([paid], rows, { extractEnd: INSIDE });
    assert.equal(wide.counts.receipts.inScope, 1);
    assert.equal(extractOnly.counts.receipts.inScope, 0);
    assert.equal(has(extractOnly, "receipt-without-settlement"), false);
    assert.equal(has(extractOnly, "window-coverage"), false);
  });

  it("payee leaves window-coverage unchanged", () => {
    const [clear] = linked([{ payee: "q", timestampMs: INSIDE }]);
    const [pseudo] = linked([{ payee: PSEUDONYM, timestampMs: INSIDE }]);
    assert.deepEqual(
      listed(auditSpend([clear], matching([clear])), ["window-coverage"]),
      listed(auditSpend([pseudo], matching([pseudo])), ["window-coverage"]),
    );
  });
});

describe("totals", () => {
  it("per-currency totals match the receipts", () => {
    const receipts = linked([
      { amount: "10", currency: "USD", x402PaymentRef: "ref-a" },
      { amount: "5", currency: "EUR", x402PaymentRef: "ref-b" },
    ]);
    const report = auditSpend(receipts, matching(receipts), { totals: { EUR: "5", USD: "10" } });
    assert.deepEqual(totalsRow(report), []);
  });

  it("changing amount raises checkpoint-total-mismatch", () => {
    const [receipt] = linked([{ amount: "11", currency: "USD", x402PaymentRef: "ref-1" }]);
    const report = auditSpend([receipt], matching([receipt]), { totals: { USD: "10" } });
    assert.deepEqual(totalsRow(report), ["epoch-1"]);
  });

  it("changing currency raises checkpoint-total-mismatch", () => {
    const [usd] = linked([{ amount: "10", currency: "USD", x402PaymentRef: "ref-1" }]);
    const [eur] = linked([{ amount: "10", currency: "EUR", x402PaymentRef: "ref-1" }]);
    assert.deepEqual(totalsRow(auditSpend([usd], matching([usd]), { totals: { USD: "10" } })), []);
    assert.deepEqual(totalsRow(auditSpend([eur], matching([eur]), { totals: { USD: "10" } })), ["epoch-1"]);
  });

  it("totals exclude an aborted receipt", () => {
    const receipts = linked([
      { amount: "10", currency: "USD", x402PaymentRef: "ref-a", outcome: "settled" },
      { amount: "7", currency: "USD", x402PaymentRef: "ref-b", outcome: "aborted" },
    ]);
    const report = auditSpend(receipts, matching(receipts), { totals: { USD: "10" } });
    assert.deepEqual(totalsRow(report), []);
  });

  it("changing payee leaves the currency total in place", () => {
    const [clear] = linked([{ amount: "10", currency: "USD", payee: "q" }]);
    const [pseudo] = linked([{ amount: "10", currency: "USD", payee: PSEUDONYM }]);
    assert.deepEqual(totalsRow(auditSpend([clear], matching([clear]))), []);
    assert.deepEqual(totalsRow(auditSpend([pseudo], matching([pseudo]))), []);
  });
});

describe("duplicate nonce", () => {
  it("one nonce on two settled refs raises duplicate-nonce", () => {
    const receipts = linked([
      { nonce: NONCE_A, x402PaymentRef: "ref-a" },
      { nonce: NONCE_A, x402PaymentRef: "ref-b" },
    ]);
    assert.equal(has(auditSpend(receipts, matching(receipts)), "duplicate-nonce"), true);
  });

  it("a second nonce removes duplicate-nonce", () => {
    const receipts = linked([
      { nonce: NONCE_A, x402PaymentRef: "ref-a" },
      { nonce: NONCE_B, x402PaymentRef: "ref-b" },
    ]);
    assert.equal(has(auditSpend(receipts, matching(receipts)), "duplicate-nonce"), false);
  });

  it("one shared ref suppresses duplicate-nonce", () => {
    const receipts = linked([
      { nonce: NONCE_A, x402PaymentRef: "ref-same" },
      { nonce: NONCE_A, x402PaymentRef: "ref-same" },
    ]);
    assert.equal(has(auditSpend(receipts, matching(receipts)), "duplicate-nonce"), false);
    assert.equal(has(auditSpend(receipts, matching(receipts)), "duplicate-ref"), true);
  });

  it("aborting one receipt removes duplicate-nonce", () => {
    const receipts = linked([
      { nonce: NONCE_A, x402PaymentRef: "ref-a", outcome: "settled" },
      { nonce: NONCE_A, x402PaymentRef: "ref-b", outcome: "aborted" },
    ]);
    assert.equal(has(auditSpend(receipts, matching(receipts)), "duplicate-nonce"), false);
  });

  it("changing amount leaves duplicate-nonce in place", () => {
    const base = linked([
      { nonce: NONCE_A, x402PaymentRef: "ref-a", amount: "10" },
      { nonce: NONCE_A, x402PaymentRef: "ref-b", amount: "10" },
    ]);
    const changed = linked([
      { nonce: NONCE_A, x402PaymentRef: "ref-a", amount: "10" },
      { nonce: NONCE_A, x402PaymentRef: "ref-b", amount: "99" },
    ]);
    assert.equal(has(auditSpend(base, matching(base)), "duplicate-nonce"), true);
    assert.equal(has(auditSpend(changed, matching(changed)), "duplicate-nonce"), true);
  });

  it("changing payee leaves duplicate-nonce in place", () => {
    const base = linked([
      { nonce: NONCE_A, x402PaymentRef: "ref-a", payee: "q" },
      { nonce: NONCE_A, x402PaymentRef: "ref-b", payee: "q" },
    ]);
    const pseudo = linked([
      { nonce: NONCE_A, x402PaymentRef: "ref-a", payee: PSEUDONYM },
      { nonce: NONCE_A, x402PaymentRef: "ref-b", payee: PSEUDONYM },
    ]);
    assert.deepEqual(
      listed(auditSpend(base, matching(base)), ["duplicate-nonce"]),
      listed(auditSpend(pseudo, matching(pseudo)), ["duplicate-nonce"]),
    );
  });

  it("the shared steps and the corrected rows name the fields they read", () => {
    const note = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "spec", "notes", "control-fields.md"), "utf8");
    assert.equal(note.includes("Checkpoint signature and payload equality"), true);
    assert.equal(note.includes("verifyCheckpointUnderPin"), true);
    const boundary = note.slice(note.indexOf("| step 5 boundary"));
    const boundaryRow = boundary.slice(0, boundary.indexOf("\n"));
    assert.equal(boundaryRow.includes("timestampMs"), true);
    assert.equal(boundaryRow.includes("nonce"), true);
    const step8 = note.slice(note.indexOf("| step 8 completeness"));
    const step8Row = step8.slice(0, step8.indexOf("\n"));
    assert.equal(step8Row.includes("amount"), true);
    assert.equal(step8Row.includes("currency"), true);
    const counterparty = note.slice(note.indexOf("| counterparty unbound"));
    const counterpartyRow = counterparty.slice(0, counterparty.indexOf("\n"));
    assert.equal(counterpartyRow.includes("`counterparty`"), true);
    assert.equal(counterpartyRow.includes("both"), true);
  });
});
