import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { audit, type AuditReport } from "@cedulon/audit";
import { buildCheckpointClaims, signCheckpoint } from "@cedulon/checkpoint";
import { canonical } from "@cedulon/core";
import { generateReceiptKeys, receiptHash, signReceipt, type SignedReceipt } from "@cedulon/receipts";
import {
  generateExtractKeys,
  railExtractShapeRefusal,
  signRailExtract,
  type RailExtractBody,
} from "@cedulon/x402-adapter";

import {
  CAMT053_RAIL_ID,
  CONVERTER_RULES,
  REFERENCE_RULES,
  camt053ToCanonical,
  camt053ToRailExtract,
  isCamt053Refusal,
  type Camt053Extract,
} from "../interop/camt053/convert.ts";
import { TEST_HASH } from "./hash-fixtures.ts";

const fixtures = join(dirname(fileURLToPath(import.meta.url)), "..", "interop", "camt053", "fixtures");
const IBAN = "DE89370400440532013000";
const DAY = Date.UTC(2026, 10, 25);
const NEXT = Date.UTC(2026, 10, 26);

function readFixture(name: string): string {
  return readFileSync(join(fixtures, name), "utf8");
}

function expectCode(xml: string, code: string): void {
  assert.throws(
    () => camt053ToRailExtract(xml),
    (err: unknown) => {
      assert.ok(isCamt053Refusal(err), err instanceof Error ? err.message : "not a refusal");
      assert.equal(err.code, code, err.message);
      return true;
    },
  );
}

function wrap(entries: string): string {
  return (
    `<?xml version="1.0" encoding="UTF-8"?>` +
    `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">` +
    `<BkToCstmrStmt><Stmt>` +
    `<FrToDt><FrDtTm>2026-11-25T00:00:00Z</FrDtTm><ToDtTm>2026-11-26T00:00:00Z</ToDtTm></FrToDt>` +
    `<Acct><Id><IBAN>${IBAN}</IBAN></Id></Acct>` +
    entries +
    `</Stmt></BkToCstmrStmt></Document>`
  );
}

function sepa(id: string, amount: string, when: string, ind: "CRDT" | "DBIT" = "DBIT", ccy = "EUR"): string {
  return (
    `<Ntry><Amt Ccy="${ccy}">${amount}</Amt><CdtDbtInd>${ind}</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>` +
    `<BookgDt><DtTm>${when}</DtTm></BookgDt>` +
    `<NtryDtls><TxDtls><Refs><EndToEndId>${id}</EndToEndId></Refs>` +
    `<Amt Ccy="${ccy}">${amount}</Amt><CdtDbtInd>${ind}</CdtDbtInd>` +
    `<RltdDts><TxDtTm>${when}</TxDtTm></RltdDts>` +
    `</TxDtls></NtryDtls></Ntry>`
  );
}

type RowSpec = { ref: string; amount: string; at: number; nonce: string };

function chain(keys: { privateKeyPem: string; publicKeyPem: string }, rows: RowSpec[]): SignedReceipt[] {
  const out: SignedReceipt[] = [];
  for (const row of rows) {
    out.push(
      signReceipt(
        {
          payer: "payer",
          payee: "payee-1",
          amount: row.amount,
          currency: "EUR",
          policyHash: TEST_HASH,
          manifestHash: null,
          noManifest: true,
          x402PaymentRef: row.ref,
          timestampMs: row.at,
          nonce: row.nonce,
          prevReceiptHash: out.length === 0 ? null : receiptHash(out[out.length - 1]!),
          outcome: "settled",
        },
        keys.privateKeyPem,
        keys.publicKeyPem,
      ),
    );
  }
  return out;
}

function dump(report: AuditReport): string {
  return JSON.stringify({
    ok: report.ok,
    guarantee: report.guarantee,
    summary: report.summary,
    findings: report.findings.map((f) => f.code),
    warnings: report.warnings.map((w) => w.code),
  });
}

/**
 * Three presentations of one body.
 * Unsigned: the rows alone, which is what an unsigned statement can honestly be.
 * Signed, unpinned: a test key proves internal consistency and not origin.
 * Signed and pinned: the verifier holds that test key out of band and states the scope.
 */
function present(body: Camt053Extract, rows: RowSpec[]) {
  const issuer = generateReceiptKeys();
  const receipts = chain(issuer, rows);
  const checkpoints =
    receipts.length === 0
      ? []
      : [
          signCheckpoint(
            buildCheckpointClaims(1, receipts, body.windowStartMs, body.windowEndMs, null),
            issuer.privateKeyPem,
            issuer.publicKeyPem,
          ),
        ];
  const issuerTrust = receipts.length === 0 ? undefined : { publicKeyPem: issuer.publicKeyPem };
  const base = {
    receipts,
    checkpoints,
    ...(issuerTrust ? { issuerTrust } : {}),
  };
  const rail = generateExtractKeys();
  const extract = signRailExtract(body as RailExtractBody, rail.privateKeyPem, rail.publicKeyPem);
  return {
    unsigned: audit({ ...base, settlements: body.settlements }),
    signedUnpinned: audit({ ...base, extract }),
    signedPinned: audit({
      ...base,
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: body.accountId,
        railId: body.railId,
        windowStartMs: body.windowStartMs,
        windowEndMs: body.windowEndMs,
      },
    }),
  };
}

describe("camt.053 reference rules are quoted, not invented", () => {
  it("SEPA EndToEndId, card TxRef, and x402 txHash:logIndex each name their source", () => {
    assert.equal(REFERENCE_RULES.length, 3);
    const sepa = REFERENCE_RULES[0]!;
    assert.equal(sepa.channel, "SEPA Credit Transfer");
    assert.equal(sepa.field, "EndToEndId");
    assert.equal(sepa.camtPath, "Ntry/NtryDtls/TxDtls/Refs/EndToEndId");
    assert.match(sepa.source, /EPC115-06/);
    assert.match(sepa.source, /NOTPROVIDED/);
    assert.match(sepa.source, /AT-41/);
    assert.match(sepa.source, /NtryDtls\/TxDtls\/Refs\/EndToEndId/);

    const card = REFERENCE_RULES[1]!;
    assert.equal(card.field, "TxRef");
    assert.equal(card.camtPath, "Ntry/NtryDtls/TxDtls/CardTx/Tx/Indv/TxId/TxRef");
    assert.match(card.source, /\/TxDtls\/CardTx/);
    assert.match(card.source, /TransactionIdentifier1/);
    assert.match(card.source, /SaleRefNb is a different optional element/);

    const x402 = REFERENCE_RULES[2]!;
    assert.equal(x402.field, "txHash:logIndex");
    assert.equal(x402.camtPath, null);
    assert.match(x402.source, /draft-dogru-cedulon-core-05/);
    assert.match(x402.source, /x402PaymentRef/);
    assert.match(x402.source, /MUST-T10-3/);
    assert.match(x402.source, /txHash/);
    assert.match(x402.source, /not an ISO 20022 element/);

    assert.match(CONVERTER_RULES.window, /half-open/);
    assert.match(CONVERTER_RULES.direction, /cdtDbtInd/);
    assert.match(CONVERTER_RULES.partial, /partial-entry/);
    assert.match(CONVERTER_RULES.reference, /NOTPROVIDED/);
    assert.match(CONVERTER_RULES.outsideWindow, /extract-scope-mismatch/);
    assert.match(CONVERTER_RULES.failClosed, /does not return the rows/);
  });
});

describe("camt.053 → Rail Extract", () => {
  it("a balanced day: IBAN, half-open window, minor units, SEPA ref and card TxRef, canonical JSON", () => {
    const xml = readFixture("balanced-day.xml");
    const body = camt053ToRailExtract(xml);
    assert.equal(body.accountId, IBAN);
    assert.equal(body.railId, CAMT053_RAIL_ID);
    assert.equal(body.windowStartMs, DAY);
    assert.equal(body.windowEndMs, NEXT);
    assert.deepEqual(body.settlements, [
      {
        ref: "E2E-DAY-1",
        amount: "1000",
        currency: "EUR",
        timestampMs: Date.UTC(2026, 10, 25, 9),
        cdtDbtInd: "DBIT",
      },
      {
        ref: "CARD-DAY-1",
        amount: "250",
        currency: "EUR",
        timestampMs: Date.UTC(2026, 10, 25, 11),
        cdtDbtInd: "DBIT",
      },
    ]);
    const text = camt053ToCanonical(xml);
    assert.equal(text, canonical(body));
    assert.equal(text, canonical(JSON.parse(text) as unknown));
    assert.equal(text.includes(": "), false);
    assert.equal(railExtractShapeRefusal(body), null);
  });

  it("several TxDtls whose amounts sum to the entry are one settlement each", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">10.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>` +
        `<BookgDt><DtTm>2026-11-25T09:00:00Z</DtTm></BookgDt><NtryDtls>` +
        `<TxDtls><Refs><EndToEndId>E2E-A</EndToEndId></Refs><Amt Ccy="EUR">6.00</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `<RltdDts><TxDtTm>2026-11-25T09:00:00Z</TxDtTm></RltdDts></TxDtls>` +
        `<TxDtls><Refs><EndToEndId>E2E-B</EndToEndId></Refs><Amt Ccy="EUR">4.00</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `<RltdDts><TxDtTm>2026-11-25T09:30:00Z</TxDtTm></RltdDts></TxDtls>` +
        `</NtryDtls></Ntry>`,
    );
    const body = camt053ToRailExtract(xml);
    assert.deepEqual(
      body.settlements.map((row) => [row.ref, row.amount, row.timestampMs]),
      [
        ["E2E-A", "600", Date.UTC(2026, 10, 25, 9)],
        ["E2E-B", "400", Date.UTC(2026, 10, 25, 9, 30)],
      ],
    );
  });

  it("TxDtls amounts that do not sum to the entry are partial-entry-amount", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">10.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>` +
        `<BookgDt><DtTm>2026-11-25T09:00:00Z</DtTm></BookgDt><NtryDtls>` +
        `<TxDtls><Refs><EndToEndId>E2E-A</EndToEndId></Refs><Amt Ccy="EUR">6.00</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `<RltdDts><TxDtTm>2026-11-25T09:00:00Z</TxDtTm></RltdDts></TxDtls>` +
        `<TxDtls><Refs><EndToEndId>E2E-B</EndToEndId></Refs><Amt Ccy="EUR">3.00</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `<RltdDts><TxDtTm>2026-11-25T09:30:00Z</TxDtTm></RltdDts></TxDtls>` +
        `</NtryDtls></Ntry>`,
    );
    expectCode(xml, "partial-entry-amount");
  });

  it("an entry with no TxDtls is partial-entry, and AcctSvcrRef is not a ref", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">10.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>` +
        `<AcctSvcrRef>SVCR-NOT-A-REF</AcctSvcrRef>` +
        `<BookgDt><DtTm>2026-11-25T09:00:00Z</DtTm></BookgDt></Ntry>`,
    );
    expectCode(xml, "partial-entry");
  });

  it("NOTPROVIDED is the EPC sentinel for a missing originator reference", () => {
    expectCode(
      wrap(sepa("NOTPROVIDED", "1.00", "2026-11-25T09:00:00Z")),
      "missing-endtoendid",
    );
  });

  it("a payment with no EndToEndId is refused, and the servicer reference is not adopted", () => {
    const xml = readFixture("missing-endtoendid.xml");
    assert.match(xml, /SVCR-NOT-A-REF/);
    expectCode(xml, "missing-endtoendid");
    assert.throws(() => camt053ToCanonical(xml), (err: unknown) => {
      assert.ok(isCamt053Refusal(err));
      assert.equal(err.code, "missing-endtoendid");
      return true;
    });
  });

  it("EndToEndId beside CardTx is ambiguous-ref", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">2.50</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>` +
        `<BookgDt><DtTm>2026-11-25T11:00:00Z</DtTm></BookgDt><NtryDtls><TxDtls>` +
        `<Refs><EndToEndId>E2E-AND-CARD</EndToEndId></Refs>` +
        `<Amt Ccy="EUR">2.50</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `<RltdDts><TxDtTm>2026-11-25T11:00:00Z</TxDtTm></RltdDts>` +
        `<CardTx><Tx><Indv><TxId><TxDtTm>2026-11-25T11:00:00Z</TxDtTm><TxRef>CARD-X</TxRef></TxId></Indv></Tx></CardTx>` +
        `</TxDtls></NtryDtls></Ntry>`,
    );
    expectCode(xml, "ambiguous-ref");
  });

  it("an aggregated card entry is not one TxRef", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">2.50</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>` +
        `<BookgDt><DtTm>2026-11-25T11:00:00Z</DtTm></BookgDt><NtryDtls><TxDtls>` +
        `<Amt Ccy="EUR">2.50</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `<RltdDts><TxDtTm>2026-11-25T11:00:00Z</TxDtTm></RltdDts>` +
        `<CardTx><Tx><Aggtd/></Tx></CardTx>` +
        `</TxDtls></NtryDtls></Ntry>`,
    );
    expectCode(xml, "ambiguous-card-tx");
  });

  it("the same EndToEndId twice is duplicate-ref", () => {
    const when = "2026-11-25T09:00:00Z";
    expectCode(
      wrap(sepa("E2E-SAME", "1.00", when) + sepa("E2E-SAME", "1.00", "2026-11-25T10:00:00Z")),
      "duplicate-ref",
    );
  });

  it("a DOCTYPE is refused before any entity could be read", () => {
    expectCode(
      `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE Document><Document></Document>`,
      "unsupported-doctype",
    );
  });

  it("a currency with no ISO 4217 exponent in this table is unknown-currency", () => {
    expectCode(wrap(sepa("E2E-XXX", "1.00", "2026-11-25T09:00:00Z", "DBIT", "XXX")), "unknown-currency");
  });

  it("a date with no time is missing-booking-datetime", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>` +
        `<BookgDt><Dt>2026-11-25</Dt></BookgDt><NtryDtls><TxDtls>` +
        `<Refs><EndToEndId>E2E-DATE</EndToEndId></Refs><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `</TxDtls></NtryDtls></Ntry>`,
    );
    expectCode(xml, "missing-booking-datetime");
  });

  it("BookgDt carrying both a date and a datetime is ambiguous-timestamp", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>` +
        `<BookgDt><Dt>2026-11-25</Dt><DtTm>2026-11-25T09:00:00Z</DtTm></BookgDt><NtryDtls><TxDtls>` +
        `<Refs><EndToEndId>E2E-BOTH</EndToEndId></Refs><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `</TxDtls></NtryDtls></Ntry>`,
    );
    expectCode(xml, "ambiguous-timestamp");
  });

  it("an offset datetime is one UTC millisecond, and JPY has a zero exponent", () => {
    const offset = camt053ToRailExtract(wrap(sepa("E2E-OFF", "1.00", "2026-11-25T10:00:00+01:00")));
    assert.equal(offset.settlements[0]!.timestampMs, Date.UTC(2026, 10, 25, 9));
    const yen = camt053ToRailExtract(wrap(sepa("E2E-JPY", "100", "2026-11-25T09:00:00Z", "DBIT", "JPY")));
    assert.equal(yen.settlements[0]!.amount, "100");
    assert.equal(yen.settlements[0]!.currency, "JPY");
  });

  it("a reversal is not given a sign", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><RvslInd>true</RvslInd><Sts><Cd>BOOK</Cd></Sts>` +
        `<BookgDt><DtTm>2026-11-25T09:00:00Z</DtTm></BookgDt><NtryDtls><TxDtls>` +
        `<Refs><EndToEndId>E2E-REV</EndToEndId></Refs><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `<RltdDts><TxDtTm>2026-11-25T09:00:00Z</TxDtTm></RltdDts></TxDtls></NtryDtls></Ntry>`,
    );
    expectCode(xml, "reversal-entry");
  });

  it("a status other than BOOK is unbooked-entry", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>PDNG</Cd></Sts>` +
        `<BookgDt><DtTm>2026-11-25T09:00:00Z</DtTm></BookgDt><NtryDtls><TxDtls>` +
        `<Refs><EndToEndId>E2E-PDNG</EndToEndId></Refs><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd>` +
        `<RltdDts><TxDtTm>2026-11-25T09:00:00Z</TxDtTm></RltdDts></TxDtls></NtryDtls></Ntry>`,
    );
    expectCode(xml, "unbooked-entry");
  });

  it("a TxDtls direction that disagrees with the entry is ambiguous-cdtdbtind", () => {
    const xml = wrap(
      `<Ntry><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>` +
        `<BookgDt><DtTm>2026-11-25T09:00:00Z</DtTm></BookgDt><NtryDtls><TxDtls>` +
        `<Refs><EndToEndId>E2E-DIR</EndToEndId></Refs><Amt Ccy="EUR">1.00</Amt><CdtDbtInd>CRDT</CdtDbtInd>` +
        `<RltdDts><TxDtTm>2026-11-25T09:00:00Z</TxDtTm></RltdDts></TxDtls></NtryDtls></Ntry>`,
    );
    expectCode(xml, "ambiguous-cdtdbtind");
  });
});

describe("camt.053 vectors through @cedulon/audit", () => {
  it("balanced day: unsigned is conditional; a test key without a pin stays conditional; the pin makes it unconditional", () => {
    const body = camt053ToRailExtract(readFixture("balanced-day.xml"));
    const reports = present(body, [
      { ref: "E2E-DAY-1", amount: "1000", at: Date.UTC(2026, 10, 25, 9), nonce: "n-day-1-0123456789" },
      { ref: "CARD-DAY-1", amount: "250", at: Date.UTC(2026, 10, 25, 11), nonce: "n-day-2-0123456789" },
    ]);
    assert.equal(reports.unsigned.guarantee, "conditional", dump(reports.unsigned));
    assert.equal(reports.unsigned.ok, true, dump(reports.unsigned));
    assert.ok(
      reports.unsigned.warnings.some((w) => w.code === "unauthenticated-extract" && /unsigned/.test(w.detail)),
      dump(reports.unsigned),
    );
    assert.equal(reports.signedUnpinned.guarantee, "conditional", dump(reports.signedUnpinned));
    assert.equal(reports.signedUnpinned.ok, true, dump(reports.signedUnpinned));
    assert.ok(
      reports.signedUnpinned.warnings.some(
        (w) => w.code === "unauthenticated-extract" && /internal consistency/.test(w.detail),
      ),
      dump(reports.signedUnpinned),
    );
    assert.equal(reports.signedPinned.guarantee, "unconditional", dump(reports.signedPinned));
    assert.equal(reports.signedPinned.ok, true, dump(reports.signedPinned));
    assert.equal(reports.signedPinned.summary, "audit: balanced", dump(reports.signedPinned));
    assert.equal(
      reports.signedPinned.warnings.some((w) => w.code === "unauthenticated-extract"),
      false,
      dump(reports.signedPinned),
    );
  });

  it("a payment with no receipt stays a completeness failure; the pin removes only the unsigned warning", () => {
    const body = camt053ToRailExtract(readFixture("no-receipt.xml"));
    assert.equal(body.settlements[0]!.ref, "E2E-NO-RECEIPT");
    assert.equal(body.settlements[0]!.amount, "400");
    assert.equal(body.settlements[0]!.cdtDbtInd, "CRDT");
    const reports = present(body, []);
    for (const report of [reports.unsigned, reports.signedUnpinned, reports.signedPinned]) {
      assert.equal(report.ok, false, dump(report));
      assert.ok(report.findings.some((f) => f.code === "settlement-without-receipt"), dump(report));
    }
    assert.equal(reports.unsigned.guarantee, "conditional", dump(reports.unsigned));
    assert.equal(reports.signedUnpinned.guarantee, "conditional", dump(reports.signedUnpinned));
    assert.equal(reports.signedPinned.guarantee, "unconditional", dump(reports.signedPinned));
    assert.equal(
      reports.signedPinned.warnings.some((w) => w.code === "unauthenticated-extract"),
      false,
      dump(reports.signedPinned),
    );
  });

  it("an amount that does not match the receipt is settlement-mismatch under either signature", () => {
    const body = camt053ToRailExtract(readFixture("amount-mismatch.xml"));
    assert.equal(body.settlements[0]!.amount, "1000");
    const reports = present(body, [
      { ref: "E2E-AMOUNT", amount: "900", at: Date.UTC(2026, 10, 25, 10), nonce: "n-amount-012345678" },
    ]);
    for (const report of [reports.unsigned, reports.signedUnpinned, reports.signedPinned]) {
      assert.equal(report.ok, false, dump(report));
      assert.ok(report.findings.some((f) => f.code === "settlement-mismatch"), dump(report));
    }
    assert.equal(reports.unsigned.guarantee, "conditional", dump(reports.unsigned));
    assert.equal(reports.signedPinned.guarantee, "unconditional", dump(reports.signedPinned));
    assert.equal(
      reports.signedPinned.warnings.some((w) => w.code === "unauthenticated-extract"),
      false,
      dump(reports.signedPinned),
    );
  });

  it("a row outside FrToDt is kept, and the signed extract reports extract-scope-mismatch; the pin does not clear it", () => {
    const body = camt053ToRailExtract(readFixture("outside-window.xml"));
    assert.equal(body.settlements[0]!.ref, "E2E-OUTSIDE");
    assert.ok(body.settlements[0]!.timestampMs >= body.windowEndMs);
    const reports = present(body, [
      { ref: "E2E-OUTSIDE", amount: "100", at: Date.UTC(2026, 10, 25, 9), nonce: "n-outside-01234567" },
    ]);
    // Rows alone have no declared window, so the scope finding is not available there.
    assert.equal(
      reports.unsigned.findings.some((f) => f.code === "extract-scope-mismatch"),
      false,
      dump(reports.unsigned),
    );
    assert.equal(reports.unsigned.guarantee, "conditional", dump(reports.unsigned));
    assert.ok(
      reports.signedUnpinned.findings.some((f) => f.code === "extract-scope-mismatch"),
      dump(reports.signedUnpinned),
    );
    assert.equal(reports.signedUnpinned.guarantee, "conditional", dump(reports.signedUnpinned));
    assert.ok(
      reports.signedPinned.findings.some((f) => f.code === "extract-scope-mismatch"),
      dump(reports.signedPinned),
    );
    assert.equal(reports.signedPinned.ok, false, dump(reports.signedPinned));
    assert.equal(reports.signedPinned.guarantee, "conditional", dump(reports.signedPinned));
    assert.equal(
      reports.signedPinned.warnings.some((w) => w.code === "unauthenticated-extract"),
      false,
      dump(reports.signedPinned),
    );
  });
});
