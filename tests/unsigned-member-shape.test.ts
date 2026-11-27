import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";

import { audit, type AuditInput, type AuditReport } from "@cedulon/audit";
import { MemoryTransparencyService, buildCheckpointClaims, checkpointHash, signCheckpoint } from "@cedulon/checkpoint";
import { generateManifestKeys, manifestHash, signManifest } from "@cedulon/manifest";
import { counterSign, generateReceiptKeys, receiptHash, signReceipt } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";

import { TEST_HASH } from "./hash-fixtures.ts";

/**
 * core-06 presentation: an unsigned member is outside the signed octets.
 * Missing, null, a number, an empty string, or garbage is the same named
 * result as a value that differs, under a usable pin, no pin, and an
 * unreadable pin. It is not presented-object-malformed. Spend Receipt
 * claims are named per claim. With no usable issuer pin the findings
 * depend on which claim differs, and a non-object claims value is the
 * payer row. The row names are the table in {{presentation}}.
 */
const H = 3_600_000;
const S0 = 1_700_000_000_000;
const issuer = generateReceiptKeys();
const other = generateReceiptKeys();
const rail = generateExtractKeys();
const payee = generateReceiptKeys();
const publisher = generateManifestKeys();

function spend(nonce: string, ref: string, timestampMs: number, prev: string | null) {
  return signReceipt(
    {
      payer: "payer",
      payee: "payee-1",
      amount: "1",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: ref,
      timestampMs,
      nonce: nonce.padEnd(16, "-"),
      prevReceiptHash: prev,
      outcome: "settled",
    },
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
}

function checkpointOf(epoch: number, receipts: ReturnType<typeof spend>[], start: number, end: number, prev: string | null) {
  return signCheckpoint(
    buildCheckpointClaims(epoch, receipts, start, end, prev),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
}

function extractOf(start: number, end: number, ref: string, timestampMs: number) {
  return signRailExtract(
    {
      accountId: "acct",
      railId: "rail",
      windowStartMs: start,
      windowEndMs: end,
      settlements: [{ ref, amount: "1", currency: "USD", timestampMs }],
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
}

const trust = {
  publicKeyPem: rail.publicKeyPem,
  accountId: "acct",
  railId: "rail",
  windowStartMs: S0,
  windowEndMs: S0 + H,
};

const BAD = ["absent", "null", "number", "empty", "garbage"] as const;

function apply(object: Record<string, unknown>, key: string, shape: (typeof BAD)[number] | "differs", differs: unknown) {
  if (shape === "differs") return { ...object, [key]: differs };
  if (shape === "absent") {
    const { [key]: _drop, ...rest } = object;
    return rest;
  }
  if (shape === "null") return { ...object, [key]: null };
  if (shape === "number") return { ...object, [key]: 5 };
  if (shape === "empty") return { ...object, [key]: "" };
  return { ...object, [key]: "garbage" };
}

function named(report: AuditReport) {
  return {
    ok: report.ok,
    findings: report.findings.map((f) => f.code).sort(),
    warnings: report.warnings.map((f) => f.code).sort(),
  };
}

function run(input: AuditInput) {
  return named(audit(input));
}

describe("unsigned member shape", () => {
  it("missing, null, a number, empty, or garbage matches the differs result, not presented-object-malformed", () => {
    const r1 = spend("n1", "ref-1", S0 + 600_000, null);
    const cp = checkpointOf(0, [r1], S0, S0 + H, null);
    const ex = extractOf(S0, S0 + H, "ref-1", S0 + 600_000);
    const base: AuditInput = {
      receipts: [r1],
      checkpoints: [cp],
      extract: ex,
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    };

    const r0 = spend("a0", "ref-0", S0 - H + 1_000, null);
    const cp0 = checkpointOf(0, [r0], S0 - H, S0, null);
    const rA = spend("a1", "ref-1", S0 + 600_000, receiptHash(r0));
    const cpFollow = signCheckpoint(
      buildCheckpointClaims(1, [rA], S0, S0 + H, checkpointHash(cp0)),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const anchored: AuditInput = {
      receipts: [rA],
      checkpoints: [cpFollow],
      extract: extractOf(S0, S0 + H, "ref-1", S0 + 600_000),
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      anchorCheckpoint: cp0,
    };

    const cs = counterSign(r1, payee.privateKeyPem, payee.publicKeyPem);
    const cpcs = checkpointOf(0, [cs], S0, S0 + H, null);
    const countersigned: AuditInput = {
      receipts: [cs],
      checkpoints: [cpcs],
      extract: ex,
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      payeeTrust: { "payee-1": payee.publicKeyPem },
    };

    const delivered = createHash("sha256").update("goods").digest("hex");
    const manifest = signManifest(
      {
        description: "d",
        amount: "1",
        currency: "USD",
        acceptanceCriteriaHash: delivered,
        cancelCondition: "none",
        expiresAtMs: S0 + 600_000,
      },
      publisher.privateKeyPem,
      publisher.publicKeyPem,
    );
    const rm = signReceipt(
      {
        payer: "payer",
        payee: "payee-1",
        amount: "1",
        currency: "USD",
        policyHash: TEST_HASH,
        manifestHash: manifestHash(manifest),
        noManifest: false,
        x402PaymentRef: "ref-1",
        timestampMs: S0 + 600_000,
        nonce: "n1".padEnd(16, "-"),
        prevReceiptHash: null,
        outcome: "settled",
      },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const manifested: AuditInput = {
      receipts: [rm],
      checkpoints: [checkpointOf(0, [rm], S0, S0 + H, null)],
      extract: ex,
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      manifest,
      manifestTrust: { publicKeyPem: publisher.publicKeyPem },
    };

    const log = new MemoryTransparencyService(issuer);
    const inc = { ...log.register(cp.coseHex), checkpoint: cp };
    const witnessed: AuditInput = {
      ...base,
      inclusionReceipts: [inc],
      witnessTrust: { publicKeyPem: issuer.publicKeyPem },
    };

    type Row = {
      /** The presentation-table row: object and unsigned member. */
      row: string;
      input: AuditInput;
      slot: "receipts" | "checkpoints" | "anchor" | "manifest" | "extract" | "witness" | "witness-body";
      key: string;
      differs: unknown;
    };

    const { payer: _dropPayer, ...claimsWithoutPayer } = r1.claims;
    const rows: Row[] = [
      { row: "Spend Receipt publicKeyPem", input: base, slot: "receipts", key: "publicKeyPem", differs: other.publicKeyPem },
      { row: "Spend Receipt claims amount or currency / amount", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, amount: "2" } },
      { row: "Spend Receipt claims amount or currency / currency", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, currency: "EUR" } },
      { row: "Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest, or a member added or removed / payer", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, payer: "other-payer" } },
      { row: "Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest, or a member added or removed / payee", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, payee: "other-payee" } },
      { row: "Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest, or a member added or removed / nonce", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, nonce: "zz".padEnd(16, "-") } },
      { row: "Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest, or a member added or removed / timestampMs", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, timestampMs: r1.claims.timestampMs + 1 } },
      { row: "Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest, or a member added or removed / policyHash", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, policyHash: "ab".repeat(32) } },
      { row: "Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest, or a member added or removed / manifestHash", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, manifestHash: "cd".repeat(32), noManifest: false } },
      { row: "Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest, or a member added or removed / noManifest", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, noManifest: false } },
      { row: "Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest, or a member added or removed / extra", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, extra: 1 } },
      { row: "Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest, or a member added or removed / removed", input: base, slot: "receipts", key: "claims", differs: claimsWithoutPayer },
      { row: "Spend Receipt claims x402PaymentRef", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, x402PaymentRef: "ref-other" } },
      { row: "Spend Receipt claims outcome", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, outcome: "aborted" } },
      { row: "Spend Receipt claims prevReceiptHash", input: base, slot: "receipts", key: "claims", differs: { ...r1.claims, prevReceiptHash: "ef".repeat(32) } },
      { row: "Spend Receipt signature", input: base, slot: "receipts", key: "signature", differs: "AAAA" },
      { row: "Epoch checkpoint publicKeyPem", input: base, slot: "checkpoints", key: "publicKeyPem", differs: other.publicKeyPem },
      { row: "Epoch checkpoint claims", input: base, slot: "checkpoints", key: "claims", differs: { ...cp.claims, receiptCount: cp.claims.receiptCount + 1 } },
      { row: "Anchor publicKeyPem", input: anchored, slot: "anchor", key: "publicKeyPem", differs: other.publicKeyPem },
      { row: "Anchor claims", input: anchored, slot: "anchor", key: "claims", differs: { ...cp0.claims, receiptCount: cp0.claims.receiptCount + 1 } },
      { row: "Countersignature payeePublicKeyPem", input: countersigned, slot: "receipts", key: "payeePublicKeyPem", differs: other.publicKeyPem },
      { row: "Trade Manifest publicKeyPem", input: manifested, slot: "manifest", key: "publicKeyPem", differs: other.publicKeyPem },
      { row: "Trade Manifest body", input: manifested, slot: "manifest", key: "body", differs: { ...manifest.body, amount: "2" } },
      { row: "Trade Manifest signature", input: manifested, slot: "manifest", key: "signature", differs: "AAAA" },
      { row: "Trade Manifest coseHex", input: manifested, slot: "manifest", key: "coseHex", differs: "ab" },
      { row: "Rail Extract publicKeyPem", input: base, slot: "extract", key: "publicKeyPem", differs: other.publicKeyPem },
      { row: "Rail Extract signature", input: base, slot: "extract", key: "signature", differs: "AAAA" },
      { row: "Witness receipt issuerPublicKeyPem", input: witnessed, slot: "witness", key: "issuerPublicKeyPem", differs: other.publicKeyPem },
      { row: "Witness receipt statementHash", input: witnessed, slot: "witness", key: "statementHash", differs: "ab".repeat(32) },
      { row: "Witness receipt index", input: witnessed, slot: "witness", key: "index", differs: inc.index + 1 },
      { row: "Witness receipt treeHead", input: witnessed, slot: "witness", key: "treeHead", differs: "cd".repeat(32) },
      { row: "Witness receipt alg", input: witnessed, slot: "witness", key: "alg", differs: "other" },
      { row: "Witness receipt treeSize", input: witnessed, slot: "witness", key: "treeSize", differs: (inc.treeSize ?? 1) + 3 },
      { row: "Witness receipt leafHash", input: witnessed, slot: "witness", key: "leafHash", differs: "ef".repeat(32) },
      { row: "Witness body publicKeyPem", input: witnessed, slot: "witness-body", key: "publicKeyPem", differs: other.publicKeyPem },
      { row: "Witness body claims", input: witnessed, slot: "witness-body", key: "claims", differs: { ...cp.claims, receiptCount: cp.claims.receiptCount + 1 } },
    ];

    const failures: string[] = [];
    for (const row of rows) {
      for (const pin of PINS) {
        const pinned = applyPin(row.input, pinKind(row), pin);
        const host = hostOf(pinned, row.slot);
        const differsInput = place(pinned, row.slot, apply(host, row.key, "differs", row.differs));
        const expected = run(differsInput);
        const named = claimsFindings(row.row, pin);
        if (named && join(expected.findings) !== join(named.differs)) {
          failures.push(
            `${row.row} ${pin} differs: got F=[${expected.findings}] expected F=[${named.differs}]`,
          );
        }
        for (const shape of BAD) {
          const got = run(place(pinned, row.slot, apply(host, row.key, shape, row.differs)));
          const wantFindings = named ? named.shape : expected.findings;
          const malformed = got.findings.includes("presented-object-malformed");
          if (
            malformed ||
            got.ok !== expected.ok ||
            (named ? got.ok !== false : false) ||
            join(got.findings) !== join(wantFindings) ||
            join(got.warnings) !== join(expected.warnings)
          ) {
            failures.push(
              `${row.row} ${pin} ${shape}: got ok=${got.ok} F=[${got.findings}] W=[${got.warnings}] expected ok=${expected.ok} F=[${wantFindings}] W=[${expected.warnings}]`,
            );
          }
        }
      }
    }
    const upperManifest = { ...manifest, coseHex: manifest.coseHex.toUpperCase() };
    const unreadablePublisher = audit({
      ...manifested,
      manifest: upperManifest,
      manifestTrust: { publicKeyPem: "garbage" },
    });
    const manifestDetail =
      unreadablePublisher.findings.find((f) => f.code === "trust-key-unreadable" && f.id === "manifest")?.detail ?? "";
    if (!/hex-not-lowercase/.test(manifestDetail)) {
      failures.push(`unreadable publisher pin did not name the manifest coseHex refusal: ${manifestDetail}`);
    }
    assert.deepEqual(failures, [], failures.join("\n"));
  });
});

const PINS = ["usable", "none", "unreadable"] as const;
type PinState = (typeof PINS)[number];
type PinKind = "issuer" | "publisher" | "payee" | "rail" | "witness";

function pinKind(row: { slot: string; key: string }): PinKind {
  if (row.slot === "manifest") return "publisher";
  if (row.slot === "extract") return "rail";
  if (row.slot === "witness" || row.slot === "witness-body") return "witness";
  if (row.key === "payeePublicKeyPem") return "payee";
  return "issuer";
}

function applyPin(input: AuditInput, kind: PinKind, state: PinState): AuditInput {
  if (state === "usable") return input;
  if (kind === "issuer") {
    if (state === "none") {
      const { issuerTrust: _drop, ...rest } = input;
      return rest;
    }
    return { ...input, issuerTrust: { publicKeyPem: "garbage" } };
  }
  if (kind === "publisher") {
    if (state === "none") {
      const { manifestTrust: _drop, ...rest } = input;
      return rest;
    }
    return { ...input, manifestTrust: { publicKeyPem: "garbage" } };
  }
  if (kind === "payee") {
    if (state === "none") {
      const { payeeTrust: _drop, ...rest } = input;
      return rest;
    }
    return { ...input, payeeTrust: { "payee-1": "garbage" } };
  }
  if (kind === "rail") {
    if (state === "none") return { ...input, trust: undefined };
    const trust = input.trust;
    if (!trust) return input;
    return { ...input, trust: { ...trust, publicKeyPem: "garbage" } };
  }
  if (state === "none") {
    const { witnessTrust: _drop, ...rest } = input;
    return rest;
  }
  return { ...input, witnessTrust: { publicKeyPem: "garbage" } };
}

/** Finding codes the presentation table names where the pin states differ. */
function claimsFindings(row: string, pin: PinState): { differs: string[]; shape: string[] } | null {
  const usable = [
    "checkpoint-head-mismatch",
    "checkpoint-total-mismatch",
    "checkpoint-total-mismatch",
    "receipt-chain-break",
    "settlement-without-receipt",
  ];
  const shapeNone = ["receipt-chain-break"];
  const shapeUnreadable = ["settlement-without-receipt", "trust-key-unreadable"];
  const spend = (differsNone: string[], differsUnreadable: string[]) => {
    if (pin === "usable") return { differs: usable, shape: usable };
    if (pin === "none") return { differs: differsNone, shape: shapeNone };
    return { differs: differsUnreadable, shape: shapeUnreadable };
  };
  if (row.startsWith("Spend Receipt claims amount or currency")) {
    return spend(
      ["checkpoint-total-mismatch", "receipt-chain-break", "settlement-mismatch"],
      ["checkpoint-total-mismatch", "settlement-without-receipt", "trust-key-unreadable"],
    );
  }
  if (row.startsWith("Spend Receipt claims payer, payee, nonce, timestampMs, policyHash, manifestHash, or noManifest")) {
    return spend(shapeNone, shapeUnreadable);
  }
  if (row.startsWith("Spend Receipt claims x402PaymentRef")) {
    return spend(
      ["receipt-chain-break", "receipt-without-settlement", "settlement-without-receipt"],
      shapeUnreadable,
    );
  }
  if (row.startsWith("Spend Receipt claims outcome")) {
    return spend(
      ["checkpoint-total-mismatch", "receipt-chain-break", "settlement-without-receipt"],
      ["checkpoint-total-mismatch", "settlement-without-receipt", "trust-key-unreadable"],
    );
  }
  if (row.startsWith("Spend Receipt claims prevReceiptHash")) {
    return spend(
      ["checkpoint-head-mismatch", "receipt-chain-break"],
      ["checkpoint-head-mismatch", "settlement-without-receipt", "trust-key-unreadable"],
    );
  }
  if (row === "Epoch checkpoint claims") {
    if (pin === "usable") {
      const differs = ["issuer-key-mismatch", "window-coverage"];
      return { differs, shape: differs };
    }
    if (pin === "none") {
      const differs = ["checkpoint-total-mismatch", "checkpoint-total-mismatch"];
      return { differs, shape: differs };
    }
    const differs = [
      "checkpoint-total-mismatch",
      "checkpoint-total-mismatch",
      "settlement-without-receipt",
      "trust-key-unreadable",
    ];
    return { differs, shape: differs };
  }
  return null;
}

function join(codes: string[]) {
  return codes.join(",");
}

function hostOf(input: AuditInput, slot: string): Record<string, unknown> {
  if (slot === "receipts") return input.receipts[0] as unknown as Record<string, unknown>;
  if (slot === "checkpoints") return input.checkpoints[0] as unknown as Record<string, unknown>;
  if (slot === "anchor") return input.anchorCheckpoint as unknown as Record<string, unknown>;
  if (slot === "manifest") return input.manifest as unknown as Record<string, unknown>;
  if (slot === "extract") return input.extract as unknown as Record<string, unknown>;
  if (slot === "witness") return input.inclusionReceipts![0] as unknown as Record<string, unknown>;
  return (input.inclusionReceipts![0] as unknown as { checkpoint: Record<string, unknown> }).checkpoint;
}

function place(input: AuditInput, slot: string, value: Record<string, unknown>): AuditInput {
  if (slot === "receipts") return { ...input, receipts: [value as never] };
  if (slot === "checkpoints") return { ...input, checkpoints: [value as never] };
  if (slot === "anchor") return { ...input, anchorCheckpoint: value as never };
  if (slot === "manifest") return { ...input, manifest: value as never };
  if (slot === "extract") return { ...input, extract: value as never };
  if (slot === "witness") return { ...input, inclusionReceipts: [value as never] };
  const rec = input.inclusionReceipts![0] as unknown as Record<string, unknown>;
  return { ...input, inclusionReceipts: [{ ...rec, checkpoint: value } as never] };
}
