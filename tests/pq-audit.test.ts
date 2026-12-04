import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  CBOR_MAX_BYTES,
  COSE_ALG_ML_DSA_87,
  COSE_HDR_ALG,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KID,
  CTY_CHECKPOINT,
  CTY_RECEIPT,
  cborMap,
  decodeCoseSign1,
  encodeCbor,
  encodeCoseSign1,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  pqProbeStatus,
  pqRuntimeAccounting,
  type CborVal,
  type HybridPolicyConfig,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import {
  FINDING_CODES,
  FINDING_OBJECT_VERSION,
  HYBRID_AUDIT_HEX_BUDGET,
  audit,
  checkHybridPresentedForm,
  checkPresentedForm,
  toFindingObject,
  type AuditInput,
  type AuditReport,
} from "@cedulon/audit";
import {
  MemoryTransparencyService,
  anchorCheckpoint,
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  signHybridCheckpoint,
  type HybridCheckpoint,
} from "@cedulon/checkpoint";
import {
  generateReceiptKeys,
  signHybridReceipt,
  signReceipt,
  type HybridReceipt,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";
import { TEST_HASH } from "./hash-fixtures.ts";
import {
  ed25519Pair,
  goPins,
  mlDsa87Pair,
  receiptClaims,
  replaceSignature,
  requirePositiveRuntime,
  signedPq,
  PQ_RUNTIME,
} from "./pq-fixtures.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const HYBRID_HEX_MAX = 2 * CBOR_MAX_BYTES;
const auditClosed = audit as (input: unknown, policy?: unknown) => AuditReport;
const CLASSIC_SIGNATURE = new Set([
  "receipt-chain-break",
  "checkpoint-total-mismatch",
  "checkpoint-head-mismatch",
  "issuer-key-mismatch",
]);

type Pair = { publicKeyPem: string; privateKeyPem: string };
type Roles = {
  receiptEd: Pair;
  receiptPq: Pair;
  checkpointEd: Pair;
  checkpointPq: Pair;
  policy: HybridPolicyConfig;
};

function pin(ed: string, pq: string) {
  return { ed25519Spki: ed, mlDsa87Spki: pq };
}

function goPolicy(): HybridPolicyConfig {
  const pins = goPins();
  const pair = pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem);
  return { mode: "hybrid", issuerId: "go", receiptPairs: [pair], checkpointPairs: [pair] };
}

function emptyBundle(): AuditInput {
  return { receipts: [], checkpoints: [] };
}

function classicReceipt(keys = generateReceiptKeys()): SignedReceipt {
  return signReceipt(
    {
      payer: "payer",
      payee: "payee",
      amount: "1",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: "form-ref",
      timestampMs: 1_700_000_000_000,
      nonce: "form-nonce-00001",
      prevReceiptHash: null,
      outcome: "settled",
    },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function roles(): Roles {
  const receiptEd = ed25519Pair();
  const receiptPq = mlDsa87Pair();
  const checkpointEd = ed25519Pair();
  const checkpointPq = mlDsa87Pair();
  return {
    receiptEd,
    receiptPq,
    checkpointEd,
    checkpointPq,
    policy: {
      mode: "hybrid",
      issuerId: "issuer-b",
      receiptPairs: [pin(receiptEd.publicKeyPem, receiptPq.publicKeyPem)],
      checkpointPairs: [pin(checkpointEd.publicKeyPem, checkpointPq.publicKeyPem)],
    },
  };
}

function signers(ed: Pair, pq: Pair): { classic: Signer; pq: PqSigner } {
  return {
    classic: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pq: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
  };
}

function flipLastNibble(hex: string): string {
  const last = hex[hex.length - 1] ?? "0";
  return hex.slice(0, -1) + (last === "a" ? "b" : "a");
}

function openedWindow(keys: Roles, claimsOver: Partial<SpendReceiptClaims> = {}) {
  const ts = 1_700_000_000_000;
  const start = ts;
  const end = ts + 60_000;
  const claims = receiptClaims({
    timestampMs: ts,
    prevReceiptHash: null,
    amount: "1",
    currency: "USD",
    outcome: "settled",
    ...claimsOver,
  });
  const receiptKeys = signers(keys.receiptEd, keys.receiptPq);
  const checkpointKeys = signers(keys.checkpointEd, keys.checkpointPq);
  const receipt = signHybridReceipt(claims, receiptKeys.classic, receiptKeys.pq);
  const ref = claims.x402PaymentRef;
  if (ref === null) {
    throw new Error("ref");
  }
  const anchor = signHybridCheckpoint(
    buildCheckpointClaims(0, [], start - 60_000, start, null),
    checkpointKeys.classic,
    checkpointKeys.pq,
  );
  const checkpoint = signHybridCheckpoint(
    buildCheckpointClaims(1, [receipt.receipt], start, end, checkpointHash(anchor.checkpoint)),
    checkpointKeys.classic,
    checkpointKeys.pq,
  );
  return {
    keys,
    claims,
    receipt,
    anchor,
    checkpoint,
    start,
    end,
    checkpointKeys,
    settlement: { ref, amount: "1", currency: "USD", timestampMs: ts },
  };
}

function resignBroken(
  classicHex: string,
  pq: PqSigner,
  contentType: string,
): { coseHex: string; pqCoseHex: string } {
  const broken = replaceSignature(hexToBytes(classicHex), new Uint8Array(64).fill(1));
  const pqBytes = signedPq({
    payload: decodeCoseSign1(broken).payload,
    pq,
    classicBytes: broken,
    contentType,
  });
  return { coseHex: Buffer.from(broken).toString("hex"), pqCoseHex: Buffer.from(pqBytes).toString("hex") };
}

function codesOf(report: AuditReport): string[] {
  return report.findings.map((finding) => finding.code);
}

/** The 57 codes that already existed at 9721373, in that order. */
const CLASSIC_FINDING_CODES = [
  "settlement-without-receipt",
  "receipt-without-settlement",
  "receipt-chain-break",
  "checkpoint-total-mismatch",
  "checkpoint-head-mismatch",
  "duplicate-ref",
  "settlement-mismatch",
  "equivocation",
  "window-coverage",
  "settled-without-ref",
  "unauthenticated-extract",
  "unauthenticated-issuer",
  "unauthenticated-witness",
  "unauthenticated-countersigner",
  "unauthenticated-manifest",
  "countersign-missing",
  "witness-entry-unattributable",
  "issuer-key-mismatch",
  "countersign-key-mismatch",
  "extract-key-mismatch",
  "manifest-key-mismatch",
  "manifest-body-mismatch",
  "manifest-covers-no-receipt",
  "manifest-terms-mismatch",
  "extract-scope-mismatch",
  "extract-settlement-mismatch",
  "settlement-comparison-skipped",
  "trust-key-unreadable",
  "unstated-audit-window",
  "unstated-audit-scope",
  "malformed-amount",
  "malformed-policy-hash",
  "malformed-request-hash",
  "malformed-acceptance-criteria-hash",
  "malformed-manifest-hash",
  "malformed-receipt-hash",
  "malformed-prev-receipt-hash",
  "malformed-chain-head-hash",
  "malformed-prev-checkpoint-hash",
  "malformed-ap-two-mandate-hash",
  "countersign-bad",
  "checkpoint-not-anchored",
  "checkpoint-withheld",
  "checkpoint-totals-redacted",
  "carried-key-mismatch",
  "boundary-deferred",
  "beneficiary-mismatch",
  "counterparty-unbound",
  "delivery-mismatch",
  "witness-inclusion-invalid",
  "witness-inclusion-not-exercised",
  "decision-without-effect",
  "effect-without-decision",
  "effect-against-refusal",
  "effect-mismatch",
  "effect-class-mismatch",
  "presented-object-malformed",
] as const;

function formPqHex(contentType: string, alg: number = COSE_ALG_ML_DSA_87, pair = true): string {
  const entries: Array<[CborVal, CborVal]> = [
    [COSE_HDR_ALG, alg],
    [COSE_HDR_CONTENT_TYPE, contentType],
    [COSE_HDR_KID, new Uint8Array(8)],
  ];
  if (pair) entries.push(["cedulon-pair", [1, [-19, -50], new Uint8Array(48)]]);
  const header = encodeCbor(cborMap(entries));
  return Buffer.from(
    encodeCoseSign1({
      protectedHeader: header,
      unprotected: {},
      payload: encodeCbor(cborMap([])),
      signature: new Uint8Array(8),
    }),
  ).toString("hex");
}

function reportShape(report: AuditReport) {
  return {
    ok: report.ok,
    guarantee: report.guarantee,
    summary: report.summary,
    findings: report.findings,
    warnings: report.warnings,
    counts: report.counts,
    scope: report.scope,
  };
}

/** `packages/audit/src` at 9721373, stored as `.ts.txt` so the suite does not read a git object. */
function stageBaseline(dest: string, dir = join(root, "tests", "fixtures", "audit-9721373")): void {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      stageBaseline(join(dest, name), path);
      continue;
    }
    if (!name.endsWith(".ts.txt")) continue;
    const out = join(dest, name.slice(0, -".txt".length));
    mkdirSync(dirname(out), { recursive: true });
    copyFileSync(path, out);
  }
}

describe("hybrid presented form", () => {
  it("reads both wrappers and an anchor without a probe or a pin", () => {
    assert.equal(pqProbeStatus().verify, "untried");
    const keys = generateReceiptKeys();
    const receipt = classicReceipt(keys);
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1_700_000_000_000, 1_700_000_060_000, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const anchor = signCheckpoint(
      buildCheckpointClaims(0, [], 1_699_999_940_000, 1_700_000_000_000, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const before = pqRuntimeAccounting();
    const problems = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: formPqHex(CTY_RECEIPT) }],
      checkpoints: [{ hybrid: 1, checkpoint, pqCoseHex: formPqHex(CTY_CHECKPOINT) }],
      anchorCheckpoint: { hybrid: 1, checkpoint: anchor, pqCoseHex: formPqHex(CTY_CHECKPOINT) },
    });
    assert.deepEqual(problems, []);
    assert.equal(pqProbeStatus().verify, "untried");
    assert.deepEqual(pqRuntimeAccounting(), before);
  });

  it("names missing and unknown wrapper members", () => {
    const missing = checkHybridPresentedForm({ receipts: [{}], checkpoints: [] });
    for (const member of ["hybrid", "receipt", "pqCoseHex"]) {
      assert.ok(missing.some((problem) => problem.member === member && problem.problem === "missing-member"));
    }
    const receipt = classicReceipt();
    const unknown = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: receipt.coseHex, extra: true }],
      checkpoints: [],
    });
    assert.ok(unknown.some((problem) => problem.member === "extra" && problem.problem === "unlisted-member"));
  });

  it("rejects a bad version and a nested object of the other role", () => {
    const keys = generateReceiptKeys();
    const receipt = classicReceipt(keys);
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1_700_000_000_000, 1_700_000_060_000, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const version = checkHybridPresentedForm({
      receipts: [{ hybrid: 2, receipt, pqCoseHex: receipt.coseHex }],
      checkpoints: [],
    });
    assert.ok(version.some((problem) => problem.member === "hybrid" && problem.problem === "bad-version"));
    const checkpointInReceipt = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt: checkpoint, pqCoseHex: checkpoint.coseHex }],
      checkpoints: [],
    });
    assert.ok(
      checkpointInReceipt.some((problem) => problem.member === "signature" && problem.problem === "missing-member"),
    );
    const receiptInCheckpoint = checkHybridPresentedForm({
      receipts: [],
      checkpoints: [{ hybrid: 1, checkpoint: receipt, pqCoseHex: receipt.coseHex }],
    });
    assert.ok(
      receiptInCheckpoint.some((problem) => problem.member === "signature" && problem.problem === "unlisted-member"),
    );
  });

  it("rejects uppercase, odd, and empty PQ hex before a decode", () => {
    const receipt = classicReceipt();
    for (const pqCoseHex of ["AA", "abc", ""]) {
      const problems = checkHybridPresentedForm({
        receipts: [{ hybrid: 1, receipt, pqCoseHex }],
        checkpoints: [],
      });
      assert.ok(problems.some((problem) => problem.member === "pqCoseHex" && problem.problem === "not-lowercase-hex"));
    }
  });

  it("caps PQ hex before a scan and leaves the probe untried", () => {
    const before = pqProbeStatus();
    const accounting = pqRuntimeAccounting();
    const problems = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt: { coseHex: "aa" }, pqCoseHex: "a".repeat(HYBRID_HEX_MAX + 1) }],
      checkpoints: [],
    });
    assert.ok(problems.some((problem) => problem.member === "pqCoseHex" && problem.problem === "hex-too-long"));
    assert.deepEqual(pqProbeStatus(), before);
    assert.deepEqual(pqRuntimeAccounting(), accounting);
  });

  it("still compares the classic signature copy, and the classic checker still refuses a wrapper", () => {
    const receipt = classicReceipt();
    const mismatch = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt: { ...receipt, signature: "AAAA" }, pqCoseHex: receipt.coseHex }],
      checkpoints: [],
    });
    assert.ok(mismatch.some((problem) => problem.member === "signature" && problem.problem === "signature-mismatch"));
    const classic = checkPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: receipt.coseHex }],
      checkpoints: [],
    });
    assert.ok(classic.some((problem) => problem.problem === "unlisted-member"));
  });

  it("reads own wrapper properties only", () => {
    const receipt = classicReceipt();
    const wrapper = { hybrid: 1 as const, receipt, pqCoseHex: formPqHex(CTY_RECEIPT) };
    const inherited = checkHybridPresentedForm({ receipts: [Object.create(wrapper)], checkpoints: [] });
    assert.ok(inherited.some((problem) => problem.problem === "missing-member"));
    const nested = checkHybridPresentedForm({
      receipts: [{ ...wrapper, receipt: Object.create(receipt) }],
      checkpoints: [],
    });
    for (const member of ["claims", "signature", "publicKeyPem", "encoding"]) {
      assert.ok(nested.some((problem) => problem.member === member && problem.problem === "missing-member"));
    }
  });

  it("refuses a pqCoseHex whose algorithm is not -50 or that lacks cedulon-pair", () => {
    const receipt = classicReceipt();
    const classic = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: receipt.coseHex }],
      checkpoints: [],
    });
    assert.ok(classic.some((problem) => problem.member === "pqCoseHex" && problem.problem === "pq-alg"));
    assert.ok(classic.some((problem) => problem.member === "pqCoseHex" && problem.problem === "pair-missing"));
    const wrongAlg = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: formPqHex(CTY_RECEIPT, -19, true) }],
      checkpoints: [],
    });
    assert.ok(wrongAlg.some((problem) => problem.member === "pqCoseHex" && problem.problem === "pq-alg"));
    assert.equal(wrongAlg.some((problem) => problem.problem === "pair-missing"), false);
    const noPair = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: formPqHex(CTY_RECEIPT, COSE_ALG_ML_DSA_87, false) }],
      checkpoints: [],
    });
    assert.ok(noPair.some((problem) => problem.member === "pqCoseHex" && problem.problem === "pair-missing"));
    assert.equal(noPair.some((problem) => problem.problem === "pq-alg"), false);
  });
});

describe("hybrid policy precedence", () => {
  it("decides mode and issuer id before pins, and does not probe", () => {
    const before = pqRuntimeAccounting().verifyProbeAttempts;
    const mode = auditClosed(emptyBundle(), {
      mode: "pq-only",
      issuerId: "issuer",
      receiptPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }],
      checkpointPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }],
    });
    assert.deepEqual(codesOf(mode), ["presented-object-malformed"]);
    assert.equal(mode.findings[0]?.detail, "hybrid-policy-invalid");
    const issuer = auditClosed(emptyBundle(), {
      mode: "hybrid",
      issuerId: "",
      receiptPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }],
      checkpointPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }],
    });
    assert.equal(issuer.findings[0]?.detail, "hybrid-policy-invalid");
    assert.equal(pqRuntimeAccounting().verifyProbeAttempts, before);
  });

  it("refuses a missing or unreadable pin before the probe, including on a runtime without ML-DSA", () => {
    const before = pqRuntimeAccounting().verifyProbeAttempts;
    const missing = auditClosed(emptyBundle(), { mode: "hybrid", issuerId: "issuer" });
    assert.deepEqual(codesOf(missing), ["trust-key-unreadable"]);
    assert.equal(missing.findings[0]?.detail, "hybrid-pin-invalid");
    const garbage = auditClosed(emptyBundle(), {
      mode: "hybrid",
      issuerId: "issuer",
      receiptPairs: [{ ed25519Spki: "not-a-key", mlDsa87Spki: "not-a-key" }],
      checkpointPairs: [{ ed25519Spki: "not-a-key", mlDsa87Spki: "not-a-key" }],
    });
    assert.equal(garbage.findings[0]?.detail, "hybrid-pin-invalid");
    assert.notEqual(garbage.findings[0]?.code, "pq-unsupported-runtime");
    assert.equal(pqRuntimeAccounting().verifyProbeAttempts, before);
  });

  it("treats an inexact classic policy as closed, and an exact one as the one-argument audit", () => {
    const one = audit(emptyBundle());
    const exact = audit(emptyBundle(), { mode: "classic" });
    assert.deepEqual(exact, one);
    assert.equal(one.ok, true);
    assert.equal(one.findings.length, 0);
    const extra = auditClosed(emptyBundle(), { mode: "classic", extra: 1 });
    assert.equal(extra.ok, false);
    assert.deepEqual(codesOf(extra), ["presented-object-malformed"]);
    assert.equal(extra.findings[0]?.detail, "hybrid-policy-invalid");
    assert.notDeepEqual(extra, one);
    const inheritedMode = Object.assign(Object.create({ mode: "classic" }), { extra: true });
    const inheritedExtra = Object.assign(Object.create({ extra: true }), { mode: "classic" });
    for (const policy of [inheritedMode, inheritedExtra]) {
      const report = auditClosed(emptyBundle(), policy);
      assert.equal(report.ok, false);
      assert.deepEqual(codesOf(report), ["presented-object-malformed"]);
      assert.equal(report.findings[0]?.detail, "hybrid-policy-invalid");
    }
  });

  it("lets the runtime precede issuerTrust, profile, and empty evidence", () => {
    const policy = goPolicy();
    const withTrust = { ...emptyBundle(), issuerTrust: { publicKeyPem: "not-a-key" }, profile: { id: "spend" } };
    if (!PQ_RUNTIME) {
      const report = auditClosed(withTrust, policy);
      assert.deepEqual(codesOf(report), ["pq-unsupported-runtime"]);
      assert.equal(report.findings[0]?.id, "runtime");
      assert.equal(report.findings[0]?.detail, "pq-unsupported-runtime");
      assert.equal(report.guarantee, "conditional");
      return;
    }
    const empty = auditClosed(emptyBundle(), policy);
    assert.equal(empty.findings[0]?.detail, "hybrid-evidence-empty");
    const trust = auditClosed({ ...emptyBundle(), issuerTrust: { publicKeyPem: "not-a-key" } }, policy);
    assert.equal(trust.findings[0]?.detail, "hybrid-issuer-trust");
    assert.equal(trust.findings[0]?.id, "issuerTrust");
    const profile = auditClosed({ ...emptyBundle(), profile: { id: "spend" } }, policy);
    assert.equal(profile.findings[0]?.detail, "hybrid-profile");
    const both = auditClosed(withTrust, policy);
    assert.deepEqual(both.findings.map((finding) => finding.detail), ["hybrid-issuer-trust"]);
    const settlementsOnly = auditClosed(
      { ...emptyBundle(), settlements: [{ ref: "row", amount: "1", currency: "USD", timestampMs: 1 }] },
      policy,
    );
    assert.deepEqual(settlementsOnly.findings.map((finding) => finding.detail), ["hybrid-evidence-empty"]);
  });
});

describe("classic mode leaves PQ codes off the report", () => {
  it("audits the inner object and ignores a wrapper the caller did not submit", () => {
    const keys = generateReceiptKeys();
    const receipt = classicReceipt(keys);
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1_700_000_000_000, 1_700_000_060_000, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const unused: HybridReceipt = { hybrid: 1, receipt, pqCoseHex: "ZZ" };
    void unused;
    const input = { receipts: [receipt], checkpoints: [checkpoint] };
    const one = audit(input);
    const classic = audit(input, { mode: "classic" });
    assert.deepEqual(classic, one);
    assert.equal(one.findings.some((finding) => finding.code === "presented-object-malformed"), false);
    assert.equal(one.findings.some((finding) => finding.code === "receipt-without-settlement"), true);
    assert.equal(one.warnings.some((finding) => finding.code === "unauthenticated-issuer"), true);
    assert.equal(one.counts.receipts.submitted, 1);
    assert.equal(one.counts.receipts.covering, 1);
    assert.equal(codesOf(one).some((code) => code.startsWith("pq-")), false);
  });
});

describe("hybrid audit evidence", () => {
  it("accepts a window whose receipt and checkpoint pins differ", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const rail = generateExtractKeys();
    const extract = signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: opened.start,
        windowEndMs: opened.end,
        settlements: [{ ...opened.settlement, beneficiary: opened.claims.payee }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const report = audit(
      {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint],
        anchorCheckpoint: opened.anchor,
        extract,
        trust: {
          publicKeyPem: rail.publicKeyPem,
          accountId: "acct",
          railId: "rail",
          windowStartMs: opened.start,
          windowEndMs: opened.end,
        },
      },
      opened.keys.policy,
    );
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.equal(report.guarantee, "unconditional", JSON.stringify(report.warnings));
    assert.equal(report.counts.receipts.submitted, 1);
    assert.equal(report.counts.receipts.attested, 1);
    assert.equal(report.counts.receipts.covering, 1);
    assert.equal(report.counts.receipts.inScope, 1);
    assert.equal(report.counts.receipts.settled, 1);
    assert.equal(report.counts.receipts.matched, 1);
    assert.equal(report.counts.settlements.rows, 1);
    assert.equal(report.counts.settlements.matched, 1);
    assert.ok(report.counts.receipts.attested <= report.counts.receipts.covering);
    assert.ok(report.counts.receipts.covering <= report.counts.receipts.submitted);
    assert.equal(codesOf(report).some((code) => code.startsWith("pq-")), false);
    assert.equal(report.findings.some((finding) => finding.detail.includes("broken-link")), false);
  });

  it("drops a stripped receipt from coverage without a second signature finding", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const report = audit(
      { receipts: [opened.receipt.receipt], checkpoints: [], settlements: [opened.settlement] },
      opened.keys.policy,
    );
    assert.equal(report.findings.some((finding) => finding.code === "pq-signature-missing" && finding.id === "receipts[0]" && finding.detail === "legacy-object"), true);
    assert.equal(report.findings.some((finding) => finding.code === "settlement-without-receipt"), true);
    assert.equal(report.counts.receipts.submitted, 1);
    assert.equal(report.counts.receipts.attested, 0);
    assert.equal(report.counts.receipts.covering, 0);
    assert.equal(report.findings.some((finding) => CLASSIC_SIGNATURE.has(finding.code)), false);
  });

  it("names a corrupt PQ signature, a foreign pair, and a cross-role pair", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const corrupt = audit(
      {
        receipts: [{ ...opened.receipt, pqCoseHex: flipLastNibble(opened.receipt.pqCoseHex) }],
        checkpoints: [],
        settlements: [opened.settlement],
      },
      opened.keys.policy,
    );
    assert.equal(corrupt.findings.some((finding) => finding.code === "pq-signature-bad" && finding.id === "receipts[0]"), true);
    assert.equal(corrupt.counts.receipts.covering, 0);

    const foreignKeys = roles();
    const foreign = openedWindow(foreignKeys);
    const refused = audit(
      { receipts: [foreign.receipt], checkpoints: [], settlements: [foreign.settlement] },
      opened.keys.policy,
    );
    assert.equal(refused.findings.some((finding) => finding.code === "issuer-key-mismatch" && finding.detail === "kid"), true);
    assert.equal(refused.counts.receipts.covering, 0);
    assert.equal(refused.findings.some((finding) => finding.code === "settlement-without-receipt"), true);

    const crossed = signHybridCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, null),
      signers(opened.keys.receiptEd, opened.keys.receiptPq).classic,
      signers(opened.keys.receiptEd, opened.keys.receiptPq).pq,
    );
    const mispaired = audit(
      { receipts: [opened.receipt], checkpoints: [crossed], settlements: [opened.settlement] },
      opened.keys.policy,
    );
    assert.equal(
      mispaired.findings.some((finding) => finding.id === "checkpoints[0]" && finding.code === "issuer-key-mismatch" && finding.detail === "kid"),
      true,
    );
    assert.equal(mispaired.counts.receipts.attested, 1);
    assert.equal(mispaired.findings.some((finding) => finding.code === "checkpoint-total-mismatch"), false);
  });

  it("maps a classic signature failure onto the existing finding and stops there", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const receiptHex = opened.receipt.receipt.coseHex;
    const checkpointHex = opened.checkpoint.checkpoint.coseHex;
    if (receiptHex === undefined || checkpointHex === undefined) {
      assert.fail("cose");
    }
    const brokenReceipt = resignBroken(receiptHex, signers(opened.keys.receiptEd, opened.keys.receiptPq).pq, CTY_RECEIPT);
    const receiptReport = audit(
      {
        receipts: [{ ...opened.receipt, receipt: { ...opened.receipt.receipt, coseHex: brokenReceipt.coseHex }, pqCoseHex: brokenReceipt.pqCoseHex }],
        checkpoints: [],
      },
      opened.keys.policy,
    );
    assert.deepEqual(
      receiptReport.findings
        .filter((finding) => finding.code === "receipt-chain-break")
        .map((finding) => [finding.id, finding.detail]),
      [["receipts[0]", "signature failed"]],
    );

    const brokenCheckpoint = resignBroken(checkpointHex, opened.checkpointKeys.pq, CTY_CHECKPOINT);
    const checkpointReport = audit(
      {
        receipts: [],
        checkpoints: [{
          ...opened.checkpoint,
          checkpoint: { ...opened.checkpoint.checkpoint, coseHex: brokenCheckpoint.coseHex },
          pqCoseHex: brokenCheckpoint.pqCoseHex,
        }],
      },
      opened.keys.policy,
    );
    assert.deepEqual(
      checkpointReport.findings
        .filter((finding) => finding.code === "checkpoint-total-mismatch")
        .map((finding) => [finding.id, finding.detail]),
      [["checkpoints[0]", "signature failed"]],
    );
    assert.equal(
      checkpointReport.findings.some((finding) => finding.detail.includes("epoch") && finding.detail.includes("signature failed")),
      false,
    );
  });

  it("keeps a failed checkpoint out of totals and equivocation", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const bogus = signHybridCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, checkpointHash(opened.anchor.checkpoint)),
      opened.checkpointKeys.classic,
      opened.checkpointKeys.pq,
    );
    assert.equal(bogus.checkpoint.claims.epoch, opened.checkpoint.checkpoint.claims.epoch);
    assert.notEqual(checkpointHash(bogus.checkpoint), checkpointHash(opened.checkpoint.checkpoint));
    const failed: HybridCheckpoint = { ...bogus, pqCoseHex: flipLastNibble(bogus.pqCoseHex) };
    const report = audit(
      {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint, failed],
        anchorCheckpoint: opened.anchor,
        settlements: [opened.settlement],
      },
      opened.keys.policy,
    );
    assert.equal(report.findings.some((finding) => finding.id === "checkpoints[1]" && finding.code === "pq-signature-bad"), true);
    assert.equal(report.findings.some((finding) => finding.code === "checkpoint-total-mismatch"), false);
    assert.equal(report.findings.some((finding) => finding.code === "equivocation"), false);
    assert.equal(report.counts.receipts.matched, 1);
  });

  it("does not install previous-hash expectations from a classic anchor", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const body = {
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
      settlements: [opened.settlement],
    };
    const planted = signHybridCheckpoint(
      buildCheckpointClaims(0, [opened.receipt.receipt], opened.start - 60_000, opened.start, null),
      opened.checkpointKeys.classic,
      opened.checkpointKeys.pq,
    );
    assert.notEqual(planted.checkpoint.claims.chainHeadHash, null);
    const classic = audit({ ...body, anchorCheckpoint: planted.checkpoint }, opened.keys.policy);
    assert.deepEqual(
      classic.findings.filter((finding) => finding.id === "anchor").map((finding) => [finding.code, finding.detail]),
      [["pq-signature-missing", "legacy-object"]],
    );
    assert.equal(classic.findings.some((finding) => finding.code === "receipt-chain-break"), false);
    assert.equal(classic.findings.some((finding) => finding.detail.includes("broken-link")), true);
    const hybrid = audit({ ...body, anchorCheckpoint: opened.anchor }, opened.keys.policy);
    assert.equal(hybrid.ok, true, JSON.stringify(hybrid.findings));
    assert.equal(hybrid.findings.some((finding) => finding.detail.includes("broken-link")), false);
  });

  it("attributes a witness body only when the pair verdict succeeds", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const anchored = anchorCheckpoint(log, opened.checkpoint.checkpoint);
    const hiddenClaims = buildCheckpointClaims(2, [], opened.end, opened.end + 60_000, checkpointHash(opened.checkpoint.checkpoint));
    const hiddenHybrid = signHybridCheckpoint(hiddenClaims, opened.checkpointKeys.classic, opened.checkpointKeys.pq);
    const hiddenClassic = signCheckpoint(hiddenClaims, opened.checkpointKeys.classic);
    const hiddenInc = anchorCheckpoint(log, hiddenClassic);
    const witnessTrust = { publicKeyPem: witness.publicKeyPem };
    const base = {
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
      anchorCheckpoint: opened.anchor,
      settlements: [opened.settlement],
      witnessTrust,
    };

    const quiet = audit(
      { ...base, inclusionReceipts: [{ ...anchored, checkpoint: opened.checkpoint.checkpoint }] },
      opened.keys.policy,
    );
    assert.equal(quiet.findings.some((finding) => finding.code.startsWith("pq-")), false);
    assert.equal(quiet.warnings.some((finding) => finding.code === "checkpoint-not-anchored"), false);
    assert.equal(quiet.warnings.some((finding) => finding.code === "checkpoint-withheld"), false);
    assert.equal(quiet.counts.receipts.matched, 1);

    const classicHidden = audit(
      { ...base, inclusionReceipts: [anchored, hiddenInc] },
      opened.keys.policy,
    );
    assert.equal(classicHidden.findings.some((finding) => finding.code === "pq-signature-missing"), true);
    assert.equal(classicHidden.findings.some((finding) => finding.code === "checkpoint-withheld"), false);
    assert.equal(classicHidden.findings.some((finding) => finding.code === "equivocation"), false);

    const hybridHidden = audit(
      {
        ...base,
        inclusionReceipts: [anchored, { ...anchorCheckpoint(log, hiddenHybrid.checkpoint), checkpoint: hiddenHybrid }],
      },
      opened.keys.policy,
    );
    assert.equal(hybridHidden.findings.some((finding) => finding.code === "checkpoint-withheld"), true);

    const other = signHybridCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, checkpointHash(opened.anchor.checkpoint)),
      opened.checkpointKeys.classic,
      opened.checkpointKeys.pq,
    );
    const equiv = audit(
      {
        ...base,
        inclusionReceipts: [anchored, { ...anchorCheckpoint(log, other.checkpoint), checkpoint: other }],
      },
      opened.keys.policy,
    );
    assert.equal(equiv.findings.some((finding) => finding.code === "equivocation"), true);
    const classicOther = signCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, checkpointHash(opened.anchor.checkpoint)),
      opened.checkpointKeys.classic,
    );
    const noEquiv = audit(
      { ...base, inclusionReceipts: [anchored, anchorCheckpoint(log, classicOther)] },
      opened.keys.policy,
    );
    assert.equal(noEquiv.findings.some((finding) => finding.code === "equivocation"), false);

    const invalid = audit(
      {
        ...base,
        inclusionReceipts: [
          anchored,
          {
            ...anchorCheckpoint(log, hiddenClassic),
            checkpoint: { hybrid: 1, checkpoint: hiddenClassic, pqCoseHex: "aa" },
          },
        ],
      },
      opened.keys.policy,
    );
    assert.equal(invalid.findings.some((finding) => finding.code === "pq-signature-bad" || finding.code === "pq-signature-missing"), true);
    assert.equal(invalid.findings.some((finding) => finding.code === "checkpoint-withheld"), false);
    assert.equal(invalid.findings.some((finding) => finding.code === "equivocation"), false);
    assert.equal(invalid.warnings.some((finding) => finding.code === "checkpoint-not-anchored"), false);
  });

  it("verifies a repeated checkpoint object once and feeds that verdict to settlement and the witness", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const inclusion = { ...anchorCheckpoint(log, opened.checkpoint.checkpoint), checkpoint: opened.checkpoint };
    const before = pqRuntimeAccounting();
    const report = audit(
      {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint],
        inclusionReceipts: [inclusion],
        settlements: [opened.settlement],
        witnessTrust: { publicKeyPem: witness.publicKeyPem },
      },
      opened.keys.policy,
    );
    const after = pqRuntimeAccounting();
    assert.equal(after.classicEvidenceVerifyCalls - before.classicEvidenceVerifyCalls, 2);
    assert.equal(after.pqEvidenceVerifyCalls - before.pqEvidenceVerifyCalls, 2);
    assert.equal(report.counts.receipts.matched, 1);
    assert.equal(report.warnings.some((finding) => finding.code === "checkpoint-not-anchored"), false);
  });

  it("reports one finding per object when several wrapper faults are present", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const one = auditClosed(
      {
        receipts: [{ ...opened.receipt, hybrid: 2, pqCoseHex: "ZZ" }],
        checkpoints: [],
      },
      opened.keys.policy,
    );
    assert.deepEqual(
      one.findings.map((finding) => [finding.code, finding.id, finding.detail]),
      [["pq-suite-mismatch", "receipts[0]", "wrapper-version"]],
    );
    const two = auditClosed(
      {
        receipts: [opened.receipt.receipt],
        checkpoints: [{ ...opened.checkpoint, hybrid: 2 }],
      },
      opened.keys.policy,
    );
    assert.equal(two.findings.length, 2);
    assert.equal(two.ok, false);
    assert.equal(two.guarantee, "conditional");
    assert.equal(two.findings.some((finding) => CLASSIC_SIGNATURE.has(finding.code)), false);
    const object = toFindingObject(two);
    assert.equal(object.findingObjectVersion, 1);
    assert.equal(object.ok, false);
    assert.deepEqual(
      object.findings.map((finding) => [finding.code, finding.id, finding.detail]),
      two.findings.map((finding) => [finding.code, finding.id, finding.detail]),
    );
    assert.equal(FINDING_OBJECT_VERSION, 1);
  });

  it("stops on the hex budget and the receipt cap before verification", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const before = pqRuntimeAccounting();
    assert.throws(
      () =>
        auditClosed(
          {
            receipts: [
              opened.receipt,
              { ...opened.receipt.receipt, coseHex: "aa".repeat(33_554_433), pqCoseHex: "" },
            ],
            checkpoints: [],
          },
          opened.keys.policy,
        ),
      (err: unknown) => {
        assert.equal((err as { code?: string }).code, "audit-too-large");
        assert.match((err as Error).message, /hybrid-hex/);
        return true;
      },
    );
    assert.throws(
      () =>
        auditClosed(
          { receipts: [opened.receipt, ...Array.from({ length: 4096 }, () => ({}))], checkpoints: [] },
          opened.keys.policy,
        ),
      (err: unknown) => {
        assert.equal((err as { code?: string }).code, "audit-too-large");
        assert.match((err as Error).message, /receipts/);
        return true;
      },
    );
    const after = pqRuntimeAccounting();
    assert.equal(after.classicEvidenceVerifyCalls, before.classicEvidenceVerifyCalls);
    assert.equal(after.pqEvidenceVerifyCalls, before.pqEvidenceVerifyCalls);
  });
});

describe("classic audit matches commit 9721373", () => {
  it("reads a hybridPrelude member as caller data and keeps prototype collections", async () => {
    const dest = mkdtempSync(join(root, ".b2-9721373-"));
    try {
      stageBaseline(dest);
      const baseline = (await import(pathToFileURL(join(dest, "index.ts")).href)) as {
        audit: (input: unknown) => AuditReport;
      };
      const proto = Object.create({ receipts: [], checkpoints: [] }) as AuditInput;
      const protoPrelude = Object.create({ receipts: [], checkpoints: [] }) as AuditInput & {
        hybridPrelude: unknown;
      };
      protoPrelude.hybridPrelude = {};
      const inputs: unknown[] = [
        { receipts: [], checkpoints: [] },
        { receipts: [], checkpoints: [], hybridPrelude: {} },
        proto,
        protoPrelude,
      ];
      for (const input of inputs) {
        const oldReport = baseline.audit(input);
        assert.equal(oldReport.ok, true, JSON.stringify(oldReport.findings));
        const one = audit(input as AuditInput);
        const classic = audit(input as AuditInput, { mode: "classic" });
        assert.deepEqual(reportShape(one), reportShape(oldReport));
        assert.deepEqual(reportShape(classic), reportShape(oldReport));
      }
    } finally {
      rmSync(dest, { recursive: true, force: true });
    }
  });
});

describe("hybrid audit corrections", () => {
  it("does not count a hole as submitted evidence", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const policy = opened.keys.policy;
    const hole = auditClosed({ receipts: new Array(1), checkpoints: [] }, policy);
    assert.equal(hole.ok, false);
    assert.equal(hole.counts.receipts.submitted, 0);
    assert.equal(hole.counts.receipts.attested, 0);
    assert.ok(
      hole.findings.some(
        (finding) => finding.id === "receipts[0]" && finding.code === "pq-suite-mismatch" && finding.detail === "wrapper-type",
      ),
    );

    const mixed: unknown[] = [opened.receipt];
    mixed.length = 2;
    const both = auditClosed({ receipts: mixed, checkpoints: [] }, policy);
    assert.equal(both.counts.receipts.submitted, 1);
    assert.ok(both.findings.some((finding) => finding.id === "receipts[1]" && finding.detail === "wrapper-type"));

    const checkpointHole = auditClosed({ receipts: [], checkpoints: new Array(1) }, policy);
    assert.equal(checkpointHole.ok, false);
    assert.ok(
      checkpointHole.findings.some(
        (finding) =>
          finding.id === "checkpoints[0]" && finding.code === "pq-suite-mismatch" && finding.detail === "wrapper-type",
      ),
    );

    const inclusionHole = auditClosed(
      { receipts: [], checkpoints: [], inclusionReceipts: new Array(1) },
      policy,
    );
    assert.equal(inclusionHole.ok, false);
    assert.equal(inclusionHole.findings.some((finding) => finding.detail === "hybrid-evidence-empty"), false);
    assert.ok(
      inclusionHole.findings.some(
        (finding) =>
          finding.id === "inclusionReceipts[0]" &&
          finding.code === "pq-suite-mismatch" &&
          finding.detail === "wrapper-type",
      ),
    );
  });

  it("attributes the same checkpoint whether the classic inclusion body is first or second", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const body = opened.checkpoint.checkpoint;
    const classicInc = { ...anchorCheckpoint(log, body), checkpoint: body };
    const hybridInc = { ...anchorCheckpoint(log, body), checkpoint: opened.checkpoint };
    const base = {
      receipts: [],
      checkpoints: [],
      witnessTrust: { publicKeyPem: witness.publicKeyPem },
    };
    const classicFirst = auditClosed({ ...base, inclusionReceipts: [classicInc, hybridInc] }, opened.keys.policy);
    const hybridFirst = auditClosed({ ...base, inclusionReceipts: [hybridInc, classicInc] }, opened.keys.policy);
    assert.equal(classicFirst.findings.some((finding) => finding.code === "pq-signature-missing"), false);
    assert.equal(hybridFirst.findings.some((finding) => finding.code === "pq-signature-missing"), false);
    assert.equal(classicFirst.findings.some((finding) => finding.code === "checkpoint-withheld"), true);
    assert.equal(hybridFirst.findings.some((finding) => finding.code === "checkpoint-withheld"), true);
    assert.deepEqual(codesOf(classicFirst).sort(), codesOf(hybridFirst).sort());
  });

  it("attributes a hybrid body that another log carried for the pinned statement", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const otherWitness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const alt = new MemoryTransparencyService(otherWitness);
    const body = opened.checkpoint.checkpoint;
    const classicInc = { ...anchorCheckpoint(log, body), checkpoint: body };
    const hybridInc = { ...anchorCheckpoint(alt, body), checkpoint: opened.checkpoint };
    const other = signHybridCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, checkpointHash(opened.anchor.checkpoint)),
      opened.checkpointKeys.classic,
      opened.checkpointKeys.pq,
    );
    for (const inclusionReceipts of [
      [hybridInc, classicInc],
      [classicInc, hybridInc],
    ]) {
      const report = audit(
        {
          receipts: [opened.receipt],
          checkpoints: [other],
          inclusionReceipts,
          witnessTrust: { publicKeyPem: witness.publicKeyPem },
        },
        opened.keys.policy,
      );
      assert.equal(report.findings.some((finding) => finding.code === "pq-signature-missing"), false);
      assert.equal(
        report.findings.some((finding) => finding.code === "checkpoint-withheld"),
        true,
        JSON.stringify(report.findings),
      );
      assert.equal(
        report.findings.some((finding) => finding.code === "equivocation"),
        true,
        JSON.stringify(report.findings),
      );
    }
  });

  it("refuses an over-cap classic witness body before hashing it", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const anchored = anchorCheckpoint(log, opened.checkpoint.checkpoint);
    const report = audit(
      {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint],
        inclusionReceipts: [{ ...anchored, checkpoint: { ...opened.checkpoint.checkpoint, coseHex: "aa".repeat(65_537) } }],
        witnessTrust: { publicKeyPem: witness.publicKeyPem },
      },
      opened.keys.policy,
    );
    assert.ok(
      report.findings.some(
        (finding) => finding.code === "pq-suite-mismatch" && finding.detail === "classic-hex-too-long",
      ),
    );
    assert.equal(report.findings.some((finding) => finding.detail === "legacy-object"), false);
  });

  it("refuses issuerTrust and profile when the member is present and undefined", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const trust = auditClosed(
      { receipts: [opened.receipt], checkpoints: [opened.checkpoint], issuerTrust: undefined },
      opened.keys.policy,
    );
    assert.equal(trust.ok, false);
    assert.equal(trust.findings[0]?.id, "issuerTrust");
    assert.equal(trust.findings[0]?.detail, "hybrid-issuer-trust");
    const profile = auditClosed(
      { receipts: [opened.receipt], checkpoints: [opened.checkpoint], profile: undefined },
      opened.keys.policy,
    );
    assert.equal(profile.ok, false);
    assert.equal(profile.findings[0]?.id, "profile");
    assert.equal(profile.findings[0]?.detail, "hybrid-profile");
  });
});

describe("finding object version 1", () => {
  it("appends the four PQ codes and keeps the previous codes in order", () => {
    const schema = JSON.parse(readFileSync(join(root, "docs", "finding-object.schema.json"), "utf8")) as {
      properties: { findingObjectVersion: { const: number } };
      $defs: { finding: { properties: { code: { enum: string[] } } } };
    };
    assert.equal(schema.properties.findingObjectVersion.const, 1);
    assert.equal(FINDING_CODES.length, 61);
    assert.equal(FINDING_CODES[56], "presented-object-malformed");
    assert.deepEqual(FINDING_CODES.slice(0, 57), [...CLASSIC_FINDING_CODES]);
    assert.deepEqual(schema.$defs.finding.properties.code.enum.slice(0, 57), [...CLASSIC_FINDING_CODES]);
    assert.deepEqual(FINDING_CODES.slice(57), [
      "pq-signature-missing",
      "pq-signature-bad",
      "pq-suite-mismatch",
      "pq-unsupported-runtime",
    ]);
    assert.deepEqual(schema.$defs.finding.properties.code.enum, [...FINDING_CODES]);
  });
});
