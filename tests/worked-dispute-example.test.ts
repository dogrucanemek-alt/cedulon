/**
 * The worked dispute example: the 10.00 TRY spend with the privacy records.
 * One subject per test. The script's printed lines are one run; each package
 * result below is the code that package returns for this spend.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, before, it } from "node:test";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

import { auditHybrid, type AuditReport } from "@cedulon/audit";
import { signHybridCheckpoint, verifyCheckpointTimeAnchor, verifyHybridCheckpoint } from "@cedulon/checkpoint";
import { bytesToHex, decodeCoseSign1, hexToBytes, signCoseSign1, signPqCoseSign1 } from "@cedulon/cose";
import {
  CTY_SEALED_DISCLOSURE,
  decodeSealedPlaintext,
  encodeSealedPlaintext,
  openEncrypt0,
  sealEncrypt0,
  verifyDisputeSealedHybrid,
  verifyKemStatement,
} from "@cedulon/disclosure-hpke";
import {
  disclosureRecordHash,
  disputeOpeningHash,
  scopedIdentifier,
  signDisclosureRecord,
  signErasureRecord,
  signHybridDisputeOpening,
  verifyDisclosureRecordWithHybridOpening,
  verifyHybridBlindedReceiptStructured,
  type ErasureRecord,
} from "@cedulon/receipts";
import { verifyHybridRailExtract } from "@cedulon/x402-adapter";
import { requirePositiveHpkeRuntime } from "./helpers/disclosure-hpke.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";

import {
  INTERACTION_ID,
  RECEIPT_TIMESTAMP_MS,
  RETENTION_UNTIL_MS,
  SEED_LABEL,
  TRUSTED_NOW_MS,
  WINDOW_END_MS,
  WINDOW_START_MS,
  artifactFiles,
  buildWorkedDispute,
  sampleFiles,
  type WorkedDispute,
} from "../examples/worked-dispute/run.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const exampleDir = join(root, "examples", "worked-dispute");
const DOMAIN_LABEL = "cedulon/worked-dispute/TEST-KEY/domain/v1";
const INTERACTION = "worked-dispute-interaction-0001";
const CHECKS = ["step-8-completeness", "step-8-match", "totals"] as const;
const REQUESTED = ["amount", "currency", "x402PaymentRef"] as const;

let example: WorkedDispute;
let earlySubjectRequest: ErasureRecord;

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function domainKey(): Buffer {
  return createHash("sha256").update(DOMAIN_LABEL, "utf8").digest();
}

function sorted(names: readonly string[]): string[] {
  return [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function parties(): string[] {
  return sorted([example.gate.thumbprint, example.rail.thumbprint]);
}

function requestedClaims(): Set<string> {
  const names = new Set<string>();
  for (const row of example.opening.receipt.claims.claims) {
    if (row.receiptHash !== example.receiptHash) continue;
    for (const name of row.claims) names.add(name);
  }
  return names;
}

function disclosedNames(presentation: WorkedDispute["presentation"]): string[] {
  const structured = verifyHybridBlindedReceiptStructured(presentation, example.gate.policy, example.auditor.thumbprint);
  assert.equal(structured.ok, true, structured.ok ? "" : `${structured.code}: ${structured.detail}`);
  if (!structured.ok) return [];
  return structured.claims.filter((claim) => claim.disclosed).map((claim) => claim.name);
}

function sealOptions(privateKey: Uint8Array) {
  return {
    receiptPolicy: example.gate.policy,
    kemStatement: example.kemStatement,
    kemPins: [example.auditor.pin],
    recipientPrivateKey: privateKey,
  };
}

function disputeInput(retention: WorkedDispute["retention"] | undefined) {
  return {
    opening: example.opening,
    disclosure: example.disclosure,
    ...(retention === undefined ? {} : { retention }),
    heldReceiptHashes: [example.receiptHash],
  };
}

function trustWithRetention(present: boolean) {
  return present
    ? example.disputeTrust
    : { roots: example.disputeTrust.roots, policy: example.disputeTrust.policy };
}

function auditOf(
  receipts: WorkedDispute["presentation"][],
  checkpoints: WorkedDispute["checkpoint"][],
  extract: WorkedDispute["matched"],
  erasure?: { records: ErasureRecord[]; trustedNowMs?: number },
): AuditReport {
  const input: {
    receipts: WorkedDispute["presentation"][];
    checkpoints: WorkedDispute["checkpoint"][];
    extract: WorkedDispute["matched"];
    trust: { publicKeyPem: string; accountId: string; railId: string; windowStartMs: number; windowEndMs: number };
    verifierRole: "auditor";
    requireRetention: true;
    requireCountAudience: true;
    requireIdentifierScope: true;
    presentationAudience: string;
    erasureRecords?: ErasureRecord[];
    trustedNowMs?: number;
  } = {
    receipts,
    checkpoints,
    extract,
    trust: {
      publicKeyPem: example.rail.publicKeyPem,
      accountId: "acct-1",
      railId: "rail-1",
      windowStartMs: WINDOW_START_MS,
      windowEndMs: WINDOW_END_MS,
    },
    verifierRole: "auditor",
    requireRetention: true,
    requireCountAudience: true,
    requireIdentifierScope: true,
    presentationAudience: example.auditor.thumbprint,
  };
  if (erasure !== undefined) {
    input.erasureRecords = erasure.records;
    if (erasure.trustedNowMs !== undefined) input.trustedNowMs = erasure.trustedNowMs;
  }
  return auditHybrid(input, example.auditConfig, { holder: true, rail: example.rail.policy });
}

function amountErasure(basis: "subject-request" | "retention-ended", erasedAtMs: number): ErasureRecord {
  return signErasureRecord(
    {
      receiptHashes: [example.receiptHash],
      claims: [{ receiptHash: example.receiptHash, claims: ["amount"] }],
      erasedAtMs,
      basis,
      signer: example.gate.thumbprint,
    },
    example.gate.signer,
    example.gate.pqSigner,
  );
}

// The example needs ML-DSA-87 and MLKEM1024-P384 (Node 24.7 or later). On another runtime every test returns first.
const POSITIVE = requirePositiveRuntime() && requirePositiveHpkeRuntime();

describe("worked dispute example", { timeout: 180_000 }, () => {
  before(async () => {
    if (!POSITIVE) return;
    example = await buildWorkedDispute();
    earlySubjectRequest = amountErasure("subject-request", RECEIPT_TIMESTAMP_MS + 1000);
  });

  it("prints one line for items 2, 3, 4, 5, 7, 8 and 9, then both audits", () => {
    if (!POSITIVE) return;
    const stdout = execFileSync(
      process.execPath,
      ["--experimental-strip-types", "examples/worked-dispute/run.ts"],
      { cwd: root, encoding: "utf8", timeout: 180_000 },
    );
    const lines = stdout.split(/\r?\n/);
    const item = (n: number) => lines.find((line) => line.startsWith(`item\t${n}\t`));
    const key = domainKey();
    const second = item(2) ?? "";
    assert.match(second, /^item\t2\tcheckpoint\tidentifierScope=interaction\tpayer=[0-9a-f]{64}\tpayee=[0-9a-f]{64}$/);
    assert.equal(second.split("\t")[4], `payer=${scopedIdentifier(key, "payer", INTERACTION)}`);
    assert.equal(second.split("\t")[5], `payee=${scopedIdentifier(key, "payee", INTERACTION)}`);
    assert.match(item(3) ?? "", /^item\t3\tblinded-receipt\tgaps=payee,payer\tdisclosed=amount,currency,x402PaymentRef\treceiptHash=[0-9a-f]{64}$/);
    assert.match(item(4) ?? "", /^item\t4\tdisclosure-record\trecipient=[0-9a-f]{64}\tparties=auditor,gate,rail\treport=ok$/);
    assert.equal(
      item(5),
      `item\t5\tretention\tcheckpoint=${RETENTION_UNTIL_MS}\tdisclosure=${RETENTION_UNTIL_MS}\trecipient-statement=${RETENTION_UNTIL_MS}`,
    );
    assert.match(
      item(7) ?? "",
      new RegExp(
        `^item\\t7\\terasure-record\\tbasis=retention-ended\\terasedAtMs=${RETENTION_UNTIL_MS}\\ttrustedNowMs=${TRUSTED_NOW_MS}\\tcountAudience=parties\\ttimingAudience=parties\\tclaim-erased\\tguarantee=conditional\\tdisclosure-absent=0$`,
      ),
    );
    assert.match(
      item(8) ?? "",
      new RegExp(
        `^item\\t8\\tcheckpoint\\tepoch=1\\treceiptCount=1\\twindow=${WINDOW_START_MS}\\.\\.${WINDOW_END_MS}\\tchainHead=[0-9a-f]{64}$`,
      ),
    );
    assert.equal(item(9), "item\t9\tsealed-disclosure\tverifyDisputeSealedHybrid=ok\thanded-over\tquery=none");
    assert.match(stdout, /^receipt-hash\tmatch\t[0-9a-f]{64}$/m);
    assert.match(stdout, /^holder-half\tpresent$/m);
    const balancedAt = stdout.indexOf("extract: one row\n");
    const unreceiptedAt = stdout.indexOf("extract: unreceipted row\n");
    assert.ok(balancedAt >= 0 && unreceiptedAt > balancedAt);
    assert.match(stdout.slice(balancedAt, unreceiptedAt), /audit: balanced/);
    assert.match(stdout.slice(unreceiptedAt), /settlement-without-receipt/);
    assert.match(stdout.slice(unreceiptedAt), /rail-ref-unreceipted/);
    assert.match(stdout, /SYNTHETIC time anchor: status=anchored height=1 warnings=time-anchor-test-network/);
  });

  it("recomputes payer and payee as the HMAC of role and interaction id, and shop-1 is not that", () => {
    if (!POSITIVE) return;
    assert.equal(SEED_LABEL.domain, DOMAIN_LABEL);
    assert.equal(INTERACTION_ID, INTERACTION);
    const key = domainKey();
    assert.equal(Buffer.from(example.domainKey).equals(key), true);
    assert.equal(example.payer, scopedIdentifier(key, "payer", INTERACTION));
    assert.equal(example.payee, scopedIdentifier(key, "payee", INTERACTION));
    assert.notEqual(example.payer, "shop-1");
    assert.notEqual(example.payee, "shop-1");
  });

  it("discloses no claim the dispute did not, from a presentation outside the seal", async () => {
    if (!POSITIVE) return;
    const requested = requestedClaims();
    const opened = await verifyDisputeSealedHybrid(
      disputeInput(example.retention),
      trustWithRetention(true),
      [example.sealed],
      sealOptions(example.kemPrivateKey),
    );
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.refusal?.code}: ${opened.refusal?.detail}`);
    if (!opened.ok) return;
    const inside = new Set(opened.receipts.map((receipt) => receipt.presentation.receipt.coseHex));
    const outside = [example.presentation, example.erasurePresentation].filter(
      (presentation) => !inside.has(presentation.receipt.coseHex),
    );
    assert.ok(outside.length > 0);
    for (const presentation of outside) {
      for (const name of disclosedNames(presentation)) {
        assert.equal(requested.has(name), true, `${name} is disclosed outside the seal and the dispute did not disclose it`);
      }
    }
  });

  it("hands the erasure presentation over inside the dispute: it is the plaintext of the second seal", async () => {
    if (!POSITIVE) return;
    const opened = await verifyDisputeSealedHybrid(
      {
        opening: example.opening,
        disclosure: example.erasureDisclosure,
        retention: example.erasureRetention,
        heldReceiptHashes: [example.receiptHash],
      },
      example.disputeTrust,
      [example.erasureSealed],
      sealOptions(example.kemPrivateKey),
    );
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.refusal?.code}: ${opened.refusal?.detail}`);
    if (!opened.ok) return;
    assert.equal(opened.receipts.length, 1);
    assert.equal(opened.receipts[0]!.presentation.receipt.coseHex, example.erasurePresentation.receipt.coseHex);
    assert.deepEqual(disclosedNames(example.erasurePresentation).sort(), ["currency", "x402PaymentRef"]);
  });

  it("names the recipient in the opening's parties and keeps the rail as opener", () => {
    if (!POSITIVE) return;
    assert.equal(example.opening.receipt.claims.opener, example.rail.thumbprint);
    assert.deepEqual(
      example.opening.receipt.claims.parties,
      sorted([example.auditor.thumbprint, example.gate.thumbprint, example.rail.thumbprint]),
    );
    assert.equal(example.disclosure.receipt.claims.recipient, example.auditor.thumbprint);
  });

  it("verifies the disclosure when the arbiter pin is absent, because the recipient is a party", () => {
    if (!POSITIVE) return;
    const verified = verifyDisclosureRecordWithHybridOpening(
      example.disclosure,
      example.opening,
      example.gate.policy,
      { issuer: example.disputeTrust.roots.issuer, payee: example.disputeTrust.roots.payee },
      [example.receiptHash],
    );
    assert.equal(verified.ok, true, verified.ok ? "" : verified.code);
  });

  it("audits the sealed presentation as balanced against the matching extract and settlement-without-receipt against the other", () => {
    if (!POSITIVE) return;
    const balanced = auditOf([example.presentation], [example.checkpoint], example.matched);
    const unreceipted = auditOf([example.presentation], [example.checkpoint], example.unreceipted);
    assert.equal(balanced.ok, true, JSON.stringify(balanced.findings));
    assert.equal(balanced.guarantee, "unconditional");
    assert.deepEqual(balanced.findings, []);
    assert.deepEqual(
      balanced.warnings.map((warning) => warning.code),
      ["counterparty-unbound"],
    );
    assert.equal(unreceipted.ok, false);
    // The matched row is on this extract too, so the row without a receipt is the only finding.
    assert.deepEqual(
      unreceipted.findings.map((finding) => [finding.code, finding.id]),
      [["settlement-without-receipt", "rail-ref-unreceipted"]],
    );
  });

  it("names claim-outside-check when the opening requests payee and none of its checks read payee", () => {
    if (!POSITIVE) return;
    const names = sorted([...REQUESTED, "payee"]);
    const opening = signHybridDisputeOpening(
      {
        disputeId: example.opening.receipt.claims.disputeId,
        receiptHashes: [example.receiptHash],
        opener: example.rail.thumbprint,
        parties: parties(),
        claims: [{ receiptHash: example.receiptHash, claims: names }],
        checks: [...CHECKS],
      },
      example.rail.signer,
      example.rail.pqSigner,
    );
    const record = signDisclosureRecord(
      {
        disputeId: opening.receipt.claims.disputeId,
        recipient: example.auditor.thumbprint,
        receiptHashes: [example.receiptHash],
        claims: [{ receiptHash: example.receiptHash, claims: names }],
        createdMs: example.disclosure.receipt.claims.createdMs,
        retentionUntilMs: RETENTION_UNTIL_MS,
        openingHash: disputeOpeningHash(opening.receipt),
      },
      example.gate.signer,
      example.gate.pqSigner,
    );
    const verified = verifyDisclosureRecordWithHybridOpening(
      record,
      opening,
      example.gate.policy,
      example.disputeTrust.roots,
      [example.receiptHash],
    );
    assert.equal(verified.ok, false);
    if (!verified.ok) assert.equal(verified.code, "claim-outside-check");
  });

  it("names claim-not-requested when the disclosure adds payer, which the opening does not request", () => {
    if (!POSITIVE) return;
    const record = signDisclosureRecord(
      {
        disputeId: example.opening.receipt.claims.disputeId,
        recipient: example.auditor.thumbprint,
        receiptHashes: [example.receiptHash],
        claims: [{ receiptHash: example.receiptHash, claims: sorted([...REQUESTED, "payer"]) }],
        createdMs: example.disclosure.receipt.claims.createdMs,
        retentionUntilMs: RETENTION_UNTIL_MS,
        openingHash: disputeOpeningHash(example.opening.receipt),
      },
      example.gate.signer,
      example.gate.pqSigner,
    );
    const verified = verifyDisclosureRecordWithHybridOpening(
      record,
      example.opening,
      example.gate.policy,
      example.disputeTrust.roots,
      [example.receiptHash],
    );
    assert.equal(verified.ok, false);
    if (!verified.ok) assert.equal(verified.code, "claim-not-requested");
  });

  it("refuses a seal opened with another key", async () => {
    if (!POSITIVE) return;
    const wrong = Uint8Array.from(example.kemPrivateKey);
    wrong[wrong.length - 1] = wrong[wrong.length - 1]! ^ 0xff;
    const opened = await verifyDisputeSealedHybrid(
      disputeInput(example.retention),
      trustWithRetention(true),
      [example.sealed],
      sealOptions(wrong),
    );
    assert.equal(opened.ok, false);
    if (opened.ok) return;
    assert.notEqual(opened.refusal, null);
    assert.equal(opened.refusal?.code, "disclosure-open-failed");
  });

  it("refuses a two-element sealed plaintext of this receipt as pq-signature-missing", async () => {
    if (!POSITIVE) return;
    const verified = verifyKemStatement(example.kemStatement, [example.auditor.pin]);
    assert.equal(verified.ok, true, verified.ok ? "" : `${verified.code}: ${verified.detail}`);
    if (!verified.ok) return;
    const encrypt0 = decodeCoseSign1(hexToBytes(example.sealed.receipt.coseHex)).payload;
    const opened = await openEncrypt0(encrypt0, {
      recipientPrivateKey: example.kemPrivateKey,
      kid: example.auditor.thumbprint,
      kemStatementHash: verified.statement.kemStatementHash,
      receiptHash: hexToBytes(example.receiptHash),
      externalAad: hexToBytes(disclosureRecordHash(example.disclosure)),
    });
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.code}: ${opened.detail}`);
    if (!opened.ok) return;
    const decoded = decodeSealedPlaintext(opened.plaintext);
    assert.equal(decoded.ok, true, decoded.ok ? "" : `${decoded.code}: ${decoded.detail}`);
    if (!decoded.ok) return;
    const encoded = encodeSealedPlaintext({ presentation: decoded.presentation, pqHalf: decoded.pqHalf });
    assert.equal(encoded.ok, true, encoded.ok ? "" : `${encoded.code}: ${encoded.detail}`);
    if (!encoded.ok) return;
    const resealed = await sealEncrypt0({
      plaintext: encoded.plaintext,
      recipientPublicKey: example.kemPublicKey,
      kid: example.auditor.thumbprint,
      kemStatementHash: verified.statement.kemStatementHash,
      receiptHash: hexToBytes(example.receiptHash),
      externalAad: hexToBytes(disclosureRecordHash(example.disclosure)),
    });
    assert.equal(resealed.ok, true, resealed.ok ? "" : `${resealed.code}: ${resealed.detail}`);
    if (!resealed.ok) return;
    const cose = signCoseSign1(resealed.encrypt0, example.gate.signer, CTY_SEALED_DISCLOSURE);
    const pq = signPqCoseSign1(cose, example.gate.pqSigner, CTY_SEALED_DISCLOSURE);
    const refused = await verifyDisputeSealedHybrid(
      disputeInput(example.retention),
      trustWithRetention(true),
      [{ hybrid: 1, receipt: { coseHex: bytesToHex(cose) }, pqCoseHex: bytesToHex(pq) }],
      sealOptions(example.kemPrivateKey),
    );
    assert.equal(refused.ok, false);
    if (refused.ok) return;
    assert.equal(refused.refusal?.code, "pq-signature-missing");
  });

  it("warns recipient-retention-unstated and stays conditional when no retention statement is handed over", async () => {
    if (!POSITIVE) return;
    const opened = await verifyDisputeSealedHybrid(
      disputeInput(undefined),
      trustWithRetention(false),
      [example.sealed],
      sealOptions(example.kemPrivateKey),
    );
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.refusal?.code}: ${opened.refusal?.detail}`);
    if (!opened.ok) return;
    assert.equal(opened.report.ok, true);
    assert.equal(opened.report.guarantee, "conditional");
    assert.deepEqual(
      opened.report.warnings.map((warning) => warning.code),
      ["recipient-retention-unstated"],
    );
  });

  it("warns retention-unstated when the checkpoint states no retention and the verifier requires it", () => {
    if (!POSITIVE) return;
    const claims = { ...example.checkpoint.checkpoint.claims };
    delete claims.retentionUntilMs;
    const bare = signHybridCheckpoint(claims, example.gate.signer, example.gate.pqSigner);
    const report = auditOf([example.presentation], [bare], example.matched);
    assert.ok(report.warnings.some((warning) => warning.code === "retention-unstated"));
  });

  it("reports erasure-of-financial-claim when amount is erased before retention on a subject request, with a trusted clock", () => {
    if (!POSITIVE) return;
    const report = auditOf([example.presentation], [example.checkpoint], example.matched, {
      records: [earlySubjectRequest],
      trustedNowMs: TRUSTED_NOW_MS,
    });
    assert.ok(report.findings.some((finding) => finding.code === "erasure-of-financial-claim"));
  });

  it("reports erasure-of-financial-claim for that same subject-request record when no trusted clock is given", () => {
    if (!POSITIVE) return;
    const report = auditOf([example.presentation], [example.checkpoint], example.matched, {
      records: [earlySubjectRequest],
    });
    assert.ok(report.findings.some((finding) => finding.code === "erasure-of-financial-claim"));
  });

  it("reports erasure-record-invalid when basis retention-ended is signed before the checkpoint retention", () => {
    if (!POSITIVE) return;
    const record = amountErasure("retention-ended", RECEIPT_TIMESTAMP_MS + 1000);
    const report = auditOf([example.presentation], [example.checkpoint], example.matched, {
      records: [record],
      trustedNowMs: TRUSTED_NOW_MS,
    });
    assert.ok(report.findings.some((finding) => finding.code === "erasure-record-invalid"));
  });

  it("replaces disclosure-absent with claim-erased when amount is erased after the signed retention", () => {
    if (!POSITIVE) return;
    const report = auditOf([example.erasurePresentation], [example.checkpoint], example.matched, {
      records: [example.erasureRecord],
      trustedNowMs: TRUSTED_NOW_MS,
    });
    assert.equal(report.guarantee, "conditional");
    assert.ok(report.warnings.some((warning) => warning.code === "claim-erased"));
    assert.equal(
      [...report.findings, ...report.warnings].some((item) => item.code === "disclosure-absent"),
      false,
    );
  });

  it("the opened presentation hash is the dispute result's receipt hash and the holder half is present", async () => {
    if (!POSITIVE) return;
    const opened = await verifyDisputeSealedHybrid(
      disputeInput(example.retention),
      trustWithRetention(true),
      [example.sealed],
      sealOptions(example.kemPrivateKey),
    );
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.refusal?.code}: ${opened.refusal?.detail}`);
    if (!opened.ok) return;
    const presentation = opened.receipts[0]!.presentation;
    const structured = verifyHybridBlindedReceiptStructured(presentation, example.gate.policy, example.auditor.thumbprint);
    assert.equal(structured.ok, true, structured.ok ? "" : `${structured.code}: ${structured.detail}`);
    if (!structured.ok) return;
    assert.equal(structured.receiptHash, opened.receipts[0]!.receiptHash);
    assert.equal(typeof presentation.receipt.holderPqCoseHex, "string");
    assert.ok((presentation.receipt.holderPqCoseHex ?? "").length > 0);
  });

  it("matches the committed seeds, public keys and policy byte for byte and lists each SHA-256", () => {
    if (!POSITIVE) return;
    const readme = readFileSync(join(exampleDir, "README.md"), "utf8");
    const files = artifactFiles(example);
    assert.ok(files.length > 0);
    for (const file of files) {
      const disk = readFileSync(join(exampleDir, file.path));
      assert.deepEqual(disk, file.bytes, `${file.path} is not the bytes the script builds`);
      const hash = sha256(disk);
      assert.ok(
        readme.split("\n").some((line) => line.includes("`" + file.path + "`") && line.includes(hash)),
        `${file.path} SHA-256 ${hash} is not listed in examples/worked-dispute/README.md`,
      );
    }
  });

  it("verifies the committed sample and a fresh run differs", () => {
    if (!POSITIVE) return;
    const readme = readFileSync(join(exampleDir, "README.md"), "utf8");
    for (const file of sampleFiles(example)) {
      const disk = readFileSync(join(exampleDir, file.path));
      const hash = sha256(disk);
      assert.ok(
        readme.split("\n").some((line) => line.includes("`" + file.path + "`") && line.includes(hash)),
        `${file.path} sample SHA-256 ${hash} is not listed in the README`,
      );
      assert.notDeepEqual(disk, file.bytes);
    }
    const checkpoint = JSON.parse(readFileSync(join(exampleDir, "built", "checkpoint.hybrid.json"), "utf8")) as WorkedDispute["checkpoint"];
    assert.equal(verifyHybridCheckpoint(checkpoint, example.gate.policy).ok, true);
    assert.notEqual(checkpoint.pqCoseHex, example.checkpoint.pqCoseHex);
    const matched = JSON.parse(readFileSync(join(exampleDir, "built", "extract.matched.hybrid.json"), "utf8"));
    const unreceipted = JSON.parse(readFileSync(join(exampleDir, "built", "extract.unreceipted.hybrid.json"), "utf8"));
    assert.equal(verifyHybridRailExtract(matched, example.rail.policy).ok, true);
    assert.equal(verifyHybridRailExtract(unreceipted, example.rail.policy).ok, true);
    const proof = Buffer.from(readFileSync(join(exampleDir, "built", "SYNTHETIC-ots-proof.hex"), "utf8").trim(), "hex");
    const header = readFileSync(join(exampleDir, "built", "SYNTHETIC-pinned-header.hex"), "utf8").trim();
    const anchor = verifyCheckpointTimeAnchor({
      checkpointCoseBytes: Buffer.from(checkpoint.checkpoint.coseHex, "hex"),
      otsProofBytes: proof,
      pinnedBitcoinHeaders: { 1: header },
      endMs: checkpoint.checkpoint.claims.endMs,
      allowTestNetworkDifficulty: true,
    });
    assert.equal(anchor.status, "anchored");
    assert.ok(anchor.warnings.some((warning) => warning.code === "time-anchor-test-network"));
  });
});
