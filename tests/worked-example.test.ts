import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createPrivateKey, sign } from "node:crypto";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { strict as assert } from "node:assert";

import { audit } from "@cedulon/audit";
import { verifyCheckpointTimeAnchor } from "@cedulon/checkpoint";
import { verifyCheckpoint, verifyHybridCheckpoint } from "@cedulon/checkpoint";
import { createHybridPolicy, CTY_CHECKPOINT, CTY_RECEIPT, verifyCoseSign1 } from "@cedulon/cose";
import { receiptHash, verifyHybridReceipt, verifyReceipt } from "@cedulon/receipts";
import { verifyRailExtract } from "@cedulon/x402-adapter";

import {
  artifactFiles,
  auditBalanced,
  auditHybrid,
  auditUnreceipted,
  buildWorkedExample,
  hybridPolicyConfig,
  hybridSampleFiles,
  pqSupported,
  WINDOW_END_MS,
  WINDOW_START_MS,
} from "../examples/worked-10try/run.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const exampleDir = join(root, "examples", "worked-10try");

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

describe("Appendix C worked example can be re-run from published seeds", () => {
  const example = buildWorkedExample();
  const balanced = auditBalanced(example);
  const unreceipted = auditUnreceipted(example);

  it("reproduces the Appendix C claims, with the retention claims the checkpoint now carries", () => {
    assert.deepEqual(example.receipt.claims, {
      payer: "agent-1",
      payee: "shop-1",
      amount: "1000",
      currency: "TRY",
      policyHash: example.policyHash,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: "x402-n-10try-example-0001",
      timestampMs: 1_789_400_600_000,
      nonce: "n-10try-example-0001",
      prevReceiptHash: null,
      outcome: "settled",
    });
    assert.equal(example.policyHash, sha256(Buffer.from(example.policyCanonical, "utf8")));
    assert.equal(example.checkpoint.claims.epoch, 1);
    assert.equal(example.checkpoint.claims.startMs, WINDOW_START_MS);
    assert.equal(example.checkpoint.claims.endMs, WINDOW_END_MS);
    assert.equal(example.checkpoint.claims.receiptCount, 1);
    assert.equal(example.checkpoint.claims.prevCheckpointHash, null);
    assert.equal(example.checkpoint.claims.chainHeadHash, receiptHash(example.receipt));
    assert.deepEqual(example.checkpoint.claims.totals, { TRY: "1000" });
    assert.equal(example.checkpoint.claims.retentionUntilMs, WINDOW_END_MS + 86_400_000);
    assert.equal(example.checkpoint.claims.disputePeriodMs, 86_400_000);
    assert.equal(example.checkpoint.claims.countAudience, "public");
    assert.deepEqual(example.extract.body, {
      accountId: "acct-1",
      railId: "rail-1",
      windowStartMs: WINDOW_START_MS,
      windowEndMs: WINDOW_END_MS,
      settlements: [
        {
          ref: "x402-n-10try-example-0001",
          amount: "1000",
          currency: "TRY",
          timestampMs: 1_789_400_600_000,
        },
      ],
    });
    assert.deepEqual(example.extractUnreceipted.body.settlements[1], {
      ref: "rail-ref-unreceipted",
      amount: "1000",
      currency: "TRY",
      timestampMs: WINDOW_START_MS + 20 * 60 * 1000,
    });
  });

  it("balances the one-row extract and fails the unreceipted row", () => {
    assert.equal(balanced.ok, true);
    assert.equal(balanced.guarantee, "unconditional");
    assert.equal(balanced.summary, "audit: balanced");
    assert.deepEqual(balanced.findings, []);
    assert.deepEqual(
      balanced.warnings.map((warning) => warning.code),
      ["counterparty-unbound"],
    );
    assert.equal(balanced.scope?.accountId, "acct-1");
    assert.equal(balanced.scope?.railId, "rail-1");
    assert.equal(balanced.scope?.windowStartMs, WINDOW_START_MS);
    assert.equal(balanced.scope?.windowEndMs, WINDOW_END_MS);

    assert.equal(unreceipted.ok, false);
    assert.deepEqual(
      unreceipted.findings.map((finding) => ({ code: finding.code, id: finding.id })),
      [{ code: "settlement-without-receipt", id: "rail-ref-unreceipted" }],
    );
  });

  it("prints both audit results from the example script", () => {
    const stdout = execFileSync(
      process.execPath,
      ["--experimental-strip-types", "examples/worked-10try/run.ts"],
      { cwd: root, encoding: "utf8" },
    );
    assert.match(stdout, /audit: balanced/);
    assert.match(stdout, /guarantee\tunconditional/);
    assert.match(stdout, /counterparty-unbound/);
    assert.match(stdout, /settlement-without-receipt\trail-ref-unreceipted/);
    if (pqSupported()) {
      assert.match(stdout, /PQ hybrid: both halves verified/);
    } else {
      assert.match(stdout, /PQ part skipped for this runtime/);
    }
  });

  it("on a runtime whose ML-DSA probe fails, still prints the Ed25519 audits and says the PQ part was skipped", () => {
    const stdout = execFileSync(
      process.execPath,
      [
        "--experimental-strip-types",
        "--import",
        "./tests/pq-fault-preload.mjs",
        "examples/worked-10try/run.ts",
      ],
      { cwd: root, encoding: "utf8" },
    );
    assert.match(stdout, /audit: balanced/);
    assert.match(stdout, /guarantee\tunconditional/);
    assert.match(stdout, /counterparty-unbound/);
    assert.match(stdout, /settlement-without-receipt\trail-ref-unreceipted/);
    assert.match(stdout, /PQ part skipped for this runtime \(Node /);
    assert.match(stdout, /ML-DSA-87 needs Node 24\.6 or later/);
    assert.doesNotMatch(stdout, /PQ hybrid: both halves verified/);
  });

  it("matches the committed files byte for byte and lists each SHA-256", () => {
    const readme = readFileSync(join(exampleDir, "README.md"), "utf8");
    const files = artifactFiles(example);
    assert.ok(files.length > 0);
    const paths = files.map((file) => file.path);
    assert.ok(paths.some((path) => path.includes("issuer-ed25519-TEST-KEY")));
    if (example.issuerMlDsa87 !== null) {
      assert.ok(paths.some((path) => path.includes("issuer-ml-dsa-87-TEST-KEY")));
    }
    assert.ok(paths.some((path) => path.includes("rail-ed25519-TEST-KEY")));
    assert.ok(paths.some((path) => path.includes("SYNTHETIC-ots-proof")));
    assert.ok(paths.some((path) => path.includes("SYNTHETIC-pinned-header")));
    for (const file of files) {
      const disk = readFileSync(join(exampleDir, file.path));
      assert.deepEqual(disk, file.bytes, `${file.path} is not the bytes the script builds`);
      const hash = sha256(disk);
      assert.ok(
        readme.split("\n").some((line) => line.includes("`" + file.path + "`") && line.includes(hash)),
        `${file.path} SHA-256 ${hash} is not listed in examples/worked-10try/README.md`,
      );
    }
    const again = buildWorkedExample();
    assert.equal(again.receipt.coseHex, example.receipt.coseHex);
    assert.equal(again.checkpoint.coseHex, example.checkpoint.coseHex);
    assert.equal(again.extract.signature, example.extract.signature);
    assert.equal(again.extractUnreceipted.signature, example.extractUnreceipted.signature);
    assert.equal(again.issuerMlDsa87?.publicKeyPem ?? null, example.issuerMlDsa87?.publicKeyPem ?? null);
    assert.equal(again.pq.skipped, example.pq.skipped);
  });

  it("verifies the receipt and the checkpoint under the published public keys", () => {
    const issuerPem = readFileSync(join(exampleDir, "built", "issuer-ed25519-TEST-KEY.public.pem"), "utf8");
    const railPem = readFileSync(join(exampleDir, "built", "rail-ed25519-TEST-KEY.public.pem"), "utf8");
    assert.equal(verifyReceipt(example.receipt, issuerPem), true);
    assert.equal(verifyCheckpoint(example.checkpoint, issuerPem), true);
    const receiptCose = Buffer.from(
      readFileSync(join(exampleDir, "built", "spend-receipt.cose.hex"), "utf8").trim(),
      "hex",
    );
    const checkpointCose = Buffer.from(
      readFileSync(join(exampleDir, "built", "epoch-checkpoint.cose.hex"), "utf8").trim(),
      "hex",
    );
    assert.equal(verifyCoseSign1(receiptCose, issuerPem, CTY_RECEIPT), true);
    assert.equal(verifyCoseSign1(checkpointCose, issuerPem, CTY_CHECKPOINT), true);
    assert.equal(verifyRailExtract(example.extract, railPem), true);
    assert.equal(verifyRailExtract(example.extractUnreceipted, railPem), true);
  });

  it("anchors the checkpoint with the synthetic proof and the pinned header", () => {
    const proof = Buffer.from(
      readFileSync(join(exampleDir, "built", "SYNTHETIC-ots-proof.hex"), "utf8").trim(),
      "hex",
    );
    const headerHex = readFileSync(join(exampleDir, "built", "SYNTHETIC-pinned-header.hex"), "utf8").trim();
    const result = verifyCheckpointTimeAnchor({
      checkpointCoseBytes: Buffer.from(example.checkpoint.coseHex, "hex"),
      otsProofBytes: proof,
      pinnedBitcoinHeaders: { [example.synthetic.height]: headerHex },
      endMs: example.checkpoint.claims.endMs,
      allowTestNetworkDifficulty: true,
    });
    assert.equal(result.status, "anchored");
    assert.equal(result.height, example.synthetic.height);
    assert.deepEqual(
      result.warnings.map((warning) => warning.code),
      ["time-anchor-test-network"],
    );
    assert.deepEqual(result.findings, []);
  });

  it("verifies one committed hybrid sample and does not require the next ML-DSA bytes to match", () => {
    const readme = readFileSync(join(exampleDir, "README.md"), "utf8");
    assert.match(readme, /ML-DSA-87 signature bytes differ per run/);
    assert.match(readme, /A re-run produces different ML-DSA bytes that also verify/);
    assert.match(readme, /Node 24\.6 or later/);
    assert.match(readme, /TEST KEYS/);
    assert.match(readme, /never be used for real money/);
    assert.match(readme, /SYNTHETIC/);
    assert.match(readme, /allowTestNetworkDifficulty/);
    assert.match(readme, /OpenTimestamps calendar/);
    assert.match(readme, /hedged/);
    if (example.pq.skipped || example.issuerMlDsa87 === null) {
      assert.equal(requirePositiveRuntime(), false);
      assert.match(readme, /PQ part skipped for this runtime/);
      return;
    }
    const hybrid = example.pq;
    const key = createPrivateKey(example.issuerMlDsa87.privateKeyPem);
    const message = Buffer.from(example.checkpoint.coseHex, "hex");
    const first = sign(null, message, key);
    const second = sign(null, message, key);
    assert.equal(first.equals(second), false);
    const created = createHybridPolicy(hybridPolicyConfig(example));
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const freshReceipt = verifyHybridReceipt(hybrid.receipt, created.policy);
    const freshCheckpoint = verifyHybridCheckpoint(hybrid.checkpoint, created.policy);
    assert.deepEqual(freshReceipt, { ok: true });
    assert.deepEqual(freshCheckpoint, { ok: true });
    const balanced = auditHybrid(example, example.extract);
    const unreceipted = auditHybrid(example, example.extractUnreceipted);
    assert.equal(balanced.ok, true);
    assert.equal(balanced.guarantee, "unconditional");
    assert.deepEqual(balanced.findings, []);
    assert.deepEqual(
      balanced.warnings.map((warning) => warning.code),
      ["counterparty-unbound"],
    );
    assert.equal(unreceipted.ok, false);
    assert.deepEqual(
      unreceipted.findings.map((finding) => ({ code: finding.code, id: finding.id })),
      [{ code: "settlement-without-receipt", id: "rail-ref-unreceipted" }],
    );
    for (const file of hybridSampleFiles(example)) {
      const disk = readFileSync(join(exampleDir, file.path));
      const hash = sha256(disk);
      assert.ok(
        readme.split("\n").some((line) => line.includes("`" + file.path + "`") && line.includes(hash)),
        `${file.path} sample SHA-256 ${hash} is not listed in the README`,
      );
      assert.notDeepEqual(disk, file.bytes);
      const sample = JSON.parse(disk.toString("utf8")) as { pqCoseHex: string };
      if (file.path.includes("checkpoint")) {
        assert.deepEqual(verifyHybridCheckpoint(sample, created.policy), { ok: true });
        assert.notEqual(sample.pqCoseHex, hybrid.checkpoint.pqCoseHex);
      } else {
        assert.deepEqual(verifyHybridReceipt(sample, created.policy), { ok: true });
        assert.notEqual(sample.pqCoseHex, hybrid.receipt.pqCoseHex);
      }
    }
    const strippedReceipt = {
      hybrid: hybrid.receipt.hybrid,
      receipt: hybrid.receipt.receipt,
    } as unknown as typeof hybrid.receipt;
    const strippedCheckpoint = {
      hybrid: hybrid.checkpoint.hybrid,
      checkpoint: hybrid.checkpoint.checkpoint,
    } as unknown as typeof hybrid.checkpoint;
    const missingReceipt = verifyHybridReceipt(strippedReceipt, created.policy);
    const missingCheckpoint = verifyHybridCheckpoint(strippedCheckpoint, created.policy);
    assert.equal(missingReceipt.ok, false);
    if (!missingReceipt.ok) assert.equal(missingReceipt.code, "pq-signature-missing");
    assert.equal(missingCheckpoint.ok, false);
    if (!missingCheckpoint.ok) assert.equal(missingCheckpoint.code, "pq-signature-missing");
    const refused = audit(
      {
        receipts: [strippedReceipt],
        checkpoints: [strippedCheckpoint],
        extract: example.extract,
        trust: {
          publicKeyPem: example.rail.publicKeyPem,
          accountId: "acct-1",
          railId: "rail-1",
          windowStartMs: WINDOW_START_MS,
          windowEndMs: WINDOW_END_MS,
        },
      },
      hybridPolicyConfig(example),
    );
    assert.equal(refused.ok, false);
    assert.ok(refused.findings.some((finding) => finding.code === "pq-signature-missing"));
  });

  it("is on the suite scripts, and the replacement note says where to re-run", () => {
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
      scripts: Record<string, string>;
    };
    assert.match(pkg.scripts["example:worked"] ?? "", /examples\/worked-10try\/run\.ts/);
    assert.match(pkg.scripts["test:all"] ?? "", /tests\/worked-example\.test\.ts/);
    assert.match(pkg.scripts["test:pre-release"] ?? "", /tests\/worked-example\.test\.ts/);
    const note = readFileSync(join(root, "spec", "notes", "appendix-c-rerun.md"), "utf8");
    assert.match(note, /not a posted draft/);
    assert.match(note, /examples\/worked-10try/);
    assert.match(note, /npm run example:worked/);
    assert.match(note, /TEST KEYS/);
  });
});
