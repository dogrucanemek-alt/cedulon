/**
 * Compatibility pins for the SHA-512 decision-record part. S3 and S5 are
 * 0.25.0 results and are green on the base by design. The package-root
 * load without the SHA-512 condition is the same: a consumer that never
 * enables the condition still loads both packages.
 */
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  decisionRecordHash,
  findDecisionRecordChainBreak,
  generateDecisionRecordKeys,
  signDecisionRecord,
  type DecisionRecordClaims,
} from "@cedulon/core";
import * as core from "@cedulon/core";
import * as cose from "@cedulon/cose";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const H = createHash("sha256").update("cedulon/decision-record-sha512-compat").digest("hex");
const NOW = 1_700_000_000_000;

function base(over: Partial<DecisionRecordClaims> = {}): DecisionRecordClaims {
  return {
    decider: "decider-1",
    subject: "subject-1",
    requestHash: H,
    policyHash: H,
    inputsHash: null,
    decision: "allow",
    reasonCode: "ok",
    ref: "ref-1",
    effectHash: H,
    timestampMs: NOW,
    nonce: "n-rec".padEnd(16, "-"),
    prevRecordHash: null,
    effectClass: "ig-dm-reply",
    ...over,
  };
}

describe("SHA-512 decision record: compatibility pins", () => {
  it("S3: decisionRecordHash is SHA-256 of the classic COSE bytes, 64 hex", () => {
    const keys = generateDecisionRecordKeys();
    const signed = signDecisionRecord(base(), keys.privateKeyPem, keys.publicKeyPem);
    const expected = createHash("sha256").update(Buffer.from(signed.coseHex, "hex")).digest("hex");
    assert.equal(decisionRecordHash(signed), expected);
    assert.equal(decisionRecordHash(signed).length, 64);
  });

  it("S5: findDecisionRecordChainBreak of a range that starts after a record is broken-link at 0", () => {
    const keys = generateDecisionRecordKeys();
    const first = signDecisionRecord(base({ nonce: "n-a".padEnd(16, "-") }), keys.privateKeyPem, keys.publicKeyPem);
    const linked = signDecisionRecord(
      base({ nonce: "n-b".padEnd(16, "-"), prevRecordHash: decisionRecordHash(first), ref: "ref-2" }),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    assert.equal(findDecisionRecordChainBreak([first, linked]), null);
    assert.deepEqual(findDecisionRecordChainBreak([linked]), { index: 0, reason: "broken-link" });
  });

  it("the SHA-512 names are not exports of the @cedulon/core package root", () => {
    const names = [
      "decisionRecordHashSha512",
      "signHybridDecisionRecordSha512",
      "verifyHybridDecisionRecordSha512",
      "findDecisionRecordChainBreakSha512",
      "HASH_HEX_SHA512_RE",
      "hashClaimRefusalSha512",
    ];
    for (const name of names) {
      assert.equal(name in core, false, name);
    }
  });

  it("the SHA-512 names are not exports of the @cedulon/cose package root", () => {
    const names = [
      "signHybridDecisionRecordSha512",
      "verifyHybridDecisionRecordSha512",
      "assertDecisionRecordClaimsSha512",
    ];
    for (const name of names) {
      assert.equal(name in cose, false, name);
    }
  });

  it("a consumer without the SHA-512 condition still loads @cedulon/core and @cedulon/cose", () => {
    const result = spawnSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        "await import('@cedulon/core'); await import('@cedulon/cose');",
      ],
      { cwd: root, encoding: "utf8" },
    );
    assert.equal(result.status, 0, result.stderr);
  });

  it("without the SHA-512 condition the temporary decision-record entries are not reachable", () => {
    for (const subpath of ["@cedulon/core/decision-record-sha512", "@cedulon/cose/decision-record-sha512"]) {
      const result = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `await import('${subpath}');`,
        ],
        { cwd: root, encoding: "utf8" },
      );
      assert.notEqual(result.status, 0, subpath);
      assert.match(result.stderr, /ERR_PACKAGE_PATH_NOT_EXPORTED/, `${subpath}: ${result.stderr}`);
    }
  });
});
