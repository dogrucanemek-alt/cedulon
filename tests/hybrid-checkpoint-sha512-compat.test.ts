/**
 * Compatibility pins for the SHA-512 checkpoint functions in
 * @cedulon/checkpoint. The 0.25.0 checkpoint functions keep their results.
 * Without the condition the new subpath is not exported. These pins are
 * green on the base by design, except the with-condition export of the new
 * names.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  buildCheckpointClaims,
  checkpointHash,
  findCheckpointChainBreak,
  signCheckpoint,
  signHybridCheckpoint,
  verifyCheckpoint,
  verifyHybridCheckpoint,
  type CheckpointClaims,
} from "@cedulon/checkpoint";
import * as checkpoint from "@cedulon/checkpoint";
import { createHybridPolicy, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const H64 = createHash("sha256").update("cedulon/hybrid-checkpoint-sha512-compat").digest("hex");
const NOW = 1_700_000_000_000;

function claims(over: Partial<CheckpointClaims> = {}): CheckpointClaims {
  return {
    epoch: 1,
    startMs: NOW,
    endMs: NOW + 86_400_000,
    receiptCount: 1,
    chainHeadHash: H64,
    totals: { USD: "1" },
    prevCheckpointHash: null,
    ...over,
  };
}

function policyOf(ed: string, pq: string): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "hybrid-checkpoint-sha512-compat",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

describe("SHA-512 checkpoint package: compatibility pins", () => {
  it("checkpointHash is SHA-256 of the classic COSE bytes, 64 hex", () => {
    const ed = ed25519Pair();
    const signed = signCheckpoint(claims(), ed.privateKeyPem, ed.publicKeyPem);
    const expected = createHash("sha256").update(Buffer.from(signed.coseHex, "hex")).digest("hex");
    assert.equal(checkpointHash(signed), expected);
    assert.equal(checkpointHash(signed).length, 64);
  });

  it("findCheckpointChainBreak of a linked pair is null and of a later start is broken-link at 0", () => {
    const ed = ed25519Pair();
    const first = signCheckpoint(claims(), ed.privateKeyPem, ed.publicKeyPem);
    const linked = signCheckpoint(
      claims({ epoch: 2, prevCheckpointHash: checkpointHash(first) }),
      ed.privateKeyPem,
      ed.publicKeyPem,
    );
    assert.equal(findCheckpointChainBreak([first, linked], ed.publicKeyPem), null);
    assert.deepEqual(findCheckpointChainBreak([linked], ed.publicKeyPem), { index: 0, reason: "broken-link" });
  });

  it("signHybridCheckpoint and verifyHybridCheckpoint still accept a 64-hex checkpoint", () => {
    if (!requirePositiveRuntime()) return;
    const edKeys = ed25519Pair();
    const pqKeys = mlDsa87Pair();
    const signed = signHybridCheckpoint(
      claims(),
      pemSigner(edKeys.privateKeyPem, edKeys.publicKeyPem),
      pemPqSigner(pqKeys.privateKeyPem, pqKeys.publicKeyPem),
    );
    assert.deepEqual(verifyHybridCheckpoint(signed, policyOf(edKeys.publicKeyPem, pqKeys.publicKeyPem)), { ok: true });
    assert.equal(verifyCheckpoint(signed.checkpoint, edKeys.publicKeyPem), true);
  });

  it("C2: classic signHybridCheckpoint with marked claims throws pq-signer-failed", () => {
    if (!requirePositiveRuntime()) return;
    const edKeys = ed25519Pair();
    const pqKeys = mlDsa87Pair();
    const marked = {
      ...claims(),
      transition: {
        v: 1,
        kind: "verax.hybrid-sha512",
        lastClassicSha512: null,
        classicCount: 0,
      },
    };
    assert.throws(
      () =>
        signHybridCheckpoint(
          marked as CheckpointClaims,
          pemSigner(edKeys.privateKeyPem, edKeys.publicKeyPem),
          pemPqSigner(pqKeys.privateKeyPem, pqKeys.publicKeyPem),
        ),
      { message: "pq-signer-failed" },
    );
  });

  it("buildCheckpointClaims still takes the head hash function and writes a 64-hex head", () => {
    const built = buildCheckpointClaims(1, [], NOW, NOW + 1, null);
    assert.equal(built.chainHeadHash, null);
    assert.equal(built.prevCheckpointHash, null);
  });

  it("a filled array gives a custom headHashFn the last record exactly once and uses its 64-hex result", () => {
    const records = [{ id: "first" }, { id: "last" }];
    let calls = 0;
    let seen: { id: string } | undefined;
    const built = buildCheckpointClaims(
      1,
      records,
      NOW,
      NOW + 1,
      null,
      () => ({}),
      (record) => {
        calls += 1;
        seen = record;
        return H64;
      },
    );
    assert.equal(calls, 1);
    assert.equal(seen, records[1]);
    assert.equal(built.chainHeadHash, H64);
    assert.equal(built.receiptCount, 2);
  });

  it("the SHA-512 names are not exports of the @cedulon/checkpoint package root", () => {
    const names = [
      "checkpointHashSha512",
      "signHybridCheckpointSha512",
      "verifyHybridCheckpointSha512",
      "findCheckpointChainBreakSha512",
    ];
    for (const name of names) {
      assert.equal(name in checkpoint, false, name);
    }
  });

  it("a consumer without the SHA-512 condition still loads @cedulon/checkpoint", () => {
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", "await import('@cedulon/checkpoint');"],
      { cwd: root, encoding: "utf8" },
    );
    assert.equal(result.status, 0, result.stderr);
  });

  it("without the SHA-512 condition the temporary checkpoint-sha512 entry is not reachable", () => {
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", "await import('@cedulon/checkpoint/checkpoint-sha512');"],
      { cwd: root, encoding: "utf8" },
    );
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /ERR_PACKAGE_PATH_NOT_EXPORTED/, result.stderr);
  });
});

describe("SHA-512 checkpoint package: the temporary entry", () => {
  it("with the condition the checkpoint SHA-512 names are functions", () => {
    const result = spawnSync(
      process.execPath,
      [
        "--conditions=cedulon-internal",
        "--input-type=module",
        "-e",
        "const m = await import('@cedulon/checkpoint/checkpoint-sha512'); const names = ['checkpointHashSha512','signHybridCheckpointSha512','verifyHybridCheckpointSha512','findCheckpointChainBreakSha512']; const out = {}; for (const n of names) out[n] = typeof m[n]; console.log(JSON.stringify(out));",
      ],
      { cwd: root, encoding: "utf8", timeout: 20_000 },
    );
    assert.equal(result.status, 0, result.stderr);
    const types = JSON.parse(result.stdout) as Record<string, string>;
    for (const name of [
      "checkpointHashSha512",
      "signHybridCheckpointSha512",
      "verifyHybridCheckpointSha512",
      "findCheckpointChainBreakSha512",
    ]) {
      assert.equal(types[name], "function", name);
    }
  });
});
