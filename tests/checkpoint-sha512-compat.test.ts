/**
 * Package access for the checkpoint SHA-512 operation and the local
 * canonical copy. Without the condition the subpaths are not exported.
 * The checkpoint functions of 0.25.0 keep their results.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  checkpointFromCbor,
  checkpointToCbor,
  signCheckpoint,
  verifyCheckpoint,
  type CheckpointClaims,
} from "@cedulon/checkpoint";
import {
  CTY_CHECKPOINT,
  asMap,
  cborMap,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  hexToBytes,
  mapGet,
  pemSigner,
  signCoseSign1,
} from "@cedulon/cose";
import { ed25519Pair } from "./pq-fixtures.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const H64 = createHash("sha256").update("cedulon/checkpoint-sha512-compat").digest("hex");
const NOW = 1_700_000_000_000;

const PACKAGE_ROOTS = [
  "@cedulon/cose",
  "@cedulon/checkpoint",
  "@cedulon/core",
  "@cedulon/receipts",
  "@cedulon/manifest",
  "@cedulon/audit",
  "@cedulon/effect-extract",
  "@cedulon/disclosure-hpke",
  "@cedulon/x402-adapter",
  "@cedulon/base-extract",
  "@cedulon/mcp-guard",
  "@cedulon/mcp-server",
] as const;

const GENERIC_VERSION_2 = [
  "signPqCoseSign1Version2",
  "verifyHybridEnvelopeVersion2",
  "verifyHybridEnvelopeWithClassicVersion2",
  "verifyPqHalfVersion2",
  "signPqHalfWithVersion",
  "verifyHolderPqHalfVersion2",
  "pairProblemVersion2",
] as const;

function exportTypes(specifier: string, internal: boolean): Record<string, string> {
  const args = internal
    ? ["--conditions=cedulon-internal", "--input-type=module", "-e"]
    : ["--input-type=module", "-e"];
  const result = spawnSync(
    process.execPath,
    [
      ...args,
      `const m = await import(${JSON.stringify(specifier)}); const out = {}; for (const k of Object.keys(m)) out[k] = typeof m[k]; console.log(JSON.stringify(out));`,
    ],
    { cwd: root, encoding: "utf8", timeout: 20_000 },
  );
  assert.equal(result.status, 0, `${specifier}\n${result.stderr}`);
  return JSON.parse(result.stdout) as Record<string, string>;
}

function assertNoGenericVersion2(specifier: string, types: Record<string, string>): void {
  for (const name of GENERIC_VERSION_2) {
    assert.equal(Object.hasOwn(types, name), false, `${specifier} exports ${name}`);
  }
}

function claims(): CheckpointClaims {
  return {
    epoch: 1,
    startMs: NOW,
    endMs: NOW + 86_400_000,
    receiptCount: 1,
    chainHeadHash: H64,
    totals: { USD: "1" },
    prevCheckpointHash: null,
  };
}

describe("SHA-512 checkpoint: package access", () => {
  it("without the condition the new subpaths are not exported and the cose and checkpoint roots still load", () => {
    const roots = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", "await import('@cedulon/cose'); await import('@cedulon/checkpoint');"],
      { cwd: root, encoding: "utf8" },
    );
    assert.equal(roots.status, 0, roots.stderr);
    for (const subpath of ["@cedulon/cose/checkpoint-sha512", "@cedulon/cose/canonical-local"]) {
      const result = spawnSync(
        process.execPath,
        ["--input-type=module", "-e", `await import('${subpath}');`],
        { cwd: root, encoding: "utf8" },
      );
      assert.notEqual(result.status, 0, subpath);
      assert.match(result.stderr, /ERR_PACKAGE_PATH_NOT_EXPORTED/, `${subpath}: ${result.stderr}`);
    }
  });

  it("without the condition no package root exports a version 2 helper", () => {
    for (const specifier of PACKAGE_ROOTS) {
      assertNoGenericVersion2(specifier, exportTypes(specifier, false));
    }
  });

  it("with the condition no package entry exports a generic version 2 signer or verifier", () => {
    const specifiers = [
      ...PACKAGE_ROOTS,
      "@cedulon/cose/decision-record-sha512",
      "@cedulon/cose/checkpoint-sha512",
      "@cedulon/cose/canonical-local",
      "@cedulon/core/decision-record-sha512",
    ];
    const seen = new Map<string, Record<string, string>>();
    for (const specifier of specifiers) {
      const types = exportTypes(specifier, true);
      seen.set(specifier, types);
      assertNoGenericVersion2(specifier, types);
    }
    const checkpoint = seen.get("@cedulon/cose/checkpoint-sha512");
    assert.ok(checkpoint);
    for (const name of [
      "CHECKPOINT_CLAIM_SHA512",
      "checkpointToCborSha512",
      "checkpointFromCborSha512",
      "assertCheckpointClaimsSha512",
      "signHybridCheckpointSha512",
      "verifyHybridCheckpointSha512",
    ]) {
      assert.equal(checkpoint[name], name === "CHECKPOINT_CLAIM_SHA512" ? "object" : "function", name);
    }
    const canonical = seen.get("@cedulon/cose/canonical-local");
    assert.equal(canonical?.canonical, "function");
  });
});

describe("SHA-512 checkpoint: existing checkpoint functions", () => {
  it("checkpointToCbor and checkpointFromCbor still round-trip a 64-hex checkpoint", () => {
    const input = claims();
    assert.deepEqual(checkpointFromCbor(checkpointToCbor(input)), input);
  });

  it("signCheckpoint and verifyCheckpoint still accept a 64-hex checkpoint", () => {
    const ed = ed25519Pair();
    const signed = signCheckpoint(claims(), ed.privateKeyPem, ed.publicKeyPem);
    assert.equal(verifyCheckpoint(signed, ed.publicKeyPem), true);
  });

  it("C1: the classic encoder gives the same bytes with and without a mark and with a second identity argument", () => {
    const unmarked = claims();
    const marked = {
      ...unmarked,
      transition: {
        v: 1,
        kind: "verax.hybrid-sha512",
        lastClassicSha512: null,
        classicCount: 0,
      },
    };
    const plain = checkpointToCbor(unmarked);
    const withMark = checkpointToCbor(marked as CheckpointClaims);
    const withIdentity = (checkpointToCbor as (claims: CheckpointClaims, identity?: unknown) => Uint8Array)(
      unmarked,
      { identity: "sha512" },
    );
    assert.equal(Buffer.from(plain).toString("hex"), Buffer.from(withMark).toString("hex"));
    assert.equal(Buffer.from(plain).toString("hex"), Buffer.from(withIdentity).toString("hex"));
  });

  it("K1: classic verifyCheckpoint is true when both hashes are null, the payload carries -70113, and the presented claims are unmarked", () => {
    const ed = ed25519Pair();
    const unmarked: CheckpointClaims = {
      ...claims(),
      chainHeadHash: null,
      prevCheckpointHash: null,
    };
    const base = asMap(decodeCbor(checkpointToCbor(unmarked)));
    const payload = encodeCbor(
      cborMap([
        ...base.$map,
        [
          -70113,
          cborMap([
            ["classicCount", 0],
            ["kind", "verax.hybrid-sha512"],
            ["lastClassicSha512", null],
            ["v", 1],
          ]),
        ],
      ]),
    );
    assert.notEqual(mapGet(asMap(decodeCbor(payload)), -70113), undefined);
    const signer = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const cose = signCoseSign1(payload, signer, CTY_CHECKPOINT);
    const signed = {
      claims: unmarked,
      publicKeyPem: ed.publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(cose).toString("hex"),
    };
    assert.equal(Object.hasOwn(signed.claims, "transition"), false);
    assert.equal(verifyCheckpoint(signed, ed.publicKeyPem), true);
    const decodedPayload = decodeCoseSign1(hexToBytes(signed.coseHex)).payload;
    assert.notEqual(mapGet(asMap(decodeCbor(decodedPayload)), -70113), undefined);
  });
});
