import { TEST_HASH } from "./hash-fixtures.ts";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { AUDIT_MAX_CHECKPOINTS, audit, auditWindows, formatWindows, timeAnchorVerificationCount, type AuditReport } from "@cedulon/audit";
import {
  DEFAULT_BLOCK_TIME_TOLERANCE_MS,
  DEFAULT_TIME_ANCHOR_LAG_MS,
  OTS_MAX_DEPTH,
  OTS_MAX_OPS,
  OTS_MAX_PROOF_BYTES,
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  signHybridCheckpoint,
  verifyCheckpointTimeAnchor,
} from "@cedulon/checkpoint";
import { pemPqSigner, pemSigner, type HybridPolicyConfig } from "@cedulon/cose";
import { generateReceiptKeys, receiptHash, signReceipt, type SignedReceipt } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";
import { bothBaseline, singleBaseline, windowsBaseline, anchorForCose } from "./helpers/time-anchor-baseline.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const fixtureDir = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "ots");
const MAGIC = Buffer.from(
  "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294",
  "hex",
);
const BITCOIN = "0588960d73d71901";
const PENDING = "83dfe30d2ef90c8e";
const EASY_BITS = 0x1f00ffff;
const END_MS = 1_700_000_000_000;
const HEIGHT = 50;

function varuint(n: number): Buffer {
  if (n === 0) return Buffer.from([0]);
  const out: number[] = [];
  let x = n;
  while (x > 0) {
    let b = x & 0x7f;
    x = Math.floor(x / 128);
    if (x > 0) b |= 0x80;
    out.push(b);
  }
  return Buffer.from(out);
}

function bitcoinAtt(height: number): Buffer {
  const payload = varuint(height);
  return Buffer.concat([Buffer.from([0x00]), Buffer.from(BITCOIN, "hex"), varuint(payload.length), payload]);
}

function detached(digest: Buffer, timestamp: Buffer): Buffer {
  return Buffer.concat([MAGIC, Buffer.from([0x01, 0x08]), digest, timestamp]);
}

function commitProof(digest: Buffer, suffix: Buffer, height: number): { proof: Buffer; merkle: Buffer } {
  const merkle = createHash("sha256").update(Buffer.concat([digest, suffix])).digest();
  const body = Buffer.concat([Buffer.from([0xf0]), varuint(suffix.length), suffix, Buffer.from([0x08]), bitcoinAtt(height)]);
  return { proof: detached(digest, body), merkle };
}

function meetsTarget(header: Buffer): boolean {
  const bits = header.readUInt32LE(72);
  const size = bits >>> 24;
  const word = bits & 0x007fffff;
  const negative = word !== 0 && (bits & 0x00800000) !== 0;
  const overflow = word !== 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
  const target = size <= 3 ? BigInt(word >>> (8 * (3 - size))) : BigInt(word) << (8n * BigInt(size - 3));
  if (negative || overflow || target === 0n) return false;
  const hash = createHash("sha256").update(createHash("sha256").update(header).digest()).digest();
  return BigInt(`0x${Buffer.from(hash).reverse().toString("hex")}`) <= target;
}

function headerFor(merkle: Buffer, timeSec: number, bits = EASY_BITS): Buffer {
  const header = Buffer.alloc(80);
  header.writeInt32LE(1, 0);
  merkle.copy(header, 36);
  header.writeUInt32LE(timeSec >>> 0, 68);
  header.writeUInt32LE(bits >>> 0, 72);
  for (let nonce = 0; nonce < 0x200000; nonce += 1) {
    header.writeUInt32LE(nonce >>> 0, 76);
    if (meetsTarget(header)) return Buffer.from(header);
  }
  throw new Error(`no nonce met target for time ${timeSec}`);
}

function blockHashOf(header: Buffer): string {
  const hash = createHash("sha256").update(createHash("sha256").update(header).digest()).digest();
  return Buffer.from(hash).reverse().toString("hex");
}

const document = Buffer.from("cedulon-checkpoint-bytes");
const digest = createHash("sha256").update(document).digest();
const suffix = Buffer.from([0x11, 0x22, 0x33, 0x44]);
const committed = commitProof(digest, suffix, HEIGHT);
const cleanTime = END_MS / 1000;
const cleanHeader = headerFor(committed.merkle, cleanTime);
const earlyHeader = headerFor(committed.merkle, cleanTime - 3 * 3600);
const lateHeader = headerFor(committed.merkle, cleanTime + 25 * 3600);

function pins(header: Buffer): Record<number, string> {
  return { [HEIGHT]: header.toString("hex") };
}

function verify(over: {
  bytes?: Uint8Array;
  proof?: Uint8Array;
  headers?: Record<number, string>;
  endMs?: number;
  maxLagMs?: number;
  allowTestNetworkDifficulty?: boolean;
}) {
  return verifyCheckpointTimeAnchor({
    checkpointCoseBytes: over.bytes ?? document,
    otsProofBytes: over.proof ?? committed.proof,
    pinnedBitcoinHeaders: over.headers ?? pins(cleanHeader),
    endMs: over.endMs ?? END_MS,
    allowTestNetworkDifficulty: over.allowTestNetworkDifficulty ?? true,
    ...(over.maxLagMs !== undefined ? { maxLagMs: over.maxLagMs } : {}),
  });
}

function branch(suffixBytes: Buffer, height: number): Buffer {
  return Buffer.concat([
    Buffer.from([0xf0]),
    varuint(suffixBytes.length),
    suffixBytes,
    Buffer.from([0x08]),
    bitcoinAtt(height),
  ]);
}

function anchor(over: {
  bytes?: Uint8Array;
  proof?: Uint8Array;
  headers?: Record<number, string>;
  endMs?: number;
  blockTimeToleranceMs?: number;
  allowTestNetworkDifficulty?: boolean;
}) {
  return verifyCheckpointTimeAnchor({
    checkpointCoseBytes: over.bytes ?? document,
    otsProofBytes: over.proof ?? committed.proof,
    pinnedBitcoinHeaders: over.headers ?? pins(cleanHeader),
    endMs: over.endMs ?? END_MS,
    ...(over.blockTimeToleranceMs !== undefined ? { blockTimeToleranceMs: over.blockTimeToleranceMs } : {}),
    ...(over.allowTestNetworkDifficulty !== undefined
      ? { allowTestNetworkDifficulty: over.allowTestNetworkDifficulty }
      : {}),
  });
}

describe("checkpoint time anchor", () => {
  it("verifies the public hello-world proof against its real block header, offline", () => {
    const file = readFileSync(join(fixtureDir, "hello-world.txt"));
    const proof = readFileSync(join(fixtureDir, "hello-world.txt.ots"));
    const headerHex = readFileSync(join(fixtureDir, "block-358391.header.hex"), "utf8").trim();
    assert.equal(headerHex.length, 160);
    const header = Buffer.from(headerHex, "hex");
    assert.equal(header.length, 80);
    const blockTime = header.readUInt32LE(68);
    assert.equal(blockTime, 1_432_827_678);
    const result = verifyCheckpointTimeAnchor({
      checkpointCoseBytes: file,
      otsProofBytes: proof,
      pinnedBitcoinHeaders: { 358391: headerHex },
      endMs: blockTime * 1000 - 60_000,
    });
    assert.equal(result.status, "anchored");
    if (result.status !== "anchored") return;
    assert.equal(result.height, 358391);
    assert.equal(result.blockHeaderTime, blockTime);
    assert.equal(result.blockHash, "000000000000000003e892881a8cdcdc117c06d444057c98b6f04a9ee75a2319");
    assert.equal(result.blockHash, blockHashOf(header));
    assert.deepEqual(result.findings, []);
    assert.deepEqual(result.warnings, []);
    assert.equal(
      header.subarray(36, 68).equals(Buffer.from("007ee445d23ad061af4a36b809501fab1ac4f2d7e7a739817dd0cbb7ec661b8a", "hex")),
      true,
    );
  });

  it("accepts a synthetic proof whose commitment is the pinned header's merkle root", () => {
    const result = verify({});
    assert.equal(result.status, "anchored");
    if (result.status !== "anchored") return;
    assert.equal(result.height, HEIGHT);
    assert.equal(result.blockHeaderTime, cleanTime);
    assert.equal(result.blockHash, blockHashOf(cleanHeader));
    assert.deepEqual(result.findings, []);
    assert.deepEqual(
      result.warnings.map((w) => w.code),
      ["time-anchor-test-network"],
    );
    assert.equal(DEFAULT_TIME_ANCHOR_LAG_MS, 24 * 60 * 60 * 1000);
    assert.equal(DEFAULT_BLOCK_TIME_TOLERANCE_MS, 7_200_000);
  });

  it("names a changed op byte, a wrong digest, an unpinned header, and a header whose proof of work fails", () => {
    const opcode = Buffer.from(committed.proof);
    assert.equal(opcode[65], 0xf0);
    opcode[65] = 0xf2;
    const changedOp = verify({ proof: opcode });
    assert.equal(changedOp.status, "failure");
    assert.equal(changedOp.code, "time-anchor-unknown-op");
    assert.equal(changedOp.severity, "fail");

    const payload = Buffer.from(committed.proof);
    payload[67] ^= 0x01;
    const changedPayload = verify({ proof: payload });
    assert.equal(changedPayload.status, "failure");
    assert.equal(changedPayload.code, "time-anchor-merkle-mismatch");

    const wrong = verify({ bytes: Buffer.from("other-bytes") });
    assert.equal(wrong.status, "failure");
    assert.equal(wrong.code, "time-anchor-digest-mismatch");
    assert.equal(wrong.severity, "fail");

    const unpinned = verify({ headers: {} });
    assert.equal(unpinned.status, "failure");
    assert.equal(unpinned.code, "time-anchor-header-unpinned");
    assert.equal(unpinned.severity, "warn");
    assert.equal(unpinned.height, HEIGHT);

    const weak = Buffer.from(cleanHeader);
    weak.writeUInt32LE(0x1d00ffff, 72);
    const pow = verify({ headers: pins(weak) });
    assert.equal(pow.status, "failure");
    assert.equal(pow.code, "time-anchor-block-hash-mismatch");
    assert.equal(pow.severity, "fail");
  });

  it("treats a block earlier than the block-time tolerance as a finding and a late block as a warning", () => {
    const early = verify({ headers: pins(earlyHeader) });
    assert.equal(early.status, "failure");
    assert.equal(early.code, "time-anchor-before-window-end");
    assert.equal(early.severity, "fail");
    assert.equal(early.height, HEIGHT);
    assert.equal(early.blockHeaderTime, cleanTime - 3 * 3600);

    const late = verify({ headers: pins(lateHeader) });
    assert.equal(late.status, "anchored");
    if (late.status !== "anchored") return;
    assert.deepEqual(
      late.warnings.map((w) => w.code),
      ["time-anchor-late", "time-anchor-test-network"],
    );
    assert.equal(late.warnings[0]?.severity, "warn");
    assert.deepEqual(late.findings, []);

    const inside = headerFor(committed.merkle, cleanTime + 23 * 3600);
    const still = verify({ headers: pins(inside) });
    assert.equal(still.status, "anchored");
    if (still.status === "anchored") {
      assert.deepEqual(
        still.warnings.map((w) => w.code),
        ["time-anchor-test-network"],
      );
    }

    const oneSecond = headerFor(committed.merkle, cleanTime + 1);
    const tight = verify({ headers: pins(oneSecond), maxLagMs: 0 });
    assert.equal(tight.status, "anchored");
    if (tight.status === "anchored") {
      assert.deepEqual(
        tight.warnings.map((w) => w.code),
        ["time-anchor-late", "time-anchor-test-network"],
      );
    }
  });

  it("names pending, truncated, wrong magic, unknown attestation, and each decoder bound", () => {
    const uri = Buffer.from("https://a.pool.opentimestamps.org", "utf8");
    const inner = Buffer.concat([varuint(uri.length), uri]);
    const pendingProof = detached(
      digest,
      Buffer.concat([Buffer.from([0x00]), Buffer.from(PENDING, "hex"), varuint(inner.length), inner]),
    );
    const pending = verify({ proof: pendingProof });
    assert.equal(pending.status, "pending");
    assert.equal(pending.code, "time-anchor-pending");
    assert.equal(pending.severity, "warn");

    const unknownProof = detached(
      digest,
      Buffer.concat([
        Buffer.from([0x00]),
        Buffer.from("0011223344556677", "hex"),
        varuint(2),
        Buffer.from([0x01, 0x02]),
      ]),
    );
    const unknown = verify({ proof: unknownProof });
    assert.equal(unknown.status, "failure");
    assert.equal(unknown.code, "time-anchor-unknown-attestation");

    const real = readFileSync(join(fixtureDir, "hello-world.txt.ots"));
    const truncated = verify({ proof: real.subarray(0, 40), bytes: readFileSync(join(fixtureDir, "hello-world.txt")) });
    assert.equal(truncated.status, "failure");
    assert.equal(truncated.code, "time-anchor-truncated");

    const magic = Buffer.from(committed.proof);
    magic[0] = 0x01;
    const badMagic = verify({ proof: magic });
    assert.equal(badMagic.status, "failure");
    assert.equal(badMagic.code, "time-anchor-bad-magic");

    const badVersion = Buffer.concat([MAGIC, Buffer.from([0x02, 0x08]), digest, bitcoinAtt(1)]);
    assert.equal(verify({ proof: badVersion }).code, "time-anchor-bad-version");
    const notSha = Buffer.concat([MAGIC, Buffer.from([0x01, 0x03]), Buffer.alloc(20), bitcoinAtt(1)]);
    assert.equal(verify({ proof: notSha }).code, "time-anchor-file-hash-op");

    const missing = verifyCheckpointTimeAnchor({
      checkpointCoseBytes: document,
      endMs: END_MS,
    });
    assert.equal(missing.status, "failure");
    assert.equal(missing.code, "time-anchor-missing");
    assert.equal(missing.severity, "warn");

    const tooBig = verify({ proof: Buffer.alloc(OTS_MAX_PROOF_BYTES + 1) });
    assert.equal(tooBig.code, "time-anchor-proof-too-large");

    let deep = bitcoinAtt(1);
    for (let i = 0; i < OTS_MAX_DEPTH; i += 1) deep = Buffer.concat([Buffer.from([0x08]), deep]);
    const tooDeep = verify({ proof: detached(digest, deep) });
    assert.equal(tooDeep.code, "time-anchor-too-deep");

    const leaf = Buffer.concat([Buffer.from([0x08]), bitcoinAtt(1)]);
    const parts: Buffer[] = [];
    for (let i = 0; i < OTS_MAX_OPS; i += 1) parts.push(Buffer.from([0xff]), leaf);
    parts.push(leaf);
    const tooMany = verify({ proof: detached(digest, Buffer.concat(parts)) });
    assert.equal(tooMany.code, "time-anchor-too-many-ops");
  });

  it("warns when the block time is 1 ms inside blockTimeToleranceMs and names both times", () => {
    const tolerance = 10_000;
    const blockTimeMs = cleanTime * 1000;
    const endMs = blockTimeMs + tolerance - 1;
    const inside = anchor({
      endMs,
      blockTimeToleranceMs: tolerance,
      allowTestNetworkDifficulty: true,
    });
    assert.equal(inside.status, "anchored");
    const skew = inside.warnings.find((w) => w.code === "time-anchor-block-time-skew");
    assert.equal(skew?.severity, "warn");
    assert.equal(skew?.detail.includes(`time ${cleanTime} is earlier than checkpoint end ${endMs}`), true);
    assert.equal(inside.findings.length, 0);
  });

  it("reports time-anchor-before-window-end when the block time is 1 ms beyond blockTimeToleranceMs", () => {
    const tolerance = 10_000;
    const blockTimeMs = cleanTime * 1000;
    const endMs = blockTimeMs + tolerance + 1;
    const beyond = anchor({
      endMs,
      blockTimeToleranceMs: tolerance,
      allowTestNetworkDifficulty: true,
    });
    assert.equal(beyond.status, "failure");
    assert.equal(beyond.code, "time-anchor-before-window-end");
    assert.equal(beyond.severity, "fail");
    assert.equal(beyond.detail?.includes(`time ${cleanTime} is earlier than checkpoint end ${endMs}`), true);
    assert.equal(beyond.detail?.includes(`by more than the ${tolerance} ms block-time tolerance`), true);
  });

  it("applies the default block-time tolerance of 7200000 ms when the caller omits it", () => {
    assert.equal(DEFAULT_BLOCK_TIME_TOLERANCE_MS, 7_200_000);
    const blockTimeMs = cleanTime * 1000;
    const insideEnd = blockTimeMs + 7_200_000 - 1;
    const inside = anchor({ endMs: insideEnd, allowTestNetworkDifficulty: true });
    assert.equal(inside.status, "anchored");
    const skew = inside.warnings.find((w) => w.code === "time-anchor-block-time-skew");
    assert.equal(skew?.severity, "warn");
    assert.equal(skew?.detail.includes(`time ${cleanTime} is earlier than checkpoint end ${insideEnd}`), true);
    assert.equal(skew?.detail.includes("inside the 7200000 ms block-time tolerance"), true);

    const beyondEnd = blockTimeMs + 7_200_000 + 1;
    const beyond = anchor({ endMs: beyondEnd, allowTestNetworkDifficulty: true });
    assert.equal(beyond.status, "failure");
    assert.equal(beyond.code, "time-anchor-before-window-end");
    assert.equal(beyond.detail?.includes(`by more than the 7200000 ms block-time tolerance`), true);
  });

  it("refuses a blockTimeToleranceMs that is not a non-negative safe integer", () => {
    const negative = anchor({ blockTimeToleranceMs: -1, allowTestNetworkDifficulty: true });
    assert.equal(negative.status, "failure");
    assert.equal(negative.code, "time-anchor-bad-window");
    const fraction = anchor({ blockTimeToleranceMs: 1.5, allowTestNetworkDifficulty: true });
    assert.equal(fraction.code, "time-anchor-bad-window");
  });

  it("does not hide a too-early Bitcoin attestation behind a clean one in the same proof", () => {
    const earlyHeight = HEIGHT + 1;
    const earlySuffix = Buffer.from([0x55, 0x66, 0x77, 0x88]);
    const earlyTime = cleanTime - 3 * 3600;
    const earlyMerkle = createHash("sha256").update(Buffer.concat([digest, earlySuffix])).digest();
    const earlyAt = headerFor(earlyMerkle, earlyTime);
    const alone = anchor({ allowTestNetworkDifficulty: true });
    assert.equal(alone.status, "anchored");
    assert.equal(alone.height, HEIGHT);
    const proof = detached(digest, Buffer.concat([Buffer.from([0xff]), branch(suffix, HEIGHT), branch(earlySuffix, earlyHeight)]));
    const hidden = anchor({
      proof,
      headers: {
        [HEIGHT]: cleanHeader.toString("hex"),
        [earlyHeight]: earlyAt.toString("hex"),
      },
      allowTestNetworkDifficulty: true,
    });
    assert.equal(hidden.status, "failure");
    assert.equal(hidden.code, "time-anchor-before-window-end");
    assert.equal(hidden.severity, "fail");
    assert.equal(hidden.height, earlyHeight);
    assert.equal(hidden.blockHeaderTime, earlyTime);
  });

  it("accepts block 358391 and refuses a synthetic header easier than the Bitcoin mainnet minimum", () => {
    const file = readFileSync(join(fixtureDir, "hello-world.txt"));
    const proof = readFileSync(join(fixtureDir, "hello-world.txt.ots"));
    const headerHex = readFileSync(join(fixtureDir, "block-358391.header.hex"), "utf8").trim();
    const real = verifyCheckpointTimeAnchor({
      checkpointCoseBytes: file,
      otsProofBytes: proof,
      pinnedBitcoinHeaders: { 358391: headerHex },
      endMs: 1_432_827_678 * 1000 - 60_000,
    });
    assert.equal(real.status, "anchored");
    assert.equal(real.height, 358391);
    assert.deepEqual(real.findings, []);
    assert.equal(real.warnings.some((w) => w.code === "time-anchor-test-network"), false);
    assert.equal(real.warnings.some((w) => w.code === "time-anchor-header-difficulty"), false);

    const easy = anchor({});
    assert.equal(easy.status, "failure");
    assert.equal(easy.code, "time-anchor-header-difficulty");
    assert.equal(easy.severity, "fail");
  });

  it("adds time-anchor-test-network when allowTestNetworkDifficulty permits an easy header", () => {
    const allowed = anchor({ allowTestNetworkDifficulty: true });
    assert.equal(allowed.status, "anchored");
    const warn = allowed.warnings.find((w) => w.code === "time-anchor-test-network");
    assert.equal(warn?.severity, "warn");
    assert.equal(allowed.findings.length, 0);
    assert.equal(allowed.warnings.some((w) => w.code === "time-anchor-header-difficulty"), false);
  });
});

function chain(): { keys: { privateKeyPem: string; publicKeyPem: string }; receipts: SignedReceipt[] } {
  const keys = generateReceiptKeys();
  const claims = {
    payer: "p",
    payee: "q",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "x402-n0",
    timestampMs: END_MS,
    nonce: "n0".padEnd(16, "-"),
    prevReceiptHash: null as string | null,
    outcome: "settled" as const,
  };
  const receipt = signReceipt(claims, keys.privateKeyPem, keys.publicKeyPem);
  return { keys, receipts: [receipt] };
}

function spendWindow(): {
  input: Parameters<typeof audit>[0];
  checkpoint: ReturnType<typeof signCheckpoint>;
} {
  const { keys, receipts } = chain();
  const checkpoint = signCheckpoint(
    buildCheckpointClaims(1, receipts, END_MS, END_MS + 10, null),
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
  const rail = generateExtractKeys();
  const settlements = [{ ref: "x402-n0", amount: "1", currency: "USD", timestampMs: END_MS }];
  const extract = signRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: END_MS,
      windowEndMs: END_MS + 10,
      settlements,
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  return {
    checkpoint,
    input: {
      receipts,
      checkpoints: [checkpoint],
      settlements,
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: END_MS,
        windowEndMs: END_MS + 10,
      },
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
    },
  };
}

function anchorOf(checkpoint: ReturnType<typeof signCheckpoint>) {
  const cose = Buffer.from(checkpoint.coseHex, "hex");
  const made = commitProof(createHash("sha256").update(cose).digest(), suffix, HEIGHT);
  const header = headerFor(made.merkle, Math.ceil(checkpoint.claims.endMs / 1000));
  return {
    otsProofHex: made.proof.toString("hex"),
    pinnedBitcoinHeaders: { [HEIGHT]: header.toString("hex") },
    allowTestNetworkDifficulty: true,
  };
}

function twoEpochs() {
  const keys = generateReceiptKeys();
  const rail = generateExtractKeys();
  const start = END_MS;
  const mid = END_MS + 10;
  const end = END_MS + 20;
  const first = signReceipt(
    {
      payer: "p",
      payee: "q",
      amount: "1",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: "x402-n0",
      timestampMs: start,
      nonce: "n0".padEnd(16, "-"),
      prevReceiptHash: null,
      outcome: "settled" as const,
    },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
  const second = signReceipt(
    {
      ...first.claims,
      x402PaymentRef: "x402-n1",
      timestampMs: mid,
      nonce: "n1".padEnd(16, "-"),
      prevReceiptHash: receiptHash(first),
    },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
  const cp0 = signCheckpoint(
    buildCheckpointClaims(1, [first], start, mid, null),
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
  const cp1 = signCheckpoint(
    buildCheckpointClaims(2, [second], mid, end, checkpointHash(cp0)),
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
  const settlements = [
    { ref: "x402-n0", amount: "1", currency: "USD", timestampMs: start },
    { ref: "x402-n1", amount: "1", currency: "USD", timestampMs: mid },
  ];
  const extract = signRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: start,
      windowEndMs: end,
      settlements,
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  return {
    cp0,
    cp1,
    input: {
      receipts: [first, second],
      checkpoints: [cp0, cp1],
      settlements,
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: start,
        windowEndMs: end,
      },
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
    },
  };
}

describe("audit time anchor input", () => {
  it("leaves an audit unchanged unless an anchor input or requireTimeAnchor is set", () => {
    const { keys, receipts } = chain();
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, receipts, END_MS, END_MS + 10, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const rail = generateExtractKeys();
    const settlements = [
      { ref: "x402-n0", amount: "1", currency: "USD", timestampMs: END_MS },
    ];
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: END_MS,
        windowEndMs: END_MS + 10,
        settlements,
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const input = {
      receipts,
      checkpoints: [checkpoint],
      settlements,
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: END_MS,
        windowEndMs: END_MS + 10,
      },
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
    };
    const base = audit(input);
    assert.equal(base.ok, true);
    assert.equal(base.guarantee, "unconditional");
    assert.equal(base.warnings.every((w) => w.code === "counterparty-unbound"), true);
    assert.equal(base.findings.some((f) => f.code.startsWith("time-anchor")), false);
    assert.equal(base.warnings.some((w) => w.code.startsWith("time-anchor")), false);

    const required = audit({ ...input, requireTimeAnchor: true });
    assert.equal(required.ok, true);
    assert.equal(required.guarantee, "conditional");
    assert.equal(required.warnings.filter((w) => w.code === "time-anchor-missing").length, 1);
    assert.deepEqual(required.findings, base.findings);

    const cose = Buffer.from(checkpoint.coseHex, "hex");
    const made = commitProof(createHash("sha256").update(cose).digest(), suffix, HEIGHT);
    const header = headerFor(made.merkle, Math.ceil(checkpoint.claims.endMs / 1000));
    const anchored = audit({
      ...input,
      requireTimeAnchor: true,
      timeAnchor: {
        otsProofHex: made.proof.toString("hex"),
        pinnedBitcoinHeaders: { [HEIGHT]: header.toString("hex") },
        allowTestNetworkDifficulty: true,
      },
    });
    assert.equal(anchored.ok, true);
    assert.equal(anchored.guarantee, "conditional");
    assert.equal(anchored.warnings.some((w) => w.code === "time-anchor-test-network"), true);
    assert.equal(anchored.findings.some((f) => f.code.startsWith("time-anchor")), false);
    assert.deepEqual(anchored.findings, base.findings);

    const earlyHeaderAudit = headerFor(made.merkle, Math.floor(checkpoint.claims.endMs / 1000) - 3 * 3600);
    const tooSoon = audit({
      ...input,
      timeAnchor: {
        otsProofHex: made.proof.toString("hex"),
        pinnedBitcoinHeaders: { [HEIGHT]: earlyHeaderAudit.toString("hex") },
        allowTestNetworkDifficulty: true,
      },
    });
    assert.equal(tooSoon.ok, false);
    assert.equal(tooSoon.findings.some((f) => f.code === "time-anchor-before-window-end"), true);

    const lateHeaderAudit = headerFor(made.merkle, Math.ceil(checkpoint.claims.endMs / 1000) + 25 * 3600);
    const late = audit({
      ...input,
      timeAnchor: {
        otsProofHex: made.proof.toString("hex"),
        pinnedBitcoinHeaders: { [HEIGHT]: lateHeaderAudit.toString("hex") },
        allowTestNetworkDifficulty: true,
      },
    });
    assert.equal(late.ok, true);
    assert.equal(late.guarantee, "conditional");
    assert.equal(late.warnings.some((w) => w.code === "time-anchor-late"), true);
  });

  it("does not let a caller-supplied later endMs turn a too-early anchor into a pass", () => {
    const { input, checkpoint } = spendWindow();
    const cose = Buffer.from(checkpoint.coseHex, "hex");
    const made = commitProof(createHash("sha256").update(cose).digest(), suffix, HEIGHT);
    const earlySec = Math.floor(checkpoint.claims.endMs / 1000) - 3 * 3600;
    const earlyHeader = headerFor(made.merkle, earlySec);
    // Header time equals this end, so the old rule accepts the anchor.
    // The signed checkpoint end is three hours later, past the tolerance.
    const callerEnd = earlySec * 1000;
    assert.ok(callerEnd < checkpoint.claims.endMs - DEFAULT_BLOCK_TIME_TOLERANCE_MS);
    const slipped = audit({
      ...input,
      timeAnchor: {
        otsProofHex: made.proof.toString("hex"),
        pinnedBitcoinHeaders: { [HEIGHT]: earlyHeader.toString("hex") },
        allowTestNetworkDifficulty: true,
        endMs: callerEnd,
      },
    });
    assert.equal(slipped.ok, false);
    assert.equal(slipped.findings.some((f) => f.code === "time-anchor-before-window-end"), true);
    const mismatch = slipped.findings.find((f) => f.code === "time-anchor-endms-mismatch");
    assert.ok(mismatch);
    assert.equal(mismatch.id, `epoch-${checkpoint.claims.epoch}`);
    assert.equal(mismatch.detail.includes(String(callerEnd)), true);
    assert.equal(mismatch.detail.includes(String(checkpoint.claims.endMs)), true);
  });

  it("reports time-anchor-digest-mismatch for an anchor whose bytes are not a presented checkpoint", () => {
    const { input, checkpoint } = spendWindow();
    const foreign = Buffer.from("not-a-presented-checkpoint");
    const made = commitProof(createHash("sha256").update(foreign).digest(), suffix, HEIGHT);
    const header = headerFor(made.merkle, Math.ceil(checkpoint.claims.endMs / 1000));
    const forged = audit({
      ...input,
      timeAnchor: {
        otsProofHex: made.proof.toString("hex"),
        pinnedBitcoinHeaders: { [HEIGHT]: header.toString("hex") },
        allowTestNetworkDifficulty: true,
        endMs: checkpoint.claims.endMs,
      },
    });
    assert.equal(forged.ok, false);
    assert.equal(forged.findings.some((f) => f.code === "time-anchor-digest-mismatch"), true);
    assert.equal(forged.findings.some((f) => f.code === "time-anchor-before-window-end"), false);
  });

  it("with requireTimeAnchor, one anchor leaves the other epoch as time-anchor-missing", () => {
    const { input, cp0, cp1 } = twoEpochs();
    const one = audit({
      ...input,
      requireTimeAnchor: true,
      timeAnchor: anchorOf(cp0),
    });
    assert.equal(one.findings.some((f) => f.code === "time-anchor-digest-mismatch"), false);
    assert.equal(one.warnings.some((w) => w.code === "time-anchor-test-network"), true);
    const missing = one.warnings.filter((w) => w.code === "time-anchor-missing");
    assert.equal(missing.length, 1);
    assert.equal(missing[0].id, `epoch-${cp1.claims.epoch}`);
    assert.equal(missing[0].detail.includes(`epoch ${cp1.claims.epoch}`), true);
    assert.equal(missing.some((w) => w.id === `epoch-${cp0.claims.epoch}`), false);
  });

  it("with requireTimeAnchor, two anchors for two checkpoints leave no time-anchor-missing", () => {
    const { input, cp0, cp1 } = twoEpochs();
    const both = audit({
      ...input,
      requireTimeAnchor: true,
      timeAnchor: [anchorOf(cp0), anchorOf(cp1)],
    });
    assert.equal(both.warnings.filter((w) => w.code === "time-anchor-missing").length, 0);
    assert.equal(both.findings.some((f) => f.code.startsWith("time-anchor")), false);
    assert.equal(both.warnings.filter((w) => w.code === "time-anchor-test-network").length, 2);
  });

  it("a proof with an unreadable header names no checkpoint and covers none", () => {
    const { input, cp0, cp1 } = twoEpochs();
    const good = anchorOf(cp0);
    const badMagic = { ...good, otsProofHex: "ff" + good.otsProofHex.slice(2) };
    const oversize = { ...good, otsProofHex: "00".repeat(OTS_MAX_PROOF_BYTES + 1) };
    for (const [bad, code] of [
      [badMagic, "time-anchor-bad-magic"],
      [oversize, "time-anchor-proof-too-large"],
    ] as const) {
      const report = audit({ ...input, requireTimeAnchor: true, timeAnchor: [bad] });
      const named = report.findings.filter((f) => f.code === code);
      assert.equal(named.length, 1, code);
      assert.equal(named[0]?.id, "time-anchor", code);
      const missing = report.warnings.filter((w) => w.code === "time-anchor-missing").map((w) => w.id);
      assert.deepEqual(missing.sort(), [`epoch-${cp0.claims.epoch}`, `epoch-${cp1.claims.epoch}`].sort(), code);
    }
  });
});

const HASH_ONLY_SENTENCE =
  "OTS uses only hash functions (SHA-256, and RIPEMD-160 where an older proof uses it inside the tree) and Bitcoin proof of work; it does not depend on any signature algorithm.";

describe("time anchor documentation", () => {
  it("names SHA-256 and RIPEMD-160, and still requires the file-hash operation to be SHA-256", () => {
    const root = join(dirname(fileURLToPath(import.meta.url)), "..");
    const readme = readFileSync(join(root, "packages", "checkpoint", "README.md"), "utf8");
    const note = readFileSync(join(root, "spec", "notes", "time-anchor.md"), "utf8");
    assert.equal(readme.includes(HASH_ONLY_SENTENCE), true);
    assert.equal(note.includes(HASH_ONLY_SENTENCE), true);
    assert.equal(readme.includes("OTS uses only SHA-256 and Bitcoin proof of work"), false);
    assert.equal(note.includes("OTS uses only SHA-256 and Bitcoin proof of work"), false);
    assert.equal(note.includes("The file-hash operation MUST be SHA-256 (`08`)."), true);
    assert.equal(readme.includes("time-anchor-file-hash-op"), true);
  });
});

describe("proof byte bound", () => {
  it("refuses a 16 MiB proof with time-anchor-proof-too-large before any full copy", () => {
    const huge = new Uint8Array(16 * 1024 * 1024);
    const original = Buffer.from;
    const copied: number[] = [];
    Buffer.from = function (this: unknown, value: unknown, ...rest: unknown[]) {
      if (value instanceof Uint8Array) copied.push(value.length);
      return original.apply(Buffer, [value, ...rest] as unknown as Parameters<typeof Buffer.from>);
    } as typeof Buffer.from;
    try {
      const result = verifyCheckpointTimeAnchor({ otsProofBytes: huge });
      assert.equal(result.code, "time-anchor-proof-too-large");
      assert.equal(result.severity, "fail");
      assert.equal(
        result.detail,
        `OpenTimestamps proof is ${huge.length} bytes, above ${OTS_MAX_PROOF_BYTES}`,
      );
      assert.equal(
        copied.some((n) => n > OTS_MAX_PROOF_BYTES),
        false,
        `Buffer.from copied ${copied.join(",")}`,
      );
    } finally {
      Buffer.from = original;
    }

    const root = join(dirname(fileURLToPath(import.meta.url)), "..");
    const src = readFileSync(join(root, "packages", "checkpoint", "src", "time-anchor.ts"), "utf8");
    const fn = src.slice(src.indexOf("export function verifyCheckpointTimeAnchor"));
    const bound = fn.indexOf("proof.length > OTS_MAX_PROOF_BYTES");
    const copy = fn.indexOf("Buffer.from(proof)");
    assert.ok(bound !== -1 && copy !== -1 && bound < copy, "the size bound must run before Buffer.from(proof)");
  });
});

function twoWindows() {
  const keys = generateReceiptKeys();
  const rail = generateExtractKeys();
  const start = END_MS;
  const mid = start + 3_600_000;
  const end = mid + 3_600_000;
  const t0 = start + 1_800_000;
  const t1 = mid + 1_800_000;
  const receiptAt = (ref: string, nonce: string, timestampMs: number) =>
    signReceipt(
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
        prevReceiptHash: null,
        outcome: "settled" as const,
      },
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
  const r0 = receiptAt("x402-w0", "w0", t0);
  const r1 = signReceipt(
    {
      ...r0.claims,
      x402PaymentRef: "x402-w1",
      timestampMs: t1,
      nonce: "w1".padEnd(16, "-"),
      prevReceiptHash: receiptHash(r0),
    },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
  const cp0 = signCheckpoint(
    buildCheckpointClaims(1, [r0], start, mid, null),
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
  const cp1 = signCheckpoint(
    buildCheckpointClaims(2, [r1], mid, end, checkpointHash(cp0)),
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
  const extractAt = (windowStartMs: number, windowEndMs: number, ref: string, timestampMs: number) =>
    signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs,
        windowEndMs,
        settlements: [{ ref, amount: "1", currency: "USD", timestampMs }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
  return {
    cp0,
    cp1,
    input: {
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: start,
        windowEndMs: end,
      },
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
      windows: [
        { receipts: [r0], checkpoints: [cp0], extract: extractAt(start, mid, "x402-w0", t0) },
        { receipts: [r1], checkpoints: [cp1], extract: extractAt(mid, end, "x402-w1", t1) },
      ],
    },
  };
}

describe("auditWindows time anchor", () => {
  it("without an anchor input, the run stays byte-for-byte the same", () => {
    const { input } = twoWindows();
    const plain = auditWindows(input);
    const absent = auditWindows({ ...input, timeAnchor: undefined, requireTimeAnchor: undefined });
    assert.equal(JSON.stringify(plain), JSON.stringify(absent));
    assert.equal(JSON.stringify(plain).includes("time-anchor"), false);
    assert.equal(plain.ok, true, JSON.stringify(plain.windows.map((w) => w.findings)));
    assert.equal(plain.guarantee, "unconditional");
  });

  it("a conditional run with no time reason ends with result conditional, not balanced", () => {
    const { input } = twoWindows();
    // The extracts are signed, but the verifier holds no rail pin: the guarantee is conditional.
    const { trust: _trust, ...unpinned } = input;
    const report = auditWindows(unpinned as typeof input);
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.equal(report.guarantee, "conditional");
    const lines = formatWindows(report).split("\n");
    assert.match(lines[0] ?? "", /^summary\taudit: conditional/);
    assert.equal(lines.includes("result\tbalanced findings=0"), false, lines.join("\n"));
    assert.match(lines[1] ?? "", /^result\tconditional findings=0/);
  });

  it("two consecutive windows with one anchor give exactly one time-anchor-missing warning", () => {
    const { input, cp0, cp1 } = twoWindows();
    const report = auditWindows({
      ...input,
      requireTimeAnchor: true,
      timeAnchor: anchorOf(cp0),
    });
    const missing = report.windows.flatMap((w) => w.warnings.filter((item) => item.code === "time-anchor-missing"));
    assert.equal(missing.length, 1);
    assert.equal(missing[0]?.id, `epoch-${cp1.claims.epoch}`);
    assert.equal(missing[0]?.detail.includes(`epoch ${cp1.claims.epoch}`), true);
    assert.equal(missing.some((item) => item.id === `epoch-${cp0.claims.epoch}`), false);
    const findings = [...report.findings, ...report.windows.flatMap((w) => w.findings)];
    assert.equal(findings.some((item) => item.code === "time-anchor-digest-mismatch"), false);
    const printed = formatWindows(report);
    assert.equal(printed.includes("balanced findings=0"), false);
    assert.equal(printed.includes("time-anchor-missing"), true);
    assert.equal(printed.split("\n")[0]?.startsWith("summary\taudit: balanced"), false);
    assert.match(printed.split("\n")[0] ?? "", /^summary\taudit: conditional/);
    assert.equal(report.guarantee, "conditional");
  });

  it("an early anchor in window 2 is a finding against the signed endMs", () => {
    const { input, cp1 } = twoWindows();
    const cose = Buffer.from(cp1.coseHex, "hex");
    const made = commitProof(createHash("sha256").update(cose).digest(), suffix, HEIGHT);
    const earlySec = Math.floor(cp1.claims.endMs / 1000) - 3 * 3600;
    const callerEnd = earlySec * 1000;
    assert.ok(callerEnd < cp1.claims.endMs - DEFAULT_BLOCK_TIME_TOLERANCE_MS);
    const report = auditWindows({
      ...input,
      timeAnchor: {
        otsProofHex: made.proof.toString("hex"),
        pinnedBitcoinHeaders: { [HEIGHT]: headerFor(made.merkle, earlySec).toString("hex") },
        allowTestNetworkDifficulty: true,
        endMs: callerEnd,
      },
    });
    assert.equal(report.ok, false);
    const early = report.windows[1]?.findings.filter((item) => item.code === "time-anchor-before-window-end") ?? [];
    assert.equal(early.length, 1);
    assert.equal(early[0]?.detail.includes(`checkpoint end ${cp1.claims.endMs}`), true);
    assert.equal(early[0]?.detail.includes(`checkpoint end ${callerEnd}`), false);
    const mismatch = report.windows[1]?.findings.find((item) => item.code === "time-anchor-endms-mismatch");
    assert.ok(mismatch);
    assert.equal(mismatch.id, `epoch-${cp1.claims.epoch}`);
    assert.equal(report.windows[0]?.findings.some((item) => item.code === "time-anchor-before-window-end"), false);
  });

  it("an anchor matching no checkpoint in the run is a finding", () => {
    const { input, cp0 } = twoWindows();
    const foreign = Buffer.from("not-a-presented-checkpoint");
    const made = commitProof(createHash("sha256").update(foreign).digest(), suffix, HEIGHT);
    const header = headerFor(made.merkle, Math.ceil(cp0.claims.endMs / 1000));
    const report = auditWindows({
      ...input,
      timeAnchor: {
        otsProofHex: made.proof.toString("hex"),
        pinnedBitcoinHeaders: { [HEIGHT]: header.toString("hex") },
        allowTestNetworkDifficulty: true,
        endMs: cp0.claims.endMs,
      },
    });
    assert.equal(report.ok, false);
    const mismatches = [...report.findings, ...report.windows.flatMap((w) => w.findings)].filter(
      (item) => item.code === "time-anchor-digest-mismatch",
    );
    assert.equal(mismatches.length, 1);
    assert.equal(report.findings.some((item) => item.code === "time-anchor-digest-mismatch"), true);
    assert.equal(
      report.windows.some((w) => w.findings.some((item) => item.code === "time-anchor-before-window-end")),
      false,
    );
  });
});

function timeAnchorNotes(report: AuditReport) {
  return {
    findings: report.findings.filter((finding) => finding.code.startsWith("time-anchor") || finding.id === "time-anchor"),
    warnings: report.warnings.filter((warning) => warning.code.startsWith("time-anchor")),
  };
}

describe("FAZ-A time anchor fixes", () => {
  it("FAZ-A a hybrid audit with otsProofHex matches the classic time-anchor result", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const claims = buildCheckpointClaims(1, [], END_MS, END_MS + 10, null);
    const hybrid = signHybridCheckpoint(claims, pemSigner(ed.privateKeyPem, ed.publicKeyPem), pemPqSigner(pq.privateKeyPem, pq.publicKeyPem));
    const timeAnchor = anchorForCose(hybrid.checkpoint.coseHex, hybrid.checkpoint.claims.endMs, "otsProofHex");
    const policy: HybridPolicyConfig = {
      mode: "hybrid",
      issuerId: "faz-a",
      receiptPairs: [{ ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    };
    const classic = audit({ receipts: [], checkpoints: [hybrid.checkpoint], timeAnchor });
    const hybridReport = audit({ receipts: [], checkpoints: [hybrid], timeAnchor }, policy);
    assert.equal(classic.warnings.some((warning) => warning.code === "time-anchor-test-network"), true);
    assert.deepEqual(timeAnchorNotes(hybridReport), timeAnchorNotes(classic));
    assert.equal(hybridReport.findings.some((finding) => finding.detail === "not-data"), false);
  });

  it("FAZ-A uppercase or odd-length otsProofHex gets the named hex refusals", () => {
    const upper = audit({ receipts: [], checkpoints: [], timeAnchor: { otsProofHex: "AA" } });
    const odd = audit({ receipts: [], checkpoints: [], timeAnchor: { otsProofHex: "abc" } });
    assert.ok(
      upper.findings.some((finding) => finding.id === "time-anchor" && finding.detail === "hex-not-lowercase"),
      JSON.stringify(upper.findings),
    );
    assert.ok(
      odd.findings.some((finding) => finding.id === "time-anchor" && finding.detail === "hex-odd"),
      JSON.stringify(odd.findings),
    );
  });

  it("FAZ-A one anchor over the checkpoint cap is audit-too-large", () => {
    const timeAnchor = new Array(AUDIT_MAX_CHECKPOINTS + 1).fill({});
    const message = `audit-too-large: timeAnchors ${AUDIT_MAX_CHECKPOINTS + 1} > ${AUDIT_MAX_CHECKPOINTS}; split the window`;
    assert.throws(
      () => audit({ receipts: [], checkpoints: [], timeAnchor }),
      (err: unknown) => err instanceof Error && (err as { code?: string }).code === "audit-too-large" && err.message === message,
    );
    assert.throws(
      () => auditWindows({ windows: [], timeAnchor }),
      (err: unknown) => err instanceof Error && (err as { code?: string }).code === "audit-too-large" && err.message === message,
    );
  });

  it("FAZ-A the full verifier runs at most once per anchor", () => {
    const input = bothBaseline("otsProofHex");
    const before = timeAnchorVerificationCount();
    const report = audit(input);
    const calls = timeAnchorVerificationCount() - before;
    assert.equal(report.warnings.filter((warning) => warning.code === "time-anchor-test-network").length, 2);
    assert.ok(calls >= 1 && calls <= input.timeAnchor.length, `verifier ran ${calls} times for ${input.timeAnchor.length} anchors`);
  });

  it("no export can replace the time-anchor verifier", async () => {
    const auditMod = (await import("@cedulon/audit")) as Record<string, unknown>;
    const setters = Object.keys(auditMod).filter((name) => /TimeAnchor/i.test(name) && /^set/.test(name));
    assert.deepEqual(setters, []);
  });

  it("FAZ-A valid time-anchor reports stay byte-for-byte the base", () => {
    const saved = JSON.parse(
      readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "time-anchor-base-report.json"), "utf8"),
    ) as { single: string; both: string; windows: string };
    assert.equal(JSON.stringify(audit(singleBaseline("otsProofHex"))), saved.single);
    assert.equal(JSON.stringify(audit(bothBaseline("otsProofHex"))), saved.both);
    assert.equal(JSON.stringify(auditWindows(windowsBaseline("otsProofHex"))), saved.windows);
  });

  it("FAZ-A the proof size bound is read before the audit copies the proof", () => {
    const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "packages", "audit", "src", "index.ts"), "utf8");
    const start = src.indexOf("function collectTimeAnchorNotes");
    const fn = src.slice(start, src.indexOf("function applyRetentionAudience"));
    const bound = fn.indexOf("OTS_MAX_PROOF_BYTES");
    const copy = fn.indexOf("hexToBytes(");
    assert.ok(bound !== -1 && copy !== -1 && bound < copy, "digest lookup must bound the proof before hexToBytes copies it");
  });

  it("treats an empty or non-text otsProofHex as a malformed presentation", () => {
    const { keys, receipts } = chain();
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, receipts, END_MS, END_MS + 10, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const input = {
      receipts,
      checkpoints: [checkpoint],
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
    };
    for (const proof of ["", 1, { hex: "aa" }] as const) {
      const optional = audit({ ...input, timeAnchor: { otsProofHex: proof as never } });
      const required = audit({ ...input, timeAnchor: { otsProofHex: proof as never }, requireTimeAnchor: true });
      for (const report of [optional, required]) {
        const hit = report.findings.find((finding) => finding.id === "time-anchor" && finding.detail === "ots-proof-not-text");
        assert.ok(hit, JSON.stringify(report.findings));
        assert.equal(hit.code, "presented-object-malformed");
      }
      assert.equal(
        required.warnings.some((finding) => finding.code === "time-anchor-missing"),
        true,
      );
    }
    const absent = audit({ ...input, timeAnchor: {} });
    assert.equal(absent.findings.some((finding) => finding.detail === "ots-proof-not-text"), false);
    const spent = spendWindow();
    const windows = auditWindows({
      windows: [
        {
          receipts: spent.input.receipts ?? [],
          checkpoints: [spent.checkpoint],
          extract: spent.input.extract!,
        },
      ],
      trust: spent.input.trust,
      issuerTrust: spent.input.issuerTrust,
      timeAnchor: { otsProofHex: "" },
    });
    assert.equal(
      windows.findings.some((finding) => finding.id === "time-anchor" && finding.detail === "ots-proof-not-text"),
      true,
    );
  });

  it("does not cover a checkpoint whose time proof failed", () => {
    const { input, checkpoint } = spendWindow();
    const good = anchorOf(checkpoint);
    const broken = Buffer.from(good.otsProofHex, "hex");
    broken[broken.length - 1] ^= 0xff;
    const report = audit({
      ...input,
      timeAnchor: { ...good, otsProofHex: broken.toString("hex") },
      requireTimeAnchor: true,
    });
    assert.equal(report.findings.some((finding) => finding.code.startsWith("time-anchor-") && finding.code !== "time-anchor-missing"), true);
    assert.equal(report.warnings.some((finding) => finding.code === "time-anchor-missing"), true);
    assert.notEqual(report.guarantee, "unconditional");
  });

  it("compares the signed checkpoint end and epoch, not the first unsigned copy", () => {
    const { input, checkpoint } = spendWindow();
    const honest = anchorOf(checkpoint);
    const tampered = {
      ...checkpoint,
      claims: { ...checkpoint.claims, endMs: 99, epoch: 99 },
    };
    const matchedToSigned = audit({
      ...input,
      checkpoints: [tampered, checkpoint],
      timeAnchor: honest,
    });
    assert.equal(matchedToSigned.findings.some((finding) => finding.code === "time-anchor-endms-mismatch"), false);
    const matchedToCaller = audit({
      ...input,
      checkpoints: [tampered, checkpoint],
      timeAnchor: { ...honest, endMs: 99 },
    });
    const mismatch = matchedToCaller.findings.find((finding) => finding.code === "time-anchor-endms-mismatch");
    assert.ok(mismatch, JSON.stringify(matchedToCaller.findings));
    assert.equal(mismatch.id, `epoch-${checkpoint.claims.epoch}`);
    assert.notEqual(mismatch.id, "epoch-99");
  });

  it("scans each checkpoint digest once for the whole anchor list", async () => {
    const keys = generateReceiptKeys();
    const made = [0, 1, 2, 3].map((i) => {
      const receipt = signReceipt(
        {
          payer: "p",
          payee: "q",
          amount: "1",
          currency: "USD",
          policyHash: TEST_HASH,
          manifestHash: null,
          noManifest: true,
          x402PaymentRef: `x402-n${i}`,
          timestampMs: END_MS + i,
          nonce: `n${i}`.padEnd(16, "-"),
          prevReceiptHash: null,
          outcome: "settled" as const,
        },
        keys.privateKeyPem,
        keys.publicKeyPem,
      );
      const checkpoint = signCheckpoint(
        buildCheckpointClaims(i + 1, [receipt], END_MS + i, END_MS + i + 1, null),
        keys.privateKeyPem,
        keys.publicKeyPem,
      );
      return { receipt, checkpoint, anchor: anchorOf(checkpoint) };
    });
    const mod = (await import("@cedulon/audit")) as { timeAnchorCheckpointScanCount?: () => number };
    assert.equal(typeof mod.timeAnchorCheckpointScanCount, "function");
    const before = mod.timeAnchorCheckpointScanCount!();
    audit({
      receipts: made.map((item) => item.receipt),
      checkpoints: made.map((item) => item.checkpoint),
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
      timeAnchor: made.map((item) => item.anchor),
    });
    // One scan per checkpoint and one bind per proof: linear in slots plus anchors.
    assert.ok(mod.timeAnchorCheckpointScanCount!() - before <= 3 * made.length);
  });

  it("many copies of one checkpoint with one proof each stay linear in the coverage pass", async () => {
    const { input, checkpoint } = spendWindow();
    const copies = 40;
    const mod = (await import("@cedulon/audit")) as { timeAnchorCheckpointScanCount?: () => number };
    const before = mod.timeAnchorCheckpointScanCount!();
    const report = audit({
      ...input,
      checkpoints: Array.from({ length: copies }, () => checkpoint),
      timeAnchor: Array.from({ length: copies }, () => anchorOf(checkpoint)),
      requireTimeAnchor: true,
    });
    const work = mod.timeAnchorCheckpointScanCount!() - before;
    assert.equal(report.warnings.some((w) => w.code === "time-anchor-missing"), false, JSON.stringify(report.warnings));
    assert.ok(work <= 4 * copies, `work ${work} for ${copies} copies and ${copies} proofs`);
  });

  it("a pinned header that is not text is time-anchor-header-malformed, not an exception", () => {
    const { input, checkpoint } = spendWindow();
    const good = anchorOf(checkpoint);
    const pins = Object.fromEntries(Object.keys(good.pinnedBitcoinHeaders).map((height) => [height, 42])) as never;
    const report = audit({ ...input, timeAnchor: { ...good, pinnedBitcoinHeaders: pins } });
    assert.equal(report.findings.some((finding) => finding.code === "time-anchor-header-malformed"), true, JSON.stringify(report.findings));
  });

  it("only malformed proofs and no checkpoint still leave time-anchor-missing under requireTimeAnchor", () => {
    const report = audit({ receipts: [], checkpoints: [], requireTimeAnchor: true, timeAnchor: { otsProofHex: "" } });
    assert.equal(report.findings.some((finding) => finding.detail === "ots-proof-not-text"), true, JSON.stringify(report.findings));
    assert.equal(report.warnings.some((finding) => finding.code === "time-anchor-missing"), true, JSON.stringify(report.warnings));
  });
});
