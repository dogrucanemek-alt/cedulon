/**
 * Deterministic time-anchor audits. The proof field is the only switch:
 * `otsProofBytes` is what the base audit read; `otsProofHex` is the spelling
 * the audit takes after the fix. Reports must stay byte-for-byte the same.
 */
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { buildCheckpointClaims, checkpointHash, signCheckpoint } from "@cedulon/checkpoint";
import { receiptHash, signReceipt, type SignedReceipt } from "@cedulon/receipts";
import { fixtureEd25519Pems } from "@cedulon/cose";
import { signRailExtract } from "@cedulon/x402-adapter";
import { TEST_HASH } from "../hash-fixtures.ts";

const MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const BITCOIN = "0588960d73d71901";
const EASY_BITS = 0x1f00ffff;
const END_MS = 1_700_000_000_000;
const HEIGHT = 50;
const SUFFIX = Buffer.from([0x11, 0x22, 0x33, 0x44]);

export type ProofSpell = "otsProofBytes" | "otsProofHex";

type Keys = { privateKeyPem: string; publicKeyPem: string };

function pemsFromSeed(seedHex: string): Keys {
  const seed = Buffer.from(seedHex, "hex");
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

const issuer = fixtureEd25519Pems();
const rail = pemsFromSeed("01".repeat(32));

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

function commitProof(digest: Buffer): { proof: Buffer; merkle: Buffer } {
  const merkle = createHash("sha256").update(Buffer.concat([digest, SUFFIX])).digest();
  const body = Buffer.concat([
    Buffer.from([0xf0]),
    varuint(SUFFIX.length),
    SUFFIX,
    Buffer.from([0x08]),
    bitcoinAtt(HEIGHT),
  ]);
  const proof = Buffer.concat([MAGIC, Buffer.from([0x01, 0x08]), digest, body]);
  return { proof, merkle };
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

function headerFor(merkle: Buffer, timeSec: number): Buffer {
  const header = Buffer.alloc(80);
  header.writeInt32LE(1, 0);
  merkle.copy(header, 36);
  header.writeUInt32LE(timeSec >>> 0, 68);
  header.writeUInt32LE(EASY_BITS >>> 0, 72);
  for (let nonce = 0; nonce < 0x200000; nonce += 1) {
    header.writeUInt32LE(nonce >>> 0, 76);
    if (meetsTarget(header)) return Buffer.from(header);
  }
  throw new Error(`no nonce met target for time ${timeSec}`);
}

function receiptAt(ref: string, nonce: string, timestampMs: number, prev: string | null): SignedReceipt {
  return signReceipt(
    {
      payer: "p",
      payee: "q",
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

function extractAt(windowStartMs: number, windowEndMs: number, ref: string, timestampMs: number) {
  return signRailExtract(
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
}

function trust(windowStartMs: number, windowEndMs: number) {
  return {
    publicKeyPem: rail.publicKeyPem,
    accountId: "acct-1",
    railId: "mock-rail",
    windowStartMs,
    windowEndMs,
  };
}

export function proofFields(proof: Buffer, spell: ProofSpell): { otsProofBytes: Buffer } | { otsProofHex: string } {
  if (spell === "otsProofBytes") return { otsProofBytes: proof };
  return { otsProofHex: proof.toString("hex") };
}

export function anchorForCose(coseHex: string, endMs: number, spell: ProofSpell) {
  return anchorFor(coseHex, endMs, spell);
}

/** A verified test-network anchor whose Bitcoin time is `timeSec`, not the checkpoint end. */
export function anchorOverOctets(octets: Uint8Array, timeSec: number) {
  const made = commitProof(createHash("sha256").update(octets).digest());
  const header = headerFor(made.merkle, timeSec);
  return {
    otsProofHex: made.proof.toString("hex"),
    pinnedBitcoinHeaders: { [HEIGHT]: header.toString("hex") } as Record<number, string>,
    allowTestNetworkDifficulty: true as const,
  };
}

function anchorFor(coseHex: string, endMs: number, spell: ProofSpell) {
  const cose = Buffer.from(coseHex, "hex");
  const made = commitProof(createHash("sha256").update(cose).digest());
  const header = headerFor(made.merkle, Math.ceil(endMs / 1000));
  return {
    ...proofFields(made.proof, spell),
    pinnedBitcoinHeaders: { [HEIGHT]: header.toString("hex") },
    allowTestNetworkDifficulty: true as const,
  };
}

export function singleBaseline(spell: ProofSpell) {
  const start = END_MS;
  const end = END_MS + 10;
  const receipt = receiptAt("x402-n0", "n0", start, null);
  const checkpoint = signCheckpoint(
    buildCheckpointClaims(1, [receipt], start, end, null),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  return {
    receipts: [receipt],
    checkpoints: [checkpoint],
    extract: extractAt(start, end, "x402-n0", start),
    trust: trust(start, end),
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    requireTimeAnchor: true as const,
    timeAnchor: anchorFor(checkpoint.coseHex, checkpoint.claims.endMs, spell),
  };
}

export function bothBaseline(spell: ProofSpell) {
  const start = END_MS;
  const mid = END_MS + 10;
  const end = END_MS + 20;
  const first = receiptAt("x402-n0", "n0", start, null);
  const second = receiptAt("x402-n1", "n1", mid, receiptHash(first));
  const cp0 = signCheckpoint(
    buildCheckpointClaims(1, [first], start, mid, null),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const cp1 = signCheckpoint(
    buildCheckpointClaims(2, [second], mid, end, checkpointHash(cp0)),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  return {
    receipts: [first, second],
    checkpoints: [cp0, cp1],
    extract: signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: start,
        windowEndMs: end,
        settlements: [
          { ref: "x402-n0", amount: "1", currency: "USD", timestampMs: start },
          { ref: "x402-n1", amount: "1", currency: "USD", timestampMs: mid },
        ],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    ),
    trust: trust(start, end),
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    requireTimeAnchor: true as const,
    timeAnchor: [anchorFor(cp1.coseHex, cp1.claims.endMs, spell), anchorFor(cp0.coseHex, cp0.claims.endMs, spell)],
  };
}

export function windowsBaseline(spell: ProofSpell) {
  const start = END_MS;
  const mid = start + 3_600_000;
  const end = mid + 3_600_000;
  const t0 = start + 1_800_000;
  const t1 = mid + 1_800_000;
  const r0 = receiptAt("x402-w0", "w0", t0, null);
  const r1 = receiptAt("x402-w1", "w1", t1, receiptHash(r0));
  const cp0 = signCheckpoint(
    buildCheckpointClaims(1, [r0], start, mid, null),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const cp1 = signCheckpoint(
    buildCheckpointClaims(2, [r1], mid, end, checkpointHash(cp0)),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  return {
    trust: trust(start, end),
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    requireTimeAnchor: true as const,
    timeAnchor: anchorFor(cp0.coseHex, cp0.claims.endMs, spell),
    windows: [
      { receipts: [r0], checkpoints: [cp0], extract: extractAt(start, mid, "x402-w0", t0) },
      { receipts: [r1], checkpoints: [cp1], extract: extractAt(mid, end, "x402-w1", t1) },
    ],
  };
}
