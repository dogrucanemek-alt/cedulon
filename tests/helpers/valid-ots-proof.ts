/**
 * A complete OpenTimestamps proof over given octets, with a Bitcoin header
 * mined at an easy target. `audit` takes it with `allowTestNetworkDifficulty`.
 */
import { createHash } from "node:crypto";

const MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const BITCOIN_ATTESTATION = Buffer.from("000588960d73d71901", "hex");
const SUFFIX = Buffer.from([0x11, 0x22, 0x33, 0x44]);
const HEIGHT = 50;
const EASY_BITS = 0x1f00ffff;
const EASY_TARGET = 0xffffn << (8n * 28n);

const sha256 = (octets: Uint8Array): Buffer => createHash("sha256").update(octets).digest();

export function validOtsProof(octets: Uint8Array, blockMs: number) {
  const digest = sha256(octets);
  const merkle = sha256(Buffer.concat([digest, SUFFIX]));
  const proof = Buffer.concat([
    MAGIC,
    Buffer.from([0x01, 0x08]),
    digest,
    Buffer.from([0xf0, SUFFIX.length]),
    SUFFIX,
    Buffer.from([0x08]),
    BITCOIN_ATTESTATION,
    Buffer.from([0x01, HEIGHT]),
  ]);
  const header = Buffer.alloc(80);
  header.writeInt32LE(1, 0);
  merkle.copy(header, 36);
  header.writeUInt32LE(Math.ceil(blockMs / 1000), 68);
  header.writeUInt32LE(EASY_BITS, 72);
  for (let nonce = 0; ; nonce += 1) {
    header.writeUInt32LE(nonce, 76);
    if (BigInt(`0x${sha256(sha256(header)).reverse().toString("hex")}`) <= EASY_TARGET) break;
  }
  return {
    otsProofHex: proof.toString("hex"),
    pinnedBitcoinHeaders: { [HEIGHT]: header.toString("hex") },
    allowTestNetworkDifficulty: true as const,
  };
}
