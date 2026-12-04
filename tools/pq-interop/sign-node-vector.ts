/**
 * One-shot Node hybrid receipt. The ML-DSA signature is hedged, so a second
 * run would not reproduce the bytes. If the vector is already there, exit
 * without writing. Private keys are not stored.
 *
 *   node --experimental-strip-types tools/pq-interop/sign-node-vector.ts
 */
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { pemPqSigner, pemSigner } from "@cedulon/cose";
import { signHybridReceipt, type SpendReceiptClaims } from "@cedulon/receipts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const dir = join(root, "interop", "pq", "v1");
const receiptPath = join(dir, "node-hybrid-receipt.json");
const pinsPath = join(dir, "node-pins.json");
const provenancePath = join(dir, "PROVENANCE.md");

if (existsSync(receiptPath) || existsSync(pinsPath)) {
  console.log("node vector already present; leaving the hedged signature in place");
  process.exit(0);
}

const ed = generateKeyPairSync("ed25519");
const generate = generateKeyPairSync as unknown as (
  type: "ml-dsa-87",
) => { publicKey: KeyObject; privateKey: KeyObject };
const pq = generate("ml-dsa-87");
const edPem = ed.publicKey.export({ type: "spki", format: "pem" }).toString();
const pqPem = pq.publicKey.export({ type: "spki", format: "pem" }).toString();
const claims: SpendReceiptClaims = {
  payer: "payer-node-pq-v1",
  payee: "payee-node-pq-v1",
  amount: "2",
  currency: "EUR",
  policyHash: createHash("sha256").update("cedulon-pq-v1 node policy").digest("hex"),
  manifestHash: null,
  noManifest: true,
  x402PaymentRef: "rail-node-pq-v1",
  timestampMs: 1_700_000_001_000,
  nonce: "node-pq-v1-nonce",
  prevReceiptHash: null,
  outcome: "settled",
};
const hybrid = signHybridReceipt(
  claims,
  pemSigner(ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString(), edPem),
  pemPqSigner(pq.privateKey.export({ type: "pkcs8", format: "pem" }).toString(), pqPem),
);
writeFileSync(receiptPath, `${JSON.stringify(hybrid, null, 2)}\n`);
writeFileSync(pinsPath, `${JSON.stringify({ ed25519SpkiPem: edPem, mlDsa87SpkiPem: pqPem }, null, 2)}\n`);

const marker = "## Node vector";
const provenance = readFileSync(provenancePath, "utf8").replace(/\r\n/g, "\n");
if (!provenance.includes(marker)) {
  const section = [
    "",
    marker,
    "",
    `- Node ${process.version}`,
    `- OpenSSL ${process.versions.openssl}`,
    "- command: `node --experimental-strip-types tools/pq-interop/sign-node-vector.ts`",
    "- files: `node-hybrid-receipt.json`, `node-pins.json`",
    "- The ML-DSA-87 signature is hedged. Re-running this command does not reproduce it.",
    "",
  ].join("\n");
  writeFileSync(provenancePath, provenance.endsWith("\n") ? provenance + section : `${provenance}\n${section}`);
}

const classicBytes = Buffer.byteLength(JSON.stringify(hybrid.receipt), "utf8");
const hybridBytes = Buffer.byteLength(JSON.stringify(hybrid), "utf8");
const pqBytes = hybrid.pqCoseHex.length / 2;
console.log(JSON.stringify({
  node: process.version,
  openssl: process.versions.openssl,
  classicJsonUtf8: classicBytes,
  hybridJsonUtf8: hybridBytes,
  pqCoseBytes: pqBytes,
  pqCoseHexChars: hybrid.pqCoseHex.length,
}));
