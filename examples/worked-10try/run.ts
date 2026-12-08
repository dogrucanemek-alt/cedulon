/**
 * Appendix C, re-runnable offline.
 *
 * TEST KEYS. The seeds below are published. The private keys they derive
 * must never be used for real money.
 *
 * Ed25519 signing is deterministic. The ML-DSA-87 half is the pq-hybrid
 * wrapper (`signHybridReceipt` / `signHybridCheckpoint`). Node's ML-DSA-87
 * `crypto.sign` is hedged, so those signature bytes differ per run and still
 * verify. The half is attempted only after `@cedulon/cose`'s public probes
 * (`pemPqSigner` for signing, `createHybridPolicy` for verification) succeed.
 * Those probes need Node 24.6 or later. On any other runtime the Ed25519
 * objects are still built and the PQ part is skipped in so many words.
 */
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { audit, formatAudit, type AuditReport } from "@cedulon/audit";
import { verifyCheckpointTimeAnchor } from "@cedulon/checkpoint";
import {
  buildCheckpointClaims,
  signCheckpoint,
  signHybridCheckpoint,
  type HybridCheckpoint,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { canonical, policyDocument, type Policy } from "@cedulon/core";
import {
  createHybridPolicy,
  pemPqSigner,
  pemSigner,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import { signHybridReceipt, signReceipt, type HybridReceipt, type SignedReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import { signRailExtract, type RailSettlement, type SignedRailExtract } from "@cedulon/x402-adapter";

export const WINDOW_START_MS = 1_789_400_000_000;
export const WINDOW_END_MS = 1_789_403_600_000;
export const RECEIPT_TIMESTAMP_MS = 1_789_400_600_000;
export const UNRECEIPTED_TIMESTAMP_MS = WINDOW_START_MS + 20 * 60 * 1000;
export const DISPUTE_PERIOD_MS = 86_400_000;
export const RETENTION_UNTIL_MS = WINDOW_END_MS + DISPUTE_PERIOD_MS;
export const COUNT_AUDIENCE = "public" as const;
export const EPOCH = 1;

/** Height 1 is not a Bitcoin block this example observed. The header is mined locally. */
export const SYNTHETIC_HEIGHT = 1;
export const SYNTHETIC_SUFFIX = Buffer.from([0x11, 0x22, 0x33, 0x44]);

/** UTF-8 labels. The seed is SHA-256 of the label. */
export const SEED_LABEL = {
  issuerEd25519: "cedulon/worked-10try/TEST-KEY/issuer-ed25519/v1",
  issuerMlDsa87: "cedulon/worked-10try/TEST-KEY/issuer-ml-dsa-87/v1",
  railEd25519: "cedulon/worked-10try/TEST-KEY/rail-ed25519/v1",
} as const;

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
/**
 * Seed form Node writes for an ML-DSA-87 private key: PKCS#8, OID
 * 2.16.840.1.101.3.4.3.19, then the 32-byte seed under tag 80 20.
 */
const ML_DSA_87_PKCS8_PREFIX = Buffer.from("3034020100300b060960864801650304031304228020", "hex");

const OTS_MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const OTS_BITCOIN = "0588960d73d71901";
/** Same easy target the synthetic case in tests/time-anchor.test.ts mines against. */
const SYNTHETIC_BITS = 0x1f00ffff;

const POLICY: Policy = {
  maxAmount: 1000n,
  maxCumulative: 1000n,
  maxPayments: 1,
  windowMs: 3_600_000,
  allowedPayees: ["shop-1"],
  allowedCurrencies: ["TRY"],
};

export type KeyPair = { publicKeyPem: string; privateKeyPem: string };

export type PqHalf =
  | { skipped: true; reason: string }
  | { skipped: false; receipt: HybridReceipt; checkpoint: HybridCheckpoint };

export type WorkedExample = {
  issuerEd25519: KeyPair;
  /** Null when the runtime probe refused ML-DSA-87. The published PEM stays on disk. */
  issuerMlDsa87: KeyPair | null;
  rail: KeyPair;
  policyCanonical: string;
  policyHash: string;
  receipt: SignedReceipt;
  checkpoint: SignedCheckpoint;
  extract: SignedRailExtract;
  extractUnreceipted: SignedRailExtract;
  synthetic: { proof: Buffer; header: Buffer; headerHex: string; height: number };
  pq: PqHalf;
};

function pkcs8Pem(der: Buffer): string {
  const body = der.toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN PRIVATE KEY-----\n${body.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

/**
 * Master's public probes. `pemPqSigner` runs the sign probe before it imports
 * an ML-DSA key. `createHybridPolicy` runs the verify probe after the pin
 * text checks and before it imports a key. A runtime that cannot do ML-DSA-87
 * returns `pq-unsupported-runtime` and this function does not generate a key.
 */
export function pqSupported(): boolean {
  const privateKeyPem = pkcs8Pem(Buffer.concat([ML_DSA_87_PKCS8_PREFIX, seedOf(SEED_LABEL.issuerMlDsa87)]));
  const publicKeyPem = readFileSync(
    join(exampleDir(), "built", "issuer-ml-dsa-87-TEST-KEY.public.pem"),
    "utf8",
  );
  try {
    pemPqSigner(privateKeyPem, publicKeyPem);
  } catch (err) {
    if (err instanceof Error && err.message === "pq-unsupported-runtime") return false;
    throw err;
  }
  const ed = ed25519FromSeed(seedOf(SEED_LABEL.issuerEd25519));
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "cedulon-worked-10try-probe",
    receiptPairs: [{ ed25519Spki: ed.publicKeyPem, mlDsa87Spki: publicKeyPem }],
    checkpointPairs: [{ ed25519Spki: ed.publicKeyPem, mlDsa87Spki: publicKeyPem }],
  });
  if (!created.ok) {
    if (created.code === "pq-unsupported-runtime") return false;
    throw new Error(created.code);
  }
  return true;
}

export function pqSkipReason(): string {
  return `PQ part skipped for this runtime (Node ${process.versions.node}): ML-DSA-87 needs Node 24.6 or later`;
}

export type ArtifactFile = { path: string; bytes: Buffer };

function seedOf(label: string): Buffer {
  return createHash("sha256").update(label, "utf8").digest();
}

function lfText(text: string): Buffer {
  if (text.includes("\r")) throw new Error("cr");
  return Buffer.from(text.endsWith("\n") ? text : `${text}\n`, "utf8");
}

function jsonFile(value: unknown): Buffer {
  return lfText(canonical(value));
}

function hexFile(bytes: Uint8Array): Buffer {
  return lfText(Buffer.from(bytes).toString("hex"));
}

export function ed25519FromSeed(seed: Buffer): KeyPair {
  if (seed.length !== 32) throw new Error("ed25519-seed");
  const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

export function mlDsa87FromSeed(seed: Buffer): KeyPair {
  if (!pqSupported()) throw new Error("pq-unsupported-runtime");
  if (seed.length !== 32) throw new Error("ml-dsa-87-seed");
  const pkcs8 = Buffer.concat([ML_DSA_87_PKCS8_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const der = Buffer.from(privateKey.export({ type: "pkcs8", format: "der" }));
  if (!der.equals(pkcs8)) throw new Error("ml-dsa-87-seed-encoding");
  const publicKey = createPublicKey(privateKey);
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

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

function bitcoinAttestation(height: number): Buffer {
  const payload = varuint(height);
  return Buffer.concat([
    Buffer.from([0x00]),
    Buffer.from(OTS_BITCOIN, "hex"),
    varuint(payload.length),
    payload,
  ]);
}

function detached(digest: Buffer, timestamp: Buffer): Buffer {
  return Buffer.concat([OTS_MAGIC, Buffer.from([0x01, 0x08]), digest, timestamp]);
}

function commitProof(digest: Buffer, suffix: Buffer, height: number): { proof: Buffer; merkle: Buffer } {
  const merkle = createHash("sha256").update(Buffer.concat([digest, suffix])).digest();
  const body = Buffer.concat([
    Buffer.from([0xf0]),
    varuint(suffix.length),
    suffix,
    Buffer.from([0x08]),
    bitcoinAttestation(height),
  ]);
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

function headerFor(merkle: Buffer, timeSec: number): Buffer {
  const header = Buffer.alloc(80);
  header.writeInt32LE(1, 0);
  merkle.copy(header, 36);
  header.writeUInt32LE(timeSec >>> 0, 68);
  header.writeUInt32LE(SYNTHETIC_BITS >>> 0, 72);
  for (let nonce = 0; nonce < 0x200000; nonce += 1) {
    header.writeUInt32LE(nonce >>> 0, 76);
    if (meetsTarget(header)) return Buffer.from(header);
  }
  throw new Error(`no nonce met the synthetic target for time ${timeSec}`);
}

/**
 * SYNTHETIC OpenTimestamps proof. Same construction as the synthetic case in
 * tests/time-anchor.test.ts: one SHA-256 append, then a Bitcoin attestation.
 * The header is mined to an easy target, so verification needs
 * allowTestNetworkDifficulty.
 */
export function syntheticAnchor(checkpointCose: Uint8Array): WorkedExample["synthetic"] {
  const digest = createHash("sha256").update(checkpointCose).digest();
  const committed = commitProof(digest, SYNTHETIC_SUFFIX, SYNTHETIC_HEIGHT);
  const header = headerFor(committed.merkle, WINDOW_END_MS / 1000);
  return {
    proof: committed.proof,
    header,
    headerHex: header.toString("hex"),
    height: SYNTHETIC_HEIGHT,
  };
}

function row(ref: string, timestampMs: number): RailSettlement {
  return { ref, amount: "1000", currency: "TRY", timestampMs };
}

function signExtract(rows: RailSettlement[], rail: KeyPair): SignedRailExtract {
  return signRailExtract(
    {
      accountId: "acct-1",
      railId: "rail-1",
      windowStartMs: WINDOW_START_MS,
      windowEndMs: WINDOW_END_MS,
      settlements: rows,
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
}

function spendClaims(policyHash: string): SpendReceiptClaims {
  return {
    payer: "agent-1",
    payee: "shop-1",
    amount: "1000",
    currency: "TRY",
    policyHash,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "x402-n-10try-example-0001",
    timestampMs: RECEIPT_TIMESTAMP_MS,
    nonce: "n-10try-example-0001",
    prevReceiptHash: null,
    outcome: "settled",
  };
}

function checkpointClaims(receipt: SignedReceipt) {
  return {
    ...buildCheckpointClaims(EPOCH, [receipt], WINDOW_START_MS, WINDOW_END_MS, null),
    retentionUntilMs: RETENTION_UNTIL_MS,
    disputePeriodMs: DISPUTE_PERIOD_MS,
    countAudience: COUNT_AUDIENCE,
  };
}

export function hybridPolicyConfig(example: WorkedExample): HybridPolicyConfig {
  if (example.pq.skipped || example.issuerMlDsa87 === null) {
    throw new Error("pq-unsupported-runtime");
  }
  const pair = {
    ed25519Spki: example.issuerEd25519.publicKeyPem,
    mlDsa87Spki: example.issuerMlDsa87.publicKeyPem,
  };
  return {
    mode: "hybrid",
    issuerId: "cedulon-worked-10try",
    receiptPairs: [pair],
    checkpointPairs: [pair],
  };
}

export function buildWorkedExample(): WorkedExample {
  const issuerEd25519 = ed25519FromSeed(seedOf(SEED_LABEL.issuerEd25519));
  const rail = ed25519FromSeed(seedOf(SEED_LABEL.railEd25519));
  const policyCanonical = canonical(policyDocument(POLICY));
  const policyHash = createHash("sha256").update(policyCanonical, "utf8").digest("hex");
  const claims = spendClaims(policyHash);
  let issuerMlDsa87: KeyPair | null = null;
  let receipt: SignedReceipt;
  let checkpoint: SignedCheckpoint;
  let pq: PqHalf;
  if (!pqSupported()) {
    receipt = signReceipt(claims, issuerEd25519.privateKeyPem, issuerEd25519.publicKeyPem);
    checkpoint = signCheckpoint(checkpointClaims(receipt), issuerEd25519.privateKeyPem, issuerEd25519.publicKeyPem);
    pq = { skipped: true, reason: pqSkipReason() };
  } else {
    issuerMlDsa87 = mlDsa87FromSeed(seedOf(SEED_LABEL.issuerMlDsa87));
    const classic = pemSigner(issuerEd25519.privateKeyPem, issuerEd25519.publicKeyPem);
    const pqSigner = pemPqSigner(issuerMlDsa87.privateKeyPem, issuerMlDsa87.publicKeyPem);
    const hybridReceipt = signHybridReceipt(claims, classic, pqSigner);
    receipt = hybridReceipt.receipt;
    const hybridCheckpoint = signHybridCheckpoint(checkpointClaims(receipt), classic, pqSigner);
    checkpoint = hybridCheckpoint.checkpoint;
    pq = { skipped: false, receipt: hybridReceipt, checkpoint: hybridCheckpoint };
  }
  const matched = row("x402-n-10try-example-0001", RECEIPT_TIMESTAMP_MS);
  const extract = signExtract([matched], rail);
  const extractUnreceipted = signExtract(
    [matched, row("rail-ref-unreceipted", UNRECEIPTED_TIMESTAMP_MS)],
    rail,
  );
  if (!receipt.coseHex || !checkpoint.coseHex) throw new Error("cose");
  const synthetic = syntheticAnchor(Buffer.from(checkpoint.coseHex, "hex"));
  return {
    issuerEd25519,
    issuerMlDsa87,
    rail,
    policyCanonical,
    policyHash,
    receipt,
    checkpoint,
    extract,
    extractUnreceipted,
    synthetic,
    pq,
  };
}

function auditWith(example: WorkedExample, extract: SignedRailExtract): AuditReport {
  return audit({
    receipts: [example.receipt],
    checkpoints: [example.checkpoint],
    extract,
    issuerTrust: { publicKeyPem: example.issuerEd25519.publicKeyPem },
    trust: {
      publicKeyPem: example.rail.publicKeyPem,
      accountId: "acct-1",
      railId: "rail-1",
      windowStartMs: WINDOW_START_MS,
      windowEndMs: WINDOW_END_MS,
    },
  });
}

export function auditBalanced(example: WorkedExample): AuditReport {
  return auditWith(example, example.extract);
}

export function auditUnreceipted(example: WorkedExample): AuditReport {
  return auditWith(example, example.extractUnreceipted);
}

export function artifactFiles(example: WorkedExample): ArtifactFile[] {
  const seeds: ArtifactFile[] = [
    ["seeds/issuer-ed25519-TEST-KEY.seed.hex", seedOf(SEED_LABEL.issuerEd25519)],
    ["seeds/issuer-ml-dsa-87-TEST-KEY.seed.hex", seedOf(SEED_LABEL.issuerMlDsa87)],
    ["seeds/rail-ed25519-TEST-KEY.seed.hex", seedOf(SEED_LABEL.railEd25519)],
  ].map(([path, seed]) => ({ path: path as string, bytes: hexFile(seed as Buffer) }));
  return [
    ...seeds,
    { path: "built/issuer-ed25519-TEST-KEY.public.pem", bytes: lfText(example.issuerEd25519.publicKeyPem) },
    { path: "built/issuer-ed25519-TEST-KEY.private.pem", bytes: lfText(example.issuerEd25519.privateKeyPem) },
    ...(example.issuerMlDsa87 === null
      ? []
      : [
          { path: "built/issuer-ml-dsa-87-TEST-KEY.public.pem", bytes: lfText(example.issuerMlDsa87.publicKeyPem) },
          { path: "built/issuer-ml-dsa-87-TEST-KEY.private.pem", bytes: lfText(example.issuerMlDsa87.privateKeyPem) },
        ]),
    { path: "built/rail-ed25519-TEST-KEY.public.pem", bytes: lfText(example.rail.publicKeyPem) },
    { path: "built/rail-ed25519-TEST-KEY.private.pem", bytes: lfText(example.rail.privateKeyPem) },
    { path: "built/policy.jcs.json", bytes: lfText(example.policyCanonical) },
    { path: "built/spend-receipt.json", bytes: jsonFile(example.receipt) },
    { path: "built/spend-receipt.cose.hex", bytes: hexFile(Buffer.from(example.receipt.coseHex!, "hex")) },
    { path: "built/epoch-checkpoint.json", bytes: jsonFile(example.checkpoint) },
    { path: "built/epoch-checkpoint.cose.hex", bytes: hexFile(Buffer.from(example.checkpoint.coseHex, "hex")) },
    { path: "built/rail-extract.json", bytes: jsonFile(example.extract) },
    { path: "built/rail-extract-unreceipted.json", bytes: jsonFile(example.extractUnreceipted) },
    { path: "built/SYNTHETIC-ots-proof.hex", bytes: hexFile(example.synthetic.proof) },
    { path: "built/SYNTHETIC-pinned-header.hex", bytes: hexFile(example.synthetic.header) },
  ];
}

/** One run of the hedged ML-DSA-87 halves. A later run verifies and differs. */
export function hybridSampleFiles(example: WorkedExample): ArtifactFile[] {
  if (example.pq.skipped) return [];
  return [
    { path: "built/spend-receipt.hybrid.json", bytes: jsonFile(example.pq.receipt) },
    { path: "built/epoch-checkpoint.hybrid.json", bytes: jsonFile(example.pq.checkpoint) },
  ];
}

export function writeArtifacts(example: WorkedExample, dir = exampleDir()): void {
  for (const file of [...artifactFiles(example), ...hybridSampleFiles(example)]) {
    const full = join(dir, ...file.path.split("/"));
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, file.bytes);
  }
}

function auditInput(example: WorkedExample, extract: SignedRailExtract) {
  return {
    receipts: [example.receipt],
    checkpoints: [example.checkpoint],
    extract,
    issuerTrust: { publicKeyPem: example.issuerEd25519.publicKeyPem },
    trust: {
      publicKeyPem: example.rail.publicKeyPem,
      accountId: "acct-1",
      railId: "rail-1",
      windowStartMs: WINDOW_START_MS,
      windowEndMs: WINDOW_END_MS,
    },
  };
}

export function auditHybrid(example: WorkedExample, extract: SignedRailExtract): AuditReport {
  if (example.pq.skipped) throw new Error("pq-unsupported-runtime");
  const { issuerTrust: _issuerTrust, receipts: _receipts, checkpoints: _checkpoints, ...rest } = auditInput(
    example,
    extract,
  );
  return audit(
    {
      ...rest,
      receipts: [example.pq.receipt],
      checkpoints: [example.pq.checkpoint],
    },
    hybridPolicyConfig(example),
  );
}

function exampleDir(): string {
  return dirname(fileURLToPath(import.meta.url));
}

function printAudits(example: WorkedExample): void {
  const balanced = example.pq.skipped ? auditBalanced(example) : auditHybrid(example, example.extract);
  const unreceipted = example.pq.skipped
    ? auditUnreceipted(example)
    : auditHybrid(example, example.extractUnreceipted);
  // Audit input spells this proof otsProofHex (lowercase hex). This call takes bytes.
  const anchor = verifyCheckpointTimeAnchor({
    checkpointCoseBytes: Buffer.from(example.checkpoint.coseHex, "hex"),
    otsProofBytes: example.synthetic.proof,
    pinnedBitcoinHeaders: { [example.synthetic.height]: example.synthetic.headerHex },
    endMs: example.checkpoint.claims.endMs,
    allowTestNetworkDifficulty: true,
  });
  process.stdout.write("extract: one row\n");
  process.stdout.write(`${formatAudit(balanced)}\n`);
  process.stdout.write("\nextract: unreceipted row\n");
  process.stdout.write(`${formatAudit(unreceipted)}\n`);
  process.stdout.write(
    `\nSYNTHETIC time anchor: status=${anchor.status} height=${anchor.height ?? ""} warnings=${anchor.warnings.map((warning) => warning.code).join(",")}\n`,
  );
  process.stdout.write(
    example.pq.skipped ? `\n${example.pq.reason}\n` : "\nPQ hybrid: both halves verified\n",
  );
  const expected =
    balanced.ok === true &&
    balanced.guarantee === "unconditional" &&
    balanced.warnings.some((warning) => warning.code === "counterparty-unbound") &&
    unreceipted.ok === false &&
    unreceipted.findings.some(
      (finding) => finding.code === "settlement-without-receipt" && finding.id === "rail-ref-unreceipted",
    ) &&
    anchor.status === "anchored";
  if (!expected) process.exitCode = 1;
}

const invoked =
  Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;

if (invoked) {
  const example = buildWorkedExample();
  if (process.argv.includes("--write")) {
    writeArtifacts(example);
    for (const file of [...artifactFiles(example), ...hybridSampleFiles(example)]) {
      const hash = createHash("sha256").update(file.bytes).digest("hex");
      process.stderr.write(`${hash}  ${file.path}\n`);
    }
  }
  printAudits(example);
}
