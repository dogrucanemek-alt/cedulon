/**
 * The 10.00 TRY spend from examples/worked-10try, with the privacy records.
 *
 * TEST KEYS. The seeds below are published. The private keys they derive
 * must never be used for real money.
 *
 * Ed25519 signing is deterministic. Node's ML-DSA-87 crypto.sign is hedged,
 * salts are fresh, and HPKE encapsulation is fresh, so those bytes differ
 * per run and still verify. ML-DSA-87 needs Node 24.6 or later.
 * MLKEM1024-P384 needs Node 24.7 or later.
 */
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { auditHybrid, formatAudit, type AuditReport, type HybridDisputeTrust } from "@cedulon/audit";
import {
  buildCheckpointClaims,
  signHybridCheckpoint,
  verifyCheckpointTimeAnchor,
  type HybridCheckpoint,
} from "@cedulon/checkpoint";
import { canonical, policyDocument, type Policy } from "@cedulon/core";
import {
  createHybridPolicy,
  pemPqSigner,
  pemSigner,
  type HybridPin,
  type HybridPolicy,
  type HybridPolicyConfig,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import {
  checkKemKeyStatus,
  checkKemStatement,
  generateRecipientKemKey,
  HPKE_KEM_MLKEM1024_P384,
  issuePopChallenge,
  acceptPopAnswer,
  answerPopChallenge,
  MemoryRecipientHistory,
  MemorySenderHistory,
  sealDisclosure,
  signKemKeyStatus,
  signKemStatement,
  verifyDisputeSealedHybrid,
  type HybridRecord,
} from "@cedulon/disclosure-hpke";
import {
  disclosureRecordHash,
  disputeOpeningHash,
  keyThumbprint,
  scopedIdentifier,
  signDisclosureRecord,
  signErasureRecord,
  signHybridDisputeOpening,
  signHybridHolderBlindedReceipt,
  signHybridRecipientRetention,
  verifyHybridBlindedReceiptStructured,
  type BlindedSpendClaims,
  type DisclosureRecord,
  type ErasureRecord,
  type HybridBlindedPresentation,
  type HybridDisputeOpening,
  type HybridRecipientRetention,
} from "@cedulon/receipts";
import { signHybridRailExtract, type HybridRailExtract } from "@cedulon/x402-adapter";

export const WINDOW_START_MS = 1_789_400_000_000;
export const WINDOW_END_MS = 1_789_403_600_000;
export const RECEIPT_TIMESTAMP_MS = 1_789_400_600_000;
export const UNRECEIPTED_TIMESTAMP_MS = WINDOW_START_MS + 20 * 60 * 1000;
export const DISPUTE_PERIOD_MS = 86_400_000;
export const RETENTION_UNTIL_MS = WINDOW_END_MS + DISPUTE_PERIOD_MS;
/** One millisecond after the signed retention. The erasure rule is clock >= retentionUntilMs. */
export const TRUSTED_NOW_MS = RETENTION_UNTIL_MS + 1;
export const DISPUTE_NOW_MS = RECEIPT_TIMESTAMP_MS + 60_000;
export const EPOCH = 1;
export const INTERACTION_ID = "worked-dispute-interaction-0001";
export const DISPUTE_ID = "worked-dispute-10try";
export const AMOUNT = "1000";
export const CURRENCY = "TRY";
/** The Appendix C reference. The nonce is not a substring of it: a blinded receipt refuses that pair. */
export const X402_REF = "x402-n-10try-example-0001";
export const NONCE = "n-dispute-10try-0001";
export const UNRECEIPTED_REF = "rail-ref-unreceipted";

/** Height 1 is not a Bitcoin block this example observed. The header is mined locally. */
export const SYNTHETIC_HEIGHT = 1;
export const SYNTHETIC_SUFFIX = Buffer.from([0x11, 0x22, 0x33, 0x44]);

/** UTF-8 labels. The seed is SHA-256 of the label. */
export const SEED_LABEL = {
  gateEd25519: "cedulon/worked-dispute/TEST-KEY/gate-ed25519/v1",
  gateMlDsa87: "cedulon/worked-dispute/TEST-KEY/gate-ml-dsa-87/v1",
  railEd25519: "cedulon/worked-dispute/TEST-KEY/rail-ed25519/v1",
  railMlDsa87: "cedulon/worked-dispute/TEST-KEY/rail-ml-dsa-87/v1",
  auditorEd25519: "cedulon/worked-dispute/TEST-KEY/auditor-ed25519/v1",
  auditorMlDsa87: "cedulon/worked-dispute/TEST-KEY/auditor-ml-dsa-87/v1",
  domain: "cedulon/worked-dispute/TEST-KEY/domain/v1",
} as const;

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ML_DSA_87_PKCS8_PREFIX = Buffer.from("3034020100300b060960864801650304031304228020", "hex");
const OTS_MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const OTS_BITCOIN = "0588960d73d71901";
const SYNTHETIC_BITS = 0x1f00ffff;
const HIDEABLE = ["amount", "currency", "payer", "payee", "x402PaymentRef"];

export type ArtifactFile = { path: string; bytes: Buffer };

export type Party = {
  privateKeyPem: string;
  publicKeyPem: string;
  pqPrivateKeyPem: string;
  pqPublicKeyPem: string;
  signer: Signer;
  pqSigner: PqSigner;
  thumbprint: string;
  pin: HybridPin;
  policy: HybridPolicy;
  config: HybridPolicyConfig;
};

export type WorkedDispute = {
  domainKey: Uint8Array;
  payer: string;
  payee: string;
  receiptHash: string;
  receiptIssued: Uint8Array;
  receiptPqCoseHex: string;
  policyCanonical: string;
  gate: Party;
  rail: Party;
  auditor: Party;
  opening: HybridDisputeOpening;
  disclosure: DisclosureRecord;
  retention: HybridRecipientRetention;
  kemStatement: HybridRecord;
  kemPublicKey: Uint8Array;
  kemPrivateKey: Uint8Array;
  sealed: HybridRecord;
  presentation: HybridBlindedPresentation;
  checkpoint: HybridCheckpoint;
  matched: HybridRailExtract;
  unreceipted: HybridRailExtract;
  auditConfig: HybridPolicyConfig;
  disputeTrust: HybridDisputeTrust;
  erasureDisclosure: DisclosureRecord;
  erasureRetention: HybridRecipientRetention;
  erasureSealed: HybridRecord;
  erasurePresentation: HybridBlindedPresentation;
  erasureRecord: ErasureRecord;
  synthetic: { proof: Buffer; header: Buffer; headerHex: string; height: number };
  lines: string;
};

function seedOf(label: string): Buffer {
  return createHash("sha256").update(label, "utf8").digest();
}

function lfText(text: string): Buffer {
  const normalized = text.replace(/\r\n/g, "\n");
  if (normalized.includes("\r")) throw new Error("cr");
  return Buffer.from(normalized.endsWith("\n") ? normalized : `${normalized}\n`, "utf8");
}

function jsonFile(value: unknown): Buffer {
  return lfText(canonical(value));
}

function hexFile(bytes: Uint8Array): Buffer {
  return lfText(Buffer.from(bytes).toString("hex"));
}

function ed25519FromSeed(seed: Buffer): { publicKeyPem: string; privateKeyPem: string } {
  if (seed.length !== 32) throw new Error("ed25519-seed");
  const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString().replace(/\r\n/g, "\n"),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString().replace(/\r\n/g, "\n"),
  };
}

function mlDsa87FromSeed(seed: Buffer): { publicKeyPem: string; privateKeyPem: string } {
  if (seed.length !== 32) throw new Error("ml-dsa-87-seed");
  const pkcs8 = Buffer.concat([ML_DSA_87_PKCS8_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const der = Buffer.from(privateKey.export({ type: "pkcs8", format: "der" }));
  if (!der.equals(pkcs8)) throw new Error("ml-dsa-87-seed-encoding");
  const publicKey = createPublicKey(privateKey);
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString().replace(/\r\n/g, "\n"),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString().replace(/\r\n/g, "\n"),
  };
}

function partyOf(edLabel: string, pqLabel: string, issuerId: string): Party {
  const ed = ed25519FromSeed(seedOf(edLabel));
  const pq = mlDsa87FromSeed(seedOf(pqLabel));
  const pin: HybridPin = { ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem };
  const config: HybridPolicyConfig = {
    mode: "hybrid",
    issuerId,
    receiptPairs: [pin],
    checkpointPairs: [pin],
  };
  const created = createHybridPolicy(config);
  if (!created.ok) throw new Error(`${issuerId}: ${created.code} ${created.detail}`);
  return {
    privateKeyPem: ed.privateKeyPem,
    publicKeyPem: ed.publicKeyPem,
    pqPrivateKeyPem: pq.privateKeyPem,
    pqPublicKeyPem: pq.publicKeyPem,
    signer: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pqSigner: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    thumbprint: keyThumbprint(ed.publicKeyPem),
    pin,
    policy: created.policy,
    config,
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
  return Buffer.concat([Buffer.from([0x00]), Buffer.from(OTS_BITCOIN, "hex"), varuint(payload.length), payload]);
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

function syntheticAnchor(checkpointCose: Uint8Array): WorkedDispute["synthetic"] {
  const digest = createHash("sha256").update(checkpointCose).digest();
  const committed = commitProof(digest, SYNTHETIC_SUFFIX, SYNTHETIC_HEIGHT);
  const header = headerFor(committed.merkle, WINDOW_END_MS / 1000);
  return { proof: committed.proof, header, headerHex: header.toString("hex"), height: SYNTHETIC_HEIGHT };
}

function spendPolicy(payee: string): Policy {
  return {
    maxAmount: 1000n,
    maxCumulative: 1000n,
    maxPayments: 1,
    windowMs: 3_600_000,
    allowedPayees: [payee],
    allowedCurrencies: [CURRENCY],
  };
}

function railExtract(rail: Party, rows: readonly { ref: string; timestampMs: number }[]): HybridRailExtract {
  return signHybridRailExtract(
    {
      accountId: "acct-1",
      railId: "rail-1",
      windowStartMs: WINDOW_START_MS,
      windowEndMs: WINDOW_END_MS,
      settlements: rows.map(({ ref, timestampMs }) => ({ ref, amount: AMOUNT, currency: CURRENCY, timestampMs })),
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
    rail.pqSigner,
  );
}

function auditWindow(
  presentation: HybridBlindedPresentation,
  checkpoint: HybridCheckpoint,
  extract: HybridRailExtract,
  gate: Party,
  rail: Party,
  auditorThumbprint: string,
  erasure?: { records: ErasureRecord[]; trustedNowMs?: number },
): AuditReport {
  const input: {
    receipts: HybridBlindedPresentation[];
    checkpoints: HybridCheckpoint[];
    extract: HybridRailExtract;
    trust: { publicKeyPem: string; accountId: string; railId: string; windowStartMs: number; windowEndMs: number };
    verifierRole: "auditor";
    requireRetention: true;
    requireCountAudience: true;
    requireIdentifierScope: true;
    presentationAudience: string;
    erasureRecords?: ErasureRecord[];
    trustedNowMs?: number;
  } = {
    receipts: [presentation],
    checkpoints: [checkpoint],
    extract,
    trust: {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct-1",
      railId: "rail-1",
      windowStartMs: WINDOW_START_MS,
      windowEndMs: WINDOW_END_MS,
    },
    verifierRole: "auditor",
    requireRetention: true,
    requireCountAudience: true,
    requireIdentifierScope: true,
    presentationAudience: auditorThumbprint,
  };
  if (erasure !== undefined) {
    input.erasureRecords = erasure.records;
    if (erasure.trustedNowMs !== undefined) input.trustedNowMs = erasure.trustedNowMs;
  }
  return auditHybrid(input, gate.config, { holder: true, rail: rail.policy });
}

function codeCount(report: AuditReport, code: string): number {
  return [...report.findings, ...report.warnings].filter((item) => item.code === code).length;
}

function fail(result: { ok: boolean; code?: string; detail?: string }, what: string): never {
  const code = result.code ?? "refused";
  const detail = result.detail ? ` ${result.detail}` : "";
  throw new Error(`${what}: ${code}${detail}`);
}

export async function buildWorkedDispute(): Promise<WorkedDispute> {
  const gate = partyOf(SEED_LABEL.gateEd25519, SEED_LABEL.gateMlDsa87, "cedulon-worked-dispute");
  const rail = partyOf(SEED_LABEL.railEd25519, SEED_LABEL.railMlDsa87, "cedulon-worked-dispute-rail");
  const auditor = partyOf(SEED_LABEL.auditorEd25519, SEED_LABEL.auditorMlDsa87, "cedulon-worked-dispute-auditor");
  const domainKey = new Uint8Array(seedOf(SEED_LABEL.domain));
  const payer = scopedIdentifier(domainKey, "payer", INTERACTION_ID);
  const payee = scopedIdentifier(domainKey, "payee", INTERACTION_ID);
  const policyCanonical = canonical(policyDocument(spendPolicy(payee)));
  const policyHash = createHash("sha256").update(policyCanonical, "utf8").digest("hex");
  const spendClaims: BlindedSpendClaims = {
    payer,
    payee,
    amount: AMOUNT,
    currency: CURRENCY,
    policyHash,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: X402_REF,
    timestampMs: RECEIPT_TIMESTAMP_MS,
    nonce: NONCE,
    prevReceiptHash: null,
    outcome: "settled",
  };
  const blinded = signHybridHolderBlindedReceipt(spendClaims, gate.signer, gate.pin, gate.pqSigner);
  const checkpoint = signHybridCheckpoint(
    {
      ...buildCheckpointClaims(EPOCH, [blinded.receiptHash], WINDOW_START_MS, WINDOW_END_MS, null, () => ({ TRY: AMOUNT }), () => blinded.receiptHash),
      retentionUntilMs: RETENTION_UNTIL_MS,
      disputePeriodMs: DISPUTE_PERIOD_MS,
      countAudience: "parties",
      timingAudience: "parties",
      identifierScope: "interaction",
    },
    gate.signer,
    gate.pqSigner,
  );
  // As in worked-10try: the second extract is the first one plus a row no receipt covers.
  const matchedRow = { ref: X402_REF, timestampMs: RECEIPT_TIMESTAMP_MS };
  const matched = railExtract(rail, [matchedRow]);
  const unreceipted = railExtract(rail, [matchedRow, { ref: UNRECEIPTED_REF, timestampMs: UNRECEIPTED_TIMESTAMP_MS }]);
  const parties = [auditor.thumbprint, gate.thumbprint, rail.thumbprint].sort();
  const opening = signHybridDisputeOpening(
    {
      disputeId: DISPUTE_ID,
      receiptHashes: [blinded.receiptHash],
      opener: rail.thumbprint,
      parties,
      claims: [{ receiptHash: blinded.receiptHash, claims: ["amount", "currency", "x402PaymentRef"] }],
      checks: ["step-8-completeness", "step-8-match", "totals"],
    },
    rail.signer,
    rail.pqSigner,
  );
  const openingHash = disputeOpeningHash(opening.receipt);
  const disclosure = signDisclosureRecord(
    {
      disputeId: DISPUTE_ID,
      recipient: auditor.thumbprint,
      receiptHashes: [blinded.receiptHash],
      claims: [{ receiptHash: blinded.receiptHash, claims: ["amount", "currency", "x402PaymentRef"] }],
      createdMs: DISPUTE_NOW_MS,
      retentionUntilMs: RETENTION_UNTIL_MS,
      openingHash,
    },
    gate.signer,
    gate.pqSigner,
  );
  const retention = signHybridRecipientRetention(
    {
      thumbprint: auditor.thumbprint,
      disputeId: DISPUTE_ID,
      claims: ["amount", "currency", "x402PaymentRef"],
      retentionUntilMs: RETENTION_UNTIL_MS,
      checks: ["step-8-completeness", "step-8-match", "totals"],
      disclosureHash: disclosureRecordHash(disclosure),
    },
    auditor.signer,
    auditor.pqSigner,
  );
  const disputeTrust: HybridDisputeTrust = {
    roots: { issuer: rail.policy, payee: gate.policy, arbiter: auditor.policy },
    policy: gate.policy,
    recipientPolicy: auditor.policy,
  };
  const senderHistory = new MemorySenderHistory();
  const recipientHistory = new MemoryRecipientHistory();
  const generated = await generateRecipientKemKey(recipientHistory, {
    disputeId: DISPUTE_ID,
    openingHash: hexBytes(openingHash),
  });
  if (!generated.ok) fail(generated, "generateRecipientKemKey");
  const kemPublicKey = Uint8Array.from(generated.publicKey);
  const kemPrivateKey = Uint8Array.from(generated.privateKey);
  const signedStatement = signKemStatement(
    {
      thumbprint: auditor.thumbprint,
      kemSuite: HPKE_KEM_MLKEM1024_P384,
      kemPublicKey,
      disputeId: DISPUTE_ID,
      openingHash: hexBytes(openingHash),
      notAfterMs: RETENTION_UNTIL_MS,
      destroyByMs: RETENTION_UNTIL_MS,
    },
    auditor.signer,
    auditor.pqSigner,
  );
  if (!signedStatement.ok) fail(signedStatement, "signKemStatement");
  const checked = checkKemStatement(signedStatement.statement, {
    pins: [auditor.pin],
    recipient: auditor.thumbprint,
    disputeId: DISPUTE_ID,
    openingHash: hexBytes(openingHash),
    recordRetentionUntilMs: RETENTION_UNTIL_MS,
    recipientRetentionUntilMs: RETENTION_UNTIL_MS,
    now: DISPUTE_NOW_MS,
  });
  if (!checked.ok) fail(checked, "checkKemStatement");
  const issuedChallenge = await issuePopChallenge(senderHistory, {
    statement: checked.statement,
    senderThumbprint: gate.thumbprint,
    now: DISPUTE_NOW_MS,
  });
  if (!issuedChallenge.ok) fail(issuedChallenge, "issuePopChallenge");
  const answered = await answerPopChallenge(recipientHistory, issuedChallenge.challenge, {
    statement: signedStatement.statement,
    pin: auditor.pin,
    kemPrivateKey,
    signer: auditor.signer,
    pqSigner: auditor.pqSigner,
  });
  if (!answered.ok) fail(answered, "answerPopChallenge");
  const accepted = await acceptPopAnswer(senderHistory, answered.answer, {
    statement: checked.statement,
    now: DISPUTE_NOW_MS,
  });
  if (!accepted.ok) fail(accepted, "acceptPopAnswer");
  const signedStatus = signKemKeyStatus(
    { kemKeyHash: checked.statement.kemKeyHash, status: "valid", checkedAtMs: DISPUTE_NOW_MS },
    auditor.signer,
    auditor.pqSigner,
  );
  if (!signedStatus.ok) fail(signedStatus, "signKemKeyStatus");
  const status = await checkKemKeyStatus(senderHistory, signedStatus.status, {
    statement: checked.statement,
    now: DISPUTE_NOW_MS,
  });
  if (!status.ok) fail(status, "checkKemKeyStatus");
  const sealedResult = await sealDisclosure(senderHistory, {
    record: {
      recipient: auditor.thumbprint,
      disclosureRecordHash: disclosureRecordHash(disclosure),
      receiptHashes: [blinded.receiptHash],
      claims: [{ receiptHash: blinded.receiptHash, claims: ["amount", "currency", "x402PaymentRef"] }],
      pair: { edKey: createPublicKey(gate.publicKeyPem), pqKey: createPublicKey(gate.pqPublicKeyPem) },
      retentionUntilMs: RETENTION_UNTIL_MS,
    },
    disputeId: DISPUTE_ID,
    openingHash,
    recipientRetentionUntilMs: RETENTION_UNTIL_MS,
    receipts: [
      {
        receiptHash: blinded.receiptHash,
        issued: blinded.issued,
        pqCoseHex: blinded.pqCoseHex,
        disclosures: [blinded.disclosures[2]!, blinded.disclosures[3]!, blinded.disclosures[4]!],
      },
    ],
    receiptPolicy: gate.policy,
    holder: gate.signer,
    holderPq: gate.pqSigner,
    kemStatement: signedStatement.statement,
    kemPins: [auditor.pin],
    status: status.status,
    signer: gate.signer,
    pqSigner: gate.pqSigner,
    clock: () => DISPUTE_NOW_MS,
  });
  if (!sealedResult.ok) fail(sealedResult, "sealDisclosure");
  const sealed = sealedResult.sealed[0];
  if (sealed === undefined || sealedResult.sealed.length !== 1) throw new Error("seal-count");
  const opened = await verifyDisputeSealedHybrid(
    { opening, disclosure, retention, heldReceiptHashes: [blinded.receiptHash] },
    disputeTrust,
    [sealed],
    {
      receiptPolicy: gate.policy,
      kemStatement: signedStatement.statement,
      kemPins: [auditor.pin],
      recipientPrivateKey: kemPrivateKey,
    },
  );
  if (!opened.ok) fail(opened.refusal ?? { ok: false, code: "dispute-report", detail: opened.report.refused }, "verifyDisputeSealedHybrid");
  const presentation = opened.receipts[0]!.presentation;
  const structured = verifyHybridBlindedReceiptStructured(presentation, gate.policy, auditor.thumbprint);
  if (!structured.ok) fail(structured, "verifyHybridBlindedReceiptStructured");
  const balanced = auditWindow(presentation, checkpoint, matched, gate, rail, auditor.thumbprint);
  const missing = auditWindow(presentation, checkpoint, unreceipted, gate, rail, auditor.thumbprint);
  const erasureClaimNames = ["currency", "x402PaymentRef"];
  const erasureDisclosure = signDisclosureRecord(
    {
      disputeId: DISPUTE_ID,
      recipient: auditor.thumbprint,
      receiptHashes: [blinded.receiptHash],
      claims: [{ receiptHash: blinded.receiptHash, claims: erasureClaimNames }],
      createdMs: DISPUTE_NOW_MS,
      retentionUntilMs: RETENTION_UNTIL_MS,
      openingHash,
    },
    gate.signer,
    gate.pqSigner,
  );
  const erasureRetention = signHybridRecipientRetention(
    {
      thumbprint: auditor.thumbprint,
      disputeId: DISPUTE_ID,
      claims: erasureClaimNames,
      retentionUntilMs: RETENTION_UNTIL_MS,
      checks: ["step-8-completeness", "step-8-match", "totals"],
      disclosureHash: disclosureRecordHash(erasureDisclosure),
    },
    auditor.signer,
    auditor.pqSigner,
  );
  const erasureSeal = await sealDisclosure(senderHistory, {
    record: {
      recipient: auditor.thumbprint,
      disclosureRecordHash: disclosureRecordHash(erasureDisclosure),
      receiptHashes: [blinded.receiptHash],
      claims: [{ receiptHash: blinded.receiptHash, claims: erasureClaimNames }],
      pair: { edKey: createPublicKey(gate.publicKeyPem), pqKey: createPublicKey(gate.pqPublicKeyPem) },
      retentionUntilMs: RETENTION_UNTIL_MS,
    },
    disputeId: DISPUTE_ID,
    openingHash,
    recipientRetentionUntilMs: RETENTION_UNTIL_MS,
    receipts: [
      {
        receiptHash: blinded.receiptHash,
        issued: blinded.issued,
        pqCoseHex: blinded.pqCoseHex,
        disclosures: [blinded.disclosures[3]!, blinded.disclosures[4]!],
      },
    ],
    receiptPolicy: gate.policy,
    holder: gate.signer,
    holderPq: gate.pqSigner,
    kemStatement: signedStatement.statement,
    kemPins: [auditor.pin],
    status: status.status,
    signer: gate.signer,
    pqSigner: gate.pqSigner,
    clock: () => DISPUTE_NOW_MS,
  });
  if (!erasureSeal.ok) fail(erasureSeal, "sealDisclosure erasure");
  const erasureSealed = erasureSeal.sealed[0];
  if (erasureSealed === undefined || erasureSeal.sealed.length !== 1) throw new Error("erasure-seal-count");
  const openedErasure = await verifyDisputeSealedHybrid(
    { opening, disclosure: erasureDisclosure, retention: erasureRetention, heldReceiptHashes: [blinded.receiptHash] },
    disputeTrust,
    [erasureSealed],
    {
      receiptPolicy: gate.policy,
      kemStatement: signedStatement.statement,
      kemPins: [auditor.pin],
      recipientPrivateKey: kemPrivateKey,
    },
  );
  if (!openedErasure.ok) {
    fail(
      openedErasure.refusal ?? { ok: false, code: "dispute-report", detail: openedErasure.report.refused },
      "verifyDisputeSealedHybrid erasure",
    );
  }
  const erasurePresentation = openedErasure.receipts[0]!.presentation;
  const erasureRecord = signErasureRecord(
    {
      receiptHashes: [blinded.receiptHash],
      claims: [{ receiptHash: blinded.receiptHash, claims: ["amount"] }],
      erasedAtMs: RETENTION_UNTIL_MS,
      basis: "retention-ended",
      signer: gate.thumbprint,
    },
    gate.signer,
    gate.pqSigner,
  );
  const erased = auditWindow(erasurePresentation, checkpoint, matched, gate, rail, auditor.thumbprint, {
    records: [erasureRecord],
    trustedNowMs: TRUSTED_NOW_MS,
  });
  const synthetic = syntheticAnchor(Buffer.from(checkpoint.checkpoint.coseHex, "hex"));
  const anchor = verifyCheckpointTimeAnchor({
    checkpointCoseBytes: Buffer.from(checkpoint.checkpoint.coseHex, "hex"),
    otsProofBytes: synthetic.proof,
    pinnedBitcoinHeaders: { [synthetic.height]: synthetic.headerHex },
    endMs: checkpoint.checkpoint.claims.endMs,
    allowTestNetworkDifficulty: true,
  });
  const gaps = [...structured.gaps].filter((name) => HIDEABLE.includes(name)).sort().join(",");
  const disclosed = structured.claims
    .filter((claim) => claim.disclosed && HIDEABLE.includes(claim.name))
    .map((claim) => claim.name)
    .sort()
    .join(",");
  const holderPresent = typeof presentation.receipt.holderPqCoseHex === "string" && presentation.receipt.holderPqCoseHex.length > 0;
  const namedParties = (
    [
      ["auditor", auditor.thumbprint],
      ["gate", gate.thumbprint],
      ["rail", rail.thumbprint],
    ] as const
  )
    .filter((role) => parties.includes(role[1]))
    .map((role) => role[0])
    .sort()
    .join(",");
  const lines = [
    `item\t2\tcheckpoint\tidentifierScope=${checkpoint.checkpoint.claims.identifierScope}\tpayer=${payer}\tpayee=${payee}`,
    `item\t3\tblinded-receipt\tgaps=${gaps}\tdisclosed=${disclosed}\treceiptHash=${structured.receiptHash}`,
    `item\t4\tdisclosure-record\trecipient=${disclosure.receipt.claims.recipient}\tparties=${namedParties}\treport=${opened.report.ok ? "ok" : "refused"}`,
    `item\t5\tretention\tcheckpoint=${checkpoint.checkpoint.claims.retentionUntilMs}\tdisclosure=${disclosure.receipt.claims.retentionUntilMs}\trecipient-statement=${retention.receipt.claims.retentionUntilMs}`,
    `item\t7\terasure-record\tbasis=${erasureRecord.receipt.claims.basis}\terasedAtMs=${erasureRecord.receipt.claims.erasedAtMs}\ttrustedNowMs=${TRUSTED_NOW_MS}\tcountAudience=${checkpoint.checkpoint.claims.countAudience}\ttimingAudience=${checkpoint.checkpoint.claims.timingAudience}\t${codeCount(erased, "claim-erased") > 0 ? "claim-erased" : "no-claim-erased"}\tguarantee=${erased.guarantee}\tdisclosure-absent=${codeCount(erased, "disclosure-absent")}`,
    `item\t8\tcheckpoint\tepoch=${checkpoint.checkpoint.claims.epoch}\treceiptCount=${checkpoint.checkpoint.claims.receiptCount}\twindow=${checkpoint.checkpoint.claims.startMs}..${checkpoint.checkpoint.claims.endMs}\tchainHead=${checkpoint.checkpoint.claims.chainHeadHash}`,
    "item\t9\tsealed-disclosure\tverifyDisputeSealedHybrid=ok\thanded-over\tquery=none",
    `receipt-hash\t${structured.receiptHash === opened.receipts[0]!.receiptHash ? "match" : "mismatch"}\t${structured.receiptHash}`,
    `holder-half\t${holderPresent ? "present" : "absent"}`,
    "extract: one row",
    formatAudit(balanced),
    "",
    "extract: unreceipted row",
    formatAudit(missing),
    "",
    `SYNTHETIC time anchor: status=${anchor.status} height=${anchor.height ?? ""} warnings=${anchor.warnings.map((warning) => warning.code).join(",")}`,
    "",
  ].join("\n");
  const built: WorkedDispute = {
    domainKey,
    payer,
    payee,
    receiptHash: blinded.receiptHash,
    receiptIssued: blinded.issued,
    receiptPqCoseHex: blinded.pqCoseHex,
    policyCanonical,
    gate,
    rail,
    auditor,
    opening,
    disclosure,
    retention,
    kemStatement: signedStatement.statement,
    kemPublicKey,
    kemPrivateKey,
    sealed,
    presentation,
    checkpoint,
    matched,
    unreceipted,
    auditConfig: gate.config,
    disputeTrust,
    erasureDisclosure,
    erasureRetention,
    erasureSealed,
    erasurePresentation,
    erasureRecord,
    synthetic,
    lines,
  };
  const problems = expectationProblems(built, balanced, missing, erased, anchor.status, structured.receiptHash === opened.receipts[0]!.receiptHash, holderPresent);
  if (problems.length > 0) {
    process.exitCode = 1;
    for (const problem of problems) console.error(problem);
  }
  return built;
}

function expectationProblems(
  example: WorkedDispute,
  balanced: AuditReport,
  missing: AuditReport,
  erased: AuditReport,
  anchorStatus: string,
  hashMatch: boolean,
  holderPresent: boolean,
): string[] {
  const problems: string[] = [];
  if (!(balanced.ok && balanced.guarantee === "unconditional" && balanced.findings.length === 0)) {
    problems.push(`balanced: ok=${balanced.ok} guarantee=${balanced.guarantee} findings=${JSON.stringify(balanced.findings)} warnings=${JSON.stringify(balanced.warnings)}`);
  }
  const onlyUnreceipted =
    missing.findings.length === 1 &&
    missing.findings[0]!.code === "settlement-without-receipt" &&
    missing.findings[0]!.id === UNRECEIPTED_REF;
  if (!onlyUnreceipted) {
    problems.push(`unreceipted: ${JSON.stringify(missing.findings)}`);
  }
  if (codeCount(erased, "claim-erased") === 0 || codeCount(erased, "disclosure-absent") !== 0 || erased.guarantee !== "conditional") {
    problems.push(`erasure: guarantee=${erased.guarantee} findings=${JSON.stringify(erased.findings)} warnings=${JSON.stringify(erased.warnings)}`);
  }
  if (anchorStatus !== "anchored") problems.push(`anchor: ${anchorStatus}`);
  if (!hashMatch) problems.push("receipt-hash mismatch");
  if (!holderPresent) problems.push("holder half absent");
  if (example.checkpoint.checkpoint.claims.identifierScope !== "interaction") problems.push("identifier scope");
  return problems;
}

function hexBytes(hex: string): Uint8Array {
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

export function artifactFiles(example: WorkedDispute): ArtifactFile[] {
  const seeds: ArtifactFile[] = [
    ["seeds/gate-ed25519-TEST-KEY.seed.hex", SEED_LABEL.gateEd25519],
    ["seeds/gate-ml-dsa-87-TEST-KEY.seed.hex", SEED_LABEL.gateMlDsa87],
    ["seeds/rail-ed25519-TEST-KEY.seed.hex", SEED_LABEL.railEd25519],
    ["seeds/rail-ml-dsa-87-TEST-KEY.seed.hex", SEED_LABEL.railMlDsa87],
    ["seeds/auditor-ed25519-TEST-KEY.seed.hex", SEED_LABEL.auditorEd25519],
    ["seeds/auditor-ml-dsa-87-TEST-KEY.seed.hex", SEED_LABEL.auditorMlDsa87],
    ["seeds/domain-TEST-KEY.seed.hex", SEED_LABEL.domain],
  ].map(([path, label]) => ({ path: path!, bytes: hexFile(seedOf(label!)) }));
  return [
    ...seeds,
    { path: "built/gate-ed25519-TEST-KEY.public.pem", bytes: lfText(example.gate.publicKeyPem) },
    { path: "built/gate-ml-dsa-87-TEST-KEY.public.pem", bytes: lfText(example.gate.pqPublicKeyPem) },
    { path: "built/rail-ed25519-TEST-KEY.public.pem", bytes: lfText(example.rail.publicKeyPem) },
    { path: "built/rail-ml-dsa-87-TEST-KEY.public.pem", bytes: lfText(example.rail.pqPublicKeyPem) },
    { path: "built/auditor-ed25519-TEST-KEY.public.pem", bytes: lfText(example.auditor.publicKeyPem) },
    { path: "built/auditor-ml-dsa-87-TEST-KEY.public.pem", bytes: lfText(example.auditor.pqPublicKeyPem) },
    { path: "built/policy.jcs.json", bytes: lfText(example.policyCanonical) },
  ];
}

/** One run of the salted receipt, the hedged ML-DSA-87 halves, and the HPKE seal's anchor. A later run verifies and differs. */
export function sampleFiles(example: WorkedDispute): ArtifactFile[] {
  return [
    { path: "built/receipt.issued.hex", bytes: hexFile(example.receiptIssued) },
    { path: "built/receipt.pq.hex", bytes: hexFile(Buffer.from(example.receiptPqCoseHex, "hex")) },
    { path: "built/checkpoint.hybrid.json", bytes: jsonFile(example.checkpoint) },
    { path: "built/extract.matched.hybrid.json", bytes: jsonFile(example.matched) },
    { path: "built/extract.unreceipted.hybrid.json", bytes: jsonFile(example.unreceipted) },
    { path: "built/SYNTHETIC-ots-proof.hex", bytes: hexFile(example.synthetic.proof) },
    { path: "built/SYNTHETIC-pinned-header.hex", bytes: hexFile(example.synthetic.header) },
  ];
}

export function writeArtifacts(example: WorkedDispute, dir = dirname(fileURLToPath(import.meta.url))): void {
  for (const file of [...artifactFiles(example), ...sampleFiles(example)]) {
    const full = join(dir, ...file.path.split("/"));
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, file.bytes);
  }
}

const invoked = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;

if (invoked) {
  const example = await buildWorkedDispute();
  if (process.argv.includes("--write")) writeArtifacts(example);
  process.stdout.write(example.lines);
}
