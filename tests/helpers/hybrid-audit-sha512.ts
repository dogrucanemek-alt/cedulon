/**
 * Signed SHA-512 decision records, checkpoints and classic anchor records
 * for the internal SHA-512 audit stage. Keys are made inside a test, after
 * the runtime guard.
 */
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import {
  buildCheckpointClaims,
  signCheckpointSlh,
  totalsFromDecisionRecords,
  type HybridCheckpoint,
} from "@cedulon/checkpoint";
import {
  signDecisionRecord,
  type DecisionRecordClaims,
  type HybridDecisionRecord,
  type SignedDecisionRecord,
} from "@cedulon/core";
import {
  createHybridPolicy,
  pemPqSigner,
  pemSigner,
  pemSlhSigner,
  type HybridPolicy,
  type HybridPolicyConfig,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import { DECISION_PROFILE } from "../../packages/audit/src/profiles/decision.ts";
import { ed25519Pair, mlDsa87Pair } from "../pq-fixtures.ts";

const NOW = 1_700_000_000_000;
const END = NOW + 3_600_000;

export function sha512Hex(label: string): string {
  return createHash("sha512").update(label).digest("hex");
}

export function sha256Hex(label: string): string {
  return createHash("sha256").update(label).digest("hex");
}

export const H512 = sha512Hex("cedulon/hybrid-audit-sha512");
export const H64 = sha256Hex("cedulon/hybrid-audit-sha512");

export type Rec = Record<string, unknown>;

export type Pair = {
  ed: Signer;
  pq: PqSigner;
  edPem: string;
  pqPem: string;
};

export function makePair(): Pair {
  const ed = ed25519Pair();
  const pq = mlDsa87Pair();
  return {
    ed: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pq: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    edPem: ed.publicKeyPem,
    pqPem: pq.publicKeyPem,
  };
}

export function pinOf(pair: Pair): { ed25519Spki: string; mlDsa87Spki: string } {
  return { ed25519Spki: pair.edPem, mlDsa87Spki: pair.pqPem };
}

export function policyOf(
  receipt: Pair | readonly Pair[],
  checkpoint: Pair | readonly Pair[],
  extra: Record<string, unknown> = {},
): { config: HybridPolicyConfig; policy: HybridPolicy } {
  const receipts = Array.isArray(receipt) ? receipt : [receipt];
  const checkpoints = Array.isArray(checkpoint) ? checkpoint : [checkpoint];
  const config = {
    mode: "hybrid" as const,
    issuerId: "hybrid-audit-sha512",
    receiptPairs: receipts.map(pinOf),
    checkpointPairs: checkpoints.map(pinOf),
    ...extra,
  } as HybridPolicyConfig;
  const created = createHybridPolicy(config);
  if (!created.ok) throw new Error(created.code);
  return { config, policy: created.policy };
}

export function claims512(over: Partial<DecisionRecordClaims> = {}): DecisionRecordClaims {
  return {
    decider: "decider-1",
    subject: "subject-1",
    requestHash: H512,
    policyHash: H512,
    inputsHash: null,
    decision: "allow",
    reasonCode: "ok",
    ref: "ref-1",
    effectHash: H512,
    timestampMs: NOW + 1_800_000,
    nonce: "n-sha512".padEnd(16, "-"),
    prevRecordHash: null,
    effectClass: "payment",
    ...over,
  };
}

export function claims256(over: Partial<DecisionRecordClaims> = {}): DecisionRecordClaims {
  return {
    decider: "decider-1",
    subject: "subject-1",
    requestHash: H64,
    policyHash: H64,
    inputsHash: null,
    decision: "allow",
    reasonCode: "ok",
    ref: "ref-c",
    effectHash: H64,
    timestampMs: NOW + 1_800_000,
    nonce: "n-classic".padEnd(16, "-"),
    prevRecordHash: null,
    effectClass: "payment",
    ...over,
  };
}

type Sha512Core = {
  signHybridDecisionRecordSha512: (
    claims: DecisionRecordClaims,
    signer: Signer,
    pqSigner: PqSigner,
  ) => HybridDecisionRecord;
  decisionRecordHashSha512: (signed: SignedDecisionRecord) => string;
};

type Sha512Checkpoint = {
  signHybridCheckpointSha512: (
    claims: Record<string, unknown>,
    classicSigner: Signer,
    pqSigner: PqSigner,
  ) => HybridCheckpoint;
};

export async function coreSha512(): Promise<Sha512Core> {
  return (await import("@cedulon/core/decision-record-sha512")) as Sha512Core;
}

export async function checkpointSha512(): Promise<Sha512Checkpoint> {
  return (await import("@cedulon/checkpoint/checkpoint-sha512")) as unknown as Sha512Checkpoint;
}

export function classicRecord(pair: Pair, over: Partial<DecisionRecordClaims> = {}): SignedDecisionRecord {
  return signDecisionRecord(claims256(over), {
    publicKeyPem: pair.edPem,
    sign: (bytes) => pair.ed.sign(bytes),
  });
}

export function slhKeys(): { publicKeyPem: string; privateKeyPem: string } {
  const generate = generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject; privateKey: KeyObject };
  const pair = generate("slh-dsa-sha2-256s");
  return {
    publicKeyPem: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function slhObject(checkpoint: HybridCheckpoint, keys: { publicKeyPem: string; privateKeyPem: string }) {
  return signCheckpointSlh(checkpoint, pemSlhSigner(keys.privateKeyPem, keys.publicKeyPem));
}

export type Sha512Fixture = {
  receipt: Pair;
  checkpoint: Pair;
  otherReceipt: Pair;
  otherCheckpoint: Pair;
  config: HybridPolicyConfig;
  policy: HybridPolicy;
  record: HybridDecisionRecord;
  signedCheckpoint: HybridCheckpoint;
  classic: SignedDecisionRecord;
  input: () => Rec;
  records: () => Rec;
};

type CachedKeys = {
  receipt: Pair;
  checkpoint: Pair;
  otherReceipt: Pair;
  otherCheckpoint: Pair;
  config: HybridPolicyConfig;
  policy: HybridPolicy;
  record: HybridDecisionRecord;
  signedCheckpoint: HybridCheckpoint;
  classic: SignedDecisionRecord;
};

let cached: CachedKeys | undefined;

function cloneJson<T>(value: T): T {
  return structuredClone(value);
}

/** One signed set of keys, cloned so a test can change its evidence without reaching another test. */
export async function sha512Fixture(): Promise<Sha512Fixture> {
  if (cached === undefined) {
    const core = await coreSha512();
    const checkpointApi = await checkpointSha512();
    const receipt = makePair();
    const checkpoint = makePair();
    const otherReceipt = makePair();
    const otherCheckpoint = makePair();
    const { config, policy } = policyOf(receipt, checkpoint);
    const record = core.signHybridDecisionRecordSha512(claims512(), receipt.ed, receipt.pq);
    const classic = classicRecord(receipt);
    const hash512 = core.decisionRecordHashSha512(record.receipt);
    const built = buildCheckpointClaims(1, [record.receipt], NOW, END, null, totalsFromDecisionRecords, () => hash512);
    const signedCheckpoint = checkpointApi.signHybridCheckpointSha512(
      { ...built, chainHeadHash: hash512, prevCheckpointHash: null },
      checkpoint.ed,
      checkpoint.pq,
    );
    cached = {
      receipt,
      checkpoint,
      otherReceipt,
      otherCheckpoint,
      config,
      policy,
      record,
      signedCheckpoint,
      classic,
    };
  }
  const record = cloneJson(cached.record);
  const signedCheckpoint = cloneJson(cached.signedCheckpoint);
  const classic = cloneJson(cached.classic);
  return {
    receipt: cached.receipt,
    checkpoint: cached.checkpoint,
    otherReceipt: cached.otherReceipt,
    otherCheckpoint: cached.otherCheckpoint,
    config: cached.config,
    policy: cached.policy,
    record,
    signedCheckpoint,
    classic,
    input: () => ({
      receipts: [record],
      checkpoints: [signedCheckpoint],
      profile: DECISION_PROFILE,
    }),
    records: () => ({ identity: "sha512" }),
  };
}

export { DECISION_PROFILE, NOW, END };
